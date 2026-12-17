package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

// TestFullPathPostgresReadinessAndPlannerScale executes real PostgreSQL
// enrollment, inventory ingestion, concurrent fleet readiness HTTP reads, and
// concurrent dry-run maintenance planning across 100, 500, and 1,000 synthetic
// nodes. Distinguished from in-memory engine microbenchmarks.
func TestFullPathPostgresReadinessAndPlannerScale(t *testing.T) {
	dsn := os.Getenv("KORDEX_PERF_DATABASE_URL")
	if dsn == "" {
		t.Skip("KORDEX_PERF_DATABASE_URL not set; skipping full-path PostgreSQL performance qualification")
	}
	ctx := context.Background()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open perf postgres: %v", err)
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate perf postgres: %v", err)
	}

	tiers := []struct {
		name     string
		clusters int
		nodesPer int
	}{
		{name: "100_nodes_5_clusters", clusters: 5, nodesPer: 20},
		{name: "500_nodes_20_clusters", clusters: 20, nodesPer: 25},
		{name: "1000_nodes_50_clusters", clusters: 50, nodesPer: 20},
	}
	zones := []string{"us-east1-b", "us-east1-c", "us-east1-d"}

	for _, tier := range tiers {
		t.Run(tier.name, func(t *testing.T) {
			org, err := db.CreateOrganization(ctx, "perf-"+tier.name+"-"+store.NewID()[:6], "bootstrap-admin", store.NewID())
			if err != nil {
				t.Fatalf("create org: %v", err)
			}
			viewerSub := "perf-viewer-" + tier.name + "@example.com"
			viewerTok := "perf-viewer-token-" + tier.name + "-00000000000000"
			if err := db.SetMembership(ctx, org.ID, viewerSub, "viewer", "bootstrap-admin", store.NewID()); err != nil {
				t.Fatalf("set viewer membership: %v", err)
			}
			fleet, err := db.CreateFleet(ctx, org.ID, "perf-fleet", "bootstrap-admin", store.NewID())
			if err != nil {
				t.Fatalf("create fleet: %v", err)
			}
			site, err := db.CreateSite(ctx, org.ID, "perf-site", "us-east1", "bootstrap-admin", store.NewID())
			if err != nil {
				t.Fatalf("create site: %v", err)
			}

			ingestStart := time.Now()
			now := time.Now().UTC()
			for c := 0; c < tier.clusters; c++ {
				cl, err := db.CreateCluster(ctx, store.Cluster{
					OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID,
					Name: fmt.Sprintf("perf-%s-c%02d", tier.name, c+1), Provider: "self-managed",
				}, "bootstrap-admin", store.NewID())
				if err != nil {
					t.Fatalf("create cluster: %v", err)
				}
				tok, err := db.IssueEnrollment(ctx, org.ID, cl.ID, "bootstrap-admin", store.NewID())
				if err != nil {
					t.Fatalf("issue enrollment: %v", err)
				}
				pub, priv, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatalf("keygen: %v", err)
				}
				encPub := protocol.EncodeKey(pub)
				clUID := store.NewID()
				enr := protocol.Enrollment{ClusterID: cl.ID, ClusterUID: clUID, Token: tok.Token, PublicKey: encPub}
				enr.Proof = protocol.Proof(priv, protocol.EnrollmentMessage(enr))
				id, err := db.EnrollAgent(ctx, enr, store.NewID())
				if err != nil {
					t.Fatalf("enroll: %v", err)
				}
				nodes := make([]protocol.Node, 0, tier.nodesPer)
				nodeSafety := make([]protocol.NodeSafetyEvidence, 0, tier.nodesPer)
				for n := 0; n < tier.nodesPer; n++ {
					nName := fmt.Sprintf("c%02d-n%03d", c+1, n+1)
					nUID := store.NewID()
					nodes = append(nodes, protocol.Node{
						Name: nName, UID: nUID, ControlPlane: n == 0, Ready: true,
						Zone:        zones[n%len(zones)],
						Allocatable: map[string]string{"cpu": "8", "memory": "32Gi"},
					})
					blockers := []protocol.SafetyBlockerEvidence{}
					if n > 0 && n%8 == 0 {
						blockers = append(blockers, protocol.SafetyBlockerEvidence{Code: "PDBBlocked", Category: "pdb", Resource: "pdb/app/web", Explanation: "0 disruptions"})
					}
					nodeSafety = append(nodeSafety, protocol.NodeSafetyEvidence{
						NodeName: nName, NodeUID: nUID, Ready: true,
						Pods: []protocol.NodePodEvidence{}, Blockers: blockers,
						EligibleDestinationNodes: []string{}, LocalPVNames: []string{},
					})
				}
				rep := protocol.Report{
					ClusterUID: clUID, Version: 1, ObservedAt: now, KubernetesVersion: "v1.37.2+k3s1",
					Nodes: nodes,
					PolicyCatalog: &protocol.MaintenancePolicyCatalog{
						ObservedAt:   now,
						Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true},
						Items:        []protocol.MaintenancePolicyCatalogEntry{{Policy: protocol.PolicyReference{Name: "default", UID: store.NewID(), Generation: 1}, AllowedActions: []string{"DrainAndVerify"}}},
					},
					WorkloadInventory: &protocol.ClusterWorkloadInventory{
						ObservedAt: now, State: "Observed",
						StorageSystems: protocol.ClusterStorageSystems{
							RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
							Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
						},
						Workloads:              []protocol.WorkloadControllerEvidence{},
						PodDisruptionBudgets:   []protocol.PDBEvidence{},
						PersistentVolumes:      []protocol.PersistentVolumeEvidence{},
						PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{},
						Nodes:                  nodeSafety,
					},
				}
				if err := db.AcceptReport(ctx, cl.ID, id.KeyID, store.NewID(), rep); err != nil {
					t.Fatalf("accept report c=%d: %v", c, err)
				}
			}
			ingestElapsed := time.Since(ingestStart)

			srv := NewWithOptions(db, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)), Options{
				Verifier: subjectByTokenVerifier{viewerTok: viewerSub},
			})

			// Concurrent fleet readiness GET requests (20 total, 5 concurrent)
			const reqCount = 20
			readLatencies := make([]time.Duration, reqCount)
			var wg sync.WaitGroup
			sem := make(chan struct{}, 5)
			for i := 0; i < reqCount; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					st := time.Now()
					req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/maintenance-readiness?operation=DrainAndVerify", nil)
					req.Header.Set("Authorization", "Bearer "+viewerTok)
					rec := httptest.NewRecorder()
					srv.ServeHTTP(rec, req)
					readLatencies[idx] = time.Since(st)
					if rec.Code != http.StatusOK {
						t.Errorf("fleet readiness HTTP %d: %s", rec.Code, rec.Body.String())
						return
					}
					if idx == 0 {
						var summary protocol.FleetMaintenanceReadinessSummary
						if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
							t.Errorf("decode fleet summary: %v", err)
						} else if err := summary.Validate(); err != nil {
							t.Errorf("fleet summary invariant violation: %v", err)
						} else if summary.TotalClusters != tier.clusters || summary.TotalNodes != tier.clusters*tier.nodesPer {
							t.Errorf("fleet totals mismatch: got %d/%d", summary.TotalClusters, summary.TotalNodes)
						}
					}
				}(i)
			}
			wg.Wait()

			// Concurrent dry-run planner POST requests (10 total, 5 concurrent)
			const planCount = 10
			planLatencies := make([]time.Duration, planCount)
			planBody := []byte(`{"operation":"DrainAndVerify","maxConcurrentPerCluster":2,"maxNodesPerWave":10,"canaryCount":1}`)
			for i := 0; i < planCount; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					st := time.Now()
					req := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+org.ID+"/maintenance-plans/dry-run", bytes.NewReader(planBody))
					req.Header.Set("Authorization", "Bearer "+viewerTok)
					req.Header.Set("Content-Type", "application/json")
					rec := httptest.NewRecorder()
					srv.ServeHTTP(rec, req)
					planLatencies[idx] = time.Since(st)
					if rec.Code != http.StatusOK {
						t.Errorf("dry-run plan HTTP %d: %s", rec.Code, rec.Body.String())
						return
					}
					if idx == 0 {
						var plan protocol.AdvisoryMaintenancePlan
						if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
							t.Errorf("decode plan: %v", err)
						} else if !plan.AdvisoryOnly || plan.AuthorizationGranted || plan.TotalCandidateNodes != tier.clusters*tier.nodesPer {
							t.Errorf("unexpected dry-run plan: advisory=%v auth=%v total=%d", plan.AdvisoryOnly, plan.AuthorizationGranted, plan.TotalCandidateNodes)
						}
					}
				}(i)
			}
			wg.Wait()

			// Verify zero node_operations created across all clusters in org
			var opCount int
			if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM node_operations o JOIN clusters c ON c.id=o.cluster_id WHERE c.organization_id=$1", org.ID).Scan(&opCount); err != nil || opCount != 0 {
				t.Fatalf("dry-run/readiness mutated node_operations: count=%d err=%v", opCount, err)
			}

			var mem runtime.MemStats
			runtime.ReadMemStats(&mem)
			poolStat := db.Pool.Stat()
			rP50, rP95, rP99 := percentiles(readLatencies)
			pP50, pP95, pP99 := percentiles(planLatencies)
			t.Logf("FULL_PATH_PG_PERF tier=%s clusters=%d nodes=%d ingest=%s readP50=%s readP95=%s readP99=%s planP50=%s planP95=%s planP99=%s poolTotal=%d heapMB=%.1f cpus=%d",
				tier.name, tier.clusters, tier.clusters*tier.nodesPer, ingestElapsed,
				rP50, rP95, rP99, pP50, pP95, pP99,
				poolStat.TotalConns(), float64(mem.HeapAlloc)/(1024*1024), runtime.NumCPU())
		})
	}
}

func percentiles(d []time.Duration) (p50, p95, p99 time.Duration) {
	cp := append([]time.Duration(nil), d...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	if len(cp) == 0 {
		return 0, 0, 0
	}
	at := func(pct float64) time.Duration {
		idx := int(float64(len(cp)-1) * pct)
		return cp[idx]
	}
	return at(0.50), at(0.95), at(0.99)
}

// TestSustainedPostgresReadinessWorkload executes a sustained isolated PostgreSQL
// workload with continuous signed inventory ingestion, concurrent fleet readiness
// reads, and concurrent advisory dry-run planning, measuring latency distributions,
// connection pool utilization, heap growth, and error rates.
func TestSustainedPostgresReadinessWorkload(t *testing.T) {
	dsn := os.Getenv("KORDEX_SOAK_DATABASE_URL")
	if dsn == "" {
		t.Skip("KORDEX_SOAK_DATABASE_URL not set; skipping sustained PostgreSQL workload test")
	}
	dur := 60 * time.Second
	if raw := os.Getenv("KORDEX_SOAK_DURATION"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			t.Fatalf("invalid KORDEX_SOAK_DURATION %q: %v", raw, err)
		}
		dur = parsed
	}

	ctx := context.Background()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open soak postgres: %v", err)
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate soak postgres: %v", err)
	}

	org, err := db.CreateOrganization(ctx, "soak-org-"+store.NewID()[:6], "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	viewerSub := "soak-viewer@example.com"
	viewerTok := "soak-viewer-token-0000000000000000000000"
	if err := db.SetMembership(ctx, org.ID, viewerSub, "viewer", "bootstrap-admin", store.NewID()); err != nil {
		t.Fatalf("set viewer membership: %v", err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "soak-fleet", "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create fleet: %v", err)
	}
	site, err := db.CreateSite(ctx, org.ID, "soak-site", "us-east1", "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create site: %v", err)
	}

	type enrolledCluster struct {
		clusterID  string
		clusterUID string
		keyID      string
		version    int64
		nodes      []protocol.Node
	}
	const numClusters = 20
	const nodesPerCluster = 25
	zones := []string{"us-east1-b", "us-east1-c", "us-east1-d"}
	clusters := make([]enrolledCluster, 0, numClusters)
	for c := 0; c < numClusters; c++ {
		cl, err := db.CreateCluster(ctx, store.Cluster{
			OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID,
			Name: fmt.Sprintf("soak-c%02d", c+1), Provider: "self-managed",
		}, "bootstrap-admin", store.NewID())
		if err != nil {
			t.Fatalf("create cluster: %v", err)
		}
		tok, err := db.IssueEnrollment(ctx, org.ID, cl.ID, "bootstrap-admin", store.NewID())
		if err != nil {
			t.Fatalf("issue enrollment: %v", err)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("keygen: %v", err)
		}
		clUID := store.NewID()
		enr := protocol.Enrollment{ClusterID: cl.ID, ClusterUID: clUID, Token: tok.Token, PublicKey: protocol.EncodeKey(pub)}
		enr.Proof = protocol.Proof(priv, protocol.EnrollmentMessage(enr))
		id, err := db.EnrollAgent(ctx, enr, store.NewID())
		if err != nil {
			t.Fatalf("enroll: %v", err)
		}
		nodes := make([]protocol.Node, 0, nodesPerCluster)
		for n := 0; n < nodesPerCluster; n++ {
			nodes = append(nodes, protocol.Node{
				Name: fmt.Sprintf("c%02d-n%03d", c+1, n+1), UID: store.NewID(),
				ControlPlane: n == 0, Ready: true, Zone: zones[n%len(zones)],
				Allocatable: map[string]string{"cpu": "8", "memory": "32Gi"},
			})
		}
		now := time.Now().UTC()
		if err := db.AcceptReport(ctx, cl.ID, id.KeyID, store.NewID(), protocol.Report{
			ClusterUID: clUID, Version: 1, ObservedAt: now, KubernetesVersion: "v1.31.4",
			Nodes: nodes,
			WorkloadInventory: &protocol.ClusterWorkloadInventory{
				ObservedAt: now, State: "Observed", PodObservationsComplete: true,
				StorageSystems: protocol.ClusterStorageSystems{
					RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
					Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
				},
				Workloads: []protocol.WorkloadControllerEvidence{}, PodDisruptionBudgets: []protocol.PDBEvidence{},
				PersistentVolumes: []protocol.PersistentVolumeEvidence{}, PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{},
				Nodes: []protocol.NodeSafetyEvidence{},
			},
		}); err != nil {
			t.Fatalf("initial accept report: %v", err)
		}
		clusters = append(clusters, enrolledCluster{clusterID: cl.ID, clusterUID: clUID, keyID: id.KeyID, version: 1, nodes: nodes})
	}

	srv := NewWithOptions(db, "unused-static-token-000000000000000000", "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)), Options{
		Verifier:       subjectByTokenVerifier{viewerTok: viewerSub},
		RateLimitRPS:   100,
		RateLimitBurst: 100,
	})

	var startMem runtime.MemStats
	runtime.ReadMemStats(&startMem)

	soakCtx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()

	var mu sync.Mutex
	var readLat, planLat []time.Duration
	var ingestCount, rateLimited429, errCount int

	var wg sync.WaitGroup
	// 1. Continuous inventory ingestion with churn
	wg.Add(1)
	go func() {
		defer wg.Done()
		idx := 0
		for soakCtx.Err() == nil {
			c := &clusters[idx%len(clusters)]
			idx++
			c.version++
			now := time.Now().UTC()
			if err := db.AcceptReport(ctx, c.clusterID, c.keyID, store.NewID(), protocol.Report{
				ClusterUID: c.clusterUID, Version: c.version, ObservedAt: now, KubernetesVersion: "v1.31.4",
				Nodes: c.nodes,
				WorkloadInventory: &protocol.ClusterWorkloadInventory{
					ObservedAt: now, State: "Observed", PodObservationsComplete: true,
					StorageSystems: protocol.ClusterStorageSystems{
						RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
						Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
					},
					Workloads: []protocol.WorkloadControllerEvidence{}, PodDisruptionBudgets: []protocol.PDBEvidence{},
					PersistentVolumes: []protocol.PersistentVolumeEvidence{}, PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{},
					Nodes: []protocol.NodeSafetyEvidence{},
				},
			}); err != nil {
				mu.Lock()
				errCount++
				mu.Unlock()
			} else {
				mu.Lock()
				ingestCount++
				mu.Unlock()
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()

	// 2. Concurrent fleet readiness readers
	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for soakCtx.Err() == nil {
				st := time.Now()
				req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/maintenance-readiness?operation=DrainAndVerify", nil)
				req.Header.Set("Authorization", "Bearer "+viewerTok)
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)
				d := time.Since(st)
				mu.Lock()
				if rec.Code == http.StatusTooManyRequests {
					rateLimited429++
				} else if rec.Code != http.StatusOK {
					errCount++
				} else {
					readLat = append(readLat, d)
				}
				mu.Unlock()
				time.Sleep(25 * time.Millisecond)
			}
		}()
	}

	// 3. Concurrent dry-run planners
	planBody := []byte(`{"operation":"DrainAndVerify","maxConcurrentPerCluster":2,"maxNodesPerWave":10,"canaryCount":1}`)
	for w := 0; w < 2; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for soakCtx.Err() == nil {
				st := time.Now()
				req := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+org.ID+"/maintenance-plans/dry-run", bytes.NewReader(planBody))
				req.Header.Set("Authorization", "Bearer "+viewerTok)
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)
				d := time.Since(st)
				mu.Lock()
				if rec.Code == http.StatusTooManyRequests {
					rateLimited429++
				} else if rec.Code != http.StatusOK {
					errCount++
				} else {
					planLat = append(planLat, d)
				}
				mu.Unlock()
				time.Sleep(40 * time.Millisecond)
			}
		}()
	}

	var startDBBytes int64
	_ = db.Pool.QueryRow(ctx, "SELECT pg_database_size(current_database())").Scan(&startDBBytes)

	// Periodic telemetry reporter (every 5 minutes for long-haul soaks)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-soakCtx.Done():
				return
			case <-ticker.C:
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				var dbBytes int64
				_ = db.Pool.QueryRow(ctx, "SELECT pg_database_size(current_database())").Scan(&dbBytes)
				ps := db.Pool.Stat()
				mu.Lock()
				ic, rc, pc, ec := ingestCount, len(readLat), len(planLat), errCount
				mu.Unlock()
				t.Logf("SOAK_TICK ingests=%d reads=%d plans=%d errors=%d poolTotal=%d heapMB=%.1f numGC=%d dbMB=%.2f",
					ic, rc, pc, ec, ps.TotalConns(), float64(m.HeapAlloc)/(1024*1024), m.NumGC, float64(dbBytes)/(1024*1024))
			}
		}
	}()

	wg.Wait()

	var opCount int
	if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM node_operations o JOIN clusters c ON c.id=o.cluster_id WHERE c.organization_id=$1", org.ID).Scan(&opCount); err != nil || opCount != 0 {
		t.Fatalf("soak mutated node_operations: count=%d err=%v", opCount, err)
	}
	if errCount > 0 {
		t.Fatalf("sustained workload recorded %d errors", errCount)
	}

	var endDBBytes int64
	_ = db.Pool.QueryRow(ctx, "SELECT pg_database_size(current_database())").Scan(&endDBBytes)
	var endMem runtime.MemStats
	runtime.ReadMemStats(&endMem)
	poolStat := db.Pool.Stat()
	rP50, rP95, rP99 := percentiles(readLat)
	pP50, pP95, pP99 := percentiles(planLat)
	t.Logf("SUSTAINED_PG_SOAK duration=%s clusters=%d nodes=%d ingests=%d reads=%d plans=%d rateLimited429=%d errors=%d readP50=%s readP95=%s readP99=%s planP50=%s planP95=%s planP99=%s poolTotal=%d heapStartMB=%.1f heapEndMB=%.1f gcCycles=%d dbStartMB=%.2f dbEndMB=%.2f",
		dur, numClusters, numClusters*nodesPerCluster, ingestCount, len(readLat), len(planLat), rateLimited429, errCount,
		rP50, rP95, rP99, pP50, pP95, pP99, poolStat.TotalConns(),
		float64(startMem.HeapAlloc)/(1024*1024), float64(endMem.HeapAlloc)/(1024*1024),
		endMem.NumGC-startMem.NumGC, float64(startDBBytes)/(1024*1024), float64(endDBBytes)/(1024*1024))
}
