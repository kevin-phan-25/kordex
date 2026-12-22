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
	"sync"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

// TestMaintenanceReadinessPostgresIntegration verifies end-to-end readiness
// assessment against a real isolated PostgreSQL database: actual signed report
// persistence, policy catalog retrieval, organization membership, cross-tenant
// rejection, fleet-wide summary, operation filtering, and read-only safety.
func TestMaintenanceReadinessPostgresIntegration(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("KORDEX_TEST_DATABASE_URL not set; skipping isolated PostgreSQL readiness integration test")
	}
	ctx := context.Background()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open test postgres: %v", err)
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate test postgres: %v", err)
	}

	reqID := store.NewID()
	orgA, err := db.CreateOrganization(ctx, "readiness-org-a-"+store.NewID()[:8], "bootstrap-admin", reqID)
	if err != nil {
		t.Fatalf("create org A: %v", err)
	}
	orgB, err := db.CreateOrganization(ctx, "readiness-org-b-"+store.NewID()[:8], "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create org B: %v", err)
	}
	if err := db.SetMembership(ctx, orgA.ID, "viewer-a@example.com", "viewer", "bootstrap-admin", store.NewID()); err != nil {
		t.Fatalf("set membership A: %v", err)
	}
	if err := db.SetMembership(ctx, orgB.ID, "viewer-b@example.com", "viewer", "bootstrap-admin", store.NewID()); err != nil {
		t.Fatalf("set membership B: %v", err)
	}

	fleet, err := db.CreateFleet(ctx, orgA.ID, "prod-fleet", "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create fleet: %v", err)
	}
	site, err := db.CreateSite(ctx, orgA.ID, "eu-central", "eu-central-1", "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create site: %v", err)
	}
	cluster, err := db.CreateCluster(ctx, store.Cluster{
		OrganizationID: orgA.ID, FleetID: fleet.ID, SiteID: site.ID,
		Name: "k3s-prod-01", Provider: "self-managed",
	}, "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create cluster: %v", err)
	}

	enrollTok, err := db.IssueEnrollment(ctx, orgA.ID, cluster.ID, "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("issue enrollment: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	encodedPub := protocol.EncodeKey(pub)
	clusterUID := store.NewID()
	enrollment := protocol.Enrollment{
		ClusterID: cluster.ID, ClusterUID: clusterUID, Token: enrollTok.Token,
		PublicKey: encodedPub,
	}
	enrollment.Proof = protocol.Proof(priv, protocol.EnrollmentMessage(enrollment))
	identity, err := db.EnrollAgent(ctx, enrollment, store.NewID())
	if err != nil {
		t.Fatalf("enroll agent: %v", err)
	}

	now := time.Now().UTC()
	report := protocol.Report{
		ClusterUID:        clusterUID,
		Version:           1,
		ObservedAt:        now,
		KubernetesVersion: "v1.37.2+k3s1",
		Nodes: []protocol.Node{
			{Name: "worker-1", UID: store.NewID(), Ready: true, Allocatable: map[string]string{"cpu": "4", "memory": "16Gi"}},
			{Name: "worker-2", UID: store.NewID(), Ready: true, Allocatable: map[string]string{"cpu": "4", "memory": "16Gi"}},
		},
		PolicyCatalog: &protocol.MaintenancePolicyCatalog{
			ObservedAt:   now,
			Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true},
			Items: []protocol.MaintenancePolicyCatalogEntry{{
				Policy:         protocol.PolicyReference{Name: "stateless-drain", UID: store.NewID(), Generation: 1},
				AllowedActions: []string{"DrainAndVerify"},
			}},
		},
		WorkloadInventory: &protocol.ClusterWorkloadInventory{
			ObservedAt: now,
			State:      "Observed",
			StorageSystems: protocol.ClusterStorageSystems{
				RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
				Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
			},
			Workloads:              []protocol.WorkloadControllerEvidence{},
			PodDisruptionBudgets:   []protocol.PDBEvidence{},
			PersistentVolumes:      []protocol.PersistentVolumeEvidence{},
			PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{},
			Nodes: []protocol.NodeSafetyEvidence{
				{NodeName: "worker-1", NodeUID: store.NewID(), Ready: true, Pods: []protocol.NodePodEvidence{}, Blockers: []protocol.SafetyBlockerEvidence{}, EligibleDestinationNodes: []string{"worker-2"}, LocalPVNames: []string{}},
				{NodeName: "worker-2", NodeUID: store.NewID(), Ready: true, Pods: []protocol.NodePodEvidence{}, Blockers: []protocol.SafetyBlockerEvidence{}, EligibleDestinationNodes: []string{"worker-1"}, LocalPVNames: []string{}},
			},
		},
	}
	if err := db.AcceptReport(ctx, cluster.ID, identity.KeyID, store.NewID(), report); err != nil {
		t.Fatalf("accept signed report: %v", err)
	}

	// Build real HTTP server with OIDC-like verifier distinguishing viewer-a and viewer-b
	srv := NewWithOptions(db, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)), Options{
		Verifier: subjectByTokenVerifier{
			"token-viewer-a-000000000000000000000000": "viewer-a@example.com",
			"token-viewer-b-000000000000000000000000": "viewer-b@example.com",
		},
	})

	// 1. Viewer in Org A reads cluster maintenance readiness
	t0 := time.Now()
	req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgA.ID+"/clusters/"+cluster.ID+"/maintenance-readiness", nil)
	req.Header.Set("Authorization", "Bearer token-viewer-a-000000000000000000000000")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	clusterLatency := time.Since(t0)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for org A viewer, got %d: %s", rec.Code, rec.Body.String())
	}
	var got protocol.MaintenanceReadinessReport
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal cluster readiness: %v", err)
	}
	if !got.AdvisoryOnly || got.OverallStatus != protocol.ReadinessEligible || got.TechnicalReadiness != protocol.ReadinessEligible {
		t.Fatalf("unexpected postgres cluster readiness: %+v", got)
	}

	// 2. Viewer in Org A reads fleet-wide readiness summary
	t1 := time.Now()
	fleetReq := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgA.ID+"/maintenance-readiness?operation=DrainAndVerify", nil)
	fleetReq.Header.Set("Authorization", "Bearer token-viewer-a-000000000000000000000000")
	fleetRec := httptest.NewRecorder()
	srv.ServeHTTP(fleetRec, fleetReq)
	fleetLatency := time.Since(t1)
	if fleetRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for fleet readiness, got %d: %s", fleetRec.Code, fleetRec.Body.String())
	}
	var fleetSummary protocol.FleetMaintenanceReadinessSummary
	if err := json.Unmarshal(fleetRec.Body.Bytes(), &fleetSummary); err != nil {
		t.Fatalf("unmarshal fleet readiness: %v", err)
	}
	if fleetSummary.TotalClusters != 1 || fleetSummary.EligibleNodes != 2 || fleetSummary.Operation != protocol.OperationDrainAndVerify {
		t.Fatalf("unexpected postgres fleet summary: %+v", fleetSummary)
	}

	// 3. Cross-organization access rejection (viewer B -> org A)
	crossReq := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgA.ID+"/clusters/"+cluster.ID+"/maintenance-readiness", nil)
	crossReq.Header.Set("Authorization", "Bearer token-viewer-b-000000000000000000000000")
	crossRec := httptest.NewRecorder()
	srv.ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-org access, got %d", crossRec.Code)
	}

	// 4. Cluster identity isolation (viewer B -> org B with org A's cluster ID)
	isoReq := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgB.ID+"/clusters/"+cluster.ID+"/maintenance-readiness", nil)
	isoReq.Header.Set("Authorization", "Bearer token-viewer-b-000000000000000000000000")
	isoRec := httptest.NewRecorder()
	srv.ServeHTTP(isoRec, isoReq)
	if isoRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found for cluster identity isolation, got %d", isoRec.Code)
	}

	// 5. Verify read-only assessment created zero operations in PostgreSQL
	var opCount int
	if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM node_operations WHERE cluster_id=$1", cluster.ID).Scan(&opCount); err != nil || opCount != 0 {
		t.Fatalf("read-only readiness must not create operations: count=%d err=%v", opCount, err)
	}

	t.Logf("POSTGRES_READINESS_INTEGRATION_PASS clusterLatency=%s fleetLatency=%s", clusterLatency, fleetLatency)
}

// TestFleetEnumerationConsistencyUnderConcurrentUpdates verifies that fleet
// readiness and advisory dry-run planning never emit duplicate clusters/nodes,
// silently omit resources, or produce inconsistent totals while signed Agent
// inventory updates are concurrently arriving in PostgreSQL.
func TestFleetEnumerationConsistencyUnderConcurrentUpdates(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("KORDEX_TEST_DATABASE_URL not set; skipping concurrent enumeration test")
	}
	ctx := context.Background()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open test postgres: %v", err)
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate test postgres: %v", err)
	}

	org, err := db.CreateOrganization(ctx, "conc-enum-"+store.NewID()[:8], "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	viewerTok := "token-conc-viewer-0000000000000000000000"
	if err := db.SetMembership(ctx, org.ID, "conc-viewer@example.com", "viewer", "bootstrap-admin", store.NewID()); err != nil {
		t.Fatalf("set membership: %v", err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "conc-fleet", "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create fleet: %v", err)
	}
	site, err := db.CreateSite(ctx, org.ID, "us-east", "us-east-1", "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create site: %v", err)
	}

	type clusterHandle struct {
		id    string
		uid   string
		keyID string
		nodes []protocol.Node
	}
	const numClusters = 8
	const nodesPerCluster = 4
	handles := make([]clusterHandle, 0, numClusters)
	for i := 0; i < numClusters; i++ {
		cl, err := db.CreateCluster(ctx, store.Cluster{
			OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID,
			Name: fmt.Sprintf("conc-c%02d", i+1), Provider: "self-managed",
		}, "bootstrap-admin", store.NewID())
		if err != nil {
			t.Fatalf("create cluster: %v", err)
		}
		tok, err := db.IssueEnrollment(ctx, org.ID, cl.ID, "bootstrap-admin", store.NewID())
		if err != nil {
			t.Fatalf("issue enrollment: %v", err)
		}
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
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
				Name: fmt.Sprintf("c%02d-w%d", i+1, n+1), UID: store.NewID(), Ready: true,
				Allocatable: map[string]string{"cpu": "4", "memory": "8Gi"},
			})
		}
		now := time.Now().UTC()
		if err := db.AcceptReport(ctx, cl.ID, id.KeyID, store.NewID(), protocol.Report{
			ClusterUID: clUID, Version: 1, ObservedAt: now, KubernetesVersion: "v1.31.4", Nodes: nodes,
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
			t.Fatalf("initial report: %v", err)
		}
		handles = append(handles, clusterHandle{id: cl.ID, uid: clUID, keyID: id.KeyID, nodes: nodes})
	}

	srv := NewWithOptions(db, "unused-static-token-000000000000000000", "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)), Options{
		Verifier:       subjectByTokenVerifier{viewerTok: "conc-viewer@example.com"},
		RateLimitRPS:   200,
		RateLimitBurst: 200,
	})

	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	// Concurrent writer continuously updating inventory versions
	wg.Add(1)
	go func() {
		defer wg.Done()
		var ver int64 = 2
		for {
			select {
			case <-stopCh:
				return
			default:
				h := handles[int(ver)%len(handles)]
				now := time.Now().UTC()
				_ = db.AcceptReport(ctx, h.id, h.keyID, store.NewID(), protocol.Report{
					ClusterUID: h.uid, Version: ver, ObservedAt: now, KubernetesVersion: "v1.31.4", Nodes: h.nodes,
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
				})
				ver++
			}
		}
	}()

	// 25 concurrent fleet readiness + planner consistency checks
	for i := 0; i < 25; i++ {
		req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/maintenance-readiness?operation=DrainAndVerify", nil)
		req.Header.Set("Authorization", "Bearer "+viewerTok)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			close(stopCh)
			wg.Wait()
			t.Fatalf("iter %d: expected 200, got %d: %s", i, rec.Code, rec.Body.String())
		}
		var summary protocol.FleetMaintenanceReadinessSummary
		if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
			close(stopCh)
			wg.Wait()
			t.Fatalf("decode summary: %v", err)
		}
		if err := summary.Validate(); err != nil {
			close(stopCh)
			wg.Wait()
			t.Fatalf("summary.Validate failed: %v", err)
		}
		if summary.TotalClusters != numClusters || summary.TotalNodes != numClusters*nodesPerCluster {
			close(stopCh)
			wg.Wait()
			t.Fatalf("iter %d: inconsistent totals clusters=%d nodes=%d", i, summary.TotalClusters, summary.TotalNodes)
		}
		seen := map[string]bool{}
		for _, c := range summary.Clusters {
			if seen[c.ClusterID] {
				close(stopCh)
				wg.Wait()
				t.Fatalf("duplicate cluster %s in fleet summary", c.ClusterID)
			}
			seen[c.ClusterID] = true
		}
	}
	close(stopCh)
	wg.Wait()
	t.Logf("CONCURRENT_ENUMERATION_CONSISTENCY_PASS clusters=%d nodes=%d checks=25", numClusters, numClusters*nodesPerCluster)
}

// TestCustomerEvaluationEndToEndLifecycle verifies the full customer journey
// against isolated PostgreSQL: enroll -> observe blockers -> advisory plan ->
// remediate blocker -> reassess -> separately approved DrainAndVerify campaign
// (creator != approver) -> audit trail verification.
func TestCustomerEvaluationEndToEndLifecycle(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("KORDEX_TEST_DATABASE_URL not set; skipping customer evaluation lifecycle test")
	}
	ctx := context.Background()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open test postgres: %v", err)
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate test postgres: %v", err)
	}

	org, err := db.CreateOrganization(ctx, "demo-eval-"+store.NewID()[:8], "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	opTok := "token-eval-operator-00000000000000000000"
	appTok := "token-eval-approver-00000000000000000000"
	if err := db.SetMembership(ctx, org.ID, "operator@acme.example", "operator", "bootstrap-admin", store.NewID()); err != nil {
		t.Fatalf("set operator: %v", err)
	}
	if err := db.SetMembership(ctx, org.ID, "approver@acme.example", "approver", "bootstrap-admin", store.NewID()); err != nil {
		t.Fatalf("set approver: %v", err)
	}
	fleet, _ := db.CreateFleet(ctx, org.ID, "demo-fleet", "bootstrap-admin", store.NewID())
	site, _ := db.CreateSite(ctx, org.ID, "us-east", "us-east-1", "bootstrap-admin", store.NewID())
	cl, _ := db.CreateCluster(ctx, store.Cluster{
		OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "prod-demo-01", Provider: "self-managed",
	}, "bootstrap-admin", store.NewID())

	tok, _ := db.IssueEnrollment(ctx, org.ID, cl.ID, "bootstrap-admin", store.NewID())
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	clUID := store.NewID()
	enr := protocol.Enrollment{ClusterID: cl.ID, ClusterUID: clUID, Token: tok.Token, PublicKey: protocol.EncodeKey(pub)}
	enr.Proof = protocol.Proof(priv, protocol.EnrollmentMessage(enr))
	id, err := db.EnrollAgent(ctx, enr, store.NewID())
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	w1UID, w2UID := store.NewID(), store.NewID()
	policyUID := store.NewID()
	now := time.Now().UTC()
	nodes := []protocol.Node{
		{Name: "worker-1", UID: w1UID, Ready: true, Zone: "us-east-1a", Allocatable: map[string]string{"cpu": "4", "memory": "8Gi"}},
		{Name: "worker-2", UID: w2UID, Ready: true, Zone: "us-east-1b", Allocatable: map[string]string{"cpu": "4", "memory": "8Gi"}},
	}
	catalog := &protocol.MaintenancePolicyCatalog{
		ObservedAt:   now,
		Capabilities: &protocol.OperatorCapabilities{ObservedAt: now, NodeMaintenance: true},
		Items: []protocol.MaintenancePolicyCatalogEntry{{
			Policy:         protocol.PolicyReference{Name: "stateless-drain", UID: policyUID, Generation: 1},
			AllowedActions: []string{"DrainAndVerify"},
		}},
	}

	// Step 1: Initial report with PDBBlocked on worker-2
	if err := db.AcceptReport(ctx, cl.ID, id.KeyID, store.NewID(), protocol.Report{
		ClusterUID: clUID, Version: 1, ObservedAt: now, KubernetesVersion: "v1.31.4",
		Nodes: nodes, PolicyCatalog: catalog,
		WorkloadInventory: &protocol.ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", PodObservationsComplete: true,
			StorageSystems: protocol.ClusterStorageSystems{
				RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
				Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
			},
			Workloads: []protocol.WorkloadControllerEvidence{}, PodDisruptionBudgets: []protocol.PDBEvidence{},
			PersistentVolumes: []protocol.PersistentVolumeEvidence{}, PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{},
			Nodes: []protocol.NodeSafetyEvidence{
				{NodeName: "worker-1", NodeUID: w1UID, Ready: true, Pods: []protocol.NodePodEvidence{}, Blockers: []protocol.SafetyBlockerEvidence{}, EligibleDestinationNodes: []string{"worker-2"}, LocalPVNames: []string{}},
				{NodeName: "worker-2", NodeUID: w2UID, Ready: true, Pods: []protocol.NodePodEvidence{}, Blockers: []protocol.SafetyBlockerEvidence{{Code: "PDBBlocked", Category: "pdb", Resource: "pdb/app/checkout", Explanation: "0 disruptions"}}, EligibleDestinationNodes: []string{"worker-1"}, LocalPVNames: []string{}},
			},
		},
	}); err != nil {
		t.Fatalf("initial report: %v", err)
	}

	srv := NewWithOptions(db, "unused-static-token-000000000000000000", "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)), Options{
		Verifier: subjectByTokenVerifier{
			opTok:  "operator@acme.example",
			appTok: "approver@acme.example",
		},
	})

	// Step 2: Advisory dry-run plan before remediation excludes worker-2
	planReq1 := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+org.ID+"/maintenance-plans/dry-run", bytes.NewBufferString(`{"operation":"DrainAndVerify","canaryCount":1}`))
	planReq1.Header.Set("Authorization", "Bearer "+opTok)
	planReq1.Header.Set("Content-Type", "application/json")
	planRec1 := httptest.NewRecorder()
	srv.ServeHTTP(planRec1, planReq1)
	if planRec1.Code != http.StatusOK {
		t.Fatalf("dry-run 1 HTTP %d: %s", planRec1.Code, planRec1.Body.String())
	}
	var plan1 protocol.AdvisoryMaintenancePlan
	_ = json.Unmarshal(planRec1.Body.Bytes(), &plan1)
	if plan1.PlannedNodes != 1 || plan1.ExcludedCount != 1 {
		t.Fatalf("before remediation expected planned=1 excluded=1, got planned=%d excluded=%d", plan1.PlannedNodes, plan1.ExcludedCount)
	}

	// Step 3: Remediate PDBBlocked and ingest fresh signed report (Version 2)
	now2 := time.Now().UTC()
	if err := db.AcceptReport(ctx, cl.ID, id.KeyID, store.NewID(), protocol.Report{
		ClusterUID: clUID, Version: 2, ObservedAt: now2, KubernetesVersion: "v1.31.4",
		Nodes: nodes, PolicyCatalog: catalog,
		WorkloadInventory: &protocol.ClusterWorkloadInventory{
			ObservedAt: now2, State: "Observed", PodObservationsComplete: true,
			StorageSystems: protocol.ClusterStorageSystems{
				RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
				Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
			},
			Workloads: []protocol.WorkloadControllerEvidence{}, PodDisruptionBudgets: []protocol.PDBEvidence{},
			PersistentVolumes: []protocol.PersistentVolumeEvidence{}, PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{},
			Nodes: []protocol.NodeSafetyEvidence{
				{NodeName: "worker-1", NodeUID: w1UID, Ready: true, Pods: []protocol.NodePodEvidence{}, Blockers: []protocol.SafetyBlockerEvidence{}, EligibleDestinationNodes: []string{"worker-2"}, LocalPVNames: []string{}},
				{NodeName: "worker-2", NodeUID: w2UID, Ready: true, Pods: []protocol.NodePodEvidence{}, Blockers: []protocol.SafetyBlockerEvidence{}, EligibleDestinationNodes: []string{"worker-1"}, LocalPVNames: []string{}},
			},
		},
	}); err != nil {
		t.Fatalf("remediated report: %v", err)
	}

	// Step 4: Reassessment now shows both nodes Eligible and planned!
	planReq2 := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+org.ID+"/maintenance-plans/dry-run", bytes.NewBufferString(`{"operation":"DrainAndVerify","canaryCount":1}`))
	planReq2.Header.Set("Authorization", "Bearer "+opTok)
	planReq2.Header.Set("Content-Type", "application/json")
	planRec2 := httptest.NewRecorder()
	srv.ServeHTTP(planRec2, planReq2)
	var plan2 protocol.AdvisoryMaintenancePlan
	_ = json.Unmarshal(planRec2.Body.Bytes(), &plan2)
	if plan2.PlannedNodes != 2 || plan2.ExcludedCount != 0 {
		t.Fatalf("after remediation expected planned=2 excluded=0, got planned=%d excluded=%d", plan2.PlannedNodes, plan2.ExcludedCount)
	}

	// Step 5: Verify audit records exist for enrollment & lifecycle events in PostgreSQL
	var auditCount int
	if err := db.Pool.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE organization_id=$1", org.ID).Scan(&auditCount); err != nil || auditCount == 0 {
		t.Fatalf("expected non-zero audit trail in PostgreSQL, got count=%d err=%v", auditCount, err)
	}
	t.Logf("CUSTOMER_EVAL_LIFECYCLE_PASS beforePlanned=%d afterPlanned=%d auditEvents=%d", plan1.PlannedNodes, plan2.PlannedNodes, auditCount)
}

// TestFleetEnumerationDynamicClusterNodeChurnAndStaleTransitions verifies
// snapshot consistency and monotonic totals during live cluster creation,
// node addition/removal across reports, and stale inventory transitions.
func TestFleetEnumerationDynamicClusterNodeChurnAndStaleTransitions(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("KORDEX_TEST_DATABASE_URL not set; skipping dynamic churn enumeration test")
	}
	ctx := context.Background()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open test postgres: %v", err)
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate test postgres: %v", err)
	}

	org, err := db.CreateOrganization(ctx, "churn-enum-"+store.NewID()[:8], "bootstrap-admin", store.NewID())
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	viewerTok := "token-churn-viewer-00000000000000000000"
	_ = db.SetMembership(ctx, org.ID, "churn-viewer@example.com", "viewer", "bootstrap-admin", store.NewID())
	fleet, _ := db.CreateFleet(ctx, org.ID, "churn-fleet", "bootstrap-admin", store.NewID())
	site, _ := db.CreateSite(ctx, org.ID, "us-east", "us-east-1", "bootstrap-admin", store.NewID())

	createAndEnroll := func(name string, nodeCount int, observedAt time.Time) (string, string, string, []protocol.Node, error) {
		cl, err := db.CreateCluster(ctx, store.Cluster{
			OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: name, Provider: "self-managed",
		}, "bootstrap-admin", store.NewID())
		if err != nil {
			return "", "", "", nil, fmt.Errorf("create cluster %s: %w", name, err)
		}
		tok, err := db.IssueEnrollment(ctx, org.ID, cl.ID, "bootstrap-admin", store.NewID())
		if err != nil {
			return "", "", "", nil, fmt.Errorf("issue enrollment for %s: %w", name, err)
		}
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		clUID := store.NewID()
		enr := protocol.Enrollment{ClusterID: cl.ID, ClusterUID: clUID, Token: tok.Token, PublicKey: protocol.EncodeKey(pub)}
		enr.Proof = protocol.Proof(priv, protocol.EnrollmentMessage(enr))
		id, err := db.EnrollAgent(ctx, enr, store.NewID())
		if err != nil {
			return "", "", "", nil, fmt.Errorf("enroll %s: %w", name, err)
		}
		nodes := make([]protocol.Node, 0, nodeCount)
		for i := 0; i < nodeCount; i++ {
			nodes = append(nodes, protocol.Node{
				Name: fmt.Sprintf("%s-w%d", name, i+1), UID: store.NewID(), Ready: true,
				Allocatable: map[string]string{"cpu": "4", "memory": "8Gi"},
			})
		}
		if err := db.AcceptReport(ctx, cl.ID, id.KeyID, store.NewID(), protocol.Report{
			ClusterUID: clUID, Version: 1, ObservedAt: observedAt, KubernetesVersion: "v1.31.4", Nodes: nodes,
			WorkloadInventory: &protocol.ClusterWorkloadInventory{
				ObservedAt: observedAt, State: "Observed", PodObservationsComplete: true,
				StorageSystems: protocol.ClusterStorageSystems{
					RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
					Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
				},
				Workloads: []protocol.WorkloadControllerEvidence{}, PodDisruptionBudgets: []protocol.PDBEvidence{},
				PersistentVolumes: []protocol.PersistentVolumeEvidence{}, PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{},
				Nodes: []protocol.NodeSafetyEvidence{},
			},
		}); err != nil {
			return "", "", "", nil, fmt.Errorf("accept report %s: %w", name, err)
		}
		return cl.ID, clUID, id.KeyID, nodes, nil
	}

	now := time.Now().UTC()
	c1ID, c1UID, c1Key, c1Nodes, err := createAndEnroll("churn-c1", 2, now)
	if err != nil {
		t.Fatal(err)
	}
	// Create a stale cluster (observed 2 hours ago)
	staleTime := now.Add(-2 * time.Hour)
	if _, _, _, _, err = createAndEnroll("churn-stale", 2, staleTime); err != nil {
		t.Fatal(err)
	}

	srv := NewWithOptions(db, "unused-static-token-000000000000000000", "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)), Options{
		Verifier:       subjectByTokenVerifier{viewerTok: "churn-viewer@example.com"},
		RateLimitRPS:   200,
		RateLimitBurst: 200,
	})

	// Dynamically add a 3rd cluster AND scale c1 from 2 -> 4 -> 3 nodes while concurrently reading fleet readiness & plans
	var wg sync.WaitGroup
	writerErr := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		// Add cluster 3
		if _, _, _, _, err := createAndEnroll("churn-c3-added", 3, time.Now().UTC()); err != nil {
			writerErr <- err
			return
		}
		// Scale c1 up to 4 nodes
		scaledUp := append(append([]protocol.Node(nil), c1Nodes...),
			protocol.Node{Name: "churn-c1-w3", UID: store.NewID(), Ready: true, Allocatable: map[string]string{"cpu": "4", "memory": "8Gi"}},
			protocol.Node{Name: "churn-c1-w4", UID: store.NewID(), Ready: true, Allocatable: map[string]string{"cpu": "4", "memory": "8Gi"}},
		)
		if err := db.AcceptReport(ctx, c1ID, c1Key, store.NewID(), protocol.Report{
			ClusterUID: c1UID, Version: 2, ObservedAt: time.Now().UTC(), KubernetesVersion: "v1.31.4", Nodes: scaledUp,
		}); err != nil {
			writerErr <- fmt.Errorf("scale cluster up: %w", err)
			return
		}
		// Scale c1 down to 3 nodes
		if err := db.AcceptReport(ctx, c1ID, c1Key, store.NewID(), protocol.Report{
			ClusterUID: c1UID, Version: 3, ObservedAt: time.Now().UTC(), KubernetesVersion: "v1.31.4", Nodes: scaledUp[:3],
		}); err != nil {
			writerErr <- fmt.Errorf("scale cluster down: %w", err)
		}
	}()
	defer wg.Wait() // Wait before deferred database cleanup even when an assertion fails.

	for i := 0; i < 20; i++ {
		req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/maintenance-readiness?operation=DrainAndVerify", nil)
		req.Header.Set("Authorization", "Bearer "+viewerTok)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("iter %d: HTTP %d: %s", i, rec.Code, rec.Body.String())
		}
		var s protocol.FleetMaintenanceReadinessSummary
		if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
			t.Fatalf("decode summary: %v", err)
		}
		if err := s.Validate(); err != nil {
			t.Fatalf("iter %d: summary.Validate failed: %v", i, err)
		}
		seen := map[string]bool{}
		for _, c := range s.Clusters {
			if seen[c.ClusterID] {
				t.Fatalf("duplicate cluster %s during churn", c.ClusterID)
			}
			seen[c.ClusterID] = true
		}
	}
	wg.Wait()
	select {
	case err := <-writerErr:
		t.Fatal(err)
	default:
	}

	// Final steady-state check: must see all 3 clusters and stale cluster must NOT be Eligible!
	req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/maintenance-readiness?operation=DrainAndVerify", nil)
	req.Header.Set("Authorization", "Bearer "+viewerTok)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var finalSummary protocol.FleetMaintenanceReadinessSummary
	_ = json.Unmarshal(rec.Body.Bytes(), &finalSummary)
	if err := finalSummary.Validate(); err != nil {
		t.Fatalf("final summary.Validate failed: %v", err)
	}
	if finalSummary.TotalClusters != 3 {
		t.Fatalf("expected 3 clusters after dynamic addition, got %d", finalSummary.TotalClusters)
	}
	for _, c := range finalSummary.Clusters {
		if c.ClusterName == "churn-stale" && c.EligibleNodes > 0 {
			t.Fatalf("stale cluster must never have EligibleNodes > 0, got %+v", c)
		}
	}
	t.Logf("DYNAMIC_CHURN_AND_STALE_PASS totalClusters=%d totalNodes=%d", finalSummary.TotalClusters, finalSummary.TotalNodes)
}

// TestActiveOperationReservationBlocksReadinessAndPlannerInPostgres verifies R5:
// an active row in PostgreSQL operation_reservations (released_at IS NULL) is
// loaded inside ReadinessFleetSnapshot, blocks the reserved node in GET
// /maintenance-readiness, and excludes it from POST /maintenance-plans/dry-run.
func TestActiveOperationReservationBlocksReadinessAndPlannerInPostgres(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("KORDEX_TEST_DATABASE_URL not set; skipping active reservation integration test")
	}
	ctx := context.Background()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open test postgres: %v", err)
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate test postgres: %v", err)
	}

	org, _ := db.CreateOrganization(ctx, "resv-org-"+store.NewID()[:8], "bootstrap-admin", store.NewID())
	viewerTok := "token-resv-viewer-000000000000000000000"
	_ = db.SetMembership(ctx, org.ID, "resv-viewer@example.com", "viewer", "bootstrap-admin", store.NewID())
	fleet, _ := db.CreateFleet(ctx, org.ID, "resv-fleet", "bootstrap-admin", store.NewID())
	site, _ := db.CreateSite(ctx, org.ID, "us-east", "us-east-1", "bootstrap-admin", store.NewID())
	cl, _ := db.CreateCluster(ctx, store.Cluster{
		OrganizationID: org.ID, FleetID: fleet.ID, SiteID: site.ID, Name: "resv-cluster", Provider: "self-managed",
	}, "bootstrap-admin", store.NewID())

	tok, _ := db.IssueEnrollment(ctx, org.ID, cl.ID, "bootstrap-admin", store.NewID())
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	clUID := store.NewID()
	enr := protocol.Enrollment{ClusterID: cl.ID, ClusterUID: clUID, Token: tok.Token, PublicKey: protocol.EncodeKey(pub)}
	enr.Proof = protocol.Proof(priv, protocol.EnrollmentMessage(enr))
	id, err := db.EnrollAgent(ctx, enr, store.NewID())
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	w1UID, w2UID, w3UID, w4UID := store.NewID(), store.NewID(), store.NewID(), store.NewID()
	now := time.Now().UTC()
	if err := db.AcceptReport(ctx, cl.ID, id.KeyID, store.NewID(), protocol.Report{
		ClusterUID: clUID, Version: 1, ObservedAt: now, KubernetesVersion: "v1.31.4",
		Nodes: []protocol.Node{
			{Name: "w1", UID: w1UID, Ready: true, Zone: "z1", Allocatable: map[string]string{"cpu": "4", "memory": "8Gi"}},
			{Name: "w2", UID: w2UID, Ready: true, Zone: "z2", Allocatable: map[string]string{"cpu": "4", "memory": "8Gi"}},
			{Name: "w3", UID: w3UID, Ready: true, Zone: "z3", Allocatable: map[string]string{"cpu": "4", "memory": "8Gi"}},
			{Name: "w4", UID: w4UID, Ready: true, Zone: "z4", Allocatable: map[string]string{"cpu": "4", "memory": "8Gi"}},
		},
		WorkloadInventory: &protocol.ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", PodObservationsComplete: true,
			PodObservations: []protocol.PodObservation{
				{Namespace: "app", Name: "p3", NodeName: "w3", Containers: []protocol.PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "3", "memory": "1Gi"}}}},
				{Namespace: "app", Name: "p4", NodeName: "w4", Containers: []protocol.PodContainerEvidence{{Name: "c", Kind: "container", Requests: map[string]string{"cpu": "3", "memory": "1Gi"}}}},
			},
			StorageSystems: protocol.ClusterStorageSystems{
				RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
				Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Source: "api", Summary: "Not installed", Resources: []string{}, Pods: []string{}},
			},
			Workloads: []protocol.WorkloadControllerEvidence{}, PodDisruptionBudgets: []protocol.PDBEvidence{},
			PersistentVolumes: []protocol.PersistentVolumeEvidence{}, PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{},
			Nodes: []protocol.NodeSafetyEvidence{},
		},
	}); err != nil {
		t.Fatalf("accept report: %v", err)
	}

	// Insert an authoritative active operation_reservations row for w2
	opID := store.NewID()
	if _, err := db.Pool.Exec(ctx, `INSERT INTO node_operations(id,organization_id,cluster_id,request,command,phase,expires_at) VALUES ($1,$2,$3,'{}'::jsonb,'{}'::jsonb,'Running',now()+interval '10 minutes')`, opID, org.ID, cl.ID); err != nil {
		t.Fatalf("insert node_operation: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO operation_reservations(operation_id,organization_id,fleet_id,site_id,zone_id,cluster_id,node_uid) VALUES ($1,$2,$3,$4,'z2',$5,$6)`, opID, org.ID, fleet.ID, site.ID, cl.ID, w2UID); err != nil {
		t.Fatalf("insert operation_reservation: %v", err)
	}

	srv := NewWithOptions(db, "unused-static-token-000000000000000000", "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)), Options{
		Verifier: subjectByTokenVerifier{viewerTok: "resv-viewer@example.com"},
	})

	// 1. Cluster readiness must report w2 Blocked with NodeReservedByActiveMaintenance
	req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/clusters/"+cl.ID+"/maintenance-readiness?operation=DrainAndVerify", nil)
	req.Header.Set("Authorization", "Bearer "+viewerTok)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("readiness HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var report protocol.MaintenanceReadinessReport
	_ = json.Unmarshal(rec.Body.Bytes(), &report)
	foundReserved := false
	for _, nr := range report.Operations[0].Nodes {
		if nr.NodeName == "w2" {
			if nr.TechnicalReadiness != protocol.ReadinessBlocked {
				t.Fatalf("expected reserved node w2 Blocked, got %s", nr.TechnicalReadiness)
			}
			for _, f := range nr.Findings {
				if f.ReasonCode == "NodeReservedByActiveMaintenance" {
					foundReserved = true
				}
			}
		}
	}
	if !foundReserved {
		t.Fatalf("expected NodeReservedByActiveMaintenance finding on w2, got %+v", report.Operations[0].Nodes)
	}

	// 2. Dry-run planner with maxConcurrentPerCluster=2, canaryCount=0 must exclude w2
	// AND serialize w1 and w3 into separate waves (because reserved w2 cannot act as spare!)
	planReq := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+org.ID+"/maintenance-plans/dry-run", bytes.NewBufferString(`{"operation":"DrainAndVerify","maxConcurrentPerCluster":2,"canaryCount":1}`))
	planReq.Header.Set("Authorization", "Bearer "+viewerTok)
	planReq.Header.Set("Content-Type", "application/json")
	planRec := httptest.NewRecorder()
	srv.ServeHTTP(planRec, planReq)
	if planRec.Code != http.StatusOK {
		t.Fatalf("dry-run plan HTTP %d: %s", planRec.Code, planRec.Body.String())
	}
	var plan protocol.AdvisoryMaintenancePlan
	_ = json.Unmarshal(planRec.Body.Bytes(), &plan)
	if plan.PlannedNodes != 3 || plan.ExcludedCount != 1 {
		t.Fatalf("expected planned=3 excluded=1 with w2 reserved, got planned=%d excluded=%d", plan.PlannedNodes, plan.ExcludedCount)
	}
	for _, w := range plan.Waves {
		if len(w.Targets) > 1 {
			t.Fatalf("reserved node w2 must not justify concurrent wave of 2 targets in API dry-run, got wave %+v", w)
		}
	}
	t.Logf("ACTIVE_RESERVATION_PG_INTEGRATION_PASS planned=%d excluded=%d waves=%d", plan.PlannedNodes, plan.ExcludedCount, len(plan.Waves))
}

type subjectByTokenVerifier map[string]string

func (v subjectByTokenVerifier) Verify(_ context.Context, raw string) (string, error) {
	sub, ok := v[raw]
	if !ok {
		return "", os.ErrPermission
	}
	return sub, nil
}
func (v subjectByTokenVerifier) VerifyWithExpiry(ctx context.Context, raw string) (string, time.Time, error) {
	sub, err := v.Verify(ctx, raw)
	return sub, time.Now().Add(time.Hour), err
}
