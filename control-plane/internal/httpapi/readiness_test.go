package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

type readinessStubRepo struct {
	*fakeRepo
	clusters []store.Cluster
	nodes    []protocol.Node
	catalog  store.PolicyCatalogSnapshot
	workload store.WorkloadInventorySnapshot
	role     string
}

func (r *readinessStubRepo) CreateFleet(context.Context, string, string, string, string) (store.Fleet, error) {
	return store.Fleet{}, nil
}
func (r *readinessStubRepo) ListFleets(context.Context, string, int, int) ([]store.Fleet, error) {
	return nil, nil
}
func (r *readinessStubRepo) CreateCluster(context.Context, store.Cluster, string, string) (store.Cluster, error) {
	return store.Cluster{}, nil
}
func (r *readinessStubRepo) ListClusters(_ context.Context, _ string, limit, offset int) ([]store.Cluster, error) {
	if offset >= len(r.clusters) {
		return nil, nil
	}
	end := offset + limit
	if end > len(r.clusters) {
		end = len(r.clusters)
	}
	return r.clusters[offset:end], nil
}
func (r *readinessStubRepo) IssueEnrollment(context.Context, string, string, string, string) (store.EnrollmentToken, error) {
	return store.EnrollmentToken{}, nil
}
func (r *readinessStubRepo) EnrollAgent(context.Context, protocol.Enrollment, string) (protocol.Identity, error) {
	return protocol.Identity{}, nil
}
func (r *readinessStubRepo) AgentIdentity(context.Context, string) (store.AgentKey, error) {
	return store.AgentKey{}, nil
}
func (r *readinessStubRepo) CheckAgent(context.Context, string, string, string) (protocol.Identity, error) {
	return protocol.Identity{}, nil
}
func (r *readinessStubRepo) AcceptReport(context.Context, string, string, string, protocol.Report) error {
	return nil
}
func (r *readinessStubRepo) RotateAgent(context.Context, string, string, string, string, protocol.Rotation, string) (protocol.Identity, error) {
	return protocol.Identity{}, nil
}
func (r *readinessStubRepo) RevokeAgent(context.Context, string, string, string, string) error {
	return nil
}
func (r *readinessStubRepo) ListNodes(_ context.Context, _ string, _ string, limit, offset int) ([]protocol.Node, error) {
	if offset >= len(r.nodes) {
		return nil, nil
	}
	end := offset + limit
	if end > len(r.nodes) {
		end = len(r.nodes)
	}
	return r.nodes[offset:end], nil
}
func (r *readinessStubRepo) MaintenancePolicyCatalog(context.Context, string, string) (store.PolicyCatalogSnapshot, error) {
	return r.catalog, nil
}
func (r *readinessStubRepo) Membership(context.Context, string, string) (string, error) {
	return r.role, nil
}
func (r *readinessStubRepo) SetMembership(context.Context, string, string, string, string, string) error {
	return nil
}
func (r *readinessStubRepo) OrganizationsForSubject(context.Context, string, int, int) ([]store.Organization, error) {
	return nil, nil
}
func (r *readinessStubRepo) ClusterWorkloadInventory(context.Context, string, string) (store.WorkloadInventorySnapshot, error) {
	return r.workload, nil
}

func TestMaintenanceReadinessEndpointReturnsActionableAssessmentAndRejectsBadQuery(t *testing.T) {
	now := time.Now().UTC()
	orgID := "11111111-1111-4111-8111-111111111111"
	clusterID := "22222222-2222-4222-8222-222222222222"
	repo := &readinessStubRepo{
		fakeRepo: &fakeRepo{},
		clusters: []store.Cluster{{
			ID:                         clusterID,
			OrganizationID:             orgID,
			Name:                       "eu-west-prod",
			Connected:                  true,
			RegistrationLifecycleState: "Active",
			ObservedAt:                 &now,
			LastHeartbeatAt:            &now,
		}},
		nodes: []protocol.Node{
			{Name: "worker-1", UID: "uid-w1", Ready: true},
			{Name: "worker-2", UID: "uid-w2", Ready: true},
		},
		catalog: store.PolicyCatalogSnapshot{
			ObservedAt: &now,
			Fresh:      true,
			Items: []protocol.MaintenancePolicyCatalogEntry{{
				Policy:         protocol.PolicyReference{Name: "stateless", UID: "33333333-3333-4333-8333-333333333333", Generation: 1},
				AllowedActions: []string{"DrainAndVerify"},
			}},
		},
		workload: store.WorkloadInventorySnapshot{
			ObservedAt: &now,
			Fresh:      true,
			Inventory: &protocol.ClusterWorkloadInventory{
				ObservedAt: now,
				State:      "Observed",
				StorageSystems: protocol.ClusterStorageSystems{
					RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
					Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
				},
			},
		},
		role: "viewer",
	}

	srv := New(repo, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))
	// 1. Valid read-only request for DrainAndVerify
	req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgID+"/clusters/"+clusterID+"/maintenance-readiness?operation=DrainAndVerify", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	var report protocol.MaintenanceReadinessReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if !report.AdvisoryOnly || report.OverallStatus != protocol.ReadinessEligible || len(report.Operations) != 1 || report.Operations[0].EligibleNodes != 2 {
		t.Fatalf("unexpected readiness report: %+v", report)
	}

	// 2. Invalid operation filter returns 400
	badReq := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgID+"/clusters/"+clusterID+"/maintenance-readiness?operation=ArbitraryShell", nil)
	badReq.Header.Set("Authorization", "Bearer "+token)
	badRec := httptest.NewRecorder()
	srv.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request, got %d", badRec.Code)
	}

	// 3. Unknown cluster returns 404
	missingReq := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgID+"/clusters/99999999-9999-4999-8999-999999999999/maintenance-readiness", nil)
	missingReq.Header.Set("Authorization", "Bearer "+token)
	missingRec := httptest.NewRecorder()
	srv.ServeHTTP(missingRec, missingReq)
	if missingRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found, got %d", missingRec.Code)
	}
}

func TestMaintenanceReadinessPaginationBoundaries499_500_501AndLimit413(t *testing.T) {
	now := time.Now().UTC()
	orgID := "11111111-1111-4111-8111-111111111111"
	mkCluster := func(i int) store.Cluster {
		return store.Cluster{
			ID:                         fmt.Sprintf("22222222-2222-4222-8222-%012d", i+1),
			OrganizationID:             orgID,
			Name:                       fmt.Sprintf("cluster-%04d", i+1),
			Connected:                  true,
			RegistrationLifecycleState: "Active",
			AgentIdentityStatus:        "Active",
			ObservedAt:                 &now,
			LastHeartbeatAt:            &now,
		}
	}
	mkNode := func(i int) protocol.Node {
		return protocol.Node{Name: fmt.Sprintf("worker-%04d", i+1), UID: fmt.Sprintf("uid-%04d", i+1), Ready: true}
	}

	// 1. Fleet pagination boundaries: 499, 500, 501 clusters
	for _, count := range []int{499, 500, 501} {
		clusters := make([]store.Cluster, count)
		for i := range count {
			clusters[i] = mkCluster(i)
		}
		repo := &readinessStubRepo{
			fakeRepo: &fakeRepo{},
			clusters: clusters,
			nodes:    []protocol.Node{mkNode(0), mkNode(1)},
			role:     "viewer",
		}
		srv := New(repo, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))
		req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgID+"/maintenance-readiness?operation=DrainAndVerify", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("fleet count=%d: expected 200, got %d: %s", count, rec.Code, rec.Body.String())
		}
		var summary protocol.FleetMaintenanceReadinessSummary
		if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
			t.Fatalf("decode summary: %v", err)
		}
		if summary.TotalClusters != count || summary.TotalNodes != count*2 {
			t.Fatalf("fleet count=%d: got TotalClusters=%d TotalNodes=%d, want %d/%d", count, summary.TotalClusters, summary.TotalNodes, count, count*2)
		}
	}

	// 2. Cluster node pagination boundaries: 499, 500, 501 nodes
	for _, count := range []int{499, 500, 501} {
		nodes := make([]protocol.Node, count)
		for i := range count {
			nodes[i] = mkNode(i)
		}
		cluster := mkCluster(0)
		repo := &readinessStubRepo{
			fakeRepo: &fakeRepo{},
			clusters: []store.Cluster{cluster},
			nodes:    nodes,
			role:     "viewer",
		}
		srv := New(repo, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))
		req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgID+"/clusters/"+cluster.ID+"/maintenance-readiness?operation=DrainAndVerify", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("node count=%d: expected 200, got %d: %s", count, rec.Code, rec.Body.String())
		}
		var report protocol.MaintenanceReadinessReport
		if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
			t.Fatalf("decode report: %v", err)
		}
		if len(report.Operations[0].Nodes) != count {
			t.Fatalf("node count=%d: got len=%d", count, len(report.Operations[0].Nodes))
		}
	}

	// 3. Exceeding maxReadinessClusters (2001) returns HTTP 413
	tooManyClusters := make([]store.Cluster, maxReadinessClusters+1)
	for i := range tooManyClusters {
		tooManyClusters[i] = mkCluster(i)
	}
	repoOverFleet := &readinessStubRepo{fakeRepo: &fakeRepo{}, clusters: tooManyClusters, role: "viewer"}
	srvOverFleet := New(repoOverFleet, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))
	reqOverFleet := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgID+"/maintenance-readiness", nil)
	reqOverFleet.Header.Set("Authorization", "Bearer "+token)
	recOverFleet := httptest.NewRecorder()
	srvOverFleet.ServeHTTP(recOverFleet, reqOverFleet)
	if recOverFleet.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >%d clusters, got %d: %s", maxReadinessClusters, recOverFleet.Code, recOverFleet.Body.String())
	}

	// 4. Exceeding protocol.MaxNodes (5001) returns HTTP 413
	tooManyNodes := make([]protocol.Node, protocol.MaxNodes+1)
	for i := range tooManyNodes {
		tooManyNodes[i] = mkNode(i)
	}
	c0 := mkCluster(0)
	repoOverNodes := &readinessStubRepo{fakeRepo: &fakeRepo{}, clusters: []store.Cluster{c0}, nodes: tooManyNodes, role: "viewer"}
	srvOverNodes := New(repoOverNodes, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))
	reqOverNodes := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgID+"/clusters/"+c0.ID+"/maintenance-readiness", nil)
	reqOverNodes.Header.Set("Authorization", "Bearer "+token)
	recOverNodes := httptest.NewRecorder()
	srvOverNodes.ServeHTTP(recOverNodes, reqOverNodes)
	if recOverNodes.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >%d nodes, got %d: %s", protocol.MaxNodes, recOverNodes.Code, recOverNodes.Body.String())
	}
}

func TestMaintenanceReadinessPropagatesAgentCredentialExpiry(t *testing.T) {
	now := time.Now().UTC()
	expiredAt := now.Add(-1 * time.Hour)
	orgID := "11111111-1111-4111-8111-111111111111"
	clusterID := "22222222-2222-4222-8222-222222222222"
	repo := &readinessStubRepo{
		fakeRepo: &fakeRepo{},
		clusters: []store.Cluster{{
			ID:                         clusterID,
			OrganizationID:             orgID,
			Name:                       "expired-agent-cluster",
			Connected:                  true,
			RegistrationLifecycleState: "Active",
			AgentIdentityStatus:        "Expired",
			AgentIdentityExpiresAt:     &expiredAt,
			ObservedAt:                 &now,
			LastHeartbeatAt:            &now,
		}},
		nodes: []protocol.Node{
			{Name: "w1", UID: "u1", Ready: true},
			{Name: "w2", UID: "u2", Ready: true},
		},
		role: "viewer",
	}
	srv := New(repo, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))

	// Cluster readiness must report Blocked + AgentIdentityExpired
	req := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+orgID+"/clusters/"+clusterID+"/maintenance-readiness?operation=DrainAndVerify", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var report protocol.MaintenanceReadinessReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if report.OverallStatus != protocol.ReadinessBlocked {
		t.Fatalf("expected Blocked for expired agent identity, got %s", report.OverallStatus)
	}

	// Dry-run planner must exclude both nodes when agent identity is expired
	body := bytes.NewBufferString(`{"operation":"DrainAndVerify"}`)
	planReq := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+orgID+"/maintenance-plans/dry-run", body)
	planReq.Header.Set("Authorization", "Bearer "+token)
	planReq.Header.Set("Content-Type", "application/json")
	planRec := httptest.NewRecorder()
	srv.ServeHTTP(planRec, planReq)
	if planRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for dry-run plan, got %d: %s", planRec.Code, planRec.Body.String())
	}
	var plan protocol.AdvisoryMaintenancePlan
	if err := json.Unmarshal(planRec.Body.Bytes(), &plan); err != nil {
		t.Fatalf("decode plan: %v", err)
	}
	if plan.PlannedNodes != 0 || plan.ExcludedCount != 2 {
		t.Fatalf("expected 0 planned and 2 excluded for expired agent identity, got planned=%d excluded=%d", plan.PlannedNodes, plan.ExcludedCount)
	}
}
