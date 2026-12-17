package httpapi

import (
	"context"
	"encoding/json"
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
func (r *readinessStubRepo) ListClusters(context.Context, string, int, int) ([]store.Cluster, error) {
	return r.clusters, nil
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
func (r *readinessStubRepo) ListNodes(context.Context, string, string, int, int) ([]protocol.Node, error) {
	return r.nodes, nil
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
