package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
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
