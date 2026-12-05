package store_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/httpapi"
	"kordex.local/control-plane/internal/store"
)

const workloadReadToken = "workload-observation-integration-token"

type workloadObservationVerifier struct{}

func (workloadObservationVerifier) Verify(_ context.Context, token string) (string, error) {
	if token != workloadReadToken {
		return "", errors.New("invalid integration token")
	}
	return "workload-observer", nil
}

func TestSignedAgentPodObservationsPersistAndReadThroughAuthorizedAPI(t *testing.T) {
	dsn := os.Getenv("KORDEX_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("CI requires a disposable KORDEX_TEST_DATABASE_URL")
		}
		t.Skip("set KORDEX_TEST_DATABASE_URL to a disposable PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	requestID := store.NewID()
	org, err := db.CreateOrganization(ctx, "pod-observation-"+store.NewID(), "integration", requestID)
	if err != nil {
		t.Fatal(err)
	}
	site, err := db.CreateSite(ctx, org.ID, "site", "local", "integration", requestID)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := db.CreateFleet(ctx, org.ID, "fleet", "integration", requestID)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.CreateCluster(ctx, store.Cluster{OrganizationID: org.ID, SiteID: site.ID, FleetID: fleet.ID, Name: "workload-inventory", Provider: "self-managed"}, "integration", requestID)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := db.IssueEnrollment(ctx, org.ID, cluster.ID, "integration", store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enrollmentRequest := protocol.Enrollment{ClusterID: cluster.ID, ClusterUID: "kube-" + store.NewID(), Token: enrollment.Token, PublicKey: protocol.EncodeKey(public)}
	enrollmentRequest.Proof = protocol.Proof(private, protocol.EnrollmentMessage(enrollmentRequest))
	if _, err = db.EnrollAgent(ctx, enrollmentRequest, store.NewID()); err != nil {
		t.Fatal(err)
	}
	if err = db.SetMembership(ctx, org.ID, "workload-observer", "viewer", "integration", store.NewID()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	report := protocol.Report{
		ClusterUID: enrollmentRequest.ClusterUID, Version: 1, ObservedAt: now, KubernetesVersion: "v1.37.2", Nodes: []protocol.Node{},
		WorkloadInventory: &protocol.ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", ResourceVersions: map[string]string{"pods": "123"},
			Summary: protocol.WorkloadInventorySummary{Pods: 1, UnhealthyPods: 1}, PodObservationsComplete: true,
			PodObservations: []protocol.PodObservation{{
				UID: "pod-uid-123", Namespace: "apps", Name: "api-0", OwnerKind: "StatefulSet", OwnerName: "api", NodeName: "worker-1", Phase: "Running", Ready: false,
				Containers: []protocol.PodContainerEvidence{{Name: "api", Kind: "container", Image: "registry.example/api:v2", ImageID: "registry.example/api@sha256:abcd", State: "Waiting", WaitingReason: "CrashLoopBackOff", RestartCount: 7, Limits: map[string]string{"memory": "256Mi"}}},
				Issues:     []protocol.PodIssueEvidence{{Code: "CrashLoopBackOff", Severity: "Critical", State: "Active"}},
			}},
			StorageSystems: protocol.ClusterStorageSystems{
				RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Resources: []string{}, Pods: []string{}},
				Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Resources: []string{}, Pods: []string{}},
			},
			Workloads: []protocol.WorkloadControllerEvidence{}, PodDisruptionBudgets: []protocol.PDBEvidence{},
			PersistentVolumes: []protocol.PersistentVolumeEvidence{}, PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{}, Nodes: []protocol.NodeSafetyEvidence{},
		},
	}
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	server := httpapi.NewWithOptions(db, "unused-bootstrap-token-at-least-32-bytes", "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)), httpapi.Options{Verifier: workloadObservationVerifier{}, AllowBootstrap: false})
	ingest := httptest.NewRequest(http.MethodPost, "/v1/agent/report", bytes.NewReader(body))
	ingest.Header.Set("Content-Type", "application/json")
	protocol.Sign(ingest, cluster.ID, private, body, now)
	ingestResponse := httptest.NewRecorder()
	server.ServeHTTP(ingestResponse, ingest)
	if ingestResponse.Code != http.StatusOK {
		t.Fatalf("signed agent report was rejected: %d %s", ingestResponse.Code, ingestResponse.Body.String())
	}

	read := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/clusters/"+cluster.ID+"/workloads/pods?limit=10&issue=CrashLoopBackOff", nil)
	read.Header.Set("Authorization", "Bearer "+workloadReadToken)
	readResponse := httptest.NewRecorder()
	server.ServeHTTP(readResponse, read)
	if readResponse.Code != http.StatusOK {
		t.Fatalf("authorized pod observations read failed: %d %s", readResponse.Code, readResponse.Body.String())
	}
	var page struct {
		Fresh    bool                      `json:"fresh"`
		Complete bool                      `json:"complete"`
		Total    int                       `json:"total"`
		Items    []protocol.PodObservation `json:"items"`
	}
	if err = json.Unmarshal(readResponse.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if !page.Fresh || !page.Complete || page.Total != 1 || len(page.Items) != 1 || page.Items[0].UID != "pod-uid-123" || page.Items[0].Containers[0].WaitingReason != "CrashLoopBackOff" {
		t.Fatalf("signed pod report did not survive PostgreSQL round-trip and API projection: %+v", page)
	}
	wrongTenant := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+store.NewID()+"/clusters/"+cluster.ID+"/workloads/pods", nil)
	wrongTenant.Header.Set("Authorization", "Bearer "+workloadReadToken)
	wrongTenantResponse := httptest.NewRecorder()
	server.ServeHTTP(wrongTenantResponse, wrongTenant)
	if wrongTenantResponse.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant workload read returned %d", wrongTenantResponse.Code)
	}
}
