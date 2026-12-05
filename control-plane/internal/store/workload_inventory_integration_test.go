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
	fleetPage, err := db.FleetWorkloadPods(ctx, org.ID, store.FleetPodFilter{IssueState: "Active", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if fleetPage.Total != 1 || len(fleetPage.Items) != 1 || fleetPage.Items[0].ClusterID != cluster.ID || fleetPage.Items[0].Name != "api-0" || !fleetPage.Items[0].Connected || !fleetPage.Items[0].Fresh || !fleetPage.Items[0].Complete || fleetPage.IssueCounts["CrashLoopBackOff"] != 1 {
		t.Fatalf("normalized fleet query did not return the indexed pod and its state: %+v", fleetPage)
	}
	fleetRead := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+org.ID+"/workloads/pods?issue=CrashLoopBackOff&issueState=Active&health=Unhealthy&limit=10", nil)
	fleetRead.Header.Set("Authorization", "Bearer "+workloadReadToken)
	fleetResponse := httptest.NewRecorder()
	server.ServeHTTP(fleetResponse, fleetRead)
	if fleetResponse.Code != http.StatusOK {
		t.Fatalf("authorized fleet pod observations read failed: %d %s", fleetResponse.Code, fleetResponse.Body.String())
	}
	var fleetAPIPage struct {
		Total int `json:"total"`
		Items []struct {
			ClusterID string `json:"clusterId"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"items"`
	}
	if err = json.Unmarshal(fleetResponse.Body.Bytes(), &fleetAPIPage); err != nil {
		t.Fatal(err)
	}
	if fleetAPIPage.Total != 1 || len(fleetAPIPage.Items) != 1 || fleetAPIPage.Items[0].ClusterID != cluster.ID || fleetAPIPage.Items[0].Name != "api-0" || fleetAPIPage.Items[0].Namespace != "apps" {
		t.Fatalf("fleet API did not expose the indexed pod with cluster identity: %+v", fleetAPIPage)
	}
	otherTenantPage, err := db.FleetWorkloadPods(ctx, store.NewID(), store.FleetPodFilter{IssueState: "All", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if otherTenantPage.Total != 0 || len(otherTenantPage.Items) != 0 {
		t.Fatalf("fleet workload query exposed another tenant: %+v", otherTenantPage)
	}

	// A partial report updates the cluster-level freshness state, but it must
	// not delete pod rows from the last complete snapshot or call them healthy.
	partial := protocol.Report{ClusterUID: enrollmentRequest.ClusterUID, Version: 2, ObservedAt: now.Add(time.Second), KubernetesVersion: "v1.37.2",
		Nodes: []protocol.Node{}, WorkloadInventory: &protocol.ClusterWorkloadInventory{ObservedAt: now.Add(time.Second), State: "Partial", PodObservationsComplete: false,
			PodObservations: []protocol.PodObservation{}, Summary: protocol.WorkloadInventorySummary{},
			StorageSystems: protocol.ClusterStorageSystems{RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Resources: []string{}, Pods: []string{}}, Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Resources: []string{}, Pods: []string{}}},
			Workloads:      []protocol.WorkloadControllerEvidence{}, PodDisruptionBudgets: []protocol.PDBEvidence{}, PersistentVolumes: []protocol.PersistentVolumeEvidence{}, PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{}, Nodes: []protocol.NodeSafetyEvidence{},
		}}
	partialBody, err := json.Marshal(partial)
	if err != nil {
		t.Fatal(err)
	}
	partialRequest := httptest.NewRequest(http.MethodPost, "/v1/agent/report", bytes.NewReader(partialBody))
	partialRequest.Header.Set("Content-Type", "application/json")
	protocol.Sign(partialRequest, cluster.ID, private, partialBody, partial.ObservedAt)
	partialResponse := httptest.NewRecorder()
	server.ServeHTTP(partialResponse, partialRequest)
	if partialResponse.Code != http.StatusOK {
		t.Fatalf("partial report was rejected: %d %s", partialResponse.Code, partialResponse.Body.String())
	}
	fleetPage, err = db.FleetWorkloadPods(ctx, org.ID, store.FleetPodFilter{IssueState: "Active", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if fleetPage.Total != 1 || fleetPage.Summary.HealthyPods != 0 || fleetPage.Summary.UnknownPods != 1 || fleetPage.Items[0].Complete {
		t.Fatalf("partial report erased or marked the previous pod healthy: %+v", fleetPage)
	}
	wrongTenant := httptest.NewRequest(http.MethodGet, "/v1/organizations/"+store.NewID()+"/clusters/"+cluster.ID+"/workloads/pods", nil)
	wrongTenant.Header.Set("Authorization", "Bearer "+workloadReadToken)
	wrongTenantResponse := httptest.NewRecorder()
	server.ServeHTTP(wrongTenantResponse, wrongTenant)
	if wrongTenantResponse.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant workload read returned %d", wrongTenantResponse.Code)
	}
}
