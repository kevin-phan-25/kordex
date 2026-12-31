package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"kordex.local/api/protocol"
	"kordex.local/control-plane/internal/store"
)

// workloadContractRepo supplies only the optional read-only workload
// capability under test. The embedded FleetRepository is intentionally not
// called by the bootstrap-authenticated request.
type workloadContractRepo struct {
	*fakeRepo
	FleetRepository
}

type emptyPodWorkloadRepo struct{ workloadContractRepo }

type fleetWorkloadContractRepo struct {
	workloadContractRepo
	called bool
	filter store.FleetPodFilter
}

type fleetWorkloadEventContractRepo struct {
	workloadContractRepo
	called bool
	filter store.FleetEventFilter
}

type fleetWorkloadIncidentContractRepo struct {
	workloadContractRepo
	called bool
	filter store.FleetIssueIncidentFilter
}

func (r *fleetWorkloadEventContractRepo) FleetWorkloadEvents(_ context.Context, _ string, filter store.FleetEventFilter) (store.FleetEventPage, error) {
	r.called, r.filter = true, filter
	now := time.Now().UTC()
	return store.FleetEventPage{Items: []store.FleetEventObservation{{ClusterID: "fe1c481b-9400-4c84-9e96-42e004ba4c09", ClusterName: "cluster-a", Fresh: true, ObservationState: "Observed", ObservationComplete: true, EventUID: "event-uid", Namespace: "apps", Name: "api.123", ResourceUID: "pod-uid", ResourceKind: "Pod", ResourceName: "api", Type: "Warning", Reason: "BackOff", Message: "back-off restarting container", Count: 2, FirstObservedAt: &now, LastObservedAt: &now, LastReportedAt: now}}, Total: 1, Summary: store.FleetEventSummary{Clusters: 1}, Limit: filter.Limit, Offset: filter.Offset}, nil
}

func (r *fleetWorkloadIncidentContractRepo) FleetWorkloadIncidents(_ context.Context, _ string, filter store.FleetIssueIncidentFilter) (store.FleetIssueIncidentPage, error) {
	r.called, r.filter = true, filter
	now := time.Now().UTC()
	return store.FleetIssueIncidentPage{Items: []store.FleetIssueIncident{{IncidentID: "d7ec7df3-2f8c-4c3a-a334-8a755d7daeb0", ClusterID: "fe1c481b-9400-4c84-9e96-42e004ba4c09", ClusterName: "cluster-a", SiteID: "a3cbad15-e844-44ee-bf06-41303240b28b", SiteName: "site-a", FleetID: "b1a2c4d6-1122-4ee0-9933-123456789abc", FleetName: "fleet-a", Namespace: "apps", PodUID: "pod-uid", PodName: "api-0", IssueCode: "CrashLoopBackOff", Severity: "Critical", State: "Resolved", Recurrence: 1, FirstObservedAt: now, LastObservedAt: now, LastReportedAt: now, Evidence: json.RawMessage(`{"issue":{"code":"CrashLoopBackOff"}}`), Connected: true, Fresh: true}}, Total: 1, Summary: store.FleetIssueIncidentSummary{Resolved: 1}, Limit: filter.Limit, Offset: filter.Offset}, nil
}

func (r *fleetWorkloadContractRepo) FleetWorkloadPods(_ context.Context, _ string, filter store.FleetPodFilter) (store.FleetWorkloadPage, error) {
	r.called, r.filter = true, filter
	now := time.Now().UTC()
	return store.FleetWorkloadPage{
		Items: []store.FleetPodObservation{{ClusterID: "fe1c481b-9400-4c84-9e96-42e004ba4c09", ClusterName: "cluster-a", SiteID: "a3cbad15-e844-44ee-bf06-41303240b28b", SiteName: "site-a", FleetID: "b1a2c4d6-1122-4ee0-9933-123456789abc", FleetName: "fleet-a", Provider: "self-managed", ObservedAt: &now, Fresh: true, Connected: true, State: "Observed", Complete: true, PodObservation: protocol.PodObservation{UID: "pod-uid", Namespace: "apps", Name: "api-0", Phase: "Running", Ready: true, Containers: []protocol.PodContainerEvidence{}, Issues: []protocol.PodIssueEvidence{}}}},
		Total: 1, IssueCounts: map[string]int{}, Summary: store.FleetWorkloadSummary{ObservedPods: 1, HealthyPods: 1}, Limit: filter.Limit, Offset: filter.Offset,
	}, nil
}

func (emptyPodWorkloadRepo) ClusterWorkloadInventory(context.Context, string, string) (store.WorkloadInventorySnapshot, error) {
	now := time.Now().UTC()
	return store.WorkloadInventorySnapshot{Fresh: true, ObservedAt: &now, Inventory: &protocol.ClusterWorkloadInventory{
		ObservedAt: now, State: "Observed", PodObservationsComplete: true,
	}}, nil
}

func (workloadContractRepo) ClusterWorkloadInventory(context.Context, string, string) (store.WorkloadInventorySnapshot, error) {
	now := time.Now().UTC()
	return store.WorkloadInventorySnapshot{Fresh: true, ObservedAt: &now, Inventory: &protocol.ClusterWorkloadInventory{
		ObservedAt: now, State: "Observed", ResourceVersions: map[string]string{"pods": "123"}, PodObservationsComplete: true,
		PodObservations: []protocol.PodObservation{{UID: "pod-uid", Namespace: "apps", Name: "api-0", NodeName: "worker-1", Phase: "Running", Ready: false,
			Containers: []protocol.PodContainerEvidence{{Name: "api", Kind: "container", State: "Waiting", WaitingReason: "CrashLoopBackOff", RestartCount: 6}},
			Issues:     []protocol.PodIssueEvidence{{Code: "CrashLoopBackOff", Severity: "Critical", State: "Active"}}}},
		Summary: protocol.WorkloadInventorySummary{},
		StorageSystems: protocol.ClusterStorageSystems{
			RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled", Resources: []string{}, Pods: []string{}},
			Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled", Resources: []string{}, Pods: []string{}},
		},
		Workloads: []protocol.WorkloadControllerEvidence{}, PodDisruptionBudgets: []protocol.PDBEvidence{},
		PersistentVolumes: []protocol.PersistentVolumeEvidence{}, PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{},
		Nodes: []protocol.NodeSafetyEvidence{},
	}}, nil
}

func TestClusterWorkloadInventoryContract(t *testing.T) {
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile("../../../api/openapi/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	h := New(workloadContractRepo{fakeRepo: &fakeRepo{}}, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))
	w := request(h, http.MethodGet, "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/clusters/fe1c481b-9400-4c84-9e96-42e004ba4c09/workloads", "", token)
	if w.Code != http.StatusOK {
		t.Fatalf("workload inventory returned %d: %s", w.Code, w.Body.String())
	}
	var data any
	if err = json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if err = doc.Components.Schemas["WorkloadInventorySnapshot"].Value.VisitJSON(data); err != nil {
		t.Fatalf("workload inventory response violates OpenAPI contract: %v", err)
	}
	response := data.(map[string]any)
	inventory := response["inventory"].(map[string]any)
	if _, exists := inventory["podObservations"]; exists {
		t.Fatal("summary workload endpoint returned unpaginated pod details")
	}
}

func TestOperationSyncSafetyReceiptOpenAPIContract(t *testing.T) {
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile("../../../api/openapi/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	now := metav1.Now()
	attestation := &protocol.OperationReportAttestation{KeyID: strings.Repeat("a", 64), PermitDigest: strings.Repeat("b", 64), Signature: strings.Repeat("A", 86)}
	syncRequest := protocol.OperationSync{Reports: []protocol.OperationReport{{
		OperationID: "33333333-3333-4333-8333-333333333333", Sequence: 1, Phase: "Succeeded", Reason: "ValidationPassed",
		Events: []protocol.PhaseEvent{{Sequence: 1, Phase: "Succeeded", Reason: "ValidationPassed", Time: now}},
		SafetyEvidence: &protocol.OperationSafetyEvidence{
			Kind: protocol.OperationSafetyNoMutation, OperationID: "33333333-3333-4333-8333-333333333333",
			ClusterID: "22222222-2222-4222-8222-222222222222", ClusterUID: "cluster-uid", TargetNodeName: "worker-1", TargetNodeUID: "node-uid",
			Action: protocol.ValidateOnly, FencingGeneration: 1, Attempt: 1, PermitDigest: strings.Repeat("b", 64), ReportSequence: 1,
			VerifiedAt: now, Conditions: []string{"NoMutationObserved"},
		},
		AgentAttestation: attestation, OperatorAttestation: attestation,
	}}}
	encoded, err := json.Marshal(syncRequest)
	if err != nil {
		t.Fatal(err)
	}
	var payload any
	if err = json.Unmarshal(encoded, &payload); err != nil {
		t.Fatal(err)
	}
	if err = doc.Components.Schemas["OperationSync"].Value.VisitJSON(payload); err != nil {
		t.Fatalf("operation report with dual safety attestation violates OpenAPI contract: %v", err)
	}
}

func TestClusterPodObservationsPaginationAndContract(t *testing.T) {
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile("../../../api/openapi/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	h := New(workloadContractRepo{fakeRepo: &fakeRepo{}}, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))
	w := request(h, http.MethodGet, "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/clusters/fe1c481b-9400-4c84-9e96-42e004ba4c09/workloads/pods?issue=CrashLoopBackOff&limit=10", "", token)
	if w.Code != http.StatusOK {
		t.Fatalf("pod observations returned %d: %s", w.Code, w.Body.String())
	}
	var data any
	if err = json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if err = doc.Components.Schemas["PodObservationsPage"].Value.VisitJSON(data); err != nil {
		t.Fatalf("pod observation response violates OpenAPI contract: %v", err)
	}
	var page struct {
		Total int                       `json:"total"`
		Items []protocol.PodObservation `json:"items"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].UID != "pod-uid" {
		t.Fatalf("pod filters/pagination did not return expected current pod: %+v", page)
	}
	w = request(h, http.MethodGet, "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/clusters/fe1c481b-9400-4c84-9e96-42e004ba4c09/workloads/pods?limit=101", "", token)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized pod page returned %d", w.Code)
	}
}

func TestClusterPodObservationsEmptyPageUsesEmptyArray(t *testing.T) {
	h := New(emptyPodWorkloadRepo{workloadContractRepo{fakeRepo: &fakeRepo{}}}, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))
	w := request(h, http.MethodGet, "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/clusters/fe1c481b-9400-4c84-9e96-42e004ba4c09/workloads/pods", "", token)
	if w.Code != http.StatusOK {
		t.Fatalf("empty pod observations returned %d: %s", w.Code, w.Body.String())
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if got := string(data["items"]); got != "[]" {
		t.Fatalf("empty pod observations items = %s, want []", got)
	}
}

func TestFleetPodObservationsRouteAndContract(t *testing.T) {
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile("../../../api/openapi/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	repo := &fleetWorkloadContractRepo{workloadContractRepo: workloadContractRepo{fakeRepo: &fakeRepo{}}}
	h := New(repo, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))
	path := "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/workloads/pods?clusterId=fe1c481b-9400-4c84-9e96-42e004ba4c09&namespace=apps&podUid=pod-uid&issue=CrashLoopBackOff&issueState=Active&health=Unhealthy&freshness=Fresh&limit=25&offset=0"
	w := request(h, http.MethodGet, path, "", token)
	if w.Code != http.StatusOK {
		t.Fatalf("fleet pod observations returned %d: %s", w.Code, w.Body.String())
	}
	var data any
	if err = json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if err = doc.Components.Schemas["FleetWorkloadPage"].Value.VisitJSON(data); err != nil {
		t.Fatalf("fleet workload response violates OpenAPI contract: %v", err)
	}
	if !repo.called || repo.filter.ClusterID != "fe1c481b-9400-4c84-9e96-42e004ba4c09" || repo.filter.Namespace != "apps" || repo.filter.PodUID != "pod-uid" || repo.filter.Issue != "CrashLoopBackOff" || repo.filter.Health != "Unhealthy" || repo.filter.Freshness != "Fresh" || repo.filter.Limit != 25 {
		t.Fatalf("fleet filter was not forwarded: called=%v filter=%+v", repo.called, repo.filter)
	}
	w = request(h, http.MethodGet, "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/workloads/pods?health=Healthy%3BDROP", "", token)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid fleet health filter returned %d", w.Code)
	}
}

func TestFleetWorkloadEventsRouteIsAuthorizedBoundedAndDocumented(t *testing.T) {
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile("../../../api/openapi/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	repo := &fleetWorkloadEventContractRepo{workloadContractRepo: workloadContractRepo{fakeRepo: &fakeRepo{}}}
	h := New(repo, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))
	path := "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/workloads/events?clusterId=fe1c481b-9400-4c84-9e96-42e004ba4c09&namespace=apps&resourceUid=pod-uid&reason=BackOff&limit=10&offset=20"
	w := request(h, http.MethodGet, path, "", token)
	if w.Code != http.StatusOK {
		t.Fatalf("fleet workload events returned %d: %s", w.Code, w.Body.String())
	}
	if !repo.called || repo.filter.Namespace != "apps" || repo.filter.Resource != "pod-uid" || repo.filter.Reason != "BackOff" || repo.filter.Limit != 10 || repo.filter.Offset != 20 {
		t.Fatalf("event filters were not propagated: %+v", repo.filter)
	}
	var data any
	if err = json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if err = doc.Components.Schemas["FleetEventPage"].Value.VisitJSON(data); err != nil {
		t.Fatalf("event response violates OpenAPI contract: %v", err)
	}
	badFilter := request(h, http.MethodGet, "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/workloads/events?limit=101", "", token)
	if badFilter.Code != http.StatusBadRequest {
		t.Fatalf("oversized event page returned %d", badFilter.Code)
	}
}

func TestFleetWorkloadIncidentsRouteIsAuthorizedBoundedAndDocumented(t *testing.T) {
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile("../../../api/openapi/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	repo := &fleetWorkloadIncidentContractRepo{workloadContractRepo: workloadContractRepo{fakeRepo: &fakeRepo{}}}
	h := New(repo, token, "Kordex", slog.New(slog.NewJSONHandler(io.Discard, nil)))
	path := "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/workloads/incidents?clusterId=fe1c481b-9400-4c84-9e96-42e004ba4c09&namespace=apps&node=worker-1&podUid=pod-uid&issue=CrashLoopBackOff&state=Resolved&search=api-0&limit=10&offset=20"
	w := request(h, http.MethodGet, path, "", token)
	if w.Code != http.StatusOK || !repo.called || repo.filter.ClusterID != "fe1c481b-9400-4c84-9e96-42e004ba4c09" || repo.filter.Namespace != "apps" || repo.filter.Node != "worker-1" || repo.filter.PodUID != "pod-uid" || repo.filter.Issue != "CrashLoopBackOff" || repo.filter.State != "Resolved" || repo.filter.Search != "api-0" || repo.filter.Limit != 10 || repo.filter.Offset != 20 {
		t.Fatalf("incident query was not authorized, bounded, or forwarded: status=%d filter=%+v body=%s", w.Code, repo.filter, w.Body.String())
	}
	var data any
	if err = json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if err = doc.Components.Schemas["FleetIssueIncidentPage"].Value.VisitJSON(data); err != nil {
		t.Fatalf("incident response violates OpenAPI contract: %v", err)
	}
	bad := request(h, http.MethodGet, "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/workloads/incidents?state=Resolved&offset=50001", "", token)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("incident offset above retention bound returned %d", bad.Code)
	}
	unauthenticated := httptest.NewRecorder()
	h.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, path, nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated incident request returned %d", unauthenticated.Code)
	}
}

func TestContractDocumentAndResponses(t *testing.T) {
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile("../../../api/openapi/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = doc.Validate(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, path, body, token, component string }{
		{"GET", "/healthz", "", "", "Health"},
		{"GET", "/v1/organizations", "", token, "OrganizationPage"},
		{"GET", "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/lifecycle-drivers", "", token, "LifecycleDriverCatalog"},
		{"GET", "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/kubernetes-compatibility", "", token, "KubernetesCompatibilityCatalog"},
		{"GET", "/v1/organizations/80bd80f9-f097-4474-86f4-b80986fd5423/operations?phase=RecoveryRequired", "", token, "NodeOperationPage"},
		{"POST", "/v1/organizations", `{"name":"acme"}`, token, "Organization"},
		{"GET", "/v1/organizations", "", "", "Error"},
		{"POST", "/v1/session/revoke", "", "", "Error"},
	} {
		w := request(handler(&fakeRepo{}), tc.method, tc.path, tc.body, tc.token)
		var data any
		if err = json.Unmarshal(w.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		if err = doc.Components.Schemas[tc.component].Value.VisitJSON(data); err != nil {
			t.Fatalf("%s response violates %s: %v", tc.path, tc.component, err)
		}
	}
}
