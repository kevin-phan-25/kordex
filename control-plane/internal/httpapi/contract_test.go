package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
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

func (workloadContractRepo) ClusterWorkloadInventory(context.Context, string, string) (store.WorkloadInventorySnapshot, error) {
	now := time.Now().UTC()
	return store.WorkloadInventorySnapshot{Fresh: true, ObservedAt: &now, Inventory: &protocol.ClusterWorkloadInventory{
		ObservedAt: now, State: "Observed", ResourceVersions: map[string]string{"pods": "123"},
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
