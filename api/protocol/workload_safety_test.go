package protocol

import (
	"testing"
	"time"
)

func TestClusterWorkloadInventoryResourceVersionsAreBoundedAndKnown(t *testing.T) {
	now := time.Now().UTC()
	base := ClusterWorkloadInventory{
		ObservedAt: now,
		State:      "Observed",
		ResourceVersions: map[string]string{
			"pods": "1234",
		},
		StorageSystems: ClusterStorageSystems{
			RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
			Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
		},
	}
	if err := base.Validate(now); err != nil {
		t.Fatalf("valid per-resource snapshot rejected: %v", err)
	}

	invalid := base
	invalid.ResourceVersions = map[string]string{"unexpected": "1234"}
	if err := invalid.Validate(now); err == nil {
		t.Fatal("unknown resource version key accepted")
	}
	invalid = base
	invalid.ResourceVersions = map[string]string{"pods": ""}
	if err := invalid.Validate(now); err == nil {
		t.Fatal("empty resource version accepted")
	}
	invalid = base
	invalid.ResourceVersions = map[string]string{"nodes": "1234", "pods": "1235"}
	if err := invalid.Validate(now); err == nil {
		t.Fatal("resource versions from mixed snapshots accepted")
	}
	invalid = base
	invalid.ResourceVersions = map[string]string{"nodes": "0"}
	if err := invalid.Validate(now); err == nil {
		t.Fatal("any-version resource marker accepted as a consistent snapshot")
	}
}

func TestClusterWorkloadInventoryValidatesBoundedPodObservations(t *testing.T) {
	now := time.Now().UTC()
	base := ClusterWorkloadInventory{
		ObservedAt: now, State: "Observed", PodObservationsComplete: true,
		ResourceVersions: map[string]string{"pods": "42"},
		StorageSystems: ClusterStorageSystems{
			RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
			Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
		},
		PodObservations: []PodObservation{{
			UID: "pod-uid", Namespace: "apps", Name: "api-0", Phase: "Running", Ready: true,
			Containers: []PodContainerEvidence{{Name: "api", Kind: "container", State: "Running", Requests: map[string]string{"memory": "128Mi"}, Limits: map[string]string{"memory": "256Mi"}}},
			Issues:     []PodIssueEvidence{{Code: "OOMKilled", Severity: "Warning", State: "Historical"}},
		}},
	}
	if err := base.Validate(now); err != nil {
		t.Fatalf("valid pod observation rejected: %v", err)
	}

	invalid := base
	invalid.ResourceVersions = nil
	if err := invalid.Validate(now); err == nil {
		t.Fatal("complete marker without pod resource version accepted")
	}
	invalid = base
	invalid.PodObservations = []PodObservation{{UID: "pod-uid", Namespace: "apps", Name: "api-0", Phase: "Running", Issues: []PodIssueEvidence{{Code: "ArbitraryError", Severity: "Critical", State: "Active"}}}}
	if err := invalid.Validate(now); err == nil {
		t.Fatal("unrecognized issue code accepted")
	}
	invalid = base
	invalid.PodObservations = make([]PodObservation, MaxWorkloadInventoryPodObservations+1)
	if err := invalid.Validate(now); err == nil {
		t.Fatal("oversized pod observation list accepted")
	}
}
