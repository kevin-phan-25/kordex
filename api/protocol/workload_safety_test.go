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
