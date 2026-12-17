package protocol

import (
	"strings"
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
			"jobs": "1234",
		},
		StorageSystems: ClusterStorageSystems{
			RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
			Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
		},
	}
	if err := base.Validate(now); err != nil {
		t.Fatalf("valid pod and Job snapshot rejected: %v", err)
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
	invalid = base
	for _, key := range []string{"nodes", "deployments", "replicaSets", "statefulSets", "daemonSets", "podDisruptionBudgets", "persistentVolumes", "persistentVolumeClaims", "rookCephClusters", "longhornVolumes", "longhornNodes", "events"} {
		invalid.ResourceVersions[key] = "1234"
	}
	if len(invalid.ResourceVersions) != MaxWorkloadInventoryResourceVersions {
		t.Fatalf("test fixture does not cover the resource-version bound: got %d want %d", len(invalid.ResourceVersions), MaxWorkloadInventoryResourceVersions)
	}
	if err := invalid.Validate(now); err != nil {
		t.Fatalf("all supported resource versions including Jobs rejected: %v", err)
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

func TestResourceMetricsAreOptionalButExplicitAndBounded(t *testing.T) {
	now := time.Now().UTC()
	base := ClusterWorkloadInventory{ObservedAt: now, State: "Observed", Metrics: &ResourceMetricsObservation{
		State: "Unknown", Source: "KubernetesMetricsAPI", ReasonCode: "MetricsAPINotInstalled",
	}, StorageSystems: ClusterStorageSystems{
		RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
		Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
	}}
	if err := base.Validate(now); err != nil {
		t.Fatalf("explicit unavailable optional metrics were rejected: %v", err)
	}
	observed := now
	base.Metrics = &ResourceMetricsObservation{State: "Observed", Source: "KubernetesMetricsAPI", ObservedAt: &observed}
	base.PodObservations = []PodObservation{{UID: "uid", Namespace: "apps", Name: "api-0", Containers: []PodContainerEvidence{{
		Name: "api", Kind: "container", State: "Running", Usage: map[string]string{"cpu": "25m", "memory": "32Mi"}, UsageObservedAt: &observed,
	}}}}
	if err := base.Validate(now); err != nil {
		t.Fatalf("valid optional resource usage was rejected: %v", err)
	}
	invalid := base
	invalid.Metrics = &ResourceMetricsObservation{State: "Unknown", Source: "KubernetesMetricsAPI"}
	if err := invalid.Validate(now); err == nil {
		t.Fatal("unknown metrics without an unavailable reason were accepted")
	}
	invalid = base
	invalid.PodObservations = []PodObservation{{UID: "uid", Namespace: "apps", Name: "api-0", Containers: []PodContainerEvidence{{
		Name: "api", Kind: "container", State: "Running", Usage: map[string]string{"cpu": "not-a-quantity"}, UsageObservedAt: &observed,
	}}}}
	if err := invalid.Validate(now); err == nil {
		t.Fatal("malformed utilization quantity was accepted")
	}
}

func TestClusterWorkloadInventoryValidatesBoundedKubernetesEvents(t *testing.T) {
	now := time.Now().UTC()
	first, last := now.Add(-time.Hour), now.Add(-time.Minute)
	base := ClusterWorkloadInventory{
		ObservedAt: now, State: "Observed", ResourceVersions: map[string]string{"events": "42"},
		EventsState: "Observed", EventsComplete: true, EventsObservedAt: &now, EventsResourceVersion: "42",
		Events:         []KubernetesEventObservation{{EventUID: "event-uid", Namespace: "apps", Name: "api.123", ResourceUID: "pod-uid", ResourceKind: "Pod", ResourceName: "api", Type: "Warning", Reason: "BackOff", Message: "container restart backoff", ReportingController: "kubelet", Count: 4, FirstObservedAt: &first, LastObservedAt: &last}},
		StorageSystems: ClusterStorageSystems{RookCeph: StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"}, Longhorn: StorageSystemEvidence{System: "longhorn", State: "NotInstalled"}},
	}
	if err := base.Validate(now); err != nil {
		t.Fatalf("valid bounded historical event was rejected: %v", err)
	}
	invalid := base
	invalid.EventsResourceVersion = "stale"
	if err := invalid.Validate(now); err == nil {
		t.Fatal("event resource version not bound to snapshot was accepted")
	}
	invalid = base
	invalid.Events = []KubernetesEventObservation{{EventUID: "event-uid", Name: "api.123", Message: strings.Repeat("x", MaxWorkloadInventoryEventMessageBytes+1)}}
	if err := invalid.Validate(now); err == nil {
		t.Fatal("oversized event message was accepted")
	}
	invalid = base
	invalid.EventsState = "Unknown"
	if err := invalid.Validate(now); err == nil {
		t.Fatal("complete marker with unknown event state was accepted")
	}
}
