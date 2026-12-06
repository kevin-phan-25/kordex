package inventory

import (
	"context"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	ktesting "k8s.io/client-go/testing"
	"kordex.local/api/protocol"
)

func TestCollectResourceMetricsAddsUsageWithoutChangingInventoryHealth(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	created := now.Add(-time.Minute)
	nodeMetric := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "metrics.k8s.io/v1beta1", "kind": "NodeMetrics",
		"metadata": map[string]any{"name": "worker-a"}, "timestamp": now.Format(time.RFC3339Nano),
		"usage": map[string]any{"cpu": "250m", "memory": "512Mi"},
	}}
	podMetric := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "metrics.k8s.io/v1beta1", "kind": "PodMetrics",
		"metadata": map[string]any{"namespace": "apps", "name": "api-0"}, "timestamp": now.Format(time.RFC3339Nano),
		"containers": []any{map[string]any{"name": "api", "usage": map[string]any{"cpu": "40m", "memory": "64Mi"}}},
	}}
	dc := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		nodeMetricsGVR: "NodeMetricsList", podMetricsGVR: "PodMetricsList",
	})
	dc.PrependReactor("list", "nodes", func(action ktesting.Action) (bool, runtime.Object, error) {
		if action.GetResource() != nodeMetricsGVR {
			return false, nil, nil
		}
		return true, &unstructured.UnstructuredList{Items: []unstructured.Unstructured{nodeMetric}}, nil
	})
	dc.PrependReactor("list", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		if action.GetResource() != podMetricsGVR {
			return false, nil, nil
		}
		return true, &unstructured.UnstructuredList{Items: []unstructured.Unstructured{podMetric}}, nil
	})
	nodes := []protocol.Node{{Name: "worker-a"}}
	inventory := &protocol.ClusterWorkloadInventory{State: "Observed", PodObservations: []protocol.PodObservation{{
		UID: "pod-uid", Namespace: "apps", Name: "api-0", CreatedAt: &created,
		Containers: []protocol.PodContainerEvidence{{Name: "api", Kind: "container", State: "Running"}},
	}}}
	(Collector{Dynamic: dc}).collectResourceMetrics(context.Background(), nodes, inventory)
	if inventory.Metrics == nil || inventory.Metrics.State != "Observed" || inventory.Metrics.Source != "KubernetesMetricsAPI" {
		t.Fatalf("metrics API state = %+v", inventory.Metrics)
	}
	if nodes[0].Usage["cpu"] != "250m" || nodes[0].Usage["memory"] != "512Mi" || nodes[0].UsageObservedAt == nil {
		t.Fatalf("node usage = %+v", nodes[0])
	}
	container := inventory.PodObservations[0].Containers[0]
	if container.Usage["cpu"] != "40m" || container.Usage["memory"] != "64Mi" || container.UsageObservedAt == nil {
		t.Fatalf("pod container usage = %+v", container)
	}
	if inventory.State != "Observed" {
		t.Fatalf("optional metrics changed workload inventory state to %s", inventory.State)
	}
}

func TestCollectResourceMetricsReportsMissingProviderWithoutClaimingZero(t *testing.T) {
	dc := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		nodeMetricsGVR: "NodeMetricsList", podMetricsGVR: "PodMetricsList",
	})
	dc.PrependReactor("list", "nodes", func(action ktesting.Action) (bool, runtime.Object, error) {
		if action.GetResource() == nodeMetricsGVR {
			return true, nil, apierrors.NewNotFound(nodeMetricsGVR.GroupResource(), "nodes")
		}
		return false, nil, nil
	})
	dc.PrependReactor("list", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		if action.GetResource() == podMetricsGVR {
			return true, nil, apierrors.NewNotFound(podMetricsGVR.GroupResource(), "pods")
		}
		return false, nil, nil
	})
	nodes := []protocol.Node{{Name: "worker-a"}}
	inventory := &protocol.ClusterWorkloadInventory{State: "Observed"}
	(Collector{Dynamic: dc}).collectResourceMetrics(context.Background(), nodes, inventory)
	if inventory.Metrics == nil || inventory.Metrics.State != "Unknown" || inventory.Metrics.ReasonCode != "MetricsAPINotInstalled" {
		t.Fatalf("missing provider was not explicit: %+v", inventory.Metrics)
	}
	if len(nodes[0].Usage) != 0 || nodes[0].UsageObservedAt != nil {
		t.Fatalf("missing metrics were represented as utilization: %+v", nodes[0])
	}
}
