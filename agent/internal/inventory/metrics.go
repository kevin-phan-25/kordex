package inventory

import (
	"context"
	"fmt"
	"sort"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"kordex.local/api/protocol"
)

var (
	nodeMetricsGVR = schema.GroupVersionResource{Group: "metrics.k8s.io", Version: "v1beta1", Resource: "nodes"}
	podMetricsGVR  = schema.GroupVersionResource{Group: "metrics.k8s.io", Version: "v1beta1", Resource: "pods"}
)

const maxPodMetricsItems = protocol.MaxWorkloadInventoryPodObservations

// collectResourceMetrics is optional and read-only. A missing Metrics API or
// denied list permission is reported explicitly and never makes core workload
// inventory partial or healthy by implication.
func (c Collector) collectResourceMetrics(ctx context.Context, nodes []protocol.Node, inventory *protocol.ClusterWorkloadInventory) {
	metrics := protocol.ResourceMetricsObservation{State: "Unknown", Source: "KubernetesMetricsAPI", ReasonCode: "MetricsAPINotInstalled"}
	if c.Dynamic == nil {
		inventory.Metrics = &metrics
		return
	}

	nodeList, nodeErr := c.Dynamic.Resource(nodeMetricsGVR).List(ctx, metav1.ListOptions{Limit: protocol.MaxNodes + 1})
	podList, podErr := c.Dynamic.Resource(podMetricsGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{Limit: maxPodMetricsItems + 1})
	if nodeErr != nil && podErr != nil {
		metrics.ReasonCode = metricsErrorCode(nodeErr)
		if apierrors.IsNotFound(nodeErr) && !apierrors.IsNotFound(podErr) {
			metrics.ReasonCode = metricsErrorCode(podErr)
		}
		inventory.Metrics = &metrics
		return
	}

	observedAt := time.Now().UTC()
	metrics.ObservedAt = &observedAt
	metrics.State = "Observed"
	metrics.ReasonCode = ""
	partial := false
	metricBytes := 0
	if nodeErr != nil || podErr != nil {
		partial = true
		if nodeErr != nil {
			metrics.ReasonCode = metricsErrorCode(nodeErr)
		} else {
			metrics.ReasonCode = metricsErrorCode(podErr)
		}
	}

	if nodeErr == nil {
		if len(nodeList.Items) > protocol.MaxNodes {
			partial = true
			metrics.ReasonCode = "EvidenceLimitExceeded"
		}
		byName := make(map[string]int, len(nodes))
		for i := range nodes {
			byName[nodes[i].Name] = i
		}
		items := append([]unstructured.Unstructured(nil), nodeList.Items...)
		sort.Slice(items, func(i, j int) bool { return items[i].GetName() < items[j].GetName() })
		for itemIndex, item := range items {
			if itemIndex >= protocol.MaxNodes {
				break
			}
			index, ok := byName[item.GetName()]
			if !ok {
				continue
			}
			usage, err := metricUsage(item.Object, "usage")
			at, timeErr := metricTimestamp(item.Object)
			if err != nil || timeErr != nil || len(usage) == 0 {
				partial = true
				if metrics.ReasonCode == "" {
					metrics.ReasonCode = "QueryFailed"
				}
				continue
			}
			itemBytes := metricSize(item.GetName(), usage)
			if metricBytes+itemBytes > protocol.MaxWorkloadInventoryMetricUsageBytes {
				partial = true
				metrics.ReasonCode = "EvidenceLimitExceeded"
				break
			}
			nodes[index].Usage = usage
			nodes[index].UsageObservedAt = &at
			metricBytes += itemBytes
		}
	}

	if podErr == nil {
		if len(podList.Items) > maxPodMetricsItems {
			partial = true
			metrics.ReasonCode = "EvidenceLimitExceeded"
		}
		items := append([]unstructured.Unstructured(nil), podList.Items...)
		sort.Slice(items, func(i, j int) bool {
			if items[i].GetNamespace() != items[j].GetNamespace() {
				return items[i].GetNamespace() < items[j].GetNamespace()
			}
			return items[i].GetName() < items[j].GetName()
		})
		podIndex := make(map[string]int, len(inventory.PodObservations))
		for i := range inventory.PodObservations {
			pod := &inventory.PodObservations[i]
			podIndex[pod.Namespace+"/"+pod.Name] = i
		}
	metricsLoop:
		for itemIndex, item := range items {
			if itemIndex >= maxPodMetricsItems {
				break
			}
			if metricBytes >= protocol.MaxWorkloadInventoryMetricUsageBytes {
				partial = true
				metrics.ReasonCode = "EvidenceLimitExceeded"
				break
			}
			index, ok := podIndex[item.GetNamespace()+"/"+item.GetName()]
			if !ok {
				continue
			}
			at, timeErr := metricTimestamp(item.Object)
			if timeErr != nil {
				partial = true
				continue
			}
			pod := &inventory.PodObservations[index]
			if pod.CreatedAt != nil && at.Before(*pod.CreatedAt) {
				// Metrics for a deleted/recreated same-name Pod must not be
				// attached to a newer UID whose creation is later than the sample.
				continue
			}
			containers, found, err := unstructured.NestedSlice(item.Object, "containers")
			if err != nil || !found {
				partial = true
				continue
			}
			for _, raw := range containers {
				container, ok := raw.(map[string]any)
				if !ok {
					partial = true
					continue
				}
				name, _, _ := unstructured.NestedString(container, "name")
				usage, usageErr := metricUsage(container, "usage")
				if usageErr != nil || len(usage) == 0 {
					partial = true
					continue
				}
				for cidx := range pod.Containers {
					if pod.Containers[cidx].Name == name {
						itemBytes := metricSize(pod.Containers[cidx].Name, usage)
						if metricBytes+itemBytes > protocol.MaxWorkloadInventoryMetricUsageBytes {
							partial = true
							metrics.ReasonCode = "EvidenceLimitExceeded"
							break metricsLoop
						}
						pod.Containers[cidx].Usage = usage
						pod.Containers[cidx].UsageObservedAt = &at
						metricBytes += itemBytes
						break
					}
				}
			}
		}
	}

	if partial {
		metrics.State = "Partial"
		if metrics.ReasonCode == "" {
			metrics.ReasonCode = "QueryFailed"
		}
	}
	inventory.Metrics = &metrics
}

func metricsErrorCode(err error) string {
	switch {
	case apierrors.IsForbidden(err), apierrors.IsUnauthorized(err):
		return "PermissionDenied"
	case apierrors.IsNotFound(err):
		return "MetricsAPINotInstalled"
	case apierrors.IsTimeout(err), apierrors.IsServerTimeout(err):
		return "QueryTimeout"
	default:
		return "QueryFailed"
	}
}

func metricTimestamp(object map[string]any) (time.Time, error) {
	value, found, err := unstructured.NestedString(object, "timestamp")
	if err != nil || !found || value == "" {
		return time.Time{}, errMetricEvidence
	}
	at, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || at.IsZero() || at.After(time.Now().Add(protocol.ClockSkew)) {
		return time.Time{}, errMetricEvidence
	}
	return at.UTC(), nil
}

func metricUsage(object map[string]any, path string) (map[string]string, error) {
	values, found, err := unstructured.NestedStringMap(object, path)
	if err != nil || !found {
		return nil, errMetricEvidence
	}
	out := map[string]string{}
	for _, name := range []string{"cpu", "memory"} {
		value, ok := values[name]
		if !ok {
			continue
		}
		quantity, parseErr := resource.ParseQuantity(value)
		if parseErr != nil || quantity.Sign() < 0 {
			return nil, errMetricEvidence
		}
		out[name] = quantity.String()
	}
	return out, nil
}

func metricSize(name string, usage map[string]string) int {
	total := len(name) + 32
	for key, value := range usage {
		total += len(key) + len(value)
	}
	return total
}

var errMetricEvidence = fmt.Errorf("invalid Kubernetes Metrics API evidence")
