package inventory

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"kordex.local/api/protocol"
)

func TestCollectInventoryPagesFollowsContinuationInOneSnapshot(t *testing.T) {
	var optionsSeen []metav1.ListOptions
	items, rv, err := collectInventoryPages(context.Background(), func(_ context.Context, options metav1.ListOptions) (inventoryListPage[int], error) {
		optionsSeen = append(optionsSeen, options)
		switch options.Continue {
		case "":
			return inventoryListPage[int]{Items: []int{1, 2}, Meta: metav1.ListMeta{ResourceVersion: "100", Continue: "next-page"}}, nil
		case "next-page":
			return inventoryListPage[int]{Items: []int{3}, Meta: metav1.ListMeta{ResourceVersion: "100"}}, nil
		default:
			return inventoryListPage[int]{}, errors.New("unexpected continuation token")
		}
	}, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if rv != "100" || len(items) != 3 || items[0] != 1 || items[2] != 3 {
		t.Fatalf("got items=%v resourceVersion=%q", items, rv)
	}
	if len(optionsSeen) != 2 || optionsSeen[0].Limit != workloadInventoryPageSize || optionsSeen[0].Continue != "" || optionsSeen[1].Continue != "next-page" {
		t.Fatalf("pagination options were not followed: %+v", optionsSeen)
	}
}

func TestCollectInventoryPagesUsesExactSharedSnapshot(t *testing.T) {
	var optionsSeen []metav1.ListOptions
	items, rv, err := collectInventoryPages(context.Background(), func(_ context.Context, options metav1.ListOptions) (inventoryListPage[int], error) {
		optionsSeen = append(optionsSeen, options)
		if options.Continue != "" && (options.ResourceVersion != "" || options.ResourceVersionMatch != "") {
			return inventoryListPage[int]{}, apierrors.NewBadRequest("resourceVersion and resourceVersionMatch are forbidden with continue")
		}
		return inventoryListPage[int]{Items: []int{1}, Meta: metav1.ListMeta{ResourceVersion: "100", Continue: map[bool]string{true: "next", false: ""}[options.Continue == ""]}}, nil
	}, 10, "100")
	if err != nil || rv != "100" || len(items) != 2 {
		t.Fatalf("exact snapshot collection failed: items=%v rv=%q err=%v", items, rv, err)
	}
	if options := optionsSeen[0]; options.ResourceVersion != "100" || options.ResourceVersionMatch != metav1.ResourceVersionMatchExact {
		t.Fatalf("initial page did not request the exact snapshot: %+v", options)
	}
	if options := optionsSeen[1]; options.Continue == "" || options.ResourceVersion != "" || options.ResourceVersionMatch != "" {
		t.Fatalf("continuation page must rely on its snapshot-bound token: %+v", options)
	}
}

func TestCollectInventoryPagesDoesNotReplaceExpiredPinnedSnapshot(t *testing.T) {
	calls := 0
	items, rv, err := collectInventoryPages(context.Background(), func(_ context.Context, _ metav1.ListOptions) (inventoryListPage[int], error) {
		calls++
		return inventoryListPage[int]{}, apierrors.NewResourceExpired("pinned resource version compacted")
	}, 10, "100")
	if !errors.Is(err, errInventorySnapshotExpired) || items != nil || rv != "" || calls != 1 {
		t.Fatalf("expired pinned snapshot was silently replaced: items=%v rv=%q err=%v calls=%d", items, rv, err, calls)
	}
}

func TestCollectInventoryPagesRestartsExpiredSnapshotWithoutMixingPages(t *testing.T) {
	calls := 0
	items, rv, err := collectInventoryPages(context.Background(), func(_ context.Context, options metav1.ListOptions) (inventoryListPage[string], error) {
		calls++
		switch calls {
		case 1:
			return inventoryListPage[string]{Items: []string{"stale"}, Meta: metav1.ListMeta{ResourceVersion: "old", Continue: "expired-token"}}, nil
		case 2:
			if options.Continue != "expired-token" {
				t.Fatalf("second request continuation=%q", options.Continue)
			}
			return inventoryListPage[string]{}, apierrors.NewResourceExpired("snapshot expired")
		case 3:
			if options.Continue != "" {
				t.Fatalf("expired snapshot was not restarted from page one: %+v", options)
			}
			return inventoryListPage[string]{Items: []string{"fresh-1"}, Meta: metav1.ListMeta{ResourceVersion: "new", Continue: "fresh-token"}}, nil
		case 4:
			return inventoryListPage[string]{Items: []string{"fresh-2"}, Meta: metav1.ListMeta{ResourceVersion: "new"}}, nil
		default:
			return inventoryListPage[string]{}, errors.New("unexpected request")
		}
	}, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if rv != "new" || len(items) != 2 || items[0] != "fresh-1" || items[1] != "fresh-2" || calls != 4 {
		t.Fatalf("expired pages were mixed into result: items=%v rv=%q calls=%d", items, rv, calls)
	}
}

func TestCollectInventoryPagesRejectsResourceVersionChange(t *testing.T) {
	calls := 0
	items, rv, err := collectInventoryPages(context.Background(), func(_ context.Context, options metav1.ListOptions) (inventoryListPage[int], error) {
		calls++
		if options.Continue == "" {
			return inventoryListPage[int]{Items: []int{1}, Meta: metav1.ListMeta{ResourceVersion: "one", Continue: "next"}}, nil
		}
		return inventoryListPage[int]{Items: []int{2}, Meta: metav1.ListMeta{ResourceVersion: "two"}}, nil
	}, 10, "")
	if !errors.Is(err, errInventorySnapshotInvalid) || items != nil || rv != "" || calls != 2 {
		t.Fatalf("mixed snapshot accepted: items=%v rv=%q err=%v calls=%d", items, rv, err, calls)
	}
}

func TestCollectInventoryPagesRejectsUnpinnedResourceVersion(t *testing.T) {
	for _, rv := range []string{"", "0"} {
		t.Run(map[string]string{"": "empty", "0": "any-version"}[rv], func(t *testing.T) {
			items, version, err := collectInventoryPages(context.Background(), func(_ context.Context, _ metav1.ListOptions) (inventoryListPage[int], error) {
				return inventoryListPage[int]{Items: []int{1}, Meta: metav1.ListMeta{ResourceVersion: rv}}, nil
			}, 10, "")
			if !errors.Is(err, errInventorySnapshotInvalid) || items != nil || version != "" {
				t.Fatalf("un-pinned read accepted: items=%v version=%q err=%v", items, version, err)
			}
		})
	}
}

func TestCollectInventoryPagesReturnsBoundedPartialOnLimit(t *testing.T) {
	items, rv, err := collectInventoryPages(context.Background(), func(_ context.Context, _ metav1.ListOptions) (inventoryListPage[int], error) {
		return inventoryListPage[int]{Items: []int{1, 2, 3}, Meta: metav1.ListMeta{ResourceVersion: "7"}}, nil
	}, 2, "")
	if !errors.Is(err, errInventoryItemLimit) || rv != "7" || len(items) != 2 {
		t.Fatalf("limit did not return bounded partial data: items=%v rv=%q err=%v", items, rv, err)
	}
}

func TestCollectInventoryPagesRetriesTransientFailureBoundedly(t *testing.T) {
	calls := 0
	items, rv, err := collectInventoryPages(context.Background(), func(_ context.Context, _ metav1.ListOptions) (inventoryListPage[int], error) {
		calls++
		if calls == 1 {
			return inventoryListPage[int]{}, apierrors.NewTooManyRequests("busy", 0)
		}
		return inventoryListPage[int]{Items: []int{1}, Meta: metav1.ListMeta{ResourceVersion: "7"}}, nil
	}, 2, "")
	if err != nil || calls != 2 || rv != "7" || len(items) != 1 {
		t.Fatalf("bounded retry failed: items=%v rv=%q err=%v calls=%d", items, rv, err, calls)
	}
}

func TestWorkloadInventoryPaginationAndFailedContinuationAreExplicit(t *testing.T) {
	for _, failContinuation := range []bool{false, true} {
		t.Run(map[bool]string{false: "complete", true: "partial"}[failContinuation], func(t *testing.T) {
			client, dynamic := workloadInventoryClients(t, failContinuation)
			inventory := (Collector{Client: client, Dynamic: dynamic}).collectWorkloadInventory(context.Background(), nil, "42")
			if failContinuation {
				if inventory.Summary.Pods != 1 {
					t.Fatalf("collector did not retain first page of partial pods: got %d state=%s reason=%s versions=%+v", inventory.Summary.Pods, inventory.State, inventory.ReasonCode, inventory.ResourceVersions)
				}
				if inventory.State != "Partial" || inventory.ReasonCode == "" {
					t.Fatalf("failed continuation was represented as complete: %+v", inventory)
				}
				if _, ok := inventory.ResourceVersions["pods"]; ok {
					t.Fatal("incomplete pod list published a complete resource version")
				}
				if inventory.PodObservationsComplete || len(inventory.PodObservations) != 1 || inventory.PodObservations[0].UID != "pod-uid-1" {
					t.Fatalf("partial pod status was not retained with incomplete marker: %+v", inventory.PodObservations)
				}
			} else {
				if inventory.Summary.Pods != 2 {
					t.Fatalf("collector lost paginated pods: got %d state=%s reason=%s versions=%+v", inventory.Summary.Pods, inventory.State, inventory.ReasonCode, inventory.ResourceVersions)
				}
				if inventory.State != "Observed" {
					t.Fatalf("complete multi-page inventory state=%q reason=%q resourceVersions=%+v storage=%+v", inventory.State, inventory.ReasonCode, inventory.ResourceVersions, inventory.StorageSystems)
				}
				if inventory.ResourceVersions["pods"] != "42" || inventory.ResourceVersions["nodes"] != "42" || inventory.ResourceVersions["jobs"] != "42" || len(inventory.ResourceVersions) < protocol.MaxWorkloadInventoryResourceVersions-1 || len(inventory.ResourceVersions) > protocol.MaxWorkloadInventoryResourceVersions {
					t.Fatalf("complete per-resource snapshot versions missing: %+v", inventory.ResourceVersions)
				}
				if err := inventory.Validate(time.Now().UTC()); err != nil {
					t.Fatalf("collected inventory failed protocol validation: %v", err)
				}
				if !inventory.PodObservationsComplete || len(inventory.PodObservations) != 2 || inventory.PodObservations[1].UID != "pod-uid-2" {
					t.Fatalf("complete pod status observations missing: %+v", inventory.PodObservations)
				}
				for resource, version := range inventory.ResourceVersions {
					if version != "42" {
						t.Fatalf("resource %s escaped the common inventory snapshot: %q", resource, version)
					}
				}
				if len(inventory.StorageSystems.RookCeph.Resources) != 2 {
					t.Fatalf("dynamic storage list was not paginated: %+v", inventory.StorageSystems.RookCeph)
				}
			}
		})
	}
}

func workloadInventoryClients(t *testing.T, failPodContinuation bool) (*fake.Clientset, *pagedDynamicClient) {
	t.Helper()
	client := fake.NewClientset()
	client.PrependReactor("list", "*", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface{ GetListOptions() metav1.ListOptions }).GetListOptions()
		if action.GetResource().Resource == "pods" {
			if options.Continue == "" {
				if options.ResourceVersion != "42" || options.ResourceVersionMatch != metav1.ResourceVersionMatchExact {
					return true, nil, fmt.Errorf("pods did not request common exact snapshot: %+v", options)
				}
				return true, &corev1.PodList{ListMeta: metav1.ListMeta{ResourceVersion: "42", Continue: "pods-page-2"}, Items: []corev1.Pod{
					{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pod-1", UID: "pod-uid-1"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
				}}, nil
			}
			if options.ResourceVersion != "" || options.ResourceVersionMatch != "" {
				return true, nil, fmt.Errorf("pod continuation repeated snapshot options: %+v", options)
			}
			if failPodContinuation {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("fixture continuation denied"))
			}
			return true, &corev1.PodList{ListMeta: metav1.ListMeta{ResourceVersion: "42"}, Items: []corev1.Pod{
				{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pod-2", UID: "pod-uid-2"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
			}}, nil
		}
		if options.ResourceVersion != "42" || options.ResourceVersionMatch != metav1.ResourceVersionMatchExact {
			return true, nil, fmt.Errorf("resource %s did not request common exact snapshot: %+v", action.GetResource().Resource, options)
		}
		object, handled, err := listResponseForResource(action.GetResource().Resource)
		return handled, object, err
	})
	dyn := &pagedDynamicClient{list: func(resource schema.GroupVersionResource, options metav1.ListOptions) (*unstructured.UnstructuredList, error) {
		list := &unstructured.UnstructuredList{}
		list.SetResourceVersion("42")
		if resource == rookCephClustersGVR {
			if options.Continue == "" {
				if options.ResourceVersion != "42" || options.ResourceVersionMatch != metav1.ResourceVersionMatchExact {
					return nil, fmt.Errorf("resource %s did not request common exact snapshot: %+v", resource.Resource, options)
				}
				list.SetContinue("ceph-page-2")
				list.Items = []unstructured.Unstructured{{Object: map[string]any{"apiVersion": "ceph.rook.io/v1", "kind": "CephCluster", "metadata": map[string]any{"namespace": "storage", "name": "ceph-1"}}}}
			} else if options.Continue == "ceph-page-2" {
				if options.ResourceVersion != "" || options.ResourceVersionMatch != "" {
					return nil, fmt.Errorf("resource %s continuation repeated snapshot options: %+v", resource.Resource, options)
				}
				list.Items = []unstructured.Unstructured{{Object: map[string]any{"apiVersion": "ceph.rook.io/v1", "kind": "CephCluster", "metadata": map[string]any{"namespace": "storage", "name": "ceph-2"}}}}
			} else {
				return nil, fmt.Errorf("unexpected Ceph continuation %q", options.Continue)
			}
		} else if options.ResourceVersion != "42" || options.ResourceVersionMatch != metav1.ResourceVersionMatchExact {
			return nil, fmt.Errorf("resource %s did not request common exact snapshot: %+v", resource.Resource, options)
		}
		return list, nil
	}}
	return client, dyn
}

type pagedDynamicClient struct {
	dynamic.Interface
	list func(schema.GroupVersionResource, metav1.ListOptions) (*unstructured.UnstructuredList, error)
}

func (c *pagedDynamicClient) Resource(resource schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return pagedNamespaceableResource{client: c, resource: resource}
}

type pagedNamespaceableResource struct {
	dynamic.NamespaceableResourceInterface
	client   *pagedDynamicClient
	resource schema.GroupVersionResource
}

func (r pagedNamespaceableResource) Namespace(string) dynamic.ResourceInterface {
	return pagedResource{client: r.client, resource: r.resource}
}

type pagedResource struct {
	dynamic.ResourceInterface
	client   *pagedDynamicClient
	resource schema.GroupVersionResource
}

func (r pagedResource) List(_ context.Context, options metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return r.client.list(r.resource, options)
}

func listResponseForResource(resource string) (runtime.Object, bool, error) {
	meta := metav1.ListMeta{ResourceVersion: "42"}
	switch resource {
	case "deployments":
		return &appsv1.DeploymentList{ListMeta: meta}, true, nil
	case "replicasets":
		return &appsv1.ReplicaSetList{ListMeta: meta}, true, nil
	case "jobs":
		return &batchv1.JobList{ListMeta: meta}, true, nil
	case "statefulsets":
		return &appsv1.StatefulSetList{ListMeta: meta}, true, nil
	case "daemonsets":
		return &appsv1.DaemonSetList{ListMeta: meta}, true, nil
	case "poddisruptionbudgets":
		return &policyv1.PodDisruptionBudgetList{ListMeta: meta}, true, nil
	case "persistentvolumes":
		return &corev1.PersistentVolumeList{ListMeta: meta}, true, nil
	case "persistentvolumeclaims":
		return &corev1.PersistentVolumeClaimList{ListMeta: meta}, true, nil
	default:
		return nil, false, fmt.Errorf("unexpected list resource %q", resource)
	}
}
