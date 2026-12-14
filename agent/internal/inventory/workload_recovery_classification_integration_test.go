package inventory

import (
	"context"
	"fmt"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestWorkloadInventoryMarksFailedPodsHistoricalOnlyAfterExactControllerRecovery(t *testing.T) {
	controllerRef := true
	desired := int32(1)
	goodDeployment := appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{UID: "deployment-good", Namespace: "system", Name: "nfd-good", Generation: 1},
		Spec:       appsv1.DeploymentSpec{Replicas: &desired},
		Status:     appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1},
	}
	badDeployment := appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{UID: "deployment-bad", Namespace: "system", Name: "nfd-bad", Generation: 1},
		Spec:       appsv1.DeploymentSpec{Replicas: &desired},
		Status:     appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1},
	}
	replicaSets := []appsv1.ReplicaSet{
		{ObjectMeta: metav1.ObjectMeta{UID: "replicaset-good", Namespace: "system", Name: "nfd-good-1", OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: goodDeployment.Name, UID: goodDeployment.UID, Controller: &controllerRef}}}},
		{ObjectMeta: metav1.ObjectMeta{UID: "replicaset-bad", Namespace: "system", Name: "nfd-bad-1", OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: badDeployment.Name, UID: badDeployment.UID, Controller: &controllerRef}}}},
	}
	pods := []corev1.Pod{
		{ObjectMeta: metav1.ObjectMeta{UID: "pod-good", Namespace: "system", Name: "nfd-good-old", OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: replicaSets[0].Name, UID: replicaSets[0].UID, Controller: &controllerRef}}}, Status: corev1.PodStatus{Phase: corev1.PodFailed, Reason: "Evicted"}},
		{ObjectMeta: metav1.ObjectMeta{UID: "pod-bad", Namespace: "system", Name: "nfd-bad-old", OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: replicaSets[1].Name, UID: replicaSets[1].UID, Controller: &controllerRef}}}, Status: corev1.PodStatus{Phase: corev1.PodFailed, Reason: "Evicted"}},
	}
	client := fake.NewClientset()
	client.PrependReactor("list", "*", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface{ GetListOptions() metav1.ListOptions }).GetListOptions()
		if options.ResourceVersion != "42" || options.ResourceVersionMatch != metav1.ResourceVersionMatchExact {
			return true, nil, fmt.Errorf("%s list did not use the requested snapshot: %+v", action.GetResource().Resource, options)
		}
		meta := metav1.ListMeta{ResourceVersion: "42"}
		switch action.GetResource().Resource {
		case "pods":
			return true, &corev1.PodList{ListMeta: meta, Items: pods}, nil
		case "events":
			return true, &corev1.EventList{ListMeta: meta}, nil
		case "deployments":
			return true, &appsv1.DeploymentList{ListMeta: meta, Items: []appsv1.Deployment{goodDeployment, badDeployment}}, nil
		case "replicasets":
			return true, &appsv1.ReplicaSetList{ListMeta: meta, Items: replicaSets}, nil
		default:
			object, handled, err := listResponseForResource(action.GetResource().Resource)
			if !handled || err != nil {
				return true, nil, err
			}
			return true, object, nil
		}
	})
	dyn := &pagedDynamicClient{list: func(_ schema.GroupVersionResource, _ metav1.ListOptions) (*unstructured.UnstructuredList, error) {
		list := &unstructured.UnstructuredList{}
		list.SetResourceVersion("42")
		return list, nil
	}}
	inventory := (Collector{Client: client, Dynamic: dynamic.Interface(dyn)}).collectWorkloadInventory(context.Background(), nil, "42")
	if inventory.State != "Observed" || !inventory.PodObservationsComplete || len(inventory.PodObservations) != 2 {
		t.Fatalf("collector did not produce a complete fixture snapshot: state=%s complete=%v pods=%+v reason=%s", inventory.State, inventory.PodObservationsComplete, inventory.PodObservations, inventory.ReasonCode)
	}
	issuesByPod := make(map[string][]string, len(inventory.PodObservations))
	for _, pod := range inventory.PodObservations {
		states := make([]string, 0, len(pod.Issues))
		for _, issue := range pod.Issues {
			states = append(states, issue.State)
		}
		issuesByPod[pod.UID] = states
	}
	if states := issuesByPod["pod-good"]; len(states) != 1 || states[0] != "Historical" {
		t.Fatalf("failed pod under a healthy exact controller was not retained as historical: %+v", inventory.PodObservations)
	}
	if states := issuesByPod["pod-bad"]; len(states) != 1 || states[0] != "Active" {
		t.Fatalf("failed pod under a degraded exact controller was not retained as active: %+v", inventory.PodObservations)
	}
}
