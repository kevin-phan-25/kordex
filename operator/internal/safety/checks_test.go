package safety

import (
	"context"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	operations "kordex.local/api/operations/v1alpha1"
)

type readyAPIServer struct{}

func (readyAPIServer) Ready(context.Context) error { return nil }

func TestPreflightScreensDisplacedWorkloadsAsOneCapacitySet(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		appsv1.AddToScheme,
		coordinationv1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	target := readyWorker("target", now)
	target.Labels = map[string]string{StatelessLabel: "stateless"}
	peer := readyWorker("peer", now)
	peer.Status.Allocatable[corev1.ResourceCPU] = resource.MustParse("1")
	objects := []runtime.Object{
		target,
		peer,
		readyLease(target.Name, now),
		readyLease(peer.Name, now),
	}
	controller := true
	for _, name := range []string{"first", "second"} {
		deploymentUID := types.UID("deployment-" + name)
		replicaSetUID := types.UID("replicaset-" + name)
		replicas := int32(1)
		deployment := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "workloads", Name: name, UID: deploymentUID, Generation: 1},
			Spec:       appsv1.DeploymentSpec{Replicas: &replicas},
			Status:     appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1},
		}
		replicaSet := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "workloads", Name: name, UID: replicaSetUID,
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: name, UID: deploymentUID, Controller: &controller}},
			},
		}
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "workloads", Name: name, UID: types.UID("pod-" + name),
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: name, UID: replicaSetUID, Controller: &controller}},
			},
			Spec: corev1.PodSpec{
				NodeName: target.Name,
				Containers: []corev1.Container{{Name: "app", Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("600m"), corev1.ResourceMemory: resource.MustParse("512Mi")},
				}}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}
		objects = append(objects, deployment, replicaSet, pod)
	}
	reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objects...).Build()
	checker := Checker{Reader: reader, Storage: StatelessStorage{Reader: reader}, Quorum: WorkerOnlyQuorum{}, API: readyAPIServer{}, Now: func() time.Time { return now }}
	policy := &operations.MaintenancePolicy{Spec: operations.MaintenancePolicySpec{
		NodeSelector: metav1.LabelSelector{}, RecoverySeconds: 10, GracePeriodSeconds: 1,
	}}
	_, result, err := checker.Preflight(context.Background(), target, policy, nil)
	if err != nil || result.Allowed || result.Reason != "InsufficientReplacementCapacity" {
		t.Fatalf("production Preflight result=(%+v,%v), want combined 1200m demand rejected against 1000m peer capacity", result, err)
	}
}

func TestClusterHealthScopesPendingJobsToTargetNode(t *testing.T) {
	for _, test := range []struct {
		name       string
		jobNode    string
		wantReason string
	}{
		{name: "unrelated pending job does not block", jobNode: "worker-2"},
		{name: "pending job on target blocks", jobNode: "worker-1", wantReason: "ClusterWorkloadDegraded"},
		{name: "unscheduled job blocks as potential capacity pressure", jobNode: "", wantReason: "ClusterWorkloadDegraded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{
				corev1.AddToScheme,
				appsv1.AddToScheme,
				coordinationv1.AddToScheme,
			} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}
			objects := []runtime.Object{
				readyWorker("worker-1", now),
				readyWorker("worker-2", now),
				readyLease("worker-1", now),
				readyLease("worker-2", now),
				pendingJobPod(test.jobNode),
			}
			reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objects...).Build()
			checker := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
			_, result, err := checker.Cluster(context.Background(), "worker-1", nil)
			if err != nil {
				t.Fatalf("Cluster() error = %v", err)
			}
			if test.wantReason != "" && result.Reason != test.wantReason {
				t.Fatalf("Cluster() reason = %q, want %q (allowed=%v)", result.Reason, test.wantReason, result.Allowed)
			}
			if test.wantReason == "" && !result.Allowed {
				t.Fatalf("unrelated batch Job blocked maintenance: %+v", result)
			}
		})
	}
}

func TestClusterMaintenanceRequiresAReadyWorkerPeer(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	for _, test := range []struct {
		name        string
		workers     []string
		target      string
		wantAllowed bool
	}{
		{name: "single worker has no peer", workers: []string{"worker-1"}, target: "worker-1"},
		{name: "first worker uses second as peer", workers: []string{"worker-1", "worker-2"}, target: "worker-1", wantAllowed: true},
		{name: "second worker uses first as peer", workers: []string{"worker-1", "worker-2"}, target: "worker-2", wantAllowed: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := readyWorker("server", now)
			server.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
			objects := []runtime.Object{server, readyLease("server", now)}
			for _, name := range test.workers {
				objects = append(objects, readyWorker(name, now), readyLease(name, now))
			}
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{
				corev1.AddToScheme,
				appsv1.AddToScheme,
				coordinationv1.AddToScheme,
			} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}
			reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objects...).Build()
			checker := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
			_, result, err := checker.Cluster(context.Background(), test.target, nil)
			if err != nil {
				t.Fatalf("Cluster() error = %v", err)
			}
			if result.Allowed != test.wantAllowed {
				t.Fatalf("Cluster() allowed = %v, reason %q; want allowed=%v", result.Allowed, result.Reason, test.wantAllowed)
			}
			if !test.wantAllowed && result.Reason != "NoAvailableWorkerPeer" {
				t.Fatalf("Cluster() reason = %q, want NoAvailableWorkerPeer", result.Reason)
			}
		})
	}
}

func readyWorker(name string, now time.Time) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{
			Allocatable: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("4"),
				corev1.ResourceMemory: resource.MustParse("16Gi"),
				corev1.ResourcePods:   resource.MustParse("110"),
			},
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(now.Add(-time.Minute))},
				{Type: corev1.NodeMemoryPressure, Status: corev1.ConditionFalse},
				{Type: corev1.NodeDiskPressure, Status: corev1.ConditionFalse},
				{Type: corev1.NodePIDPressure, Status: corev1.ConditionFalse},
			},
		},
	}
}

func readyLease(node string, now time.Time) *coordinationv1.Lease {
	renewTime := metav1.NewMicroTime(now)
	return &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-node-lease", Name: node}, Spec: coordinationv1.LeaseSpec{RenewTime: &renewTime}}
}

func pendingJobPod(node string) *corev1.Pod {
	controller := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "batch", Name: "pending-job", UID: types.UID("pending-job-pod"), OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: "pending-job", UID: types.UID("pending-job"), Controller: &controller}}},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     corev1.PodStatus{Phase: corev1.PodPending},
	}
}
