package inventory

import (
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	types "k8s.io/apimachinery/pkg/types"
	"kordex.local/api/protocol"
)

func TestPodObservationCapturesContainerStateAndHistoricalOOM(t *testing.T) {
	finished := metav1.NewTime(time.Now().UTC().Add(-time.Minute))
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{UID: "uid-1", Namespace: "apps", Name: "api-0", CreationTimestamp: metav1.NewTime(time.Now().UTC().Add(-time.Hour))},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "registry.example/api@sha256:abcd", Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")}, Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("256Mi")}}}}},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning, QOSClass: corev1.PodQOSBurstable,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "api", Image: "registry.example/api:stable", ImageID: "registry.example/api@sha256:abcd", Ready: true, RestartCount: 1,
				State:                corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(time.Now().UTC())}},
				LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137, FinishedAt: finished}},
			}},
		},
	}
	observed, complete := observePod(&pod, nil, time.Now().UTC())
	if !complete {
		t.Fatal("observation unexpectedly incomplete")
	}
	if observed.UID != "uid-1" || observed.Phase != "Running" || !observed.Ready || len(observed.Containers) != 1 {
		t.Fatalf("pod identity or state lost: %+v", observed)
	}
	container := observed.Containers[0]
	if container.Image != "registry.example/api@sha256:abcd" || container.ImageID != "registry.example/api@sha256:abcd" || container.State != "Running" || container.LastTerminationReason != "OOMKilled" || container.LastExitCode == nil || *container.LastExitCode != 137 || container.Limits["memory"] != "256Mi" {
		t.Fatalf("container status evidence incomplete: %+v", container)
	}
	if len(observed.Issues) != 1 || observed.Issues[0].Code != "OOMKilled" || observed.Issues[0].State != "Historical" {
		t.Fatalf("recovered OOM incident was not historical: %+v", observed.Issues)
	}
}

func TestPodObservationPreservesControllerChainAndWorkloadUID(t *testing.T) {
	controller := true
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			UID: "pod-uid", Namespace: "system", Name: "master-old-abc",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "master-old", UID: "rs-uid", Controller: &controller}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodFailed, Reason: "Evicted"},
	}
	owners := map[string]podOwnerIdentity{"system/master-old": {APIVersion: "apps/v1", Kind: "Deployment", Name: "master", UID: "deployment-uid"}}
	got, complete := observePod(&pod, owners, time.Now().UTC())
	if !complete {
		t.Fatal("owner evidence unexpectedly incomplete")
	}
	if got.OwnerKind != "Deployment" || got.OwnerName != "master" || got.OwnerUID != "deployment-uid" || got.Reason != "Evicted" {
		t.Fatalf("canonical workload identity or failure reason missing: %+v", got)
	}
	if len(got.OwnerChain) != 2 || got.OwnerChain[0].Kind != "ReplicaSet" || got.OwnerChain[0].UID != "rs-uid" || got.OwnerChain[1].Kind != "Deployment" || got.OwnerChain[1].UID != "deployment-uid" {
		t.Fatalf("controller ownership chain was not preserved: %+v", got.OwnerChain)
	}
}

func TestCompletedCronJobFailureIsRetainedAsHistoricalEvidence(t *testing.T) {
	controller := true
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{UID: "failed-pod", Namespace: "batch", Name: "backup-123", OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: "backup-123", UID: "job-uid", Controller: &controller}}},
		Status:     corev1.PodStatus{Phase: corev1.PodFailed, Reason: "Evicted"},
	}
	jobs := map[string]podOwnerIdentity{"batch/backup-123": {APIVersion: "batch/v1", Kind: "CronJob", Name: "backup", UID: "cronjob-uid", WorkloadState: "Complete"}}
	got, complete := observePodWithJobs(&pod, nil, jobs, time.Now().UTC())
	if !complete {
		t.Fatal("owner evidence unexpectedly incomplete")
	}
	if got.OwnerKind != "CronJob" || got.OwnerName != "backup" || got.OwnerUID != "cronjob-uid" || got.OwnerWorkloadState != "Complete" || got.Reason != "Evicted" {
		t.Fatalf("completed job owner evidence missing: %+v", got)
	}
	if len(got.OwnerChain) != 2 || got.OwnerChain[0].Kind != "Job" || got.OwnerChain[0].UID != "job-uid" || got.OwnerChain[1].Kind != "CronJob" || got.OwnerChain[1].UID != "cronjob-uid" {
		t.Fatalf("Job to CronJob chain was not preserved: %+v", got.OwnerChain)
	}
	if !hasPodIssue(got.Issues, "Failed", "Active") {
		t.Fatalf("failed pod evidence missing before Job status reconciliation: %+v", got.Issues)
	}
	observations := []protocol.PodObservation{got}
	markCompletedJobPodIssues(observations)
	got = observations[0]
	if !hasPodIssue(got.Issues, "Failed", "Historical") {
		t.Fatalf("completed Job pod failure was not retained as historical: %+v", got.Issues)
	}
}

func TestFailedJobDoesNotBecomeHistorical(t *testing.T) {
	controller := true
	pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "failed-pod", Namespace: "batch", Name: "job-123", OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: "job-123", UID: "job-uid", Controller: &controller}}}, Status: corev1.PodStatus{Phase: corev1.PodFailed}}
	jobs := map[string]podOwnerIdentity{"batch/job-123": {APIVersion: "batch/v1", Kind: "Job", Name: "job-123", UID: "job-uid", WorkloadState: "Failed"}}
	got, _ := observePodWithJobs(&pod, nil, jobs, time.Now().UTC())
	markCompletedJobPodIssues([]protocol.PodObservation{got})
	if !hasPodIssue(got.Issues, "Failed", "Active") {
		t.Fatalf("failed Job evidence was incorrectly downgraded: %+v", got.Issues)
	}
}

func TestFailedPodBecomesHistoricalOnlyWhenExactControllerHasRecovered(t *testing.T) {
	pod := protocol.PodObservation{
		UID: "old-evicted-pod", Namespace: "system", Name: "nfd-old", Phase: string(corev1.PodFailed),
		Reason: "Evicted", OwnerKind: "Deployment", OwnerName: "nfd", OwnerUID: "deployment-uid",
		Issues: []protocol.PodIssueEvidence{{Code: "Failed", Severity: "Critical", State: "Active"}, {Code: "Evicted", Severity: "Critical", State: "Active"}},
	}
	healthy := protocol.WorkloadControllerEvidence{Kind: "Deployment", Namespace: "system", Name: "nfd", UID: "deployment-uid", Replicas: 1, AvailableReplicas: 1, Healthy: true}
	clonePod := func() protocol.PodObservation {
		clone := pod
		clone.Issues = append([]protocol.PodIssueEvidence(nil), pod.Issues...)
		return clone
	}

	recovered := []protocol.PodObservation{clonePod()}
	markRecoveredControllerPodIssues(recovered, []protocol.WorkloadControllerEvidence{healthy})
	for _, issue := range recovered[0].Issues {
		if issue.State != "Historical" {
			t.Fatalf("failed pod issue remained active despite recovered exact controller: %+v", recovered[0])
		}
	}
	if recovered[0].UID != pod.UID || recovered[0].Reason != "Evicted" {
		t.Fatalf("historical pod evidence was discarded: %+v", recovered[0])
	}

	for name, workload := range map[string]protocol.WorkloadControllerEvidence{
		"degraded":        {Kind: "Deployment", Namespace: "system", UID: "deployment-uid", Replicas: 1, AvailableReplicas: 0, Healthy: false},
		"wrong UID":       {Kind: "Deployment", Namespace: "system", UID: "other-deployment", Replicas: 1, AvailableReplicas: 1, Healthy: true},
		"wrong namespace": {Kind: "Deployment", Namespace: "other", UID: "deployment-uid", Replicas: 1, AvailableReplicas: 1, Healthy: true},
		"wrong kind":      {Kind: "StatefulSet", Namespace: "system", UID: "deployment-uid", Replicas: 1, AvailableReplicas: 1, Healthy: true},
	} {
		t.Run(name, func(t *testing.T) {
			stillActive := []protocol.PodObservation{clonePod()}
			markRecoveredControllerPodIssues(stillActive, []protocol.WorkloadControllerEvidence{workload})
			if stillActive[0].Issues[0].State != "Active" {
				t.Fatalf("issue was downgraded without exact healthy controller evidence: %+v", stillActive[0])
			}
		})
	}
}

func TestPodObservationClassifiesCrashLoopSchedulingAndImages(t *testing.T) {
	crashLoop := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{UID: "uid-crash", Namespace: "apps", Name: "crash"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "registry.example/api"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}, ContainerStatuses: []corev1.ContainerStatus{{Name: "api", RestartCount: 8, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}, LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137}}}}},
	}
	issues := testObservePod(&crashLoop).Issues
	if !hasPodIssue(issues, "CrashLoopBackOff", "Active") || !hasPodIssue(issues, "OOMKilled", "Active") || !hasPodIssue(issues, "ExcessiveRestarts", "Active") || !hasPodIssue(issues, "NotReady", "Active") {
		t.Fatalf("crash-loop evidence incomplete: %+v", issues)
	}

	pending := corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "uid-pending", Namespace: "apps", Name: "pending", CreationTimestamp: metav1.NewTime(time.Now().UTC().Add(-5 * time.Minute))}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "private.example/api:v2"}}}, Status: corev1.PodStatus{Phase: corev1.PodPending, Conditions: []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: "Unschedulable"}}}}
	pendingObservation := testObservePod(&pending)
	issues = pendingObservation.Issues
	if !hasPodIssue(issues, "Pending", "Active") || !hasPodIssue(issues, "Unschedulable", "Active") {
		t.Fatalf("scheduler evidence incomplete: %+v", issues)
	}
	if len(pendingObservation.Containers) != 1 || pendingObservation.Containers[0].State != "Unknown" || pendingObservation.Containers[0].Image != "private.example/api:v2" {
		t.Fatalf("unscheduled pod spec was omitted: %+v", pendingObservation.Containers)
	}

	imageFailure := corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "uid-image", Namespace: "apps", Name: "image"}, Status: corev1.PodStatus{Phase: corev1.PodPending, ContainerStatuses: []corev1.ContainerStatus{{Name: "api", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}}}}}
	issues = testObservePod(&imageFailure).Issues
	if !hasPodIssue(issues, "ImagePullBackOff", "Active") {
		t.Fatalf("image pull evidence missing: %+v", issues)
	}
}

func TestSuccessfulJobPodIsNotUnhealthyAndPodObservationLimitIsExplicit(t *testing.T) {
	completed := corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "uid-done", Namespace: "apps", Name: "job"}, Status: corev1.PodStatus{Phase: corev1.PodSucceeded, ContainerStatuses: []corev1.ContainerStatus{{Name: "job", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0}}}}}}
	if issues := testObservePod(&completed).Issues; len(issues) != 0 {
		t.Fatalf("completed job classified as unhealthy: %+v", issues)
	}

	pods := make([]corev1.Pod, maxPodObservationsPerReport+1)
	for i := range pods {
		pods[i] = corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: types.UID(fmt.Sprintf("uid-%d", i)), Namespace: "apps", Name: "pod"}}
	}
	observations, complete := collectPodObservations(pods, nil, time.Now().UTC())
	if complete || len(observations) != maxPodObservationsPerReport {
		t.Fatalf("truncation was not reported explicitly: complete=%v count=%d", complete, len(observations))
	}
}

func TestNewPendingPodIsNotReportedAsAnIncidentBeforeSchedulingGrace(t *testing.T) {
	pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "uid-new", Namespace: "apps", Name: "new", CreationTimestamp: metav1.NewTime(time.Now().UTC().Add(-30 * time.Second))}, Status: corev1.PodStatus{Phase: corev1.PodPending}}
	if issues := testObservePod(&pod).Issues; len(issues) != 0 {
		t.Fatalf("new pod was treated as a scheduling incident: %+v", issues)
	}
}

func TestOldRestartBurstIsHistoricalAfterContainerRecovered(t *testing.T) {
	finished := metav1.NewTime(time.Now().UTC().Add(-time.Hour))
	pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "uid-recovered", Namespace: "apps", Name: "recovered"}, Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}, ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: true, RestartCount: 9, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}, LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "Error", FinishedAt: finished}}}}}}
	issues := testObservePod(&pod).Issues
	if !hasPodIssue(issues, "ExcessiveRestarts", "Historical") || hasPodIssue(issues, "ExcessiveRestarts", "Active") {
		t.Fatalf("old restart burst was not represented as historical: %+v", issues)
	}
}

func TestRecentPodBackOffEventClassifiesTerminationBetweenRestartAttempts(t *testing.T) {
	now := time.Now().UTC()
	exitCode := int32(42)
	pod := protocol.PodObservation{
		UID: "pod-uid", Namespace: "apps", Name: "api", Phase: string(corev1.PodRunning), Ready: false,
		Containers: []protocol.PodContainerEvidence{{Name: "api", Kind: "container", State: "Terminated", ExitCode: &exitCode, RestartCount: 8}},
		Issues:     []protocol.PodIssueEvidence{{Code: "ContainerError", Severity: "Critical", State: "Active"}},
	}
	lastObserved := now.Add(-time.Second)
	event := protocol.KubernetesEventObservation{
		Namespace: "apps", ResourceUID: "pod-uid", ResourceKind: "Pod", Type: "Warning", Reason: "BackOff",
		Message: "Back-off restarting failed container api", LastObservedAt: &lastObserved,
	}
	observations := []protocol.PodObservation{pod}
	applyBackOffEventIssues(observations, []protocol.KubernetesEventObservation{event}, now)
	if !hasPodIssue(observations[0].Issues, "CrashLoopBackOff", "Active") {
		t.Fatalf("recent Kubernetes BackOff evidence was not reflected: %+v", observations[0].Issues)
	}
}

func TestBackOffEventRequiresFreshExactPodEvidence(t *testing.T) {
	now := time.Now().UTC()
	exitCode := int32(42)
	basePod := protocol.PodObservation{
		UID: "pod-uid", Namespace: "apps", Name: "api", Phase: string(corev1.PodRunning), Ready: false,
		Containers: []protocol.PodContainerEvidence{{Name: "api", Kind: "container", State: "Terminated", ExitCode: &exitCode, RestartCount: 8}},
	}
	lastObserved := now.Add(-podBackOffEventFreshness - time.Second)
	stale := protocol.KubernetesEventObservation{Namespace: "apps", ResourceUID: "pod-uid", ResourceKind: "Pod", Type: "Warning", Reason: "BackOff", Message: "Back-off restarting failed container api", LastObservedAt: &lastObserved}
	wrongUID := stale
	wrongUID.LastObservedAt = &now
	wrongUID.ResourceUID = "another-pod"
	for name, event := range map[string]protocol.KubernetesEventObservation{"stale": stale, "wrong uid": wrongUID} {
		pod := basePod
		pod.Issues = nil
		observations := []protocol.PodObservation{pod}
		applyBackOffEventIssues(observations, []protocol.KubernetesEventObservation{event}, now)
		if hasPodIssue(observations[0].Issues, "CrashLoopBackOff", "Active") {
			t.Fatalf("%s BackOff evidence was incorrectly used: %+v", name, observations[0].Issues)
		}
	}
}

func TestPodObservationWireBudgetMakesTruncationExplicit(t *testing.T) {
	image := "registry.example/" + strings.Repeat("x", 900)
	pods := make([]corev1.Pod, 1200)
	for i := range pods {
		pods[i] = corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: types.UID(fmt.Sprintf("uid-%d", i)), Namespace: "apps", Name: fmt.Sprintf("pod-%04d", i)}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: image}}}, Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{Name: "app", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}}}
	}
	observations, complete := collectPodObservations(pods, nil, time.Now().UTC())
	if complete || len(observations) == 0 || len(observations) >= len(pods) {
		t.Fatalf("wire budget did not bound pod evidence: complete=%v count=%d", complete, len(observations))
	}
}

func TestPodContainerEvidenceLimitIsExplicit(t *testing.T) {
	pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "uid-many", Namespace: "apps", Name: "many"}}
	for i := 0; i < protocol.MaxPodContainerEvidence+1; i++ {
		name := fmt.Sprintf("container-%02d", i)
		pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: name, Image: "example/image"})
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, corev1.ContainerStatus{Name: name, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}})
	}
	observations, complete := collectPodObservations([]corev1.Pod{pod}, nil, time.Now().UTC())
	if complete || len(observations) != 1 || len(observations[0].Containers) != protocol.MaxPodContainerEvidence {
		t.Fatalf("per-pod container bound was not explicit: complete=%v observations=%+v", complete, observations)
	}
}

func hasPodIssue(issues []protocol.PodIssueEvidence, code, state string) bool {
	for _, issue := range issues {
		if issue.Code == code && issue.State == state {
			return true
		}
	}
	return false
}

func testObservePod(pod *corev1.Pod) protocol.PodObservation {
	observation, _ := observePod(pod, nil, time.Now().UTC())
	return observation
}

func TestObservePodPreservesNativeSidecarRestartPolicyAndOverhead(t *testing.T) {
	always := corev1.ContainerRestartPolicyAlways
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{UID: "uid-sidecar", Namespace: "apps", Name: "mesh-app"},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Overhead: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("250m"),
				corev1.ResourceMemory: resource.MustParse("128Mi"),
			},
			InitContainers: []corev1.Container{
				{
					Name:          "istio-proxy",
					Image:         "example/proxy:1",
					RestartPolicy: &always,
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("500m"),
							corev1.ResourceMemory: resource.MustParse("256Mi"),
						},
					},
				},
			},
			Containers: []corev1.Container{
				{
					Name:  "app",
					Image: "example/app:1",
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("1000m"),
							corev1.ResourceMemory: resource.MustParse("512Mi"),
						},
					},
				},
			},
		},
	}

	obs := testObservePod(pod)
	if obs.Overhead["cpu"] != "250m" || obs.Overhead["memory"] != "128Mi" {
		t.Fatalf("expected pod overhead preserved, got %+v", obs.Overhead)
	}
	if len(obs.Containers) != 2 || obs.Containers[0].Kind != "init" || obs.Containers[0].RestartPolicy != "Always" {
		t.Fatalf("expected native sidecar restartPolicy=Always preserved on init container, got %+v", obs.Containers)
	}
	// Verify end-to-end Agent -> Protocol readiness accounting:
	// 500m sidecar + 1000m app + 250m overhead = 1750m CPU > 1500m peer => Blocked!
	now := time.Now().UTC()
	report := protocol.AssessMaintenanceReadiness(protocol.ReadinessAssessmentInput{
		ClusterID: "11111111-1111-4111-8111-111111111111", ClusterName: "sidecar-e2e",
		Connected: true, RegistrationLifecycleState: "Active",
		InventoryObservedAt: &now, InventoryFresh: true,
		WorkloadInventoryObserved: &now, WorkloadInventoryFresh: true,
		PolicyCatalogObserved: &now, PolicyCatalogFresh: true,
		OperationsFilter: []protocol.ReadinessOperation{protocol.OperationDrainAndVerify},
		Nodes: []protocol.Node{
			{Name: "worker-1", UID: "u1", Ready: true, Allocatable: map[string]string{"cpu": "4000m", "memory": "8Gi"}},
			{Name: "worker-2", UID: "u2", Ready: true, Allocatable: map[string]string{"cpu": "1500m", "memory": "8Gi"}},
		},
		WorkloadInventory: &protocol.ClusterWorkloadInventory{
			ObservedAt: now, State: "Observed", PodObservationsComplete: true,
			PodObservations: []protocol.PodObservation{obs},
			StorageSystems: protocol.ClusterStorageSystems{
				RookCeph: protocol.StorageSystemEvidence{System: "rook-ceph", State: "NotInstalled"},
				Longhorn: protocol.StorageSystemEvidence{System: "longhorn", State: "NotInstalled"},
			},
		},
	}, now)
	if report.Operations[0].Nodes[0].TechnicalReadiness != protocol.ReadinessBlocked {
		t.Fatalf("expected worker-1 Blocked because live sidecar+app+overhead (1750m) exceeds peer (1500m), got %s", report.Operations[0].Nodes[0].TechnicalReadiness)
	}
}
