package inventory

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"kordex.local/api/protocol"
)

const (
	maxPodObservationsPerReport = protocol.MaxWorkloadInventoryPodObservations
	maxPodContainersPerReport   = protocol.MaxWorkloadInventoryPodContainers
	excessivePodRestartCount    = 5
	excessivePodRestartWindow   = 30 * time.Minute
	stuckPodTerminationAfter    = 10 * time.Minute
	podSchedulingGrace          = 2 * time.Minute
	podBackOffEventFreshness    = 5 * time.Minute
)

// applyBackOffEventIssues preserves an observed CrashLoopBackOff diagnosis
// across the brief kubelet interval where the container is Terminated before
// its status changes to Waiting{Reason: CrashLoopBackOff}. It requires a
// complete event snapshot, a recent Warning/BackOff event for the exact Pod
// UID, and an unready pod with a failed container restart. Event text is
// evidence only; it is never used to infer an underlying application cause.
func applyBackOffEventIssues(pods []protocol.PodObservation, events []protocol.KubernetesEventObservation, now time.Time) {
	for i := range pods {
		pod := &pods[i]
		if pod.UID == "" || pod.Ready || pod.Phase == string(corev1.PodSucceeded) || pod.Phase == string(corev1.PodFailed) {
			continue
		}
		alreadyClassified := false
		for _, issue := range pod.Issues {
			if issue.Code == "CrashLoopBackOff" && issue.State == "Active" {
				alreadyClassified = true
				break
			}
		}
		if alreadyClassified {
			continue
		}
		failedRestart := false
		for _, container := range pod.Containers {
			if container.RestartCount > 0 && container.State == "Terminated" && container.ExitCode != nil && *container.ExitCode != 0 {
				failedRestart = true
				break
			}
		}
		if !failedRestart {
			continue
		}
		for _, event := range events {
			if event.ResourceKind != "Pod" || event.ResourceUID != pod.UID || event.Namespace != pod.Namespace || event.Type != "Warning" || event.Reason != "BackOff" {
				continue
			}
			if !strings.Contains(strings.ToLower(event.Message), "back-off restarting failed container") || event.LastObservedAt == nil {
				continue
			}
			age := now.Sub(*event.LastObservedAt)
			if age < 0 || age > podBackOffEventFreshness {
				continue
			}
			pod.Issues = append(pod.Issues, protocol.PodIssueEvidence{Code: "CrashLoopBackOff", Severity: "Critical", State: "Active"})
			break
		}
		sort.Slice(pod.Issues, func(i, j int) bool { return pod.Issues[i].Code < pod.Issues[j].Code })
	}
}

func collectPodObservations(pods []corev1.Pod, rsToDeploy map[string]podOwnerIdentity, now time.Time) ([]protocol.PodObservation, bool) {
	return collectPodObservationsWithJobs(pods, rsToDeploy, nil, now)
}

func collectPodObservationsWithJobs(pods []corev1.Pod, rsToDeploy, jobOwners map[string]podOwnerIdentity, now time.Time) ([]protocol.PodObservation, bool) {
	ordered := append([]corev1.Pod(nil), pods...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Namespace != ordered[j].Namespace {
			return ordered[i].Namespace < ordered[j].Namespace
		}
		if ordered[i].Name != ordered[j].Name {
			return ordered[i].Name < ordered[j].Name
		}
		return string(ordered[i].UID) < string(ordered[j].UID)
	})
	out := make([]protocol.PodObservation, 0, min(len(ordered), maxPodObservationsPerReport))
	containerCount := 0
	observationBytes := 0
	complete := true
	for i := range ordered {
		pod := &ordered[i]
		observation, podComplete := observePodWithJobs(pod, rsToDeploy, jobOwners, now)
		if !podComplete {
			complete = false
		}
		if len(out) >= maxPodObservationsPerReport || containerCount+len(observation.Containers) > maxPodContainersPerReport {
			complete = false
			break
		}
		encoded, err := json.Marshal(observation)
		if err != nil || observationBytes+len(encoded) > protocol.MaxWorkloadInventoryPodObservationBytes {
			complete = false
			break
		}
		observationBytes += len(encoded)
		containerCount += len(observation.Containers)
		out = append(out, observation)
	}
	return out, complete
}

func observePod(pod *corev1.Pod, rsToDeploy map[string]podOwnerIdentity, now time.Time) (protocol.PodObservation, bool) {
	return observePodWithJobs(pod, rsToDeploy, nil, now)
}

func observePodWithJobs(pod *corev1.Pod, rsToDeploy, jobOwners map[string]podOwnerIdentity, now time.Time) (protocol.PodObservation, bool) {
	ownerKind, ownerName, ownerUID, ownerChain, ownerWorkloadState := resolvePodOwnerWithJobs(pod, rsToDeploy, jobOwners)
	result := protocol.PodObservation{
		UID:                string(pod.UID),
		Namespace:          pod.Namespace,
		Name:               pod.Name,
		OwnerKind:          ownerKind,
		OwnerName:          ownerName,
		OwnerUID:           ownerUID,
		OwnerChain:         ownerChain,
		OwnerWorkloadState: ownerWorkloadState,
		NodeName:           pod.Spec.NodeName,
		Phase:              string(pod.Status.Phase),
		Reason:             pod.Status.Reason,
		Ready:              isPodReady(pod),
		QoSClass:           string(pod.Status.QOSClass),
		PriorityClass:      pod.Spec.PriorityClassName,
		Conditions:         make([]protocol.PodConditionEvidence, 0, len(pod.Status.Conditions)),
		Containers:         []protocol.PodContainerEvidence{},
		Issues:             []protocol.PodIssueEvidence{},
		Overhead:           resourceQuantities(pod.Spec.Overhead),
	}
	if !pod.CreationTimestamp.IsZero() {
		createdAt := pod.CreationTimestamp.Time.UTC()
		result.CreatedAt = &createdAt
	}
	if pod.DeletionTimestamp != nil {
		deletingAt := pod.DeletionTimestamp.Time.UTC()
		result.DeletionAt = &deletingAt
	}
	complete := true
	for _, condition := range pod.Status.Conditions {
		if len(result.Conditions) >= 32 {
			complete = false
			break
		}
		result.Conditions = append(result.Conditions, protocol.PodConditionEvidence{
			Type: string(condition.Type), Status: string(condition.Status), Reason: condition.Reason,
		})
		if !condition.LastTransitionTime.IsZero() {
			transition := condition.LastTransitionTime.Time.UTC()
			result.Conditions[len(result.Conditions)-1].LastTransitionTime = &transition
		}
	}
	var groupComplete bool
	result.Containers, groupComplete = appendContainerGroup(result.Containers, "init", pod.Spec.InitContainers, pod.Status.InitContainerStatuses)
	complete = complete && groupComplete
	result.Containers, groupComplete = appendContainerGroup(result.Containers, "container", pod.Spec.Containers, pod.Status.ContainerStatuses)
	complete = complete && groupComplete
	images := make([]corev1.Container, 0, len(pod.Spec.EphemeralContainers))
	for _, container := range pod.Spec.EphemeralContainers {
		images = append(images, corev1.Container{Name: container.Name, Image: container.Image, Resources: container.Resources})
	}
	result.Containers, groupComplete = appendContainerGroup(result.Containers, "ephemeral", images, pod.Status.EphemeralContainerStatuses)
	complete = complete && groupComplete
	result.Issues = podIssues(pod, result.Containers, now)
	if len(result.Issues) > protocol.MaxPodIssueEvidence {
		result.Issues = result.Issues[:protocol.MaxPodIssueEvidence]
		complete = false
	}
	return result, complete
}

func appendContainerGroup(result []protocol.PodContainerEvidence, kind string, specs []corev1.Container, statuses []corev1.ContainerStatus) ([]protocol.PodContainerEvidence, bool) {
	statusByName := make(map[string]corev1.ContainerStatus, len(statuses))
	for _, status := range statuses {
		statusByName[status.Name] = status
	}
	seen := make(map[string]struct{}, len(specs))
	complete := true
	appendEvidence := func(spec corev1.Container, status corev1.ContainerStatus) {
		if len(result) >= protocol.MaxPodContainerEvidence {
			complete = false
			return
		}
		result = append(result, observeContainer(kind, status, spec))
	}
	for _, spec := range specs {
		status := statusByName[spec.Name]
		status.Name = spec.Name
		appendEvidence(spec, status)
		seen[spec.Name] = struct{}{}
	}
	for _, status := range statuses {
		if _, ok := seen[status.Name]; ok {
			continue
		}
		appendEvidence(containerImage(specs, status.Name), status)
	}
	return result, complete
}

func observeContainer(kind string, status corev1.ContainerStatus, spec corev1.Container) protocol.PodContainerEvidence {
	result := protocol.PodContainerEvidence{
		Name: status.Name, Kind: kind, Image: spec.Image, ImageID: status.ImageID,
		Ready: status.Ready, RestartCount: status.RestartCount, State: "Unknown",
		Requests: resourceQuantities(spec.Resources.Requests), Limits: resourceQuantities(spec.Resources.Limits),
	}
	if spec.RestartPolicy != nil {
		result.RestartPolicy = string(*spec.RestartPolicy)
	}
	switch {
	case status.State.Waiting != nil:
		result.State = "Waiting"
		result.WaitingReason = status.State.Waiting.Reason
	case status.State.Running != nil:
		result.State = "Running"
		if !status.State.Running.StartedAt.IsZero() {
			startedAt := status.State.Running.StartedAt.Time.UTC()
			result.StartedAt = &startedAt
		}
	case status.State.Terminated != nil:
		result.State = "Terminated"
		result.TerminationReason = status.State.Terminated.Reason
		exitCode := status.State.Terminated.ExitCode
		result.ExitCode = &exitCode
		if !status.State.Terminated.StartedAt.IsZero() {
			startedAt := status.State.Terminated.StartedAt.Time.UTC()
			result.StartedAt = &startedAt
		}
		if !status.State.Terminated.FinishedAt.IsZero() {
			finishedAt := status.State.Terminated.FinishedAt.Time.UTC()
			result.FinishedAt = &finishedAt
		}
	}
	if last := status.LastTerminationState.Terminated; last != nil {
		result.LastTerminationReason = last.Reason
		exitCode := last.ExitCode
		result.LastExitCode = &exitCode
		if !last.FinishedAt.IsZero() {
			finishedAt := last.FinishedAt.Time.UTC()
			result.LastFinishedAt = &finishedAt
		}
	}
	return result
}

func containerImage(containers []corev1.Container, name string) corev1.Container {
	for _, container := range containers {
		if container.Name == name {
			return container
		}
	}
	return corev1.Container{Name: name}
}

func resourceQuantities(values corev1.ResourceList) map[string]string {
	if len(values) == 0 {
		return nil
	}
	result := make(map[string]string, len(values))
	for name, quantity := range values {
		result[string(name)] = quantity.String()
	}
	return result
}

func podIssues(pod *corev1.Pod, containers []protocol.PodContainerEvidence, now time.Time) []protocol.PodIssueEvidence {
	issues := map[string]protocol.PodIssueEvidence{}
	add := func(code, severity, state string) {
		if previous, ok := issues[code]; ok && previous.State == "Active" {
			return
		}
		issues[code] = protocol.PodIssueEvidence{Code: code, Severity: severity, State: state}
	}
	prolonged := !pod.CreationTimestamp.IsZero() && now.Sub(pod.CreationTimestamp.Time) >= podSchedulingGrace
	if pod.Status.Phase == corev1.PodPending && prolonged {
		add("Pending", "Warning", "Active")
	}
	if pod.Status.Phase == corev1.PodFailed {
		add("Failed", "Critical", "Active")
	}
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodScheduled && condition.Status == corev1.ConditionFalse && condition.Reason == "Unschedulable" {
			add("Unschedulable", "Critical", "Active")
		}
	}
	var restarts int64
	recentRestart := false
	waiting := false
	for _, container := range containers {
		restarts += int64(container.RestartCount)
		waiting = waiting || container.State == "Waiting"
		if container.LastFinishedAt != nil && !container.LastFinishedAt.IsZero() {
			age := now.Sub(*container.LastFinishedAt)
			if age >= 0 && age <= excessivePodRestartWindow {
				recentRestart = true
			}
		}
		if container.WaitingReason != "" {
			switch container.WaitingReason {
			case "CrashLoopBackOff":
				add("CrashLoopBackOff", "Critical", "Active")
			case "ImagePullBackOff":
				add("ImagePullBackOff", "Critical", "Active")
			case "ErrImagePull":
				add("ErrImagePull", "Critical", "Active")
			case "CreateContainerConfigError":
				add("ContainerConfigError", "Critical", "Active")
			case "CreateContainerError":
				add("ContainerCreateError", "Critical", "Active")
			case "RunContainerError":
				add("ContainerRunError", "Critical", "Active")
			case "ContainerCannotRun":
				add("ContainerCannotRun", "Critical", "Active")
			case "InvalidImageName":
				add("InvalidImageName", "Critical", "Active")
			case "ContainerCreating":
				if prolonged {
					add("ContainerCreating", "Info", "Active")
				}
			case "PodInitializing":
				if prolonged {
					add("PodInitializing", "Info", "Active")
				}
			}
		}
		if container.State == "Terminated" && container.ExitCode != nil && *container.ExitCode != 0 && pod.Status.Phase != corev1.PodSucceeded {
			add("UnexpectedTermination", "Critical", "Active")
			if container.TerminationReason == "Error" {
				add("ContainerError", "Critical", "Active")
			}
		} else if container.LastTerminationReason == "Error" {
			add("ContainerError", "Warning", "Historical")
		}
		if container.TerminationReason == "OOMKilled" {
			add("OOMKilled", "Critical", "Active")
		} else if container.LastTerminationReason == "OOMKilled" {
			state := "Historical"
			if container.State == "Waiting" || container.State == "Terminated" {
				state = "Active"
			}
			add("OOMKilled", "Warning", state)
		}
		if container.Kind == "init" && ((container.State == "Terminated" && container.ExitCode != nil && *container.ExitCode != 0) || container.State == "Waiting" && container.WaitingReason != "") {
			add("InitContainerFailure", "Critical", "Active")
		}
	}
	if restarts >= excessivePodRestartCount {
		state := "Historical"
		if waiting || recentRestart {
			state = "Active"
		}
		add("ExcessiveRestarts", "Warning", state)
	}
	if pod.Status.Phase == corev1.PodRunning && !isPodReady(pod) {
		add("NotReady", "Warning", "Active")
	}
	if pod.DeletionTimestamp != nil && now.Sub(pod.DeletionTimestamp.Time) >= stuckPodTerminationAfter {
		add("StuckTerminating", "Critical", "Active")
	}
	result := make([]protocol.PodIssueEvidence, 0, len(issues))
	for _, issue := range issues {
		result = append(result, issue)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Code < result[j].Code })
	return result
}
