package safety

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"kordex.local/api/lifecycle"
)

// CheckDestinationEligibility verifies that a candidate pod can be rescheduled
// onto at least one healthy, schedulable non-control-plane peer worker before
// the target node is cordoned or drained.
func (c *Checker) CheckDestinationEligibility(ctx context.Context, target *corev1.Node, pod *corev1.Pod, allPods []corev1.Pod) (Result, error) {
	if pod.Spec.HostNetwork {
		return Block("HostNetworkWorkloadOnTarget"), nil
	}
	// The destination check is intentionally conservative: Kordex does not yet
	// reproduce Kubernetes' topology-spread scheduler plugin. A hard
	// DoNotSchedule constraint can make a replacement infeasible even when
	// node selectors, affinity, taints, and anti-affinity all match. Block
	// before cordon/eviction rather than infer schedulability or rewrite policy.
	for _, constraint := range pod.Spec.TopologySpreadConstraints {
		if constraint.WhenUnsatisfiable != corev1.ScheduleAnyway {
			return Block("TopologySpreadConstraintRequiresManualReview"), nil
		}
	}
	if pod.Spec.Affinity != nil && pod.Spec.Affinity.PodAffinity != nil &&
		len(pod.Spec.Affinity.PodAffinity.RequiredDuringSchedulingIgnoredDuringExecution) != 0 {
		// Required pod affinity depends on namespace selectors and topology
		// domains. Until this checker models those scheduler semantics, do not
		// treat a resource-fit result as proof that a replacement can schedule.
		return Block("RequiredPodAffinityRequiresManualReview"), nil
	}
	var nodeList corev1.NodeList
	if err := c.Reader.List(ctx, &nodeList); err != nil {
		return Result{}, err
	}
	peers := make([]corev1.Node, 0, len(nodeList.Items))
	for i := range nodeList.Items {
		peer := &nodeList.Items[i]
		if peer.Name == target.Name || ControlPlane(peer) || peer.Spec.Unschedulable {
			continue
		}
		readyRes, err := c.NodeReady(ctx, peer)
		if err != nil {
			return Result{}, err
		}
		if readyRes.Allowed {
			peers = append(peers, *peer)
		}
	}
	if len(peers) == 0 {
		return Block("NoEligibleDestinationNode"), nil
	}

	hasRequiredNodeAffinity := pod.Spec.Affinity != nil &&
		pod.Spec.Affinity.NodeAffinity != nil &&
		pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution != nil &&
		len(pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms) > 0

	affinityMatchedPeers := make([]corev1.Node, 0, len(peers))
	for i := range peers {
		matched, known := podMatchesRequiredNodeConstraints(pod, &peers[i])
		if !known {
			if hasRequiredNodeAffinity {
				return Block("RequiredNodeAffinityBlocksDrain"), nil
			}
			return Block("NoEligibleDestinationNode"), nil
		}
		if matched {
			affinityMatchedPeers = append(affinityMatchedPeers, peers[i])
		}
	}
	if len(affinityMatchedPeers) == 0 {
		if hasRequiredNodeAffinity {
			return Block("RequiredNodeAffinityBlocksDrain"), nil
		}
		return Block("NoEligibleDestinationNode"), nil
	}

	// Filter affinity-matched peers by taints/tolerations, required pod
	// anti-affinity, durable K3s reservations, and per-node scheduler requests.
	unknownCapacity := false
	knownInsufficientCapacity := false
	for i := range affinityMatchedPeers {
		peer := &affinityMatchedPeers[i]
		if peer.Labels[lifecycle.K3sUpgradeOperationLabel] != "" {
			continue
		}
		if !podToleratesNodeTaints(pod, peer) {
			continue
		}
		antiAffinityOK, known := podSatisfiesRequiredAntiAffinity(pod, peer, allPods, nodeList.Items)
		if !known {
			return Block("NoEligibleDestinationNode"), nil
		}
		if antiAffinityOK {
			if hostPortConflict(pod, peer, allPods) {
				knownInsufficientCapacity = true
				continue
			}
			fits, known := replacementRequestFitsNode(pod, peer, allPods)
			if fits {
				return Pass(), nil
			}
			if !known {
				unknownCapacity = true
			} else {
				knownInsufficientCapacity = true
			}
		}
	}
	if unknownCapacity {
		return Block("ReplacementCapacityUnknown"), nil
	}
	if knownInsufficientCapacity {
		return Block("InsufficientReplacementCapacity"), nil
	}
	return Block("NoEligibleDestinationNode"), nil
}

// hostPortConflict mirrors the scheduler's fixed host-port exclusion for app
// containers and restartable init sidecars. Kubernetes defaults HostPort for
// host-network Pods before the Pod is persisted.
func hostPortConflict(candidate *corev1.Pod, node *corev1.Node, allPods []corev1.Pod) bool {
	if candidate == nil || node == nil {
		return true
	}
	requested := podHostPorts(candidate)
	if len(requested) == 0 {
		return false
	}
	for i := range allPods {
		pod := &allPods[i]
		if pod.Spec.NodeName != node.Name || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		for _, used := range podHostPorts(pod) {
			for _, want := range requested {
				if used.protocol == want.protocol && used.port == want.port &&
					(used.hostIP == "" || want.hostIP == "" || used.hostIP == want.hostIP) {
					return true
				}
			}
		}
	}
	return false
}

type hostPort struct {
	hostIP   string
	protocol corev1.Protocol
	port     int32
}

func podHostPorts(pod *corev1.Pod) []hostPort {
	if pod == nil {
		return nil
	}
	ports := make([]hostPort, 0)
	appendPorts := func(containers []corev1.Container) {
		for i := range containers {
			for _, containerPort := range containers[i].Ports {
				if containerPort.HostPort <= 0 {
					continue
				}
				protocol := containerPort.Protocol
				if protocol == "" {
					protocol = corev1.ProtocolTCP
				}
				ports = append(ports, hostPort{hostIP: containerPort.HostIP, protocol: protocol, port: containerPort.HostPort})
			}
		}
	}
	restartableInit := make([]corev1.Container, 0, len(pod.Spec.InitContainers))
	for i := range pod.Spec.InitContainers {
		container := &pod.Spec.InitContainers[i]
		if container.RestartPolicy != nil && *container.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			restartableInit = append(restartableInit, *container)
		}
	}
	appendPorts(restartableInit)
	appendPorts(pod.Spec.Containers)
	return ports
}

// replacementRequestFitsNode is a conservative request-based screening
// approximation of Kubernetes NodeResourcesFit. It never credits preemption,
// ignores neither currently bound pods nor durable K3s reservations, and
// reports incomplete capacity evidence as unknown. A pass is not proof of
// actual scheduling or workload recovery; the scheduler and post-drain
// verification remain authoritative.
func replacementRequestFitsNode(candidate *corev1.Pod, node *corev1.Node, allPods []corev1.Pod) (fits, known bool) {
	if candidate == nil || node == nil || len(node.Status.Allocatable) == 0 {
		return false, false
	}
	candidateRequests, ok := effectivePodRequests(candidate)
	if !ok {
		return false, false
	}
	used := corev1.ResourceList{}
	boundPods := int64(0)
	for i := range allPods {
		pod := &allPods[i]
		if (candidate.UID != "" && pod.UID == candidate.UID) || pod.Spec.NodeName != node.Name || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		boundPods++
		requests, valid := effectivePodRequests(pod)
		if !valid {
			return false, false
		}
		addResourceList(used, requests)
	}
	maxPods, hasPodLimit := node.Status.Allocatable[corev1.ResourcePods]
	if !hasPodLimit || maxPods.Sign() < 0 {
		return false, false
	}
	maxPodCount, integral := maxPods.AsInt64()
	if !integral {
		return false, false
	}
	if boundPods+1 > maxPodCount {
		return false, true
	}
	for name, request := range candidateRequests {
		if request.Sign() < 0 {
			return false, false
		}
		allocatable, present := node.Status.Allocatable[name]
		if !present {
			// CPU and memory missing from Allocatable indicates incomplete Node
			// evidence; other absent resources are known to have no advertised
			// capacity on this node.
			if name == corev1.ResourceCPU || name == corev1.ResourceMemory {
				return false, false
			}
			if request.Sign() > 0 {
				return false, true
			}
			continue
		}
		if allocatable.Sign() < 0 {
			return false, false
		}
		available := allocatable.DeepCopy()
		if current, present := used[name]; present {
			available.Sub(current)
		}
		available.Sub(request)
		if available.Sign() < 0 {
			return false, true
		}
	}
	return true, true
}

// effectivePodRequests follows scheduler accounting for app containers,
// sequential init containers (including restartable init sidecars), pod
// overhead, and pod-level resource requests. Pod-level requests are combined
// conservatively with the computed container request using the larger value.
func effectivePodRequests(pod *corev1.Pod) (corev1.ResourceList, bool) {
	if pod == nil {
		return nil, false
	}
	appRequests := corev1.ResourceList{}
	for i := range pod.Spec.Containers {
		requests := pod.Spec.Containers[i].Resources.Requests
		if !nonnegativeResourceList(requests) {
			return nil, false
		}
		addResourceList(appRequests, requests)
	}

	restartableInitRequests := corev1.ResourceList{}
	initPeak := corev1.ResourceList{}
	for i := range pod.Spec.InitContainers {
		container := &pod.Spec.InitContainers[i]
		if !nonnegativeResourceList(container.Resources.Requests) {
			return nil, false
		}
		peak := copyResourceList(restartableInitRequests)
		addResourceList(peak, container.Resources.Requests)
		maxResourceList(initPeak, peak)
		if container.RestartPolicy != nil && *container.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			addResourceList(restartableInitRequests, container.Resources.Requests)
		}
	}
	steadyState := copyResourceList(appRequests)
	addResourceList(steadyState, restartableInitRequests)
	requests := copyResourceList(steadyState)
	maxResourceList(requests, initPeak)
	if pod.Spec.Resources != nil {
		if !nonnegativeResourceList(pod.Spec.Resources.Requests) {
			return nil, false
		}
		for name, podRequest := range pod.Spec.Resources.Requests {
			if current, exists := requests[name]; !exists || current.Cmp(podRequest) < 0 {
				requests[name] = podRequest.DeepCopy()
			}
		}
	}
	// Kubernetes applies the Pod-level request override before adding Pod
	// overhead. Adding overhead before taking this maximum can undercount when
	// the Pod-level request exceeds the container-derived request.
	if !nonnegativeResourceList(pod.Spec.Overhead) {
		return nil, false
	}
	addResourceList(requests, pod.Spec.Overhead)
	for _, quantity := range requests {
		if quantity.Sign() < 0 {
			return nil, false
		}
	}
	return requests, true
}

func nonnegativeResourceList(resources corev1.ResourceList) bool {
	for _, quantity := range resources {
		if quantity.Sign() < 0 {
			return false
		}
	}
	return true
}

func copyResourceList(source corev1.ResourceList) corev1.ResourceList {
	copy := corev1.ResourceList{}
	for name, quantity := range source {
		copy[name] = quantity.DeepCopy()
	}
	return copy
}

func addResourceList(destination, source corev1.ResourceList) {
	for name, quantity := range source {
		current := destination[name]
		current.Add(quantity)
		destination[name] = current
	}
}

func maxResourceList(destination, candidate corev1.ResourceList) {
	for name, quantity := range candidate {
		if current, exists := destination[name]; !exists || current.Cmp(quantity) < 0 {
			destination[name] = quantity.DeepCopy()
		}
	}
}

func podMatchesRequiredNodeConstraints(pod *corev1.Pod, node *corev1.Node) (matched, known bool) {
	nodeLabels := labels.Set(node.Labels)
	for key, expected := range pod.Spec.NodeSelector {
		actual, exists := nodeLabels.Lookup(key)
		if !exists || actual != expected {
			return false, true
		}
	}
	if pod.Spec.Affinity == nil || pod.Spec.Affinity.NodeAffinity == nil ||
		pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution == nil {
		return true, true
	}
	terms := pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if len(terms) == 0 {
		return false, true
	}
	values := map[string]string{"metadata.name": node.Name}
	for k, v := range node.Labels {
		values[k] = v
	}
	for _, term := range terms {
		if len(term.MatchExpressions) == 0 && len(term.MatchFields) == 0 {
			continue
		}
		reqs := make([]metav1.LabelSelectorRequirement, 0, len(term.MatchExpressions)+len(term.MatchFields))
		for _, expr := range term.MatchExpressions {
			switch expr.Operator {
			case corev1.NodeSelectorOpIn, corev1.NodeSelectorOpNotIn, corev1.NodeSelectorOpExists, corev1.NodeSelectorOpDoesNotExist:
				reqs = append(reqs, metav1.LabelSelectorRequirement{
					Key:      expr.Key,
					Operator: metav1.LabelSelectorOperator(expr.Operator),
					Values:   expr.Values,
				})
			default:
				// Conservative fail-closed on Gt/Lt numeric operators unless explicitly supported.
				return false, false
			}
		}
		for _, field := range term.MatchFields {
			if field.Key != "metadata.name" {
				return false, false
			}
			reqs = append(reqs, metav1.LabelSelectorRequirement{
				Key:      field.Key,
				Operator: metav1.LabelSelectorOperator(field.Operator),
				Values:   field.Values,
			})
		}
		sel, err := metav1.LabelSelectorAsSelector(&metav1.LabelSelector{MatchExpressions: reqs})
		if err != nil {
			return false, false
		}
		if sel.Matches(labels.Set(values)) {
			return true, true
		}
	}
	return false, true
}

func podToleratesNodeTaints(pod *corev1.Pod, node *corev1.Node) bool {
	for _, taint := range node.Spec.Taints {
		if taint.Effect != corev1.TaintEffectNoSchedule && taint.Effect != corev1.TaintEffectNoExecute {
			continue
		}
		if !tolerationsMatchTaint(pod.Spec.Tolerations, taint) {
			return false
		}
	}
	return true
}

func tolerationsMatchTaint(tolerations []corev1.Toleration, taint corev1.Taint) bool {
	for _, tol := range tolerations {
		if tol.Effect != "" && tol.Effect != taint.Effect {
			continue
		}
		if tol.Operator == corev1.TolerationOpExists && tol.Key == "" {
			return true
		}
		if tol.Key != taint.Key {
			continue
		}
		if tol.Operator == corev1.TolerationOpExists {
			return true
		}
		if (tol.Operator == "" || tol.Operator == corev1.TolerationOpEqual) && tol.Value == taint.Value {
			return true
		}
	}
	return false
}

func podSatisfiesRequiredAntiAffinity(pod *corev1.Pod, peer *corev1.Node, allPods []corev1.Pod, allNodes []corev1.Node) (ok, known bool) {
	if pod.Spec.Affinity == nil || pod.Spec.Affinity.PodAntiAffinity == nil ||
		len(pod.Spec.Affinity.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution) == 0 {
		return true, true
	}
	nodeByName := make(map[string]*corev1.Node, len(allNodes))
	for i := range allNodes {
		nodeByName[allNodes[i].Name] = &allNodes[i]
	}
	for _, term := range pod.Spec.Affinity.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution {
		if term.TopologyKey == "" {
			return false, false
		}
		peerDomain, hasDomain := peer.Labels[term.TopologyKey]
		if !hasDomain && term.TopologyKey == "kubernetes.io/hostname" {
			peerDomain = peer.Name
			hasDomain = true
		}
		if !hasDomain {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(term.LabelSelector)
		if err != nil {
			return false, false
		}
		allowedNS := map[string]bool{}
		if len(term.Namespaces) == 0 && term.NamespaceSelector == nil {
			allowedNS[pod.Namespace] = true
		} else if term.NamespaceSelector != nil {
			// NamespaceSelector applies to the union of matching namespaces
			// and Namespaces. This screen does not read namespace labels, so it
			// cannot safely decide whether a conflicting pod is selected even
			// when Namespaces is populated. Fail closed instead of treating the
			// explicit list as the complete namespace set.
			return false, false
		} else if len(term.Namespaces) > 0 {
			for _, ns := range term.Namespaces {
				allowedNS[ns] = true
			}
		}
		for i := range allPods {
			other := &allPods[i]
			if other.UID == pod.UID || Complete(other) || !other.DeletionTimestamp.IsZero() || other.Spec.NodeName == "" {
				continue
			}
			if !allowedNS[other.Namespace] || !sel.Matches(labels.Set(other.Labels)) {
				continue
			}
			otherNode := nodeByName[other.Spec.NodeName]
			if otherNode == nil {
				continue
			}
			otherDomain, okDomain := otherNode.Labels[term.TopologyKey]
			if !okDomain && term.TopologyKey == "kubernetes.io/hostname" {
				otherDomain = otherNode.Name
				okDomain = true
			}
			if okDomain && otherDomain == peerDomain {
				return false, true
			}
		}
	}
	return true, true
}
