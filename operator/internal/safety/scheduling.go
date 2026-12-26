package safety

import (
	"context"
	"sort"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"kordex.local/api/lifecycle"
)

// CheckDestinationEligibility verifies that a candidate pod can be rescheduled
// onto at least one healthy, schedulable non-control-plane peer worker before
// the target node is cordoned or drained.
func (c *Checker) CheckDestinationEligibility(ctx context.Context, target *corev1.Node, pod *corev1.Pod, allPods []corev1.Pod) (Result, error) {
	if pod == nil {
		return Block("ReplacementCapacityUnknown"), nil
	}
	return c.CheckReplacementCapacityForWorkloads(ctx, target, []corev1.Pod{*pod}, allPods)
}

// CheckReplacementCapacityForWorkloads screens all displaced Pods together so
// separate per-Pod checks cannot each spend the same unallocated resources.
// Placements are deterministic and conservative; a pass is not a scheduler
// guarantee and actual scheduling remains authoritative.
func (c *Checker) CheckReplacementCapacityForWorkloads(
	ctx context.Context, target *corev1.Node, candidates, allPods []corev1.Pod,
) (Result, error) {
	if len(candidates) == 0 {
		return Pass(), nil
	}
	if target == nil || len(candidates) > 128 {
		return Block("ReplacementCapacityUnknown"), nil
	}
	var nodeList corev1.NodeList
	if err := c.Reader.List(ctx, &nodeList); err != nil {
		return Result{}, err
	}
	peers := make([]corev1.Node, 0, len(nodeList.Items))
	for i := range nodeList.Items {
		peer := &nodeList.Items[i]
		if peer.Name == target.Name || ControlPlane(peer) || peer.Spec.Unschedulable ||
			peer.Labels[lifecycle.K3sUpgradeOperationLabel] != "" {
			continue
		}
		ready, err := c.NodeReady(ctx, peer)
		if err != nil {
			return Result{}, err
		}
		if ready.Allowed {
			peers = append(peers, *peer)
		}
	}
	if len(peers) == 0 {
		return Block("NoEligibleDestinationNode"), nil
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].Name < peers[j].Name })
	workloads := append([]corev1.Pod(nil), candidates...)
	workloadKeys := make(map[string]struct{}, len(workloads))
	for i := range workloads {
		workloadKeys[replacementPodKey(&workloads[i])] = struct{}{}
	}
	// Unbound Pending Pods already consume scheduler capacity even though they
	// have no NodeName yet. Count them as separate demand; owner references do
	// not prove that a pending Pod replaces a particular still-running source.
	for i := range allPods {
		pod := &allPods[i]
		if pod.Spec.NodeName != "" || pod.Status.Phase != corev1.PodPending || pod.DeletionTimestamp != nil {
			continue
		}
		key := replacementPodKey(pod)
		if _, exists := workloadKeys[key]; exists {
			continue
		}
		workloadKeys[key] = struct{}{}
		workloads = append(workloads, *pod.DeepCopy())
		if len(workloads) > 128 {
			return Block("ReplacementCapacityUnknown"), nil
		}
	}
	sort.Slice(workloads, func(i, j int) bool {
		left := workloads[i].Namespace + "/" + workloads[i].Name + "/" + string(workloads[i].UID)
		right := workloads[j].Namespace + "/" + workloads[j].Name + "/" + string(workloads[j].UID)
		return left < right
	})
	type placement struct {
		pod   corev1.Pod
		peers []corev1.Node
	}
	placements := make([]placement, 0, len(workloads))
	for i := range workloads {
		pod := workloads[i]
		if pod.Spec.HostNetwork {
			return Block("HostNetworkWorkloadOnTarget"), nil
		}
		for _, constraint := range pod.Spec.TopologySpreadConstraints {
			if constraint.WhenUnsatisfiable != corev1.ScheduleAnyway {
				return Block("TopologySpreadConstraintRequiresManualReview"), nil
			}
		}
		if pod.Spec.Affinity != nil && pod.Spec.Affinity.PodAffinity != nil &&
			len(pod.Spec.Affinity.PodAffinity.RequiredDuringSchedulingIgnoredDuringExecution) != 0 {
			return Block("RequiredPodAffinityRequiresManualReview"), nil
		}
		requiredNodeAffinity := pod.Spec.Affinity != nil && pod.Spec.Affinity.NodeAffinity != nil &&
			pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution != nil &&
			len(pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms) > 0
		eligible := make([]corev1.Node, 0, len(peers))
		for j := range peers {
			peer := &peers[j]
			matched, known := podMatchesRequiredNodeConstraints(&pod, peer)
			if !known {
				if requiredNodeAffinity {
					return Block("RequiredNodeAffinityBlocksDrain"), nil
				}
				return Block("NoEligibleDestinationNode"), nil
			}
			if matched && podToleratesNodeTaints(&pod, peer) {
				eligible = append(eligible, *peer)
			}
		}
		if len(eligible) == 0 {
			if requiredNodeAffinity {
				return Block("RequiredNodeAffinityBlocksDrain"), nil
			}
			return Block("NoEligibleDestinationNode"), nil
		}
		placements = append(placements, placement{pod: pod, peers: eligible})
	}
	sort.Slice(placements, func(i, j int) bool {
		if len(placements[i].peers) != len(placements[j].peers) {
			return len(placements[i].peers) < len(placements[j].peers)
		}
		left := placements[i].pod.Namespace + "/" + placements[i].pod.Name + "/" + string(placements[i].pod.UID)
		right := placements[j].pod.Namespace + "/" + placements[j].pod.Name + "/" + string(placements[j].pod.UID)
		return left < right
	})
	simulatedPods := make([]corev1.Pod, 0, len(allPods)+len(workloads))
	for i := range allPods {
		pod := &allPods[i]
		if _, isDisplaced := workloadKeys[replacementPodKey(pod)]; isDisplaced && pod.Spec.NodeName == target.Name {
			continue
		}
		simulatedPods = append(simulatedPods, *pod.DeepCopy())
	}
	unknownCapacity, knownInsufficientCapacity, knownPlacementConflict := false, false, false
	for i := range placements {
		placed := false
		for j := range placements[i].peers {
			peer := &placements[i].peers[j]
			antiAffinityOK, known := podSatisfiesRequiredAntiAffinity(&placements[i].pod, peer, simulatedPods, nodeList.Items)
			if !known {
				return Block("NoEligibleDestinationNode"), nil
			}
			reverseAntiAffinityOK, known := podSatisfiesExistingRequiredAntiAffinity(
				&placements[i].pod, peer, simulatedPods, nodeList.Items,
			)
			if !known {
				return Block("NoEligibleDestinationNode"), nil
			}
			if !antiAffinityOK || !reverseAntiAffinityOK {
				knownPlacementConflict = true
				continue
			}
			if hostPortConflict(&placements[i].pod, peer, simulatedPods) {
				knownInsufficientCapacity = true
				continue
			}
			fits, known := replacementRequestFitsNode(&placements[i].pod, peer, simulatedPods)
			if !fits {
				if known {
					knownInsufficientCapacity = true
				} else {
					unknownCapacity = true
				}
				continue
			}
			assigned := placements[i].pod.DeepCopy()
			assigned.Spec.NodeName = peer.Name
			assigned.Status.Phase = corev1.PodPending
			simulatedPods = append(simulatedPods, *assigned)
			placed = true
			break
		}
		if !placed {
			if unknownCapacity {
				return Block("ReplacementCapacityUnknown"), nil
			}
			if knownInsufficientCapacity {
				return Block("InsufficientReplacementCapacity"), nil
			}
			if knownPlacementConflict {
				return Block("NoEligibleDestinationNode"), nil
			}
			return Block("NoEligibleDestinationNode"), nil
		}
	}
	return Pass(), nil
}

// Kubernetes' required pod anti-affinity is symmetric at scheduling time. Check
// existing and provisionally placed Pods too, and fail closed when a namespace
// selector would require namespace-label evidence this screen does not collect.
func podSatisfiesExistingRequiredAntiAffinity(
	candidate *corev1.Pod, peer *corev1.Node, allPods []corev1.Pod, allNodes []corev1.Node,
) (ok, known bool) {
	if candidate == nil || peer == nil {
		return false, false
	}
	nodeByName := make(map[string]*corev1.Node, len(allNodes))
	for i := range allNodes {
		nodeByName[allNodes[i].Name] = &allNodes[i]
	}
	for i := range allPods {
		other := &allPods[i]
		if other.UID == candidate.UID || Complete(other) || other.DeletionTimestamp != nil || other.Spec.NodeName == "" {
			continue
		}
		terms := []corev1.PodAffinityTerm(nil)
		if other.Spec.Affinity != nil && other.Spec.Affinity.PodAntiAffinity != nil {
			terms = other.Spec.Affinity.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution
		}
		if len(terms) == 0 {
			continue
		}
		otherNode := nodeByName[other.Spec.NodeName]
		if otherNode == nil {
			return false, false
		}
		for _, term := range terms {
			if term.TopologyKey == "" {
				return false, false
			}
			selector, err := metav1.LabelSelectorAsSelector(term.LabelSelector)
			if err != nil {
				return false, false
			}
			if !selector.Matches(labels.Set(candidate.Labels)) {
				continue
			}
			if term.NamespaceSelector != nil {
				return false, false
			}
			namespaceMatches := len(term.Namespaces) == 0 && candidate.Namespace == other.Namespace
			for _, namespace := range term.Namespaces {
				namespaceMatches = namespaceMatches || namespace == candidate.Namespace
			}
			if !namespaceMatches {
				continue
			}
			peerValue, peerHasKey := peer.Labels[term.TopologyKey]
			if !peerHasKey && term.TopologyKey == corev1.LabelHostname {
				peerValue, peerHasKey = peer.Name, peer.Name != ""
			}
			otherValue, otherHasKey := otherNode.Labels[term.TopologyKey]
			if !otherHasKey && term.TopologyKey == corev1.LabelHostname {
				otherValue, otherHasKey = otherNode.Name, otherNode.Name != ""
			}
			if !peerHasKey || !otherHasKey {
				return false, false
			}
			if peerValue == otherValue {
				return false, true
			}
		}
	}
	return true, true
}

func replacementPodKey(pod *corev1.Pod) string {
	if pod == nil {
		return ""
	}
	if pod.UID != "" {
		return string(pod.UID)
	}
	return pod.Namespace + "/" + pod.Name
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
