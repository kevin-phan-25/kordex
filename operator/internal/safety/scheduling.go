package safety

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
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

	// Filter affinity-matched peers by taints/tolerations and required pod anti-affinity.
	for i := range affinityMatchedPeers {
		peer := &affinityMatchedPeers[i]
		if !podToleratesNodeTaints(pod, peer) {
			continue
		}
		antiAffinityOK, known := podSatisfiesRequiredAntiAffinity(pod, peer, allPods, nodeList.Items)
		if !known {
			return Block("NoEligibleDestinationNode"), nil
		}
		if antiAffinityOK {
			return Pass(), nil
		}
	}
	return Block("NoEligibleDestinationNode"), nil
}

func podMatchesRequiredNodeConstraints(pod *corev1.Pod, node *corev1.Node) (matched, known bool) {
	for key, expected := range pod.Spec.NodeSelector {
		if node.Labels[key] != expected {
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
		} else if len(term.Namespaces) > 0 {
			for _, ns := range term.Namespaces {
				allowedNS[ns] = true
			}
		} else {
			// NamespaceSelector requires namespace list; fail closed if cross-namespace selector is set.
			return false, false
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
