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

	"kordex.local/api/lifecycle"
)

func TestCheckDestinationEligibilityNegativeAndPositiveCases(t *testing.T) {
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

	makePod := func(name, node string, labels map[string]string) corev1.Pod {
		return corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "demo", Labels: labels},
			Spec:       corev1.PodSpec{NodeName: node},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}
	}

	t.Run("hostNetwork pod blocked before cordon", func(t *testing.T) {
		w1 := readyWorker("worker-1", now)
		w2 := readyWorker("worker-2", now)
		p := makePod("hostnet-0", "worker-1", map[string]string{"app": "hostnet"})
		p.Spec.HostNetwork = true
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(w1, w2, readyLease("worker-1", now), readyLease("worker-2", now)).Build()
		c := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		res, err := c.CheckDestinationEligibility(context.Background(), w1, &p, []corev1.Pod{p})
		if err != nil || res.Allowed || res.Reason != "HostNetworkWorkloadOnTarget" {
			t.Fatalf("got (%+v, %v), want HostNetworkWorkloadOnTarget", res, err)
		}
	})

	t.Run("required node affinity pinning target blocked", func(t *testing.T) {
		w1 := readyWorker("worker-1", now)
		w1.Labels = map[string]string{"kubernetes.io/hostname": "worker-1", "pool": "gpu-a"}
		w2 := readyWorker("worker-2", now)
		w2.Labels = map[string]string{"kubernetes.io/hostname": "worker-2", "pool": "general"}
		p := makePod("aff-0", "worker-1", map[string]string{"app": "aff"})
		p.Spec.Affinity = &corev1.Affinity{
			NodeAffinity: &corev1.NodeAffinity{
				RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{{
						MatchExpressions: []corev1.NodeSelectorRequirement{{
							Key: "pool", Operator: corev1.NodeSelectorOpIn, Values: []string{"gpu-a"},
						}},
					}},
				},
			},
		}
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(w1, w2, readyLease("worker-1", now), readyLease("worker-2", now)).Build()
		c := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		res, err := c.CheckDestinationEligibility(context.Background(), w1, &p, []corev1.Pod{p})
		if err != nil || res.Allowed || res.Reason != "RequiredNodeAffinityBlocksDrain" {
			t.Fatalf("got (%+v, %v), want RequiredNodeAffinityBlocksDrain", res, err)
		}
	})

	t.Run("empty node selector value requires the label to exist", func(t *testing.T) {
		w1 := readyWorker("worker-1", now)
		w2 := readyWorker("worker-2", now)
		p := makePod("empty-selector-0", "worker-1", map[string]string{"app": "empty-selector"})
		p.Spec.NodeSelector = map[string]string{"maintenance.example/eligible": ""}
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(w1, w2, readyLease("worker-1", now), readyLease("worker-2", now)).Build()
		c := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		res, err := c.CheckDestinationEligibility(context.Background(), w1, &p, []corev1.Pod{p})
		if err != nil || res.Allowed || res.Reason != "NoEligibleDestinationNode" {
			t.Fatalf("missing empty-valued label treated as eligible: got (%+v, %v)", res, err)
		}

		w2.Labels = map[string]string{"maintenance.example/eligible": ""}
		reader = fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(w1, w2, readyLease("worker-1", now), readyLease("worker-2", now)).Build()
		c.Reader = reader
		res, err = c.CheckDestinationEligibility(context.Background(), w1, &p, []corev1.Pod{p})
		if err != nil || !res.Allowed {
			t.Fatalf("present empty-valued label rejected: got (%+v, %v)", res, err)
		}
	})

	t.Run("no eligible destination due to peer taint blocked", func(t *testing.T) {
		w1 := readyWorker("worker-1", now)
		w2 := readyWorker("worker-2", now)
		w2.Spec.Taints = []corev1.Taint{{Key: "dedicated", Value: "batch", Effect: corev1.TaintEffectNoSchedule}}
		p := makePod("taint-0", "worker-1", map[string]string{"app": "web"})
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(w1, w2, readyLease("worker-1", now), readyLease("worker-2", now)).Build()
		c := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		res, err := c.CheckDestinationEligibility(context.Background(), w1, &p, []corev1.Pod{p})
		if err != nil || res.Allowed || res.Reason != "NoEligibleDestinationNode" {
			t.Fatalf("got (%+v, %v), want NoEligibleDestinationNode", res, err)
		}
	})

	t.Run("no eligible destination due to required pod anti-affinity blocked", func(t *testing.T) {
		w1 := readyWorker("worker-1", now)
		w1.Labels = map[string]string{"kubernetes.io/hostname": "worker-1"}
		w2 := readyWorker("worker-2", now)
		w2.Labels = map[string]string{"kubernetes.io/hostname": "worker-2"}
		anti := &corev1.Affinity{
			PodAntiAffinity: &corev1.PodAntiAffinity{
				RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
					LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "spread"}},
					TopologyKey:   "kubernetes.io/hostname",
				}},
			},
		}
		p1 := makePod("spread-1", "worker-1", map[string]string{"app": "spread"})
		p1.UID = "u1"
		p1.Spec.Affinity = anti
		p2 := makePod("spread-2", "worker-2", map[string]string{"app": "spread"})
		p2.UID = "u2"
		p2.Spec.Affinity = anti
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(w1, w2, readyLease("worker-1", now), readyLease("worker-2", now)).Build()
		c := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		res, err := c.CheckDestinationEligibility(context.Background(), w1, &p1, []corev1.Pod{p1, p2})
		if err != nil || res.Allowed || res.Reason != "NoEligibleDestinationNode" {
			t.Fatalf("got (%+v, %v), want NoEligibleDestinationNode", res, err)
		}
	})

	t.Run("namespace selector union is not mistaken for explicit namespace list", func(t *testing.T) {
		w1 := readyWorker("worker-1", now)
		w1.Labels = map[string]string{"kubernetes.io/hostname": "worker-1"}
		w2 := readyWorker("worker-2", now)
		w2.Labels = map[string]string{"kubernetes.io/hostname": "worker-2"}
		p := makePod("spread-0", "worker-1", map[string]string{"app": "spread"})
		p.Spec.Affinity = &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
				LabelSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "spread"}},
				Namespaces:        []string{"explicit-ns"},
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "red"}},
				TopologyKey:       "kubernetes.io/hostname",
			}},
		}}
		conflict := makePod("spread-other", "worker-2", map[string]string{"app": "spread"})
		conflict.Namespace = "selector-ns"
		selectedNamespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "selector-ns", Labels: map[string]string{"team": "red"}}}
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(
			w1, w2, readyLease("worker-1", now), readyLease("worker-2", now), selectedNamespace,
		).Build()
		c := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		res, err := c.CheckDestinationEligibility(context.Background(), w1, &p, []corev1.Pod{p, conflict})
		if err != nil || res.Allowed || res.Reason != "NoEligibleDestinationNode" {
			t.Fatalf("got (%+v, %v), want fail-closed result for union namespace selector", res, err)
		}
	})

	t.Run("eligible peer satisfying affinity and taint toleration passes", func(t *testing.T) {
		w1 := readyWorker("worker-1", now)
		w1.Labels = map[string]string{"pool": "dev"}
		w2 := readyWorker("worker-2", now)
		w2.Labels = map[string]string{"pool": "dev"}
		w2.Spec.Taints = []corev1.Taint{{Key: "pool", Value: "dev", Effect: corev1.TaintEffectNoSchedule}}
		p := makePod("web-0", "worker-1", map[string]string{"app": "web"})
		p.Spec.NodeSelector = map[string]string{"pool": "dev"}
		p.Spec.Tolerations = []corev1.Toleration{{Key: "pool", Operator: corev1.TolerationOpEqual, Value: "dev", Effect: corev1.TaintEffectNoSchedule}}
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(w1, w2, readyLease("worker-1", now), readyLease("worker-2", now)).Build()
		c := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		res, err := c.CheckDestinationEligibility(context.Background(), w1, &p, []corev1.Pod{p})
		if err != nil || !res.Allowed {
			t.Fatalf("got (%+v, %v), want Allowed", res, err)
		}
	})

	t.Run("hard topology spread is blocked even when destination appears feasible", func(t *testing.T) {
		w1 := readyWorker("worker-1", now)
		w1.Labels = map[string]string{"topology.kubernetes.io/zone": "zone-a"}
		w2 := readyWorker("worker-2", now)
		w2.Labels = map[string]string{"topology.kubernetes.io/zone": "zone-b"}
		p := makePod("spread-0", "worker-1", map[string]string{"app": "spread"})
		p.Spec.TopologySpreadConstraints = []corev1.TopologySpreadConstraint{{
			MaxSkew: 1, TopologyKey: "topology.kubernetes.io/zone",
			WhenUnsatisfiable: corev1.DoNotSchedule,
			LabelSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "spread"}},
		}}
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(w1, w2, readyLease("worker-1", now), readyLease("worker-2", now)).Build()
		c := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		res, err := c.CheckDestinationEligibility(context.Background(), w1, &p, []corev1.Pod{p})
		if err != nil || res.Allowed || res.Reason != "TopologySpreadConstraintRequiresManualReview" {
			t.Fatalf("got (%+v, %v), want hard-spread fail-closed result", res, err)
		}
	})

	t.Run("hard topology spread is blocked when no eligible domain exists", func(t *testing.T) {
		w1 := readyWorker("worker-1", now)
		w1.Labels = map[string]string{"topology.kubernetes.io/zone": "zone-a"}
		w2 := readyWorker("worker-2", now)
		p := makePod("spread-0", "worker-1", map[string]string{"app": "spread"})
		p.Spec.TopologySpreadConstraints = []corev1.TopologySpreadConstraint{{
			MaxSkew: 1, TopologyKey: "topology.kubernetes.io/zone",
			WhenUnsatisfiable: corev1.DoNotSchedule,
			LabelSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "spread"}},
		}}
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(w1, w2, readyLease("worker-1", now), readyLease("worker-2", now)).Build()
		c := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		res, err := c.CheckDestinationEligibility(context.Background(), w1, &p, []corev1.Pod{p})
		if err != nil || res.Allowed || res.Reason != "TopologySpreadConstraintRequiresManualReview" {
			t.Fatalf("got (%+v, %v), want hard-spread fail-closed result", res, err)
		}
	})

	t.Run("soft topology spread remains eligible", func(t *testing.T) {
		w1 := readyWorker("worker-1", now)
		w2 := readyWorker("worker-2", now)
		p := makePod("spread-0", "worker-1", map[string]string{"app": "spread"})
		p.Spec.TopologySpreadConstraints = []corev1.TopologySpreadConstraint{{
			MaxSkew: 1, TopologyKey: "topology.kubernetes.io/zone",
			WhenUnsatisfiable: corev1.ScheduleAnyway,
			LabelSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "spread"}},
		}}
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(w1, w2, readyLease("worker-1", now), readyLease("worker-2", now)).Build()
		c := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		res, err := c.CheckDestinationEligibility(context.Background(), w1, &p, []corev1.Pod{p})
		if err != nil || !res.Allowed {
			t.Fatalf("got (%+v, %v), want soft spread to remain eligible", res, err)
		}
	})
}

func TestReplacementCapacityUsesPerNodeAllocatableAndEffectiveRequests(t *testing.T) {
	now := time.Now().UTC()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	makePod := func(name, node string, cpu, memory string) corev1.Pod {
		p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "demo", UID: types.UID(name)}, Spec: corev1.PodSpec{NodeName: node}}
		p.Spec.Containers = []corev1.Container{{Name: "work", Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{}}}}
		if cpu != "" {
			p.Spec.Containers[0].Resources.Requests[corev1.ResourceCPU] = resource.MustParse(cpu)
		}
		if memory != "" {
			p.Spec.Containers[0].Resources.Requests[corev1.ResourceMemory] = resource.MustParse(memory)
		}
		return p
	}
	check := func(t *testing.T, nodes []*corev1.Node, pods []corev1.Pod, candidate *corev1.Pod, want string) {
		t.Helper()
		objects := make([]runtime.Object, 0, len(nodes)*2)
		for _, n := range nodes {
			objects = append(objects, n, readyLease(n.Name, now))
		}
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objects...).Build()
		checker := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		result, err := checker.CheckDestinationEligibility(context.Background(), nodes[0], candidate, pods)
		if err != nil || result.Reason != want {
			t.Fatalf("capacity check result=(%+v,%v), want reason %q", result, err, want)
		}
	}

	t.Run("known per-node CPU shortage blocks despite free aggregate cluster capacity", func(t *testing.T) {
		target := readyWorker("target", now)
		peer := readyWorker("peer", now)
		peer.Status.Allocatable[corev1.ResourceCPU] = resource.MustParse("1")
		existing := makePod("bound", "peer", "750m", "512Mi")
		candidate := makePod("replacement", "target", "500m", "512Mi")
		check(t, []*corev1.Node{target, peer}, []corev1.Pod{existing, candidate}, &candidate, "InsufficientReplacementCapacity")
	})

	t.Run("one eligible peer with room is sufficient", func(t *testing.T) {
		target := readyWorker("target", now)
		full := readyWorker("full", now)
		full.Status.Allocatable[corev1.ResourceCPU] = resource.MustParse("1")
		open := readyWorker("open", now)
		existing := makePod("bound", "full", "900m", "512Mi")
		candidate := makePod("replacement", "target", "500m", "512Mi")
		check(t, []*corev1.Node{target, full, open}, []corev1.Pod{existing, candidate}, &candidate, "SafetyPassed")
	})

	t.Run("extended resource shortage blocks", func(t *testing.T) {
		target := readyWorker("target", now)
		peer := readyWorker("peer", now)
		candidate := makePod("gpu", "target", "100m", "128Mi")
		candidate.Spec.Containers[0].Resources.Requests[corev1.ResourceName("example.com/gpu")] = resource.MustParse("1")
		check(t, []*corev1.Node{target, peer}, []corev1.Pod{candidate}, &candidate, "InsufficientReplacementCapacity")
	})

	t.Run("pod capacity limit is enforced", func(t *testing.T) {
		target := readyWorker("target", now)
		peer := readyWorker("peer", now)
		peer.Status.Allocatable[corev1.ResourcePods] = resource.MustParse("2")
		bound := makePod("bound", "peer", "", "")
		candidate := makePod("replacement", "target", "", "")
		check(t, []*corev1.Node{target, peer}, []corev1.Pod{bound, candidate}, &candidate, "SafetyPassed")
		boundTwo := makePod("bound-two", "peer", "", "")
		check(t, []*corev1.Node{target, peer}, []corev1.Pod{bound, boundTwo, candidate}, &candidate, "InsufficientReplacementCapacity")
	})

	t.Run("missing allocatable evidence is unknown", func(t *testing.T) {
		target := readyWorker("target", now)
		peer := readyWorker("peer", now)
		peer.Status.Allocatable = nil
		candidate := makePod("replacement", "target", "100m", "128Mi")
		check(t, []*corev1.Node{target, peer}, []corev1.Pod{candidate}, &candidate, "ReplacementCapacityUnknown")
	})

	t.Run("invalid negative allocatable evidence is unknown", func(t *testing.T) {
		target := readyWorker("target", now)
		peer := readyWorker("peer", now)
		peer.Status.Allocatable[corev1.ResourceCPU] = resource.MustParse("-1")
		candidate := makePod("replacement", "target", "100m", "128Mi")
		check(t, []*corev1.Node{target, peer}, []corev1.Pod{candidate}, &candidate, "ReplacementCapacityUnknown")
	})

	t.Run("zero pod capacity is a known shortage", func(t *testing.T) {
		target := readyWorker("target", now)
		peer := readyWorker("peer", now)
		peer.Status.Allocatable[corev1.ResourcePods] = resource.MustParse("0")
		candidate := makePod("replacement", "target", "100m", "128Mi")
		check(t, []*corev1.Node{target, peer}, []corev1.Pod{candidate}, &candidate, "InsufficientReplacementCapacity")
	})

	t.Run("K3s reserved node is not replacement capacity", func(t *testing.T) {
		target := readyWorker("target", now)
		reserved := readyWorker("reserved", now)
		reserved.Labels = map[string]string{lifecycle.K3sUpgradeOperationLabel: "active-operation"}
		candidate := makePod("replacement", "target", "100m", "128Mi")
		check(t, []*corev1.Node{target, reserved}, []corev1.Pod{candidate}, &candidate, "NoEligibleDestinationNode")
	})

	t.Run("all displaced Pods share one destination resource budget", func(t *testing.T) {
		target := readyWorker("target", now)
		peer := readyWorker("peer", now)
		peer.Status.Allocatable[corev1.ResourceCPU] = resource.MustParse("1")
		first := makePod("first", "target", "600m", "512Mi")
		second := makePod("second", "target", "600m", "512Mi")
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(
			target, peer, readyLease(target.Name, now), readyLease(peer.Name, now),
		).Build()
		checker := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		result, err := checker.CheckReplacementCapacityForWorkloads(
			context.Background(), target, []corev1.Pod{first, second}, []corev1.Pod{first, second},
		)
		if err != nil || result.Allowed || result.Reason != "InsufficientReplacementCapacity" {
			t.Fatalf("shared capacity result=(%+v,%v), want insufficient capacity for 1200m on 1000m", result, err)
		}
	})

	t.Run("deterministic placement uses a second peer instead of double spending the first", func(t *testing.T) {
		target := readyWorker("target", now)
		firstPeer := readyWorker("peer-a", now)
		secondPeer := readyWorker("peer-b", now)
		firstPeer.Status.Allocatable[corev1.ResourceCPU] = resource.MustParse("1")
		secondPeer.Status.Allocatable[corev1.ResourceCPU] = resource.MustParse("1")
		first := makePod("first", "target", "600m", "512Mi")
		second := makePod("second", "target", "600m", "512Mi")
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(
			target, firstPeer, secondPeer, readyLease(target.Name, now),
			readyLease(firstPeer.Name, now), readyLease(secondPeer.Name, now),
		).Build()
		checker := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		result, err := checker.CheckReplacementCapacityForWorkloads(
			context.Background(), target, []corev1.Pod{first, second}, []corev1.Pod{first, second},
		)
		if err != nil || !result.Allowed {
			t.Fatalf("distributed replacement placement result=(%+v,%v), want safe conservative pass", result, err)
		}
	})

	t.Run("aggregate free resources split across peers do not prove a placement", func(t *testing.T) {
		target := readyWorker("target", now)
		cpuPeer := readyWorker("cpu-peer", now)
		memoryPeer := readyWorker("memory-peer", now)
		for _, peer := range []*corev1.Node{cpuPeer, memoryPeer} {
			peer.Status.Allocatable[corev1.ResourceCPU] = resource.MustParse("1")
			peer.Status.Allocatable[corev1.ResourceMemory] = resource.MustParse("1Gi")
		}
		cpuUsed := makePod("cpu-used", "cpu-peer", "700m", "128Mi")
		memoryUsed := makePod("memory-used", "memory-peer", "100m", "800Mi")
		candidate := makePod("replacement", "target", "500m", "512Mi")
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(
			target, cpuPeer, memoryPeer,
			readyLease(target.Name, now), readyLease(cpuPeer.Name, now), readyLease(memoryPeer.Name, now),
		).Build()
		checker := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		result, err := checker.CheckReplacementCapacityForWorkloads(
			context.Background(), target, []corev1.Pod{candidate}, []corev1.Pod{cpuUsed, memoryUsed, candidate},
		)
		if err != nil || result.Allowed || result.Reason != "InsufficientReplacementCapacity" {
			t.Fatalf("fragmented capacity result=(%+v,%v), want no single-node placement", result, err)
		}
	})

	t.Run("hard topology spread remains manual review", func(t *testing.T) {
		target := readyWorker("target", now)
		peer := readyWorker("peer", now)
		candidate := makePod("replacement", "target", "100m", "128Mi")
		candidate.Spec.TopologySpreadConstraints = []corev1.TopologySpreadConstraint{{
			MaxSkew: 1, TopologyKey: corev1.LabelHostname,
			WhenUnsatisfiable: corev1.DoNotSchedule,
			LabelSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
		}}
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(
			target, peer, readyLease(target.Name, now), readyLease(peer.Name, now),
		).Build()
		checker := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		result, err := checker.CheckReplacementCapacityForWorkloads(
			context.Background(), target, []corev1.Pod{candidate}, []corev1.Pod{candidate},
		)
		if err != nil || result.Allowed || result.Reason != "TopologySpreadConstraintRequiresManualReview" {
			t.Fatalf("hard topology result=(%+v,%v), want manual review", result, err)
		}
	})

	t.Run("capacity is rechecked after observed node changes", func(t *testing.T) {
		target := readyWorker("target", now)
		peer := readyWorker("peer", now)
		candidate := makePod("replacement", "target", "500m", "512Mi")
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(
			target, peer, readyLease(target.Name, now), readyLease(peer.Name, now),
		).Build()
		checker := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		if result, err := checker.CheckReplacementCapacityForWorkloads(
			context.Background(), target, []corev1.Pod{candidate}, []corev1.Pod{candidate},
		); err != nil || !result.Allowed {
			t.Fatalf("initial capacity result=(%+v,%v), want pass", result, err)
		}
		peer.Status.Allocatable[corev1.ResourceCPU] = resource.MustParse("250m")
		if err := reader.Status().Update(context.Background(), peer); err != nil {
			t.Fatal(err)
		}
		result, err := checker.CheckReplacementCapacityForWorkloads(
			context.Background(), target, []corev1.Pod{candidate}, []corev1.Pod{candidate},
		)
		if err != nil || result.Allowed || result.Reason != "InsufficientReplacementCapacity" {
			t.Fatalf("changed live capacity result=(%+v,%v), want fail-closed recheck", result, err)
		}
	})

	t.Run("same ReplicaSet owner does not prove a pending Pod replaces a live source", func(t *testing.T) {
		target := readyWorker("target", now)
		peer := readyWorker("peer", now)
		peer.Status.Allocatable[corev1.ResourceCPU] = resource.MustParse("1")
		controller := true
		owner := metav1.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web", UID: "rs-web", Controller: &controller}
		source := makePod("source", "target", "600m", "512Mi")
		source.OwnerReferences = []metav1.OwnerReference{owner}
		pending := makePod("replacement", "", "600m", "512Mi")
		pending.OwnerReferences = []metav1.OwnerReference{owner}
		pending.Status.Phase = corev1.PodPending
		reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(
			target, peer, readyLease(target.Name, now), readyLease(peer.Name, now),
		).Build()
		checker := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
		result, err := checker.CheckReplacementCapacityForWorkloads(
			context.Background(), target, []corev1.Pod{source}, []corev1.Pod{source, pending},
		)
		if err != nil || result.Allowed || result.Reason != "InsufficientReplacementCapacity" {
			t.Fatalf("unbound pending demand was not accounted alongside the live source: result=(%+v,%v)", result, err)
		}
	})
}

func TestEffectivePodRequestsIncludesInitSidecarsOverheadAndPodLevel(t *testing.T) {
	always := corev1.ContainerRestartPolicyAlways
	pod := &corev1.Pod{Spec: corev1.PodSpec{
		Containers: []corev1.Container{{Name: "app", Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("500m")}}}},
		InitContainers: []corev1.Container{
			{Name: "sidecar", RestartPolicy: &always, Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("400m")}}},
			{Name: "init", Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("800m")}}},
		},
		Overhead:  corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m")},
		Resources: &corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("1Gi")}},
	}}
	requests, known := effectivePodRequests(pod)
	if !known {
		t.Fatal("effective Pod resource requests were unexpectedly unknown")
	}
	cpu := requests[corev1.ResourceCPU]
	memory := requests[corev1.ResourceMemory]
	if cpu.Cmp(resource.MustParse("1300m")) != 0 || memory.Cmp(resource.MustParse("1Gi")) != 0 {
		t.Fatalf("effective requests omitted init sidecar, sequential init, overhead, or Pod-level request: known=%t requests=%v", known, requests)
	}
}

func TestPodLevelRequestThenOverheadDoesNotUnderestimateReplacementCapacity(t *testing.T) {
	candidate := &corev1.Pod{Spec: corev1.PodSpec{
		Containers: []corev1.Container{{Name: "app", Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{
			corev1.ResourceCPU: resource.MustParse("500m"),
		}}}},
		Resources: &corev1.ResourceRequirements{Requests: corev1.ResourceList{
			corev1.ResourceCPU: resource.MustParse("1"),
		}},
		Overhead: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("200m")},
	}}
	requests, known := effectivePodRequests(candidate)
	cpuRequest := requests[corev1.ResourceCPU]
	if !known || cpuRequest.Cmp(resource.MustParse("1200m")) != 0 {
		t.Fatalf("effective request=%v known=%t, want 1200m after Pod-level override and overhead", requests, known)
	}

	peer := &corev1.Node{Status: corev1.NodeStatus{Allocatable: corev1.ResourceList{
		corev1.ResourceCPU:    resource.MustParse("1100m"),
		corev1.ResourceMemory: resource.MustParse("1Gi"),
		corev1.ResourcePods:   resource.MustParse("10"),
	}}}
	fits, known := replacementRequestFitsNode(candidate, peer, nil)
	if !known || fits {
		t.Fatalf("replacement capacity fit=%t known=%t, want known insufficient capacity", fits, known)
	}
}

func TestEffectivePodRequestsRejectsNegativeInputsBeforeAggregation(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{
		Containers: []corev1.Container{{Name: "app", Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{
			corev1.ResourceCPU: resource.MustParse("1"),
		}}}},
		InitContainers: []corev1.Container{{Name: "invalid-init", Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{
			corev1.ResourceCPU: resource.MustParse("-500m"),
		}}}},
	}}
	if _, known := effectivePodRequests(pod); known {
		t.Fatal("negative input hidden by aggregation was treated as valid capacity evidence")
	}
}

func TestDestinationScreenBlocksUnsupportedRequiredPodAffinity(t *testing.T) {
	now := time.Now().UTC()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	target := readyWorker("target", now)
	peer := readyWorker("peer", now)
	candidate := &corev1.Pod{Spec: corev1.PodSpec{
		Affinity: &corev1.Affinity{PodAffinity: &corev1.PodAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{TopologyKey: corev1.LabelHostname}},
		}},
	}}
	reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(target, peer, readyLease(target.Name, now), readyLease(peer.Name, now)).Build()
	checker := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
	result, err := checker.CheckDestinationEligibility(context.Background(), target, candidate, nil)
	if err != nil || result.Allowed || result.Reason != "RequiredPodAffinityRequiresManualReview" {
		t.Fatalf("required Pod affinity result=(%+v,%v), want manual-review block", result, err)
	}
}

func TestDestinationScreenAccountsForFixedHostPorts(t *testing.T) {
	now := time.Now().UTC()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	makeCandidate := func(protocol corev1.Protocol, hostIP string) *corev1.Pod {
		return &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Ports: []corev1.ContainerPort{{HostPort: 8080, Protocol: protocol, HostIP: hostIP}}}}}}
	}
	for _, tc := range []struct {
		name          string
		used          corev1.ContainerPort
		initContainer bool
		restartable   bool
		candidateIP   string
		want          string
	}{
		{name: "same host port conflicts", used: corev1.ContainerPort{HostPort: 8080, Protocol: corev1.ProtocolTCP}, want: "InsufficientReplacementCapacity"},
		{name: "different protocol is independent", used: corev1.ContainerPort{HostPort: 8080, Protocol: corev1.ProtocolUDP}, want: "SafetyPassed"},
		{name: "disjoint explicit host IPs are independent", used: corev1.ContainerPort{HostPort: 8080, Protocol: corev1.ProtocolTCP, HostIP: "192.0.2.10"}, candidateIP: "192.0.2.11", want: "SafetyPassed"},
		{name: "restartable init sidecar reserves its host port", used: corev1.ContainerPort{HostPort: 8080, Protocol: corev1.ProtocolTCP}, initContainer: true, restartable: true, want: "InsufficientReplacementCapacity"},
		{name: "completed init container host port is not a steady-state conflict", used: corev1.ContainerPort{HostPort: 8080, Protocol: corev1.ProtocolTCP}, initContainer: true, want: "SafetyPassed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := readyWorker("target", now)
			peer := readyWorker("peer", now)
			used := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "port-user", Namespace: "demo"}, Spec: corev1.PodSpec{NodeName: peer.Name}}
			container := corev1.Container{Ports: []corev1.ContainerPort{tc.used}}
			if tc.initContainer {
				if tc.restartable {
					restartPolicy := corev1.ContainerRestartPolicyAlways
					container.RestartPolicy = &restartPolicy
				}
				used.Spec.InitContainers = []corev1.Container{container}
			} else {
				used.Spec.Containers = []corev1.Container{container}
			}
			candidate := makeCandidate(corev1.ProtocolTCP, tc.candidateIP)
			objects := []runtime.Object{target, peer, readyLease(target.Name, now), readyLease(peer.Name, now)}
			reader := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objects...).Build()
			checker := Checker{Reader: reader, API: readyAPIServer{}, Now: func() time.Time { return now }}
			result, err := checker.CheckDestinationEligibility(context.Background(), target, candidate, []corev1.Pod{*used})
			if err != nil || result.Reason != tc.want {
				t.Fatalf("host-port result=(%+v,%v), want %q", result, err, tc.want)
			}
		})
	}
}
