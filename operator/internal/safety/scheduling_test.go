package safety

import (
	"context"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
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
