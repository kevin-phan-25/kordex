package admission

import (
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	"kordex.local/api/lifecycle"
	"kordex.local/api/protocol"
	"kordex.local/operator/internal/execution"
)

func safeSUCTemplateFixture() corev1.PodTemplateSpec {
	return corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app.kubernetes.io/name": "system-upgrade-controller"}},
		Spec: corev1.PodSpec{
			ServiceAccountName: "system-upgrade",
			Containers: []corev1.Container{{
				Name:  "system-upgrade-controller",
				Image: "registry.example.invalid/kordex/suc@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				SecurityContext: &corev1.SecurityContext{
					RunAsNonRoot: ptr.To(true), AllowPrivilegeEscalation: ptr.To(false),
					Capabilities:   &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
					SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
				},
			}},
		},
	}
}

func TestSafeSUCControllerTemplateRejectsAmbiguousSecuritySettings(t *testing.T) {
	base := safeSUCTemplateFixture()
	if !safeSUCControllerTemplate(&base) {
		t.Fatal("valid pinned SUC controller template was rejected")
	}
	cases := []struct {
		name  string
		setup func(*corev1.PodTemplateSpec)
	}{
		{name: "truthy numeric", setup: func(p *corev1.PodTemplateSpec) {
			p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "ALLOW_USER_DEFINED_SECURITY_CONTEXT", Value: "1"}}
		}},
		{name: "truthy uppercase", setup: func(p *corev1.PodTemplateSpec) {
			p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "ALLOW_USER_DEFINED_SECURITY_CONTEXT", Value: "TRUE"}}
		}},
		{name: "empty value", setup: func(p *corev1.PodTemplateSpec) {
			p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "ALLOW_USER_DEFINED_SECURITY_CONTEXT", Value: ""}}
		}},
		{name: "value from", setup: func(p *corev1.PodTemplateSpec) {
			p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "ALLOW_USER_DEFINED_SECURITY_CONTEXT", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "unsafe"}, Key: "value"}}}}
		}},
		{name: "job setting from", setup: func(p *corev1.PodTemplateSpec) {
			p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "SYSTEM_UPGRADE_JOB_BACKOFF_LIMIT", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "unsafe"}, Key: "value"}}}}
		}},
		{name: "leader election enabled", setup: func(p *corev1.PodTemplateSpec) {
			p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "SYSTEM_UPGRADE_CONTROLLER_LEADER_ELECT", Value: "true"}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			candidate := base.DeepCopy()
			tc.setup(candidate)
			if safeSUCControllerTemplate(candidate) {
				t.Fatal("unsafe controller settings were accepted")
			}
		})
	}
	allowedFalse := base.DeepCopy()
	allowedFalse.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "ALLOW_USER_DEFINED_SECURITY_CONTEXT", Value: "false"}}
	if !safeSUCControllerTemplate(allowedFalse) {
		t.Fatal("explicitly disabled user-defined security contexts were rejected")
	}
}

func TestSUCJobCleanupPrincipalsAreExplicit(t *testing.T) {
	operator := "system:serviceaccount:kordex-system:kordex-operator"
	suc := "system:serviceaccount:system-upgrade:system-upgrade"
	jobController := "system:serviceaccount:kube-system:job-controller"
	ttlController := K3sTTLAfterFinishedControllerUser
	cases := []struct {
		name          string
		principal     string
		configuredTTL bool
		want          bool
	}{
		{name: "operator", principal: operator, want: true},
		{name: "SUC controller", principal: suc, want: true},
		{name: "configured Job controller", principal: jobController, want: true},
		{name: "configured TTL after finished controller", principal: ttlController, configuredTTL: true, want: true},
		{name: "unrelated service account", principal: "system:serviceaccount:kube-system:other", want: false},
		{name: "unconfigured TTL controller", principal: ttlController, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			configuredTTL := ""
			if tc.configuredTTL {
				configuredTTL = ttlController
			}
			if got := isSUCJobCleanupPrincipalAllowed(tc.principal, operator, suc, jobController, configuredTTL); got != tc.want {
				t.Fatalf("cleanup principal allowed = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestK3sPrivilegedPodClassificationFailsClosed(t *testing.T) {
	if !k3sPrivilegedPod(corev1.PodSpec{}) {
		t.Fatal("empty/default PodSpec was not treated as unsafe")
	}
	nonRoot := true
	noEscalation := false
	base := corev1.PodSpec{
		SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: &nonRoot},
		Containers:      []corev1.Container{{Name: "worker", Image: "example.invalid/safe", SecurityContext: &corev1.SecurityContext{RunAsNonRoot: &nonRoot, AllowPrivilegeEscalation: &noEscalation}}},
	}
	if k3sPrivilegedPod(base) {
		t.Fatal("explicit non-root restricted PodSpec was classified as privileged")
	}
	cases := []struct {
		name   string
		mutate func(*corev1.PodSpec)
	}{
		{name: "nil container security context", mutate: func(p *corev1.PodSpec) { p.Containers[0].SecurityContext = nil }},
		{name: "default privilege escalation", mutate: func(p *corev1.PodSpec) { p.Containers[0].SecurityContext.AllowPrivilegeEscalation = nil }},
		{name: "root execution", mutate: func(p *corev1.PodSpec) { p.Containers[0].SecurityContext.RunAsUser = ptr.To[int64](0) }},
		{name: "added capability", mutate: func(p *corev1.PodSpec) {
			p.Containers[0].SecurityContext.Capabilities = &corev1.Capabilities{Add: []corev1.Capability{"SYS_ADMIN"}}
		}},
		{name: "host path", mutate: func(p *corev1.PodSpec) {
			p.Volumes = []corev1.Volume{{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			candidate := *base.DeepCopy()
			tc.mutate(&candidate)
			if !k3sPrivilegedPod(candidate) {
				t.Fatal("unsafe PodSpec was treated as unprivileged")
			}
		})
	}
}

func TestOperatorMayDeleteTerminalK3sJobOnlyWhenExactNodeRemainsFenced(t *testing.T) {
	const (
		operator       = "system:serviceaccount:kordex-system:kordex-operator"
		operationID    = "123e4567-e89b-42d3-a456-426614174000"
		jobUID         = "88888888-8888-4888-8888-888888888888"
		maintenanceUID = "99999999-9999-4999-8999-999999999999"
	)
	checkpoint := protocol.K3sUpgradeCheckpoint{Phase: protocol.K3sCheckpointRecoveryRequired, MutationMayHaveStarted: true, JobUID: jobUID}
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{UID: types.UID(jobUID)}, Status: batchv1.JobStatus{Conditions: []batchv1.JobCondition{{Type: batchv1.JobFailed, Status: corev1.ConditionTrue}}}}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{lifecycle.K3sUpgradeOperationLabel: operationID}, Annotations: map[string]string{execution.OwnerAnnotation: maintenanceUID}}, Spec: corev1.NodeSpec{Unschedulable: true}}
	if !operatorMayDeleteFencedK3sJob(operator, operator, checkpoint, job, node, operationID, types.UID(maintenanceUID)) {
		t.Fatal("local Operator could not remove a terminal failed Job while its exact node remained fenced")
	}
	tests := []struct {
		name      string
		principal string
		mutate    func(*protocol.K3sUpgradeCheckpoint, *batchv1.Job, *corev1.Node)
	}{
		{name: "non-operator", principal: "system:serviceaccount:system-upgrade:system-upgrade"},
		{name: "wrong job uid", mutate: func(_ *protocol.K3sUpgradeCheckpoint, j *batchv1.Job, _ *corev1.Node) {
			j.UID = "77777777-7777-4777-8777-777777777777"
		}},
		{name: "active pod", mutate: func(_ *protocol.K3sUpgradeCheckpoint, j *batchv1.Job, _ *corev1.Node) { j.Status.Active = 1 }},
		{name: "nonterminal job", mutate: func(_ *protocol.K3sUpgradeCheckpoint, j *batchv1.Job, _ *corev1.Node) { j.Status.Conditions = nil }},
		{name: "node uncordoned", mutate: func(_ *protocol.K3sUpgradeCheckpoint, _ *batchv1.Job, n *corev1.Node) { n.Spec.Unschedulable = false }},
		{name: "foreign fence owner", mutate: func(_ *protocol.K3sUpgradeCheckpoint, _ *batchv1.Job, n *corev1.Node) {
			n.Annotations[execution.OwnerAnnotation] = "other-maintenance"
		}},
		{name: "reservation changed", mutate: func(_ *protocol.K3sUpgradeCheckpoint, _ *batchv1.Job, n *corev1.Node) {
			n.Labels[lifecycle.K3sUpgradeOperationLabel] = "other-operation"
		}},
		{name: "not recovery state", mutate: func(c *protocol.K3sUpgradeCheckpoint, _ *batchv1.Job, _ *corev1.Node) {
			c.Phase = protocol.K3sCheckpointExecuting
		}},
		{name: "mutation not started", mutate: func(c *protocol.K3sUpgradeCheckpoint, _ *batchv1.Job, _ *corev1.Node) {
			c.MutationMayHaveStarted = false
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			candidateCheckpoint := checkpoint
			candidateJob := job.DeepCopy()
			candidateNode := node.DeepCopy()
			principal := tc.principal
			if principal == "" {
				principal = operator
			}
			if tc.mutate != nil {
				tc.mutate(&candidateCheckpoint, candidateJob, candidateNode)
			}
			if operatorMayDeleteFencedK3sJob(principal, operator, candidateCheckpoint, candidateJob, candidateNode, operationID, types.UID(maintenanceUID)) {
				t.Fatal("unsafe terminal Job deletion was allowed")
			}
		})
	}
}
