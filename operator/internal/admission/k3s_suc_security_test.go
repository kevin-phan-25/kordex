package admission

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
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
