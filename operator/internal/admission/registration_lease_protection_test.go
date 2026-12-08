package admission

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"
)

func TestRegistrationLeaseProtectionRequiresExactLiveFailClosedConfiguration(t *testing.T) {
	const namespace, serviceName = "kordex-system", "kordex-operator-admission"
	ca, certificate, _, err := newAdmissionServingCertificate(serviceName+"."+namespace+".svc", "")
	if err != nil {
		t.Fatal(err)
	}
	caPath, certPath := filepath.Join(t.TempDir(), "ca.crt"), filepath.Join(t.TempDir(), "tls.crt")
	if err = os.WriteFile(caPath, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(certPath, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	service := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: serviceName}, Spec: corev1.ServiceSpec{
		Type: corev1.ServiceTypeClusterIP, ClusterIP: "10.0.0.20", Ports: []corev1.ServicePort{{Name: "https", Port: 443, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromString("admission")}},
	}}
	endpoints := &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: serviceName}, Subsets: []corev1.EndpointSubset{{
		Addresses: []corev1.EndpointAddress{{IP: "10.0.0.21"}}, Ports: []corev1.EndpointPort{{Name: "https", Port: 9443, Protocol: corev1.ProtocolTCP}},
	}}}
	configuration := registrationLeaseProtectionTestConfiguration(namespace, serviceName, ca)
	// The API server defaults omitted selectors to empty selectors in the
	// stored webhook configuration. These match all objects and must remain
	// valid; only selectors that can skip requests are unsafe.
	configuration.Webhooks[0].NamespaceSelector = &metav1.LabelSelector{}
	configuration.Webhooks[0].ObjectSelector = &metav1.LabelSelector{}
	kube := fake.NewClientset(service, endpoints, configuration)
	protection := RegistrationLeaseProtection{Kube: kube, Namespace: namespace, ServiceName: serviceName, CAFile: caPath, CertFile: certPath}
	if err = protection.Check(context.Background()); err != nil {
		t.Fatalf("API-server-defaulted empty selectors made valid registration admission configuration fail: %v", err)
	}
	if err = kube.CoreV1().Endpoints(namespace).Delete(context.Background(), serviceName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err = protection.CheckConfiguration(context.Background()); err != nil {
		t.Fatalf("readiness configuration check incorrectly requires its own ready endpoint: %v", err)
	}
	if err = protection.Check(context.Background()); err == nil {
		t.Fatal("runtime maintenance check accepted a Service without a ready endpoint")
	}
	if _, err = kube.CoreV1().Endpoints(namespace).Create(context.Background(), endpoints, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	configuration.Webhooks[0].FailurePolicy = ptrFailurePolicy(admissionregistrationv1.Ignore)
	if _, err = kube.AdmissionregistrationV1().ValidatingWebhookConfigurations().Update(context.Background(), configuration, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err = protection.Check(context.Background()); err == nil {
		t.Fatal("maintenance protection accepted a fail-open webhook")
	}
	configuration = registrationLeaseProtectionTestConfiguration(namespace, serviceName, ca)
	configuration.Webhooks[0].MatchConditions = nil
	if _, err = kube.AdmissionregistrationV1().ValidatingWebhookConfigurations().Update(context.Background(), configuration, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err = protection.Check(context.Background()); err == nil {
		t.Fatal("maintenance protection accepted a webhook without exact namespace/name conditions")
	}
	configuration = registrationLeaseProtectionTestConfiguration(namespace, serviceName, ca)
	configuration.Webhooks[0].NamespaceSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"admission": "enabled"}}
	if _, err = kube.AdmissionregistrationV1().ValidatingWebhookConfigurations().Update(context.Background(), configuration, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err = protection.Check(context.Background()); err == nil {
		t.Fatal("maintenance protection accepted a namespace selector that can skip Lease requests")
	}
}

func registrationLeaseProtectionTestConfiguration(namespace, serviceName string, ca []byte) *admissionregistrationv1.ValidatingWebhookConfiguration {
	failure, match, sideEffects, scope := admissionregistrationv1.Fail, admissionregistrationv1.Exact, admissionregistrationv1.SideEffectClassNone, admissionregistrationv1.NamespacedScope
	port := int32(443)
	path := RegistrationLeaseWebhookPath
	return &admissionregistrationv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: RegistrationLeaseWebhookConfiguration}, Webhooks: []admissionregistrationv1.ValidatingWebhook{{
		Name: RegistrationLeaseWebhookName, AdmissionReviewVersions: []string{"v1"}, FailurePolicy: &failure, MatchPolicy: &match, SideEffects: &sideEffects, TimeoutSeconds: ptr.To(int32(5)),
		ClientConfig:    admissionregistrationv1.WebhookClientConfig{Service: &admissionregistrationv1.ServiceReference{Namespace: namespace, Name: serviceName, Port: &port, Path: &path}, CABundle: ca},
		MatchConditions: []admissionregistrationv1.MatchCondition{{Name: "kordex-namespace", Expression: `request.namespace == "` + namespace + `"`}, {Name: "connection-lease-name", Expression: `request.name == "kordex-hub-connection"`}},
		Rules:           []admissionregistrationv1.RuleWithOperations{{Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update, admissionregistrationv1.Delete}, Rule: admissionregistrationv1.Rule{APIGroups: []string{"coordination.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"leases"}, Scope: &scope}}},
	}}}
}

func ptrFailurePolicy(value admissionregistrationv1.FailurePolicyType) *admissionregistrationv1.FailurePolicyType {
	return &value
}
