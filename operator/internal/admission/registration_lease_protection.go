package admission

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"slices"
	"strings"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const RegistrationLeaseWebhookConfiguration = "kordex-registration-recovery"
const RegistrationLeaseWebhookName = "connection-leases.registration-recovery.kordex.local"
const RegistrationLeaseWebhookPath = "/validate-registration-lease"

// RegistrationLeaseProtection checks the API-server configuration that makes
// the webhook mandatory. Local maintenance boundaries use this check as well,
// so a missing webhook never silently enables maintenance.
type RegistrationLeaseProtection struct {
	Kube        kubernetes.Interface
	Namespace   string
	ServiceName string
	CAFile      string
	CertFile    string
}

func (p RegistrationLeaseProtection) Check(ctx context.Context) error {
	return p.check(ctx, true)
}

// CheckConfiguration is used by the readiness probe before the Service has
// published a ready endpoint. Runtime maintenance checks use Check, which
// additionally requires a ready endpoint so restart/outage states block work.
func (p RegistrationLeaseProtection) CheckConfiguration(ctx context.Context) error {
	return p.check(ctx, false)
}

func (p RegistrationLeaseProtection) check(ctx context.Context, requireReadyEndpoint bool) error {
	if p.Kube == nil || p.Namespace == "" || p.ServiceName == "" {
		return fmt.Errorf("registration Lease admission configuration is incomplete")
	}
	caPEM, err := os.ReadFile(p.CAFile)
	if err != nil || len(caPEM) == 0 {
		return fmt.Errorf("registration Lease admission CA file is unavailable")
	}
	certPEM, err := os.ReadFile(p.CertFile)
	if err != nil {
		return fmt.Errorf("registration Lease admission serving certificate is unavailable")
	}
	if err = verifyServingCertificate(caPEM, certPEM, p.ServiceName+"."+p.Namespace+".svc"); err != nil {
		return err
	}
	configuration, err := p.Kube.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(ctx, RegistrationLeaseWebhookConfiguration, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("required registration Lease admission is unavailable: %w", err)
	}
	for _, webhook := range configuration.Webhooks {
		if webhook.Name != RegistrationLeaseWebhookName {
			continue
		}
		if err = validateRegistrationLeaseWebhook(webhook, p.Namespace, p.ServiceName); err != nil {
			return err
		}
		if !bytes.Equal(webhook.ClientConfig.CABundle, caPEM) {
			return fmt.Errorf("registration Lease webhook CA does not match the serving certificate trust root")
		}
		service, serviceErr := p.Kube.CoreV1().Services(p.Namespace).Get(ctx, p.ServiceName, metav1.GetOptions{})
		if serviceErr != nil || !validAdmissionService(service) {
			return fmt.Errorf("registration Lease admission Service is unavailable or misconfigured")
		}
		if requireReadyEndpoint {
			endpoints, endpointErr := p.Kube.CoreV1().Endpoints(p.Namespace).Get(ctx, p.ServiceName, metav1.GetOptions{})
			if endpointErr != nil || !readyAdmissionEndpoint(endpoints) {
				return fmt.Errorf("registration Lease admission service has no ready endpoint")
			}
		}
		return nil
	}
	return fmt.Errorf("required registration Lease validating webhook is missing")
}

func validAdmissionService(service *corev1.Service) bool {
	if service.Spec.Type != corev1.ServiceTypeClusterIP || service.Spec.ClusterIP == "" || len(service.Spec.Ports) != 1 {
		return false
	}
	port := service.Spec.Ports[0]
	return port.Port == 443 && port.Protocol == corev1.ProtocolTCP && (port.TargetPort.IntVal == 9443 || port.TargetPort.StrVal == "admission")
}

func verifyServingCertificate(caPEM, certificatePEM []byte, dnsName string) error {
	roots := x509.NewCertPool()
	rootCertificates, err := parseAdmissionCertificates(caPEM)
	if err != nil || len(rootCertificates) == 0 {
		return fmt.Errorf("registration Lease admission CA is invalid or not PEM encoded")
	}
	for _, certificate := range rootCertificates {
		if !certificate.IsCA {
			return fmt.Errorf("registration Lease admission CA bundle contains a non-CA certificate")
		}
		roots.AddCert(certificate)
	}
	chain, err := parseAdmissionCertificates(certificatePEM)
	if err != nil || len(chain) == 0 {
		return fmt.Errorf("registration Lease admission serving certificate is invalid")
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range chain[1:] {
		intermediates.AddCert(certificate)
	}
	if _, err = chain[0].Verify(x509.VerifyOptions{DNSName: dnsName, Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return fmt.Errorf("registration Lease admission serving certificate is not trusted for %s: %w", dnsName, err)
	}
	return nil
}

func parseAdmissionCertificates(encoded []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for len(encoded) > 0 {
		block, remaining := pem.Decode(encoded)
		if block == nil {
			if strings.TrimSpace(string(encoded)) == "" {
				break
			}
			return nil, fmt.Errorf("invalid PEM data")
		}
		encoded = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, certificate)
	}
	return certificates, nil
}

func readyAdmissionEndpoint(endpoints *corev1.Endpoints) bool {
	for _, subset := range endpoints.Subsets {
		ready := false
		for _, address := range subset.Addresses {
			if address.IP != "" {
				ready = true
				break
			}
		}
		port := false
		for _, candidate := range subset.Ports {
			if candidate.Port == 9443 && candidate.Protocol == corev1.ProtocolTCP {
				port = true
			}
		}
		if ready && port {
			return true
		}
	}
	return false
}

func validateRegistrationLeaseWebhook(webhook admissionregistrationv1.ValidatingWebhook, namespace, serviceName string) error {
	if webhook.FailurePolicy == nil || *webhook.FailurePolicy != admissionregistrationv1.Fail || webhook.MatchPolicy == nil || *webhook.MatchPolicy != admissionregistrationv1.Exact || webhook.SideEffects == nil || *webhook.SideEffects != admissionregistrationv1.SideEffectClassNone || webhook.TimeoutSeconds == nil || *webhook.TimeoutSeconds < 1 || *webhook.TimeoutSeconds > 10 {
		return fmt.Errorf("registration Lease webhook must use exact, fail-closed, side-effect-free admission")
	}
	if webhook.ClientConfig.Service == nil || webhook.ClientConfig.URL != nil || webhook.ClientConfig.Service.Namespace != namespace || webhook.ClientConfig.Service.Name != serviceName || webhook.ClientConfig.Service.Path == nil || *webhook.ClientConfig.Service.Path != RegistrationLeaseWebhookPath || webhook.ClientConfig.Service.Port == nil || *webhook.ClientConfig.Service.Port != 443 || len(webhook.ClientConfig.CABundle) == 0 {
		return fmt.Errorf("registration Lease webhook service or CA binding is invalid")
	}
	if !slices.Contains(webhook.AdmissionReviewVersions, "v1") || !unrestrictedAdmissionSelector(webhook.NamespaceSelector) || !unrestrictedAdmissionSelector(webhook.ObjectSelector) {
		return fmt.Errorf("registration Lease webhook admission scope is invalid")
	}
	if len(webhook.MatchConditions) != 2 {
		return fmt.Errorf("registration Lease webhook must match one namespace and Lease name")
	}
	conditions := map[string]string{}
	for _, condition := range webhook.MatchConditions {
		conditions[condition.Name] = strings.TrimSpace(condition.Expression)
	}
	if conditions["kordex-namespace"] != fmt.Sprintf("request.namespace == %q", namespace) || conditions["connection-lease-name"] != fmt.Sprintf("request.name == %q", "kordex-hub-connection") {
		return fmt.Errorf("registration Lease webhook namespace/name match is invalid")
	}
	if len(webhook.Rules) != 1 {
		return fmt.Errorf("registration Lease webhook must have one narrow rule")
	}
	rule := webhook.Rules[0]
	if rule.Rule.APIGroups == nil || len(rule.Rule.APIGroups) != 1 || rule.Rule.APIGroups[0] != "coordination.k8s.io" || len(rule.Rule.APIVersions) != 1 || rule.Rule.APIVersions[0] != "v1" || len(rule.Rule.Resources) != 1 || rule.Rule.Resources[0] != "leases" || rule.Rule.Scope == nil || *rule.Rule.Scope != admissionregistrationv1.NamespacedScope || len(rule.Operations) != 3 {
		return fmt.Errorf("registration Lease webhook rule is not narrowly scoped")
	}
	for _, operation := range []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update, admissionregistrationv1.Delete} {
		if !slices.Contains(rule.Operations, operation) {
			return fmt.Errorf("registration Lease webhook omits %s", operation)
		}
	}
	return nil
}

// Kubernetes defaults omitted webhook selectors to empty LabelSelectors when
// serving a stored ValidatingWebhookConfiguration. An empty selector matches
// every namespace/object and therefore preserves the exact scope supplied by
// matchConditions. Any selector that can exclude requests would create an
// agent-controlled or metadata-controlled admission bypass and is rejected.
func unrestrictedAdmissionSelector(selector *metav1.LabelSelector) bool {
	return selector == nil || (len(selector.MatchLabels) == 0 && len(selector.MatchExpressions) == 0)
}
