package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	controlleradmission "sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/outboundproxy"
	"kordex.local/api/protocol"
	k3sadmission "kordex.local/operator/internal/admission"
	"kordex.local/operator/internal/controller"
	"kordex.local/operator/internal/execution"
	"kordex.local/operator/internal/observability"
	"kordex.local/operator/internal/provider/gke"
	"kordex.local/operator/internal/reboot"
	"kordex.local/operator/internal/safety"
)

type apiHealth struct{ Client rest.Interface }

func (a apiHealth) Ready(ctx context.Context) error {
	_, err := a.Client.Get().AbsPath("/readyz").DoRaw(ctx)
	return err
}
func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("operator stopped", "error", err.Error())
		os.Exit(1)
	}
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func run(logger *slog.Logger) error {
	if _, err := outboundproxy.ConfigureDefaultTransport(); err != nil {
		return fmt.Errorf("required outbound proxy configuration is invalid")
	}
	shutdownTracing, err := observability.SetupTracing(context.Background())
	if err != nil {
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdownTracing(ctx); err != nil {
			logger.Error("operator tracing shutdown failed")
		}
	}()
	ctrl.SetLogger(zap.New(zap.UseDevMode(false)))
	cluster := os.Getenv("KORDEX_CLUSTER_ID")
	registrationID := envOrDefault("KORDEX_REGISTRATION_ID", cluster)
	namespace := os.Getenv("KORDEX_NAMESPACE")
	if !protocol.ValidUUID(cluster) || !protocol.ValidUUID(registrationID) || namespace == "" {
		return fmt.Errorf("valid KORDEX_CLUSTER_ID, KORDEX_REGISTRATION_ID and KORDEX_NAMESPACE required")
	}
	agentServiceAccount := envOrDefault("KORDEX_AGENT_SERVICE_ACCOUNT", "kordex-agent")
	operatorServiceAccount := envOrDefault("KORDEX_OPERATOR_SERVICE_ACCOUNT", "kordex-operator")
	admissionServiceName := envOrDefault("KORDEX_ADMISSION_SERVICE_NAME", "kordex-operator-admission")
	for _, name := range []string{agentServiceAccount, operatorServiceAccount, admissionServiceName} {
		if len(validation.IsDNS1123Label(name)) != 0 {
			return fmt.Errorf("registration admission ServiceAccount and Service names must be valid DNS labels")
		}
	}
	data, err := os.ReadFile(os.Getenv("KORDEX_HUB_PUBLIC_KEYS_FILE"))
	if err != nil {
		return fmt.Errorf("read hub trust bundle: %w", err)
	}
	var encoded map[string]string
	if err = json.Unmarshal(data, &encoded); err != nil || len(encoded) == 0 {
		return fmt.Errorf("invalid hub trust bundle")
	}
	keys := map[string]ed25519.PublicKey{}
	for id, value := range encoded {
		key, err := protocol.DecodeKey(value)
		if err != nil || protocol.KeyID(key) != id {
			return fmt.Errorf("hub key ID mismatch")
		}
		keys[id] = key
	}
	var recoverySigner ed25519.PrivateKey
	if keyPath := os.Getenv("KORDEX_REGISTRATION_RECOVERY_SIGNING_KEY_FILE"); keyPath != "" {
		recoverySigner, err = loadRegistrationRecoverySigningKey(keyPath)
		if err != nil {
			return fmt.Errorf("load local registration recovery signing key: %w", err)
		}
	}
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return err
	}
	proxy, err := outboundproxy.KubernetesProxyFunc()
	if err != nil {
		return fmt.Errorf("required outbound proxy configuration is invalid")
	}
	if proxy != nil {
		cfg.Proxy = proxy
	}
	cfg.Timeout = 15 * time.Second
	cfg.QPS = 20
	cfg.Burst = 30
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	dynamicClient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}
	webhookEnabled, err := configuredK3sAdmissionEnabled()
	if err != nil {
		return err
	}
	k3sExecutorEnabled, err := configuredK3sExecutorEnabled(webhookEnabled)
	if err != nil {
		return err
	}
	certDir := envOrDefault("KORDEX_ADMISSION_CERT_DIR", "/var/run/kordex-admission/tls")
	for _, name := range []string{"tls.crt", "tls.key"} {
		if _, err := os.Stat(certDir + "/" + name); err != nil {
			return fmt.Errorf("required registration admission TLS file %s is unavailable: %w", name, err)
		}
	}
	webhookServer := webhook.NewServer(webhook.Options{Port: 9443, CertDir: certDir, CertName: "tls.crt", KeyName: "tls.key"})
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		LeaderElection:          true,
		LeaderElectionID:        "kordex-operator",
		LeaderElectionNamespace: namespace,
		Cache:                   cache.Options{DefaultNamespaces: map[string]cache.Config{namespace: {}}},
		Metrics:                 metricsserver.Options{BindAddress: envOrDefault("KORDEX_METRICS_ADDR", "127.0.0.1:8082")},
		HealthProbeBindAddress:  envOrDefault("KORDEX_HEALTH_PROBE_ADDR", ":8081"),
		WebhookServer:           webhookServer,
	})
	if err != nil {
		return err
	}
	if err = clientgoscheme.AddToScheme(mgr.GetScheme()); err != nil {
		return err
	}
	if err = operations.AddToScheme(mgr.GetScheme()); err != nil {
		return err
	}
	if webhookEnabled {
		boundary := &k3sadmission.K3sBoundary{Reader: mgr.GetAPIReader(), Kube: kube, Dynamic: dynamicClient, Keys: keys,
			ClusterID: cluster, OperationNamespace: namespace, SUCNamespace: os.Getenv("KORDEX_SUC_NAMESPACE"),
			OperatorServiceAccount:              operatorServiceAccount,
			JobControllerPrincipal:              envOrDefault("KORDEX_SUC_JOB_CONTROLLER_PRINCIPAL", k3sadmission.K3sJobControllerUser),
			TTLAfterFinishedControllerPrincipal: envOrDefault("KORDEX_SUC_TTL_AFTER_FINISHED_CONTROLLER_PRINCIPAL", k3sadmission.K3sTTLAfterFinishedControllerUser)}
		mgr.GetWebhookServer().Register("/validate-k3s-execution", &controlleradmission.Webhook{Handler: boundary})
	}
	leaseBoundary := &k3sadmission.RegistrationLeaseBoundary{Reader: mgr.GetAPIReader(), Keys: keys, ManagedClusterID: cluster, RegistrationID: registrationID, Namespace: namespace,
		AgentServiceAccount: agentServiceAccount, OperatorServiceAccount: operatorServiceAccount}
	mgr.GetWebhookServer().Register(k3sadmission.RegistrationLeaseWebhookPath, &controlleradmission.Webhook{Handler: leaseBoundary})
	leaseProtection := &k3sadmission.RegistrationLeaseProtection{Kube: kube, Namespace: namespace, ServiceName: admissionServiceName,
		CAFile: certDir + "/ca.crt", CertFile: certDir + "/tls.crt"}
	upgrader, err := configuredUpgradeExecutor(kube, namespace, keys)
	if err != nil {
		return err
	}
	nodeMaintenanceReady := false
	reviewCtx, cancelReview := context.WithTimeout(context.Background(), 20*time.Second)
	missingNodeMaintenance, nodeMaintenanceErr := execution.VerifyNodeMaintenanceRBAC(
		reviewCtx, kube.AuthorizationV1().SelfSubjectAccessReviews(), namespace,
	)
	cancelReview()
	if nodeMaintenanceErr != nil || len(missingNodeMaintenance) != 0 {
		logger.Warn("node maintenance capability disabled because effective Kubernetes permissions are incomplete", "missingPermissions", missingNodeMaintenance, "error", nodeMaintenanceErr)
	} else {
		nodeMaintenanceReady = true
	}
	if upgrader != nil {
		reviewCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		missing, reviewErr := execution.VerifyHostExecutionRBAC(
			reviewCtx,
			kube.AuthorizationV1().SelfSubjectAccessReviews(),
			namespace,
			upgrader.SSHCredentialSecret,
			upgrader.KnownHostsConfigMap,
		)
		cancel()
		if reviewErr != nil || len(missing) != 0 {
			logger.Warn("host execution disabled because effective Kubernetes permissions are incomplete", "missingPermissions", missing, "error", reviewErr)
			upgrader = nil
		}
	}
	kured, err := configuredKuredInterlock(kube)
	if err != nil {
		return err
	}
	gkeUpgrader, err := configuredGKENodePoolExecutor()
	if err != nil {
		return err
	}
	quorum, closeQuorum, err := safety.NewEtcdQuorumFromEnv()
	if err != nil {
		return err
	}
	rookMetricsTLS, err := safety.RookMetricsTLSConfig(os.Getenv("KORDEX_ROOK_METRICS_CA_FILE"))
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := closeQuorum(); closeErr != nil {
			logger.Error("close etcd quorum client", "error", closeErr.Error())
		}
	}()
	checker := &safety.Checker{Reader: mgr.GetAPIReader(), Storage: safety.RookCephStorage{Reader: mgr.GetAPIReader(), Dynamic: dynamicClient, Metrics: safety.RookServiceMetrics{Reader: mgr.GetAPIReader(), TLSConfig: rookMetricsTLS}}, Quorum: quorum, API: apiHealth{Client: kube.Discovery().RESTClient()}}
	reconciler := &controller.Reconciler{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Checker: checker, Evictor: execution.KubernetesEvictor{Client: kube}, Upgrader: upgrader, Kured: kured, GKE: gkeUpgrader, K3sDynamic: dynamicClient, K3sExecutorEnabled: k3sExecutorEnabled, K3sAdmissionEnabled: webhookEnabled, Keys: keys, OperatorSigner: recoverySigner, ClusterID: cluster, LeaseProtection: leaseProtection, Logger: logger}
	if err = reconciler.SetupWithManager(mgr); err != nil {
		return err
	}
	if err = (&controller.RegistrationRecoveryReconciler{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Keys: keys, Signer: recoverySigner, ManagedClusterID: cluster, Namespace: namespace}).SetupWithManager(mgr); err != nil {
		return err
	}
	if err = (&controller.RegistrationHubTransferReconciler{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Keys: keys, Signer: recoverySigner, ManagedClusterID: cluster, Namespace: namespace}).SetupWithManager(mgr); err != nil {
		return err
	}
	if err = (&controller.PolicyReconciler{Client: mgr.GetClient(), K3sEnabled: k3sExecutorEnabled && webhookEnabled}).SetupWithManager(mgr); err != nil {
		return err
	}
	if err = (&controller.CampaignReconciler{Client: mgr.GetClient()}).SetupWithManager(mgr); err != nil {
		return err
	}
	if err = mgr.Add(&controller.ConnectionLeaseInitializer{Kube: kube, Namespace: namespace, RegistrationID: registrationID, Logger: logger}); err != nil {
		return err
	}
	if err = mgr.Add(&controller.CapabilityPublisher{
		Leases: kube.CoordinationV1().Leases(namespace), LeaseProtection: leaseProtection, NodeMaintenance: nodeMaintenanceReady, HostUpgrades: upgrader != nil,
		GKENodePoolUpgrade: gkeUpgrader != nil, K3sUpgrade: k3sExecutorEnabled && webhookEnabled, Logger: logger,
	}); err != nil {
		return err
	}
	if err = mgr.Add(&controller.RecoveryAgePublisher{
		Reader: mgr.GetAPIReader(), Namespace: namespace, Logger: logger,
	}); err != nil {
		return err
	}
	if err = mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	if err = mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return err
	}
	if err = mgr.AddReadyzCheck("registration-lease-admission", func(req *http.Request) error { return leaseProtection.CheckConfiguration(req.Context()) }); err != nil {
		return err
	}
	if err = mgr.AddReadyzCheck("registration-lease-webhook", mgr.GetWebhookServer().StartedChecker()); err != nil {
		return err
	}
	if webhookEnabled {
		if err = mgr.AddReadyzCheck("k3s-admission-webhook", mgr.GetWebhookServer().StartedChecker()); err != nil {
			return err
		}
	}
	return mgr.Start(ctrl.SetupSignalHandler())
}

func loadRegistrationRecoverySigningKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("expected PKCS#8 PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("recovery signer must be an Ed25519 private key")
	}
	return key, nil
}

func configuredK3sAdmissionEnabled() (bool, error) {
	switch os.Getenv("KORDEX_ENABLE_K3S_ADMISSION") {
	case "", "false":
		return false, nil
	case "true":
	case "other":
		return false, fmt.Errorf("KORDEX_ENABLE_K3S_ADMISSION must be true or false")
	default:
		return false, fmt.Errorf("KORDEX_ENABLE_K3S_ADMISSION must be true or false")
	}
	namespace := os.Getenv("KORDEX_SUC_NAMESPACE")
	if len(validation.IsDNS1123Label(namespace)) != 0 {
		return false, fmt.Errorf("KORDEX_SUC_NAMESPACE must be a valid DNS label when K3s admission is enabled")
	}
	return true, nil
}

func configuredK3sExecutorEnabled(admissionEnabled bool) (bool, error) {
	switch os.Getenv("KORDEX_ENABLE_K3S_EXECUTOR") {
	case "", "false":
		return false, nil
	case "true":
		if !admissionEnabled {
			return false, fmt.Errorf("KORDEX_ENABLE_K3S_EXECUTOR requires K3s API-server admission to be enabled")
		}
		return true, nil
	default:
		return false, fmt.Errorf("KORDEX_ENABLE_K3S_EXECUTOR must be true or false")
	}
}

func configuredKuredInterlock(kube kubernetes.Interface) (*reboot.Kured, error) {
	k := &reboot.Kured{Client: kube, Namespace: envOrDefault("KORDEX_KURED_NAMESPACE", "kube-system"),
		Name: envOrDefault("KORDEX_KURED_DAEMONSET", "kured")}
	switch os.Getenv("KORDEX_KURED_ENABLED") {
	case "", "false":
		return k, nil // Retain a client for cleanup of already persisted references.
	case "true":
		k.Enabled = true
	default:
		return nil, fmt.Errorf("KORDEX_KURED_ENABLED must be true or false")
	}
	if len(validation.IsDNS1123Label(k.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(k.Name)) != 0 {
		return nil, fmt.Errorf("kured namespace and DaemonSet name must be valid Kubernetes names")
	}
	return k, nil
}

func configuredGKENodePoolExecutor() (*gke.Client, error) {
	switch os.Getenv("KORDEX_ENABLE_GKE_UPGRADES") {
	case "", "false":
		return nil, nil
	case "true":
		return gke.NewClient(), nil
	default:
		return nil, fmt.Errorf("KORDEX_ENABLE_GKE_UPGRADES must be true or false")
	}
}

func configuredUpgradeExecutor(kube kubernetes.Interface, namespace string, keys map[string]ed25519.PublicKey) (*execution.AnsibleJobExecutor, error) {
	switch os.Getenv("KORDEX_ENABLE_HOST_UPGRADES") {
	case "", "false":
		return nil, nil
	case "true":
	default:
		return nil, fmt.Errorf("KORDEX_ENABLE_HOST_UPGRADES must be true or false")
	}
	diagnosticOutput := os.Getenv("KORDEX_EE_DIAGNOSTIC_OUTPUT")
	if diagnosticOutput != "" && diagnosticOutput != "true" && diagnosticOutput != "false" {
		return nil, fmt.Errorf("KORDEX_EE_DIAGNOSTIC_OUTPUT must be true or false")
	}
	executor := &execution.AnsibleJobExecutor{
		Client:                       kube,
		Namespace:                    namespace,
		LedgerNamespace:              protocol.SlotNamespace,
		ServiceAccount:               "kordex-upgrade-runner",
		SSHUser:                      os.Getenv("KORDEX_UPGRADE_SSH_USER"),
		SSHCredentialSecret:          os.Getenv("KORDEX_UPGRADE_SSH_SECRET"),
		KnownHostsConfigMap:          os.Getenv("KORDEX_UPGRADE_KNOWN_HOSTS"),
		AllowedExecutionEnvironments: configuredCSV(os.Getenv("KORDEX_UPGRADE_EE_ALLOWLIST")),
		ImagePullSecrets:             configuredCSV(os.Getenv("KORDEX_UPGRADE_IMAGE_PULL_SECRETS")),
		AuthorizationKeys:            keys,
		RequireSignedAuthorization:   true,
		DiagnosticOutput:             diagnosticOutput == "true",
	}
	if err := executor.Validate(); err != nil {
		return nil, fmt.Errorf("validate optional host upgrade executor configuration: %w", err)
	}
	return executor, nil
}

func configuredCSV(raw string) []string {
	values := strings.Split(raw, ",")
	allowed := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			allowed = append(allowed, value)
		}
	}
	return allowed
}
