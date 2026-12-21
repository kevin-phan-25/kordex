package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	metadataclient "k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	"kordex.local/agent/internal/client"
	"kordex.local/agent/internal/health"
	"kordex.local/agent/internal/inventory"
	"kordex.local/agent/internal/observability"
	"kordex.local/agent/internal/operations"
	"kordex.local/agent/internal/runner"
	"kordex.local/agent/internal/state"
	"kordex.local/api/protocol"
)

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "connectivity-check" {
		os.Exit(runConnectivityCheck(os.Args[2:]))
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("agent stopped", "error", err.Error())
		os.Exit(1)
	}
}
func run(logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	shutdownTracing, err := observability.SetupTracing(context.Background())
	if err != nil {
		return err
	}
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdownTracing(shutdown); err != nil {
			logger.Error("agent tracing shutdown failed")
		}
	}()
	var cfg *rest.Config
	if path := os.Getenv("KUBECONFIG"); path != "" {
		cfg, err = clientcmd.BuildConfigFromFlags("", path)
	} else {
		cfg, err = rest.InClusterConfig()
	}
	if err != nil {
		return fmt.Errorf("Kubernetes client configuration unavailable")
	}
	cfg.WrapTransport = func(next http.RoundTripper) http.RoundTripper {
		return kubernetesErrorRoundTripper{next: next, logger: logger}
	}
	cfg.Timeout = 20 * time.Second
	cfg.QPS = 5
	cfg.Burst = 10
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("Kubernetes client creation failed")
	}
	metadata, err := metadataclient.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("Kubernetes metadata client creation failed")
	}
	dynamicClient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("Kubernetes dynamic client creation failed")
	}
	mtlsEnabled, err := configuredMTLSEnabled(
		os.Getenv("KORDEX_MTLS_ENABLED"),
		os.Getenv("KORDEX_MTLS_CLIENT_CERT_FILE"),
		os.Getenv("KORDEX_MTLS_CLIENT_KEY_FILE"),
		os.Getenv("KORDEX_MTLS_SERVER_CA_FILE"),
		os.Getenv("KORDEX_MTLS_SERVER_NAME"),
		os.Getenv("KORDEX_CA_FILE"),
	)
	if err != nil {
		return err
	}
	var remote *client.Client
	if mtlsEnabled {
		mtls, loadErr := client.LoadMTLSConfig(
			os.Getenv("KORDEX_MTLS_CLIENT_CERT_FILE"),
			os.Getenv("KORDEX_MTLS_CLIENT_KEY_FILE"),
			os.Getenv("KORDEX_MTLS_SERVER_CA_FILE"),
			os.Getenv("KORDEX_MTLS_SERVER_NAME"),
		)
		if loadErr != nil {
			return loadErr
		}
		remote, err = client.NewWithMTLS(os.Getenv("KORDEX_CONTROL_PLANE_URL"), os.Getenv("KORDEX_CLUSTER_ID"), mtls)
	} else {
		var ca []byte
		if file := os.Getenv("KORDEX_CA_FILE"); file != "" {
			ca, err = os.ReadFile(file)
			if err != nil {
				return fmt.Errorf("read management CA bundle")
			}
		}
		remote, err = client.New(os.Getenv("KORDEX_CONTROL_PLANE_URL"), os.Getenv("KORDEX_CLUSTER_ID"), os.Getenv("KORDEX_LOCAL_DEVELOPMENT") == "true", ca)
	}
	if err != nil {
		return err
	}
	var transferRemote *client.Client
	if transferURL := os.Getenv("KORDEX_TRANSFER_CONTROL_PLANE_URL"); transferURL != "" {
		if os.Getenv("KORDEX_TRANSFER_MTLS_ENABLED") != "true" {
			return fmt.Errorf("cross-Hub transfer requires a separate destination mTLS identity")
		}
		transferMTLS, loadErr := client.LoadMTLSConfig(
			os.Getenv("KORDEX_TRANSFER_MTLS_CLIENT_CERT_FILE"),
			os.Getenv("KORDEX_TRANSFER_MTLS_CLIENT_KEY_FILE"),
			os.Getenv("KORDEX_TRANSFER_MTLS_SERVER_CA_FILE"),
			os.Getenv("KORDEX_TRANSFER_MTLS_SERVER_NAME"),
		)
		if loadErr != nil {
			return fmt.Errorf("destination Hub transport is not ready: %w", loadErr)
		}
		transferRemote, err = client.NewWithMTLS(transferURL, remote.ClusterID, transferMTLS)
		if err != nil {
			return fmt.Errorf("configure destination Hub transport: %w", err)
		}
	}
	gatewayRequired := os.Getenv("KORDEX_GATEWAY_AUTH_REQUIRED")
	if gatewayRequired != "" && gatewayRequired != "true" && gatewayRequired != "false" {
		return fmt.Errorf("KORDEX_GATEWAY_AUTH_REQUIRED must be true or false")
	}
	if err := remote.ConfigureCloudflareAccess(
		os.Getenv("KORDEX_GATEWAY_CLIENT_ID"),
		os.Getenv("KORDEX_GATEWAY_CLIENT_SECRET"),
		gatewayRequired == "true",
	); err != nil {
		return err
	}
	enrollment := ""
	if file := os.Getenv("KORDEX_ENROLLMENT_TOKEN_FILE"); file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("read enrollment token file: %w", err)
		}
		enrollment = strings.TrimSpace(string(b))
	}
	namespace := os.Getenv("KORDEX_NAMESPACE")
	if namespace == "" {
		namespace = "kordex-system"
	}
	var durable state.Store
	if file := os.Getenv("KORDEX_STATE_FILE"); file != "" {
		durable = state.FileStore{Path: file}
	} else {
		name := os.Getenv("KORDEX_STATE_SECRET")
		if name == "" {
			return fmt.Errorf("KORDEX_STATE_SECRET required")
		}
		path := os.Getenv("KORDEX_STATE_SECRET_FILE")
		if path == "" {
			return fmt.Errorf("KORDEX_STATE_SECRET_FILE required")
		}
		durable = &state.ProjectedSecretStore{Client: kube, Namespace: namespace, Name: name, Path: path}
	}
	storedIdentity, err := durable.Load(context.Background())
	if err != nil {
		return fmt.Errorf("load durable agent identity state: %w", err)
	}
	if err = adoptPersistedHubTransferTransport(remote, transferRemote, storedIdentity); err != nil {
		return err
	}
	// Policy and Operator capability reports are read-only observations. Keep
	// them available in the default maintenance-disabled profile so the Hub can
	// distinguish an empty policy catalog from missing or stale evidence.
	maintenanceDeliveryEnabled := os.Getenv("KORDEX_ENABLE_MAINTENANCE") == "true"
	collector := inventory.Collector{
		Client: kube, Metadata: metadata, Dynamic: dynamicClient, Namespace: namespace, Logger: logger,
		PolicyReader:               dynamicClient.Resource(inventory.MaintenancePoliciesGVR).Namespace(namespace),
		OperatorLease:              kube.CoordinationV1().Leases(namespace),
		MaintenanceDeliveryEnabled: &maintenanceDeliveryEnabled,
	}
	operationBridge := &operations.Bridge{Remote: remote, TransferRemote: transferRemote, Dynamic: dynamicClient, Kubernetes: kube, StateStore: durable, Namespace: namespace, ManagedClusterID: envOrDefault("KORDEX_MANAGED_CLUSTER_ID", remote.ClusterID)}
	renewalWindow, err := runner.ParseRenewalWindow(os.Getenv("KORDEX_AGENT_IDENTITY_RENEWAL_WINDOW"))
	if err != nil {
		return err
	}
	worker := &runner.Runner{Client: remote, Store: durable, Collector: collector, EnrollmentToken: enrollment, Logger: logger, Logs: &operations.PodLogBridge{Remote: remote, Kubernetes: kube}, Recovery: operationBridge, RenewalWindow: renewalWindow}
	if maintenanceDeliveryEnabled {
		worker.Operations = operationBridge
		worker.Interval = 15 * time.Second
	}
	syncInterval := worker.Interval
	if syncInterval <= 0 {
		syncInterval = 30 * time.Second
	}
	healthState := health.New(3 * syncInterval)
	healthAddress := os.Getenv("KORDEX_HEALTH_ADDR")
	if healthAddress == "" {
		healthAddress = ":8081"
	}
	worker.Observer = healthState
	healthServer := &http.Server{
		Addr:              healthAddress,
		Handler:           healthState.Handler(),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	go func() {
		if err := healthServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("agent diagnostics server stopped", "reason", "listen_failed")
			stop()
		}
	}()
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = healthServer.Shutdown(shutdown)
	}()
	if os.Getenv("KORDEX_LOCAL_DEVELOPMENT") == "true" && os.Getenv("KORDEX_STATE_FILE") != "" {
		healthState.SetLeader(true)
		err := worker.Run(ctx)
		healthState.SetLeader(false)
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
	lease := os.Getenv("KORDEX_LEASE_NAME")
	identity := os.Getenv("POD_UID")
	if lease == "" || identity == "" {
		return fmt.Errorf("KORDEX_LEASE_NAME and POD_UID required")
	}
	lock := &resourcelock.LeaseLock{LeaseMeta: metav1.ObjectMeta{Name: lease, Namespace: namespace}, Client: kube.CoordinationV1(), LockConfig: resourcelock.ResourceLockConfig{Identity: identity}}
	workerDone := make(chan struct{})
	workerStarted := make(chan struct{})
	election, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{Lock: lock, LeaseDuration: 30 * time.Second, RenewDeadline: 20 * time.Second, RetryPeriod: 5 * time.Second, ReleaseOnCancel: false, Name: "kordex-agent", Callbacks: leaderelection.LeaderCallbacks{
		OnStartedLeading: func(leader context.Context) {
			healthState.SetLeader(true)
			defer healthState.SetLeader(false)
			close(workerStarted)
			defer close(workerDone)
			if err := worker.Run(leader); err != nil && !errors.Is(err, context.Canceled) {
				logger.Error("agent worker failed")
				stop()
			}
		}, OnStoppedLeading: func() { healthState.SetLeader(false); stop() },
	}})
	if err != nil {
		return err
	}
	election.Run(ctx)
	select {
	case <-workerStarted:
		select {
		case <-workerDone:
		case <-time.After(65 * time.Second):
			return fmt.Errorf("worker did not stop after leadership ended")
		}
	default:
	}
	return nil
}

func adoptPersistedHubTransferTransport(remote, transferRemote *client.Client, saved state.State) error {
	if !saved.HubTransferTransport {
		return nil
	}
	if remote == nil || transferRemote == nil || !protocol.ValidUUID(saved.ClusterID) ||
		!protocol.ValidUUID(saved.ManagedClusterID) || remote.ClusterID != saved.ConfiguredRegistrationID && remote.ClusterID != saved.ClusterID {
		return fmt.Errorf("persisted Hub transfer transport is inconsistent; refusing source Hub fallback")
	}
	remote.ClusterID = saved.ClusterID
	transferRemote.ClusterID = saved.ClusterID
	if err := remote.AdoptTransport(transferRemote); err != nil {
		return fmt.Errorf("restore persisted destination Hub transport: %w", err)
	}
	return nil
}

// kubernetesErrorRoundTripper logs enough context to correlate a rejected
// Kubernetes API request without logging request or response bodies. The
// server's Audit-Id is the correlation identity for the API-side record.
type kubernetesErrorRoundTripper struct {
	next   http.RoundTripper
	logger *slog.Logger
}

func (t kubernetesErrorRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.next.RoundTrip(request)
	if err != nil || response == nil || response.StatusCode < http.StatusBadRequest || response.Body == nil {
		return response, err
	}
	const maxStatusBody = 16 << 10
	prefix, _ := io.ReadAll(io.LimitReader(response.Body, maxStatusBody))
	response.Body = io.NopCloser(io.MultiReader(bytes.NewReader(prefix), response.Body))
	var status metav1.Status
	if json.Unmarshal(prefix, &status) != nil {
		status.Reason = metav1.StatusReasonUnknown
	} else if status.Reason == "" && response.StatusCode == http.StatusUnprocessableEntity {
		// Kubernetes maps generic JSON Patch failures to HTTP 422 even when its
		// response omits the Status.reason field.
		status.Reason = metav1.StatusReasonInvalid
	}
	path := "unknown"
	method := "unknown"
	if request.URL != nil {
		path = request.URL.EscapedPath()
	}
	if request.Method != "" {
		method = request.Method
	}
	if t.logger != nil {
		t.logger.Warn("Kubernetes API request rejected", "method", method, "path", path, "status", response.StatusCode, "reason", status.Reason, "audit_id", response.Header.Get("Audit-Id"))
	}
	return response, err
}

func configuredMTLSEnabled(enabled, clientCert, clientKey, serverCA, serverName, legacyCA string) (bool, error) {
	if enabled == "" {
		enabled = "false" // Backward-compatible for installations without mTLS settings.
	}
	if enabled != "true" && enabled != "false" {
		return false, fmt.Errorf("KORDEX_MTLS_ENABLED must be true or false")
	}
	if enabled == "false" && (clientCert != "" || clientKey != "" || serverCA != "" || serverName != "") {
		return false, fmt.Errorf("mTLS file settings require KORDEX_MTLS_ENABLED=true")
	}
	if enabled == "true" && (clientCert == "" || clientKey == "" || serverCA == "" || serverName == "") {
		return false, fmt.Errorf("mTLS requires client certificate, client key, server CA, and server DNS name settings")
	}
	if enabled == "true" && legacyCA != "" {
		return false, fmt.Errorf("KORDEX_CA_FILE cannot be combined with mTLS; use KORDEX_MTLS_SERVER_CA_FILE")
	}
	return enabled == "true", nil
}
