package admission

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	controlleradmission "sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
)

const (
	registrationTestNamespace = "kordex-system"
	registrationAgentSA       = "kordex-agent"
	registrationOperatorSA    = "kordex-operator"
	registrationClusterID     = "11111111-1111-4111-8111-111111111111"
	registrationOldID         = "22222222-2222-4222-8222-222222222222"
	registrationReplacementID = "44444444-4444-4444-8444-444444444444"
	registrationRecoveryID    = "33333333-3333-4333-8333-333333333333"
)

type registrationAdmissionTest struct {
	t          *testing.T
	ctx        context.Context
	env        *envtest.Environment
	cfg        *rest.Config
	admin      kubernetes.Interface
	client     client.Client
	server     webhook.Server
	wh         *envtest.WebhookInstallOptions
	stop       context.CancelFunc
	done       chan error
	boundary   *RegistrationLeaseBoundary
	clusterUID string
	keys       map[string]ed25519.PublicKey
	private    ed25519.PrivateKey
}

func TestRegistrationLeaseBoundaryUsesAuthenticatedAPIServerAdmission(t *testing.T) {
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if assets == "" {
		t.Skip("KUBEBUILDER_ASSETS is required for the Kubernetes API-server admission test")
	}
	h := startRegistrationAdmissionTest(t, false)
	defer h.stopServer()
	ownedAtCreation := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: registrationTestNamespace}, Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To(registrationClusterID)}}
	if _, err := h.admin.CoordinationV1().Leases(registrationTestNamespace).Create(h.ctx, ownedAtCreation, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server admitted an owned Lease on initial creation: %v", err)
	}
	forgedApplied, err := json.Marshal(&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: registrationTestNamespace}, Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To(registrationOldID)}})
	if err != nil {
		t.Fatal(err)
	}
	fakeAppliedSource := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: registrationTestNamespace, Annotations: map[string]string{kubectlLastAppliedAnnotation: string(forgedApplied)}}}
	if _, err = h.admin.CoordinationV1().Leases(registrationTestNamespace).Create(h.ctx, fakeAppliedSource, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server trusted a forged kubectl last-applied ownership manifest: %v", err)
	}
	unapprovedMetadata := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{
		Name: protocol.ConnectionLease, Namespace: registrationTestNamespace,
		Labels:      map[string]string{"operations.kordex.local/transfer": "true"},
		Annotations: map[string]string{"operations.kordex.local/transfer": "true"},
	}}
	if _, err = h.admin.CoordinationV1().Leases(registrationTestNamespace).Create(h.ctx, unapprovedMetadata, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("API server accepted arbitrary Lease bootstrap metadata: %v", err)
	}
	if err := h.createEmptyConnectionLease(); err != nil {
		t.Fatal(err)
	}
	agentConfig := h.serviceAccountConfig(registrationAgentSA)
	operatorConfig := h.serviceAccountConfig(registrationOperatorSA)
	agent, err := kubernetes.NewForConfig(agentConfig)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := kubernetes.NewForConfig(operatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	leases := h.admin.CoordinationV1().Leases(registrationTestNamespace)
	lease, err := leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	holder := registrationClusterID
	lease.Spec.HolderIdentity = &holder
	lease.Spec.LeaseDurationSeconds = ptr.To(int32(protocol.ConnectionTTL.Seconds()))
	lease.Spec.RenewTime = &metav1.MicroTime{Time: time.Now().UTC()}
	lease.Annotations[protocol.RegistrationClusterUIDAnnotation] = h.clusterUID
	lease.Annotations[protocol.RegistrationFencingGenerationAnnotation] = "0"
	if _, err = operator.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, lease, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("authenticated operator could not initialize the empty Lease: %v", err)
	}

	lease, err = leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	lease.Spec.RenewTime = &metav1.MicroTime{Time: time.Now().UTC().Add(time.Second)}
	if _, err = agent.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, lease, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("agent same-holder renewal was rejected: %v", err)
	}
	lease, err = leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	lease.Spec.RenewTime = &metav1.MicroTime{Time: time.Now().UTC().Add(2 * time.Minute)}
	if _, err = agent.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, lease, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("agent future-dated the connection Lease renewal: %v", err)
	}
	for name, change := range map[string]func(*coordinationv1.Lease){
		"holder identity": func(candidate *coordinationv1.Lease) { candidate.Spec.HolderIdentity = ptr.To(registrationOldID) },
		"fencing generation": func(candidate *coordinationv1.Lease) {
			candidate.Annotations[protocol.RegistrationFencingGenerationAnnotation] = "9"
		},
		"cluster UID": func(candidate *coordinationv1.Lease) {
			candidate.Annotations[protocol.RegistrationClusterUIDAnnotation] = "foreign-cluster"
		},
		"recovery ID": func(candidate *coordinationv1.Lease) {
			candidate.Annotations[protocol.RegistrationRecoveryIDAnnotation] = registrationRecoveryID
		},
		"unauthorized label": func(candidate *coordinationv1.Lease) {
			candidate.Labels = map[string]string{"security.kordex.local/transfer": "true"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			current, getErr := leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
			if getErr != nil {
				t.Fatal(getErr)
			}
			change(current)
			if _, updateErr := agent.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, current, metav1.UpdateOptions{}); updateErr == nil || !apierrors.IsForbidden(updateErr) {
				t.Fatalf("agent security mutation was not rejected by the API server: %v", updateErr)
			}
		})
	}

	current, err := leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	patch := []byte(`{"metadata":{"annotations":{"operations.kordex.local/fencing-generation":"9"}}}`)
	if _, err = agent.CoordinationV1().Leases(registrationTestNamespace).Patch(h.ctx, protocol.ConnectionLease, types.MergePatchType, patch, metav1.PatchOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("agent unauthorized merge patch was not rejected by API admission: %v", err)
	}
	if err = agent.CoordinationV1().Leases(registrationTestNamespace).Delete(h.ctx, protocol.ConnectionLease, metav1.DeleteOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("agent Lease deletion was not rejected by API admission: %v", err)
	}
	if _, err = agent.CoordinationV1().Leases(registrationTestNamespace).Create(h.ctx, &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: registrationTestNamespace}}, metav1.CreateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("agent could recreate the connection Lease: %v", err)
	}
	unchanged, err := leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil || unchanged.ResourceVersion != current.ResourceVersion {
		t.Fatalf("denied delete or recreation changed the Lease: rv=%q err=%v", unchanged.ResourceVersion, err)
	}

	other := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: "unrelated-lease", Namespace: registrationTestNamespace}}
	if _, err = leases.Create(h.ctx, other, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	other, err = leases.Get(h.ctx, other.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other.Spec.HolderIdentity = ptr.To("arbitrary-unrelated-holder")
	if _, err = agent.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, other, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("exact-name webhook intercepted an unrelated Lease: %v", err)
	}
	if _, err = h.admin.CoreV1().Namespaces().Create(h.ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other-registration-namespace"}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	otherNamespaceLease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: "other-registration-namespace"}}
	otherNamespaceLease, err = h.admin.CoordinationV1().Leases(otherNamespaceLease.Namespace).Create(h.ctx, otherNamespaceLease, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	otherNamespaceLease.Spec.HolderIdentity = ptr.To("unrelated-cluster")
	if _, err = h.admin.CoordinationV1().Leases(otherNamespaceLease.Namespace).Update(h.ctx, otherNamespaceLease, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("namespace match intercepted a different namespace's connection-named Lease: %v", err)
	}

	impersonated := rest.CopyConfig(agentConfig)
	impersonated.Impersonate.UserName = "system:serviceaccount:" + registrationTestNamespace + ":" + registrationOperatorSA
	impersonationClient, err := kubernetes.NewForConfig(impersonated)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = impersonationClient.CoordinationV1().Leases(registrationTestNamespace).Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("agent ServiceAccount impersonated the operator: %v", err)
	}

	// An operator identity alone is not transfer authority.
	current, err = leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	current.Spec.HolderIdentity = ptr.To(registrationOldID)
	if _, err = operator.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, current, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("operator transferred the Lease without signed authorization: %v", err)
	}

	// Restarting the agent process keeps the API-server boundary in force; the
	// new client uses the same authenticated ServiceAccount token.
	restartedAgent, err := kubernetes.NewForConfig(agentConfig)
	if err != nil {
		t.Fatal(err)
	}
	current, err = leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	current.Spec.RenewTime = &metav1.MicroTime{Time: time.Now().UTC().Add(2 * time.Second)}
	if _, err = restartedAgent.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, current, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("agent renewal after process restart failed: %v", err)
	}

	// A webhook outage is rejected by API admission; after restart, same-holder
	// renewal succeeds and the installed ValidatingWebhookConfiguration remains.
	h.stopWebhook()
	current, err = leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	current.Spec.RenewTime = &metav1.MicroTime{Time: time.Now().UTC().Add(3 * time.Second)}
	if _, err = restartedAgent.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, current, metav1.UpdateOptions{}); err == nil || (!apierrors.IsInternalError(err) && !apierrors.IsServiceUnavailable(err) && !apierrors.IsTimeout(err)) {
		t.Fatalf("API server did not fail closed during admission service outage: %v", err)
	}
	h.startWebhook()
	configuration, err := h.admin.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(h.ctx, RegistrationLeaseWebhookConfiguration, metav1.GetOptions{})
	if err != nil || len(configuration.Webhooks) != 1 || configuration.Webhooks[0].FailurePolicy == nil || *configuration.Webhooks[0].FailurePolicy != admissionregistrationv1.Fail {
		t.Fatalf("API-server fail-closed admission configuration did not persist across webhook restart: configuration=%+v err=%v", configuration, err)
	}
	current, err = leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	current.Spec.RenewTime = &metav1.MicroTime{Time: time.Now().UTC().Add(4 * time.Second)}
	if _, err = restartedAgent.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, current, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("admission did not resume after operator webhook restart: %v", err)
	}
}

func TestInitialConnectionLeaseAcceptsOnlyKnownInstallerMetadata(t *testing.T) {
	const namespace = registrationTestNamespace
	tests := []struct {
		name        string
		labels      map[string]string
		annotations map[string]string
		want        bool
	}{
		{
			name: "distributed Kustomize bootstrap",
			annotations: map[string]string{
				helmKeepAnnotation:    "keep",
				argocdPruneAnnotation: "Prune=false",
				fluxPruneAnnotation:   "disabled",
			},
			want: true,
		},
		{
			name:   "Helm bootstrap ownership metadata",
			labels: map[string]string{helmManagedByLabel: "Helm"},
			annotations: map[string]string{
				helmKeepAnnotation:             "keep",
				helmReleaseNameAnnotation:      "kordex",
				helmReleaseNamespaceAnnotation: namespace,
			},
			want: true,
		},
		{
			name: "retained Helm pre-install bootstrap hook",
			annotations: map[string]string{
				helmHookAnnotation:       "pre-install",
				helmHookWeightAnnotation: "-10",
				helmKeepAnnotation:       "keep",
			},
			want: true,
		},
		{
			name: "Helm bootstrap hook cannot request deletion",
			annotations: map[string]string{
				helmHookAnnotation:           "pre-install",
				helmHookWeightAnnotation:     "-10",
				helmKeepAnnotation:           "keep",
				"helm.sh/hook-delete-policy": "before-hook-creation",
			},
			want: false,
		},
		{
			name: "wrong Helm bootstrap hook",
			annotations: map[string]string{
				helmHookAnnotation:       "pre-upgrade",
				helmHookWeightAnnotation: "-10",
				helmKeepAnnotation:       "keep",
			},
			want: false,
		},
		{
			name: "hook weight without hook",
			annotations: map[string]string{
				helmHookWeightAnnotation: "-10",
			},
			want: false,
		},
		{
			name: "kubectl recorded Kustomize bootstrap source",
			annotations: func() map[string]string {
				applied, err := json.Marshal(&coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{
					Name:      protocol.ConnectionLease,
					Namespace: namespace,
					Annotations: map[string]string{
						helmKeepAnnotation:    "keep",
						argocdPruneAnnotation: "Prune=false",
						fluxPruneAnnotation:   "disabled",
					},
				}})
				if err != nil {
					t.Fatal(err)
				}
				return map[string]string{kubectlLastAppliedAnnotation: string(applied)}
			}(),
			want: true,
		},
		{
			name:        "arbitrary label",
			labels:      map[string]string{"operations.kordex.local/transfer": "true"},
			annotations: map[string]string{helmKeepAnnotation: "keep"},
			want:        false,
		},
		{
			name:        "arbitrary annotation",
			annotations: map[string]string{"operations.kordex.local/transfer": "true"},
			want:        false,
		},
		{
			name:        "wrong GitOps pruning value",
			annotations: map[string]string{argocdPruneAnnotation: "Prune=true"},
			want:        false,
		},
		{
			name:   "Helm release namespace mismatch",
			labels: map[string]string{helmManagedByLabel: "Helm"},
			annotations: map[string]string{
				helmReleaseNameAnnotation:      "kordex",
				helmReleaseNamespaceAnnotation: "other-namespace",
			},
			want: false,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := validInitialLeaseMetadata(test.labels, test.annotations, namespace, true); got != test.want {
				t.Fatalf("validInitialLeaseMetadata() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestRegistrationLeaseBoundaryAllowsOnlySignedFencedRecovery(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS is required for the Kubernetes API-server admission test")
	}
	h := startRegistrationAdmissionTest(t, true)
	defer h.stopServer()
	// The deployed operator still knows the old registration; the signed local
	// authorization must select the replacement identity for transfer.
	h.boundary.RegistrationID = registrationOldID
	operator, err := kubernetes.NewForConfig(h.serviceAccountConfig(registrationOperatorSA))
	if err != nil {
		t.Fatal(err)
	}
	leases := h.admin.CoordinationV1().Leases(registrationTestNamespace)
	old, err := leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	expiryAlone := old.DeepCopy()
	expiryAlone.Spec.HolderIdentity = ptr.To(registrationReplacementID)
	expiryAlone.Annotations[protocol.RegistrationClusterUIDAnnotation] = h.clusterUID
	expiryAlone.Annotations[protocol.RegistrationFencingGenerationAnnotation] = "1"
	expiryAlone.Annotations[protocol.RegistrationRecoveryIDAnnotation] = registrationRecoveryID
	expiryAlone.Spec.RenewTime = &metav1.MicroTime{Time: time.Now().UTC()}
	if _, err = operator.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, expiryAlone, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("elapsed Lease expiry alone authorized transfer: %v", err)
	}
	evidence := protocol.RegistrationRecoveryEvidence{
		OldClusterID: registrationOldID, NewClusterID: registrationReplacementID, ManagedClusterID: registrationClusterID, ClusterUID: h.clusterUID,
		LeaseResourceVersion: old.ResourceVersion, FencingGeneration: 0, ObservedAt: time.Now().UTC(),
	}
	_, replacementPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	evidence.OperationDigest, err = protocol.RegistrationRecoveryOperationDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err = protocol.SignRegistrationRecoveryNewIdentity(evidence, replacementPrivate)
	if err != nil {
		t.Fatal(err)
	}
	evidenceBytes, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	authorization := protocol.RegistrationRecoveryAuthorization{
		RecoveryID: registrationRecoveryID, OrganizationID: "55555555-5555-4555-8555-555555555555", OldClusterID: registrationOldID, NewClusterID: registrationReplacementID,
		ManagedClusterID: registrationClusterID, NewIdentityKeyID: evidence.NewIdentityKeyID,
		ClusterUID: h.clusterUID, ExpectedLeaseVersion: old.ResourceVersion, ExpectedFencingGeneration: 0,
		NewFencingGeneration: 1, OperationDigest: evidence.OperationDigest, Initiator: "oidc:first-reviewer",
		Approver: "oidc:second-reviewer", Mode: protocol.RecoveryModeIndependent,
		IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(2 * time.Minute),
	}
	signed, err := protocol.SignRegistrationRecovery(authorization, h.private)
	if err != nil {
		t.Fatal(err)
	}
	recovery := &operations.RegistrationRecovery{ObjectMeta: metav1.ObjectMeta{Name: "recovery-" + registrationRecoveryID, Namespace: registrationTestNamespace}, Spec: operations.RegistrationRecoverySpec{Authorization: signed.Authorization, Signature: signed.Signature, Evidence: string(evidenceBytes)}}
	if err = h.client.Create(h.ctx, recovery); err != nil {
		t.Fatal(err)
	}

	makeTransfer := func(base *coordinationv1.Lease) *coordinationv1.Lease {
		next := base.DeepCopy()
		next.Spec.HolderIdentity = ptr.To(registrationReplacementID)
		next.Spec.RenewTime = &metav1.MicroTime{Time: time.Now().UTC()}
		next.Spec.LeaseDurationSeconds = ptr.To(int32(protocol.ConnectionTTL.Seconds()))
		next.Annotations[protocol.RegistrationClusterUIDAnnotation] = h.clusterUID
		next.Annotations[protocol.RegistrationRecoveryIDAnnotation] = registrationRecoveryID
		next.Annotations[protocol.RegistrationFencingGenerationAnnotation] = "1"
		return next
	}

	// An interrupted/partial takeover cannot change the holder, generation, or
	// identity annotations. The same signed CAS remains usable while old state
	// is unchanged.
	partial := makeTransfer(old)
	partial.Annotations[protocol.RegistrationFencingGenerationAnnotation] = "2"
	if _, err = operator.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, partial, metav1.UpdateOptions{}); err == nil || !apierrors.IsForbidden(err) {
		t.Fatalf("stale generation takeover was admitted: %v", err)
	}
	stillOld, err := leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil || stillOld.ResourceVersion != old.ResourceVersion || *stillOld.Spec.HolderIdentity != registrationOldID {
		t.Fatalf("rejected partial takeover mutated old registration: lease=%+v err=%v", stillOld, err)
	}

	// The durable signed recovery survives an operator webhook restart; the
	// API-server policy remains installed and still gates the eventual transfer.
	h.stopWebhook()
	h.startWebhook()
	configuration, err := h.admin.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(h.ctx, RegistrationLeaseWebhookConfiguration, metav1.GetOptions{})
	if err != nil || len(configuration.Webhooks) != 1 || configuration.Webhooks[0].FailurePolicy == nil || *configuration.Webhooks[0].FailurePolicy != admissionregistrationv1.Fail {
		t.Fatalf("fail-closed admission configuration did not persist through recovery restart: configuration=%+v err=%v", configuration, err)
	}

	first := makeTransfer(old)
	second := makeTransfer(old)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, candidate := range []*coordinationv1.Lease{first, second} {
		wg.Add(1)
		go func(lease *coordinationv1.Lease) {
			defer wg.Done()
			_, updateErr := operator.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, lease, metav1.UpdateOptions{})
			results <- updateErr
		}(candidate)
	}
	wg.Wait()
	close(results)
	succeeded, failed := 0, 0
	for updateErr := range results {
		if updateErr == nil {
			succeeded++
		} else {
			failed++
		}
	}
	if succeeded != 1 || failed != 1 {
		t.Fatalf("concurrent signed recovery had unsafe outcomes: success=%d failed=%d", succeeded, failed)
	}
	transferred, err := leases.Get(h.ctx, protocol.ConnectionLease, metav1.GetOptions{})
	if err != nil || *transferred.Spec.HolderIdentity != registrationReplacementID || transferred.Annotations[protocol.RegistrationRecoveryIDAnnotation] != registrationRecoveryID || transferred.Annotations[protocol.RegistrationFencingGenerationAnnotation] != "1" {
		t.Fatalf("authorized recovery did not complete exactly once: lease=%+v err=%v", transferred, err)
	}
	// An operator configured with the previous registration must still accept
	// the signed dynamic recovery target and preserve same-holder renewal after
	// the transfer. The identity change is authorized by the recovery object.
	agent, err := kubernetes.NewForConfig(h.serviceAccountConfig(registrationAgentSA))
	if err != nil {
		t.Fatal(err)
	}
	transferred.Spec.RenewTime = &metav1.MicroTime{Time: time.Now().UTC()}
	if _, err = agent.CoordinationV1().Leases(registrationTestNamespace).Update(h.ctx, transferred, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("replacement holder renewal failed with stale operator registration configuration: %v", err)
	}
}

func startRegistrationAdmissionTest(t *testing.T, seedOldRegistration bool) *registrationAdmissionTest {
	t.Helper()
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	env := &envtest.Environment{BinaryAssetsDirectory: assets, CRDDirectoryPaths: []string{filepath.Join("..", "..", "config", "crd")}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Error(err)
		}
	})
	ctx := context.Background()
	admin, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, namespace := range []string{registrationTestNamespace, protocol.SlotNamespace} {
		if _, err = admin.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	kubeSystem, err := admin.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		kubeSystem, err = admin.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}}, metav1.CreateOptions{})
	}
	if err != nil || kubeSystem.UID == "" {
		t.Fatalf("Kubernetes cluster UID unavailable: namespace=%+v error=%v", kubeSystem, err)
	}
	adminClient, err := newAdmissionTestClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if seedOldRegistration {
		holder := registrationOldID
		lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: registrationTestNamespace, Annotations: map[string]string{
			protocol.RegistrationClusterUIDAnnotation: string(kubeSystem.UID), protocol.RegistrationFencingGenerationAnnotation: "0",
		}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder, RenewTime: &metav1.MicroTime{Time: time.Now().UTC().Add(-24 * time.Hour)}, LeaseDurationSeconds: ptr.To(int32(protocol.ConnectionTTL.Seconds()))}}
		if _, err = admin.CoordinationV1().Leases(registrationTestNamespace).Create(ctx, lease, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	wh := &envtest.WebhookInstallOptions{ValidatingWebhooks: []*admissionregistrationv1.ValidatingWebhookConfiguration{testRegistrationLeaseWebhookConfiguration()}}
	if err = wh.PrepWithoutInstalling(); err != nil {
		t.Fatal(err)
	}
	servingCertificate, err := tls.LoadX509KeyPair(filepath.Join(wh.LocalServingCertDir, "tls.crt"), filepath.Join(wh.LocalServingCertDir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := wh.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	server := webhook.NewServer(webhook.Options{Host: wh.LocalServingHost, Port: wh.LocalServingPort, TLSOpts: []func(*tls.Config){func(config *tls.Config) {
		config.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &servingCertificate, nil }
	}}})
	registrationID := registrationClusterID
	if seedOldRegistration {
		registrationID = registrationReplacementID
	}
	boundary := &RegistrationLeaseBoundary{Reader: adminClient, Keys: nil, ManagedClusterID: registrationClusterID, RegistrationID: registrationID, Namespace: registrationTestNamespace, AgentServiceAccount: registrationAgentSA, OperatorServiceAccount: registrationOperatorSA}
	if seedOldRegistration {
		public, private, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		boundary.Keys = map[string]ed25519.PublicKey{protocol.KeyID(public): public}
		h := &registrationAdmissionTest{t: t, ctx: ctx, env: env, cfg: cfg, admin: admin, client: adminClient, server: server, wh: wh, boundary: boundary, clusterUID: string(kubeSystem.UID), keys: boundary.Keys, private: private}
		server.Register(RegistrationLeaseWebhookPath, &controlleradmission.Webhook{Handler: boundary})
		h.startWebhook()
		if err = wh.Install(cfg); err != nil {
			t.Fatal(err)
		}
		h.installServiceAccounts()
		return h
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	boundary.Keys = map[string]ed25519.PublicKey{protocol.KeyID(public): public}
	h := &registrationAdmissionTest{t: t, ctx: ctx, env: env, cfg: cfg, admin: admin, client: adminClient, server: server, wh: wh, boundary: boundary, clusterUID: string(kubeSystem.UID), keys: boundary.Keys, private: private}
	server.Register(RegistrationLeaseWebhookPath, &controlleradmission.Webhook{Handler: boundary})
	h.startWebhook()
	if err = wh.Install(cfg); err != nil {
		t.Fatal(err)
	}
	h.installServiceAccounts()
	return h
}

func testRegistrationLeaseWebhookConfiguration() *admissionregistrationv1.ValidatingWebhookConfiguration {
	scope, failure, match, sideEffects := admissionregistrationv1.NamespacedScope, admissionregistrationv1.Fail, admissionregistrationv1.Exact, admissionregistrationv1.SideEffectClassNone
	path := RegistrationLeaseWebhookPath
	return &admissionregistrationv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: RegistrationLeaseWebhookConfiguration}, Webhooks: []admissionregistrationv1.ValidatingWebhook{{
		Name: RegistrationLeaseWebhookName, AdmissionReviewVersions: []string{"v1"}, FailurePolicy: &failure, MatchPolicy: &match, SideEffects: &sideEffects, TimeoutSeconds: ptr.To(int32(5)),
		ClientConfig:    admissionregistrationv1.WebhookClientConfig{Service: &admissionregistrationv1.ServiceReference{Name: "registration-test", Namespace: registrationTestNamespace, Path: &path}},
		MatchConditions: []admissionregistrationv1.MatchCondition{{Name: "kordex-namespace", Expression: `request.namespace == "kordex-system"`}, {Name: "connection-lease-name", Expression: `request.name == "kordex-hub-connection"`}},
		Rules:           []admissionregistrationv1.RuleWithOperations{{Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update, admissionregistrationv1.Delete}, Rule: admissionregistrationv1.Rule{APIGroups: []string{"coordination.k8s.io"}, APIVersions: []string{"v1"}, Resources: []string{"leases"}, Scope: &scope}}},
	}}}
}

func (h *registrationAdmissionTest) installServiceAccounts() {
	h.t.Helper()
	for _, sa := range []string{registrationAgentSA, registrationOperatorSA} {
		if _, err := h.admin.CoreV1().ServiceAccounts(registrationTestNamespace).Create(h.ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: sa}}, metav1.CreateOptions{}); err != nil {
			h.t.Fatal(err)
		}
	}
	rules := []struct {
		name  string
		verbs []string
	}{
		{name: registrationAgentSA, verbs: []string{"get", "update", "patch", "delete"}},
		{name: registrationOperatorSA, verbs: []string{"get", "update"}},
	}
	for _, item := range rules {
		policyRules := []rbacv1.PolicyRule{{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, ResourceNames: []string{protocol.ConnectionLease, "unrelated-lease"}, Verbs: item.verbs}}
		if item.name == registrationOperatorSA {
			policyRules = append(policyRules, rbacv1.PolicyRule{APIGroups: []string{operations.GroupVersion.Group}, Resources: []string{"registrationrecoveries", "nodemaintenances"}, Verbs: []string{"get", "list", "watch"}})
		}
		role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: item.name, Namespace: registrationTestNamespace}, Rules: policyRules}
		if _, err := h.admin.RbacV1().Roles(registrationTestNamespace).Create(h.ctx, role, metav1.CreateOptions{}); err != nil {
			h.t.Fatal(err)
		}
		binding := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: item.name, Namespace: registrationTestNamespace}, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: role.Name}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: registrationTestNamespace, Name: item.name}}}
		if _, err := h.admin.RbacV1().RoleBindings(registrationTestNamespace).Create(h.ctx, binding, metav1.CreateOptions{}); err != nil {
			h.t.Fatal(err)
		}
	}
	slotRole := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "registration-test-slot-reader", Namespace: protocol.SlotNamespace}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, ResourceNames: []string{protocol.SlotLease}, Verbs: []string{"get"}}}}
	if _, err := h.admin.RbacV1().Roles(protocol.SlotNamespace).Create(h.ctx, slotRole, metav1.CreateOptions{}); err != nil {
		h.t.Fatal(err)
	}
	slotBinding := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: slotRole.Name, Namespace: protocol.SlotNamespace}, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: slotRole.Name}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: registrationTestNamespace, Name: registrationOperatorSA}}}
	if _, err := h.admin.RbacV1().RoleBindings(protocol.SlotNamespace).Create(h.ctx, slotBinding, metav1.CreateOptions{}); err != nil {
		h.t.Fatal(err)
	}
	clusterRole := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "registration-test-cluster-identity-reader"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{"kube-system"}, Verbs: []string{"get"}}}}
	if _, err := h.admin.RbacV1().ClusterRoles().Create(h.ctx, clusterRole, metav1.CreateOptions{}); err != nil {
		h.t.Fatal(err)
	}
	clusterBinding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: clusterRole.Name}, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: clusterRole.Name}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: registrationTestNamespace, Name: registrationOperatorSA}}}
	if _, err := h.admin.RbacV1().ClusterRoleBindings().Create(h.ctx, clusterBinding, metav1.CreateOptions{}); err != nil {
		h.t.Fatal(err)
	}
	operatorReader, err := newAdmissionTestClient(h.serviceAccountConfig(registrationOperatorSA))
	if err != nil {
		h.t.Fatal(err)
	}
	h.boundary.Reader = operatorReader
}

func (h *registrationAdmissionTest) serviceAccountConfig(name string) *rest.Config {
	h.t.Helper()
	serviceAccount := name
	token, err := h.admin.CoreV1().ServiceAccounts(registrationTestNamespace).CreateToken(h.ctx, serviceAccount, &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: ptr.To[int64](600)}}, metav1.CreateOptions{})
	if err != nil {
		h.t.Fatal(err)
	}
	review, err := h.admin.AuthenticationV1().TokenReviews().Create(h.ctx, &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{Token: token.Status.Token}}, metav1.CreateOptions{})
	if err != nil || !review.Status.Authenticated || review.Status.User.Username != "system:serviceaccount:"+registrationTestNamespace+":"+serviceAccount {
		h.t.Fatalf("ServiceAccount token authentication did not resolve to expected principal: review=%+v err=%v", review, err)
	}
	userConfig := rest.CopyConfig(h.cfg)
	userConfig.BearerToken = token.Status.Token
	userConfig.BearerTokenFile = ""
	userConfig.CertData, userConfig.KeyData = nil, nil
	userConfig.CertFile, userConfig.KeyFile = "", ""
	userConfig.AuthProvider = nil
	return userConfig
}

func (h *registrationAdmissionTest) createEmptyConnectionLease() error {
	annotations := map[string]string{
		helmHookAnnotation:       "pre-install",
		helmHookWeightAnnotation: "-10",
		helmKeepAnnotation:       "keep",
	}
	_, err := h.admin.CoordinationV1().Leases(registrationTestNamespace).Create(h.ctx, &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: protocol.ConnectionLease, Namespace: registrationTestNamespace, Annotations: annotations}}, metav1.CreateOptions{})
	return err
}

func (h *registrationAdmissionTest) startWebhook() {
	h.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h.stop = cancel
	done := make(chan error, 1)
	h.done = done
	go func() { done <- h.server.Start(ctx) }()
	waitForAdmissionListener(h.t, h.wh.LocalServingHost, h.wh.LocalServingPort, done)
}

func (h *registrationAdmissionTest) stopWebhook() {
	h.t.Helper()
	if h.stop == nil {
		return
	}
	h.stop()
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		h.t.Fatal("registration Lease admission server did not stop")
	}
	h.stop = nil
}

func (h *registrationAdmissionTest) stopServer() {
	h.stopWebhook()
}

func waitForAdmissionListener(t *testing.T, host string, port int, done <-chan error) {
	t.Helper()
	address := net.JoinHostPort(host, strconv.Itoa(port))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			_ = connection.Close()
			return
		}
		select {
		case serverErr := <-done:
			t.Fatalf("admission listener exited before startup: %v", serverErr)
		default:
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("admission listener %s did not bind before timeout", address)
}
