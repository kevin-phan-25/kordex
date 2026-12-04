package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	apiMeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	operations "kordex.local/api/operations/v1alpha1"
	"kordex.local/api/protocol"
)

func TestPolicyReconcilerRequiresExplicitActionsAndUpgradePlans(t *testing.T) {
	tests := []struct {
		name       string
		actions    []string
		wantStatus metav1.ConditionStatus
		wantReason string
	}{
		{name: "missing actions", wantStatus: metav1.ConditionFalse, wantReason: "InvalidAllowedActions"},
		{name: "safe actions", actions: []string{protocol.ValidateOnly, protocol.DrainAndVerify}, wantStatus: metav1.ConditionTrue, wantReason: "PolicyAccepted"},
		{name: "invalid protected-node selector", actions: []string{protocol.ValidateOnly}, wantStatus: metav1.ConditionFalse, wantReason: "InvalidProtectedNodeSelector"},
		{name: "upgrade action without plan", actions: []string{protocol.UpgradePackages}, wantStatus: metav1.ConditionFalse, wantReason: "UpgradeActionPlanMismatch"},
		{name: "K3s action without plan", actions: []string{protocol.UpgradeK3s}, wantStatus: metav1.ConditionFalse, wantReason: "UpgradeActionPlanMismatch"},
		{name: "K3s action executor disabled", actions: []string{protocol.UpgradeK3s}, wantStatus: metav1.ConditionFalse, wantReason: "K3sExecutorUnavailable"},
		{name: "multiple native plans accepted", actions: []string{protocol.UpgradePackages, protocol.UpgradeNodePool}, wantStatus: metav1.ConditionTrue, wantReason: "PolicyAccepted"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			if err := operations.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			policy := &operations.MaintenancePolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "policy", UID: types.UID("policy-uid"), Generation: 1},
				Spec:       operations.MaintenancePolicySpec{NodeSelector: metav1.LabelSelector{}, AllowedActions: test.actions},
			}
			if test.name == "invalid protected-node selector" {
				policy.Spec.ProtectedNodeSelector = &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "pool", Operator: "Unknown"}}}
			}
			if test.name == "K3s action executor disabled" {
				policy.Spec.K3sUpgrade = &protocol.K3sUpgradePolicy{SchemaVersion: 1, TargetVersion: "v1.36.7+k3s1", UpgradeImage: "ghcr.io/k3s-io/k3s-upgrade:v1.36.7-k3s1@sha256:" + strings.Repeat("a", 64), SUCNamespace: "system-upgrade", SUCControllerName: "system-upgrade-controller", SUCControllerUID: "11111111-1111-4111-8111-111111111111", SUCControllerImageDigest: "sha256:" + strings.Repeat("b", 64), Timeout: 30 * time.Minute}
			}
			if test.name == "multiple native plans accepted" {
				policy.Spec.Upgrade = &protocol.UpgradePolicy{
					SchemaVersion: 1, ID: "ubuntu-workers", OSFamily: "debian", OSID: "ubuntu", OSMajor: "24", OSMinor: "04",
					ExecutionBackend: "ansible-ee", ActionMarkerVersion: 1, PlaybookCatalogID: "kordex.os-upgrade.debian.v2",
					ExecutionEnvironment: "registry.example.com/kordex/ansible-ee@sha256:" + strings.Repeat("a", 64),
					PlaybookDigest:       strings.Repeat("b", 64), CollectionsDigest: strings.Repeat("c", 64),
					Packages: []protocol.PackagePin{{Name: "curl", Version: "8.5.0-1"}}, Channel: "stable", Reboot: protocol.RebootNever,
					ExecutionTimeout: time.Minute, RebootTimeout: time.Minute, VerificationTimeout: time.Minute, MaxAttempts: 1,
				}
				policy.Spec.ProviderUpgrade = &protocol.ProviderNodeUpgradePlan{
					SchemaVersion: 2, Provider: "gke",
					Resource:      "projects/test-project/locations/us-central1-a/clusters/test-cluster/nodePools/default-pool",
					TargetVersion: "1.36.5-gke.100", MaxSurge: 1, Timeout: 5 * time.Minute,
				}
			}
			kubeClient := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&operations.MaintenancePolicy{}).WithObjects(policy).Build()
			reconciler := &PolicyReconciler{Client: kubeClient}
			if _, err := reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(policy)}); err != nil {
				t.Fatal(err)
			}
			var observed operations.MaintenancePolicy
			if err := kubeClient.Get(context.Background(), client.ObjectKeyFromObject(policy), &observed); err != nil {
				t.Fatal(err)
			}
			ready := apiMeta.FindStatusCondition(observed.Status.Conditions, "Ready")
			if ready == nil || ready.Status != test.wantStatus || ready.Reason != test.wantReason {
				t.Fatalf("unexpected Ready condition: %+v", ready)
			}
		})
	}
}
