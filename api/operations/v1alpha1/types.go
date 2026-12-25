// Package v1alpha1 defines local maintenance reconciliation contracts.
// +kubebuilder:object:generate=true
// +groupName=operations.kordex.local
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"kordex.local/api/protocol"
)

var GroupVersion = schema.GroupVersion{Group: protocol.OperationGroup, Version: protocol.OperationVersion}
var SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)
var AddToScheme = SchemeBuilder.AddToScheme

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=nm
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.reason`
type NodeMaintenance struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              NodeMaintenanceSpec   `json:"spec"`
	Status            NodeMaintenanceStatus `json:"status,omitempty"`
}

// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="operation authorization is immutable"
type NodeMaintenanceSpec struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=8192
	Authorization string `json:"authorization"`
	// +kubebuilder:validation:MinLength=86
	// +kubebuilder:validation:MaxLength=86
	Signature string `json:"signature"`
}

func (s NodeMaintenanceSpec) Command() protocol.MaintenanceCommand {
	return protocol.MaintenanceCommand{Authorization: s.Authorization, Signature: s.Signature}
}

type WorkloadReference struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
	Replicas  int32  `json:"replicas"`
}
type EvictionRecord struct {
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	UID       string            `json:"uid"`
	Workload  WorkloadReference `json:"workload"`
}
type NodeMaintenanceStatus struct {
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	OperationID        string `json:"operationId,omitempty"`
	TargetNodeName     string `json:"targetNodeName,omitempty"`
	TargetNodeUID      string `json:"targetNodeUid,omitempty"`
	Phase              string `json:"phase,omitempty"`
	Reason             string `json:"reason,omitempty"`
	Sequence           int64  `json:"sequence,omitempty"`
	ResumePhase        string `json:"resumePhase,omitempty"`
	FailureReason      string `json:"failureReason,omitempty"`
	Outcome            string `json:"outcome,omitempty"`
	// UpgradeCheckpoint is the durable upgrade lifecycle record, independent of
	// the shorter Kubernetes drain phase history above.
	UpgradeCheckpoint         *protocol.UpgradeCheckpoint          `json:"upgradeCheckpoint,omitempty"`
	K3sUpgradeCheckpoint      *protocol.K3sUpgradeCheckpoint       `json:"k3sUpgradeCheckpoint,omitempty"`
	ProviderUpgradeCheckpoint *protocol.ProviderUpgradeCheckpoint  `json:"providerUpgradeCheckpoint,omitempty"`
	SafetyEvidence            *protocol.OperationSafetyEvidence    `json:"safetyEvidence,omitempty"`
	OperatorAttestation       *protocol.OperationReportAttestation `json:"operatorAttestation,omitempty"`
	OriginalUnschedulable     *bool                                `json:"originalUnschedulable,omitempty"`
	OriginalBootID            string                               `json:"originalBootId,omitempty"`
	RecoverySeconds           int32                                `json:"recoverySeconds,omitempty"`
	RecoveryStartedAt         *metav1.Time                         `json:"recoveryStartedAt,omitempty"`
	// +kubebuilder:validation:MaxItems=128
	Evictions []EvictionRecord `json:"evictions,omitempty"`
	// +kubebuilder:validation:MaxItems=256
	Events     []protocol.PhaseEvent `json:"events,omitempty"`
	Conditions []metav1.Condition    `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
type NodeMaintenanceList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []NodeMaintenance `json:"items"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type MaintenancePolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              MaintenancePolicySpec `json:"spec"`
	Status            PolicyStatus          `json:"status,omitempty"`
}
type MaintenancePolicySpec struct {
	NodeSelector metav1.LabelSelector `json:"nodeSelector"`
	// ProtectedNodeSelector is an administrative veto. Nodes matching it, or
	// nodes whose labels are unavailable while it is configured, cannot be
	// selected for maintenance. A non-nil empty selector protects every node.
	// +kubebuilder:validation:Optional
	ProtectedNodeSelector *metav1.LabelSelector `json:"protectedNodeSelector,omitempty"`
	Suspended             bool                  `json:"suspended,omitempty"`
	// AllowedActions is an explicit local authorization ceiling. Empty or
	// malformed lists deny all operations; a matching upgrade plan is not by
	// itself permission to execute that action.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=5
	// +kubebuilder:validation:items:Enum=ValidateOnly;DrainAndVerify;UpgradePackages;UpgradeNodePool;UpgradeK3s
	AllowedActions []string `json:"allowedActions,omitempty"`
	// Upgrade is the digest-pinned Ansible EE policy for self-managed Linux nodes.
	Upgrade *protocol.UpgradePolicy `json:"upgrade,omitempty"`
	// ProviderUpgrade describes a provider-native node-pool upgrade. The local
	// operator requires an enabled provider adapter and validates the live pool
	// disruption settings against this signed plan before mutation.
	ProviderUpgrade *protocol.ProviderNodeUpgradePlan `json:"providerUpgrade,omitempty"`
	// K3sUpgrade binds exact upstream and runtime artifact identities plus the
	// inspected SUC controller identity. K3s execution remains disabled until
	// the native executor and privileged workload admission boundary are ready.
	K3sUpgrade *protocol.K3sUpgradePolicy `json:"k3sUpgrade,omitempty"`
	// AllowGKESystemWorkloads enables the narrowly scoped GKE add-on evidence
	// evaluator. It is false by default; ordinary workloads still require PDBs.
	AllowGKESystemWorkloads bool `json:"allowGKESystemWorkloads,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10
	// +kubebuilder:default=1
	GKESystemWorkloadMinAvailable int32 `json:"gkeSystemWorkloadMinAvailable,omitempty"`
	// +kubebuilder:validation:Minimum=10
	// +kubebuilder:validation:Maximum=300
	// +kubebuilder:default=10
	RecoverySeconds int32 `json:"recoverySeconds,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=120
	// +kubebuilder:default=30
	GracePeriodSeconds int64 `json:"gracePeriodSeconds,omitempty"`
}
type PolicyStatus struct {
	ObservedGeneration int64              `json:"observedGeneration,omitempty"`
	Conditions         []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
type MaintenancePolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []MaintenancePolicy `json:"items"`
}

// MaintenanceCampaign is cluster-local campaign intent. The management plane
// owns fleet target selection, scheduling, approvals, and operation issuance;
// this local resource never creates NodeMaintenance operations by itself.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type MaintenanceCampaign struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              MaintenanceCampaignSpec `json:"spec"`
	Status            PolicyStatus            `json:"status,omitempty"`
}
type MaintenanceCampaignSpec struct {
	PolicyName string               `json:"policyName"`
	Selector   metav1.LabelSelector `json:"selector"`
}

// +kubebuilder:object:root=true
type MaintenanceCampaignList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []MaintenanceCampaign `json:"items"`
}

// RegistrationRecovery is a signed, short-lived authorization issued under
// the organization's configured recovery policy. Only the local operator may
// transfer a foreign connection Lease, after it independently verifies local
// operation and reservation state.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=rr
type RegistrationRecovery struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              RegistrationRecoverySpec   `json:"spec"`
	Status            RegistrationRecoveryStatus `json:"status,omitempty"`
}

// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="recovery authorization is immutable"
type RegistrationRecoverySpec struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=8192
	Authorization string `json:"authorization"`
	// +kubebuilder:validation:MinLength=86
	// +kubebuilder:validation:MaxLength=86
	Signature string `json:"signature"`
	// +kubebuilder:validation:MaxLength=262144
	Evidence string `json:"evidence"`
}

type RegistrationRecoveryStatus struct {
	ObservedGeneration   int64  `json:"observedGeneration,omitempty"`
	Phase                string `json:"phase,omitempty"`
	Reason               string `json:"reason,omitempty"`
	LeaseResourceVersion string `json:"leaseResourceVersion,omitempty"`
	FencingGeneration    int64  `json:"fencingGeneration,omitempty"`
	// TransferReceipt is an Ed25519-signed proof from the pre-provisioned local
	// operator, persisted so the replacement agent can safely retry hub completion.
	TransferReceipt string `json:"transferReceipt,omitempty"`
	// CancellationReceipt proves an expired authorization was observed without
	// transferring the old Lease; an administrator may submit it to close the request.
	CancellationReceipt string       `json:"cancellationReceipt,omitempty"`
	CompletedAt         *metav1.Time `json:"completedAt,omitempty"`
}

// +kubebuilder:object:root=true
type RegistrationRecoveryList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []RegistrationRecovery `json:"items"`
}

// RegistrationHubTransfer carries a source release, local Operator consent,
// and destination authorization through the cluster-local execution boundary.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=rht
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.reason`
type RegistrationHubTransfer struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              RegistrationHubTransferSpec   `json:"spec"`
	Status            RegistrationHubTransferStatus `json:"status,omitempty"`
}

// Authorization is intentionally replaceable after expiry so a transfer can
// recover from an interrupted reconciliation. The Operator verifies every
// replacement against its pinned Hub trust bundle and the current Lease.
// +kubebuilder:validation:XValidation:rule="self.sourceRelease == oldSelf.sourceRelease && self.sourceHubPublicKey == oldSelf.sourceHubPublicKey && self.destinationHubKeyId == oldSelf.destinationHubKeyId && (oldSelf.destinationHubPublicKey == \"\" || self.destinationHubPublicKey == oldSelf.destinationHubPublicKey) && (oldSelf.operatorConsent == \"\" || self.operatorConsent == oldSelf.operatorConsent)",message="Hub transfer source release, destination identity, and local Operator consent are immutable once set"
type RegistrationHubTransferSpec struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=262144
	SourceRelease string `json:"sourceRelease"`
	// +kubebuilder:validation:MaxLength=65536
	OperatorConsent string `json:"operatorConsent,omitempty"`
	// +kubebuilder:validation:MaxLength=262144
	// Authorization is a short-lived signed destination command. The Agent may
	// replace an expired command; the Operator verifies every signature and
	// applies only one whose Lease RV, fencing, UID and quiescence still match.
	Authorization string `json:"authorization,omitempty"`
	// +kubebuilder:validation:MinLength=64
	// +kubebuilder:validation:MaxLength=64
	SourceHubPublicKey string `json:"sourceHubPublicKey"`
	// DestinationHubPublicKey is learned through the separately verified
	// destination mTLS channel and must hash to the key ID signed by the source.
	// +kubebuilder:validation:MaxLength=64
	DestinationHubPublicKey string `json:"destinationHubPublicKey,omitempty"`
	// +kubebuilder:validation:MinLength=64
	// +kubebuilder:validation:MaxLength=64
	DestinationHubKeyID string `json:"destinationHubKeyId"`
}

type RegistrationHubTransferStatus struct {
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	Phase              string `json:"phase,omitempty"`
	Reason             string `json:"reason,omitempty"`
	OperatorConsent    string `json:"operatorConsent,omitempty"`
	OperatorReceipt    string `json:"operatorReceipt,omitempty"`
}

// +kubebuilder:object:root=true
type RegistrationHubTransferList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []RegistrationHubTransfer `json:"items"`
}

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &NodeMaintenance{}, &NodeMaintenanceList{}, &MaintenancePolicy{}, &MaintenancePolicyList{}, &MaintenanceCampaign{}, &MaintenanceCampaignList{}, &RegistrationRecovery{}, &RegistrationRecoveryList{}, &RegistrationHubTransfer{}, &RegistrationHubTransferList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}
