// Package protocol defines the versioned outbound agent wire contract.
package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"kordex.local/api/lifecycle"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const Version = "1"
const MaxNodes = 5000

// Node label bounds accommodate complete selector evidence on clusters that
// attach large CNI and scheduling label sets while keeping each node bounded.
const MaxNodeLabels = 512
const MaxNodeLabelBytes = 24 << 10
const MaxClusterCapabilityObjects = 5000
const MaxReportBytes = 4 << 20
const ClockSkew = 2 * time.Minute
const KeyLifetime = 24 * time.Hour
const KeyRotationInterval = 12 * time.Hour

// RenewalTrustLifetime bounds the period an offline Agent may recover a
// communication identity without an administrator. The credential is
// accepted only by the renewal endpoint and remains revocable by the Hub.
const RenewalTrustLifetime = 30 * 24 * time.Hour
const RenewalTrustRotationWindow = 7 * 24 * time.Hour
const MinRenewalTrustLifetime = 8 * 24 * time.Hour
const MaxRenewalTrustLifetime = 90 * 24 * time.Hour
const RenewalRequestRetention = 30 * 24 * time.Hour
const OperatorCapabilityLifetime = 45 * time.Second
const AgentPublicKeyHeader = "X-Kordex-Agent-Public-Key"

// Enrollment binds an immutable kube-system namespace UID to a pre-registered cluster.
type Enrollment struct {
	ClusterID  string `json:"clusterId"`
	ClusterUID string `json:"clusterUid"`
	Token      string `json:"token"`
	PublicKey  string `json:"publicKey"`
	Proof      string `json:"proof"`
}
type Node struct {
	Lifecycle        *lifecycle.Inventory `json:"lifecycle,omitempty"`
	Labels           map[string]string    `json:"labels"`
	Taints           []NodeTaint          `json:"taints"`
	Conditions       []NodeCondition      `json:"conditions"`
	Capacity         map[string]string    `json:"capacity"`
	Allocatable      map[string]string    `json:"allocatable"`
	Usage            map[string]string    `json:"usage,omitempty"`
	UsageObservedAt  *time.Time           `json:"usageObservedAt,omitempty"`
	UID              string               `json:"uid"`
	Name             string               `json:"name"`
	OSImage          string               `json:"osImage"`
	OSID             string               `json:"osId,omitempty"`
	OSVersion        string               `json:"osVersion,omitempty"`
	OperatingSystem  string               `json:"operatingSystem"`
	KernelVersion    string               `json:"kernelVersion"`
	KubeletVersion   string               `json:"kubeletVersion"`
	Architecture     string               `json:"architecture"`
	ContainerRuntime string               `json:"containerRuntime"`
	ProviderID       string               `json:"providerId,omitempty"`
	InternalIP       string               `json:"internalIp,omitempty"`
	ExternalIP       string               `json:"externalIp,omitempty"`
	CreatedAt        time.Time            `json:"createdAt,omitempty"`
	Ready            bool                 `json:"ready"`
	Unschedulable    bool                 `json:"unschedulable"`
	ControlPlane     bool                 `json:"controlPlane"`
	Zone             string               `json:"zone"`
}
type NodeTaint struct {
	Key    string `json:"key"`
	Value  string `json:"value,omitempty"`
	Effect string `json:"effect"`
}
type NodeCondition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason,omitempty"`
	LastTransitionTime time.Time `json:"lastTransitionTime,omitempty"`
}
type Report struct {
	ClusterUID          string                    `json:"clusterUid"`
	Version             int64                     `json:"version"`
	ObservedAt          time.Time                 `json:"observedAt"`
	KubernetesVersion   string                    `json:"kubernetesVersion"`
	ClusterCapabilities *ClusterCapabilities      `json:"clusterCapabilities,omitempty"`
	Nodes               []Node                    `json:"nodes"`
	PolicyCatalog       *MaintenancePolicyCatalog `json:"policyCatalog,omitempty"`
	WorkloadInventory   *ClusterWorkloadInventory `json:"workloadInventory,omitempty"`
}

const MaxCapabilityEvidenceValues = 128

// CapabilityObservation distinguishes a successful observation from missing
// permission or unavailable evidence. Values are inventory signals, not proof
// that an integration or maintenance operation is supported.
type CapabilityObservation struct {
	State      string   `json:"state"`
	Source     string   `json:"source"`
	Values     []string `json:"values"`
	ReasonCode string   `json:"reasonCode,omitempty"`
}

type ClusterCapabilities struct {
	ObservedAt                 time.Time             `json:"observedAt"`
	CNIHints                   CapabilityObservation `json:"cniHints"`
	CSIDrivers                 CapabilityObservation `json:"csiDrivers"`
	StorageProvisioners        CapabilityObservation `json:"storageProvisioners"`
	AdmissionAPIs              CapabilityObservation `json:"admissionAPIs"`
	PodSecurityNamespaceLabels CapabilityObservation `json:"podSecurityNamespaceLabels"`
}

func (c ClusterCapabilities) Validate(now time.Time) error {
	if c.ObservedAt.IsZero() || c.ObservedAt.Before(now.Add(-ClockSkew)) || c.ObservedAt.After(now.Add(ClockSkew)) {
		return fmt.Errorf("invalid or stale cluster capability observation")
	}
	for _, observation := range []CapabilityObservation{c.CNIHints, c.CSIDrivers, c.StorageProvisioners, c.AdmissionAPIs, c.PodSecurityNamespaceLabels} {
		if observation.State != "Observed" && observation.State != "Unknown" || !validEvidenceText(observation.Source, 128) || observation.Values == nil || len(observation.Values) > MaxCapabilityEvidenceValues {
			return fmt.Errorf("invalid cluster capability observation")
		}
		if observation.State == "Observed" && observation.ReasonCode != "" || observation.State == "Unknown" && (len(observation.Values) != 0 || !slices.Contains([]string{"PermissionDenied", "QueryFailed", "DiscoveryUnavailable", "NoRecognizedHint", "EvidenceLimitExceeded"}, observation.ReasonCode)) {
			return fmt.Errorf("inconsistent cluster capability evidence state")
		}
		for i, value := range observation.Values {
			if !validEvidenceText(value, 256) || i > 0 && observation.Values[i-1] >= value {
				return fmt.Errorf("cluster capability values must be valid, unique, and sorted")
			}
		}
	}
	return nil
}

func validEvidenceText(value string, limit int) bool {
	return len(value) > 0 && len(value) <= limit && strings.IndexFunc(value, unicode.IsControl) < 0
}

type MaintenancePolicyCatalog struct {
	ObservedAt                 time.Time                       `json:"observedAt"`
	MaintenanceDeliveryEnabled *bool                           `json:"maintenanceDeliveryEnabled,omitempty"`
	Capabilities               *OperatorCapabilities           `json:"operatorCapabilities,omitempty"`
	Items                      []MaintenancePolicyCatalogEntry `json:"items"`
}

// OperatorCapabilities is an agent-relayed, short-lived report from the local
// operator. It is advisory for central campaign admission; local execution
// always checks its own configured executors again.
type OperatorCapabilities struct {
	ObservedAt         time.Time `json:"observedAt"`
	NodeMaintenance    bool      `json:"nodeMaintenance"`
	HostUpgrades       bool      `json:"hostUpgrades"`
	GKENodePoolUpgrade bool      `json:"gkeNodePoolUpgrade"`
	K3sUpgrade         bool      `json:"k3sUpgrade"`
}

func (c OperatorCapabilities) Fresh(now time.Time) bool {
	return !c.ObservedAt.IsZero() && !c.ObservedAt.Before(now.Add(-OperatorCapabilityLifetime)) && !c.ObservedAt.After(now.Add(ClockSkew))
}

type MaintenancePolicyCatalogEntry struct {
	Policy                PolicyReference          `json:"policy"`
	NodeSelector          metav1.LabelSelector     `json:"nodeSelector"`
	ProtectedNodeSelector *metav1.LabelSelector    `json:"protectedNodeSelector,omitempty"`
	AllowedActions        []string                 `json:"allowedActions,omitempty"`
	Suspended             bool                     `json:"suspended"`
	Upgrade               *UpgradePolicy           `json:"upgrade,omitempty"`
	UpgradePlanDigest     string                   `json:"upgradePlanDigest,omitempty"`
	UpgradePlanInvalid    bool                     `json:"upgradePlanInvalid,omitempty"`
	ProviderUpgrade       *ProviderNodeUpgradePlan `json:"providerUpgrade,omitempty"`
	ProviderPlanDigest    string                   `json:"providerPlanDigest,omitempty"`
	ProviderPlanInvalid   bool                     `json:"providerPlanInvalid,omitempty"`
	K3sUpgrade            *K3sUpgradePolicy        `json:"k3sUpgrade,omitempty"`
	K3sUpgradePlanDigest  string                   `json:"k3sUpgradePlanDigest,omitempty"`
	K3sUpgradePlanInvalid bool                     `json:"k3sUpgradePlanInvalid,omitempty"`
}

const MaxPolicyCatalogItems = 256

func (c MaintenancePolicyCatalog) Validate(now time.Time) error {
	if c.ObservedAt.IsZero() || c.ObservedAt.Before(now.Add(-ClockSkew)) || c.ObservedAt.After(now.Add(ClockSkew)) || c.Items == nil || len(c.Items) > MaxPolicyCatalogItems {
		return fmt.Errorf("invalid or stale maintenance policy catalog")
	}
	if c.Capabilities != nil && (c.Capabilities.ObservedAt.IsZero() || c.Capabilities.ObservedAt.After(now.Add(ClockSkew))) {
		return fmt.Errorf("invalid operator capability timestamp")
	}
	seen := make(map[string]struct{}, len(c.Items))
	for _, item := range c.Items {
		if !validName(item.Policy.Name, 253) || item.Policy.UID == "" || len(item.Policy.UID) > 128 || item.Policy.Generation < 1 {
			return fmt.Errorf("invalid maintenance policy identity")
		}
		if _, exists := seen[item.Policy.Name]; exists {
			return fmt.Errorf("duplicate maintenance policy name")
		}
		seen[item.Policy.Name] = struct{}{}
		// A policy may expose several independently validated native executors.
		// The signed operation action and plan digest select exactly one at
		// execution time; rejecting a host plan alongside a managed-provider
		// plan prevents mixed fleets from choosing a safe executor per target.
		if _, err := metav1.LabelSelectorAsSelector(&item.NodeSelector); err != nil {
			return fmt.Errorf("invalid maintenance policy node selector")
		}
		if item.ProtectedNodeSelector != nil {
			if _, err := metav1.LabelSelectorAsSelector(item.ProtectedNodeSelector); err != nil {
				return fmt.Errorf("invalid protected-node selector")
			}
		}
		if len(item.AllowedActions) > 0 {
			if err := ValidateMaintenancePolicyActions(item.AllowedActions); err != nil {
				return fmt.Errorf("invalid maintenance policy action allowlist")
			}
		}
		allowsK3s := false
		for _, action := range item.AllowedActions {
			allowsK3s = allowsK3s || action == UpgradeK3s
		}
		if allowsK3s && item.K3sUpgrade == nil {
			return fmt.Errorf("K3s upgrade is allowed without a matching execution policy")
		}
		if item.Upgrade == nil {
			if item.UpgradePlanDigest != "" {
				return fmt.Errorf("upgrade digest without upgrade policy")
			}
		} else if item.UpgradePlanInvalid {
			return fmt.Errorf("upgrade plan cannot be both valid and invalid")
		} else {
			digest, err := item.Upgrade.Digest()
			if err != nil || digest != item.UpgradePlanDigest {
				return fmt.Errorf("invalid maintenance upgrade plan digest")
			}
		}
		if item.ProviderUpgrade == nil {
			if item.ProviderPlanDigest != "" {
				return fmt.Errorf("provider digest without provider upgrade plan")
			}
		} else if item.ProviderPlanInvalid {
			return fmt.Errorf("provider plan cannot be both valid and invalid")
		} else {
			digest, err := item.ProviderUpgrade.Digest()
			if err != nil || digest != item.ProviderPlanDigest {
				return fmt.Errorf("invalid maintenance provider plan digest")
			}
		}
		if item.K3sUpgrade == nil {
			if item.K3sUpgradePlanDigest != "" {
				return fmt.Errorf("K3s upgrade digest without K3s upgrade policy")
			}
		} else if item.K3sUpgradePlanInvalid {
			return fmt.Errorf("K3s upgrade plan cannot be both valid and invalid")
		} else {
			digest, err := item.K3sUpgrade.Digest()
			if err != nil || digest != item.K3sUpgradePlanDigest {
				return fmt.Errorf("invalid maintenance K3s upgrade plan digest")
			}
		}
	}
	return nil
}

type Identity struct {
	// ClusterID remains the registration identity for compatibility with
	// existing agents. The explicit fields remove ambiguity for new clients.
	ClusterID             string     `json:"clusterId"`
	RegistrationID        string     `json:"registrationId,omitempty"`
	ManagedClusterID      string     `json:"managedClusterId,omitempty"`
	SnapshotVersion       int64      `json:"snapshotVersion,omitempty"`
	KeyID                 string     `json:"keyId"`
	ExpiresAt             time.Time  `json:"expiresAt"`
	RenewalTrustExpiresAt *time.Time `json:"renewalTrustExpiresAt,omitempty"`
	RenewalTrustEnabled   bool       `json:"renewalTrustEnabled,omitempty"`
}
type Rotation struct {
	PublicKey string `json:"publicKey"`
	Proof     string `json:"proof"`
}

// RenewalTrustRegistration provisions or rotates a cluster-scoped signing key
// that can authorize only communication-identity renewal. The request itself
// is authenticated with the current Agent identity; the key proof binds the
// new trust to the immutable Kubernetes identity and active registration.
type RenewalTrustRegistration struct {
	KeyID         string `json:"keyId"`
	PublicKey     string `json:"publicKey"`
	Proof         string `json:"proof"`
	PreviousKeyID string `json:"previousKeyId,omitempty"`
	PreviousProof string `json:"previousProof,omitempty"`
}

// IdentityRenewalRequest is signed at the HTTP layer by the separate renewal
// trust key. It contains no maintenance scope and cannot authorize any normal
// Agent API operation.
type IdentityRenewalRequest struct {
	RequestID          string `json:"requestId"`
	ClusterUID         string `json:"clusterUid"`
	ExpectedCurrentKey string `json:"expectedCurrentKeyId"`
	PublicKey          string `json:"publicKey"`
	Proof              string `json:"proof"`
}

func RenewalTrustMessage(managedClusterID, registrationID, clusterUID, keyID, publicKey string) []byte {
	return []byte("kordex.agent-renewal-trust.v1\n" + managedClusterID + "\n" + registrationID + "\n" + clusterUID + "\n" + keyID + "\n" + publicKey)
}

func RenewalTrustRotationMessage(managedClusterID, registrationID, clusterUID, oldKeyID, newKeyID, newPublicKey string) []byte {
	return []byte("kordex.agent-renewal-trust-rotate.v1\n" + managedClusterID + "\n" + registrationID + "\n" + clusterUID + "\n" + oldKeyID + "\n" + newKeyID + "\n" + newPublicKey)
}

func IdentityRenewalMessage(managedClusterID, registrationID, clusterUID, renewalKeyID, expectedCurrentKeyID, requestID, keyID, publicKey string) []byte {
	return []byte("kordex.agent-identity-renew.v1\n" + managedClusterID + "\n" + registrationID + "\n" + clusterUID + "\n" + renewalKeyID + "\n" + expectedCurrentKeyID + "\n" + requestID + "\n" + keyID + "\n" + publicKey)
}

func ValidateRenewalTrustPolicy(lifetime, rotationWindow time.Duration) error {
	if lifetime < MinRenewalTrustLifetime || lifetime > MaxRenewalTrustLifetime {
		return fmt.Errorf("renewal trust lifetime must be between 8 days and 90 days")
	}
	if rotationWindow < time.Hour || rotationWindow >= lifetime || rotationWindow > 7*24*time.Hour {
		return fmt.Errorf("renewal trust rotation window must be at least 1 hour, at most 7 days, and less than its lifetime")
	}
	return nil
}

func KeyID(public ed25519.PublicKey) string {
	h := sha256.Sum256(public)
	return hex.EncodeToString(h[:])
}
func EncodeKey(public ed25519.PublicKey) string { return base64.RawStdEncoding.EncodeToString(public) }
func DecodeKey(value string) (ed25519.PublicKey, error) {
	b, err := base64.RawStdEncoding.DecodeString(value)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}
func TokenHash(token string) []byte { h := sha256.Sum256([]byte(token)); return h[:] }
func EnrollmentMessage(e Enrollment) []byte {
	return []byte("kordex.enroll.v1\n" + e.ClusterID + "\n" + e.ClusterUID + "\n" + hex.EncodeToString(TokenHash(e.Token)) + "\n" + e.PublicKey)
}
func RotationMessage(cluster, oldKey, newPublic string) []byte {
	return []byte("kordex.rotate.v1\n" + cluster + "\n" + oldKey + "\n" + newPublic)
}
func Proof(private ed25519.PrivateKey, message []byte) string {
	return base64.RawStdEncoding.EncodeToString(ed25519.Sign(private, message))
}
func VerifyProof(public ed25519.PublicKey, message []byte, proof string) bool {
	b, err := base64.RawStdEncoding.DecodeString(proof)
	return err == nil && ed25519.Verify(public, message, b)
}
func canonical(method, path, cluster, key, timestamp, nonce string, body []byte) []byte {
	h := sha256.Sum256(body)
	return []byte(strings.Join([]string{"kordex.agent.v1", method, path, cluster, key, timestamp, nonce, hex.EncodeToString(h[:])}, "\n"))
}
func Sign(r *http.Request, cluster string, private ed25519.PrivateKey, body []byte, now time.Time) {
	public := private.Public().(ed25519.PublicKey)
	key := KeyID(public)
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	timestamp := strconv.FormatInt(now.Unix(), 10)
	encodedNonce := hex.EncodeToString(nonce)
	r.Header.Set("X-Kordex-Version", Version)
	r.Header.Set("X-Kordex-Cluster", cluster)
	r.Header.Set("X-Kordex-Key", key)
	r.Header.Set(AgentPublicKeyHeader, EncodeKey(public))
	r.Header.Set("X-Kordex-Time", timestamp)
	r.Header.Set("X-Kordex-Nonce", encodedNonce)
	r.Header.Set("X-Kordex-Signature", Proof(private, canonical(r.Method, r.URL.EscapedPath(), cluster, key, timestamp, encodedNonce, body)))
}
func Verify(r *http.Request, public ed25519.PublicKey, body []byte, now time.Time) bool {
	if r.URL.RawQuery != "" || r.Header.Get("X-Kordex-Version") != Version || r.Header.Get("X-Kordex-Key") != KeyID(public) {
		return false
	}
	n, err := strconv.ParseInt(r.Header.Get("X-Kordex-Time"), 10, 64)
	if err != nil {
		return false
	}
	when := time.Unix(n, 0)
	if when.Before(now.Add(-ClockSkew)) || when.After(now.Add(ClockSkew)) {
		return false
	}
	nonce, err := hex.DecodeString(r.Header.Get("X-Kordex-Nonce"))
	if err != nil || len(nonce) != 24 {
		return false
	}
	return VerifyProof(public, canonical(r.Method, r.URL.EscapedPath(), r.Header.Get("X-Kordex-Cluster"), r.Header.Get("X-Kordex-Key"), r.Header.Get("X-Kordex-Time"), r.Header.Get("X-Kordex-Nonce"), body), r.Header.Get("X-Kordex-Signature"))
}
func ValidUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	decoded, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	return err == nil && len(decoded) == 16
}

// ValidNodeLabels validates a complete set; collectors must never truncate selector evidence.
func ValidNodeLabels(values map[string]string) bool {
	if len(values) > MaxNodeLabels {
		return false
	}
	size := 0
	for key, value := range values {
		size += len(key) + len(value)
		if len(validation.IsQualifiedName(key)) > 0 || len(validation.IsValidLabelValue(value)) > 0 {
			return false
		}
	}
	return size <= MaxNodeLabelBytes
}

// ValidNodeDetails bounds non-secret Kubernetes metadata before persistence.
func ValidNodeDetails(node Node, now time.Time) bool {
	if node.OSID != "" && !slices.Contains([]string{"unknown", "cos", "ubuntu", "debian", "rhel", "rocky", "almalinux", "amazonlinux", "fedora"}, node.OSID) {
		return false
	}
	for _, value := range []string{node.OSVersion, node.OperatingSystem, node.ProviderID, node.InternalIP, node.ExternalIP} {
		if value != "" && !validEvidenceText(value, 256) {
			return false
		}
	}
	for _, value := range []string{node.InternalIP, node.ExternalIP} {
		if value != "" && net.ParseIP(value) == nil {
			return false
		}
	}
	if len(node.Capacity) > 64 || len(node.Allocatable) > 64 || len(node.Taints) > 256 || len(node.Conditions) > 128 {
		return false
	}
	for name, quantity := range node.Capacity {
		if !validEvidenceText(name, 128) || !validEvidenceText(quantity, 128) {
			return false
		}
	}
	for name, quantity := range node.Allocatable {
		if !validEvidenceText(name, 128) || !validEvidenceText(quantity, 128) {
			return false
		}
	}
	if len(node.Usage) > 2 || (len(node.Usage) > 0 && node.UsageObservedAt == nil) || (len(node.Usage) == 0 && node.UsageObservedAt != nil) {
		return false
	}
	for name, quantity := range node.Usage {
		if !slices.Contains([]string{"cpu", "memory"}, name) || !validEvidenceText(quantity, 128) {
			return false
		}
	}
	if node.UsageObservedAt != nil && (node.UsageObservedAt.IsZero() || node.UsageObservedAt.After(now.Add(ClockSkew))) {
		return false
	}
	for _, taint := range node.Taints {
		if !validEvidenceText(taint.Key, 253) || len(taint.Value) > 256 || (taint.Value != "" && !validEvidenceText(taint.Value, 256)) || !slices.Contains([]string{"NoSchedule", "PreferNoSchedule", "NoExecute"}, taint.Effect) {
			return false
		}
	}
	for _, condition := range node.Conditions {
		if !validEvidenceText(condition.Type, 128) || !slices.Contains([]string{"True", "False", "Unknown"}, condition.Status) || len(condition.Reason) > 256 || (condition.Reason != "" && !validEvidenceText(condition.Reason, 256)) || condition.LastTransitionTime.After(now.Add(ClockSkew)) {
			return false
		}
	}
	if !node.CreatedAt.IsZero() && node.CreatedAt.After(now.Add(ClockSkew)) {
		return false
	}
	return true
}
