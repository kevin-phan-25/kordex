package protocol

import (
	"fmt"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
)

const (
	MaxWorkloadInventoryWorkloads           = 512
	MaxWorkloadInventoryPDBs                = 256
	MaxWorkloadInventoryPVs                 = 256
	MaxWorkloadInventoryPVCs                = 512
	MaxWorkloadInventoryNodePods            = 256
	MaxWorkloadInventoryBlockers            = 128
	MaxWorkloadInventoryResourceVersions    = 14
	MaxWorkloadInventoryStorageItems        = 256
	MaxWorkloadInventoryPodObservations     = 2000
	MaxWorkloadInventoryPodContainers       = 8192
	MaxWorkloadInventoryPodObservationBytes = 768 << 10
	MaxWorkloadInventoryEvents              = 256
	MaxWorkloadInventoryEventBytes          = 384 << 10
	MaxWorkloadInventoryEventMessageBytes   = 2048
	MaxWorkloadInventoryMetricUsageBytes    = 256 << 10
	MaxPodContainerEvidence                 = 64
	MaxPodIssueEvidence                     = 16
)

// ClusterWorkloadInventory carries bounded, agent-observed read-only workload,
// scheduling, storage, and preflight safety evidence. It is advisory visibility
// for operators and administrators; the local operator always re-evaluates live
// Kubernetes API state before any cluster mutation.
type ClusterWorkloadInventory struct {
	ObservedAt              time.Time                       `json:"observedAt"`
	State                   string                          `json:"state"` // Observed | Partial | Unknown
	ReasonCode              string                          `json:"reasonCode,omitempty"`
	ResourceVersions        map[string]string               `json:"resourceVersions,omitempty"`
	Summary                 WorkloadInventorySummary        `json:"summary"`
	PodObservationsComplete bool                            `json:"podObservationsComplete,omitempty"`
	PodObservations         []PodObservation                `json:"podObservations,omitempty"`
	EventsState             string                          `json:"eventsState,omitempty"` // Observed | Partial | Unknown
	EventsComplete          bool                            `json:"eventsComplete,omitempty"`
	EventsObservedAt        *time.Time                      `json:"eventsObservedAt,omitempty"`
	EventsResourceVersion   string                          `json:"eventsResourceVersion,omitempty"`
	EventsReasonCode        string                          `json:"eventsReasonCode,omitempty"`
	Events                  []KubernetesEventObservation    `json:"events,omitempty"`
	Metrics                 *ResourceMetricsObservation     `json:"metrics,omitempty"`
	StorageSystems          ClusterStorageSystems           `json:"storageSystems"`
	Workloads               []WorkloadControllerEvidence    `json:"workloads"`
	PodDisruptionBudgets    []PDBEvidence                   `json:"podDisruptionBudgets"`
	PersistentVolumes       []PersistentVolumeEvidence      `json:"persistentVolumes"`
	PersistentVolumeClaims  []PersistentVolumeClaimEvidence `json:"persistentVolumeClaims"`
	Nodes                   []NodeSafetyEvidence            `json:"nodes"`
}

// PodObservation contains bounded status and scheduling evidence from the
// Kubernetes API. It intentionally excludes Secrets, env values, volume data,
// and logs. It is inventory, never a substitute for local live safety checks.
type PodObservation struct {
	UID                string                 `json:"uid"`
	Namespace          string                 `json:"namespace"`
	Name               string                 `json:"name"`
	OwnerKind          string                 `json:"ownerKind,omitempty"`
	OwnerName          string                 `json:"ownerName,omitempty"`
	OwnerUID           string                 `json:"ownerUid,omitempty"`
	OwnerChain         []PodOwnerReference    `json:"ownerChain,omitempty"`
	OwnerWorkloadState string                 `json:"ownerWorkloadState,omitempty"`
	NodeName           string                 `json:"nodeName,omitempty"`
	Phase              string                 `json:"phase"`
	Reason             string                 `json:"reason,omitempty"`
	Ready              bool                   `json:"ready"`
	CreatedAt          *time.Time             `json:"createdAt,omitempty"`
	DeletionAt         *time.Time             `json:"deletionAt,omitempty"`
	QoSClass           string                 `json:"qosClass,omitempty"`
	PriorityClass      string                 `json:"priorityClass,omitempty"`
	Overhead           map[string]string      `json:"overhead,omitempty"`
	Conditions         []PodConditionEvidence `json:"conditions,omitempty"`
	Containers         []PodContainerEvidence `json:"containers"`
	Issues             []PodIssueEvidence     `json:"issues"`
}

// PodOwnerReference preserves the observed Kubernetes controller chain. The
// final reference is the canonical workload identity when known; an
// unresolved intermediate owner is retained rather than guessed.
type PodOwnerReference struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
}

type PodConditionEvidence struct {
	Type               string     `json:"type"`
	Status             string     `json:"status"`
	Reason             string     `json:"reason,omitempty"`
	LastTransitionTime *time.Time `json:"lastTransitionTime,omitempty"`
}

type PodContainerEvidence struct {
	Name                  string            `json:"name"`
	Kind                  string            `json:"kind"`                    // init | container | ephemeral
	RestartPolicy         string            `json:"restartPolicy,omitempty"` // Always for Kubernetes native sidecars (KEP-753)
	Image                 string            `json:"image,omitempty"`
	ImageID               string            `json:"imageId,omitempty"`
	Ready                 bool              `json:"ready"`
	RestartCount          int32             `json:"restartCount"`
	State                 string            `json:"state"` // Waiting | Running | Terminated | Unknown
	WaitingReason         string            `json:"waitingReason,omitempty"`
	TerminationReason     string            `json:"terminationReason,omitempty"`
	ExitCode              *int32            `json:"exitCode,omitempty"`
	StartedAt             *time.Time        `json:"startedAt,omitempty"`
	FinishedAt            *time.Time        `json:"finishedAt,omitempty"`
	LastTerminationReason string            `json:"lastTerminationReason,omitempty"`
	LastExitCode          *int32            `json:"lastExitCode,omitempty"`
	LastFinishedAt        *time.Time        `json:"lastFinishedAt,omitempty"`
	Requests              map[string]string `json:"requests,omitempty"`
	Limits                map[string]string `json:"limits,omitempty"`
	Usage                 map[string]string `json:"usage,omitempty"`
	UsageObservedAt       *time.Time        `json:"usageObservedAt,omitempty"`
}

// ResourceMetricsObservation describes optional Kubernetes Metrics API data.
// It does not affect workload inventory completeness or maintenance admission.
type ResourceMetricsObservation struct {
	State      string     `json:"state"` // Observed | Partial | Unknown
	Source     string     `json:"source"`
	ReasonCode string     `json:"reasonCode,omitempty"`
	ObservedAt *time.Time `json:"observedAt,omitempty"`
}

type PodIssueEvidence struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // Info | Warning | Critical
	State    string `json:"state"`    // Active | Historical
}

// KubernetesEventObservation is bounded Kubernetes API event evidence. It is
// best-effort troubleshooting data, never a durable security audit record.
type KubernetesEventObservation struct {
	EventUID            string     `json:"eventUid"`
	Namespace           string     `json:"namespace,omitempty"`
	Name                string     `json:"name"`
	ResourceUID         string     `json:"resourceUid,omitempty"`
	ResourceKind        string     `json:"resourceKind,omitempty"`
	ResourceName        string     `json:"resourceName,omitempty"`
	Type                string     `json:"type,omitempty"`
	Reason              string     `json:"reason,omitempty"`
	Message             string     `json:"message,omitempty"`
	ReportingController string     `json:"reportingController,omitempty"`
	Count               int32      `json:"count"`
	FirstObservedAt     *time.Time `json:"firstObservedAt,omitempty"`
	LastObservedAt      *time.Time `json:"lastObservedAt,omitempty"`
}

type WorkloadInventorySummary struct {
	Deployments            int `json:"deployments"`
	DegradedDeployments    int `json:"degradedDeployments"`
	StatefulSets           int `json:"statefulSets"`
	DaemonSets             int `json:"daemonSets"`
	Pods                   int `json:"pods"`
	UnhealthyPods          int `json:"unhealthyPods"`
	PodDisruptionBudgets   int `json:"podDisruptionBudgets"`
	ZeroDisruptionPDBs     int `json:"zeroDisruptionPdbs"`
	PersistentVolumes      int `json:"persistentVolumes"`
	LocalPersistentVolumes int `json:"localPersistentVolumes"`
	PersistentVolumeClaims int `json:"persistentVolumeClaims"`
	HostNetworkPods        int `json:"hostNetworkPods"`
	HostPathPods           int `json:"hostPathPods"`
	NodesWithBlockers      int `json:"nodesWithBlockers"`
}

type StorageSystemEvidence struct {
	System     string   `json:"system"` // rook-ceph | longhorn
	State      string   `json:"state"`  // Observed | NotInstalled | Unknown
	ReasonCode string   `json:"reasonCode,omitempty"`
	Source     string   `json:"source"`
	Summary    string   `json:"summary"`
	Resources  []string `json:"resources"`
	Pods       []string `json:"pods"`
}

type ClusterStorageSystems struct {
	RookCeph StorageSystemEvidence `json:"rookCeph"`
	Longhorn StorageSystemEvidence `json:"longhorn"`
}

type WorkloadControllerEvidence struct {
	Kind                     string   `json:"kind"` // Deployment | StatefulSet | DaemonSet
	Namespace                string   `json:"namespace"`
	Name                     string   `json:"name"`
	UID                      string   `json:"uid,omitempty"`
	Replicas                 int32    `json:"replicas"`
	ReadyReplicas            int32    `json:"readyReplicas"`
	AvailableReplicas        int32    `json:"availableReplicas"`
	Healthy                  bool     `json:"healthy"`
	Nodes                    []string `json:"nodes"`
	PodCount                 int      `json:"podCount"`
	PDBNames                 []string `json:"pdbNames"`
	HasRequiredNodeAffinity  bool     `json:"hasRequiredNodeAffinity"`
	HasPreferredNodeAffinity bool     `json:"hasPreferredNodeAffinity"`
	HasPodAntiAffinity       bool     `json:"hasPodAntiAffinity"`
	HasRequiredAntiAffinity  bool     `json:"hasRequiredAntiAffinity"`
	HasHostNetwork           bool     `json:"hasHostNetwork"`
	HasHostPath              bool     `json:"hasHostPath"`
	HasPVC                   bool     `json:"hasPvc"`
	HasLocalPV               bool     `json:"hasLocalPv"`
	NodeSelectorSummary      string   `json:"nodeSelectorSummary,omitempty"`
	AffinitySummary          string   `json:"affinitySummary,omitempty"`
	Tolerations              []string `json:"tolerations"`
	Blockers                 []string `json:"blockers"`
}

type PDBEvidence struct {
	Namespace          string `json:"namespace"`
	Name               string `json:"name"`
	MinAvailable       string `json:"minAvailable,omitempty"`
	MaxUnavailable     string `json:"maxUnavailable,omitempty"`
	CurrentHealthy     int32  `json:"currentHealthy"`
	DesiredHealthy     int32  `json:"desiredHealthy"`
	ExpectedPods       int32  `json:"expectedPods"`
	DisruptionsAllowed int32  `json:"disruptionsAllowed"`
	SelectorSummary    string `json:"selectorSummary"`
	Blocking           bool   `json:"blocking"`
}

type PersistentVolumeEvidence struct {
	Name                string   `json:"name"`
	StorageClass        string   `json:"storageClass,omitempty"`
	Phase               string   `json:"phase"`
	VolumeType          string   `json:"volumeType"` // local | hostPath | csi | other
	Local               bool     `json:"local"`
	Provisioner         string   `json:"provisioner,omitempty"`
	ClaimRef            string   `json:"claimRef,omitempty"`
	NodeAffinitySummary string   `json:"nodeAffinitySummary,omitempty"`
	MatchedNodes        []string `json:"matchedNodes"`
	PlacementKnown      bool     `json:"placementKnown"`
}

type PersistentVolumeClaimEvidence struct {
	Namespace     string   `json:"namespace"`
	Name          string   `json:"name"`
	Phase         string   `json:"phase"`
	StorageClass  string   `json:"storageClass,omitempty"`
	VolumeName    string   `json:"volumeName,omitempty"`
	Local         bool     `json:"local"`
	MountedByPods []string `json:"mountedByPods"`
	Nodes         []string `json:"nodes"`
}

type NodePodEvidence struct {
	Namespace            string   `json:"namespace"`
	Name                 string   `json:"name"`
	OwnerKind            string   `json:"ownerKind"`
	OwnerName            string   `json:"ownerName,omitempty"`
	Phase                string   `json:"phase"`
	Ready                bool     `json:"ready"`
	HostNetwork          bool     `json:"hostNetwork"`
	HostPathVolumes      []string `json:"hostPathVolumes"`
	PVCNames             []string `json:"pvcNames"`
	EmptyDirOrEphemeral  bool     `json:"emptyDirOrEphemeral"`
	RequiredNodeAffinity string   `json:"requiredNodeAffinity,omitempty"`
	PodAntiAffinity      string   `json:"podAntiAffinity,omitempty"`
	NodeSelector         string   `json:"nodeSelector,omitempty"`
	Tolerations          []string `json:"tolerations"`
	MatchingPDBs         []string `json:"matchingPdbs"`
	MinPDBDisruptions    *int32   `json:"minPdbDisruptions,omitempty"`
	EligibleDestinations []string `json:"eligibleDestinations"`
	Blockers             []string `json:"blockers"`
}

type SafetyBlockerEvidence struct {
	Code        string `json:"code"`
	Category    string `json:"category"` // scheduling | pdb | storage | workload | cluster | policy
	Resource    string `json:"resource,omitempty"`
	Explanation string `json:"explanation"`
}

type NodeSafetyEvidence struct {
	NodeName                 string                  `json:"nodeName"`
	NodeUID                  string                  `json:"nodeUid"`
	ControlPlane             bool                    `json:"controlPlane"`
	StatelessOptIn           bool                    `json:"statelessOptIn"`
	Ready                    bool                    `json:"ready"`
	Unschedulable            bool                    `json:"unschedulable"`
	PodCount                 int                     `json:"podCount"`
	LocalPVNames             []string                `json:"localPvNames"`
	EligibleDestinationNodes []string                `json:"eligibleDestinationNodes"`
	Pods                     []NodePodEvidence       `json:"pods"`
	Blockers                 []SafetyBlockerEvidence `json:"blockers"`
}

func (w ClusterWorkloadInventory) Validate(now time.Time) error {
	if w.ObservedAt.IsZero() || w.ObservedAt.Before(now.Add(-ClockSkew)) || w.ObservedAt.After(now.Add(ClockSkew)) {
		return fmt.Errorf("invalid or stale workload inventory timestamp")
	}
	if !slices.Contains([]string{"Observed", "Partial", "Unknown"}, w.State) {
		return fmt.Errorf("invalid workload inventory state")
	}
	if len(w.Workloads) > MaxWorkloadInventoryWorkloads ||
		len(w.PodObservations) > MaxWorkloadInventoryPodObservations ||
		len(w.Events) > MaxWorkloadInventoryEvents ||
		len(w.PodDisruptionBudgets) > MaxWorkloadInventoryPDBs ||
		len(w.PersistentVolumes) > MaxWorkloadInventoryPVs ||
		len(w.PersistentVolumeClaims) > MaxWorkloadInventoryPVCs ||
		len(w.Nodes) > MaxNodes {
		return fmt.Errorf("workload inventory exceeds supported bounds")
	}
	if _, hasPodVersion := w.ResourceVersions["pods"]; w.PodObservationsComplete && !hasPodVersion {
		return fmt.Errorf("complete pod observations require a pod resource version")
	}
	if w.EventsState != "" && !slices.Contains([]string{"Observed", "Partial", "Unknown"}, w.EventsState) {
		return fmt.Errorf("invalid Kubernetes event observation state")
	}
	if w.EventsState == "Observed" && (w.EventsObservedAt == nil || w.EventsResourceVersion == "") {
		return fmt.Errorf("observed Kubernetes events require observation time and resource version")
	}
	if w.EventsComplete && (w.EventsState != "Observed" || w.EventsObservedAt == nil || w.EventsResourceVersion == "") {
		return fmt.Errorf("complete Kubernetes event observations require fresh observed state and a resource version")
	}
	if !validOptionalEvidenceText(w.EventsReasonCode, 128) {
		return fmt.Errorf("invalid Kubernetes event observation reason")
	}
	if w.Metrics != nil {
		if err := w.Metrics.Validate(now); err != nil {
			return err
		}
	}
	if w.EventsResourceVersion != "" && w.ResourceVersions["events"] != w.EventsResourceVersion {
		return fmt.Errorf("Kubernetes event resource version is not bound to the inventory snapshot")
	}
	if w.EventsObservedAt != nil && (w.EventsObservedAt.IsZero() || w.EventsObservedAt.Before(now.Add(-ClockSkew)) || w.EventsObservedAt.After(now.Add(ClockSkew))) {
		return fmt.Errorf("invalid Kubernetes event observation timestamp")
	}
	eventBytes := 0
	for _, event := range w.Events {
		if !validEvidenceText(event.EventUID, 128) || !validEvidenceText(event.Name, 253) ||
			!validOptionalEvidenceText(event.Namespace, 253) || !validOptionalEvidenceText(event.ResourceUID, 128) ||
			!validOptionalEvidenceText(event.ResourceKind, 128) || !validOptionalEvidenceText(event.ResourceName, 253) ||
			!validOptionalEvidenceText(event.Type, 32) || !validOptionalEvidenceText(event.Reason, 128) ||
			!validOptionalEvidenceText(event.Message, MaxWorkloadInventoryEventMessageBytes) ||
			!validOptionalEvidenceText(event.ReportingController, 253) || event.Count < 0 {
			return fmt.Errorf("invalid Kubernetes event observation")
		}
		for _, at := range []*time.Time{event.FirstObservedAt, event.LastObservedAt} {
			if at != nil && (at.IsZero() || at.After(now.Add(ClockSkew))) {
				return fmt.Errorf("invalid Kubernetes event timestamp")
			}
		}
		if event.FirstObservedAt != nil && event.LastObservedAt != nil && event.LastObservedAt.Before(*event.FirstObservedAt) {
			return fmt.Errorf("Kubernetes event last observation precedes first observation")
		}
		eventBytes += len(event.EventUID) + len(event.Namespace) + len(event.Name) + len(event.ResourceUID) + len(event.ResourceKind) + len(event.ResourceName) + len(event.Type) + len(event.Reason) + len(event.Message) + len(event.ReportingController) + 128
	}
	if eventBytes > MaxWorkloadInventoryEventBytes {
		return fmt.Errorf("Kubernetes event observations exceed supported byte limit")
	}
	containerCount := 0
	metricBytes := 0
	for _, pod := range w.PodObservations {
		if !validEvidenceText(pod.UID, 128) || !validEvidenceText(pod.Namespace, 253) || !validEvidenceText(pod.Name, 253) ||
			!validOptionalEvidenceText(pod.OwnerKind, 128) || !validOptionalEvidenceText(pod.OwnerName, 253) || !validOptionalEvidenceText(pod.OwnerUID, 128) ||
			!validOptionalEvidenceText(pod.Reason, 128) || !slices.Contains([]string{"", "Active", "Complete", "Failed", "Unknown"}, pod.OwnerWorkloadState) || len(pod.OwnerChain) > 4 ||
			!validOptionalEvidenceText(pod.NodeName, 253) || !slices.Contains([]string{"", "Pending", "Running", "Succeeded", "Failed", "Unknown"}, pod.Phase) ||
			!slices.Contains([]string{"", "Guaranteed", "Burstable", "BestEffort"}, pod.QoSClass) ||
			len(pod.Containers) > MaxPodContainerEvidence || len(pod.Issues) > MaxPodIssueEvidence || len(pod.Conditions) > 32 {
			return fmt.Errorf("invalid pod observation")
		}
		containerCount += len(pod.Containers)
		for _, owner := range pod.OwnerChain {
			if !validEvidenceText(owner.APIVersion, 128) || !validEvidenceText(owner.Kind, 128) || !validEvidenceText(owner.Name, 253) || !validEvidenceText(owner.UID, 128) {
				return fmt.Errorf("invalid pod owner reference evidence")
			}
		}
		for _, container := range pod.Containers {
			if !validEvidenceText(container.Name, 253) || !slices.Contains([]string{"init", "container", "ephemeral"}, container.Kind) ||
				!validOptionalEvidenceText(container.Image, 1024) || !validOptionalEvidenceText(container.ImageID, 2048) ||
				!slices.Contains([]string{"Waiting", "Running", "Terminated", "Unknown"}, container.State) ||
				!validOptionalEvidenceText(container.WaitingReason, 128) || !validOptionalEvidenceText(container.TerminationReason, 128) ||
				!validOptionalEvidenceText(container.LastTerminationReason, 128) || len(container.Requests) > 64 || len(container.Limits) > 64 {
				return fmt.Errorf("invalid pod container observation")
			}
			for name, quantity := range container.Requests {
				if !validEvidenceText(name, 128) || !validEvidenceText(quantity, 128) {
					return fmt.Errorf("invalid pod resource request evidence")
				}
			}
			for name, quantity := range container.Limits {
				if !validEvidenceText(name, 128) || !validEvidenceText(quantity, 128) {
					return fmt.Errorf("invalid pod resource limit evidence")
				}
			}
			if !validUsage(container.Usage) || (len(container.Usage) > 0 && container.UsageObservedAt == nil) || (len(container.Usage) == 0 && container.UsageObservedAt != nil) {
				return fmt.Errorf("invalid pod resource usage evidence")
			}
			if container.UsageObservedAt != nil && (container.UsageObservedAt.IsZero() || container.UsageObservedAt.After(now.Add(ClockSkew))) {
				return fmt.Errorf("invalid pod resource usage timestamp")
			}
			metricBytes += usageBytes(container.Usage) + 32
		}
		for _, issue := range pod.Issues {
			if !slices.Contains([]string{"OOMKilled", "CrashLoopBackOff", "Pending", "Unschedulable", "ImagePullBackOff", "ErrImagePull", "ContainerConfigError", "ContainerCreateError", "ContainerRunError", "ContainerCannotRun", "ContainerError", "UnexpectedTermination", "InvalidImageName", "InitContainerFailure", "ContainerCreating", "PodInitializing", "Failed", "NotReady", "ExcessiveRestarts", "StuckTerminating"}, issue.Code) ||
				!slices.Contains([]string{"Info", "Warning", "Critical"}, issue.Severity) || !slices.Contains([]string{"Active", "Historical"}, issue.State) {
				return fmt.Errorf("invalid pod issue evidence")
			}
		}
		for _, condition := range pod.Conditions {
			if !validEvidenceText(condition.Type, 128) || !slices.Contains([]string{"True", "False", "Unknown"}, condition.Status) || !validOptionalEvidenceText(condition.Reason, 128) {
				return fmt.Errorf("invalid pod condition evidence")
			}
		}
	}
	if metricBytes > MaxWorkloadInventoryMetricUsageBytes {
		return fmt.Errorf("resource metric observations exceed supported bounds")
	}
	if containerCount > MaxWorkloadInventoryPodContainers {
		return fmt.Errorf("pod container observations exceed supported bounds")
	}
	if len(w.ResourceVersions) > MaxWorkloadInventoryResourceVersions {
		return fmt.Errorf("workload inventory contains too many resource versions")
	}
	if len(w.StorageSystems.RookCeph.Resources) > MaxWorkloadInventoryStorageItems ||
		len(w.StorageSystems.RookCeph.Pods) > MaxWorkloadInventoryStorageItems ||
		len(w.StorageSystems.Longhorn.Resources) > MaxWorkloadInventoryStorageItems ||
		len(w.StorageSystems.Longhorn.Pods) > MaxWorkloadInventoryStorageItems {
		return fmt.Errorf("workload inventory storage evidence exceeds supported bounds")
	}
	snapshotVersion := ""
	for resource, version := range w.ResourceVersions {
		if !slices.Contains([]string{"nodes", "pods", "deployments", "replicaSets", "jobs", "statefulSets", "daemonSets", "podDisruptionBudgets", "persistentVolumes", "persistentVolumeClaims", "rookCephClusters", "longhornVolumes", "longhornNodes", "events"}, resource) || version == "0" || !validEvidenceText(version, 128) {
			return fmt.Errorf("invalid workload inventory resource version")
		}
		if snapshotVersion == "" {
			snapshotVersion = version
		} else if version != snapshotVersion {
			return fmt.Errorf("workload inventory resource versions do not share one snapshot")
		}
	}
	for _, sys := range []StorageSystemEvidence{w.StorageSystems.RookCeph, w.StorageSystems.Longhorn} {
		if !slices.Contains([]string{"Observed", "NotInstalled", "Unknown"}, sys.State) || !validEvidenceText(sys.System, 64) {
			return fmt.Errorf("invalid storage system evidence")
		}
	}
	for _, n := range w.Nodes {
		if !validEvidenceText(n.NodeName, 253) || !validEvidenceText(n.NodeUID, 128) ||
			len(n.Pods) > MaxWorkloadInventoryNodePods || len(n.Blockers) > MaxWorkloadInventoryBlockers {
			return fmt.Errorf("invalid node safety evidence")
		}
	}
	return nil
}

func validOptionalEvidenceText(value string, limit int) bool {
	return value == "" || validEvidenceText(value, limit)
}

func (m ResourceMetricsObservation) Validate(now time.Time) error {
	if m.State == "" {
		// Reports from agents predating the optional metrics observation remain
		// valid and are projected as metrics unavailable by the dashboard.
		if m.Source != "" || m.ReasonCode != "" || m.ObservedAt != nil {
			return fmt.Errorf("incomplete resource metrics observation")
		}
		return nil
	}
	if !slices.Contains([]string{"Observed", "Partial", "Unknown"}, m.State) || m.Source != "KubernetesMetricsAPI" {
		return fmt.Errorf("invalid resource metrics source or state")
	}
	if m.State == "Observed" && (m.ReasonCode != "" || m.ObservedAt == nil) {
		return fmt.Errorf("observed resource metrics require a timestamp and no error reason")
	}
	if m.State == "Partial" && (m.ReasonCode == "" || m.ObservedAt == nil) {
		return fmt.Errorf("partial resource metrics require a timestamp and reason")
	}
	if m.State == "Unknown" && (!slices.Contains([]string{"MetricsAPINotInstalled", "PermissionDenied", "QueryFailed", "QueryTimeout", "EvidenceLimitExceeded"}, m.ReasonCode) || m.ObservedAt != nil) {
		return fmt.Errorf("unknown resource metrics require an explicit unavailable reason")
	}
	if m.ReasonCode != "" && !validEvidenceText(m.ReasonCode, 64) {
		return fmt.Errorf("invalid resource metrics reason")
	}
	if m.ObservedAt != nil && (m.ObservedAt.IsZero() || m.ObservedAt.After(now.Add(ClockSkew))) {
		return fmt.Errorf("invalid resource metrics observation time")
	}
	return nil
}

func validUsage(usage map[string]string) bool {
	if len(usage) > 2 {
		return false
	}
	for name, value := range usage {
		quantity, err := resource.ParseQuantity(value)
		if !slices.Contains([]string{"cpu", "memory"}, name) || !validEvidenceText(value, 128) || err != nil || quantity.Sign() < 0 {
			return false
		}
	}
	return true
}

func usageBytes(usage map[string]string) int {
	total := 0
	for name, value := range usage {
		total += len(name) + len(value)
	}
	return total
}
