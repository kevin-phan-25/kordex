package protocol

import (
	"fmt"
	"slices"
	"time"
)

const (
	MaxWorkloadInventoryWorkloads        = 512
	MaxWorkloadInventoryPDBs             = 256
	MaxWorkloadInventoryPVs              = 256
	MaxWorkloadInventoryPVCs             = 512
	MaxWorkloadInventoryNodePods         = 256
	MaxWorkloadInventoryBlockers         = 128
	MaxWorkloadInventoryResourceVersions = 12
	MaxWorkloadInventoryStorageItems     = 256
)

// ClusterWorkloadInventory carries bounded, agent-observed read-only workload,
// scheduling, storage, and preflight safety evidence. It is advisory visibility
// for operators and administrators; the local operator always re-evaluates live
// Kubernetes API state before any cluster mutation.
type ClusterWorkloadInventory struct {
	ObservedAt             time.Time                       `json:"observedAt"`
	State                  string                          `json:"state"` // Observed | Partial | Unknown
	ReasonCode             string                          `json:"reasonCode,omitempty"`
	ResourceVersions       map[string]string               `json:"resourceVersions,omitempty"`
	Summary                WorkloadInventorySummary        `json:"summary"`
	StorageSystems         ClusterStorageSystems           `json:"storageSystems"`
	Workloads              []WorkloadControllerEvidence    `json:"workloads"`
	PodDisruptionBudgets   []PDBEvidence                   `json:"podDisruptionBudgets"`
	PersistentVolumes      []PersistentVolumeEvidence      `json:"persistentVolumes"`
	PersistentVolumeClaims []PersistentVolumeClaimEvidence `json:"persistentVolumeClaims"`
	Nodes                  []NodeSafetyEvidence            `json:"nodes"`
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
		len(w.PodDisruptionBudgets) > MaxWorkloadInventoryPDBs ||
		len(w.PersistentVolumes) > MaxWorkloadInventoryPVs ||
		len(w.PersistentVolumeClaims) > MaxWorkloadInventoryPVCs ||
		len(w.Nodes) > MaxNodes {
		return fmt.Errorf("workload inventory exceeds supported bounds")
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
		if !slices.Contains([]string{"nodes", "pods", "deployments", "replicaSets", "statefulSets", "daemonSets", "podDisruptionBudgets", "persistentVolumes", "persistentVolumeClaims", "rookCephClusters", "longhornVolumes", "longhornNodes"}, resource) || version == "0" || !validEvidenceText(version, 128) {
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
