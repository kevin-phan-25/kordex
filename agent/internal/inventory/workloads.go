package inventory

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"kordex.local/api/protocol"
)

var (
	rookCephClustersGVR = schema.GroupVersionResource{Group: "ceph.rook.io", Version: "v1", Resource: "cephclusters"}
	longhornNodesGVR    = schema.GroupVersionResource{Group: "longhorn.io", Version: "v1beta2", Resource: "nodes"}
	longhornVolumesGVR  = schema.GroupVersionResource{Group: "longhorn.io", Version: "v1beta2", Resource: "volumes"}
)

const statelessOptInLabel = protocol.OperationGroup + "/maintenance"

func (c Collector) collectWorkloadInventory(ctx context.Context, rawNodes []corev1.Node, nodeResourceVersion string) protocol.ClusterWorkloadInventory {
	ctx, cancel := context.WithTimeout(ctx, workloadInventoryTimeout)
	defer cancel()
	out := protocol.ClusterWorkloadInventory{
		State:                  "Observed",
		ResourceVersions:       map[string]string{},
		Workloads:              []protocol.WorkloadControllerEvidence{},
		PodDisruptionBudgets:   []protocol.PDBEvidence{},
		PersistentVolumes:      []protocol.PersistentVolumeEvidence{},
		PersistentVolumeClaims: []protocol.PersistentVolumeClaimEvidence{},
		Nodes:                  []protocol.NodeSafetyEvidence{},
	}
	partialReason := ""
	successfulReads := 0
	markRead := func(resource string, err error) {
		if err != nil {
			out.State = "Partial"
			if partialReason == "" {
				partialReason = inventoryListReason(err)
			}
			if c.Logger != nil {
				c.Logger.WarnContext(ctx, "workload inventory list incomplete", "resource", resource, "reason", inventoryListReason(err), "error", err.Error())
			}
			return
		}
		successfulReads++
	}
	readTyped := func(resource string, versionKey string, rv string, err error) {
		markRead(resource, err)
		if err == nil {
			out.ResourceVersions[versionKey] = rv
		}
	}

	pods, podsRV, podsErr := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[corev1.Pod], error) {
		list, err := c.Client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[corev1.Pod]{}, err
		}
		return inventoryListPage[corev1.Pod]{Items: list.Items, Meta: list.ListMeta}, nil
	}, workloadInventoryMaxItems, nodeResourceVersion)
	readTyped("pods", "pods", podsRV, podsErr)
	eventObservedAt := time.Now().UTC()
	eventItems, eventsRV, eventsErr := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[corev1.Event], error) {
		list, err := c.Client.CoreV1().Events(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[corev1.Event]{}, err
		}
		return inventoryListPage[corev1.Event]{Items: list.Items, Meta: list.ListMeta}, nil
	}, protocol.MaxWorkloadInventoryEvents+1, nodeResourceVersion)
	out.Events = collectEventObservations(eventItems, eventObservedAt)
	out.EventsObservedAt = &eventObservedAt
	eventsComplete := eventsErr == nil && len(eventItems) == len(out.Events)
	if eventsComplete {
		out.EventsState = "Observed"
		out.EventsComplete = true
		out.EventsResourceVersion = eventsRV
		out.ResourceVersions["events"] = eventsRV
	} else {
		out.EventsState = "Unknown"
		if len(eventItems) > 0 {
			out.EventsState = "Partial"
		}
		if eventsErr != nil {
			out.EventsReasonCode = inventoryListReason(eventsErr)
		} else {
			out.EventsReasonCode = "EvidenceLimitExceeded"
		}
		if eventsRV != "" {
			out.EventsResourceVersion = eventsRV
			out.ResourceVersions["events"] = eventsRV
		}
		if c.Logger != nil {
			c.Logger.WarnContext(ctx, "Kubernetes event observation incomplete", "reason", out.EventsReasonCode)
		}
	}
	// The first list establishes one exact read timestamp for all remaining
	// resource types. This prevents a report from combining safety evidence
	// gathered at different points in a changing cluster.
	snapshotResourceVersion := nodeResourceVersion
	if snapshotResourceVersion == "" {
		snapshotResourceVersion = podsRV
	}
	if nodeResourceVersion != "" {
		out.ResourceVersions["nodes"] = nodeResourceVersion
	}
	deployments, deploymentsRV, deploymentsErr := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[appsv1.Deployment], error) {
		list, err := c.Client.AppsV1().Deployments(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[appsv1.Deployment]{}, err
		}
		return inventoryListPage[appsv1.Deployment]{Items: list.Items, Meta: list.ListMeta}, nil
	}, workloadInventoryMaxItems, snapshotResourceVersion)
	readTyped("deployments", "deployments", deploymentsRV, deploymentsErr)
	replicaSets, replicaSetsRV, replicaSetsErr := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[appsv1.ReplicaSet], error) {
		list, err := c.Client.AppsV1().ReplicaSets(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[appsv1.ReplicaSet]{}, err
		}
		return inventoryListPage[appsv1.ReplicaSet]{Items: list.Items, Meta: list.ListMeta}, nil
	}, workloadInventoryMaxItems, snapshotResourceVersion)
	readTyped("replicaSets", "replicaSets", replicaSetsRV, replicaSetsErr)
	jobs, jobsRV, jobsErr := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[batchv1.Job], error) {
		list, err := c.Client.BatchV1().Jobs(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[batchv1.Job]{}, err
		}
		return inventoryListPage[batchv1.Job]{Items: list.Items, Meta: list.ListMeta}, nil
	}, workloadInventoryMaxItems, snapshotResourceVersion)
	readTyped("jobs", "jobs", jobsRV, jobsErr)
	statefulSets, statefulSetsRV, statefulSetsErr := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[appsv1.StatefulSet], error) {
		list, err := c.Client.AppsV1().StatefulSets(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[appsv1.StatefulSet]{}, err
		}
		return inventoryListPage[appsv1.StatefulSet]{Items: list.Items, Meta: list.ListMeta}, nil
	}, workloadInventoryMaxItems, snapshotResourceVersion)
	readTyped("statefulSets", "statefulSets", statefulSetsRV, statefulSetsErr)
	daemonSets, daemonSetsRV, daemonSetsErr := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[appsv1.DaemonSet], error) {
		list, err := c.Client.AppsV1().DaemonSets(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[appsv1.DaemonSet]{}, err
		}
		return inventoryListPage[appsv1.DaemonSet]{Items: list.Items, Meta: list.ListMeta}, nil
	}, workloadInventoryMaxItems, snapshotResourceVersion)
	readTyped("daemonSets", "daemonSets", daemonSetsRV, daemonSetsErr)
	pdbs, pdbsRV, pdbsErr := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[policyv1.PodDisruptionBudget], error) {
		list, err := c.Client.PolicyV1().PodDisruptionBudgets(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[policyv1.PodDisruptionBudget]{}, err
		}
		return inventoryListPage[policyv1.PodDisruptionBudget]{Items: list.Items, Meta: list.ListMeta}, nil
	}, workloadInventoryMaxItems, snapshotResourceVersion)
	readTyped("podDisruptionBudgets", "podDisruptionBudgets", pdbsRV, pdbsErr)
	pvs, pvsRV, pvsErr := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[corev1.PersistentVolume], error) {
		list, err := c.Client.CoreV1().PersistentVolumes().List(ctx, options)
		if err != nil {
			return inventoryListPage[corev1.PersistentVolume]{}, err
		}
		return inventoryListPage[corev1.PersistentVolume]{Items: list.Items, Meta: list.ListMeta}, nil
	}, workloadInventoryMaxItems, snapshotResourceVersion)
	readTyped("persistentVolumes", "persistentVolumes", pvsRV, pvsErr)
	pvcs, pvcsRV, pvcsErr := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[corev1.PersistentVolumeClaim], error) {
		list, err := c.Client.CoreV1().PersistentVolumeClaims(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[corev1.PersistentVolumeClaim]{}, err
		}
		return inventoryListPage[corev1.PersistentVolumeClaim]{Items: list.Items, Meta: list.ListMeta}, nil
	}, workloadInventoryMaxItems, snapshotResourceVersion)
	readTyped("persistentVolumeClaims", "persistentVolumeClaims", pvcsRV, pvcsErr)
	deployItems, rsItems, stsItems, dsItems := deployments, replicaSets, statefulSets, daemonSets
	pdbItems, pvItems, pvcItems := pdbs, pvs, pvcs

	// Build RS -> Deployment map and deployment health map
	rsToDeploy := map[string]podOwnerIdentity{}
	for i := range rsItems {
		rs := &rsItems[i]
		owner := metav1.GetControllerOf(rs)
		if owner != nil && owner.Kind == "Deployment" && owner.APIVersion == "apps/v1" {
			rsToDeploy[rs.Namespace+"/"+rs.Name] = podOwnerIdentity{APIVersion: owner.APIVersion, Kind: owner.Kind, Name: owner.Name, UID: string(owner.UID)}
		}
	}
	jobOwners := make(map[string]podOwnerIdentity, len(jobs))
	for i := range jobs {
		job := &jobs[i]
		state := "Active"
		if jobConditionTrue(job.Status.Conditions, batchv1.JobComplete) {
			state = "Complete"
		} else if jobConditionTrue(job.Status.Conditions, batchv1.JobFailed) {
			state = "Failed"
		}
		identity := podOwnerIdentity{APIVersion: "batch/v1", Kind: "Job", Name: job.Name, UID: string(job.UID), WorkloadState: state}
		if owner := metav1.GetControllerOf(job); owner != nil && owner.Kind == "CronJob" && owner.APIVersion == "batch/v1" {
			identity = podOwnerIdentity{APIVersion: owner.APIVersion, Kind: owner.Kind, Name: owner.Name, UID: string(owner.UID), WorkloadState: state}
		}
		jobOwners[job.Namespace+"/"+job.Name] = identity
	}
	var podObservationsComplete bool
	out.PodObservations, podObservationsComplete = collectPodObservationsWithJobs(pods, rsToDeploy, jobOwners, time.Now().UTC())
	if out.EventsComplete {
		applyBackOffEventIssues(out.PodObservations, out.Events, time.Now().UTC())
	}
	markCompletedJobPodIssues(out.PodObservations)
	out.PodObservationsComplete = podsErr == nil && podObservationsComplete
	if !podObservationsComplete {
		markRead("podObservationEvidence", errInventoryItemLimit)
	}
	degradedDeployNames := []string{}
	deployHealthyMap := map[string]bool{}
	for i := range deployItems {
		d := &deployItems[i]
		h := isDeploymentHealthy(d)
		key := d.Namespace + "/" + d.Name
		deployHealthyMap[key] = h
		if !h {
			degradedDeployNames = append(degradedDeployNames, key)
		}
	}
	sort.Strings(degradedDeployNames)

	// Index PDBs
	type parsedPDB struct {
		pdb      policyv1.PodDisruptionBudget
		selector labels.Selector
		ev       protocol.PDBEvidence
	}
	parsedPDBs := make([]parsedPDB, 0, len(pdbItems))
	if len(pdbItems) > protocol.MaxWorkloadInventoryPDBs {
		markRead("podDisruptionBudgetsEvidence", errInventoryItemLimit)
	}
	for i := range pdbItems {
		p := pdbItems[i]
		sel, selErr := metav1.LabelSelectorAsSelector(p.Spec.Selector)
		if selErr != nil {
			sel = labels.Nothing()
		}
		minAvail := ""
		if p.Spec.MinAvailable != nil {
			minAvail = p.Spec.MinAvailable.String()
		}
		maxUnavail := ""
		if p.Spec.MaxUnavailable != nil {
			maxUnavail = p.Spec.MaxUnavailable.String()
		}
		blocking := p.Status.ExpectedPods > 0 && p.Status.DisruptionsAllowed < 1
		ev := protocol.PDBEvidence{
			Namespace:          p.Namespace,
			Name:               p.Name,
			MinAvailable:       minAvail,
			MaxUnavailable:     maxUnavail,
			CurrentHealthy:     p.Status.CurrentHealthy,
			DesiredHealthy:     p.Status.DesiredHealthy,
			ExpectedPods:       p.Status.ExpectedPods,
			DisruptionsAllowed: p.Status.DisruptionsAllowed,
			SelectorSummary:    metav1.FormatLabelSelector(p.Spec.Selector),
			Blocking:           blocking,
		}
		parsedPDBs = append(parsedPDBs, parsedPDB{pdb: p, selector: sel, ev: ev})
		if len(out.PodDisruptionBudgets) < protocol.MaxWorkloadInventoryPDBs {
			out.PodDisruptionBudgets = append(out.PodDisruptionBudgets, ev)
		}
		if blocking {
			out.Summary.ZeroDisruptionPDBs++
		}
	}
	out.Summary.PodDisruptionBudgets = len(pdbItems)

	// Index PVs & local PV placement per node
	localPVsByNode := map[string][]string{}
	unknownLocalPVs := []string{}
	localPVSet := map[string]bool{}
	if len(pvItems) > protocol.MaxWorkloadInventoryPVs {
		markRead("persistentVolumesEvidence", errInventoryItemLimit)
	}
	for i := range pvItems {
		pv := &pvItems[i]
		isLocal := pv.Spec.Local != nil || isOpenEBSLocalPV(pv)
		volType := "other"
		provisioner := pv.Annotations["pv.kubernetes.io/provisioned-by"]
		if pv.Spec.Local != nil {
			volType = "local"
		} else if pv.Spec.HostPath != nil {
			volType = "hostPath"
		} else if pv.Spec.CSI != nil {
			volType = "csi"
			if provisioner == "" {
				provisioner = pv.Spec.CSI.Driver
			}
		}
		claimRef := ""
		if pv.Spec.ClaimRef != nil {
			claimRef = pv.Spec.ClaimRef.Namespace + "/" + pv.Spec.ClaimRef.Name
		}
		matchedNodes := []string{}
		placementKnown := true
		if isLocal {
			localPVSet[pv.Name] = true
			out.Summary.LocalPersistentVolumes++
			for j := range rawNodes {
				m, k := pvMatchesNode(pv, &rawNodes[j])
				if !k {
					placementKnown = false
				} else if m {
					matchedNodes = append(matchedNodes, rawNodes[j].Name)
					localPVsByNode[rawNodes[j].Name] = append(localPVsByNode[rawNodes[j].Name], pv.Name)
				}
			}
			if !placementKnown {
				unknownLocalPVs = append(unknownLocalPVs, pv.Name)
			}
		}
		sort.Strings(matchedNodes)
		if len(out.PersistentVolumes) < protocol.MaxWorkloadInventoryPVs {
			out.PersistentVolumes = append(out.PersistentVolumes, protocol.PersistentVolumeEvidence{
				Name:                pv.Name,
				StorageClass:        pv.Spec.StorageClassName,
				Phase:               string(pv.Status.Phase),
				VolumeType:          volType,
				Local:               isLocal,
				Provisioner:         provisioner,
				ClaimRef:            claimRef,
				NodeAffinitySummary: summarizeVolumeAffinity(pv.Spec.NodeAffinity),
				MatchedNodes:        matchedNodes,
				PlacementKnown:      placementKnown,
			})
		}
	}
	out.Summary.PersistentVolumes = len(pvItems)

	// Index PVCs and which pods mount them
	pvcPods := map[string][]string{}
	pvcNodes := map[string]map[string]struct{}{}
	pvcLocalMap := map[string]bool{}
	if len(pvcItems) > protocol.MaxWorkloadInventoryPVCs {
		markRead("persistentVolumeClaimsEvidence", errInventoryItemLimit)
	}
	for i := range pvcItems {
		pvc := &pvcItems[i]
		pvcLocalMap[pvc.Namespace+"/"+pvc.Name] = localPVSet[pvc.Spec.VolumeName]
	}

	activePods := pods
	nonReadyClusterPods := []string{}
	rookPods := []string{}
	longhornPods := []string{}
	for i := range activePods {
		pod := &activePods[i]
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		out.Summary.Pods++
		if !isPodReady(pod) || !pod.DeletionTimestamp.IsZero() {
			out.Summary.UnhealthyPods++
			nonReadyClusterPods = append(nonReadyClusterPods, pod.Namespace+"/"+pod.Name)
		}
		if pod.Spec.HostNetwork {
			out.Summary.HostNetworkPods++
		}
		for _, v := range pod.Spec.Volumes {
			if v.HostPath != nil {
				out.Summary.HostPathPods++
				break
			}
		}
		for _, v := range pod.Spec.Volumes {
			if v.PersistentVolumeClaim != nil {
				key := pod.Namespace + "/" + v.PersistentVolumeClaim.ClaimName
				pvcPods[key] = append(pvcPods[key], pod.Name)
				if pod.Spec.NodeName != "" {
					if pvcNodes[key] == nil {
						pvcNodes[key] = map[string]struct{}{}
					}
					pvcNodes[key][pod.Spec.NodeName] = struct{}{}
				}
			}
		}
		for _, lbl := range []string{pod.Namespace, pod.Labels["app"], pod.Labels["app.kubernetes.io/name"]} {
			lower := strings.ToLower(lbl)
			if strings.Contains(lower, "rook-ceph") {
				if len(rookPods) < protocol.MaxWorkloadInventoryStorageItems {
					rookPods = append(rookPods, pod.Namespace+"/"+pod.Name)
				} else {
					markRead("rookCephPodsEvidence", errInventoryItemLimit)
				}
				break
			}
		}
		if isLonghornPod(pod) || strings.Contains(strings.ToLower(pod.Namespace), "longhorn") {
			if len(longhornPods) < protocol.MaxWorkloadInventoryStorageItems {
				longhornPods = append(longhornPods, pod.Namespace+"/"+pod.Name)
			} else {
				markRead("longhornPodsEvidence", errInventoryItemLimit)
			}
		}
	}
	sort.Strings(rookPods)
	sort.Strings(longhornPods)

	for i := range pvcItems {
		pvc := &pvcItems[i]
		key := pvc.Namespace + "/" + pvc.Name
		mounted := slices.Clone(pvcPods[key])
		if mounted == nil {
			mounted = []string{}
		}
		sort.Strings(mounted)
		nodeNames := make([]string, 0, len(pvcNodes[key]))
		for n := range pvcNodes[key] {
			nodeNames = append(nodeNames, n)
		}
		sort.Strings(nodeNames)
		sc := ""
		if pvc.Spec.StorageClassName != nil {
			sc = *pvc.Spec.StorageClassName
		}
		if len(out.PersistentVolumeClaims) < protocol.MaxWorkloadInventoryPVCs {
			out.PersistentVolumeClaims = append(out.PersistentVolumeClaims, protocol.PersistentVolumeClaimEvidence{
				Namespace:     pvc.Namespace,
				Name:          pvc.Name,
				Phase:         string(pvc.Status.Phase),
				StorageClass:  sc,
				VolumeName:    pvc.Spec.VolumeName,
				Local:         localPVSet[pvc.Spec.VolumeName],
				MountedByPods: mounted,
				Nodes:         nodeNames,
			})
		}
	}
	out.Summary.PersistentVolumeClaims = len(pvcItems)

	// Observe Rook/Ceph & Longhorn honestly (never fabricate!)
	rook, rookRV, rookErr := c.observeRookCeph(ctx, rookPods, snapshotResourceVersion)
	markRead("rookCephClusters", rookErr)
	if rookRV != "" && rookErr == nil {
		out.ResourceVersions["rookCephClusters"] = rookRV
	}
	longhorn, longhornVersions, longhornErr := c.observeLonghorn(ctx, longhornPods, snapshotResourceVersion)
	markRead("longhornResources", longhornErr)
	if longhornErr == nil {
		for name, rv := range longhornVersions {
			out.ResourceVersions[name] = rv
		}
	}
	out.StorageSystems = protocol.ClusterStorageSystems{RookCeph: rook, Longhorn: longhorn}

	// Evaluate per-node safety & workload-to-node relationships
	readyWorkers := []corev1.Node{}
	cordonedNodes := []string{}
	for i := range rawNodes {
		n := &rawNodes[i]
		if n.Spec.Unschedulable {
			cordonedNodes = append(cordonedNodes, n.Name)
		}
		if !isControlPlaneNode(n) && isNodeReady(n) && !n.Spec.Unschedulable {
			readyWorkers = append(readyWorkers, *n)
		}
	}

	workloadNodesMap := map[string]map[string]struct{}{}
	workloadPodCount := map[string]int{}
	workloadPDBsMap := map[string]map[string]struct{}{}
	workloadBlockersMap := map[string]map[string]struct{}{}
	workloadFlags := map[string]*protocol.WorkloadControllerEvidence{}
	evidenceOverflow := false

	ensureWL := func(kind, ns, name, uid string) *protocol.WorkloadControllerEvidence {
		k := kind + "/" + ns + "/" + name
		if existing, ok := workloadFlags[k]; ok {
			return existing
		}
		w := &protocol.WorkloadControllerEvidence{
			Kind: kind, Namespace: ns, Name: name, UID: uid,
			Nodes: []string{}, PDBNames: []string{}, Tolerations: []string{}, Blockers: []string{},
		}
		workloadFlags[k] = w
		return w
	}

	for i := range deployItems {
		d := &deployItems[i]
		w := ensureWL("Deployment", d.Namespace, d.Name, string(d.UID))
		desired := int32(1)
		if d.Spec.Replicas != nil {
			desired = *d.Spec.Replicas
		}
		w.Replicas = desired
		w.ReadyReplicas = d.Status.ReadyReplicas
		w.AvailableReplicas = d.Status.AvailableReplicas
		w.Healthy = isDeploymentHealthy(d)
		applyPodSpecSummary(w, &d.Spec.Template.Spec, d.Namespace, pvcLocalMap)
		if !w.Healthy {
			addSet(workloadBlockersMap, "Deployment/"+d.Namespace+"/"+d.Name, "ClusterDeploymentDegraded")
		}
	}
	for i := range stsItems {
		s := &stsItems[i]
		w := ensureWL("StatefulSet", s.Namespace, s.Name, string(s.UID))
		desired := int32(1)
		if s.Spec.Replicas != nil {
			desired = *s.Spec.Replicas
		}
		w.Replicas = desired
		w.ReadyReplicas = s.Status.ReadyReplicas
		w.AvailableReplicas = s.Status.AvailableReplicas
		w.Healthy = s.Status.ObservedGeneration >= s.Generation && s.Status.ReadyReplicas >= desired
		applyPodSpecSummary(w, &s.Spec.Template.Spec, s.Namespace, pvcLocalMap)
		if len(s.Spec.VolumeClaimTemplates) > 0 {
			w.HasPVC = true
		}
		addSet(workloadBlockersMap, "StatefulSet/"+s.Namespace+"/"+s.Name, "UnsupportedOrUnmanagedWorkload")
	}
	for i := range dsItems {
		ds := &dsItems[i]
		w := ensureWL("DaemonSet", ds.Namespace, ds.Name, string(ds.UID))
		w.Replicas = ds.Status.DesiredNumberScheduled
		w.ReadyReplicas = ds.Status.NumberReady
		w.AvailableReplicas = ds.Status.NumberAvailable
		w.Healthy = ds.Status.NumberUnavailable == 0 && ds.Status.NumberReady >= ds.Status.DesiredNumberScheduled
		applyPodSpecSummary(w, &ds.Spec.Template.Spec, ds.Namespace, pvcLocalMap)
	}
	out.Summary.Deployments = len(deployItems)
	out.Summary.DegradedDeployments = len(degradedDeployNames)
	out.Summary.StatefulSets = len(stsItems)
	out.Summary.DaemonSets = len(dsItems)

	mgmtNS := c.Namespace
	if mgmtNS == "" {
		mgmtNS = "kordex-system"
	}

	sortedNodes := slices.Clone(rawNodes)
	sort.Slice(sortedNodes, func(i, j int) bool { return sortedNodes[i].Name < sortedNodes[j].Name })

	for i := range sortedNodes {
		node := &sortedNodes[i]
		cp := isControlPlaneNode(node)
		statelessOptIn := node.Labels[statelessOptInLabel] == "stateless"
		localPVs := slices.Clone(localPVsByNode[node.Name])
		if localPVs == nil {
			localPVs = []string{}
		}
		sort.Strings(localPVs)

		nodeEv := protocol.NodeSafetyEvidence{
			NodeName:                 node.Name,
			NodeUID:                  string(node.UID),
			ControlPlane:             cp,
			StatelessOptIn:           statelessOptIn,
			Ready:                    isNodeReady(node),
			Unschedulable:            node.Spec.Unschedulable,
			LocalPVNames:             localPVs,
			EligibleDestinationNodes: []string{},
			Pods:                     []protocol.NodePodEvidence{},
			Blockers:                 []protocol.SafetyBlockerEvidence{},
		}
		seenBlocker := map[string]bool{}
		addBlocker := func(code, cat, res, expl string) {
			key := code + "|" + res
			if seenBlocker[key] || len(nodeEv.Blockers) >= protocol.MaxWorkloadInventoryBlockers {
				if !seenBlocker[key] {
					evidenceOverflow = true
				}
				return
			}
			seenBlocker[key] = true
			nodeEv.Blockers = append(nodeEv.Blockers, protocol.SafetyBlockerEvidence{
				Code: code, Category: cat, Resource: res, Explanation: expl,
			})
		}

		if cp {
			addBlocker("ControlPlaneQuorumAdapterRequired", "cluster", node.Name, "Control-plane nodes require an enabled etcd quorum safety adapter before maintenance.")
		}
		if !cp && !statelessOptIn {
			addBlocker("StatelessWorkerOptInRequired", "policy", node.Name, "Worker lacks operations.kordex.local/maintenance=stateless opt-in label (and no replicated storage adapter is enabled).")
		}
		if node.Spec.Unschedulable {
			addBlocker("NodeAlreadyCordoned", "cluster", node.Name, "Node is already cordoned/unschedulable; operator refuses to take ownership of an existing cordon.")
		}
		for _, cn := range cordonedNodes {
			if cn != node.Name {
				addBlocker("OtherNodeCordoned", "cluster", cn, fmt.Sprintf("Another node (%s) is already cordoned in this cluster.", cn))
			}
		}
		otherPeers := []corev1.Node{}
		for j := range readyWorkers {
			if readyWorkers[j].Name != node.Name {
				otherPeers = append(otherPeers, readyWorkers[j])
			}
		}
		if len(otherPeers) == 0 {
			addBlocker("NoAvailableWorkerPeer", "scheduling", node.Name, "No other ready, schedulable worker node is available to receive drained workloads.")
		}
		for _, dd := range degradedDeployNames {
			addBlocker("ClusterDeploymentDegraded", "workload", dd, fmt.Sprintf("Deployment %s is degraded; cluster-wide workload health must recover before drain.", dd))
		}
		for _, pvName := range localPVs {
			addBlocker("NodeLocalPersistentVolumePresent", "storage", pvName, fmt.Sprintf("Local PersistentVolume %s is pinned to this node.", pvName))
		}
		for _, pvName := range unknownLocalPVs {
			addBlocker("LocalPVPlacementUnknown", "storage", pvName, fmt.Sprintf("Local PersistentVolume %s placement affinity could not be evaluated safely.", pvName))
		}
		if len(rookPods) > 0 {
			addBlocker("StorageHealthUnknown", "storage", rookPods[0], "Rook/Ceph pods detected without an active Ceph health adapter.")
		}
		if len(longhornPods) > 0 {
			addBlocker("LonghornSafetyAdapterRequired", "storage", longhornPods[0], "Longhorn storage pods detected without an active Longhorn replica safety adapter.")
		}

		// Track intersection of eligible destination peers across all evictable pods on this node
		commonDests := map[string]bool{}
		for _, p := range otherPeers {
			commonDests[p.Name] = true
		}

		for j := range activePods {
			pod := &activePods[j]
			if pod.Spec.NodeName != node.Name || pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
				continue
			}
			nodeEv.PodCount++
			ownerKind, ownerName, _, _ := resolvePodOwner(pod, rsToDeploy)
			wlKey := ""
			if ownerKind == "Deployment" || ownerKind == "StatefulSet" || ownerKind == "DaemonSet" {
				wlKey = ownerKind + "/" + pod.Namespace + "/" + ownerName
				addSet(workloadNodesMap, wlKey, node.Name)
				workloadPodCount[wlKey]++
			}

			hostPaths := []string{}
			pvcsMounted := []string{}
			emptyDirOrEph := false
			for _, v := range pod.Spec.Volumes {
				if v.HostPath != nil {
					hostPaths = append(hostPaths, v.Name+":"+v.HostPath.Path)
				}
				if v.PersistentVolumeClaim != nil {
					pvcsMounted = append(pvcsMounted, v.PersistentVolumeClaim.ClaimName)
				}
				if v.EmptyDir != nil || v.Ephemeral != nil || v.CSI != nil {
					emptyDirOrEph = true
				}
			}

			matchingPDBs := []string{}
			var minDisruptions *int32
			for _, pp := range parsedPDBs {
				if pp.pdb.Namespace == pod.Namespace && pp.selector.Matches(labels.Set(pod.Labels)) {
					matchingPDBs = append(matchingPDBs, pp.pdb.Name)
					d := pp.pdb.Status.DisruptionsAllowed
					if minDisruptions == nil || d < *minDisruptions {
						v := d
						minDisruptions = &v
					}
					if wlKey != "" {
						addSet(workloadPDBsMap, wlKey, pp.pdb.Name)
					}
				}
			}

			podBlockers := []string{}
			podDests := []string{}
			podRef := pod.Namespace + "/" + pod.Name

			if !isPodReady(pod) {
				podBlockers = append(podBlockers, "ClusterWorkloadDegraded")
				addBlocker("ClusterWorkloadDegraded", "workload", podRef, fmt.Sprintf("Pod %s is not Ready (%s).", podRef, pod.Status.Phase))
			}

			isDaemonSet := ownerKind == "DaemonSet"
			if !isDaemonSet {
				if _, mirror := pod.Annotations[corev1.MirrorPodAnnotationKey]; mirror {
					podBlockers = append(podBlockers, "MirrorPodNotEvictable")
					addBlocker("MirrorPodNotEvictable", "workload", podRef, fmt.Sprintf("Static mirror pod %s cannot be evicted.", podRef))
				}
				if strings.HasPrefix(pod.Spec.PriorityClassName, "system-") {
					podBlockers = append(podBlockers, "CriticalWorkloadOnTarget")
					addBlocker("CriticalWorkloadOnTarget", "workload", podRef, fmt.Sprintf("System-critical pod %s (%s) is scheduled on this node.", podRef, pod.Spec.PriorityClassName))
				}
				if pod.Namespace == mgmtNS {
					podBlockers = append(podBlockers, "ManagementWorkloadOnTarget")
					addBlocker("ManagementWorkloadOnTarget", "workload", podRef, fmt.Sprintf("Kordex management pod %s runs on this node.", podRef))
				}
				if pod.Spec.HostNetwork {
					podBlockers = append(podBlockers, "HostNetworkWorkloadOnTarget")
					addBlocker("HostNetworkWorkloadOnTarget", "scheduling", podRef, fmt.Sprintf("Pod %s uses hostNetwork and cannot be safely drained without host-network verification.", podRef))
				}
				if len(pvcsMounted) > 0 {
					podBlockers = append(podBlockers, "PersistentVolumeUsedOnTargetNode")
					addBlocker("PersistentVolumeUsedOnTargetNode", "storage", podRef, fmt.Sprintf("Pod %s mounts PVC(s): %s.", podRef, strings.Join(pvcsMounted, ", ")))
				}
				if len(hostPaths) > 0 || emptyDirOrEph {
					podBlockers = append(podBlockers, "LocalOrPersistentDataPresent")
					detail := "ephemeral/emptyDir/CSI volume"
					if len(hostPaths) > 0 {
						detail = "hostPath (" + strings.Join(hostPaths, ", ") + ")"
					}
					addBlocker("LocalOrPersistentDataPresent", "storage", podRef, fmt.Sprintf("Pod %s uses node-local %s.", podRef, detail))
				}
				if ownerKind != "Deployment" {
					podBlockers = append(podBlockers, "UnsupportedOrUnmanagedWorkload")
					addBlocker("UnsupportedOrUnmanagedWorkload", "workload", podRef, fmt.Sprintf("Pod %s is owned by %s (only Deployment-managed pods are eligible for automated drain).", podRef, ownerKind))
				}
				if len(matchingPDBs) == 0 {
					podBlockers = append(podBlockers, "PDBRequired")
					addBlocker("PDBRequired", "pdb", podRef, fmt.Sprintf("Pod %s has no matching PodDisruptionBudget.", podRef))
				} else if len(matchingPDBs) > 1 {
					podBlockers = append(podBlockers, "OverlappingPDBs")
					addBlocker("OverlappingPDBs", "pdb", podRef, fmt.Sprintf("Pod %s matches multiple PodDisruptionBudgets (%s).", podRef, strings.Join(matchingPDBs, ", ")))
				} else if minDisruptions != nil && *minDisruptions < 1 {
					podBlockers = append(podBlockers, "PDBBlocked")
					addBlocker("PDBBlocked", "pdb", pod.Namespace+"/"+matchingPDBs[0], fmt.Sprintf("PodDisruptionBudget %s allows 0 disruptions for pod %s.", matchingPDBs[0], podRef))
				}

				// Destination node eligibility (required nodeAffinity, nodeSelector, taints/tolerations, required podAntiAffinity)
				hasReqNodeAff := pod.Spec.Affinity != nil && pod.Spec.Affinity.NodeAffinity != nil &&
					pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution != nil &&
					len(pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms) > 0
				affMatched := []corev1.Node{}
				for _, peer := range otherPeers {
					m, known := agentPodMatchesNodeConstraints(pod, &peer)
					if known && m {
						affMatched = append(affMatched, peer)
					}
				}
				for _, peer := range affMatched {
					if !agentPodToleratesTaints(pod, &peer) {
						continue
					}
					antiOK, antiKnown := agentPodSatisfiesAntiAffinity(pod, &peer, activePods, rawNodes)
					if antiKnown && antiOK {
						podDests = append(podDests, peer.Name)
					}
				}
				sort.Strings(podDests)
				if len(otherPeers) > 0 && len(affMatched) == 0 {
					if hasReqNodeAff {
						podBlockers = append(podBlockers, "RequiredNodeAffinityBlocksDrain")
						addBlocker("RequiredNodeAffinityBlocksDrain", "scheduling", podRef, fmt.Sprintf("Pod %s has required node affinity with no matching ready peer worker.", podRef))
					} else {
						podBlockers = append(podBlockers, "NoEligibleDestinationNode")
						addBlocker("NoEligibleDestinationNode", "scheduling", podRef, fmt.Sprintf("Pod %s nodeSelector matches no ready peer worker.", podRef))
					}
				} else if len(otherPeers) > 0 && len(podDests) == 0 {
					podBlockers = append(podBlockers, "NoEligibleDestinationNode")
					addBlocker("NoEligibleDestinationNode", "scheduling", podRef, fmt.Sprintf("No ready peer worker can schedule replacement for %s (peer taints or required pod anti-affinity).", podRef))
				}

				destSet := map[string]bool{}
				for _, d := range podDests {
					destSet[d] = true
				}
				for existing := range commonDests {
					if !destSet[existing] {
						delete(commonDests, existing)
					}
				}
			}

			if wlKey != "" {
				for _, b := range podBlockers {
					addSet(workloadBlockersMap, wlKey, b)
				}
			}

			if len(nodeEv.Pods) < protocol.MaxWorkloadInventoryNodePods {
				nodeEv.Pods = append(nodeEv.Pods, protocol.NodePodEvidence{
					Namespace:            pod.Namespace,
					Name:                 pod.Name,
					OwnerKind:            ownerKind,
					OwnerName:            ownerName,
					Phase:                string(pod.Status.Phase),
					Ready:                isPodReady(pod),
					HostNetwork:          pod.Spec.HostNetwork,
					HostPathVolumes:      hostPaths,
					PVCNames:             pvcsMounted,
					EmptyDirOrEphemeral:  emptyDirOrEph,
					RequiredNodeAffinity: summarizeNodeAffinity(pod.Spec.Affinity),
					PodAntiAffinity:      summarizePodAntiAffinity(pod.Spec.Affinity),
					NodeSelector:         formatStringMap(pod.Spec.NodeSelector),
					Tolerations:          formatTolerations(pod.Spec.Tolerations),
					MatchingPDBs:         matchingPDBs,
					MinPDBDisruptions:    minDisruptions,
					EligibleDestinations: podDests,
					Blockers:             podBlockers,
				})
			} else {
				evidenceOverflow = true
			}
		}

		for d := range commonDests {
			nodeEv.EligibleDestinationNodes = append(nodeEv.EligibleDestinationNodes, d)
		}
		sort.Strings(nodeEv.EligibleDestinationNodes)
		if len(nodeEv.Blockers) > 0 {
			out.Summary.NodesWithBlockers++
		}
		out.Nodes = append(out.Nodes, nodeEv)
	}

	// Finalize workload list deterministically
	wlKeys := make([]string, 0, len(workloadFlags))
	for k := range workloadFlags {
		wlKeys = append(wlKeys, k)
	}
	sort.Strings(wlKeys)
	for _, k := range wlKeys {
		w := workloadFlags[k]
		w.Nodes = sortedKeys(workloadNodesMap[k])
		w.PodCount = workloadPodCount[k]
		w.PDBNames = sortedKeys(workloadPDBsMap[k])
		w.Blockers = sortedKeys(workloadBlockersMap[k])
		if len(out.Workloads) < protocol.MaxWorkloadInventoryWorkloads {
			out.Workloads = append(out.Workloads, *w)
		} else {
			evidenceOverflow = true
		}
	}
	markRecoveredControllerPodIssues(out.PodObservations, out.Workloads)
	if evidenceOverflow {
		markRead("boundedInventoryEvidence", errInventoryItemLimit)
	}
	if partialReason != "" {
		out.ReasonCode = partialReason
	}
	if out.State == "Partial" && successfulReads == 0 {
		out.State = "Unknown"
	}
	out.ObservedAt = time.Now().UTC()

	return out
}

func (c Collector) observeRookCeph(ctx context.Context, rookPods []string, snapshotResourceVersion string) (protocol.StorageSystemEvidence, string, error) {
	ev := protocol.StorageSystemEvidence{
		System:    "rook-ceph",
		State:     "NotInstalled",
		Source:    "ceph.rook.io/v1/cephclusters",
		Summary:   "Rook/Ceph CRD and pods not detected in cluster.",
		Resources: []string{},
		Pods:      rookPods,
	}
	if c.Dynamic == nil {
		if len(rookPods) > 0 {
			ev.State = "Observed"
			ev.Summary = fmt.Sprintf("Detected %d rook-ceph pod(s); CRD client not configured.", len(rookPods))
		} else {
			ev.State = "Unknown"
			ev.Summary = "Dynamic Kubernetes client is not configured; Rook/Ceph absence cannot be verified."
		}
		return ev, "", fmt.Errorf("dynamic Kubernetes client unavailable for Rook/Ceph discovery")
	}
	items, resourceVersion, err := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[unstructured.Unstructured], error) {
		list, err := c.Dynamic.Resource(rookCephClustersGVR).Namespace(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[unstructured.Unstructured]{}, err
		}
		return inventoryListPage[unstructured.Unstructured]{Items: list.Items, Meta: metav1.ListMeta{ResourceVersion: list.GetResourceVersion(), Continue: list.GetContinue()}}, nil
	}, workloadInventoryMaxItems, snapshotResourceVersion)
	if err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			if len(rookPods) > 0 {
				ev.State = "Observed"
				ev.Summary = fmt.Sprintf("Detected %d rook-ceph pod(s) without cephclusters CRD.", len(rookPods))
				return ev, "", fmt.Errorf("Rook/Ceph pods exist but CephCluster resources are unavailable")
			}
			return ev, "", nil
		}
		ev.State = "Unknown"
		ev.ReasonCode = inventoryListReason(err)
		ev.Summary = "Unable to query Rook/Ceph CephCluster resources (" + ev.ReasonCode + ")."
		return ev, "", err
	}
	if len(items) == 0 && len(rookPods) == 0 {
		return ev, resourceVersion, nil
	}
	ev.State = "Observed"
	for i, item := range items {
		if i >= protocol.MaxWorkloadInventoryStorageItems {
			break
		}
		health := nestedStr(item.Object, "status", "ceph", "health")
		phase := nestedStr(item.Object, "status", "phase")
		if health == "" {
			health = "Unknown"
		}
		ev.Resources = append(ev.Resources, fmt.Sprintf("%s/%s (phase=%s, health=%s)", item.GetNamespace(), item.GetName(), nonEmpty(phase, "Unknown"), health))
	}
	sort.Strings(ev.Resources)
	ev.Summary = fmt.Sprintf("%d CephCluster resource(s), %d rook-ceph pod(s).", len(items), len(rookPods))
	if len(items) > protocol.MaxWorkloadInventoryStorageItems {
		return ev, resourceVersion, errInventoryItemLimit
	}
	return ev, resourceVersion, nil
}

func (c Collector) observeLonghorn(ctx context.Context, lhPods []string, snapshotResourceVersion string) (protocol.StorageSystemEvidence, map[string]string, error) {
	ev := protocol.StorageSystemEvidence{
		System:    "longhorn",
		State:     "NotInstalled",
		Source:    "longhorn.io/v1beta2/volumes,nodes",
		Summary:   "Longhorn CRD and pods not detected in cluster.",
		Resources: []string{},
		Pods:      lhPods,
	}
	if c.Dynamic == nil {
		if len(lhPods) > 0 {
			ev.State = "Observed"
			ev.Summary = fmt.Sprintf("Detected %d Longhorn pod(s); CRD client not configured.", len(lhPods))
		} else {
			ev.State = "Unknown"
			ev.Summary = "Dynamic Kubernetes client is not configured; Longhorn absence cannot be verified."
		}
		return ev, nil, fmt.Errorf("dynamic Kubernetes client unavailable for Longhorn discovery")
	}
	volumes, volumeRV, err := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[unstructured.Unstructured], error) {
		list, err := c.Dynamic.Resource(longhornVolumesGVR).Namespace(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[unstructured.Unstructured]{}, err
		}
		return inventoryListPage[unstructured.Unstructured]{Items: list.Items, Meta: metav1.ListMeta{ResourceVersion: list.GetResourceVersion(), Continue: list.GetContinue()}}, nil
	}, workloadInventoryMaxItems, snapshotResourceVersion)
	if err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			if len(lhPods) > 0 {
				ev.State = "Observed"
				ev.Summary = fmt.Sprintf("Detected %d Longhorn pod(s) without Longhorn volume CRD.", len(lhPods))
				return ev, nil, fmt.Errorf("Longhorn pods exist but volume resources are unavailable")
			}
			return ev, nil, nil
		}
		ev.State = "Unknown"
		ev.ReasonCode = inventoryListReason(err)
		ev.Summary = "Unable to query Longhorn volumes (" + ev.ReasonCode + ")."
		return ev, nil, err
	}
	nodes, nodeRV, err := collectInventoryPages(ctx, func(ctx context.Context, options metav1.ListOptions) (inventoryListPage[unstructured.Unstructured], error) {
		list, err := c.Dynamic.Resource(longhornNodesGVR).Namespace(metav1.NamespaceAll).List(ctx, options)
		if err != nil {
			return inventoryListPage[unstructured.Unstructured]{}, err
		}
		return inventoryListPage[unstructured.Unstructured]{Items: list.Items, Meta: metav1.ListMeta{ResourceVersion: list.GetResourceVersion(), Continue: list.GetContinue()}}, nil
	}, workloadInventoryMaxItems, snapshotResourceVersion)
	if err != nil {
		ev.State = "Unknown"
		ev.ReasonCode = inventoryListReason(err)
		ev.Summary = "Unable to query Longhorn nodes (" + ev.ReasonCode + ")."
		return ev, nil, err
	}
	if len(volumes) == 0 && len(nodes) == 0 && len(lhPods) == 0 {
		return ev, map[string]string{"longhornVolumes": volumeRV, "longhornNodes": nodeRV}, nil
	}
	ev.State = "Observed"
	degraded := 0
	for i, item := range volumes {
		if i >= protocol.MaxWorkloadInventoryStorageItems {
			break
		}
		rob := nestedStr(item.Object, "status", "robustness")
		state := nestedStr(item.Object, "status", "state")
		if rob == "degraded" || rob == "faulted" {
			degraded++
		}
		ev.Resources = append(ev.Resources, fmt.Sprintf("%s/%s (state=%s, robustness=%s)", item.GetNamespace(), item.GetName(), nonEmpty(state, "unknown"), nonEmpty(rob, "unknown")))
	}
	sort.Strings(ev.Resources)
	ev.Summary = fmt.Sprintf("%d Longhorn node(s), %d volume(s) (%d degraded/faulted), %d pod(s).", len(nodes), len(volumes), degraded, len(lhPods))
	versions := map[string]string{"longhornVolumes": volumeRV, "longhornNodes": nodeRV}
	if len(volumes) > protocol.MaxWorkloadInventoryStorageItems {
		return ev, versions, errInventoryItemLimit
	}
	return ev, versions, nil
}

func isControlPlaneNode(n *corev1.Node) bool {
	_, cp := n.Labels["node-role.kubernetes.io/control-plane"]
	_, master := n.Labels["node-role.kubernetes.io/master"]
	_, etcd := n.Labels["operations.kordex.local/etcd-member-id"]
	return cp || master || etcd
}

func isNodeReady(n *corev1.Node) bool {
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func isPodReady(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func isDeploymentHealthy(d *appsv1.Deployment) bool {
	desired := int32(1)
	if d.Spec.Replicas != nil {
		desired = *d.Spec.Replicas
	}
	return d.Status.ObservedGeneration >= d.Generation &&
		d.Status.AvailableReplicas >= desired &&
		d.Status.UpdatedReplicas >= desired &&
		d.Status.ReadyReplicas >= desired &&
		d.Status.Replicas == desired
}

func isLonghornPod(pod *corev1.Pod) bool {
	if pod.Labels["app"] == "longhorn-manager" || pod.Labels["app"] == "longhorn-csi-plugin" {
		return true
	}
	switch pod.Labels["longhorn.io/component"] {
	case "instance-manager", "share-manager", "backing-image-manager", "backing-image-data-source":
		return true
	default:
		return false
	}
}

func isOpenEBSLocalPV(pv *corev1.PersistentVolume) bool {
	if pv.Spec.CSI != nil && (pv.Spec.CSI.Driver == "local.csi.openebs.io" || pv.Spec.CSI.Driver == "zfs.csi.openebs.io") {
		return true
	}
	return pv.Annotations["pv.kubernetes.io/provisioned-by"] == "openebs.io/local"
}

func pvMatchesNode(pv *corev1.PersistentVolume, node *corev1.Node) (matches, known bool) {
	aff := pv.Spec.NodeAffinity
	if aff == nil || aff.Required == nil || len(aff.Required.NodeSelectorTerms) == 0 {
		return false, false
	}
	values := map[string]string{"metadata.name": node.Name}
	for k, v := range node.Labels {
		values[k] = v
	}
	for _, term := range aff.Required.NodeSelectorTerms {
		if len(term.MatchExpressions) == 0 && len(term.MatchFields) == 0 {
			continue
		}
		reqs := make([]metav1.LabelSelectorRequirement, 0, len(term.MatchExpressions)+len(term.MatchFields))
		for _, e := range term.MatchExpressions {
			reqs = append(reqs, metav1.LabelSelectorRequirement{Key: e.Key, Operator: metav1.LabelSelectorOperator(e.Operator), Values: e.Values})
		}
		for _, f := range term.MatchFields {
			if f.Key != "metadata.name" {
				return false, false
			}
			reqs = append(reqs, metav1.LabelSelectorRequirement{Key: f.Key, Operator: metav1.LabelSelectorOperator(f.Operator), Values: f.Values})
		}
		sel, err := metav1.LabelSelectorAsSelector(&metav1.LabelSelector{MatchExpressions: reqs})
		if err != nil {
			return false, false
		}
		if sel.Matches(labels.Set(values)) {
			return true, true
		}
	}
	return false, true
}

func agentPodMatchesNodeConstraints(pod *corev1.Pod, node *corev1.Node) (matched, known bool) {
	for k, v := range pod.Spec.NodeSelector {
		if node.Labels[k] != v {
			return false, true
		}
	}
	if pod.Spec.Affinity == nil || pod.Spec.Affinity.NodeAffinity == nil ||
		pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution == nil {
		return true, true
	}
	terms := pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if len(terms) == 0 {
		return false, true
	}
	values := map[string]string{"metadata.name": node.Name}
	for k, v := range node.Labels {
		values[k] = v
	}
	for _, term := range terms {
		reqs := make([]metav1.LabelSelectorRequirement, 0, len(term.MatchExpressions)+len(term.MatchFields))
		for _, expr := range term.MatchExpressions {
			switch expr.Operator {
			case corev1.NodeSelectorOpIn, corev1.NodeSelectorOpNotIn, corev1.NodeSelectorOpExists, corev1.NodeSelectorOpDoesNotExist:
				reqs = append(reqs, metav1.LabelSelectorRequirement{Key: expr.Key, Operator: metav1.LabelSelectorOperator(expr.Operator), Values: expr.Values})
			default:
				return false, false
			}
		}
		for _, field := range term.MatchFields {
			if field.Key != "metadata.name" {
				return false, false
			}
			reqs = append(reqs, metav1.LabelSelectorRequirement{Key: field.Key, Operator: metav1.LabelSelectorOperator(field.Operator), Values: field.Values})
		}
		sel, err := metav1.LabelSelectorAsSelector(&metav1.LabelSelector{MatchExpressions: reqs})
		if err != nil {
			return false, false
		}
		if sel.Matches(labels.Set(values)) {
			return true, true
		}
	}
	return false, true
}

func agentPodToleratesTaints(pod *corev1.Pod, node *corev1.Node) bool {
	for _, taint := range node.Spec.Taints {
		if taint.Effect != corev1.TaintEffectNoSchedule && taint.Effect != corev1.TaintEffectNoExecute {
			continue
		}
		ok := false
		for _, tol := range pod.Spec.Tolerations {
			if tol.Effect != "" && tol.Effect != taint.Effect {
				continue
			}
			if tol.Operator == corev1.TolerationOpExists && tol.Key == "" {
				ok = true
				break
			}
			if tol.Key != taint.Key {
				continue
			}
			if tol.Operator == corev1.TolerationOpExists || ((tol.Operator == "" || tol.Operator == corev1.TolerationOpEqual) && tol.Value == taint.Value) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func agentPodSatisfiesAntiAffinity(pod *corev1.Pod, peer *corev1.Node, allPods []corev1.Pod, allNodes []corev1.Node) (ok, known bool) {
	if pod.Spec.Affinity == nil || pod.Spec.Affinity.PodAntiAffinity == nil ||
		len(pod.Spec.Affinity.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution) == 0 {
		return true, true
	}
	nodeByName := make(map[string]*corev1.Node, len(allNodes))
	for i := range allNodes {
		nodeByName[allNodes[i].Name] = &allNodes[i]
	}
	for _, term := range pod.Spec.Affinity.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution {
		if term.TopologyKey == "" {
			return false, false
		}
		peerDomain, hasDomain := peer.Labels[term.TopologyKey]
		if !hasDomain && term.TopologyKey == "kubernetes.io/hostname" {
			peerDomain = peer.Name
			hasDomain = true
		}
		if !hasDomain {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(term.LabelSelector)
		if err != nil {
			return false, false
		}
		allowedNS := map[string]bool{}
		if len(term.Namespaces) == 0 && term.NamespaceSelector == nil {
			allowedNS[pod.Namespace] = true
		} else if len(term.Namespaces) > 0 {
			for _, ns := range term.Namespaces {
				allowedNS[ns] = true
			}
		} else {
			return false, false
		}
		for i := range allPods {
			other := &allPods[i]
			if other.UID == pod.UID || other.Status.Phase == corev1.PodSucceeded || other.Status.Phase == corev1.PodFailed || !other.DeletionTimestamp.IsZero() || other.Spec.NodeName == "" {
				continue
			}
			if !allowedNS[other.Namespace] || !sel.Matches(labels.Set(other.Labels)) {
				continue
			}
			otherNode := nodeByName[other.Spec.NodeName]
			if otherNode == nil {
				continue
			}
			otherDomain, okDom := otherNode.Labels[term.TopologyKey]
			if !okDom && term.TopologyKey == "kubernetes.io/hostname" {
				otherDomain = otherNode.Name
				okDom = true
			}
			if okDom && otherDomain == peerDomain {
				return false, true
			}
		}
	}
	return true, true
}

type podOwnerIdentity struct {
	APIVersion    string
	Kind          string
	Name          string
	UID           string
	WorkloadState string
}

func resolvePodOwner(pod *corev1.Pod, rsToDeploy map[string]podOwnerIdentity) (string, string, string, []protocol.PodOwnerReference) {
	kind, name, uid, chain, _ := resolvePodOwnerWithJobs(pod, rsToDeploy, nil)
	return kind, name, uid, chain
}

func resolvePodOwnerWithJobs(pod *corev1.Pod, rsToDeploy, jobOwners map[string]podOwnerIdentity) (string, string, string, []protocol.PodOwnerReference, string) {
	owner := metav1.GetControllerOf(pod)
	if owner == nil {
		return "Standalone", pod.Name, string(pod.UID), []protocol.PodOwnerReference{{APIVersion: "v1", Kind: "Pod", Name: pod.Name, UID: string(pod.UID)}}, ""
	}
	direct := protocol.PodOwnerReference{APIVersion: owner.APIVersion, Kind: owner.Kind, Name: owner.Name, UID: string(owner.UID)}
	chain := []protocol.PodOwnerReference{direct}
	if owner.Kind == "ReplicaSet" && owner.APIVersion == "apps/v1" {
		if dep, ok := rsToDeploy[pod.Namespace+"/"+owner.Name]; ok && dep.UID != "" {
			chain = append(chain, protocol.PodOwnerReference{APIVersion: dep.APIVersion, Kind: dep.Kind, Name: dep.Name, UID: dep.UID})
			return dep.Kind, dep.Name, dep.UID, chain, ""
		}
		return "ReplicaSet", owner.Name, string(owner.UID), chain, ""
	}
	if owner.Kind == "Job" && owner.APIVersion == "batch/v1" {
		if parent, ok := jobOwners[pod.Namespace+"/"+owner.Name]; ok {
			if parent.Kind == "CronJob" {
				chain = append(chain, protocol.PodOwnerReference{APIVersion: parent.APIVersion, Kind: parent.Kind, Name: parent.Name, UID: parent.UID})
			}
			return parent.Kind, parent.Name, parent.UID, chain, parent.WorkloadState
		}
	}
	return owner.Kind, owner.Name, string(owner.UID), chain, ""
}

func markCompletedJobPodIssues(pods []protocol.PodObservation) {
	for i := range pods {
		if pods[i].OwnerWorkloadState != "Complete" || pods[i].Phase != string(corev1.PodFailed) {
			continue
		}
		for j := range pods[i].Issues {
			if pods[i].Issues[j].State == "Active" {
				pods[i].Issues[j].State = "Historical"
			}
		}
	}
}

// A terminal failed pod is historical when the exact current controller
// reports its desired capacity available. Keep the pod and its issue details
// in inventory; only move the issue out of the active-impact count.
func markRecoveredControllerPodIssues(pods []protocol.PodObservation, workloads []protocol.WorkloadControllerEvidence) {
	byIdentity := make(map[string]protocol.WorkloadControllerEvidence, len(workloads))
	for _, workload := range workloads {
		if workload.UID == "" {
			continue
		}
		key := workload.Kind + "\x00" + workload.Namespace + "\x00" + workload.UID
		byIdentity[key] = workload
	}
	for i := range pods {
		pod := &pods[i]
		if pod.Phase != string(corev1.PodFailed) || pod.OwnerUID == "" || pod.OwnerKind == "" {
			continue
		}
		key := pod.OwnerKind + "\x00" + pod.Namespace + "\x00" + pod.OwnerUID
		workload, ok := byIdentity[key]
		if !ok || !workload.Healthy || workload.AvailableReplicas < workload.Replicas {
			continue
		}
		for j := range pod.Issues {
			if pod.Issues[j].State == "Active" {
				pod.Issues[j].State = "Historical"
			}
		}
	}
}

func jobConditionTrue(conditions []batchv1.JobCondition, conditionType batchv1.JobConditionType) bool {
	for _, condition := range conditions {
		if condition.Type == conditionType && condition.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func applyPodSpecSummary(w *protocol.WorkloadControllerEvidence, spec *corev1.PodSpec, ns string, pvcLocalMap map[string]bool) {
	w.HasHostNetwork = spec.HostNetwork
	w.NodeSelectorSummary = formatStringMap(spec.NodeSelector)
	w.Tolerations = formatTolerations(spec.Tolerations)
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			w.HasHostPath = true
		}
		if v.PersistentVolumeClaim != nil {
			w.HasPVC = true
			if pvcLocalMap[ns+"/"+v.PersistentVolumeClaim.ClaimName] {
				w.HasLocalPV = true
			}
		}
	}
	if spec.Affinity != nil {
		if spec.Affinity.NodeAffinity != nil {
			if spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution != nil &&
				len(spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms) > 0 {
				w.HasRequiredNodeAffinity = true
			}
			if len(spec.Affinity.NodeAffinity.PreferredDuringSchedulingIgnoredDuringExecution) > 0 {
				w.HasPreferredNodeAffinity = true
			}
		}
		if spec.Affinity.PodAntiAffinity != nil {
			if len(spec.Affinity.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution) > 0 {
				w.HasPodAntiAffinity = true
				w.HasRequiredAntiAffinity = true
			}
			if len(spec.Affinity.PodAntiAffinity.PreferredDuringSchedulingIgnoredDuringExecution) > 0 {
				w.HasPodAntiAffinity = true
			}
		}
		parts := []string{}
		if na := summarizeNodeAffinity(spec.Affinity); na != "" {
			parts = append(parts, "nodeAffinity: "+na)
		}
		if pa := summarizePodAntiAffinity(spec.Affinity); pa != "" {
			parts = append(parts, "podAntiAffinity: "+pa)
		}
		w.AffinitySummary = strings.Join(parts, " · ")
	}
}

func summarizeVolumeAffinity(aff *corev1.VolumeNodeAffinity) string {
	if aff == nil || aff.Required == nil || len(aff.Required.NodeSelectorTerms) == 0 {
		return ""
	}
	parts := []string{}
	for _, t := range aff.Required.NodeSelectorTerms {
		for _, e := range t.MatchExpressions {
			parts = append(parts, fmt.Sprintf("%s %s [%s]", e.Key, e.Operator, strings.Join(e.Values, ",")))
		}
		for _, f := range t.MatchFields {
			parts = append(parts, fmt.Sprintf("%s %s [%s]", f.Key, f.Operator, strings.Join(f.Values, ",")))
		}
	}
	return strings.Join(parts, "; ")
}

func summarizeNodeAffinity(aff *corev1.Affinity) string {
	if aff == nil || aff.NodeAffinity == nil {
		return ""
	}
	parts := []string{}
	if req := aff.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution; req != nil {
		for _, t := range req.NodeSelectorTerms {
			for _, e := range t.MatchExpressions {
				parts = append(parts, fmt.Sprintf("required(%s %s [%s])", e.Key, e.Operator, strings.Join(e.Values, ",")))
			}
			for _, f := range t.MatchFields {
				parts = append(parts, fmt.Sprintf("required(%s %s [%s])", f.Key, f.Operator, strings.Join(f.Values, ",")))
			}
		}
	}
	if len(aff.NodeAffinity.PreferredDuringSchedulingIgnoredDuringExecution) > 0 {
		parts = append(parts, fmt.Sprintf("preferred(%d terms)", len(aff.NodeAffinity.PreferredDuringSchedulingIgnoredDuringExecution)))
	}
	return strings.Join(parts, "; ")
}

func summarizePodAntiAffinity(aff *corev1.Affinity) string {
	if aff == nil || aff.PodAntiAffinity == nil {
		return ""
	}
	parts := []string{}
	for _, r := range aff.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution {
		parts = append(parts, fmt.Sprintf("required(%s on %s)", metav1.FormatLabelSelector(r.LabelSelector), r.TopologyKey))
	}
	for _, p := range aff.PodAntiAffinity.PreferredDuringSchedulingIgnoredDuringExecution {
		parts = append(parts, fmt.Sprintf("preferred(%s on %s)", metav1.FormatLabelSelector(p.PodAffinityTerm.LabelSelector), p.PodAffinityTerm.TopologyKey))
	}
	return strings.Join(parts, "; ")
}

func formatStringMap(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, ", ")
}

func formatTolerations(tols []corev1.Toleration) []string {
	out := make([]string, 0, len(tols))
	for _, t := range tols {
		if t.Key == "" && t.Operator == corev1.TolerationOpExists {
			out = append(out, "*:"+nonEmpty(string(t.Effect), "All"))
			continue
		}
		if t.Operator == corev1.TolerationOpExists {
			out = append(out, fmt.Sprintf("%s:Exists:%s", t.Key, nonEmpty(string(t.Effect), "All")))
		} else {
			out = append(out, fmt.Sprintf("%s=%s:%s", t.Key, t.Value, nonEmpty(string(t.Effect), "All")))
		}
	}
	sort.Strings(out)
	return out
}

func addSet(m map[string]map[string]struct{}, k, v string) {
	if m[k] == nil {
		m[k] = map[string]struct{}{}
	}
	m[k][v] = struct{}{}
}

func sortedKeys(s map[string]struct{}) []string {
	if len(s) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func nestedStr(obj map[string]any, keys ...string) string {
	cur := any(obj)
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[k]
	}
	s, _ := cur.(string)
	return s
}

func capabilityReason(err error) string {
	if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) {
		return "PermissionDenied"
	}
	return "QueryFailed"
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
