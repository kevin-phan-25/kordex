import type {InventoryNode,PolicyCatalog,PolicyCatalogEntry,Role} from './types'

export type LabelSelector = {
  matchLabels?: Record<string, string>
  matchExpressions?: Array<{key: string; operator: string; values?: string[]}>
}

export function formatLabelSelector(selector?: LabelSelector | null): string {
  if (!selector) return 'None configured'
  const parts: string[] = []
  for (const [key, val] of Object.entries(selector.matchLabels ?? {}).sort(([a], [b]) => a.localeCompare(b))) {
    parts.push(`${key}=${val}`)
  }
  for (const expr of selector.matchExpressions ?? []) {
    if (expr.operator === 'Exists' || expr.operator === 'DoesNotExist') {
      parts.push(`${expr.key} ${expr.operator}`)
    } else {
      parts.push(`${expr.key} ${expr.operator} [${(expr.values ?? []).join(', ')}]`)
    }
  }
  return parts.length ? parts.join(' AND ') : 'Empty selector (matches all nodes)'
}

export function selectorMatchesLabels(selector: LabelSelector | undefined | null, labels: Record<string, string> | null | undefined): boolean {
  if (!selector) return false
  const map = labels ?? {}
  for (const [key, val] of Object.entries(selector.matchLabels ?? {})) {
    if (map[key] !== val) return false
  }
  for (const expr of selector.matchExpressions ?? []) {
    const val = map[expr.key]
    const exists = Object.prototype.hasOwnProperty.call(map, expr.key)
    const vals = expr.values ?? []
    switch (expr.operator) {
      case 'In':
        if (!exists || !vals.includes(val)) return false
        break
      case 'NotIn':
        if (exists && vals.includes(val)) return false
        break
      case 'Exists':
        if (!exists) return false
        break
      case 'DoesNotExist':
        if (exists) return false
        break
      default:
        return false
    }
  }
  return true
}

export type NodePolicyEvaluation = {
  clusterId: string
  clusterName: string
  nodeName: string
  nodeUid: string
  controlPlane: boolean
  statelessOptIn: boolean
  ready: boolean
  unschedulable: boolean
  fresh: boolean
  present: boolean
  eligiblePolicies: string[]
  excludedBy: string[]
  status: 'Eligible' | 'Excluded' | 'Protected' | 'Stale'
}

export function evaluatePolicyNodeExclusions(
  nodes: InventoryNode[],
  catalogByCluster: Map<string, PolicyCatalog>,
): NodePolicyEvaluation[] {
  return nodes.map(item => {
    const node = item.node
    const labels = node.labels ?? {}
    const statelessOptIn = labels['operations.kordex.local/maintenance'] === 'stateless'
    const catalog = catalogByCluster.get(item.clusterId)
    const eligiblePolicies: string[] = []
    const excludedBy: string[] = []

    if (!item.present) excludedBy.push('Absent from latest report')
    else if (!item.fresh) excludedBy.push('Node inventory stale')
    if (node.controlPlane) excludedBy.push('Control-plane node (quorum adapter required)')
    if (!node.controlPlane && !statelessOptIn) excludedBy.push('Missing operations.kordex.local/maintenance=stateless opt-in')
    if (node.unschedulable) excludedBy.push('Node already cordoned/unschedulable')

    const policies: PolicyCatalogEntry[] = catalog?.items ?? []
    if (!catalog || !catalog.fresh) {
      excludedBy.push('Policy catalog stale or unavailable')
    } else if (policies.length === 0) {
      excludedBy.push('No MaintenancePolicy discovered')
    } else {
      let anyProtected = false
      let anyMatched = false
      for (const entry of policies) {
        if (entry.suspended) {
          excludedBy.push(`${entry.policy.name}: suspended`)
          continue
        }
        if (entry.protectedNodeSelector && selectorMatchesLabels(entry.protectedNodeSelector, labels)) {
          anyProtected = true
          excludedBy.push(`${entry.policy.name}: protectedNodeSelector veto`)
          continue
        }
        if (selectorMatchesLabels(entry.nodeSelector, labels)) {
          anyMatched = true
          if ((entry.allowedActions ?? []).length > 0) {
            eligiblePolicies.push(entry.policy.name)
          } else {
            excludedBy.push(`${entry.policy.name}: empty allowedActions`)
          }
        }
      }
      if (!anyMatched && !anyProtected) {
        excludedBy.push('Does not match any active policy nodeSelector')
      }
    }

    const status: NodePolicyEvaluation['status'] =
      !item.present || !item.fresh ? 'Stale'
      : node.controlPlane || excludedBy.some(r => r.includes('protectedNodeSelector')) ? 'Protected'
      : eligiblePolicies.length > 0 && excludedBy.length === 0 ? 'Eligible'
      : 'Excluded'

    return {
      clusterId: item.clusterId,
      clusterName: item.clusterName,
      nodeName: node.name,
      nodeUid: node.uid,
      controlPlane: node.controlPlane,
      statelessOptIn,
      ready: node.ready,
      unschedulable: node.unschedulable,
      fresh: item.fresh,
      present: item.present,
      eligiblePolicies,
      excludedBy,
      status,
    }
  })
}

const blockerExplanations: Record<string, string> = {
  PDBBlocked: 'A matching PodDisruptionBudget currently allows 0 disruptions; cordon and eviction were blocked before mutation.',
  PDBRequired: 'A non-DaemonSet workload pod on the target node has no matching PodDisruptionBudget.',
  OverlappingPDBs: 'Multiple PodDisruptionBudgets match the same pod; Kordex fails closed until ambiguity is resolved.',
  NodeLocalPersistentVolumePresent: 'A local PersistentVolume is pinned to this node; draining would risk unrecoverable local state.',
  LocalPVPlacementUnknown: 'A local PersistentVolume has missing or unsupported node affinity placement metadata.',
  PersistentVolumeUsedOnTargetNode: 'A pod on this node mounts a PersistentVolumeClaim without an active replicated storage safety adapter.',
  LocalOrPersistentDataPresent: 'A non-DaemonSet pod uses hostPath, emptyDir, ephemeral, or inline CSI storage on this node.',
  HostNetworkWorkloadOnTarget: 'A non-DaemonSet pod uses hostNetwork; automated drain is blocked to prevent host-port disruption.',
  RequiredNodeAffinityBlocksDrain: 'A pod has required node affinity with no matching ready, schedulable peer worker.',
  NoEligibleDestinationNode: 'No ready, schedulable peer worker satisfies the pod nodeSelector, taints/tolerations, and required pod anti-affinity.',
  TopologySpreadConstraintRequiresManualReview: 'The pod has a hard topology-spread rule. Kordex cannot prove replacement placement will satisfy it, so maintenance is blocked before eviction.',
  UnsupportedOrUnmanagedWorkload: 'A pod is not owned by a Deployment/ReplicaSet (for example a StatefulSet, Job, or standalone pod).',
  ClusterDeploymentDegraded: 'One or more Deployments in the cluster are degraded; cluster health must recover before draining.',
  ClusterWorkloadDegraded: 'One or more active pods in the cluster are not Ready or are unexpectedly terminating.',
  ClusterSlotBusy: 'Another maintenance operation currently holds the cluster-wide exclusive maintenance slot Lease.',
  OtherNodeCordoned: 'Another node in the cluster is already cordoned; concurrent node disruptions are blocked.',
  NodeAlreadyCordoned: 'Target node is already unschedulable/cordoned by an external actor.',
  ControlPlaneQuorumAdapterRequired: 'Control-plane nodes require an enabled etcd quorum verification adapter.',
  StatelessWorkerOptInRequired: 'Worker node lacks operations.kordex.local/maintenance=stateless opt-in label.',
  NoAvailableWorkerPeer: 'No other ready, schedulable worker node exists to absorb evicted workloads.',
  CriticalWorkloadOnTarget: 'A system-critical PriorityClass pod runs on the target node.',
  ManagementWorkloadOnTarget: 'A Kordex control/management pod runs on the target node.',
  StorageHealthUnknown: 'Storage system pods (Rook/Ceph, Longhorn, OpenEBS, or Linstor) detected without a verified health adapter.',
  LonghornSafetyAdapterRequired: 'Longhorn storage pods run on this node; dedicated Longhorn replica safety verification is required.',
  StorageNodeAdapterRequired: 'Node carries a storage/ceph role label without an enabled storage adapter.',
  AuthorizationExpired: 'The signed hub maintenance permit expired before execution completed.',
  PolicyGenerationChanged: 'The cluster MaintenancePolicy UID or generation changed since approval.',
  ManagementDisconnected: 'Hub connectivity Lease is stale; local operator paused before mutating the node.',
}

export function explainBlockerCode(code?: string | null): string {
  if (!code) return 'No blocker reason reported.'
  return blockerExplanations[code] ?? `Local operator safety or policy gate reported: ${code}.`
}

export type PermissionCapability = {
  area: string
  allowed: boolean
  scope: string
  notes: string
}

export function effectivePermissionsForRole(role: Role): PermissionCapability[] {
  const isAdmin = role === 'administrator'
  const isOperator = role === 'operator' || isAdmin
  const isApprover = role === 'approver' || isAdmin
  return [
    {area: 'Read fleet inventory, workloads, policies & audit', allowed: true, scope: 'Organization GET routes', notes: 'All authenticated organization members can inspect inventory and audit history.'},
    {area: 'Create & edit Sites, Fleets, Clusters', allowed: isAdmin, scope: 'POST /sites, /fleets, /clusters', notes: 'Restricted to organization administrators.'},
    {area: 'Issue enrollment tokens & revoke agents', allowed: isAdmin, scope: 'POST /clusters/{id}/enrollment-tokens, /revoke', notes: 'Restricted to administrators; tokens expire in 10 minutes and are single-use.'},
    {area: 'Retire a compromised cluster registration', allowed: isAdmin || isApprover, scope: 'POST /clusters/{id}/registration-retirements and independent approval', notes: 'Two distinct organization identities; preserves the historical registration and disables its agent and recovery authority.'},
    {area: 'Manage Organization / Fleet / Site / Zone concurrency', allowed: isAdmin, scope: 'PUT /concurrency-policy', notes: 'Optimistic revision check; cluster=1 and node=1 invariants cannot be relaxed.'},
    {area: 'Manage Organization RBAC memberships', allowed: isAdmin, scope: 'GET/PUT /memberships', notes: 'Last administrator protection prevents self-lockout.'},
    {area: 'Plan, create, start, pause & cancel campaigns', allowed: isOperator, scope: 'POST/PUT /campaigns, /start, /pause, /cancel', notes: 'Operators and administrators can plan and start campaigns.'},
    {area: 'Approve, reject & revoke campaign stages', allowed: isApprover, scope: 'POST /campaigns/{id}/approve, /reject, /revoke', notes: 'Independent approver role enforced; campaign creators cannot self-approve disruptive stages.'},
    {area: 'Modify cluster MaintenancePolicy CRDs', allowed: false, scope: 'Cluster-local authority only', notes: 'Hub holds zero Kubernetes cluster-admin credentials; policies are read-only from the dashboard.'},
  ]
}
