import type {Cluster,ClusterLifecycleState,InventoryNode,PolicyCatalog,PolicyCatalogEntry,Role} from './types'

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

export type ActionClassification =
  | 'fully_functional'
  | 'safety_blocked'
  | 'capability_disabled'
  | 'qualification_pending'
  | 'authorization_required'
  | 'configuration_missing'
  | 'missing_implementation'

export type ActionAvailability = {
  allowed: boolean
  classification: ActionClassification
  why: string
  missingPrerequisite: string
  nextStep: string
  adminApprovalRequired: boolean
}

export type {ClusterLifecycleState}

export type ConnectionHealth = 'Connected' | 'Disconnected' | 'NotEnrolled'

export function classifyConnectionHealth(cluster: Pick<Cluster, 'connected' | 'clusterUid' | 'registrationLifecycleState'>): ConnectionHealth {
  if (cluster.connected) return 'Connected'
  if (cluster.registrationLifecycleState === 'NeverEnrolled' || (!cluster.registrationLifecycleState && !cluster.clusterUid)) return 'NotEnrolled'
  return 'Disconnected'
}

export function classifyClusterLifecycle(
  cluster: Pick<Cluster, 'registrationRetiredAt' | 'registrationAbandonedAt' | 'registrationLifecycleState' | 'connected' | 'clusterUid'>,
): ClusterLifecycleState {
  if (cluster.registrationLifecycleState) return cluster.registrationLifecycleState
  if (cluster.registrationRetiredAt) return 'Retired'
  if (cluster.registrationAbandonedAt) return 'Abandoned'
  // Never infer Revoked from connected=false: a temporarily disconnected active agent remains Active.
  if (cluster.connected || cluster.clusterUid) return 'Active'
  return 'NeverEnrolled'
}

export type ClusterLifecycleAction =
  | 'issue_token'
  | 'cancel_tokens'
  | 'revoke_agent'
  | 'abandon'
  | 'retire'
  | 'rotate_recovery_key'

export function explainClusterActionAvailability(
  cluster: Pick<Cluster, 'registrationRetiredAt' | 'registrationAbandonedAt' | 'registrationLifecycleState' | 'connected' | 'clusterUid'>,
  action: ClusterLifecycleAction,
  role: Role,
): ActionAvailability {
  const state = classifyClusterLifecycle(cluster)
  const isAdmin = role === 'administrator'
  const isOperator = role === 'operator' || isAdmin

  if (state === 'Retired' || state === 'Abandoned') {
    return {
      allowed: false,
      classification: 'safety_blocked',
      why: `Registration is permanently ${state.toLowerCase()}; historical trust records are immutable.`,
      missingPrerequisite: 'Active or never-enrolled registration record',
      nextStep: 'Create a new cluster registration and enroll with fresh trust material.',
      adminApprovalRequired: true,
    }
  }

  if (state === 'Recovering' && (action === 'issue_token' || action === 'abandon' || action === 'retire')) {
    return {
      allowed: false,
      classification: 'safety_blocked',
      why: `Registration is currently in Recovering state; "${action}" is blocked until recovery completes or is cancelled.`,
      missingPrerequisite: 'Completion or cancellation of the active registration recovery workflow',
      nextStep: 'Review the in-progress registration recovery before initiating another lifecycle transition.',
      adminApprovalRequired: true,
    }
  }

  if (action === 'cancel_tokens' || action === 'issue_token' || action === 'revoke_agent') {
    if (!isOperator) {
      return {
        allowed: false,
        classification: 'authorization_required',
        why: `Signed-in role "${role}" cannot perform "${action}".`,
        missingPrerequisite: 'Operator or administrator organization membership',
        nextStep: 'Ask an organization operator or administrator to manage enrollment tokens or agent credentials.',
        adminApprovalRequired: false,
      }
    }
    if (action === 'cancel_tokens') {
      return {
        allowed: true,
        classification: 'fully_functional',
        why: 'Unused enrollment tokens can be cancelled without affecting active agent identity.',
        missingPrerequisite: 'None',
        nextStep: 'Cancel unused tokens if an issued bootstrap token is no longer needed.',
        adminApprovalRequired: false,
      }
    }
    if (action === 'issue_token') {
      return {
        allowed: true,
        classification: 'fully_functional',
        why: 'Operators and administrators can issue a bounded single-use enrollment token when no active identity is present.',
        missingPrerequisite: 'None',
        nextStep: 'Issue a single-use token and bootstrap the outbound Agent.',
        adminApprovalRequired: false,
      }
    }
    return {
      allowed: true,
      classification: 'fully_functional',
      why: 'Operators and administrators can revoke an enrolled agent identity and invalidate pending tokens.',
      missingPrerequisite: 'None',
      nextStep: 'Confirm the cluster name to revoke its Agent identity.',
      adminApprovalRequired: false,
    }
  }

  if (!isAdmin) {
    return {
      allowed: false,
      classification: 'authorization_required',
      why: `Signed-in role "${role}" cannot perform "${action}".`,
      missingPrerequisite: 'Administrator organization membership',
      nextStep: 'Ask an organization administrator to perform this security lifecycle action.',
      adminApprovalRequired: true,
    }
  }

  if (action === 'abandon') {
    if (state !== 'NeverEnrolled') {
      return {
        allowed: false,
        classification: 'safety_blocked',
        why: 'Only never-enrolled registrations can be abandoned; enrolled clusters hold durable identity and fencing history.',
        missingPrerequisite: 'Never-enrolled registration with no historical agent identity',
        nextStep: 'Revoke the agent identity and initiate two-person registration retirement instead.',
        adminApprovalRequired: true,
      }
    }
    return {
      allowed: true,
      classification: 'fully_functional',
      why: 'Never-enrolled registration can be permanently abandoned and its unused tokens cancelled.',
      missingPrerequisite: 'None',
      nextStep: 'Provide an abandonment reason to close out this unused registration.',
      adminApprovalRequired: false,
    }
  }

  if (action === 'retire') {
    if (state === 'NeverEnrolled') {
      return {
        allowed: false,
        classification: 'configuration_missing',
        why: 'Cluster has never enrolled and has no bound Kubernetes cluster UID to retire.',
        missingPrerequisite: 'Enrolled cluster identity bound to a Kubernetes cluster UID',
        nextStep: 'Use Abandon registration to close out a never-enrolled registration.',
        adminApprovalRequired: false,
      }
    }
    if (state === 'Active') {
      return {
        allowed: false,
        classification: 'safety_blocked',
        why: 'An active agent identity must be revoked before initiating two-person retirement.',
        missingPrerequisite: 'Revoked agent identity and zero active reservations',
        nextStep: 'Revoke the agent first, then initiate retirement for independent approver sign-off.',
        adminApprovalRequired: true,
      }
    }
    return {
      allowed: true,
      classification: 'fully_functional',
      why: 'Revoked enrolled registration can enter two-person retirement to release its cluster UID guard.',
      missingPrerequisite: 'Independent approver confirmation after initiation',
      nextStep: 'Initiate retirement with the expected cluster UID and recovery key ID, then have an independent approver approve it.',
      adminApprovalRequired: true,
    }
  }

  if (action === 'rotate_recovery_key') {
    if (state === 'NeverEnrolled') {
      return {
        allowed: false,
        classification: 'configuration_missing',
        why: 'Cluster has no enrolled identity or registered recovery operator public key to rotate.',
        missingPrerequisite: 'Enrolled cluster with an active recovery operator public key',
        nextStep: 'Complete cluster enrollment and register the initial recovery operator public key first.',
        adminApprovalRequired: true,
      }
    }
    return {
      allowed: true,
      classification: 'fully_functional',
      why: 'Recovery receipt public key can be rotated via two-person approval with replacement-key Proof of Possession.',
      missingPrerequisite: 'Replacement public key, Proof of Possession signature, and independent approver',
      nextStep: 'Generate the replacement keypair offline, sign the PoP challenge, and submit only the public key and signature here.',
      adminApprovalRequired: true,
    }
  }

  if (action === 'issue_token' && state === 'Active') {
    return {
      allowed: false,
      classification: 'safety_blocked',
      why: 'Cluster already has an active, unrevoked agent identity.',
      missingPrerequisite: 'Revoked agent identity before re-enrollment',
      nextStep: 'Revoke the existing agent identity before issuing a new single-use enrollment token.',
      adminApprovalRequired: true,
    }
  }

  return {
    allowed: true,
    classification: 'fully_functional',
    why: 'Action is permitted for the current registration state and administrator role.',
    missingPrerequisite: 'None',
    nextStep: 'Proceed with the requested cluster lifecycle action.',
    adminApprovalRequired: false,
  }
}

export function explainMaintenanceActionAvailability(
  action: string,
  catalog: PolicyCatalog | undefined,
  role: Role,
): ActionAvailability {
  const isOperator = role === 'operator' || role === 'administrator'
  if (!isOperator) {
    return {
      allowed: false,
      classification: 'authorization_required',
      why: `Signed-in role "${role}" cannot create or execute maintenance campaigns.`,
      missingPrerequisite: 'Operator or administrator organization membership',
      nextStep: 'Ask an operator or administrator to plan the maintenance campaign.',
      adminApprovalRequired: true,
    }
  }
  if (!catalog || !catalog.fresh) {
    return {
      allowed: false,
      classification: 'safety_blocked',
      why: 'Cluster policy and capability report is stale or unavailable.',
      missingPrerequisite: 'Fresh signed agent policy catalog heartbeat',
      nextStep: 'Verify agent connectivity to the Hub relay and reload the stored policy report.',
      adminApprovalRequired: false,
    }
  }
  const caps = catalog.operatorCapabilities
  if (action === 'UpgradePackages' && !caps?.hostUpgrades) {
    return {
      allowed: false,
      classification: 'capability_disabled',
      why: 'The local Ansible EE host-upgrade executor is disabled on this cluster operator.',
      missingPrerequisite: 'Operator capability hostUpgrades=true and a signed host upgrade plan',
      nextStep: 'Enable and qualify the host-upgrade executor on the cluster operator before planning host upgrades.',
      adminApprovalRequired: true,
    }
  }
  if (action === 'UpgradeNodePool' && !caps?.gkeNodePoolUpgrade) {
    return {
      allowed: false,
      classification: 'capability_disabled',
      why: 'The local GKE node-pool upgrade adapter is disabled on this cluster operator.',
      missingPrerequisite: 'Operator capability gkeNodePoolUpgrade=true with Workload Identity',
      nextStep: 'Enable the GKE node-pool adapter on the cluster operator or select ValidateOnly / DrainAndVerify.',
      adminApprovalRequired: true,
    }
  }
  if (action === 'UpgradeK3s' && (!caps?.k3sUpgrade || !caps?.nodeMaintenance)) {
    return {
      allowed: false,
      classification: 'capability_disabled',
      why: 'The local native K3s upgrade executor or node maintenance gate is disabled on this cluster operator.',
      missingPrerequisite: 'Operator capabilities k3sUpgrade=true and nodeMaintenance=true with a signed K3s plan',
      nextStep: 'Verify System Upgrade Controller and enable the K3s upgrade capability on the local operator.',
      adminApprovalRequired: true,
    }
  }
  return {
    allowed: true,
    classification: 'fully_functional',
    why: `Cluster reports fresh policy data for ${action}.`,
    missingPrerequisite: 'None',
    nextStep: 'Run safety preflight preview and obtain independent approval before execution.',
    adminApprovalRequired: action !== 'ValidateOnly',
  }
}

export function explainCampaignControlAvailability(
  campaign: {phase: string},
  role: Role | string,
): ActionAvailability {
  const isOperator = role === 'operator' || role === 'administrator'
  const isApprover = role === 'approver'
  if (['Draft', 'Cancelled', 'Failed', 'Succeeded', 'CompletedWithFailures', 'Cancelling'].includes(campaign.phase)) {
    return {
      allowed: false,
      classification: 'safety_blocked',
      why: `Campaign is in "${campaign.phase}" phase; pause, resume, and cancel controls do not apply.`,
      missingPrerequisite: 'Active (Scheduled, Running, or Paused) campaign phase',
      nextStep: campaign.phase === 'Draft' ? 'Start the campaign after preflight and required approvals are complete.' : 'Review execution receipts and audit history, or create a new campaign.',
      adminApprovalRequired: false,
    }
  }
  if (campaign.phase === 'Paused' && isApprover) {
    return {
      allowed: true,
      classification: 'fully_functional',
      why: 'Approvers may resume a paused campaign after reviewing safety conditions.',
      missingPrerequisite: 'None',
      nextStep: 'Use Resume to continue the paused campaign.',
      adminApprovalRequired: false,
    }
  }
  if (!isOperator) {
    return {
      allowed: false,
      classification: 'authorization_required',
      why: `Signed-in role "${role}" cannot pause, resume, or cancel active campaigns.`,
      missingPrerequisite: 'Operator or administrator organization membership',
      nextStep: 'Ask an operator or administrator to manage campaign execution.',
      adminApprovalRequired: false,
    }
  }
  return {
    allowed: true,
    classification: 'fully_functional',
    why: 'Campaign lifecycle controls are available for this phase and role.',
    missingPrerequisite: 'None',
    nextStep: 'Use Pause, Resume, or Cancel as needed.',
    adminApprovalRequired: false,
  }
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
    {area: 'Read fleet inventory, readiness, dry-run plans, workloads, policies & audit', allowed: true, scope: 'Organization GET routes & POST /maintenance-plans/dry-run', notes: 'All authenticated organization members can inspect inventory, advisory readiness, dry-run wave plans, and audit history.'},
    {area: 'Create Sites, Fleets, Clusters', allowed: isOperator, scope: 'POST /sites, /fleets, /clusters', notes: 'Operators and administrators can register sites, fleets, and clusters.'},
    {area: 'Issue enrollment tokens & revoke agents', allowed: isOperator, scope: 'POST /clusters/{id}/enrollment-tokens, /revoke', notes: 'Operators and administrators can issue bounded single-use tokens and revoke agent identities.'},
    {area: 'Cancel unused enrollment tokens', allowed: isOperator, scope: 'POST /clusters/{id}/enrollment-tokens/cancel', notes: 'Operators and administrators can invalidate unused enrollment tokens without affecting active agents.'},
    {area: 'Abandon never-enrolled cluster registrations', allowed: isAdmin, scope: 'POST /clusters/{id}/abandon', notes: 'Permanently closes never-enrolled registrations and cancels unused tokens.'},
    {area: 'Retire a compromised cluster registration', allowed: isAdmin || isApprover, scope: 'POST /clusters/{id}/registration-retirements and independent approval', notes: 'Two distinct organization identities; preserves the historical registration and disables its agent and recovery authority.'},
    {area: 'Rotate recovery receipt operator public keys', allowed: isAdmin, scope: 'GET /clusters/{id}/registration-recovery-operator-keys, POST /registration-recovery-operator-key-rotations and independent approval', notes: 'Requires administrator role, replacement-key Proof of Possession, and independent approval; private keys never enter the dashboard.'},
    {area: 'Manage Organization / Fleet / Site / Zone concurrency', allowed: isAdmin, scope: 'PUT /concurrency-policy', notes: 'Optimistic revision check; cluster=1 and node=1 invariants cannot be relaxed.'},
    {area: 'Manage Organization RBAC memberships', allowed: isAdmin, scope: 'GET/PUT /memberships', notes: 'Last administrator protection prevents self-lockout.'},
    {area: 'Plan, create, start, pause & cancel campaigns and operations', allowed: isOperator, scope: 'POST/PUT /campaigns, /start, /pause, /cancel, /clusters/{id}/operations/{opId}/cancel', notes: 'Operators and administrators can plan, start, pause, and cancel campaigns or individual operations.'},
    {area: 'Approve, reject, revoke stages & resume paused campaigns', allowed: isApprover, scope: 'POST /campaigns/{id}/approve, /reject, /revoke, /resume', notes: 'Independent approver role enforced; campaign creators cannot self-approve disruptive stages.'},
    {area: 'Modify cluster MaintenancePolicy CRDs', allowed: false, scope: 'Cluster-local authority only', notes: 'Hub holds zero Kubernetes cluster-admin credentials; policies are read-only from the dashboard.'},
  ]
}
