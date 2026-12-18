import type { Cluster } from './types'

export type ClusterRecoveryCategory =
  | 'ExpiredIdentity'
  | 'RevokedIdentity'
  | 'Recovering'
  | 'ExpiringSoon'
  | 'Disconnected'
  | 'NotEnrolled'
  | 'Healthy'

export interface GuidedRecoveryStep {
  actor: 'administrator' | 'independent-approver' | 'operator'
  title: string
  detail: string
}

export interface ClusterRecoveryGuidance {
  clusterId: string
  clusterName: string
  organizationId: string
  category: ClusterRecoveryCategory
  severity: 'critical' | 'warning' | 'info'
  requiresIndependentApprover: boolean
  prohibitReEnrollment: boolean
  summary: string
  identityStatus: string
  expiresAt: string | null
  hoursUntilExpiry: number | null
  steps: GuidedRecoveryStep[]
  safeCliTemplate: string | null
}

export interface FleetRecoverySummary {
  totalClusters: number
  expiredCount: number
  revokedCount: number
  recoveringCount: number
  expiringSoonCount: number
  disconnectedCount: number
  notEnrolledCount: number
  healthyCount: number
  attentionClusters: ClusterRecoveryGuidance[]
}

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
const EXPIRING_SOON_MS = 7 * 24 * 60 * 60 * 1000

export function isSafeIdentifier(value: string): boolean {
  return SAFE_ID_RE.test(value)
}

export function buildSafeRecoveryCliTemplate(
  organizationId: string,
  clusterId: string,
  mode: 'rotate-and-recover' | 'verify',
): string | null {
  if (!isSafeIdentifier(organizationId) || !isSafeIdentifier(clusterId)) {
    return null
  }
  if (mode === 'verify') {
    return [
      './scripts/kordex-recover-cluster verify-live \\',
      '  --kubeconfig <spoke.kubeconfig> \\',
      `  --cluster-id ${clusterId}`,
    ].join('\n')
  }
  return [
    '# 1. Administrator — initiate gen-2 recovery key rotation:',
    './scripts/kordex-recover-cluster initiate-rotation \\',
    '  --api-url https://<hub-api-host>:32444 \\',
    '  --ca-cert <hub-ca.crt> \\',
    `  --org-id ${organizationId} \\`,
    `  --cluster-id ${clusterId} \\`,
    '  --request-file <rotation-request.json> \\',
    '  --request-id <request-id> \\',
    '  --token-file <admin-token-0600>',
    '',
    '# 2. Independent human approver — approve rotation (distinct identity):',
    './scripts/kordex-recover-cluster approve-rotation \\',
    '  --api-url https://<hub-api-host>:32444 \\',
    '  --ca-cert <hub-ca.crt> \\',
    `  --org-id ${organizationId} \\`,
    `  --cluster-id ${clusterId} \\`,
    '  --rotation-id <rotation-id> \\',
    '  --token-file <approver-token-0600>',
    '',
    '# 3. Administrator -> Independent approver — initiate-recovery / approve-recovery, then verify-live:',
    './scripts/kordex-recover-cluster verify-live \\',
    '  --kubeconfig <spoke.kubeconfig> \\',
    `  --cluster-id ${clusterId}`,
  ].join('\n')
}

export function assessClusterRecovery(
  cluster: Cluster,
  nowMs: number = Date.now(),
): ClusterRecoveryGuidance {
  const identityStatus = cluster.agentIdentityStatus ?? 'Unknown'
  const lifecycle = cluster.registrationLifecycleState ?? 'Active'
  const expiresAt = cluster.agentIdentityExpiresAt ?? null
  const expiresMs = expiresAt ? Date.parse(expiresAt) : Number.NaN
  const hoursUntilExpiry = Number.isFinite(expiresMs)
    ? Math.round((expiresMs - nowMs) / (60 * 60 * 1000))
    : null

  if (lifecycle === 'Retired' || lifecycle === 'Abandoned') {
    return {
      clusterId: cluster.id,
      clusterName: cluster.name,
      organizationId: cluster.organizationId,
      category: 'NotEnrolled',
      severity: 'info',
      requiresIndependentApprover: false,
      prohibitReEnrollment: false,
      summary: `Cluster registration is ${lifecycle.toLowerCase()}.`,
      identityStatus,
      expiresAt,
      hoursUntilExpiry,
      steps: [],
      safeCliTemplate: null,
    }
  }

  if (identityStatus === 'NotEnrolled' || lifecycle === 'NeverEnrolled') {
    return {
      clusterId: cluster.id,
      clusterName: cluster.name,
      organizationId: cluster.organizationId,
      category: 'NotEnrolled',
      severity: 'info',
      requiresIndependentApprover: false,
      prohibitReEnrollment: false,
      summary: 'Cluster has not completed initial Agent enrollment.',
      identityStatus,
      expiresAt,
      hoursUntilExpiry,
      steps: [
        {
          actor: 'administrator',
          title: 'Connect the cluster in Observer mode',
          detail: 'Run ./scripts/kordex-quickstart connect or follow Connect cluster to deploy the read-only Agent.',
        },
      ],
      safeCliTemplate: null,
    }
  }

  if (identityStatus === 'Expired' || (Number.isFinite(expiresMs) && expiresMs <= nowMs && identityStatus !== 'Revoked')) {
    return {
      clusterId: cluster.id,
      clusterName: cluster.name,
      organizationId: cluster.organizationId,
      category: 'ExpiredIdentity',
      severity: 'critical',
      requiresIndependentApprover: true,
      prohibitReEnrollment: true,
      summary: 'Agent identity has expired. Authorized two-person registration recovery is required; do not delete and re-enroll.',
      identityStatus: 'Expired',
      expiresAt,
      hoursUntilExpiry,
      steps: [
        {
          actor: 'administrator',
          title: 'Generate a fresh 0600 Ed25519 recovery keypair',
          detail: 'Never reuse previously exposed or compromised recovery keys. Preserve existing cluster identity, Lease continuity, and audit history.',
        },
        {
          actor: 'independent-approver',
          title: 'Approve recovery key rotation and registration recovery',
          detail: 'A genuinely distinct human approver must approve the request; self-approval is rejected by the Hub.',
        },
        {
          actor: 'administrator',
          title: 'Re-enable relay mapping and verify Agent reconnection',
          detail: 'Confirm the expired key is rejected, a fresh Agent identity is issued, Lease continuity holds, and signed inventory resumes.',
        },
      ],
      safeCliTemplate: buildSafeRecoveryCliTemplate(cluster.organizationId, cluster.id, 'rotate-and-recover'),
    }
  }

  if (identityStatus === 'Revoked' || lifecycle === 'Revoked') {
    return {
      clusterId: cluster.id,
      clusterName: cluster.name,
      organizationId: cluster.organizationId,
      category: 'RevokedIdentity',
      severity: 'critical',
      requiresIndependentApprover: true,
      prohibitReEnrollment: true,
      summary: 'Agent identity is revoked. Two-person recovery key rotation and authorized registration recovery are required.',
      identityStatus: 'Revoked',
      expiresAt,
      hoursUntilExpiry,
      steps: [
        {
          actor: 'administrator',
          title: 'Confirm containment and rotate recovery key',
          detail: 'Verify the revocation cause is resolved and generate a fresh 0600 recovery keypair.',
        },
        {
          actor: 'independent-approver',
          title: 'Independently approve recovery authorization',
          detail: 'A second human approver must authorize issuing a replacement Agent identity for this cluster UID.',
        },
        {
          actor: 'operator',
          title: 'Verify fresh signed inventory and fencing continuity',
          detail: 'Confirm the spoke Agent reconnects with the new identity and previous revoked credentials remain rejected.',
        },
      ],
      safeCliTemplate: buildSafeRecoveryCliTemplate(cluster.organizationId, cluster.id, 'rotate-and-recover'),
    }
  }

  if (lifecycle === 'Recovering') {
    return {
      clusterId: cluster.id,
      clusterName: cluster.name,
      organizationId: cluster.organizationId,
      category: 'Recovering',
      severity: 'warning',
      requiresIndependentApprover: true,
      prohibitReEnrollment: true,
      summary: 'Registration recovery is in progress. Complete independent approval and verify fresh signed inventory.',
      identityStatus,
      expiresAt,
      hoursUntilExpiry,
      steps: [
        {
          actor: 'independent-approver',
          title: 'Complete pending recovery approval if outstanding',
          detail: 'Verify the target cluster UID and recovery request before approving.',
        },
        {
          actor: 'operator',
          title: 'Verify spoke Agent reconnection',
          detail: 'Confirm the Agent pod restarts with fresh credentials and reports current inventory.',
        },
      ],
      safeCliTemplate: buildSafeRecoveryCliTemplate(cluster.organizationId, cluster.id, 'verify'),
    }
  }

  if (!cluster.connected) {
    return {
      clusterId: cluster.id,
      clusterName: cluster.name,
      organizationId: cluster.organizationId,
      category: 'Disconnected',
      severity: 'warning',
      requiresIndependentApprover: false,
      prohibitReEnrollment: true,
      summary: 'Cluster is disconnected from the Hub while its Agent identity has not expired. Check relay, network, and Agent pod health before rotating credentials.',
      identityStatus,
      expiresAt,
      hoursUntilExpiry,
      steps: [
        {
          actor: 'operator',
          title: 'Check spoke Agent pod and Lease health',
          detail: 'Inspect the kordex-agent deployment, relay endpoint DNS/TLS trust, and local Kubernetes API availability.',
        },
        {
          actor: 'administrator',
          title: 'Check Hub relay mapping status',
          detail: 'Verify the cluster relay mapping is enabled and has not been intentionally contained.',
        },
      ],
      safeCliTemplate: buildSafeRecoveryCliTemplate(cluster.organizationId, cluster.id, 'verify'),
    }
  }

  if (identityStatus === 'Valid' && Number.isFinite(expiresMs) && expiresMs - nowMs <= EXPIRING_SOON_MS) {
    return {
      clusterId: cluster.id,
      clusterName: cluster.name,
      organizationId: cluster.organizationId,
      category: 'ExpiringSoon',
      severity: 'warning',
      requiresIndependentApprover: false,
      prohibitReEnrollment: true,
      summary: `Agent identity expires within 7 days (${Math.max(1, hoursUntilExpiry ?? 1)}h remaining). Verify proactive renewal completes before expiry.`,
      identityStatus,
      expiresAt,
      hoursUntilExpiry,
      steps: [
        {
          actor: 'operator',
          title: 'Monitor proactive Agent identity renewal',
          detail: 'Confirm the Agent renews its client certificate automatically before expiration; if renewal fails, inspect Agent logs and relay trust.',
        },
      ],
      safeCliTemplate: buildSafeRecoveryCliTemplate(cluster.organizationId, cluster.id, 'verify'),
    }
  }

  return {
    clusterId: cluster.id,
    clusterName: cluster.name,
    organizationId: cluster.organizationId,
    category: 'Healthy',
    severity: 'info',
    requiresIndependentApprover: false,
    prohibitReEnrollment: false,
    summary: 'Cluster is connected with a valid Agent identity.',
    identityStatus,
    expiresAt,
    hoursUntilExpiry,
    steps: [],
    safeCliTemplate: null,
  }
}

const CATEGORY_ORDER: Record<ClusterRecoveryCategory, number> = {
  ExpiredIdentity: 0,
  RevokedIdentity: 1,
  Recovering: 2,
  Disconnected: 3,
  ExpiringSoon: 4,
  NotEnrolled: 5,
  Healthy: 6,
}

export function summarizeFleetRecovery(
  clusters: ReadonlyArray<Cluster>,
  nowMs: number = Date.now(),
): FleetRecoverySummary {
  const assessed = clusters.map(cluster => assessClusterRecovery(cluster, nowMs))
  const attentionClusters = assessed
    .filter(item => item.category !== 'Healthy' && item.category !== 'NotEnrolled')
    .sort((a, b) => CATEGORY_ORDER[a.category] - CATEGORY_ORDER[b.category] || a.clusterName.localeCompare(b.clusterName))

  return {
    totalClusters: clusters.length,
    expiredCount: assessed.filter(item => item.category === 'ExpiredIdentity').length,
    revokedCount: assessed.filter(item => item.category === 'RevokedIdentity').length,
    recoveringCount: assessed.filter(item => item.category === 'Recovering').length,
    expiringSoonCount: assessed.filter(item => item.category === 'ExpiringSoon').length,
    disconnectedCount: assessed.filter(item => item.category === 'Disconnected').length,
    notEnrolledCount: assessed.filter(item => item.category === 'NotEnrolled').length,
    healthyCount: assessed.filter(item => item.category === 'Healthy').length,
    attentionClusters,
  }
}
