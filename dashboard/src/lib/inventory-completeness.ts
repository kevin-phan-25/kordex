import {nodeOperationalState} from './node-health.ts'
import type {Cluster, InventoryNode, Page} from './types.ts'

export type PageCompletenessReason =
  | 'complete'
  | 'has_more'
  | 'total_exceeds_loaded'
  | 'reached_limit_without_total'
  | 'partial_offset_slice'
  | 'invalid_limit'

export type PageCompleteness = {
  loaded: number
  limit: number
  offset: number
  total?: number
  hasMore?: boolean
  complete: boolean
  potentiallyIncomplete: boolean
  reason: PageCompletenessReason
}

export function assessPageCompleteness<T>(
  page: Pick<Page<T>, 'items'> & Partial<Pick<Page<T>, 'limit' | 'offset' | 'total' | 'hasMore'>>,
  requestedLimit: number,
): PageCompleteness {
  const loaded = Array.isArray(page.items) ? page.items.length : 0
  const offset = typeof page.offset === 'number' && Number.isInteger(page.offset) && page.offset >= 0 ? page.offset : 0
  const effectiveLimit =
    typeof page.limit === 'number' && Number.isInteger(page.limit) && page.limit > 0
      ? page.limit
      : Number.isInteger(requestedLimit) && requestedLimit > 0
        ? requestedLimit
        : 0
  const total =
    typeof page.total === 'number' && Number.isInteger(page.total) && page.total >= 0 ? page.total : undefined
  const hasMore = typeof page.hasMore === 'boolean' ? page.hasMore : undefined

  if (effectiveLimit <= 0) {
    return {
      loaded,
      limit: effectiveLimit,
      offset,
      total,
      hasMore,
      complete: false,
      potentiallyIncomplete: true,
      reason: 'invalid_limit',
    }
  }

  if (hasMore === true) {
    return {
      loaded,
      limit: effectiveLimit,
      offset,
      total,
      hasMore,
      complete: false,
      potentiallyIncomplete: true,
      reason: 'has_more',
    }
  }

  if (total !== undefined) {
    const complete = offset === 0 && loaded >= total
    return {
      loaded,
      limit: effectiveLimit,
      offset,
      total,
      hasMore,
      complete,
      potentiallyIncomplete: !complete,
      reason: complete ? 'complete' : offset > 0 ? 'partial_offset_slice' : 'total_exceeds_loaded',
    }
  }

  if (offset > 0) {
    return {
      loaded,
      limit: effectiveLimit,
      offset,
      total,
      hasMore,
      complete: false,
      potentiallyIncomplete: true,
      reason: 'partial_offset_slice',
    }
  }

  if (hasMore === false) {
    return {
      loaded,
      limit: effectiveLimit,
      offset,
      total,
      hasMore,
      complete: true,
      potentiallyIncomplete: false,
      reason: 'complete',
    }
  }

  // Older Hub responses omit total and hasMore: reaching the requested limit
  // cannot establish whether record N+1 exists, so fail closed as potentially incomplete.
  if (loaded >= effectiveLimit) {
    return {
      loaded,
      limit: effectiveLimit,
      offset,
      total,
      hasMore,
      complete: false,
      potentiallyIncomplete: true,
      reason: 'reached_limit_without_total',
    }
  }

  return {
    loaded,
    limit: effectiveLimit,
    offset,
    total,
    hasMore,
    complete: true,
    potentiallyIncomplete: false,
    reason: 'complete',
  }
}

export type ClusterNodeReadinessSummary = {
  status: 'Healthy' | 'Degraded' | 'Unknown' | 'Partial'
  knownPresent: number
  knownReady: number
  knownIssues: number
  knownNotReady: number
  knownDegraded: number
  knownStale: number
  knownAbsent: number
  expectedTotal?: number
  unobservedCount?: number
  evidenceComplete: boolean
  canClaimAllReady: boolean
  label: string
  detail: string
}

export function summarizeClusterNodeReadiness(
  cluster: Pick<Cluster, 'connected' | 'compatibility'>,
  loadedClusterNodes: InventoryNode[],
  nodesFeedComplete: boolean,
): ClusterNodeReadinessSummary {
  let knownPresent = 0
  let knownReady = 0
  let knownIssues = 0
  let knownNotReady = 0
  let knownDegraded = 0
  let knownStale = 0
  let knownAbsent = 0

  for (const item of loadedClusterNodes) {
    if (!item.present) {
      knownAbsent += 1
      continue
    }
    knownPresent += 1
    const state = nodeOperationalState(item)
    if (state === 'Ready') {
      knownReady += 1
    } else {
      knownIssues += 1
      if (state === 'Unhealthy') knownNotReady += 1
      else if (state === 'Degraded') knownDegraded += 1
      else knownStale += 1
    }
  }

  const reportedNodeCount =
    typeof cluster.compatibility?.nodeCount === 'number' && cluster.compatibility.nodeCount >= 0
      ? cluster.compatibility.nodeCount
      : undefined
  const unobservedCount =
    reportedNodeCount !== undefined && reportedNodeCount > knownPresent
      ? reportedNodeCount - knownPresent
      : undefined
  const evidenceComplete = nodesFeedComplete && unobservedCount === undefined

  if (!cluster.connected) {
    const reported = reportedNodeCount ?? (knownPresent > 0 ? knownPresent : undefined)
    return {
      status: 'Unknown',
      knownPresent,
      knownReady: 0,
      knownIssues,
      knownNotReady,
      knownDegraded,
      knownStale: knownPresent,
      knownAbsent,
      expectedTotal: reportedNodeCount,
      unobservedCount,
      evidenceComplete: false,
      canClaimAllReady: false,
      label: 'Unknown',
      detail: reported !== undefined ? `${reported} last reported (stale)` : 'Disconnected',
    }
  }

  if (!evidenceComplete) {
    const status: ClusterNodeReadinessSummary['status'] = knownIssues > 0 ? 'Degraded' : 'Partial'
    if (knownPresent === 0) {
      return {
        status: 'Unknown',
        knownPresent,
        knownReady,
        knownIssues,
        knownNotReady,
        knownDegraded,
        knownStale,
        knownAbsent,
        expectedTotal: reportedNodeCount,
        unobservedCount,
        evidenceComplete: false,
        canClaimAllReady: false,
        label: unobservedCount !== undefined ? `0 observed (${unobservedCount} unobserved)` : 'Unknown (partial)',
        detail: 'Node inventory is incomplete; cluster readiness cannot be confirmed as healthy.',
      }
    }
    const label =
      unobservedCount !== undefined
        ? `${knownReady} known Ready (${unobservedCount} unobserved)`
        : `${knownReady} known Ready (incomplete)`
    const detail =
      knownIssues > 0
        ? `${knownIssues} known needing attention; unobserved nodes may also be NotReady or stale`
        : 'Partial node inventory — unobserved nodes may be NotReady or stale'
    return {
      status,
      knownPresent,
      knownReady,
      knownIssues,
      knownNotReady,
      knownDegraded,
      knownStale,
      knownAbsent,
      expectedTotal: reportedNodeCount,
      unobservedCount,
      evidenceComplete: false,
      canClaimAllReady: false,
      label,
      detail,
    }
  }

  if (knownPresent === 0) {
    return {
      status: 'Unknown',
      knownPresent,
      knownReady,
      knownIssues,
      knownNotReady,
      knownDegraded,
      knownStale,
      knownAbsent,
      expectedTotal: reportedNodeCount,
      unobservedCount: undefined,
      evidenceComplete: true,
      canClaimAllReady: false,
      label: '0 / 0',
      detail: 'No nodes reported',
    }
  }

  if (knownIssues > 0) {
    return {
      status: 'Degraded',
      knownPresent,
      knownReady,
      knownIssues,
      knownNotReady,
      knownDegraded,
      knownStale,
      knownAbsent,
      expectedTotal: reportedNodeCount,
      unobservedCount: undefined,
      evidenceComplete: true,
      canClaimAllReady: false,
      label: `${knownReady} / ${knownPresent}`,
      detail: `${knownIssues} needing attention`,
    }
  }

  return {
    status: 'Healthy',
    knownPresent,
    knownReady,
    knownIssues,
    knownNotReady,
    knownDegraded,
    knownStale,
    knownAbsent,
    expectedTotal: reportedNodeCount,
    unobservedCount: undefined,
    evidenceComplete: true,
    canClaimAllReady: true,
    label: `${knownReady} / ${knownPresent}`,
    detail: 'Ready',
  }
}

export type ClusterLookupResult<T extends {id: string}> =
  | {kind: 'found'; cluster: T; completeness: PageCompleteness}
  | {kind: 'not_found'; completeness: PageCompleteness}
  | {kind: 'incomplete_lookup'; completeness: PageCompleteness}

export function resolveClusterLookup<T extends {id: string}>(
  clustersPage: Pick<Page<T>, 'items'> & Partial<Pick<Page<T>, 'limit' | 'offset' | 'total' | 'hasMore'>>,
  requestedId: string,
  requestedLimit: number,
): ClusterLookupResult<T> {
  const completeness = assessPageCompleteness(clustersPage, requestedLimit)
  const cluster = clustersPage.items.find(item => item.id === requestedId)
  if (cluster) return {kind: 'found', cluster, completeness}
  if (completeness.potentiallyIncomplete) {
    return {kind: 'incomplete_lookup', completeness}
  }
  return {kind: 'not_found', completeness}
}

export type PlannerCompletenessState = {
  incompleteClusterIds: string[]
  hasIncompleteInventory: boolean
  canSelectAllEligible: boolean
  selectAllBlockedReason: string | null
}

export function assessPlannerClusterInventory(
  selectedClusterIds: string[],
  completenessByCluster: Record<string, PageCompleteness | undefined>,
  inventoryErrors: Record<string, boolean | undefined>,
): PlannerCompletenessState {
  const incompleteClusterIds = selectedClusterIds.filter(id => {
    if (inventoryErrors[id]) return true
    const completeness = completenessByCluster[id]
    if (!completeness) return true
    return completeness.potentiallyIncomplete
  })

  if (incompleteClusterIds.length === 0) {
    return {
      incompleteClusterIds: [],
      hasIncompleteInventory: false,
      canSelectAllEligible: true,
      selectAllBlockedReason: null,
    }
  }

  return {
    incompleteClusterIds,
    hasIncompleteInventory: true,
    canSelectAllEligible: false,
    selectAllBlockedReason:
      'Stored node inventory for one or more selected clusters may be incomplete (response limit reached without completeness confirmation). Bulk "Select all eligible" is blocked so partial inventory is not treated as the full worker set. Select specific loaded worker nodes individually or use an advanced label selector; Hub preview and local Operator preflight remain authoritative.',
  }
}
