import {nodeOperationalState} from './node-health.ts'
import type {Cluster, InventoryNode, Page, Target} from './types.ts'

export type PageCompletenessReason =
  | 'complete'
  | 'has_more'
  | 'total_exceeds_loaded'
  | 'reached_limit_without_total'
  | 'partial_offset_slice'
  | 'invalid_limit'
  | 'malformed_metadata'
  | 'contradictory_metadata'

export type PageCompleteness = {
  loaded: number
  limit: number
  offset: number
  total?: number
  hasMore?: boolean
  scope: 'collection' | 'filtered'
  malformed: boolean
  contradictory: boolean
  /** Whether no additional pages follow this response page within the queried scope. */
  pageComplete: boolean
  /** Whether this response establishes completeness of the entire unfiltered collection. */
  collectionComplete: boolean
  /** Whether this response establishes completeness of the queried filtered result set. */
  filteredComplete?: boolean
  /** Backward-compatible scope completeness (collectionComplete when unfiltered; filteredComplete when filtered). */
  complete: boolean
  potentiallyIncomplete: boolean
  reason: PageCompletenessReason
}

export type CollectionLoadState = 'loaded' | 'unavailable' | 'unauthorized' | 'malformed'

export function classifyLoadFailure(error: unknown): 'unauthorized' | 'unavailable' {
  if (
    error &&
    typeof error === 'object' &&
    'status' in error &&
    ((error as {status?: unknown}).status === 401 || (error as {status?: unknown}).status === 403)
  ) {
    return 'unauthorized'
  }
  return 'unavailable'
}

export function describeLoadFailure(state: Exclude<CollectionLoadState, 'loaded'>, subject: string): string {
  if (state === 'unauthorized') {
    return `You are not authorized to inspect ${subject} in this organization.`
  }
  if (state === 'malformed') {
    return `The Hub returned malformed ${subject} pagination data. Completeness and health remain unknown.`
  }
  return `${subject[0].toUpperCase()}${subject.slice(1)} could not be loaded from the Hub. Unavailable records are never treated as healthy or empty.`
}

function isNonNegativeSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}

export function assessPageCompleteness<T = unknown>(
  page: (Pick<Page<T>, 'items'> & Partial<Pick<Page<T>, 'limit' | 'offset' | 'total' | 'hasMore'>>) | unknown,
  requestedLimit: number,
  options?: {filtered?: boolean},
): PageCompleteness {
  const filtered = Boolean(options?.filtered)
  const scope: PageCompleteness['scope'] = filtered ? 'filtered' : 'collection'
  const safeRequestedLimit = isPositiveSafeInt(requestedLimit) ? requestedLimit : 0

  const failClosed = (
    reason: Exclude<PageCompletenessReason, 'complete'>,
    fields: {
      loaded: number
      limit: number
      offset: number
      total?: number
      hasMore?: boolean
      pageComplete?: boolean
    },
  ): PageCompleteness => ({
    loaded: fields.loaded,
    limit: fields.limit,
    offset: fields.offset,
    total: fields.total,
    hasMore: fields.hasMore,
    scope,
    malformed: reason === 'malformed_metadata',
    contradictory: reason === 'contradictory_metadata',
    pageComplete: fields.pageComplete ?? false,
    collectionComplete: false,
    ...(filtered ? {filteredComplete: false} : {}),
    complete: false,
    potentiallyIncomplete: true,
    reason,
  })

  if (!page || typeof page !== 'object' || Array.isArray(page)) {
    return failClosed('malformed_metadata', {loaded: 0, limit: safeRequestedLimit, offset: 0})
  }

  const record = page as Record<string, unknown>
  if (!Array.isArray(record.items)) {
    return failClosed('malformed_metadata', {loaded: 0, limit: safeRequestedLimit, offset: 0})
  }

  const loaded = record.items.length

  // Validate optional pagination fields strictly when present; distinguish absent from malformed.
  const hasExplicitOffset = record.offset !== undefined
  if (hasExplicitOffset && !isNonNegativeSafeInt(record.offset)) {
    return failClosed('malformed_metadata', {loaded, limit: safeRequestedLimit, offset: 0})
  }
  const offset = hasExplicitOffset ? (record.offset as number) : 0

  const hasExplicitLimit = record.limit !== undefined
  if (hasExplicitLimit && !isPositiveSafeInt(record.limit)) {
    return failClosed('malformed_metadata', {loaded, limit: 0, offset})
  }
  const effectiveLimit = hasExplicitLimit ? (record.limit as number) : safeRequestedLimit

  const hasExplicitTotal = record.total !== undefined
  if (hasExplicitTotal && !isNonNegativeSafeInt(record.total)) {
    return failClosed('malformed_metadata', {loaded, limit: effectiveLimit, offset})
  }
  const total = hasExplicitTotal ? (record.total as number) : undefined

  const hasExplicitHasMore = record.hasMore !== undefined
  if (hasExplicitHasMore && typeof record.hasMore !== 'boolean') {
    return failClosed('malformed_metadata', {loaded, limit: effectiveLimit, offset, total})
  }
  const hasMore = hasExplicitHasMore ? (record.hasMore as boolean) : undefined

  if (effectiveLimit <= 0) {
    return failClosed('invalid_limit', {loaded, limit: effectiveLimit, offset, total, hasMore})
  }

  // Contradictory metadata checks: returned counts and pagination fields must be internally consistent.
  if (loaded > effectiveLimit) {
    return failClosed('contradictory_metadata', {loaded, limit: effectiveLimit, offset, total, hasMore})
  }
  if (total !== undefined) {
    if (offset + loaded > total) {
      return failClosed('contradictory_metadata', {loaded, limit: effectiveLimit, offset, total, hasMore})
    }
    if (hasMore === false && offset + loaded < total) {
      return failClosed('contradictory_metadata', {loaded, limit: effectiveLimit, offset, total, hasMore})
    }
    if (hasMore === true && offset + loaded >= total) {
      return failClosed('contradictory_metadata', {loaded, limit: effectiveLimit, offset, total, hasMore})
    }
  }

  if (hasMore === true) {
    return failClosed('has_more', {loaded, limit: effectiveLimit, offset, total, hasMore, pageComplete: false})
  }

  if (total !== undefined) {
    const pageComplete = offset + loaded === total
    if (!pageComplete) {
      return failClosed('total_exceeds_loaded', {loaded, limit: effectiveLimit, offset, total, hasMore, pageComplete: false})
    }
    if (offset > 0) {
      // A final page with offset > 0 never establishes completeness of the entire collection.
      return failClosed('partial_offset_slice', {loaded, limit: effectiveLimit, offset, total, hasMore, pageComplete: true})
    }
    return {
      loaded,
      limit: effectiveLimit,
      offset,
      total,
      hasMore,
      scope,
      malformed: false,
      contradictory: false,
      pageComplete: true,
      collectionComplete: !filtered,
      ...(filtered ? {filteredComplete: true} : {}),
      complete: true,
      potentiallyIncomplete: false,
      reason: 'complete',
    }
  }

  if (offset > 0) {
    const pageComplete = hasMore === false || loaded < effectiveLimit
    return failClosed('partial_offset_slice', {loaded, limit: effectiveLimit, offset, total, hasMore, pageComplete})
  }

  if (hasMore === false) {
    return {
      loaded,
      limit: effectiveLimit,
      offset,
      total,
      hasMore,
      scope,
      malformed: false,
      contradictory: false,
      pageComplete: true,
      collectionComplete: !filtered,
      ...(filtered ? {filteredComplete: true} : {}),
      complete: true,
      potentiallyIncomplete: false,
      reason: 'complete',
    }
  }

  // Older Hub responses omit total and hasMore: reaching the requested limit
  // cannot establish whether record N+1 exists, so fail closed as potentially incomplete.
  if (loaded >= effectiveLimit) {
    return failClosed('reached_limit_without_total', {loaded, limit: effectiveLimit, offset, total, hasMore, pageComplete: false})
  }

  return {
    loaded,
    limit: effectiveLimit,
    offset,
    total,
    hasMore,
    scope,
    malformed: false,
    contradictory: false,
    pageComplete: true,
    collectionComplete: !filtered,
    ...(filtered ? {filteredComplete: true} : {}),
    complete: true,
    potentiallyIncomplete: false,
    reason: 'complete',
  }
}

export type PageNavigationAssessment = {
  completeness: PageCompleteness
  hasPrevious: boolean
  hasNext: boolean
  nextUncertain: boolean
  finalPageVerified: boolean
  malformedOrContradictory: boolean
}

export function assessPageNavigation<T = unknown>(
  page: (Pick<Page<T>, 'items'> & Partial<Pick<Page<T>, 'limit' | 'offset' | 'total' | 'hasMore'>>) | unknown,
  requestedLimit: number,
  requestedOffset: number,
  options?: {filtered?: boolean},
): PageNavigationAssessment {
  const safeOffset = isNonNegativeSafeInt(requestedOffset) ? requestedOffset : 0
  let completeness = assessPageCompleteness(page, requestedLimit, options)

  // If the Hub explicitly returned an offset that contradicts the requested offset, fail closed.
  if (
    !completeness.malformed &&
    !completeness.contradictory &&
    page &&
    typeof page === 'object' &&
    'offset' in page &&
    (page as Record<string, unknown>).offset !== undefined &&
    completeness.offset !== safeOffset
  ) {
    completeness = {
      ...completeness,
      contradictory: true,
      pageComplete: false,
      collectionComplete: false,
      ...(completeness.scope === 'filtered' ? {filteredComplete: false} : {}),
      complete: false,
      potentiallyIncomplete: true,
      reason: 'contradictory_metadata',
    }
  }

  const malformedOrContradictory = completeness.malformed || completeness.contradictory || completeness.reason === 'invalid_limit'
  if (malformedOrContradictory) {
    return {
      completeness,
      hasPrevious: safeOffset > 0,
      hasNext: false,
      nextUncertain: true,
      finalPageVerified: false,
      malformedOrContradictory: true,
    }
  }

  if (completeness.hasMore === false) {
    return {
      completeness,
      hasPrevious: safeOffset > 0,
      hasNext: false,
      nextUncertain: false,
      finalPageVerified: true,
      malformedOrContradictory: false,
    }
  }

  if (completeness.hasMore === true) {
    return {
      completeness,
      hasPrevious: safeOffset > 0,
      hasNext: true,
      nextUncertain: false,
      finalPageVerified: false,
      malformedOrContradictory: false,
    }
  }

  if (completeness.total !== undefined) {
    const hasNext = completeness.offset + completeness.loaded < completeness.total
    return {
      completeness,
      hasPrevious: safeOffset > 0,
      hasNext,
      nextUncertain: false,
      finalPageVerified: !hasNext,
      malformedOrContradictory: false,
    }
  }

  // Older Hub without total/hasMore: exact pageSize exposes Next with uncertainty; < pageSize is verified final page.
  const reachedPageSize = completeness.loaded >= completeness.limit
  return {
    completeness,
    hasPrevious: safeOffset > 0,
    hasNext: reachedPageSize,
    nextUncertain: reachedPageSize,
    finalPageVerified: !reachedPageSize,
    malformedOrContradictory: false,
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

  const reportedNodeCount = isNonNegativeSafeInt(cluster.compatibility?.nodeCount)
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
  | {kind: 'malformed_response'; completeness: PageCompleteness}

export function resolveClusterLookup<T extends {id: string}>(
  clustersPage: Pick<Page<T>, 'items'> & Partial<Pick<Page<T>, 'limit' | 'offset' | 'total' | 'hasMore'>>,
  requestedId: string,
  requestedLimit: number,
): ClusterLookupResult<T>
export function resolveClusterLookup<T extends {id: string}>(
  clustersPage: unknown,
  requestedId: string,
  requestedLimit: number,
): ClusterLookupResult<T>
export function resolveClusterLookup<T extends {id: string}>(
  clustersPage: unknown,
  requestedId: string,
  requestedLimit: number,
): ClusterLookupResult<T> {
  const completeness = assessPageCompleteness<T>(clustersPage, requestedLimit)
  if (completeness.malformed || completeness.contradictory) {
    return {kind: 'malformed_response', completeness}
  }
  const items = (clustersPage as Pick<Page<T>, 'items'>).items
  const cluster = items.find(item => item.id === requestedId)
  if (cluster) return {kind: 'found', cluster, completeness}
  if (completeness.potentiallyIncomplete) {
    return {kind: 'incomplete_lookup', completeness}
  }
  return {kind: 'not_found', completeness}
}

export type PlannerCompletenessState = {
  incompleteClusterIds: string[]
  erroredClusterIds: string[]
  incompleteOnlyClusterIds: string[]
  malformedClusterIds: string[]
  loadingClusterIds: string[]
  hasIncompleteInventory: boolean
  hasInventoryErrors: boolean
  hasIncompleteOnlyInventory: boolean
  canSelectAllEligible: boolean
  selectAllBlockedReason: string | null
}

export function assessPlannerClusterInventory(
  selectedClusterIds: string[],
  completenessByCluster: Record<string, PageCompleteness | undefined>,
  inventoryErrors: Record<string, boolean | undefined>,
): PlannerCompletenessState {
  const erroredClusterIds: string[] = []
  const incompleteOnlyClusterIds: string[] = []
  const malformedClusterIds: string[] = []
  const loadingClusterIds: string[] = []
  const incompleteClusterIds: string[] = []

  for (const id of selectedClusterIds) {
    const completeness = completenessByCluster[id]
    const errored = Boolean(inventoryErrors[id])
    if (errored) {
      erroredClusterIds.push(id)
      incompleteClusterIds.push(id)
      if (completeness?.malformed || completeness?.contradictory) {
        malformedClusterIds.push(id)
      }
      continue
    }
    if (!completeness) {
      loadingClusterIds.push(id)
      incompleteClusterIds.push(id)
      continue
    }
    if (completeness.malformed || completeness.contradictory) {
      malformedClusterIds.push(id)
      incompleteOnlyClusterIds.push(id)
      incompleteClusterIds.push(id)
      continue
    }
    if (completeness.potentiallyIncomplete) {
      incompleteOnlyClusterIds.push(id)
      incompleteClusterIds.push(id)
    }
  }

  if (incompleteClusterIds.length === 0) {
    return {
      incompleteClusterIds: [],
      erroredClusterIds: [],
      incompleteOnlyClusterIds: [],
      malformedClusterIds: [],
      loadingClusterIds: [],
      hasIncompleteInventory: false,
      hasInventoryErrors: false,
      hasIncompleteOnlyInventory: false,
      canSelectAllEligible: true,
      selectAllBlockedReason: null,
    }
  }

  return {
    incompleteClusterIds,
    erroredClusterIds,
    incompleteOnlyClusterIds,
    malformedClusterIds,
    loadingClusterIds,
    hasIncompleteInventory: true,
    hasInventoryErrors: erroredClusterIds.length > 0,
    hasIncompleteOnlyInventory: incompleteOnlyClusterIds.length > 0,
    canSelectAllEligible: false,
    selectAllBlockedReason:
      'Stored node inventory for one or more selected clusters is incomplete, malformed, or unavailable. Bulk "Select all eligible" is blocked so partial inventory is not treated as the full worker set. Select specific loaded worker nodes individually or use an advanced label selector; Hub preview and local Operator preflight remain authoritative.',
  }
}

export type CampaignStageProgressSummary = {
  loadedCount: number
  terminalCount: number
  succeededCount: number
  failedCount: number
  cancelledCount: number
  activeCount: number
  blockedOrRecoveryCount: number
  pendingCount: number
  stageComplete: boolean
  completenessUnknown: boolean
  metaLabel: string
}

export function summarizeCampaignStageProgress(
  loadedTargets: ReadonlyArray<Pick<Target, 'state' | 'snapshot'>>,
  stageIndex: number,
  targetsComplete: boolean,
): CampaignStageProgressSummary {
  const group = loadedTargets.filter(target => target.snapshot.stage === stageIndex)
  const loadedCount = group.length
  const succeededCount = group.filter(target => target.state === 'Succeeded').length
  const failedCount = group.filter(target => target.state === 'Failed').length
  const cancelledCount = group.filter(target => target.state === 'Cancelled').length
  const terminalCount = succeededCount + failedCount + cancelledCount
  const activeCount = group.filter(target => target.state === 'Active').length
  const blockedOrRecoveryCount = group.filter(target => target.state === 'Blocked' || target.state === 'RecoveryRequired').length
  const pendingCount = loadedCount - terminalCount - activeCount - blockedOrRecoveryCount

  if (!targetsComplete) {
    const metaLabel =
      loadedCount > 0
        ? `${terminalCount}/${loadedCount} loaded terminal · ${activeCount} active · remainder unknown (partial)`
        : '0 in loaded slice · remainder unknown (partial)'
    return {
      loadedCount,
      terminalCount,
      succeededCount,
      failedCount,
      cancelledCount,
      activeCount,
      blockedOrRecoveryCount,
      pendingCount,
      stageComplete: false,
      completenessUnknown: true,
      metaLabel,
    }
  }

  const stageComplete = loadedCount > 0 && terminalCount === loadedCount && activeCount === 0 && blockedOrRecoveryCount === 0
  return {
    loadedCount,
    terminalCount,
    succeededCount,
    failedCount,
    cancelledCount,
    activeCount,
    blockedOrRecoveryCount,
    pendingCount,
    stageComplete,
    completenessUnknown: false,
    metaLabel: `${terminalCount}/${loadedCount} terminal · ${activeCount} active${blockedOrRecoveryCount > 0 ? ` · ${blockedOrRecoveryCount} blocked/recovery` : ''}`,
  }
}

const VALID_NODE_SERVER_HEALTH = new Set(['healthy', 'degraded', 'unhealthy', 'unknown'])

export function buildNodesFilterHref(params: {
  clusterId?: string
  health?: string
  search?: string
  offset?: number
}): string {
  const query = new URLSearchParams()
  if (params.clusterId) query.set('clusterId', params.clusterId)
  if (params.health && VALID_NODE_SERVER_HEALTH.has(params.health)) query.set('health', params.health)
  const trimmedSearch = (params.search ?? '').trim().slice(0, 128)
  if (trimmedSearch) query.set('search', trimmedSearch)
  if (typeof params.offset === 'number' && Number.isSafeInteger(params.offset) && params.offset > 0) {
    query.set('offset', String(params.offset))
  }
  const qs = query.toString()
  return qs ? `/nodes?${qs}` : '/nodes'
}
