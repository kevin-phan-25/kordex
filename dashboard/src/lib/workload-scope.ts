import type { Cluster, FleetPodObservation, FleetWorkloadSummary, Summary } from './types'

export type WorkloadIssueScope = 'Active' | 'All' | 'Historical'

export interface WorkloadScopePresentation {
  allObservationsStaleOrDisconnected: boolean
  isHistoricalScope: boolean
  observedMetricSubtitle: string
  sectionTitle: string
  sectionDescription: string
  matchingBadgeLabel: string
}

export interface OverviewCoveragePresentation {
  connectedClusters: number
  totalClusters: number
  expiredIdentityClusters: number
  fleetCoverageUnavailable: boolean
  latestAgentReportAt: string | null
  freshIssuePods: FleetPodObservation[]
  staleIssuePods: FleetPodObservation[]
  fleetHealthDescription: string
  campaignsEmptyHeading: string
  campaignsEmptyDetail: string
  workloadSectionTitle: string
  workloadSectionDescription: string
}

export function isFreshActivePodObservation(pod: Pick<FleetPodObservation, 'connected' | 'fresh' | 'complete' | 'state'>): boolean {
  return Boolean(pod.connected && pod.fresh && pod.complete && pod.state === 'Observed')
}

export function currentActiveWorkloadIssues(
  pod: Pick<FleetPodObservation, 'connected' | 'fresh' | 'complete' | 'state' | 'issues'>,
): FleetPodObservation['issues'] {
  if (!isFreshActivePodObservation(pod)) return []
  return pod.issues.filter(issue => issue.state === 'Active')
}

export function hasCompleteCurrentWorkloadCoverage(summary: FleetWorkloadSummary | undefined): boolean {
  return Boolean(summary && summary.staleClusters === 0 && summary.incompleteClusters === 0)
}

export function latestAgentReportTimestamp(
  clusters: ReadonlyArray<Pick<Cluster, 'observedAt' | 'lastHeartbeatAt'>>,
): string | null {
  let latestMs = Number.NEGATIVE_INFINITY
  let latestIso: string | null = null
  for (const cluster of clusters) {
    for (const candidate of [cluster.lastHeartbeatAt, cluster.observedAt]) {
      if (!candidate) continue
      const ms = Date.parse(candidate)
      if (Number.isFinite(ms) && ms > latestMs) {
        latestMs = ms
        latestIso = candidate
      }
    }
  }
  return latestIso
}

export function summarizeOverviewFleetCoverage(input: {
  summary: Summary | null
  clusters: ReadonlyArray<Pick<Cluster, 'connected' | 'agentIdentityStatus' | 'observedAt' | 'lastHeartbeatAt'>>
  workloadSummary?: FleetWorkloadSummary
  workloadItems: ReadonlyArray<FleetPodObservation>
}): OverviewCoveragePresentation {
  const totalClusters = input.summary?.clusters ?? input.clusters.length
  const disconnectedClusters = input.summary?.disconnectedClusters ?? input.clusters.filter(c => !c.connected).length
  const connectedClusters = Math.max(0, totalClusters - disconnectedClusters)
  const expiredIdentityClusters = input.clusters.filter(c => c.agentIdentityStatus === 'Expired').length
  const fleetCoverageUnavailable = totalClusters > 0 && connectedClusters === 0
  const latestAgentReportAt = latestAgentReportTimestamp(input.clusters)

  const freshIssuePods = input.workloadItems.filter(pod => isFreshActivePodObservation(pod))
  const staleIssuePods = input.workloadItems.filter(pod => !isFreshActivePodObservation(pod))
  const onlyStaleIssues = freshIssuePods.length === 0 && (staleIssuePods.length > 0 || fleetCoverageUnavailable)

  const fleetHealthDescription = fleetCoverageUnavailable
    ? 'No current agent evidence — all registered clusters are disconnected or stale'
    : disconnectedClusters > 0
      ? `Partial coverage (${connectedClusters}/${totalClusters} clusters connected); disconnected nodes remain unknown`
      : 'Node readiness using current agent evidence'

  const campaignsEmptyHeading = fleetCoverageUnavailable
    ? 'Maintenance coverage unavailable'
    : 'No active campaigns'

  const campaignsEmptyDetail = fleetCoverageUnavailable
    ? 'Restore cluster connectivity and expired Agent identities before planning or launching maintenance.'
    : 'Plan a validation or maintenance campaign.'

  const workloadSectionTitle = onlyStaleIssues
    ? 'Historical workload issue records (stale / disconnected)'
    : 'Workload issues by owner'

  const workloadSectionDescription = onlyStaleIssues
    ? 'These pod issue records come from stale or disconnected clusters and do not represent current unhealthy or degraded workloads.'
    : 'Fresh active issue groups by cluster, namespace, controller kind, and Kubernetes UID. Stale cluster records are excluded from current health claims.'

  return {
    connectedClusters,
    totalClusters,
    expiredIdentityClusters,
    fleetCoverageUnavailable,
    latestAgentReportAt,
    freshIssuePods,
    staleIssuePods,
    fleetHealthDescription,
    campaignsEmptyHeading,
    campaignsEmptyDetail,
    workloadSectionTitle,
    workloadSectionDescription,
  }
}

export function summarizeWorkloadScope(input: {
  summary?: FleetWorkloadSummary
  rows: ReadonlyArray<Pick<FleetPodObservation, 'connected' | 'fresh' | 'complete' | 'state'>>
  issueState: WorkloadIssueScope
  total: number
}): WorkloadScopePresentation {
  const { summary, rows, issueState, total } = input
  const summaryAllUnknown = Boolean(
    summary &&
    summary.observedPods > 0 &&
    summary.healthyPods === 0 &&
    summary.unhealthyPods === 0 &&
    summary.pendingPods === 0 &&
    summary.unknownPods === summary.observedPods &&
    (summary.staleClusters > 0 || summary.incompleteClusters > 0),
  )
  const rowsAllStaleOrDisconnected = rows.length > 0 && rows.every(pod => !isFreshActivePodObservation(pod))
  const pageIsComplete = rows.length >= total
  const allObservationsStaleOrDisconnected = summary
    ? summaryAllUnknown
    : (pageIsComplete && rowsAllStaleOrDisconnected)
  const isHistoricalScope = issueState === 'Historical' || allObservationsStaleOrDisconnected
  const hasStaleOrIncomplete = Boolean((summary?.staleClusters ?? 0) > 0 || (summary?.incompleteClusters ?? 0) > 0)

  const observedMetricSubtitle = allObservationsStaleOrDisconnected
    ? 'Historical or disconnected observations only (not current health)'
    : hasStaleOrIncomplete
      ? 'Includes stale or disconnected cluster observations'
      : 'Current fresh indexed observations'

  const sectionTitle = isHistoricalScope
    ? 'Historical workload observations'
    : issueState === 'All'
      ? 'All workload observations'
      : 'Needs attention'

  const sectionDescription = isHistoricalScope
    ? 'Historical or disconnected pod records only. These observations do not establish current active workload health.'
    : issueState === 'All'
      ? 'Observed pods across the selected scope. Only fresh, complete, connected cluster reports represent current health.'
      : 'Active issue counts from fresh, complete agent reports across the selected scope.'

  const formattedTotal = total.toLocaleString()
  const matchingBadgeLabel = isHistoricalScope
    ? `${formattedTotal} historical matching pods (not active health)`
    : `${formattedTotal} matching pods`

  return {
    allObservationsStaleOrDisconnected,
    isHistoricalScope,
    observedMetricSubtitle,
    sectionTitle,
    sectionDescription,
    matchingBadgeLabel,
  }
}
