import type { FleetPodObservation, FleetWorkloadSummary } from './types'

export type WorkloadIssueScope = 'Active' | 'All' | 'Historical'

export interface WorkloadScopePresentation {
  allObservationsStaleOrDisconnected: boolean
  isHistoricalScope: boolean
  observedMetricSubtitle: string
  sectionTitle: string
  sectionDescription: string
  matchingBadgeLabel: string
}

export function isFreshActivePodObservation(pod: Pick<FleetPodObservation, 'connected' | 'fresh' | 'complete' | 'state'>): boolean {
  return Boolean(pod.connected && pod.fresh && pod.complete && pod.state === 'Observed')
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
  const allObservationsStaleOrDisconnected = summaryAllUnknown || rowsAllStaleOrDisconnected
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
