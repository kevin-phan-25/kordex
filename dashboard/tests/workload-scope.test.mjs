import assert from 'node:assert/strict'
import test from 'node:test'
import {readFileSync} from 'node:fs'
import {
  currentActiveWorkloadIssues,
  hasCompleteCurrentWorkloadCoverage,
  isFreshActivePodObservation,
  latestAgentReportTimestamp,
  summarizeOverviewFleetCoverage,
  summarizeWorkloadScope,
} from '../src/lib/workload-scope.ts'

test('stale active issue records are not presented as current workload failures', () => {
  const stale = {
    connected: false,
    fresh: false,
    complete: true,
    state: 'Observed',
    issues: [{ code: 'CrashLoopBackOff', severity: 'Critical', state: 'Active', message: 'last reported' }],
  }
  assert.deepEqual(currentActiveWorkloadIssues(stale), [])
  assert.equal(currentActiveWorkloadIssues({ ...stale, connected: true, fresh: true }).length, 1)
})

test('incomplete workload coverage is not described as current health', () => {
  assert.equal(hasCompleteCurrentWorkloadCoverage(undefined), false)
  assert.equal(hasCompleteCurrentWorkloadCoverage({ staleClusters: 1, incompleteClusters: 0 }), false)
  assert.equal(hasCompleteCurrentWorkloadCoverage({ staleClusters: 0, incompleteClusters: 1 }), false)
  assert.equal(hasCompleteCurrentWorkloadCoverage({ staleClusters: 0, incompleteClusters: 0 }), true)
})

test('overview labels the latest Agent report rather than the dashboard refresh time as an observation', () => {
  const page = readFileSync(new URL('../src/app/overview/page.tsx', import.meta.url), 'utf8')
  assert.match(page, /Latest Agent report:/)
  assert.match(page, /summary\.latestAgentReportAt/)
  assert.doesNotMatch(page, /Last observation:.*summary\.observedAt/)
})

test('overview groups current workload issues by Kubernetes identity and keeps stale issues out of current health', () => {
  const page = readFileSync(new URL('../src/app/overview/page.tsx', import.meta.url), 'utf8')
  assert.match(page, /aggregateWorkloadIssues\(currentIssuePods\)/)
  assert.match(page, /observedIssuePods\.filter\(isFreshActivePodObservation\)/)
  assert.match(page, /stale or disconnected clusters remain historical context/)
  assert.match(page, /Showing \{observedIssuePods\.length\} of \{workloadLoad\.value\?\.total\}/)
})

test('disconnected fleet observations are presented as historical, never current active health', () => {
  const res = summarizeWorkloadScope({
    summary: {
      observedPods: 132,
      healthyPods: 0,
      unhealthyPods: 0,
      pendingPods: 0,
      unknownPods: 132,
      staleClusters: 2,
      incompleteClusters: 0,
    },
    rows: [
      { connected: false, fresh: false, complete: true, state: 'Observed' },
      { connected: false, fresh: false, complete: true, state: 'Observed' },
    ],
    issueState: 'Active',
    total: 132,
  })
  assert.equal(res.allObservationsStaleOrDisconnected, true)
  assert.equal(res.isHistoricalScope, true)
  assert.equal(res.observedMetricSubtitle, 'Historical or disconnected observations only (not current health)')
  assert.equal(res.sectionTitle, 'Historical workload observations')
  assert.equal(res.matchingBadgeLabel, '132 historical matching pods (not active health)')
  assert.equal(isFreshActivePodObservation({ connected: false, fresh: true, complete: true, state: 'Observed' }), false)
})

test('mixed connected and disconnected fleet flags stale presence without mislabeling fresh observations', () => {
  const res = summarizeWorkloadScope({
    summary: {
      observedPods: 20,
      healthyPods: 10,
      unhealthyPods: 2,
      pendingPods: 0,
      unknownPods: 8,
      staleClusters: 1,
      incompleteClusters: 0,
    },
    rows: [
      { connected: true, fresh: true, complete: true, state: 'Observed' },
      { connected: false, fresh: false, complete: true, state: 'Observed' },
    ],
    issueState: 'Active',
    total: 2,
  })
  assert.equal(res.allObservationsStaleOrDisconnected, false)
  assert.equal(res.isHistoricalScope, false)
  assert.equal(res.observedMetricSubtitle, 'Includes stale or disconnected cluster observations')
  assert.equal(res.sectionTitle, 'Needs attention')
  assert.equal(res.matchingBadgeLabel, '2 matching pods')
})

test('explicit Historical scope never presents matching pods as active health', () => {
  const res = summarizeWorkloadScope({
    summary: {
      observedPods: 10,
      healthyPods: 10,
      unhealthyPods: 0,
      pendingPods: 0,
      unknownPods: 0,
      staleClusters: 0,
      incompleteClusters: 0,
    },
    rows: [{ connected: true, fresh: true, complete: true, state: 'Observed' }],
    issueState: 'Historical',
    total: 5,
  })
  assert.equal(res.isHistoricalScope, true)
  assert.equal(res.sectionTitle, 'Historical workload observations')
  assert.equal(res.matchingBadgeLabel, '5 historical matching pods (not active health)')
})

test('fully connected fresh fleet presents current active health wording', () => {
  const res = summarizeWorkloadScope({
    summary: {
      observedPods: 12,
      healthyPods: 10,
      unhealthyPods: 2,
      pendingPods: 0,
      unknownPods: 0,
      staleClusters: 0,
      incompleteClusters: 0,
    },
    rows: [{ connected: true, fresh: true, complete: true, state: 'Observed' }],
    issueState: 'Active',
    total: 2,
  })
  assert.equal(res.allObservationsStaleOrDisconnected, false)
  assert.equal(res.isHistoricalScope, false)
  assert.equal(res.observedMetricSubtitle, 'Current fresh indexed observations')
  assert.equal(res.sectionTitle, 'Needs attention')
  assert.equal(res.matchingBadgeLabel, '2 matching pods')
  assert.equal(isFreshActivePodObservation({ connected: true, fresh: true, complete: true, state: 'Observed' }), true)
})

test('overview fleet coverage separates dashboard refresh time from agent report freshness and excludes stale pods from active issues', () => {
  const stalePods = Array.from({ length: 52 }, (_, i) => ({
    uid: `pod-${i}`,
    namespace: 'default',
    name: `stale-pod-${i}`,
    phase: 'Running',
    ready: false,
    containers: [],
    issues: [{ code: 'CrashLoopBackOff', severity: 'Critical', state: 'Active', message: 'old' }],
    clusterId: 'c-1',
    clusterName: 'mylab-main-k8s',
    siteId: 's-1',
    siteName: 'local',
    fleetId: 'f-1',
    fleetName: 'default',
    provider: 'self-managed',
    observedAt: '2026-12-14T22:03:00Z',
    fresh: false,
    connected: false,
    state: 'Observed',
    complete: true,
  }))
  const clusters = [
    { connected: false, agentIdentityStatus: 'Expired', observedAt: '2026-12-14T14:05:00Z', lastHeartbeatAt: '2026-12-14T14:05:00Z' },
    { connected: false, agentIdentityStatus: 'Expired', observedAt: '2026-12-14T22:03:00Z', lastHeartbeatAt: '2026-12-14T22:03:00Z' },
  ]
  assert.equal(latestAgentReportTimestamp(clusters), '2026-12-14T22:03:00Z')
  const cov = summarizeOverviewFleetCoverage({
    summary: {
      clusters: 2,
      disconnectedClusters: 2,
      nodes: 7,
      healthyNodes: 0,
      degradedNodes: 0,
      unhealthyNodes: 0,
      unknownNodes: 7,
      activeCampaigns: 0,
      blockedOperations: 0,
      failedOperations: 0,
      retainedReservations: 0,
      observedAt: '2026-12-18T23:45:00Z',
    },
    clusters,
    workloadItems: stalePods,
  })
  assert.equal(cov.connectedClusters, 0)
  assert.equal(cov.totalClusters, 2)
  assert.equal(cov.expiredIdentityClusters, 2)
  assert.equal(cov.fleetCoverageUnavailable, true)
  assert.equal(cov.latestAgentReportAt, '2026-12-14T22:03:00Z')
  assert.equal(cov.freshIssuePods.length, 0)
  assert.equal(cov.staleIssuePods.length, 52)
  assert.equal(cov.campaignsEmptyHeading, 'Maintenance coverage unavailable')
  assert.match(cov.fleetHealthDescription, /No current agent evidence/)
  assert.match(cov.workloadSectionTitle, /Historical workload issue records/)
})

test('paginated stale-only page does not override fresh aggregate summary for the whole scope', () => {
  const res = summarizeWorkloadScope({
    summary: {
      observedPods: 100,
      healthyPods: 50,
      unhealthyPods: 10,
      pendingPods: 0,
      unknownPods: 40,
      staleClusters: 1,
      incompleteClusters: 0,
    },
    rows: [{ connected: false, fresh: false, complete: true, state: 'Observed' }],
    issueState: 'Active',
    total: 100,
  })
  assert.equal(res.allObservationsStaleOrDisconnected, false)
  assert.equal(res.isHistoricalScope, false)
  assert.equal(res.sectionTitle, 'Needs attention')
  assert.equal(res.matchingBadgeLabel, '100 matching pods')
  assert.equal(res.observedMetricSubtitle, 'Includes stale or disconnected cluster observations')
})
