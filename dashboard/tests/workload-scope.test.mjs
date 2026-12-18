import assert from 'node:assert/strict'
import test from 'node:test'
import { isFreshActivePodObservation, summarizeWorkloadScope } from '../src/lib/workload-scope.ts'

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
