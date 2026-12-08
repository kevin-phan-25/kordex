import test from 'node:test'
import assert from 'node:assert/strict'
import {isCurrentMetricsSample,metricsReasonMessage,workloadMetricState} from '../src/lib/metrics.ts'

test('metrics limitations are explained in user language',()=>{
  assert.match(metricsReasonMessage('MetricsAPINotInstalled'),/no registered Kubernetes Metrics API/)
  assert.match(metricsReasonMessage('PermissionDenied'),/not authorized/)
  assert.match(metricsReasonMessage('QueryTimeout'),/did not respond/)
  assert.match(metricsReasonMessage('unknown-code'),/No Metrics API observation/)
})

test('resource alerts require a node sample from the current metrics observation',()=>{
  const snapshot='2026-12-06T12:00:00.000Z'
  assert.equal(isCurrentMetricsSample(snapshot,snapshot),true)
  assert.equal(isCurrentMetricsSample('2026-12-06T11:58:00.000Z',snapshot),false)
  assert.equal(isCurrentMetricsSample(undefined,snapshot),false)
  assert.equal(isCurrentMetricsSample('not-a-time',snapshot),false)
})

test('workload usage is unavailable or explicitly stale unless tied to the current metrics observation',()=>{
  const snapshot='2026-12-06T12:00:00.000Z'
  assert.equal(workloadMetricState('40m',snapshot,snapshot),'current')
  assert.equal(workloadMetricState('40m','2026-12-06T11:58:00.000Z',snapshot),'stale')
  assert.equal(workloadMetricState(undefined,snapshot,snapshot),'unavailable')
  assert.equal(workloadMetricState('40m',snapshot,undefined),'stale')
})
