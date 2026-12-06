import test from 'node:test'
import assert from 'node:assert/strict'
import {metricsReasonMessage} from '../src/lib/metrics.ts'

test('metrics limitations are explained in user language',()=>{
  assert.match(metricsReasonMessage('MetricsAPINotInstalled'),/no registered Kubernetes Metrics API/)
  assert.match(metricsReasonMessage('PermissionDenied'),/not authorized/)
  assert.match(metricsReasonMessage('QueryTimeout'),/did not respond/)
  assert.match(metricsReasonMessage('unknown-code'),/No Metrics API observation/)
})
