import test from 'node:test'
import assert from 'node:assert/strict'
import {campaignStartRejection} from '../src/lib/campaign-rejection.ts'

test('renders actionable stale-report rejection findings and audit state', () => {
  const result = campaignStartRejection(409, {
    error: 'stale_report',
    auditRecorded: true,
    omittedReasons: 2,
    reasons: [{
      code: 'ClusterInventoryStale',
      clusterName: 'lab-east',
      nodeName: 'worker-2',
      explanation: 'Inventory is stale.',
      remediation: 'Reconnect the agent and wait for a fresh report.',
    }],
  })
  assert.match(result.summary, /stale/)
  assert.deepEqual(result.findings, [{
    code: 'ClusterInventoryStale',
    clusterName: 'lab-east',
    nodeName: 'worker-2',
    explanation: 'Inventory is stale.',
    remediation: 'Reconnect the agent and wait for a fresh report.',
  }])
  assert.equal(result.omittedReasons, 2)
  assert.equal(result.auditRecorded, true)
})

test('ignores malformed findings and safely bounds backend text', () => {
  const result = campaignStartRejection(400, {
    error: 'invalid_campaign',
    reasons: [null, {code: 'MissingExplanation', remediation: 'Retry'}, {
      code: 'x'.repeat(200), explanation: 'e'.repeat(2000), remediation: 'r'.repeat(2000),
    }],
    omittedReasons: -1,
  })
  assert.equal(result.findings.length, 1)
  assert.equal(result.findings[0].code.length, 96)
  assert.equal(result.findings[0].explanation.length, 1000)
  assert.equal(result.findings[0].remediation.length, 1000)
  assert.equal(result.omittedReasons, 0)
  assert.equal(result.auditRecorded, false)
})

test('uses a safe generic explanation for unstructured errors', () => {
  assert.equal(campaignStartRejection(409, {error: 'internal_db_error'}).summary,
    'The campaign changed or could not be safely started. Reload it and review the current state.')
})
