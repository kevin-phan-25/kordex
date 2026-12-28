import assert from 'node:assert/strict'
import test from 'node:test'
import {
  assessClusterRecovery,
  buildSafeRecoveryCliTemplate,
  isSafeIdentifier,
  summarizeFleetRecovery,
} from '../src/lib/agent-recovery.ts'

const NOW = Date.parse('2026-12-18T18:00:00Z')

function makeCluster(overrides = {}) {
  return {
    id: 'ea22a5ed-88f8-42a7-89ab-a3baa9bc8c64',
    organizationId: '11111111-2222-3333-4444-555555555555',
    fleetId: 'fleet-1',
    siteId: 'site-1',
    name: 'alma-lab',
    provider: 'self-managed',
    clusterUid: 'uid-1',
    kubernetesVersion: 'v1.34.1+k3s1',
    snapshotVersion: 12,
    observedAt: '2026-12-14T14:05:00Z',
    lastHeartbeatAt: '2026-12-14T14:05:00Z',
    registrationLifecycleState: 'Active',
    agentIdentityStatus: 'Valid',
    agentRenewalStatus: 'Valid',
    agentIdentityExpiresAt: '2027-01-15T00:00:00Z',
    createdAt: '2026-12-01T00:00:00Z',
    connected: true,
    ...overrides,
  }
}

test('expired Agent identity requires two-person guided recovery and prohibits re-enrollment', () => {
  const guidance = assessClusterRecovery(
    makeCluster({
      connected: false,
      agentIdentityStatus: 'Expired',
      agentIdentityExpiresAt: '2026-12-15T14:00:00Z',
    }),
    NOW,
  )
  assert.equal(guidance.category, 'ExpiredIdentity')
  assert.equal(guidance.severity, 'critical')
  assert.equal(guidance.requiresIndependentApprover, true)
  assert.equal(guidance.prohibitReEnrollment, true)
  assert.ok(guidance.steps.some(step => step.actor === 'administrator'))
  assert.ok(guidance.steps.some(step => step.actor === 'independent-approver'))
  assert.ok(guidance.safeCliTemplate?.includes('/registration-recovery-operator-key-rotations'))
  assert.ok(guidance.safeCliTemplate?.includes('/enrollment-tokens/cancel'))
  assert.ok(guidance.safeCliTemplate?.includes('/registration-recoveries'))
  assert.ok(guidance.steps.some(step => /replacement.*fingerprint/i.test(step.detail) && /old exposed identity is rejected/i.test(step.detail)))
})

test('distinguishes routine Agent rotation with valid renewal authority from renewal failures and imminent expiry', () => {
  const routineShortLived = assessClusterRecovery(
    makeCluster({
      connected: true,
      agentIdentityStatus: 'Valid',
      agentRenewalStatus: 'Valid',
      agentIdentityExpiresAt: '2026-12-19T17:30:00Z',
    }),
    NOW,
  )
  assert.equal(routineShortLived.category, 'Healthy')
  assert.equal(routineShortLived.severity, 'info')

  const routineWithoutInferredSchedule = assessClusterRecovery(
    makeCluster({
      connected: true,
      agentIdentityStatus: 'Valid',
      agentRenewalStatus: 'Valid',
      agentIdentityExpiresAt: '2026-12-18T22:00:00Z',
    }),
    NOW,
  )
  assert.equal(routineWithoutInferredSchedule.category, 'Healthy')

  const renewalRejected = assessClusterRecovery(
    makeCluster({
      connected: true,
      agentIdentityStatus: 'Valid',
      agentRenewalStatus: 'RenewalRejected',
      agentIdentityExpiresAt: '2026-12-19T17:00:00Z',
    }),
    NOW,
  )
  assert.equal(renewalRejected.category, 'ExpiringSoon')
  assert.equal(renewalRejected.severity, 'warning')
  assert.match(renewalRejected.summary, /RenewalRejected/)

  const imminentExpiry = assessClusterRecovery(
    makeCluster({
      connected: true,
      agentIdentityStatus: 'Valid',
      agentRenewalStatus: 'Valid',
      agentIdentityExpiresAt: '2026-12-18T18:45:00Z',
    }),
    NOW,
  )
  assert.equal(imminentExpiry.category, 'ExpiringSoon')
  assert.equal(imminentExpiry.severity, 'warning')

  const unconfiguredRenewal = assessClusterRecovery(
    makeCluster({
      connected: true,
      agentIdentityStatus: 'Valid',
      agentRenewalStatus: 'NotConfigured',
      agentIdentityExpiresAt: '2026-12-19T12:00:00Z',
    }),
    NOW,
  )
  assert.equal(unconfiguredRenewal.category, 'ExpiringSoon')
  assert.match(unconfiguredRenewal.summary, /NotConfigured/)

  // Older Hub omitting agentRenewalStatus: within 24h warns (unknown renewal never implies confirmed healthy renewal)
  const omittedRenewalWithin24h = assessClusterRecovery(
    makeCluster({
      connected: true,
      agentIdentityStatus: 'Valid',
      agentRenewalStatus: undefined,
      agentIdentityExpiresAt: '2026-12-19T12:00:00Z',
    }),
    NOW,
  )
  assert.equal(omittedRenewalWithin24h.category, 'ExpiringSoon')
  assert.match(omittedRenewalWithin24h.summary, /Unknown/)

  // Older Hub omitting agentRenewalStatus with >24h remaining stays backward-compatible without claiming confirmed renewal
  const omittedRenewalLongLived = assessClusterRecovery(
    makeCluster({
      connected: true,
      agentIdentityStatus: 'Valid',
      agentRenewalStatus: undefined,
      agentIdentityExpiresAt: '2027-01-15T00:00:00Z',
    }),
    NOW,
  )
  assert.equal(omittedRenewalLongLived.category, 'Healthy')
  assert.match(omittedRenewalLongLived.summary, /renewal authority status not confirmed/i)
})

test('disconnected cluster with valid non-expired identity directs connectivity triage without key rotation', () => {
  const guidance = assessClusterRecovery(
    makeCluster({
      name: 'mylab-main-k8s',
      connected: false,
      agentIdentityStatus: 'Valid',
      agentIdentityExpiresAt: '2027-02-01T00:00:00Z',
    }),
    NOW,
  )
  assert.equal(guidance.category, 'Disconnected')
  assert.equal(guidance.requiresIndependentApprover, false)
  assert.ok(guidance.safeCliTemplate?.includes('kubectl -n kordex-system get deploy,pods,lease'))
})

test('revoked identity requires two-person approval and fresh recovery key', () => {
  const guidance = assessClusterRecovery(
    makeCluster({
      connected: false,
      agentIdentityStatus: 'Revoked',
      registrationLifecycleState: 'Revoked',
    }),
    NOW,
  )
  assert.equal(guidance.category, 'RevokedIdentity')
  assert.equal(guidance.requiresIndependentApprover, true)
  assert.equal(guidance.prohibitReEnrollment, true)
})

test('unsafe identifiers are rejected fail-closed and never interpolated into CLI templates', () => {
  assert.equal(isSafeIdentifier('ea22a5ed-88f8-42a7-89ab-a3baa9bc8c64'), true)
  assert.equal(isSafeIdentifier('bad; rm -rf /'), false)
  assert.equal(isSafeIdentifier('$(id)'), false)
  assert.equal(buildSafeRecoveryCliTemplate('11111111-2222-3333-4444-555555555555', 'bad;id', 'rotate-and-recover'), null)
  assert.equal(buildSafeRecoveryCliTemplate('bad`id`', 'ea22a5ed-88f8-42a7-89ab-a3baa9bc8c64', 'rotate-and-recover'), null)
})

test('fleet summary counts and orders attention clusters by severity while excluding healthy clusters', () => {
  const summary = summarizeFleetRecovery([
    makeCluster({ id: 'c-healthy', name: 'healthy-prod', connected: true, agentIdentityStatus: 'Valid' }),
    makeCluster({ id: 'c-disc', name: 'branch-edge', connected: false, agentIdentityStatus: 'Valid' }),
    makeCluster({ id: 'c-exp', name: 'alma-lab', connected: false, agentIdentityStatus: 'Expired', agentIdentityExpiresAt: '2026-12-15T00:00:00Z' }),
    makeCluster({ id: 'c-soon', name: 'staging-k3s', connected: true, agentIdentityStatus: 'Valid', agentRenewalStatus: 'RenewalRejected', agentIdentityExpiresAt: '2026-12-19T12:00:00Z' }),
  ], NOW)
  assert.equal(summary.totalClusters, 4)
  assert.equal(summary.healthyCount, 1)
  assert.equal(summary.expiredCount, 1)
  assert.equal(summary.disconnectedCount, 1)
  assert.equal(summary.expiringSoonCount, 1)
  assert.deepEqual(
    summary.attentionClusters.map(c => c.clusterName),
    ['alma-lab', 'branch-edge', 'staging-k3s'],
  )
})

test('connected cluster with unknown or missing identity or malformed expiry is never classified healthy', () => {
  const unknownStatus = assessClusterRecovery(
    makeCluster({ connected: true, agentIdentityStatus: undefined, agentIdentityExpiresAt: undefined }),
    NOW,
  )
  assert.equal(unknownStatus.category, 'UnknownIdentity')
  assert.equal(unknownStatus.severity, 'warning')

  const missingExpiry = assessClusterRecovery(
    makeCluster({ connected: true, agentIdentityStatus: 'Valid', agentIdentityExpiresAt: null }),
    NOW,
  )
  assert.equal(missingExpiry.category, 'UnknownIdentity')

  const malformedExpiry = assessClusterRecovery(
    makeCluster({ connected: true, agentIdentityStatus: 'Valid', agentIdentityExpiresAt: 'not-a-date' }),
    NOW,
  )
  assert.equal(malformedExpiry.category, 'UnknownIdentity')
})
