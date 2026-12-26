import assert from 'node:assert/strict'
import {test} from 'node:test'
import {extractOperationSignedEvidence} from '../src/lib/operation-evidence.ts'

const baseOp = {
  id: 'a0bd80f9-f097-4474-86f4-b80986fd5423',
  clusterId: '90bd80f9-f097-4474-86f4-b80986fd5423',
  request: {
    nodeName: 'worker-1',
    nodeUid: 'uid-node-1',
    action: 'DrainAndVerify',
    policy: {name: 'default-worker', uid: 'uid-pol-1', generation: 3},
  },
  phase: 'Succeeded',
  sequence: 7,
  status: null,
  expiresAt: '2026-12-25T12:00:00Z',
  deliveredAt: '2026-12-25T11:00:00Z',
  campaignId: '80bd80f9-f097-4474-86f4-b80986fd5423',
  cancelRequestedAt: null,
  createdAt: '2026-12-25T11:00:00Z',
}

test('extractOperationSignedEvidence decodes Hub permit metadata and Agent report attestation', () => {
  const permit = {
    version: 'kordex.maintenance.v1',
    keyId: 'a'.repeat(64),
    fencingGeneration: 4,
    clusterUid: 'cluster-uid-1',
    policy: {name: 'default-worker', uid: 'uid-pol-1', generation: 3},
    snapshotDigest: 'b'.repeat(64),
    attempt: 1,
    issuedAt: '2026-12-25T11:00:00Z',
    expiresAt: '2026-12-25T12:00:00Z',
  }
  const result = extractOperationSignedEvidence({
    ...baseOp,
    command: {authorization: JSON.stringify(permit), signature: 'ed25519-sig-bytes'},
    status: {
      sequence: 7,
      phase: 'Succeeded',
      reason: 'Completed',
      events: [],
      agentAttestation: {
        keyId: 'c'.repeat(64),
        permitDigest: 'd'.repeat(64),
        signature: 'agent-ed25519-sig',
      },
    },
  })

  assert.equal(result.permit?.version, 'kordex.maintenance.v1')
  assert.equal(result.permit?.keyId, 'a'.repeat(64))
  assert.equal(result.permit?.fencingGeneration, 4)
  assert.equal(result.permit?.policyName, 'default-worker')
  assert.equal(result.permit?.policyGeneration, 3)
  assert.equal(result.permit?.hasHubSignature, true)
  assert.equal(result.attestation?.keyId, 'c'.repeat(64))
  assert.equal(result.attestation?.permitDigest, 'd'.repeat(64))
  assert.equal(result.attestation?.hasSignature, true)
})

test('extractOperationSignedEvidence fails closed to null on malformed, oversized, or missing signed payloads', () => {
  assert.deepEqual(extractOperationSignedEvidence(baseOp), {permit: null, attestation: null})
  assert.deepEqual(
    extractOperationSignedEvidence({
      ...baseOp,
      command: {authorization: '{not-valid-json', signature: 'sig'},
      status: {sequence: 1, phase: 'Pending', reason: '', events: []},
    }),
    {permit: null, attestation: null},
  )
  assert.deepEqual(
    extractOperationSignedEvidence({
      ...baseOp,
      command: {authorization: 'x'.repeat(9000), signature: 'sig'},
    }),
    {permit: null, attestation: null},
  )
})
