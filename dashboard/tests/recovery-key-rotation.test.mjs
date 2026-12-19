import test from 'node:test'
import assert from 'node:assert/strict'
import { parseRecoveryKeyRotationRequest } from '../src/lib/recovery-key-rotation.ts'

const valid = {
  requestId: '1fca91b5-0f60-44e2-98b9-c8c188b1ca42',
  organizationId: '7d46f3b5-88ef-44de-a51d-53f3d8f8de51',
  clusterId: 'ba11b306-ab90-4d25-94af-f86da0d288d4',
  publicKeyPem: '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA7Jt2nJyD7bP6MA5r3L4Lgg/F6dN7j3rPpbTcvP2rMYw=\n-----END PUBLIC KEY-----',
  proofOfPossessionSignature: 'A'.repeat(86) + '==',
  reason: 'Replace the exposed recovery key.',
}

test('imports a request with an explicit signed request ID and public-only fields', () => {
  assert.deepEqual(parseRecoveryKeyRotationRequest(JSON.stringify(valid)), valid)
})

test('rejects the legacy staged request that omits the proof-bound request ID', () => {
  const {requestId, ...legacy} = valid
  void requestId
  assert.throws(() => parseRecoveryKeyRotationRequest(JSON.stringify(legacy)), /request ID/)
})

test('rejects private key material and unknown fields', () => {
  assert.throws(() => parseRecoveryKeyRotationRequest(JSON.stringify({...valid, privateKeyPem: 'never'})), /unsupported fields/)
  assert.throws(() => parseRecoveryKeyRotationRequest(JSON.stringify({...valid, publicKeyPem: '-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----'})), /public key/)
})

test('rejects malformed signatures, identifiers, reasons, and oversized input', () => {
  assert.throws(() => parseRecoveryKeyRotationRequest(JSON.stringify({...valid, requestId: 'not-a-uuid'})), /request ID/)
  assert.throws(() => parseRecoveryKeyRotationRequest(JSON.stringify({...valid, clusterId: 'wrong'})), /scope/)
  assert.throws(() => parseRecoveryKeyRotationRequest(JSON.stringify({...valid, proofOfPossessionSignature: 'bad'})), /proof/)
  assert.throws(() => parseRecoveryKeyRotationRequest(JSON.stringify({...valid, reason: ''})), /reason/)
  assert.throws(() => parseRecoveryKeyRotationRequest(' '.repeat(16_385)), /too large/)
})
