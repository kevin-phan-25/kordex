export type RecoveryKeyRotationRequest = {
  requestId: string
  organizationId: string
  clusterId: string
  publicKeyPem: string
  proofOfPossessionSignature: string
  reason: string
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const signaturePattern = /^(?:[A-Za-z0-9+/]{4}){21}[A-Za-z0-9+/]{2}==$/

export function parseRecoveryKeyRotationRequest(raw: string): RecoveryKeyRotationRequest {
  if (raw.length > 16_384) throw new Error('Recovery rotation request file is too large.')
  let parsed: unknown
  try { parsed = JSON.parse(raw) } catch { throw new Error('Recovery rotation request must be valid JSON.') }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Recovery rotation request must be a JSON object.')

  const value = parsed as Record<string, unknown>
  const allowed = new Set(['requestId', 'organizationId', 'clusterId', 'publicKeyPem', 'proofOfPossessionSignature', 'reason'])
  if (Object.keys(value).some(key => !allowed.has(key))) throw new Error('Recovery rotation request has unsupported fields.')
  if (typeof value.requestId !== 'string' || !uuidPattern.test(value.requestId)) throw new Error('Recovery rotation request ID is missing or invalid.')
  if (typeof value.organizationId !== 'string' || !uuidPattern.test(value.organizationId) ||
      typeof value.clusterId !== 'string' || !uuidPattern.test(value.clusterId)) throw new Error('Recovery rotation request scope is missing or invalid.')
  if (typeof value.publicKeyPem !== 'string' || value.publicKeyPem.length > 4096 ||
      !/^-----BEGIN PUBLIC KEY-----\s+[A-Za-z0-9+/=\s]+-----END PUBLIC KEY-----\s*$/.test(value.publicKeyPem) ||
      /PRIVATE KEY/.test(value.publicKeyPem)) throw new Error('Recovery rotation request must contain only a valid public key.')
  if (typeof value.proofOfPossessionSignature !== 'string' || !signaturePattern.test(value.proofOfPossessionSignature)) {
    throw new Error('Recovery rotation request proof is missing or invalid.')
  }
  if (typeof value.reason !== 'string' || !value.reason.trim() || value.reason.length > 500 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value.reason)) {
    throw new Error('Recovery rotation request reason is missing or invalid.')
  }

  return {
    requestId: value.requestId,
    organizationId: value.organizationId,
    clusterId: value.clusterId,
    publicKeyPem: value.publicKeyPem,
    proofOfPossessionSignature: value.proofOfPossessionSignature,
    reason: value.reason,
  }
}
