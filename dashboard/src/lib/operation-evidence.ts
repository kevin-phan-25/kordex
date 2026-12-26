import type {Operation} from './types'

export type SignedPermitSummary = {
  version: string
  keyId: string
  fencingGeneration: number | null
  clusterUid: string | null
  policyName: string | null
  policyGeneration: number | null
  planDigest: string | null
  snapshotDigest: string | null
  attempt: number | null
  issuedAt: string | null
  expiresAt: string | null
  hasHubSignature: boolean
}

export type AgentAttestationSummary = {
  keyId: string
  permitDigest: string
  hasSignature: boolean
}

export type OperationSignedEvidence = {
  permit: SignedPermitSummary | null
  attestation: AgentAttestationSummary | null
}

function nonEmptyString(value: unknown, maxLen = 256): string | null {
  if (typeof value !== 'string') return null
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > maxLen) return null
  return trimmed
}

function nonNegativeInt(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null
}

export function extractOperationSignedEvidence(operation: Operation): OperationSignedEvidence {
  let permit: SignedPermitSummary | null = null
  const rawAuth = operation.command?.authorization
  const hasHubSignature = Boolean(nonEmptyString(operation.command?.signature, 1024))
  if (typeof rawAuth === 'string' && rawAuth.length > 0 && rawAuth.length <= 8192) {
    try {
      const parsed = JSON.parse(rawAuth) as Record<string, unknown>
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const keyId = nonEmptyString(parsed.keyId, 128)
        const version = nonEmptyString(parsed.version, 64)
        if (keyId && version) {
          const policyObj = parsed.policy && typeof parsed.policy === 'object' ? parsed.policy as Record<string, unknown> : null
          permit = {
            version,
            keyId,
            fencingGeneration: nonNegativeInt(parsed.fencingGeneration),
            clusterUid: nonEmptyString(parsed.clusterUid, 128),
            policyName: nonEmptyString(policyObj?.name, 253) ?? nonEmptyString(operation.request?.policy?.name, 253),
            policyGeneration: nonNegativeInt(policyObj?.generation) ?? nonNegativeInt(operation.request?.policy?.generation),
            planDigest: nonEmptyString(parsed.planDigest, 128) ?? nonEmptyString(operation.request?.planDigest, 128),
            snapshotDigest: nonEmptyString(parsed.snapshotDigest, 128),
            attempt: nonNegativeInt(parsed.attempt),
            issuedAt: nonEmptyString(parsed.issuedAt, 64),
            expiresAt: nonEmptyString(parsed.expiresAt, 64),
            hasHubSignature,
          }
        }
      }
    } catch {
      permit = null
    }
  }

  let attestation: AgentAttestationSummary | null = null
  const rawAtt = operation.status?.agentAttestation
  if (rawAtt && typeof rawAtt === 'object') {
    const keyId = nonEmptyString(rawAtt.keyId, 128)
    const permitDigest = nonEmptyString(rawAtt.permitDigest, 128)
    if (keyId && permitDigest) {
      attestation = {
        keyId,
        permitDigest,
        hasSignature: Boolean(nonEmptyString(rawAtt.signature, 1024)),
      }
    }
  }

  return {permit, attestation}
}
