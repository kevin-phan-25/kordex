export type CampaignSafetyFinding = {
  code: string
  clusterName?: string
  nodeName?: string
  explanation: string
  remediation: string
}

export type CampaignStartRejection = {
  summary: string
  findings: CampaignSafetyFinding[]
  omittedReasons: number
  auditRecorded: boolean
}

const text = (value: unknown, limit: number): string | undefined => {
  if (typeof value !== 'string') return undefined
  const normalized = value.trim().replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
  return normalized ? normalized.slice(0, limit) : undefined
}

export function campaignStartRejection(status: number, body: unknown): CampaignStartRejection {
  const payload = body && typeof body === 'object' ? body as Record<string, unknown> : {}
  const code = text(payload.error, 64)
  const summary = code === 'stale_report'
    ? 'Campaign start was blocked because required cluster evidence is stale.'
    : code === 'invalid_campaign'
      ? 'Campaign start was blocked by a safety or campaign validation check.'
      : status === 409
        ? 'The campaign changed or could not be safely started. Reload it and review the current state.'
        : 'The campaign could not be started. Check the current campaign state and try again.'

  const rawFindings = Array.isArray(payload.reasons) ? payload.reasons : []
  const findings = rawFindings.slice(0, 20).flatMap((value): CampaignSafetyFinding[] => {
    if (!value || typeof value !== 'object') return []
    const item = value as Record<string, unknown>
    const findingCode = text(item.code, 96)
    const explanation = text(item.explanation, 1000)
    const remediation = text(item.remediation, 1000)
    if (!findingCode || !explanation || !remediation) return []
    const clusterName = text(item.clusterName, 160)
    const nodeName = text(item.nodeName, 160)
    return [{code: findingCode, explanation, remediation, ...(clusterName ? {clusterName} : {}), ...(nodeName ? {nodeName} : {})}]
  })

  const omitted = typeof payload.omittedReasons === 'number' && Number.isSafeInteger(payload.omittedReasons)
    ? Math.max(0, Math.min(payload.omittedReasons, 1000000))
    : 0

  return {
    summary,
    findings,
    omittedReasons: omitted,
    auditRecorded: payload.auditRecorded === true,
  }
}
