import type {ApplicationContractSignal,MaintenanceReadinessReport,ReadinessFinding,ReadinessStatus} from './types'

export type ReadinessTone = 'green' | 'amber' | 'red' | 'gray'

/**
 * Maps readiness classifications to UI tones.
 * Unknown and Unsupported MUST NEVER return green.
 */
export function readinessStatusTone(status: ReadinessStatus | string | undefined): ReadinessTone {
  switch (status) {
    case 'Eligible':
      return 'green'
    case 'Conditional':
      return 'amber'
    case 'Blocked':
      return 'red'
    case 'Unknown':
    case 'Unsupported':
    default:
      return 'gray'
  }
}

export function activeApplicationSignals(report?: MaintenanceReadinessReport): ApplicationContractSignal[] {
  if (!report) return []
  return (report.applicationSignals ?? []).filter(sig => sig.state !== 'NotDetected')
}

export function topActionableBlockers(report?: MaintenanceReadinessReport, limit = 8): ReadinessFinding[] {
  if (!report) return []
  const findings: ReadinessFinding[] = []
  for (const op of report.operations ?? []) {
    for (const f of op.clusterFindings ?? []) findings.push(f)
    for (const node of op.nodes ?? []) {
      for (const f of node.findings ?? []) findings.push(f)
    }
  }
  const seen = new Set<string>()
  const unique: ReadinessFinding[] = []
  for (const f of findings) {
    const key = `${f.reasonCode}:${(f.affectedResources ?? []).join(',')}`
    if (seen.has(key)) continue
    seen.add(key)
    unique.push(f)
  }
  const rank = (sev: string) => (sev === 'Critical' ? 0 : sev === 'Warning' ? 1 : 2)
  unique.sort((a, b) => rank(a.severity) - rank(b.severity) || a.reasonCode.localeCompare(b.reasonCode))
  return unique.slice(0, limit)
}
