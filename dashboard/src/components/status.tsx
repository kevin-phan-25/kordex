import {
  Activity,
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  HelpCircle,
  ShieldAlert,
} from 'lucide-react'
import {human} from '../lib/format'

type Tone = 'green' | 'amber' | 'red' | 'cyan' | 'gray'

const tones: Record<string, Tone> = {
  healthy: 'green',
  ready: 'green',
  connected: 'green',
  valid: 'green',
  eligible:'green',
  succeeded: 'green',
  completed: 'green',
  approved: 'green',
  synchronized: 'green',
  active: 'cyan',
  running: 'cyan',
  stageexecuting: 'cyan',
  inwindow: 'cyan',
  scheduled: 'cyan',
  info: 'cyan',
  awaitingapproval: 'amber',
  conditional:'amber',
  mixedsignals: 'amber',
  unqualified: 'amber',
  paused: 'amber',
  degraded: 'amber',
  renewaldue: 'amber',
  renewalpending: 'amber',
  notconfigured: 'amber',
  disconnected: 'amber',
  pendingapproval: 'amber',
  warning: 'amber',
  stale: 'amber',
  retrywaiting: 'amber',
  cancelling: 'amber',
  completedwithfailures: 'amber',
  blocked:'red',
  critical: 'red',
  expired: 'red',
  revoked: 'red',
  notenrolled: 'red',
  renewalfailed: 'red',
  renewalrejected: 'red',
  safetyblocked: 'red',
  safetyviolation: 'red',
  failed: 'red',
  recoveryrequired: 'red',
  unhealthy: 'red',
  rejected: 'red',
  pending: 'gray',
  unknown:'gray',
  unsupported:'gray',
  cancelled: 'gray',
  userpaused: 'gray',
  draft: 'gray',
  absent: 'gray',
  disabled: 'gray',
  observeonly: 'gray',
}

function StatusIcon({tone, normalized}: {tone: Tone; normalized: string}) {
  if (tone === 'green') return <CheckCircle2 size={12} aria-hidden="true" />
  if (tone === 'cyan') {
    return normalized === 'scheduled'
      ? <Clock size={12} aria-hidden="true" />
      : <Activity size={12} aria-hidden="true" />
  }
  if (tone === 'amber') return <AlertTriangle size={12} aria-hidden="true" />
  if (tone === 'red') {
    return normalized.includes('block') || normalized === 'revoked' || normalized === 'rejected'
      ? <Ban size={12} aria-hidden="true" />
      : <ShieldAlert size={12} aria-hidden="true" />
  }
  return <HelpCircle size={12} aria-hidden="true" />
}

export function Status({
  value,
  label,
  className = '',
}: {
  value: string
  label?: string
  className?: string
}) {
  const normalized = value.toLowerCase().replaceAll('_', '').replaceAll('-', '').replaceAll(' ', '')
  const tone: Tone = tones[normalized] ?? tones[value.toLowerCase()] ?? 'gray'
  return (
    <span className={`status ${tone} ${className}`}>
      <StatusIcon tone={tone} normalized={normalized} />
      <span>{label ?? human(value)}</span>
    </span>
  )
}
