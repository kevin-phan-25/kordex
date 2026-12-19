import Link from 'next/link'
import {AlertTriangle, Ban, Eye, ShieldCheck, Wrench} from 'lucide-react'
import type {ReactNode} from 'react'

export function PageHeader({
  eyebrow,
  title,
  subtitle,
  meta,
  actions,
}: {
  eyebrow: string
  title: string
  subtitle?: string
  meta?: ReactNode
  actions?: ReactNode
}) {
  return (
    <header className="page-header">
      <div className="page-header-copy">
        <div className="eyebrow">{eyebrow}</div>
        <h1 className="page-title">{title}</h1>
        {subtitle && <p className="page-subtitle">{subtitle}</p>}
        {meta && <div className="page-header-meta">{meta}</div>}
      </div>
      {actions && <div className="page-header-actions">{actions}</div>}
    </header>
  )
}

export function StatTile({
  label,
  value,
  detail,
  icon,
  tone = 'neutral',
  href,
}: {
  label: string
  value: string | number
  detail: string
  icon: ReactNode
  tone?: 'neutral' | 'healthy' | 'warning' | 'critical' | 'accent'
  href?: string
}) {
  const formattedValue = typeof value === 'number' ? value.toLocaleString() : value
  const inner = (
    <>
      <div className="stat-top">
        <span className="stat-label">{label}</span>
        <span className={`stat-icon ${tone}`} aria-hidden="true">{icon}</span>
      </div>
      <div className="stat-value">{formattedValue}</div>
      <div className="stat-detail">{detail}</div>
    </>
  )
  if (href) {
    return (
      <Link
        className={`card stat-tile stat-tile-link tone-${tone}`}
        href={href}
        aria-label={`${label}: ${formattedValue}. ${detail}`}
      >
        {inner}
      </Link>
    )
  }
  return <div className={`card stat-tile tone-${tone}`}>{inner}</div>
}

export function ModeBadge({
  mode,
}: {
  mode: 'observe' | 'maintenance' | 'unknown'
}) {
  if (mode === 'maintenance') {
    return (
      <span className="mode-badge maintenance" title="Maintenance command delivery is enabled and a policy catalog is synchronized; local operator checks remain authoritative.">
        <Wrench size={11} aria-hidden="true" />
        <span>Maintenance-capable</span>
      </span>
    )
  }
  if (mode === 'observe') {
    return (
      <span className="mode-badge observe" title="Read-only inventory and health observation. Maintenance execution is disabled or no policy authorizes changes.">
        <Eye size={11} aria-hidden="true" />
        <span>Observe-only</span>
      </span>
    )
  }
  return (
    <span className="mode-badge unknown" title="Cluster mode cannot be verified because agent or policy evidence is stale or unavailable.">
      <AlertTriangle size={11} aria-hidden="true" />
      <span>Mode unknown</span>
    </span>
  )
}

export function BlockedNotice({
  what,
  why,
  evidence,
  kind,
  nextStep,
  action,
}: {
  what: string
  why: string
  evidence?: string
  kind?: 'temporary' | 'hard'
  nextStep: string
  action?: ReactNode
}) {
  return (
    <div className={`blocked-notice ${kind === 'temporary' ? 'temporary' : 'hard'}`} role="status">
      <div className="blocked-notice-head">
        <span className="blocked-notice-title">
          {kind === 'temporary'
            ? <AlertTriangle size={14} aria-hidden="true" />
            : <Ban size={14} aria-hidden="true" />}
          <strong>{what}</strong>
        </span>
        {kind && (
          <span className={`status ${kind === 'temporary' ? 'amber' : 'red'}`}>
            {kind === 'temporary' ? 'Temporary block' : 'Hard block'}
          </span>
        )}
      </div>
      <dl className="blocked-notice-grid">
        <div>
          <dt>Why</dt>
          <dd>{why}</dd>
        </div>
        {evidence && (
          <div>
            <dt>Evidence</dt>
            <dd>{evidence}</dd>
          </div>
        )}
        <div>
          <dt>Safe next step</dt>
          <dd>{nextStep}</dd>
        </div>
      </dl>
      {action && <div className="blocked-notice-action">{action}</div>}
    </div>
  )
}

export function EmptyState({
  title,
  description,
  icon,
  action,
}: {
  title: string
  description: string
  icon?: ReactNode
  action?: ReactNode
}) {
  return (
    <div className="empty-state">
      {icon && <div className="empty-state-icon" aria-hidden="true">{icon}</div>}
      <strong>{title}</strong>
      <p>{description}</p>
      {action && <div className="empty-state-action">{action}</div>}
    </div>
  )
}

export function SafetyGateNotice({children}: {children: ReactNode}) {
  return (
    <div className="safety-gate-notice" role="note">
      <ShieldCheck size={15} aria-hidden="true" />
      <span>{children}</span>
    </div>
  )
}
