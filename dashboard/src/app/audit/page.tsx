import Link from 'next/link'
import {Activity, AlertTriangle, ArrowLeft, ArrowRight, Search} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {EmptyState, PageHeader} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {Audit, Page} from '../../lib/types'
import {date, relative, shortID} from '../../lib/format'
import {AuditExport} from '../../components/audit-export'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Activity'}

const actionDescriptions: Record<string, string> = {
  'agent.enrolled': 'Cluster agent enrolled',
  'agent.rotated': 'Agent identity key rotated',
  'agent.revoked': 'Agent identity revoked',
  'cluster.created': 'Cluster registered',
  'cluster.abandoned': 'Cluster registration abandoned',
  'cluster.retired': 'Cluster registration retired',
  'campaign.created': 'Operation draft created',
  'campaign.started': 'Operation started',
  'campaign.approved': 'Operation stage approved',
  'campaign.rejected': 'Operation approval rejected',
  'campaign.paused': 'Operation paused',
  'campaign.resumed': 'Operation resumed',
  'campaign.cancelled': 'Operation cancelled',
  'operation.admitted': 'Node operation admitted',
  'operation.succeeded': 'Node operation succeeded',
  'operation.blocked': 'Node operation blocked by safety gate',
  'operation.failed': 'Node operation failed',
  'concurrency.updated': 'Concurrency policy updated',
  'membership.updated': 'Organization membership updated',
}

function humanAction(action: string): string {
  if (actionDescriptions[action]) return actionDescriptions[action]
  return action
    .replaceAll('.', ' · ')
    .replaceAll('_', ' ')
    .replace(/^./, c => c.toUpperCase())
}

const PUBLIC_METADATA_KEYS = new Set([
  'keyid',
  'destinationhubkeyid',
  'newidentitykeyid',
  'recoveryoperatorkeyid',
  'canarytopologykey',
  'publickey',
  'publickeypem',
  'sourcehubpublickey',
  'newkeyid',
  'oldkeyid',
])
const secretKeyPattern = /(token|secret|password|private|authorization|cookie|credential|passphrase)/i

function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 4) return '[truncated]'
  if (Array.isArray(value)) return value.map(item => redactValue(item, depth + 1))
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const lower = k.toLowerCase()
      const isPublicId = PUBLIC_METADATA_KEYS.has(lower)
      out[k] = !isPublicId && secretKeyPattern.test(k) && typeof v === 'string' && v.length > 0 ? '[redacted]' : redactValue(v, depth + 1)
    }
    return out
  }
  return value
}

const AUDIT_PAGE_SIZE = 100

export default async function AuditPage({
  searchParams,
}: {
  searchParams: Promise<{search?: string; category?: string; offset?: string}>
}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])
  const search = query.search?.slice(0, 128) ?? ''
  const category = query.category?.trim() ?? ''
  const parsedOffset = Number.parseInt(query.offset ?? '0', 10)
  const offset = Number.isInteger(parsedOffset) && parsedOffset >= 0 && parsedOffset <= 100000 ? parsedOffset : 0
  const effectiveSearch = search || category

  let items: Audit[] = []
  let unavailable = false
  try {
    const result = await api<Page<Audit>>(
      session,
      `/audit?limit=${AUDIT_PAGE_SIZE}&offset=${offset}${effectiveSearch ? `&search=${encodeURIComponent(effectiveSearch)}` : ''}`,
    )
    items = result.items
  } catch {
    unavailable = true
  }

  const quickCategories = [
    {label: 'All activity', value: ''},
    {label: 'Operations', value: 'campaign'},
    {label: 'Safety gates', value: 'operation'},
    {label: 'Clusters & agents', value: 'agent'},
    {label: 'Concurrency', value: 'concurrency'},
    {label: 'RBAC memberships', value: 'membership'},
    {label: 'Recovery governance', value: 'recovery'},
  ]

  const hasPrevious = offset > 0
  const hasNext = items.length === AUDIT_PAGE_SIZE
  const pageHref = (nextOffset: number) => {
    const params = new URLSearchParams()
    if (search) params.set('search', search)
    else if (category) params.set('category', category)
    if (nextOffset > 0) params.set('offset', String(nextOffset))
    const qs = params.toString()
    return qs ? `/audit?${qs}` : '/audit'
  }

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Fleet Control / Activity"
        title="Activity & audit log"
        subtitle="Durable, hash-chained record of approvals, maintenance operations, agent lifecycle events, and policy updates."
        actions={<AuditExport organizationId={session.organizationID} />}
      />

      {unavailable && (
        <div className="banner warning" role="alert">
          <AlertTriangle size={15} />
          <span>Audit records are temporarily unavailable. Refresh or check API connectivity.</span>
        </div>
      )}

      <div className="filter-chips" role="group" aria-label="Activity categories">
        {quickCategories.map(item => (
          <Link
            key={item.label}
            className={`filter-chip ${category === item.value && !search ? 'active' : ''}`}
            href={item.value ? `/audit?category=${encodeURIComponent(item.value)}` : '/audit'}
          >
            {item.label}
          </Link>
        ))}
      </div>

      <form className="toolbar" action="/audit">
        <label className="sr-only" htmlFor="audit-search">Search activity log</label>
        <input
          id="audit-search"
          className="search"
          name="search"
          defaultValue={search}
          placeholder="Search action, actor, or resource ID…"
        />
        <button className="button" type="submit">
          <Search size={13} />
          Search
        </button>
      </form>

      <section className="card">
        <div className="table-wrap">
          {items.length > 0 ? (
            <table>
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Actor</th>
                  <th>Resource</th>
                  <th>Time</th>
                  <th>Integrity</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {items.map(event => {
                  const redactedMeta = redactValue(event.metadata ?? {})
                  return (
                    <tr key={event.id}>
                      <td>
                        <div className="primary-cell">{humanAction(event.action)}</div>
                        <div className="secondary-cell monospace">{event.action}</div>
                      </td>
                      <td className="monospace">{event.actor}</td>
                      <td className="monospace table-nowrap">{event.resourceId ? shortID(event.resourceId) : '—'}</td>
                      <td className="table-nowrap">
                        <div>{relative(event.occurredAt)}</div>
                        <div className="secondary-cell monospace">{date(event.occurredAt)}</div>
                      </td>
                      <td className="table-nowrap">
                        {event.eventHash ? (
                          <Status value="Healthy" label="Hash stored" />
                        ) : (
                          <Status value="Unknown" label="No hash" />
                        )}
                      </td>
                      <td>
                        <details className="audit-raw-details">
                          <summary>Inspect JSON</summary>
                          <pre>
                            {JSON.stringify(
                              {
                                id: event.id,
                                requestId: event.requestId,
                                resourceId: event.resourceId,
                                eventHash: event.eventHash || null,
                                metadata: redactedMeta,
                              },
                              null,
                              2,
                            )}
                          </pre>
                        </details>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          ) : (
            <EmptyState
              title="No matching activity events"
              description="Recorded approvals, maintenance runs, and cluster changes will appear here."
              icon={<Activity size={16} />}
            />
          )}
        </div>
        <div className="table-foot">
          <span>
            {items.length > 0
              ? `Showing ${offset + 1}–${offset + items.length} durable audit events`
              : 'Showing 0 durable audit events'}
          </span>
          <div style={{display: 'flex', gap: 8, alignItems: 'center'}}>
            {hasPrevious && (
              <Link className="button small" href={pageHref(Math.max(0, offset - AUDIT_PAGE_SIZE))}>
                <ArrowLeft size={12} />Previous
              </Link>
            )}
            {hasNext && (
              <Link className="button small" href={pageHref(offset + AUDIT_PAGE_SIZE)}>
                Next<ArrowRight size={12} />
              </Link>
            )}
          </div>
        </div>
      </section>
    </Shell>
  )
}
