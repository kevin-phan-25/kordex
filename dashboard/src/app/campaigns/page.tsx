import Link from 'next/link'
import {Activity, AlertTriangle, ArrowRight, CheckCheck, Plus, Server, ShieldAlert, Wrench} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {EmptyState, PageHeader, SafetyGateNotice, StatTile} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {Campaign, Cluster, Page} from '../../lib/types'
import {date, relative, shortID} from '../../lib/format'
import {assessPageCompleteness, classifyLoadFailure, describeLoadFailure, type CollectionLoadState} from '../../lib/inventory-completeness'
import {buildMaintenanceTaskBoard} from '../../lib/maintenance-tasks'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Operations'}

const actionLabels: Record<string, string> = {
  ValidateOnly: 'Readiness check',
  DrainAndVerify: 'Drain & verify node',
  UpgradePackages: 'OS package update',
  UpgradeNodePool: 'GKE node-pool update',
  UpgradeK3s: 'K3s cluster update',
  UpgradeFleet: 'Infrastructure update',
}

export default async function CampaignList({
  searchParams,
}: {
  searchParams: Promise<{filter?: string}>
}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])
  let runs: Campaign[] = []
  let runsPartial = false
  let runsLoadState: CollectionLoadState = 'loaded'
  try {
    const page = await api<Page<Campaign>>(session, '/campaigns?limit=100')
    const completeness = assessPageCompleteness(page, 100)
    if (completeness.malformed || completeness.contradictory) {
      runsLoadState = 'malformed'
    } else {
      runs = page.items
      runsPartial = completeness.potentiallyIncomplete
    }
  } catch (error) {
    runsLoadState = classifyLoadFailure(error)
  }

  const awaitingApprovalCount = runs.filter(item => item.phase === 'AwaitingApproval').length
  const items = query.filter === 'approval'
    ? runs.filter(item => item.phase === 'AwaitingApproval')
    : runs
  const canPlan = ['administrator', 'operator'].includes(session.role)
  let clusters: Cluster[] = []
  let clustersPartial = false
  let clustersLoadState: CollectionLoadState = 'loaded'
  try {
    const clusterPage = await api<Page<Cluster>>(session, '/dashboard/clusters?limit=500')
    const completeness = assessPageCompleteness(clusterPage, 500)
    if (completeness.malformed || completeness.contradictory) {
      clustersLoadState = 'malformed'
    } else {
      clusters = clusterPage.items
      clustersPartial = completeness.potentiallyIncomplete
    }
  } catch (error) {
    clustersLoadState = classifyLoadFailure(error)
  }
  const runsUnavailable = runsLoadState !== 'loaded'
  const clusterInventoryUnavailable = clustersLoadState !== 'loaded'
  const board = buildMaintenanceTaskBoard({role: session.role, campaigns: runs, clusters})

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Fleet Control / Operations"
        title="Operations & maintenance"
        subtitle="Assess cluster readiness, authorize policy-gated operations, and monitor durable checkpoint execution."
        actions={
          <>
            <Link className="button" href="/readiness">
              <CheckCheck size={14} />
              Readiness &amp; dry-run
            </Link>
            <Link className="button" href="/recovery">
              <ShieldAlert size={14} />
              Recovery &amp; blockers
            </Link>
            {canPlan && (
              <Link className="button primary" href="/campaigns/new">
                <Plus size={14} />
                New operation
              </Link>
            )}
          </>
        }
      />

      <div className="task-flow" role="list" aria-label="Safe operation workflow">
        <div className="task-step" role="listitem">
          <span className="task-step-num">1</span>
          <div>
            <strong>Select target</strong>
            <span>Choose clusters &amp; eligible worker nodes</span>
          </div>
        </div>
        <div className="task-step" role="listitem">
          <span className="task-step-num">2</span>
          <div>
            <strong>Safety preflight</strong>
            <span>Check PDBs, local PVs, quorum &amp; policies</span>
          </div>
        </div>
        <div className="task-step" role="listitem">
          <span className="task-step-num">3</span>
          <div>
            <strong>Independent approval</strong>
            <span>Signed policy-driven authorization gate</span>
          </div>
        </div>
        <div className="task-step" role="listitem">
          <span className="task-step-num">4</span>
          <div>
            <strong>Verified execution</strong>
            <span>Track durable checkpoints &amp; local vetoes</span>
          </div>
        </div>
      </div>

      <SafetyGateNotice>
        Blocked operations stop automatically at cluster-local safety gates. Uncertain executions retain concurrency reservations until terminal recovery is verified.
      </SafetyGateNotice>

      {(runsPartial || clustersPartial) && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>
            <strong>Partial operations inventory loaded:</strong>{' '}
            {[
              runsPartial ? 'operations list reached 100 records without completeness confirmation' : '',
              clustersPartial ? 'cluster directory reached 500 records without completeness confirmation' : '',
            ].filter(Boolean).join('; ')}. Counts below reflect only loaded records, not authoritative fleet totals.
          </span>
        </div>
      )}

      <div className="metrics-grid" aria-label="Operations summary">
        <StatTile
          label="Awaiting approval"
          value={runsUnavailable ? 'Unknown' : board.awaitingApproval}
          detail={runsUnavailable ? 'Operations history unavailable.' : 'Independent authorization required before execution.'}
          icon={<CheckCheck size={14} />}
          tone={runsUnavailable || board.awaitingApproval > 0 ? 'warning' : 'neutral'}
          href="/campaigns?filter=approval"
        />
        <StatTile
          label="Active runs"
          value={runsUnavailable ? 'Unknown' : board.activeCount}
          detail={runsUnavailable ? 'Operations history unavailable.' : 'Operations executing or verifying outcomes.'}
          icon={<Activity size={14} />}
          tone={runsUnavailable ? 'warning' : board.activeCount > 0 ? 'accent' : 'neutral'}
          href="/campaigns"
        />
        <StatTile
          label="Blocked or recovery"
          value={runsUnavailable ? 'Unknown' : board.blockedOrRecovery}
          detail={runsUnavailable ? 'Operations history unavailable.' : 'Safety blocks and unresolved operation checkpoints.'}
          icon={<ShieldAlert size={14} />}
          tone={runsUnavailable ? 'warning' : board.blockedOrRecovery > 0 ? 'critical' : 'neutral'}
          href="/recovery"
        />
        <StatTile
          label="Connected clusters"
          value={clusterInventoryUnavailable ? 'Unknown' : `${board.connectedClusters} / ${board.totalClusters}${clustersPartial ? ' (loaded)' : ''}`}
          detail={clusterInventoryUnavailable ? 'Cluster directory unavailable.' : 'Only connected clusters with fresh reports are eligible.'}
          icon={<Server size={14} />}
          tone={clusterInventoryUnavailable ? 'warning' : board.connectedClusters === 0 && board.totalClusters > 0 ? 'critical' : 'neutral'}
          href="/clusters"
        />
      </div>

      {!clusterInventoryUnavailable && board.totalClusters > 0 && board.connectedClusters === 0 && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} />
          <span>
            No clusters are reporting fresh inventory. Maintenance readiness is unknown; restore connectivity or use authorized identity recovery first.{' '}
            <Link className="table-link" href="/clusters">Open cluster recovery <ArrowRight size={12} /></Link>
          </span>
        </div>
      )}

      {runsLoadState !== 'loaded' && (
        <div className="banner warning" role="alert">
          <AlertTriangle size={15} />
          <span>{describeLoadFailure(runsLoadState, 'operations history')}</span>
        </div>
      )}

      <div className="toolbar">
        <Link className={`button small ${query.filter !== 'approval' ? 'primary' : ''}`} href="/campaigns">
          All operations{runsUnavailable ? '' : ` (${runs.length})`}
        </Link>
        <Link className={`button small ${query.filter === 'approval' ? 'primary' : ''}`} href="/campaigns?filter=approval">
          <CheckCheck size={13} />
          Awaiting approval{runsUnavailable ? '' : ` (${awaitingApprovalCount})`}
        </Link>
        <span className="spacer" />
        <Link className="table-link" href="/readiness">
          Assess fleet readiness &amp; dry-run <ArrowRight size={12} />
        </Link>
      </div>

      <section className="card" style={{marginBottom: 16}}>
        <div className="table-wrap">
          {runsLoadState !== 'loaded' ? (
            <EmptyState
              title={runsLoadState === 'unauthorized' ? 'Operations history unauthorized' : runsLoadState === 'malformed' ? 'Operations response malformed' : 'Operations history unavailable'}
              description={describeLoadFailure(runsLoadState, 'operations history')}
              icon={<AlertTriangle size={16} />}
            />
          ) : items.length > 0 ? (
            <table>
              <thead>
                <tr>
                  <th>Operation</th>
                  <th>Type</th>
                  <th>Status</th>
                  <th>Progress</th>
                  <th>Window</th>
                  <th>Updated</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {items.map(run => (
                  <tr key={run.id}>
                    <td>
                      <Link href={`/campaigns/${run.id}`} className="primary-cell row-link">
                        {run.spec.name}
                      </Link>
                      <div className="secondary-cell monospace">{shortID(run.id)}</div>
                    </td>
                    <td className="table-nowrap">{actionLabels[run.spec.action] ?? run.spec.action}</td>
                    <td>
                      <Status value={run.phase} />
                      {run.reason && <div className="secondary-cell" style={{marginTop: 2}}>{run.reason}</div>}
                    </td>
                    <td className="table-nowrap">
                      <span className="primary-cell monospace">
                        {run.progress.succeeded} / {run.progress.total}
                      </span>
                      <div className="secondary-cell">
                        {run.progress.active > 0 ? `${run.progress.active} active` : 'Idle'}
                        {run.progress.failedAttempts > 0 ? ` · ${run.progress.failedAttempts} failed` : ''}
                      </div>
                    </td>
                    <td className="secondary-cell table-nowrap">
                      {run.spec.windows[0] ? date(run.spec.windows[0].start) : '—'}
                    </td>
                    <td className="secondary-cell table-nowrap">{relative(run.updatedAt)}</td>
                    <td style={{textAlign: 'right'}} className="table-nowrap">
                      <Link className="table-link" href={`/campaigns/${run.id}`}>
                        Inspect <ArrowRight size={12} />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <EmptyState
              title={query.filter === 'approval' ? 'No operations awaiting approval' : 'No operations recorded yet'}
              description={
                query.filter === 'approval'
                  ? 'Pending independent approval requests will appear here.'
                  : 'Select a connected cluster to assess readiness or schedule policy-gated maintenance.'
              }
              icon={<Wrench size={16} />}
              action={
                canPlan && query.filter !== 'approval' ? (
                  <Link className="button primary" href="/campaigns/new">
                    <Plus size={14} />
                    New operation
                  </Link>
                ) : undefined
              }
            />
          )}
        </div>
        <div className="table-foot">
          <span>{runsUnavailable ? 'Operations count unavailable' : `Showing ${items.length} operation${items.length === 1 ? '' : 's'}${runsPartial ? ' (partial)' : ''}`}</span>
          <span>Status reflects durable signed reports from cluster-local Operators</span>
        </div>
      </section>

      <section className="card" aria-labelledby="supported-workflows-title">
        <div className="card-head">
          <div>
            <h2 className="card-title" id="supported-workflows-title">Lifecycle operation catalog</h2>
            <div className="card-description">Unsupported or unqualified operations remain honestly unavailable until separately verified.</div>
          </div>
        </div>
        {clusterInventoryUnavailable && (
          <div className="card-body" style={{paddingBottom: 0}}>
            <div className="banner warning" role="status" style={{marginBottom: 0}}>
              <AlertTriangle size={15} />
              <span>Cluster connectivity is unavailable, so launch readiness cannot be confirmed.</span>
            </div>
          </div>
        )}
        <div className="card-body grid-equal" style={{marginBottom: 0}}>
          {board.tasks.map(task => (
            <article key={task.id} className="safety-check-card">
              <div className="safety-check-head">
                <strong style={{fontSize: 13}}>{task.title}</strong>
                <Status value={task.qualificationLabel === 'Supported' ? 'Supported' : 'Not qualified'} label={task.qualificationLabel} />
              </div>
              <div className="safety-check-desc">{task.summary}</div>
              <div className="safety-check-meta">Action: {task.apiAction}</div>
              <ul className="secondary-cell" style={{margin: '4px 0 6px', paddingLeft: 18}}>
                {task.safetyGates.map(gate => <li key={gate}>{gate}</li>)}
              </ul>
              <div>
                {task.launchHref && !clusterInventoryUnavailable ? (
                  <Link className="button small primary" href={task.launchHref}>
                    Plan {task.title.toLowerCase()} <ArrowRight size={12} />
                  </Link>
                ) : (
                  <span className="form-note" style={{marginTop: 0}}>
                    {clusterInventoryUnavailable ? 'Readiness is unknown while cluster inventory is unavailable.' : task.readinessNote}
                  </span>
                )}
              </div>
            </article>
          ))}
        </div>
      </section>
    </Shell>
  )
}
