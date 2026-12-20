import Link from 'next/link'
import {Activity, AlertTriangle, ArrowRight, CheckCheck, Plus, Server, ShieldAlert, Wrench} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {EmptyState, PageHeader, SafetyGateNotice, StatTile} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {Campaign, Cluster, Page} from '../../lib/types'
import {date, relative, shortID} from '../../lib/format'
import {buildMaintenanceTaskBoard} from '../../lib/maintenance-tasks'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Maintenance'}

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
  let unavailable = false
  try {
    const page = await api<Page<Campaign>>(session, '/campaigns?limit=100')
    runs = page.items
  } catch {
    unavailable = true
  }

  const awaitingApprovalCount = runs.filter(item => item.phase === 'AwaitingApproval').length
  const items = query.filter === 'approval'
    ? runs.filter(item => item.phase === 'AwaitingApproval')
    : runs
  const canPlan = ['administrator', 'operator'].includes(session.role)
  let clusters: Cluster[] = []
  let clusterInventoryUnavailable = false
  try {
    clusters = (await api<Page<Cluster>>(session, '/dashboard/clusters?limit=500')).items
  } catch {
    clusterInventoryUnavailable = true
  }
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
        eyebrow="Maintenance"
        title="Maintenance"
        subtitle="Assess readiness, authorize policy-gated changes, and monitor verified execution."
        actions={
          <>
            <Link className="button" href="/recovery">
              <ShieldAlert size={14} />
              Blocked &amp; failed
            </Link>
            {canPlan && (
              <Link className="button primary" href="/campaigns/new">
                <Plus size={14} />
                Schedule maintenance
              </Link>
            )}
          </>
        }
      />

      <div className="task-flow" role="list" aria-label="Maintenance workflow">
        <div className="task-step" role="listitem">
          <span className="task-step-num">1</span>
          <div>
            <strong>Select target</strong>
            <span>Choose cluster and eligible worker nodes</span>
          </div>
        </div>
        <div className="task-step" role="listitem">
          <span className="task-step-num">2</span>
          <div>
            <strong>Readiness assessment</strong>
            <span>Verify policy, freshness, and blockers</span>
          </div>
        </div>
        <div className="task-step" role="listitem">
          <span className="task-step-num">3</span>
          <div>
            <strong>Authorize</strong>
            <span>Independent policy-driven approval gate</span>
          </div>
        </div>
        <div className="task-step" role="listitem">
          <span className="task-step-num">4</span>
          <div>
            <strong>Monitor</strong>
            <span>Track durable checkpoints &amp; recovery</span>
          </div>
        </div>
      </div>

      <SafetyGateNotice>
        Blocked maintenance stops at local safety gates. Uncertain operations retain capacity reservations until terminal recovery is verified.
      </SafetyGateNotice>

      <div className="metrics-grid" aria-label="Maintenance status">
        <StatTile
          label="Awaiting approval"
          value={board.awaitingApproval}
          detail="Independent authorization is required before execution."
          icon={<CheckCheck size={14} />}
          tone={board.awaitingApproval > 0 ? 'warning' : 'neutral'}
          href="/campaigns?filter=approval"
        />
        <StatTile
          label="Active runs"
          value={board.activeCount}
          detail="Runs executing or verifying their outcome."
          icon={<Activity size={14} />}
          tone={board.activeCount > 0 ? 'accent' : 'neutral'}
          href="/campaigns"
        />
        <StatTile
          label="Blocked or recovery"
          value={board.blockedOrRecovery}
          detail="Review safety blocks and unresolved outcomes."
          icon={<ShieldAlert size={14} />}
          tone={board.blockedOrRecovery > 0 ? 'critical' : 'neutral'}
          href="/recovery"
        />
        <StatTile
          label="Connected clusters"
          value={`${board.connectedClusters} / ${board.totalClusters}`}
          detail="Only fresh connected clusters can be selected for readiness."
          icon={<Server size={14} />}
          tone={board.connectedClusters === 0 && board.totalClusters > 0 ? 'critical' : 'neutral'}
          href="/fleet?tab=clusters"
        />
      </div>

      {!clusterInventoryUnavailable && board.totalClusters > 0 && board.connectedClusters === 0 && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} />
          <span>
            No clusters are reporting fresh inventory. Maintenance readiness is unknown; restore connectivity or use authorized identity recovery first.{' '}
            <Link className="table-link" href="/fleet?tab=clusters">Open cluster recovery <ArrowRight size={12} /></Link>
          </span>
        </div>
      )}

      <section className="card" aria-labelledby="supported-workflows-title">
        <div className="card-head">
          <div>
            <h2 className="card-title" id="supported-workflows-title">Supported maintenance workflows</h2>
            <div className="card-description">Execution requires signed authorization, independent approval, and a fresh local Operator safety decision.</div>
          </div>
        </div>
        {clusterInventoryUnavailable && (
          <div className="banner warning" role="status">
            <AlertTriangle size={15} />
            <span>Cluster connectivity is unavailable, so maintenance launch readiness cannot be confirmed.</span>
          </div>
        )}
        <div className="card-body" style={{display: 'grid', gap: 12}}>
          {board.tasks.map(task => (
            <article key={task.id} className="card" style={{padding: 14}}>
              <div className="card-head">
                <div>
                  <h3 className="card-title">{task.title}</h3>
                  <div className="card-description">{task.summary}</div>
                </div>
                <Status value={task.qualificationLabel === 'Supported' ? 'Supported' : 'Not qualified'} />
              </div>
              <div className="secondary-cell">Action: {task.apiAction}</div>
              <ul className="secondary-cell" style={{margin: '8px 0', paddingLeft: 20}}>
                {task.safetyGates.map(gate => <li key={gate}>{gate}</li>)}
              </ul>
              {task.launchHref && !clusterInventoryUnavailable
                ? <Link className="button small primary" href={task.launchHref}>Plan {task.title.toLowerCase()} <ArrowRight size={12} /></Link>
                : <p className="form-note">{clusterInventoryUnavailable ? 'Readiness is unknown while cluster inventory is unavailable.' : task.readinessNote}</p>}
            </article>
          ))}
        </div>
      </section>

      {unavailable && (
        <div className="banner warning" role="alert">
          <AlertTriangle size={15} />
          <span>Maintenance history is temporarily unavailable. Refresh or check API connectivity.</span>
        </div>
      )}

      <div className="toolbar">
        <Link
          className={`button small ${query.filter !== 'approval' ? 'primary' : ''}`}
          href="/campaigns"
        >
          All runs ({runs.length})
        </Link>
        <Link
          className={`button small ${query.filter === 'approval' ? 'primary' : ''}`}
          href="/campaigns?filter=approval"
        >
          <CheckCheck size={13} />
          Awaiting approval ({awaitingApprovalCount})
        </Link>
        <span className="spacer" />
        <Link className="table-link" href="/fleet?tab=clusters">
          Check cluster readiness <ArrowRight size={12} />
        </Link>
      </div>

      <section className="card">
        <div className="table-wrap">
          {items.length > 0 ? (
            <table>
              <thead>
                <tr>
                  <th>Maintenance run</th>
                  <th>Operation</th>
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
                    <td>{actionLabels[run.spec.action] ?? run.spec.action}</td>
                    <td>
                      <Status value={run.phase} />
                      {run.reason && <div className="secondary-cell">{run.reason}</div>}
                    </td>
                    <td>
                      <span className="primary-cell monospace">
                        {run.progress.succeeded} / {run.progress.total}
                      </span>
                      <div className="secondary-cell">
                        {run.progress.active > 0 ? `${run.progress.active} active` : 'Idle'}
                        {run.progress.failedAttempts > 0 ? ` · ${run.progress.failedAttempts} failed` : ''}
                      </div>
                    </td>
                    <td className="secondary-cell">
                      {run.spec.windows[0] ? date(run.spec.windows[0].start) : '—'}
                    </td>
                    <td className="secondary-cell">{relative(run.updatedAt)}</td>
                    <td style={{textAlign: 'right'}}>
                      <Link className="table-link" href={`/campaigns/${run.id}`}>
                        Monitor <ArrowRight size={12} />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <EmptyState
              title={query.filter === 'approval' ? 'No maintenance runs awaiting approval' : 'No maintenance runs yet'}
              description={
                query.filter === 'approval'
                  ? 'Pending independent approval requests will appear here.'
                  : 'Select a target cluster to assess readiness or schedule policy-gated maintenance.'
              }
              icon={<Wrench size={16} />}
              action={
                canPlan && query.filter !== 'approval' ? (
                  <Link className="button primary" href="/campaigns/new">
                    <Plus size={14} />
                    Schedule maintenance
                  </Link>
                ) : undefined
              }
            />
          )}
        </div>
        <div className="table-foot">
          <span>Showing {items.length} maintenance run{items.length === 1 ? '' : 's'}</span>
          <span>Progress comes from durable signed operation reports</span>
        </div>
      </section>
    </Shell>
  )
}
