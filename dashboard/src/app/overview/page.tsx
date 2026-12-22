import Link from 'next/link'
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ClipboardCheck,
  HardDrive,
  Plus,
  Server,
  ShieldAlert,
  Wrench,
} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {EmptyState, PageHeader, StatTile} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {Campaign, Cluster, FleetPodObservation, FleetWorkloadPage, Page, Summary} from '../../lib/types'
import {relative, shortID} from '../../lib/format'
import {fleetConnectivity} from '../../lib/fleet-connectivity'
import {hasCompleteCurrentWorkloadCoverage} from '../../lib/workload-scope'
import {aggregateWorkloadIssues} from '../../lib/workload-aggregation'
import {isFreshActivePodObservation} from '../../lib/workload-scope'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Overview'}

type LoadResult<T> = {value: T | null; failed: boolean}
async function load<T>(
  session: Awaited<ReturnType<typeof requireSession>>,
  path: string,
): Promise<LoadResult<T>> {
  try {
    return {value: await api<T>(session, path), failed: false}
  } catch {
    return {value: null, failed: true}
  }
}

const terminalPhases = ['Succeeded', 'Failed', 'Cancelled', 'CompletedWithFailures']

type AttentionItem = {
  id: string
  severity: 'danger' | 'warning'
  title: string
  detail: string
  nextStep: string
  href: string
}

export default async function Overview() {
  const session = await requireSession()
  const [summaryLoad, campaignLoad, clusterLoad, workloadLoad] = await Promise.all([
    load<Summary>(session, '/summary'),
    load<Page<Campaign>>(session, '/campaigns?limit=12'),
    load<Page<Cluster>>(session, '/dashboard/clusters?limit=8'),
    load<FleetWorkloadPage>(session, '/workloads/pods?limit=100&offset=0&issueState=Active'),
  ])

  const summary = summaryLoad.value
  const connectivity = summary ? fleetConnectivity(summary) : null
  const campaigns = campaignLoad.value?.items ?? []
  const clusters = clusterLoad.value?.items ?? []
  const activeMaintenance = campaigns.filter(item => !terminalPhases.includes(item.phase))
  const awaitingApproval = activeMaintenance.filter(item => item.phase === 'AwaitingApproval')

  const workload = workloadLoad.value?.summary
  const workloadComplete = hasCompleteCurrentWorkloadCoverage(workload)
  const affectedPods = workload ? (workload.affectedPods ?? workload.unhealthyPods) : 0
  const observedIssuePods = workloadLoad.value?.items ?? []
  const currentIssuePods = observedIssuePods.filter(isFreshActivePodObservation)
  const historicalIssuePods = observedIssuePods.filter(pod => !isFreshActivePodObservation(pod) && pod.issues.some(issue => issue.state === 'Active'))
  const workloadIssueGroups = aggregateWorkloadIssues(currentIssuePods)
  const nodeIssues = summary ? summary.degradedNodes + summary.unhealthyNodes + summary.unknownNodes : 0

  const attentionQueue: AttentionItem[] = []
  if (summary && (summary.expiredIdentities ?? 0) > 0) {
    attentionQueue.push({
      id: 'expired-identities',
      severity: 'danger',
      title: `${summary.expiredIdentities} expired Agent identit${summary.expiredIdentities === 1 ? 'y' : 'ies'}`,
      detail: 'Normal renewal cannot authenticate an expired identity. Do not recreate the registration.',
      nextStep: 'Start recovery',
      href: '/fleet?tab=clusters',
    })
  }
  if (summary && summary.disconnectedClusters > 0) {
    attentionQueue.push({
      id: 'disconnected-clusters',
      severity: connectivity?.allDisconnected ? 'danger' : 'warning',
      title: `${summary.disconnectedClusters} cluster${summary.disconnectedClusters === 1 ? '' : 's'} disconnected or stale`,
      detail: 'Current node and workload health cannot be verified until fresh agent reports resume.',
      nextStep: 'Inspect clusters',
      href: '/fleet?tab=clusters',
    })
  }
  if (summary && summary.blockedOperations > 0) {
    attentionQueue.push({
      id: 'blocked-ops',
      severity: 'danger',
      title: `${summary.blockedOperations} maintenance operation${summary.blockedOperations === 1 ? '' : 's'} blocked`,
      detail: 'Stopped by local safety gates or missing prerequisites.',
      nextStep: 'Review blockers',
      href: '/recovery?phase=Blocked',
    })
  }
  if (summary && summary.failedOperations > 0) {
    attentionQueue.push({
      id: 'failed-ops',
      severity: 'danger',
      title: `${summary.failedOperations} failed maintenance operation${summary.failedOperations === 1 ? '' : 's'}`,
      detail: 'Inspect durable checkpoints and cluster-local recovery status before retrying.',
      nextStep: 'Review failures',
      href: '/recovery?phase=Failed',
    })
  }
  if (awaitingApproval.length > 0) {
    attentionQueue.push({
      id: 'pending-approvals',
      severity: 'warning',
      title: `${awaitingApproval.length} maintenance run${awaitingApproval.length === 1 ? '' : 's'} awaiting approval`,
      detail: 'Independent authorization is required before execution can proceed.',
      nextStep: 'Review approvals',
      href: '/campaigns?filter=approval',
    })
  }
  if (workload && affectedPods > 0) {
    attentionQueue.push({
      id: 'affected-workloads',
      severity: workloadComplete ? 'danger' : 'warning',
      title: workloadComplete
        ? `${workload.affectedWorkloads ?? 'Unknown'} affected workload${workload.affectedWorkloads === 1 ? '' : 's'} (${affectedPods} pods)`
        : `${affectedPods} last-observed workload issue${affectedPods === 1 ? '' : 's'} (current health unknown)`,
      detail: workloadComplete
        ? 'Active CrashLoopBackOff, OOMKilled, or NotReady observations detected.'
        : 'This count includes stale or incomplete cluster observations. It is historical context, not a verified current workload failure.',
      nextStep: 'Inspect workloads',
      href: workloadComplete ? '/workloads?issueState=Active' : '/workloads?issueState=All',
    })
  }
  if (summary && nodeIssues > 0 && !connectivity?.allDisconnected) {
    attentionQueue.push({
      id: 'node-issues',
      severity: summary.unhealthyNodes > 0 ? 'danger' : 'warning',
      title: `${nodeIssues} node${nodeIssues === 1 ? '' : 's'} not Ready, under pressure, or unknown`,
      detail: `${summary.unhealthyNodes} not Ready · ${summary.degradedNodes} under pressure · ${summary.unknownNodes} unknown`,
      nextStep: 'Inspect nodes',
      href: '/fleet?tab=nodes',
    })
  }
  if (workload && !workloadComplete) {
    attentionQueue.push({
      id: 'workload-incomplete',
      severity: 'warning',
      title: 'Workload observation coverage is incomplete',
      detail: `${workload.staleClusters} stale · ${workload.incompleteClusters} incomplete clusters. Unknown is not healthy.`,
      nextStep: 'Check coverage',
      href: '/workloads?health=Unknown&issueState=All',
    })
  }

  const topAttention = attentionQueue.slice(0, 5)
  const hasPartialFailure = summaryLoad.failed || campaignLoad.failed || clusterLoad.failed || workloadLoad.failed

  const clustersValue = summary && connectivity
    ? `${connectivity.connectedClusters} / ${connectivity.registeredClusters}`
    : '—'
  const clustersTone = !summary || !connectivity
    ? 'neutral'
    : connectivity.registeredClusters === 0
      ? 'neutral'
      : connectivity.allDisconnected
        ? 'critical'
        : connectivity.disconnectedClusters > 0
          ? 'warning'
          : 'healthy'

  const nodesValue = !summary
    ? '—'
    : connectivity?.allDisconnected
      ? 'Unknown'
      : `${summary.healthyNodes} / ${summary.nodes}`
  const nodesTone = !summary
    ? 'neutral'
    : connectivity?.allDisconnected || summary.unhealthyNodes > 0
      ? 'critical'
      : summary.degradedNodes > 0 || summary.unknownNodes > 0
        ? 'warning'
        : summary.nodes > 0
          ? 'healthy'
          : 'neutral'

  const attentionCount = summaryLoad.failed && workloadLoad.failed
    ? 'Unknown'
    : attentionQueue.length
  const attentionTone = summaryLoad.failed || attentionQueue.some(item => item.severity === 'danger')
    ? 'critical'
    : attentionQueue.length > 0
      ? 'warning'
      : 'healthy'

  const maintenanceValue = summary ? summary.activeCampaigns : '—'
  const maintenanceTone = !summary
    ? 'neutral'
    : summary.blockedOperations > 0 || summary.failedOperations > 0
      ? 'critical'
      : awaitingApproval.length > 0
        ? 'warning'
        : summary.activeCampaigns > 0
          ? 'accent'
          : 'neutral'

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Operations Console / Overview"
        title="Infrastructure overview"
        subtitle="Real-time fleet connectivity, node readiness, maintenance safety gates, and immediate actions."
        meta={
          <>
            <span>Latest Agent report: <strong className="monospace">{summary ? summary.latestAgentReportAt ? relative(summary.latestAgentReportAt) : 'Never received' : 'Unavailable'}</strong></span>
            {summary && summary.retainedReservations > 0 && (
              <Status value="Warning" label={`${summary.retainedReservations} held reservations`} />
            )}
          </>
        }
        actions={
          <Link className="button primary" href="/connect-cluster">
            <Plus size={14} />
            Connect cluster
          </Link>
        }
      />

      <div className="quick-actions-bar" role="region" aria-label="Quick actions">
        <span className="quick-actions-label">Quick actions</span>
        <Link className="quick-action-link" href="/fleet?tab=clusters">
          <ClipboardCheck size={13} aria-hidden="true" />
          Assess readiness
        </Link>
        <Link className="quick-action-link" href="/campaigns/new">
          <Wrench size={13} aria-hidden="true" />
          Schedule maintenance
        </Link>
        <Link className="quick-action-link" href="/audit">
          <Activity size={13} aria-hidden="true" />
          View audit
        </Link>
        <Link className="quick-action-link" href="/workloads?issueState=Active">
          <HardDrive size={13} aria-hidden="true" />
          Inspect workloads
        </Link>
      </div>

      {hasPartialFailure && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>Some console data could not be loaded. Affected sections are marked unavailable; missing data is never treated as healthy or empty.</span>
        </div>
      )}

      {connectivity?.allDisconnected && (
        <div className="banner error" role="alert">
          <ShieldAlert size={15} aria-hidden="true" />
          <span>
            <strong>Fleet health is unknown.</strong> All {connectivity.registeredClusters} registered clusters are disconnected or stale. Restore connectivity or run authorized identity recovery before evaluating maintenance.{' '}
            <Link className="table-link" href="/fleet?tab=clusters">Inspect clusters</Link>
          </span>
        </div>
      )}

      {summary && (summary.expiredIdentities ?? 0) > 0 && (
        <div className="banner error" role="alert">
          <ShieldAlert size={15} aria-hidden="true" />
          <span>
            <strong>{summary.expiredIdentities} Agent {summary.expiredIdentities === 1 ? 'identity has' : 'identities have'} expired.</strong> Use authorized registration recovery; do not re-enroll or recreate the cluster.{' '}
            <Link className="table-link" href="/fleet?tab=clusters">Review affected clusters</Link>
          </span>
        </div>
      )}

      {summary && (summary.expiringIdentities ?? 0) > 0 && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>
            <strong>{summary.expiringIdentities} Agent {summary.expiringIdentities === 1 ? 'identity expires' : 'identities expire'} within 24 hours.</strong> Verify agent renewal health and Hub reachability.
          </span>
        </div>
      )}

      <div className="metrics-grid overview-metrics">
        <StatTile
          label="Connected clusters"
          value={clustersValue}
          detail={
            connectivity
              ? `${connectivity.connectedClusters} connected · ${connectivity.disconnectedClusters} disconnected or stale`
              : 'Cluster summary unavailable'
          }
          icon={<Server size={14} />}
          tone={clustersTone}
          href="/fleet?tab=clusters"
        />
        <StatTile
          label="Reporting nodes"
          value={nodesValue}
          detail={
            summary
              ? `${summary.degradedNodes} pressure · ${summary.unhealthyNodes} not Ready · ${summary.unknownNodes} unknown`
              : 'Node summary unavailable'
          }
          icon={<CheckCircle2 size={14} />}
          tone={nodesTone}
          href="/fleet?tab=nodes"
        />
        <StatTile
          label="Needs attention"
          value={attentionCount}
          detail={
            attentionQueue.length > 0
              ? `${attentionQueue.filter(i => i.severity === 'danger').length} critical · ${attentionQueue.filter(i => i.severity === 'warning').length} warnings`
              : workloadComplete && !summaryLoad.failed
                ? 'No active issues in fresh observations'
                : 'Coverage incomplete or unavailable'
          }
          icon={<AlertTriangle size={14} />}
          tone={attentionTone}
          href={topAttention[0]?.href ?? '/workloads?issueState=Active'}
        />
        <StatTile
          label="Active maintenance"
          value={maintenanceValue}
          detail={
            summary
              ? `${awaitingApproval.length} awaiting approval · ${summary.blockedOperations} blocked · ${summary.failedOperations} failed`
              : 'Maintenance summary unavailable'
          }
          icon={<Wrench size={14} />}
          tone={maintenanceTone}
          href="/campaigns"
        />
      </div>

      <section className="card attention-card" aria-labelledby="attention-heading">
        <div className="card-head">
          <div>
            <h2 id="attention-heading" className="card-title">Actionable queue</h2>
            <div className="card-description">Top items requiring operator review, ordered by operational impact</div>
          </div>
          {attentionQueue.length > 5 && (
            <span className="secondary-cell">Showing top 5 of {attentionQueue.length}</span>
          )}
        </div>
        <div className="attention-list">
          {summaryLoad.failed && workloadLoad.failed ? (
            <EmptyState
              title="Attention queue unavailable"
              description="Refresh or check API connectivity; missing data is not treated as healthy."
              icon={<AlertTriangle size={16} />}
            />
          ) : topAttention.length > 0 ? (
            topAttention.map(item => (
              <Link className="attention-item" key={item.id} href={item.href}>
                <span className={`attention-icon ${item.severity}`}>
                  {item.severity === 'danger' ? <ShieldAlert size={14} /> : <AlertTriangle size={14} />}
                </span>
                <span className="attention-copy">
                  <strong>{item.title}</strong>
                  <small>{item.detail}</small>
                </span>
                <span className="attention-cta">
                  {item.nextStep}
                  <ArrowRight size={13} aria-hidden="true" />
                </span>
              </Link>
            ))
          ) : (
            <EmptyState
              title={summary?.clusters === 0 ? 'No clusters connected yet' : 'No immediate blockers observed'}
              description={
                summary?.clusters === 0
                  ? 'Connect your first Kubernetes cluster to observe node health, workload status, and maintenance readiness.'
                  : 'All current complete observations are healthy. Local operator checks remain authoritative before maintenance.'
              }
              icon={summary?.clusters === 0 ? <Server size={16} /> : <CheckCircle2 size={16} />}
              action={
                summary?.clusters === 0 ? (
                  <Link className="button primary" href="/connect-cluster">
                    <Plus size={14} />
                    Connect cluster
                  </Link>
                ) : undefined
              }
            />
          )}
        </div>
      </section>

      <section className="card" aria-labelledby="workload-summary-heading">
        <div className="card-head">
          <div>
            <h2 id="workload-summary-heading" className="card-title">Current workload issues</h2>
            <div className="card-description">Fresh issue observations grouped by cluster, namespace, controller, and Kubernetes identity.</div>
          </div>
          <Link className="table-link" href="/workloads?issueState=Active">Inspect workloads <ArrowRight size={12} /></Link>
        </div>
        {workloadLoad.failed ? (
          <div className="card-body"><div className="banner warning">Workload detail is unavailable; no current issue groups are inferred.</div></div>
        ) : workloadIssueGroups.length === 0 ? (
          <div className="card-body">
            <EmptyState
              title={historicalIssuePods.length > 0 ? 'Current workload health is unknown' : workloadComplete ? 'No current workload issues observed' : 'Current workload health is unknown'}
              description={historicalIssuePods.length > 0
                ? `${historicalIssuePods.length} active issue record${historicalIssuePods.length === 1 ? '' : 's'} come from stale or disconnected observations and are historical context, not current failures.`
                : workloadComplete ? 'Fresh connected reports contain no active workload issues.' : 'Fresh, complete reports are required before workload health can be confirmed.'}
              icon={<ShieldAlert size={16} />}
            />
          </div>
        ) : (
          <div className="card-body">
            {historicalIssuePods.length > 0 && (
              <div className="banner warning" role="status">
                {historicalIssuePods.length} active issue record{historicalIssuePods.length === 1 ? '' : 's'} from stale or disconnected clusters remain historical context and are excluded from current workload health.
              </div>
            )}
            {workloadIssueGroups.slice(0, 6).map(group => (
              <details className="event" key={group.id} style={{display: 'block', padding: '12px 0', borderBottom: '1px solid var(--border)'}}>
                <summary style={{cursor: 'pointer', listStyle: 'none'}}>
                  <span className="event-title"><Status value={group.impact === 'Available' ? 'Warning' : group.impact === 'Unavailable' ? 'Critical' : group.impact === 'Degraded' ? 'Warning' : 'Unknown'} /> {group.kind}/{group.name} · {group.podCount} affected pod{group.podCount === 1 ? '' : 's'}</span>
                  <span className="event-meta">{group.clusterName} / {group.namespace} · {group.impact === 'Unknown' ? 'Current impact unknown' : group.impact} · {group.severity}{!group.identityComplete ? ' · owner UID unavailable' : ''}</span>
                </summary>
                <div style={{padding: '10px 0 0 24px'}}>
                  <div className="event-meta">Issue classifications: {group.issueCodes.join(', ')}{group.nodes.length ? ` · Nodes: ${group.nodes.join(', ')}` : ''}</div>
                  <ul style={{margin: '8px 0 0', paddingLeft: 18}}>
                    {group.pods.map((pod: FleetPodObservation) => (
                      <li key={`${pod.clusterId}/${pod.uid}`}>
                        <Link className="table-link" href={`/workloads/pods/${encodeURIComponent(pod.uid)}?clusterId=${encodeURIComponent(pod.clusterId)}&namespace=${encodeURIComponent(pod.namespace)}&name=${encodeURIComponent(pod.name)}`}>{pod.name}</Link>
                        {' · '}{pod.nodeName || 'unscheduled'} · {pod.phase}{pod.reason ? ` / ${pod.reason}` : ''}
                      </li>
                    ))}
                  </ul>
                </div>
              </details>
            ))}
            {(workloadLoad.value?.total ?? 0) > observedIssuePods.length && (
              <div className="form-note">Showing {observedIssuePods.length} of {workloadLoad.value?.total} issue-bearing pod records; fleet summary counts remain server-side.</div>
            )}
          </div>
        )}
      </section>

      <div className="grid-two">
        <section className="card" aria-labelledby="clusters-heading">
          <div className="card-head">
            <div>
              <h2 id="clusters-heading" className="card-title">Managed clusters</h2>
              <div className="card-description">Connection health, Kubernetes version, and report freshness</div>
            </div>
            <Link className="table-link" href="/fleet?tab=clusters">
              All clusters <ArrowRight size={12} />
            </Link>
          </div>
          {clusterLoad.failed ? (
            <div className="card-body">
              <div className="banner warning">Cluster inventory is temporarily unavailable.</div>
            </div>
          ) : clusters.length === 0 ? (
            <EmptyState
              title="No clusters registered"
              description="Install the outbound Kordex agent on a cluster to begin read-only observation."
              action={<Link className="button primary small" href="/connect-cluster"><Plus size={13} />Connect cluster</Link>}
            />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Cluster</th>
                    <th>Connection</th>
                    <th>Identity</th>
                    <th>Kubernetes</th>
                    <th>Last report</th>
                  </tr>
                </thead>
                <tbody>
                  {clusters.map(cluster => (
                    <tr key={cluster.id}>
                      <td>
                        <Link className="primary-cell row-link" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>
                          {cluster.name}
                        </Link>
                        <div className="secondary-cell monospace">{cluster.provider} · {shortID(cluster.id)}</div>
                      </td>
                      <td>
                        <Status value={cluster.connected ? 'Connected' : 'Disconnected'} />
                      </td>
                      <td>
                        <Status value={cluster.agentIdentityStatus ?? 'Unknown'} />
                        {cluster.agentRenewalStatus && <Status value={cluster.agentRenewalStatus} />}
                      </td>
                      <td className="monospace">{cluster.kubernetesVersion || '—'}</td>
                      <td className="secondary-cell">{relative(cluster.observedAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <div className="stack">
          <section className="card" aria-labelledby="node-health-heading">
            <div className="card-head">
              <div>
                <h2 id="node-health-heading" className="card-title">Node readiness</h2>
                <div className="card-description">Distribution from fresh agent reports</div>
              </div>
              <Link className="table-link" href="/fleet?tab=nodes">
                Nodes <ArrowRight size={12} />
              </Link>
            </div>
            <div className="card-body">
              {!summary ? (
                <div className="banner warning">Node readiness summary unavailable.</div>
              ) : summary.nodes === 0 && !connectivity?.allDisconnected ? (
                <EmptyState
                  title="No node inventory yet"
                  description="Nodes appear automatically after a connected cluster agent reports."
                />
              ) : (
                <>
                  {(
                    [
                      ['Ready', summary.healthyNodes, 'var(--success)'],
                      ['Under pressure', summary.degradedNodes, 'var(--warning)'],
                      ['Not Ready', summary.unhealthyNodes, 'var(--critical)'],
                      ['Unknown / stale', summary.unknownNodes, 'var(--unknown)'],
                    ] as const
                  ).map(([label, count, color]) => (
                    <div className="health-row" key={label}>
                      <div className="health-label">{label}</div>
                      <div className="track">
                        <div
                          className="track-fill"
                          style={{
                            background: color,
                            width: `${summary.nodes ? Math.max(count ? 3 : 0, (count / summary.nodes) * 100) : 0}%`,
                          }}
                        />
                      </div>
                      <div className="health-number">{count.toLocaleString()}</div>
                    </div>
                  ))}
                </>
              )}
            </div>
          </section>

          <section className="card" aria-labelledby="maintenance-heading">
            <div className="card-head">
              <div>
                <h2 id="maintenance-heading" className="card-title">Active maintenance</h2>
                <div className="card-description">In-flight runs and pending approvals</div>
              </div>
              <Link className="table-link" href="/campaigns">
                All runs <ArrowRight size={12} />
              </Link>
            </div>
            <div className="card-body">
              {campaignLoad.failed ? (
                <div className="banner warning">Maintenance status unavailable.</div>
              ) : activeMaintenance.length === 0 ? (
                <EmptyState
                  title="No active maintenance"
                  description="All clusters are idle. Assess readiness or schedule a safe maintenance run."
                  action={<Link className="button small" href="/campaigns/new"><Wrench size={13} />Schedule maintenance</Link>}
                />
              ) : (
                activeMaintenance.slice(0, 4).map((run, index) => (
                  <Link className="rollout-item" href={`/campaigns/${run.id}`} key={run.id}>
                    <span className={`rollout-step ${run.progress.succeeded ? 'done' : ''}`}>{index + 1}</span>
                    <span>
                      <span className="rollout-name" style={{display: 'block'}}>{run.spec.name}</span>
                      <span className="rollout-meta">
                        {run.progress.succeeded}/{run.progress.total} nodes complete
                      </span>
                    </span>
                    <Status value={run.phase} />
                  </Link>
                ))
              )}
            </div>
          </section>
        </div>
      </div>
    </Shell>
  )
}
