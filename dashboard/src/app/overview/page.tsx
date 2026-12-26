import Link from 'next/link'
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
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
import type {Audit, Campaign, Cluster, FleetPodObservation, FleetWorkloadPage, Page, Summary} from '../../lib/types'
import {formatClusterDistribution, relative, shortID} from '../../lib/format'
import {assessClusterRecovery} from '../../lib/agent-recovery'
import {fleetConnectivity} from '../../lib/fleet-connectivity'
import {hasCompleteCurrentWorkloadCoverage, isFreshActivePodObservation} from '../../lib/workload-scope'
import {aggregateWorkloadIssues, describeWorkloadImpact} from '../../lib/workload-aggregation'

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

const auditLabels: Record<string, string> = {
  'agent.enrolled': 'Cluster agent enrolled',
  'agent.rotated': 'Agent key rotated',
  'agent.revoked': 'Agent identity revoked',
  'cluster.created': 'Cluster registered',
  'campaign.created': 'Operation draft created',
  'campaign.started': 'Operation started',
  'campaign.approved': 'Operation stage approved',
  'campaign.rejected': 'Operation rejected',
  'operation.blocked': 'Operation blocked by safety gate',
  'operation.succeeded': 'Node operation succeeded',
  'operation.failed': 'Node operation failed',
  'concurrency.updated': 'Concurrency policy updated',
}

function friendlyAuditAction(action: string): string {
  return auditLabels[action] ?? action.replaceAll('.', ' · ').replaceAll('_', ' ')
}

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
  const [summaryLoad, campaignLoad, clusterLoad, workloadLoad, auditLoad] = await Promise.all([
    load<Summary>(session, '/summary'),
    load<Page<Campaign>>(session, '/campaigns?limit=12'),
    load<Page<Cluster>>(session, '/dashboard/clusters?limit=10'),
    load<FleetWorkloadPage>(session, '/workloads/pods?limit=100&offset=0&issueState=Active'),
    load<Page<Audit>>(session, '/audit?limit=6'),
  ])

  const summary = summaryLoad.value
  const connectivity = summary ? fleetConnectivity(summary) : null
  const campaigns = campaignLoad.value?.items ?? []
  const clusters = clusterLoad.value?.items ?? []
  const recentAudit = auditLoad.value?.items ?? []
  const activeMaintenance = campaigns.filter(item => !terminalPhases.includes(item.phase))
  const awaitingApproval = activeMaintenance.filter(item => item.phase === 'AwaitingApproval')

  const workload = workloadLoad.value?.summary
  const workloadComplete = hasCompleteCurrentWorkloadCoverage(workload)
  const affectedPods = workload ? (workload.affectedPods ?? workload.unhealthyPods) : 0
  const observedIssuePods = workloadLoad.value?.items ?? []
  const currentIssuePods = observedIssuePods.filter(isFreshActivePodObservation)
  const historicalIssuePods = observedIssuePods.filter(
    pod => !isFreshActivePodObservation(pod) && pod.issues.some(issue => issue.state === 'Active'),
  )
  const workloadIssueGroups = aggregateWorkloadIssues(currentIssuePods)
  const nodeIssues = summary ? summary.degradedNodes + summary.unhealthyNodes + summary.unknownNodes : 0
  const allClustersLoaded = !clusterLoad.failed && summary !== null && clusters.length >= summary.clusters
  const atRiskExpiringClusters = allClustersLoaded
    ? clusters.filter(cluster => assessClusterRecovery(cluster).category === 'ExpiringSoon')
    : []
  const showFallbackExpiringBanner = !allClustersLoaded && Boolean(summary && (summary.expiringIdentities ?? 0) > 0)

  const attentionQueue: AttentionItem[] = []
  if (summary && (summary.expiredIdentities ?? 0) > 0) {
    attentionQueue.push({
      id: 'expired-identities',
      severity: 'danger',
      title: `${summary.expiredIdentities} expired Agent identit${summary.expiredIdentities === 1 ? 'y' : 'ies'}`,
      detail: 'Normal renewal cannot authenticate an expired identity. Use audited identity recovery.',
      nextStep: 'Recover identity',
      href: '/clusters',
    })
  }
  if (summary && summary.disconnectedClusters > 0) {
    attentionQueue.push({
      id: 'disconnected-clusters',
      severity: connectivity?.allDisconnected ? 'danger' : 'warning',
      title: `${summary.disconnectedClusters} cluster${summary.disconnectedClusters === 1 ? '' : 's'} disconnected or stale`,
      detail: 'Node and workload health remain unknown until fresh agent reports resume.',
      nextStep: 'Inspect clusters',
      href: '/clusters',
    })
  }
  if (summary && summary.blockedOperations > 0) {
    attentionQueue.push({
      id: 'blocked-ops',
      severity: 'danger',
      title: `${summary.blockedOperations} operation${summary.blockedOperations === 1 ? '' : 's'} blocked by safety gates`,
      detail: 'Stopped by local Operator disruption, storage, or prerequisite checks.',
      nextStep: 'Review blockers',
      href: '/recovery?phase=Blocked',
    })
  }
  if (summary && summary.failedOperations > 0) {
    attentionQueue.push({
      id: 'failed-ops',
      severity: 'danger',
      title: `${summary.failedOperations} failed operation${summary.failedOperations === 1 ? '' : 's'}`,
      detail: 'Verify durable checkpoints and cluster-local recovery before retrying.',
      nextStep: 'Review failures',
      href: '/recovery?phase=Failed',
    })
  }
  if (awaitingApproval.length > 0) {
    attentionQueue.push({
      id: 'pending-approvals',
      severity: 'warning',
      title: `${awaitingApproval.length} operation${awaitingApproval.length === 1 ? '' : 's'} awaiting approval`,
      detail: 'Independent authorization is required before execution can begin.',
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
        : `${affectedPods} last-observed workload issue${affectedPods === 1 ? '' : 's'} (coverage incomplete)`,
      detail: workloadComplete
        ? 'Active CrashLoopBackOff, OOMKilled, or NotReady observations detected.'
        : 'Includes stale or disconnected cluster records; historical context, not verified current failure.',
      nextStep: 'Inspect workloads',
      href: workloadComplete ? '/workloads?issueState=Active' : '/workloads?issueState=All',
    })
  }
  if (summary && nodeIssues > 0 && !connectivity?.allDisconnected) {
    attentionQueue.push({
      id: 'node-issues',
      severity: summary.unhealthyNodes > 0 ? 'danger' : 'warning',
      title: `${nodeIssues} node${nodeIssues === 1 ? '' : 's'} not Ready, under pressure, or unknown`,
      detail: `${summary.unhealthyNodes} not Ready · ${summary.degradedNodes} pressure · ${summary.unknownNodes} unknown`,
      nextStep: 'Inspect nodes',
      href: '/nodes',
    })
  }
  if (workload && !workloadComplete) {
    attentionQueue.push({
      id: 'workload-incomplete',
      severity: 'warning',
      title: 'Workload observation coverage incomplete',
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

  const attentionCount = summaryLoad.failed && workloadLoad.failed ? 'Unknown' : attentionQueue.length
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
        eyebrow="Fleet Control / Overview"
        title="Fleet overview"
        subtitle="Unified health, connectivity, safety gates, and operational status across your Kubernetes fleet."
        meta={
          <>
            <span>
              Latest Agent report:{' '}
              <strong className="monospace">
                {summary ? (summary.latestAgentReportAt ? relative(summary.latestAgentReportAt) : 'Never received') : 'Unavailable'}
              </strong>
            </span>
            {summary && summary.retainedReservations > 0 && (
              <Status value="Warning" label={`${summary.retainedReservations} held reservations`} />
            )}
          </>
        }
        actions={
          <>
            <Link className="button" href="/readiness">
              Readiness &amp; dry-run
            </Link>
            {['operator', 'administrator'].includes(session.role) && (
              <Link className="button" href="/campaigns/new">
                <Wrench size={14} />
                Schedule operation
              </Link>
            )}
            {['operator', 'administrator'].includes(session.role) && (
              <Link className="button primary" href="/connect-cluster">
                <Plus size={14} />
                Connect cluster
              </Link>
            )}
          </>
        }
      />

      {hasPartialFailure && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>Some console telemetry is unavailable. Missing data is shown as unknown and never treated as healthy.</span>
        </div>
      )}

      {connectivity?.allDisconnected && (
        <div className="banner error" role="alert">
          <ShieldAlert size={15} aria-hidden="true" />
          <span>
            <strong>Fleet health is unknown.</strong> All {connectivity.registeredClusters} registered clusters are disconnected or stale. Restore agent connectivity or run authorized identity recovery before planning operations.{' '}
            <Link className="table-link" href="/clusters">Inspect clusters</Link>
          </span>
        </div>
      )}

      {atRiskExpiringClusters.length > 0 && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>
            <strong>
              {atRiskExpiringClusters.length} Agent {atRiskExpiringClusters.length === 1 ? 'identity requires' : 'identities require'} renewal attention
            </strong>{' '}
            (renewal authority degraded/unconfigured or communication key expiry imminent).{' '}
            <Link className="table-link" href="/recovery">Review renewal status</Link>
          </span>
        </div>
      )}

      {showFallbackExpiringBanner && summary && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>
            <strong>{summary.expiringIdentities} Agent {summary.expiringIdentities === 1 ? 'identity expires' : 'identities expire'} within 24 hours.</strong> Routine short-lived key rotation is normal when renewal authority is valid; inspect <Link className="table-link" href="/clusters">Clusters</Link> to verify renewal status.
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
          href="/clusters"
        />
        <StatTile
          label="Ready nodes"
          value={nodesValue}
          detail={
            summary
              ? `${summary.degradedNodes} pressure · ${summary.unhealthyNodes} not Ready · ${summary.unknownNodes} unknown`
              : 'Node summary unavailable'
          }
          icon={<CheckCircle2 size={14} />}
          tone={nodesTone}
          href="/nodes"
        />
        <StatTile
          label="Needs attention"
          value={attentionCount}
          detail={
            attentionQueue.length > 0
              ? `${attentionQueue.filter(i => i.severity === 'danger').length} critical · ${attentionQueue.filter(i => i.severity === 'warning').length} warnings`
              : workloadComplete && !summaryLoad.failed
                ? 'All fresh observations healthy'
                : 'Coverage incomplete or unavailable'
          }
          icon={<AlertTriangle size={14} />}
          tone={attentionTone}
          href={topAttention[0]?.href ?? '/workloads?issueState=Active'}
        />
        <StatTile
          label="Active operations"
          value={maintenanceValue}
          detail={
            summary
              ? `${awaitingApproval.length} awaiting approval · ${summary.blockedOperations} blocked · ${summary.failedOperations} failed`
              : 'Operations summary unavailable'
          }
          icon={<Wrench size={14} />}
          tone={maintenanceTone}
          href="/campaigns"
        />
      </div>

      {/* Primary Above-the-Fold Grid: Managed Clusters + Actionable Attention Queue */}
      <div className="grid-two">
        <section className="card" aria-labelledby="clusters-heading">
          <div className="card-head">
            <div>
              <h2 id="clusters-heading" className="card-title">Cluster fleet health</h2>
              <div className="card-description">Live connectivity, identity state, distribution, and report freshness</div>
            </div>
            <Link className="table-link" href="/clusters">
              All clusters <ArrowRight size={12} />
            </Link>
          </div>
          {clusterLoad.failed ? (
            <div className="card-body">
              <div className="banner warning">Cluster inventory is temporarily unavailable.</div>
            </div>
          ) : clusters.length === 0 ? (
            <EmptyState
              title="No clusters connected yet"
              description="Install the read-only outbound Kordex agent on a Kubernetes cluster to begin fleet observation."
              icon={<Server size={16} />}
              action={<Link className="button primary small" href="/connect-cluster"><Plus size={13} />Connect cluster</Link>}
            />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Cluster</th>
                    <th>Status</th>
                    <th>Kubernetes</th>
                    <th>Last report</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {clusters.map(cluster => (
                    <tr key={cluster.id}>
                      <td>
                        <Link className="primary-cell row-link" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>
                          {cluster.name}
                        </Link>
                        <div className="secondary-cell monospace">
                          {formatClusterDistribution(cluster.compatibility?.distributionHints?.[0], cluster.provider)} · {shortID(cluster.id)}
                        </div>
                      </td>
                      <td>
                        <div style={{display: 'flex', flexWrap: 'wrap', gap: 5, alignItems: 'center'}}>
                          <Status value={cluster.connected ? 'Connected' : 'Disconnected'} />
                          {cluster.agentIdentityStatus && cluster.agentIdentityStatus !== 'Valid' && (
                            <Status value={cluster.agentIdentityStatus} />
                          )}
                        </div>
                      </td>
                      <td className="monospace table-nowrap">{cluster.kubernetesVersion || 'Unknown'}</td>
                      <td className="secondary-cell table-nowrap">{relative(cluster.observedAt)}</td>
                      <td style={{textAlign: 'right'}} className="table-nowrap">
                        {cluster.agentIdentityStatus === 'Expired' && cluster.agentRenewalStatus !== 'RenewalPending' ? (
                          <Link className="table-link" href={`/recovery/identity?clusterId=${encodeURIComponent(cluster.id)}`}>
                            Recover <ArrowRight size={12} />
                          </Link>
                        ) : (
                          <Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>
                            Inspect <ArrowRight size={12} />
                          </Link>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <div className="stack">
          <section className="card" aria-labelledby="attention-heading">
            <div className="card-head">
              <div>
                <h2 id="attention-heading" className="card-title">Needs attention</h2>
                <div className="card-description">Prioritized blockers, expired keys, and pending approvals</div>
              </div>
              {attentionQueue.length > 0 && (
                <Status value={attentionQueue.some(i => i.severity === 'danger') ? 'Critical' : 'Warning'} label={`${attentionQueue.length} open`} />
              )}
            </div>
            <div className="attention-list">
              {summaryLoad.failed && workloadLoad.failed ? (
                <EmptyState
                  title="Attention queue unavailable"
                  description="Refresh or check API connectivity; missing data is never treated as healthy."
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
                  title={summary?.clusters === 0 ? 'Ready to onboard clusters' : 'No immediate blockers'}
                  description={
                    summary?.clusters === 0
                      ? 'Connect your first Kubernetes cluster to observe readiness and safety gates.'
                      : 'All current complete observations are clear. Local operator checks remain authoritative.'
                  }
                  icon={summary?.clusters === 0 ? <Server size={16} /> : <CheckCircle2 size={16} />}
                />
              )}
            </div>
          </section>

          <section className="card" aria-labelledby="node-health-heading">
            <div className="card-head">
              <div>
                <h2 id="node-health-heading" className="card-title">Node readiness</h2>
                <div className="card-description">Distribution from fresh agent telemetry</div>
              </div>
              <Link className="table-link" href="/nodes">
                All nodes <ArrowRight size={12} />
              </Link>
            </div>
            <div className="card-body">
              {!summary ? (
                <div className="banner warning">Node readiness summary unavailable.</div>
              ) : summary.nodes === 0 && !connectivity?.allDisconnected ? (
                <EmptyState
                  title="No node inventory yet"
                  description="Nodes appear automatically once connected cluster agents report."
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
        </div>
      </div>

      {/* Secondary Row: Current Workload Issues + Active Operations & Recent Activity */}
      <div className="grid-two">
        <section className="card" aria-labelledby="workload-summary-heading">
          <div className="card-head">
            <div>
              <h2 id="workload-summary-heading" className="card-title">Current workload issues</h2>
              <div className="card-description">Fresh active issues grouped by cluster, namespace, and controller identity</div>
            </div>
            <Link className="table-link" href="/workloads?issueState=Active">
              Workloads <ArrowRight size={12} />
            </Link>
          </div>
          {workloadLoad.failed ? (
            <div className="card-body">
              <div className="banner warning">Workload detail is unavailable; no current issue groups are inferred.</div>
            </div>
          ) : workloadIssueGroups.length === 0 ? (
            <div className="card-body">
              <EmptyState
                title={historicalIssuePods.length > 0 ? 'Current workload health is unknown' : workloadComplete ? 'No current workload issues observed' : 'Current workload health is unknown'}
                description={
                  historicalIssuePods.length > 0
                    ? `${historicalIssuePods.length} active issue record${historicalIssuePods.length === 1 ? '' : 's'} come from stale or disconnected observations and are historical context, not current failures.`
                    : workloadComplete
                      ? 'Fresh connected reports contain no active workload issues.'
                      : 'Fresh, complete reports are required before workload health can be confirmed.'
                }
                icon={<ShieldAlert size={16} />}
              />
            </div>
          ) : (
            <div className="card-body">
              {historicalIssuePods.length > 0 && (
                <div className="banner warning" role="status">
                  <AlertTriangle size={14} aria-hidden="true" />
                  <span>
                    {historicalIssuePods.length} active issue record{historicalIssuePods.length === 1 ? '' : 's'} from stale or disconnected clusters remain historical context and are excluded from current workload health.
                  </span>
                </div>
              )}
              {workloadIssueGroups.slice(0, 6).map(group => {
                const impactInfo = describeWorkloadImpact(group.impact, group.kind)
                return (
                <details className="event" key={group.id} style={{display: 'block', padding: '10px 0', borderBottom: '1px solid var(--border)'}}>
                  <summary style={{cursor: 'pointer', listStyle: 'none'}}>
                    <span className="event-title">
                      <Status
                        value={group.impact === 'Available' ? 'Warning' : group.impact === 'Unavailable' ? 'Critical' : group.impact === 'Degraded' ? 'Warning' : 'Unknown'}
                        label={group.impact === 'NoControllerEvidence' ? 'Controller unknown' : undefined}
                      />{' '}
                      {group.kind}/{group.name} · {group.podCount} affected pod{group.podCount === 1 ? '' : 's'}
                    </span>
                    <span className="event-meta" style={{display: 'block', marginTop: 3}}>
                      {group.clusterName} / {group.namespace} · Pod issues ({group.severity}): {group.issueCodes.join(', ')}
                    </span>
                    <span className="event-meta" style={{display: 'block', marginTop: 2}}>
                      {impactInfo.label}
                      {!group.identityComplete ? ' · owner UID unavailable' : ''}
                    </span>
                  </summary>
                  <div style={{padding: '8px 0 0 18px'}}>
                    <div className="event-meta">
                      Issues: {group.issueCodes.join(', ')}
                      {group.nodes.length ? ` · Nodes: ${group.nodes.join(', ')}` : ''}
                    </div>
                    {impactInfo.customControllerNote && (
                      <div className="event-meta" style={{marginTop: 4}}>
                        {impactInfo.customControllerNote}
                      </div>
                    )}
                    <ul style={{margin: '6px 0 0', paddingLeft: 18}}>
                      {group.pods.map((pod: FleetPodObservation) => (
                        <li key={`${pod.clusterId}/${pod.uid}`}>
                          <Link
                            className="table-link"
                            href={`/workloads/pods/${encodeURIComponent(pod.uid)}?clusterId=${encodeURIComponent(pod.clusterId)}&namespace=${encodeURIComponent(pod.namespace)}&name=${encodeURIComponent(pod.name)}`}
                          >
                            {pod.name}
                          </Link>
                          {' · '}{pod.nodeName || 'unscheduled'} · {pod.phase}{pod.reason ? ` / ${pod.reason}` : ''}
                        </li>
                      ))}
                    </ul>
                  </div>
                </details>
                )
              })}
              {(workloadLoad.value?.total ?? 0) > observedIssuePods.length && (
                <div className="form-note">
                  Showing {observedIssuePods.length} of {workloadLoad.value?.total} issue-bearing pod records; fleet summary counts remain server-side.
                </div>
              )}
            </div>
          )}
        </section>

        <div className="stack">
          <section className="card" aria-labelledby="maintenance-heading">
            <div className="card-head">
              <div>
                <h2 id="maintenance-heading" className="card-title">Active operations</h2>
                <div className="card-description">In-flight campaigns and pending approvals</div>
              </div>
              <Link className="table-link" href="/campaigns">
                All operations <ArrowRight size={12} />
              </Link>
            </div>
            <div className="card-body">
              {campaignLoad.failed ? (
                <div className="banner warning">Operations status unavailable.</div>
              ) : activeMaintenance.length === 0 ? (
                <EmptyState
                  title="No active operations"
                  description="Fleet is idle. Assess cluster readiness or schedule a safe maintenance operation."
                  action={<Link className="button small" href="/campaigns/new"><Wrench size={13} />Schedule operation</Link>}
                />
              ) : (
                activeMaintenance.slice(0, 4).map((run, index) => (
                  <Link className="rollout-item" href={`/campaigns/${run.id}`} key={run.id}>
                    <span className={`rollout-step ${run.progress.succeeded ? 'done' : ''}`}>{index + 1}</span>
                    <span style={{minWidth: 0}}>
                      <span className="rollout-name" style={{display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap'}}>{run.spec.name}</span>
                      <span className="rollout-meta">
                        {run.progress.succeeded}/{run.progress.total} nodes verified
                      </span>
                    </span>
                    <Status value={run.phase} />
                  </Link>
                ))
              )}
            </div>
          </section>

          <section className="card" aria-labelledby="recent-activity-heading">
            <div className="card-head">
              <div>
                <h2 id="recent-activity-heading" className="card-title">Recent activity</h2>
                <div className="card-description">Latest durable organization audit events</div>
              </div>
              <Link className="table-link" href="/audit">
                Activity log <ArrowRight size={12} />
              </Link>
            </div>
            <div className="card-body">
              {auditLoad.failed ? (
                <div className="banner warning">Recent activity feed is temporarily unavailable.</div>
              ) : recentAudit.length === 0 ? (
                <EmptyState
                  title="No recent activity"
                  description="Approvals, enrollments, and policy updates will appear here."
                  icon={<Activity size={16} />}
                />
              ) : (
                <div className="activity-feed">
                  {recentAudit.slice(0, 5).map(ev => (
                    <div className="activity-row" key={ev.id}>
                      <div className="activity-main">
                        <span className="activity-title">{friendlyAuditAction(ev.action)}</span>
                        <span className="activity-meta">{ev.actor}{ev.resourceId ? ` · ${shortID(ev.resourceId)}` : ''}</span>
                      </div>
                      <span className="activity-time">{relative(ev.occurredAt)}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>
        </div>
      </div>
    </Shell>
  )
}
