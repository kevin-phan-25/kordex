import Link from 'next/link'
import {AlertTriangle, CheckCircle2, Clock, HardDrive, Plus, Search, ShieldAlert} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {EmptyState, PageHeader, SafetyGateNotice, StatTile} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {
  Cluster,
  Fleet,
  FleetEventPage,
  FleetIssueIncidentPage,
  FleetWorkloadPage,
  Page,
  Site,
  WorkloadInventorySnapshot,
} from '../../lib/types'
import {relative} from '../../lib/format'
import {currentActiveWorkloadIssues, isFreshActivePodObservation, summarizeWorkloadScope} from '../../lib/workload-scope'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Workloads'}

export default async function WorkloadsPage({
  searchParams,
}: {
  searchParams: Promise<{
    clusterId?: string
    siteId?: string
    fleetId?: string
    search?: string
    namespace?: string
    node?: string
    ownerKind?: string
    ownerName?: string
    issue?: string
    issueState?: string
    health?: string
    freshness?: string
    resourceUid?: string
    eventReason?: string
    eventType?: string
    eventOffset?: string
    incidentState?: string
    incidentIssue?: string
    incidentSearch?: string
    incidentOffset?: string
    offset?: string
    view?: string
  }>
}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])

  let clusters: Page<Cluster> = {items: [], limit: 500, offset: 0}
  let sites: Page<Site> = {items: [], limit: 500, offset: 0}
  let fleets: Page<Fleet> = {items: [], limit: 500, offset: 0}
  let inventoryError = false
  try {
    ;[clusters, sites, fleets] = await Promise.all([
      api<Page<Cluster>>(session, '/dashboard/clusters?limit=500'),
      api<Page<Site>>(session, '/dashboard/sites?limit=500'),
      api<Page<Fleet>>(session, '/dashboard/fleets?limit=500'),
    ])
  } catch {
    inventoryError = true
  }

  const issueState = query.issueState === 'All' || query.issueState === 'Historical' ? query.issueState : 'Active'
  const activeView = query.view === 'history' || issueState === 'Historical'
    ? 'history'
    : query.view === 'events'
      ? 'events'
      : 'current'

  const selected = query.clusterId ? clusters.items.find(cluster => cluster.id === query.clusterId) : undefined
  const requestedOffset = Number(query.offset ?? 0)
  const offset = Number.isInteger(requestedOffset) && requestedOffset >= 0 && requestedOffset <= 2000 ? requestedOffset : 0

  const params = new URLSearchParams({limit: '50', offset: String(offset), issueState})
  for (const key of ['clusterId', 'siteId', 'fleetId', 'namespace', 'node', 'ownerKind', 'ownerName', 'issue', 'health', 'freshness', 'search'] as const) {
    const value = query[key]?.trim()
    if (value) params.set(key, value)
  }

  let workloadPage: FleetWorkloadPage | undefined
  let workloadError = false
  try {
    workloadPage = await api<FleetWorkloadPage>(session, `/workloads/pods?${params}`)
  } catch {
    workloadError = true
  }

  const requestedEventOffset = Number(query.eventOffset ?? 0)
  const eventOffset = Number.isInteger(requestedEventOffset) && requestedEventOffset >= 0 && requestedEventOffset <= 20000 ? requestedEventOffset : 0
  const eventParams = new URLSearchParams({limit: '50', offset: String(eventOffset)})
  for (const [queryKey, apiKey] of [['clusterId', 'clusterId'], ['siteId', 'siteId'], ['fleetId', 'fleetId'], ['namespace', 'namespace'], ['resourceUid', 'resourceUid'], ['search', 'search']] as const) {
    const value = query[queryKey]?.trim()
    if (value) eventParams.set(apiKey, value)
  }
  if (query.eventReason) eventParams.set('reason', query.eventReason)
  if (query.eventType) eventParams.set('type', query.eventType)

  let eventPage: FleetEventPage | undefined
  let eventError = false
  try {
    eventPage = await api<FleetEventPage>(session, `/workloads/events?${eventParams}`)
  } catch {
    eventError = true
  }

  const requestedIncidentOffset = Number(query.incidentOffset ?? 0)
  const incidentOffset = Number.isInteger(requestedIncidentOffset) && requestedIncidentOffset >= 0 && requestedIncidentOffset <= 50000 ? requestedIncidentOffset : 0
  const incidentParams = new URLSearchParams({
    limit: '50',
    offset: String(incidentOffset),
    state: ['Active', 'Resolved', 'ResourceDeleted', 'Historical'].includes(query.incidentState ?? '') ? query.incidentState! : 'All',
  })
  for (const [queryKey, apiKey] of [['clusterId', 'clusterId'], ['siteId', 'siteId'], ['fleetId', 'fleetId'], ['namespace', 'namespace'], ['node', 'node']] as const) {
    const value = query[queryKey]?.trim()
    if (value) incidentParams.set(apiKey, value)
  }
  if (query.incidentIssue) incidentParams.set('issue', query.incidentIssue)
  if (query.incidentSearch) incidentParams.set('search', query.incidentSearch)

  let incidentPage: FleetIssueIncidentPage | undefined
  let incidentError = false
  try {
    incidentPage = await api<FleetIssueIncidentPage>(session, `/workloads/incidents?${incidentParams}`)
  } catch {
    incidentError = true
  }

  let selectedSnapshot: WorkloadInventorySnapshot | undefined
  if (selected) {
    try {
      selectedSnapshot = await api<WorkloadInventorySnapshot>(session, `/clusters/${encodeURIComponent(selected.id)}/workloads`)
    } catch {
      // Optional planning context
    }
  }

  const rows = workloadPage?.items ?? []
  const summary = workloadPage?.summary
  const activeIssueCounts = workloadPage?.issueCounts ?? {}
  const podLinks = (issue?: string, health?: string, state = 'Active', view?: string) => {
    const p = new URLSearchParams()
    if (query.clusterId) p.set('clusterId', query.clusterId)
    if (query.siteId) p.set('siteId', query.siteId)
    if (query.fleetId) p.set('fleetId', query.fleetId)
    if (issue) p.set('issue', issue)
    if (health) p.set('health', health)
    p.set('issueState', state)
    if (view) p.set('view', view)
    return `/workloads?${p}`
  }

  const inventory = selectedSnapshot?.inventory
  const incompleteCoverage = Boolean((summary?.staleClusters ?? 0) > 0 || (summary?.incompleteClusters ?? 0) > 0)
  const scopePresentation = summarizeWorkloadScope({
    summary,
    rows,
    issueState,
    total: workloadPage?.total ?? rows.length,
  })

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Workloads"
        title="Workload attention"
        subtitle="Surface unhealthy, CrashLoopBackOff, OOMKilled, and NotReady pods first. Distinguish current observations from retained history."
      />

      <SafetyGateNotice>
        Workload views show bounded, read-only agent observations. Missing or stale reports are marked <strong>Unknown</strong> and never counted as healthy.
      </SafetyGateNotice>

      {inventoryError && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} />
          <span>Cluster filters are unavailable. Workload observations remain unknown until inventory loads.</span>
        </div>
      )}

      {!inventoryError && clusters.items.length === 0 ? (
        <section className="card">
          <EmptyState
            title="No clusters connected"
            description="Connect a Kubernetes cluster to observe unhealthy pods, restart loops, and retained issue episodes."
            icon={<HardDrive size={16} />}
            action={
              <Link className="button primary" href="/connect-cluster">
                <Plus size={14} />
                Connect cluster
              </Link>
            }
          />
        </section>
      ) : (
        <>
          {summary && (
            <div className="metrics-grid">
              <StatTile
                label="Unhealthy pods"
                value={summary.unhealthyPods}
                detail={
                  summary.unhealthyPods > summary.affectedPods
                    ? `${summary.affectedPods} active issue · ${summary.unhealthyPods - summary.affectedPods} retained failed`
                    : 'Verified active issue evidence'
                }
                icon={<ShieldAlert size={14} />}
                tone={summary.unhealthyPods > 0 ? 'critical' : 'healthy'}
                href={podLinks(undefined, 'Unhealthy', summary.unhealthyPods > summary.affectedPods ? 'All' : 'Active')}
              />
              <StatTile
                label="Pending pods"
                value={summary.pendingPods}
                detail="Fresh, complete cluster reports"
                icon={<Clock size={14} />}
                tone={summary.pendingPods > 0 ? 'warning' : 'neutral'}
                href={podLinks(undefined, 'Pending', 'All')}
              />
              <StatTile
                label="Unknown coverage"
                value={summary.unknownPods}
                detail={`${summary.staleClusters} stale · ${summary.incompleteClusters} incomplete clusters`}
                icon={<AlertTriangle size={14} />}
                tone={incompleteCoverage || summary.unknownPods > 0 ? 'warning' : 'neutral'}
                href={podLinks(undefined, 'Unknown', 'All')}
              />
              <StatTile
                label="Healthy pods"
                value={summary.healthyPods}
                detail={`Out of ${summary.observedPods.toLocaleString()} observed`}
                icon={<CheckCircle2 size={14} />}
                tone={incompleteCoverage ? 'neutral' : 'healthy'}
                href={podLinks(undefined, 'Healthy', 'All')}
              />
            </div>
          )}

          {incompleteCoverage && (
            <div className="banner warning" role="status">
              <AlertTriangle size={15} />
              <span>
                {summary?.staleClusters ?? 0} stale/disconnected and {summary?.incompleteClusters ?? 0} incomplete cluster observations in scope. Missing data is unknown, not healthy.
              </span>
            </div>
          )}

          <nav className="tabs" aria-label="Observation scope">
            <Link
              className={`tab ${activeView === 'current' && issueState === 'Active' ? 'active' : ''}`}
              href={podLinks(undefined, undefined, 'Active', 'current')}
            >
              Needs attention (Current)
            </Link>
            <Link
              className={`tab ${activeView === 'current' && issueState === 'All' ? 'active' : ''}`}
              href={podLinks(undefined, undefined, 'All', 'current')}
            >
              All observed pods
            </Link>
            <Link
              className={`tab ${activeView === 'history' ? 'active' : ''}`}
              href={podLinks(undefined, undefined, 'Historical', 'history')}
            >
              Historical episodes ({incidentPage?.total ?? 0})
            </Link>
            <Link
              className={`tab ${activeView === 'events' ? 'active' : ''}`}
              href={podLinks(undefined, undefined, 'Active', 'events')}
            >
              Kubernetes events ({eventPage?.total ?? 0})
            </Link>
          </nav>

          {activeView === 'current' && (
            <>
              <form className="toolbar workload-toolbar" action="/workloads">
                <input type="hidden" name="issueState" value={issueState} />
                <input type="hidden" name="view" value="current" />
                <label className="sr-only" htmlFor="workload-cluster">Cluster</label>
                <select className="select" id="workload-cluster" name="clusterId" defaultValue={query.clusterId ?? ''}>
                  <option value="">All clusters</option>
                  {clusters.items.map(cluster => (
                    <option key={cluster.id} value={cluster.id}>{cluster.name}</option>
                  ))}
                </select>
                <label className="sr-only" htmlFor="workload-search">Search</label>
                <input className="search" id="workload-search" name="search" placeholder="Search pods, owners, nodes…" defaultValue={query.search} />
                <label className="sr-only" htmlFor="workload-issue">Issue</label>
                <select className="select" id="workload-issue" name="issue" defaultValue={query.issue ?? ''}>
                  <option value="">All issue types</option>
                  {['OOMKilled', 'CrashLoopBackOff', 'Pending', 'Unschedulable', 'ImagePullBackOff', 'ErrImagePull', 'CreateContainerConfigError', 'InitContainerFailure', 'NotReady', 'FailedScheduling', 'FailedMount', 'FailedAttachVolume'].map(issue => (
                    <option key={issue} value={issue}>{issue}</option>
                  ))}
                </select>
                <details className="workload-filter-more">
                  <summary>More filters</summary>
                  <input className="search" name="namespace" placeholder="Namespace" defaultValue={query.namespace} />
                  <input className="search" name="node" placeholder="Node" defaultValue={query.node} />
                  <select className="select" name="siteId" defaultValue={query.siteId ?? ''}>
                    <option value="">All sites</option>
                    {sites.items.map(site => <option key={site.id} value={site.id}>{site.name}</option>)}
                  </select>
                  <select className="select" name="fleetId" defaultValue={query.fleetId ?? ''}>
                    <option value="">All fleets</option>
                    {fleets.items.map(fleet => <option key={fleet.id} value={fleet.id}>{fleet.name}</option>)}
                  </select>
                  <select className="select" name="freshness" defaultValue={query.freshness ?? ''}>
                    <option value="">All freshness</option>
                    <option value="Fresh">Fresh</option>
                    <option value="Stale">Stale</option>
                  </select>
                </details>
                <input type="hidden" name="offset" value="0" />
                <button className="button" type="submit"><Search size={13} />Filter</button>
              </form>

              {workloadError ? (
                <section className="card">
                  <EmptyState
                    title="Workload observations unavailable"
                    description="The fleet workload query failed. Results are unknown, not empty."
                    icon={<AlertTriangle size={16} />}
                  />
                </section>
              ) : workloadPage && (
                <section className="card workload-section">
                  <div className="card-head">
                    <div>
                      <h2 className="card-title">
                        {scopePresentation.sectionTitle}
                      </h2>
                      <div className="card-description">{scopePresentation.sectionDescription}</div>
                    </div>
                    <span className="status gray">{scopePresentation.matchingBadgeLabel}</span>
                  </div>

                  {Object.keys(activeIssueCounts).length > 0 && (
                    <div className="workload-issue-categories">
                      {Object.entries(activeIssueCounts).sort((a, b) => b[1] - a[1]).map(([code, count]) => (
                        <Link key={code} className="status amber" href={podLinks(code, undefined, 'Active', 'current')}>
                          {code}: {count}
                        </Link>
                      ))}
                    </div>
                  )}

                  <div className="table-wrap">
                    {rows.length > 0 ? (
                      <table>
                        <thead>
                          <tr>
                            <th>Health</th>
                            <th>Pod / owner</th>
                            <th>Cluster / namespace</th>
                            <th>Active issues</th>
                            <th>Ready</th>
                            <th>Restarts</th>
                            <th>Node</th>
                            <th>Observed</th>
                          </tr>
                        </thead>
                        <tbody>
                          {rows.map(pod => {
                            const lastReportedActive = pod.issues.filter(item => item.state === 'Active')
                            const active = currentActiveWorkloadIssues(pod)
                            const historical = pod.issues.filter(item => item.state === 'Historical')
                            const restarts = pod.containers.reduce((sum, container) => sum + container.restartCount, 0)
                            const valid = isFreshActivePodObservation(pod)
                            const health = !valid ? 'Unknown' : active.some(item => item.severity === 'Critical') ? 'Critical' : active.length ? 'Warning' : pod.phase === 'Pending' ? 'Pending' : pod.phase === 'Succeeded' ? 'Succeeded' : pod.phase === 'Failed' ? 'Failed' : pod.phase === 'Running' && pod.ready ? 'Healthy' : 'Unknown'
                            return (
                              <tr key={`${pod.clusterId}/${pod.namespace}/${pod.uid}`}>
                                <td>
                                  <Status value={health} />
                                  {pod.workloadController ? (
                                    <div className="secondary-cell">
                                      {pod.workloadController.availableReplicas}/{pod.workloadController.replicas} available
                                    </div>
                                  ) : pod.ownerKind === 'VirtualMachineInstance' ? (
                                    <div className="secondary-cell">
                                      VM controller unconfirmed
                                    </div>
                                  ) : null}
                                </td>
                                <td>
                                  <Link
                                    className="primary-cell row-link"
                                    href={`/workloads/pods/${encodeURIComponent(pod.uid)}?clusterId=${encodeURIComponent(pod.clusterId)}&namespace=${encodeURIComponent(pod.namespace)}&name=${encodeURIComponent(pod.name)}`}
                                  >
                                    {pod.name}
                                  </Link>
                                  {pod.ownerName && <div className="secondary-cell monospace">{pod.ownerKind}/{pod.ownerName}</div>}
                                </td>
                                <td>
                                  <Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(pod.clusterId)}`}>
                                    {pod.clusterName}
                                  </Link>
                                  <div className="secondary-cell monospace">{pod.namespace}</div>
                                </td>
                                <td>
                                  <div style={{display: 'flex', flexWrap: 'wrap', gap: 4}}>
                                    {active.length > 0
                                      ? active.map(item => (
                                          <Status key={item.code} value={item.severity === 'Critical' ? 'Critical' : item.severity === 'Warning' ? 'Warning' : 'Unknown'} label={item.code} />
                                        ))
                                      : !valid && lastReportedActive.length > 0
                                        ? lastReportedActive.map(item => <Status key={item.code} value="Unknown" label={`Last observed: ${item.code}`} />)
                                      : historical.length > 0
                                        ? historical.map(item => <Status key={item.code} value="Unknown" label={`Historical: ${item.code}`} />)
                                        : <span className="secondary-cell">None</span>}
                                  </div>
                                </td>
                                <td className="monospace">
                                  {pod.containers.filter(item => item.ready).length}/{pod.containers.filter(item => item.kind !== 'ephemeral').length}
                                </td>
                                <td className="monospace">{restarts}</td>
                                <td className="secondary-cell monospace">{pod.nodeName || 'Unscheduled'}</td>
                                <td className="secondary-cell">
                                  {relative(pod.observedAt)}
                                  {!pod.connected && <div>Disconnected</div>}
                                </td>
                              </tr>
                            )
                          })}
                        </tbody>
                      </table>
                    ) : (
                      <EmptyState
                        title={issueState === 'Active' ? 'No active pod issues observed' : 'No matching pods'}
                        description={
                          incompleteCoverage
                            ? 'Some cluster observations are stale or incomplete, so this does not establish fleet-wide health.'
                            : 'All fresh, complete observations in this scope are clear.'
                        }
                        icon={<CheckCircle2 size={16} />}
                      />
                    )}
                  </div>
                  <div className="workload-page-controls">
                    <span>
                      Showing {workloadPage.total === 0 ? 0 : workloadPage.offset + 1}–{Math.min(workloadPage.offset + rows.length, workloadPage.total)} of {workloadPage.total}
                    </span>
                    {workloadPage.offset > 0 && (
                      <Link className="button small" href={`/workloads?${new URLSearchParams({...Object.fromEntries(params), view: 'current', offset: String(Math.max(0, workloadPage.offset - workloadPage.limit))})}`}>
                        Previous
                      </Link>
                    )}
                    {workloadPage.offset + workloadPage.limit < workloadPage.total && (
                      <Link className="button small" href={`/workloads?${new URLSearchParams({...Object.fromEntries(params), view: 'current', offset: String(workloadPage.offset + workloadPage.limit)})}`}>
                        Next
                      </Link>
                    )}
                  </div>
                </section>
              )}
            </>
          )}

          {activeView === 'history' && (
            <section className="card workload-section" id="workload-incidents-title">
              <div className="card-head">
                <div>
                  <h2 className="card-title">Historical issue episodes</h2>
                  <div className="card-description">Retained past and resolved observations. Distinct from live pod state.</div>
                </div>
                {incidentPage && (
                  <div style={{display: 'flex', gap: 6, flexWrap: 'wrap'}}>
                    <Status value="Warning" label={`Active ${incidentPage.summary.active}`} />
                    <Status value="Healthy" label={`Resolved ${incidentPage.summary.resolved}`} />
                    <Status value="Unknown" label={`Deleted ${incidentPage.summary.resourceDeleted}`} />
                  </div>
                )}
              </div>
              {incidentError ? (
                <div className="card-body"><div className="banner warning">Issue history is unavailable.</div></div>
              ) : incidentPage && incidentPage.items.length > 0 ? (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>State</th>
                        <th>Issue</th>
                        <th>Pod</th>
                        <th>Cluster / namespace</th>
                        <th>Recurrence</th>
                        <th>First / last seen</th>
                        <th>Resolution evidence</th>
                      </tr>
                    </thead>
                    <tbody>
                      {incidentPage.items.map(item => (
                        <tr key={item.incidentId}>
                          <td>
                            <Status
                              value={item.state === 'Active' ? item.severity : item.state === 'Resolved' ? 'Healthy' : 'Unknown'}
                              label={item.state}
                            />
                          </td>
                          <td className="monospace">{item.issueCode}</td>
                          <td className="primary-cell">{item.podName}</td>
                          <td>
                            <Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(item.clusterId)}`}>{item.clusterName}</Link>
                            <div className="secondary-cell monospace">{item.namespace}</div>
                          </td>
                          <td className="monospace">{item.recurrence}</td>
                          <td className="secondary-cell">{relative(item.firstObservedAt)} → {relative(item.lastObservedAt)}</td>
                          <td className="secondary-cell">{item.resolution || 'Present in last observation'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <EmptyState
                  title="No retained issue episodes"
                  description="History starts when Kordex observes an issue on a connected cluster."
                />
              )}
            </section>
          )}

          {activeView === 'events' && (
            <section className="card workload-section" id="workload-events-title">
              <div className="card-head">
                <div>
                  <h2 className="card-title">Kubernetes events</h2>
                  <div className="card-description">Best-effort troubleshooting signals; not a durable security audit log.</div>
                </div>
              </div>
              {eventError ? (
                <div className="card-body"><div className="banner warning">Event observations are unavailable.</div></div>
              ) : eventPage && eventPage.items.length > 0 ? (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr><th>Time</th><th>Type</th><th>Reason</th><th>Resource</th><th>Cluster / namespace</th><th>Message</th><th>Count</th></tr>
                    </thead>
                    <tbody>
                      {eventPage.items.map(event => (
                        <tr key={`${event.clusterId}/${event.eventUid}`}>
                          <td className="secondary-cell">{relative(event.lastObservedAt ?? event.lastReportedAt)}</td>
                          <td><Status value={event.type === 'Warning' ? 'Warning' : 'Info'} /></td>
                          <td className="monospace">{event.reason || '—'}</td>
                          <td className="monospace">{event.resourceKind ? `${event.resourceKind}/` : ''}{event.resourceName || event.name}</td>
                          <td>
                            <Link className="table-link" href={`/fleet/clusters/${event.clusterId}`}>{event.clusterName}</Link>
                            <div className="secondary-cell monospace">{event.namespace || 'cluster'}</div>
                          </td>
                          <td className="event-message">{event.message || 'No message'}</td>
                          <td className="monospace">{event.count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <EmptyState
                  title="No recent Kubernetes events"
                  description="No events matched this scope and freshness window."
                />
              )}
            </section>
          )}

          {selected && inventory && (
            <details className="disclosure">
              <summary>
                <span>Maintenance planning context for {selected.name}</span>
                <span className="secondary-cell">{inventory.podDisruptionBudgets.length} PDBs · {inventory.summary.nodesWithBlockers} nodes with blockers</span>
              </summary>
              <div className="disclosure-body">
                <div className="grid-equal">
                  <div>
                    <div className="form-label">Controllers</div>
                    {inventory.workloads.slice(0, 15).map(item => (
                      <div className="secondary-cell" key={`${item.kind}/${item.namespace}/${item.name}`}>
                        <span className="monospace">{item.kind}/{item.namespace}/{item.name}</span> · {item.readyReplicas}/{item.replicas} ready
                        {item.blockers.length ? ` · ${item.blockers.join('; ')}` : ''}
                      </div>
                    ))}
                  </div>
                  <div>
                    <div className="form-label">Disruption &amp; storage</div>
                    <div className="secondary-cell">
                      {inventory.podDisruptionBudgets.length} disruption budgets · {inventory.summary.localPersistentVolumes} local PVs · {inventory.summary.nodesWithBlockers} nodes with blockers
                    </div>
                  </div>
                </div>
              </div>
            </details>
          )}
        </>
      )}
    </Shell>
  )
}
