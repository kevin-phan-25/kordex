import Link from 'next/link'
import {AlertTriangle, ArrowRight, Plus, Search, Server} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {EmptyState, ModeBadge, PageHeader, SafetyGateNotice} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {Cluster, InventoryNode, Page, PolicyCatalog} from '../../lib/types'
import {date, relative, shortID} from '../../lib/format'
import {nodeOperationalState} from '../../lib/node-health'
import {maintenanceCatalogState} from '../../lib/maintenance-readiness'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Infrastructure'}

function clusterMode(cluster: Cluster, catalog: PolicyCatalog | undefined, unavailable: boolean): 'observe' | 'maintenance' | 'unknown' {
  const state = maintenanceCatalogState({
    endpointUnavailable: unavailable,
    connected: cluster.connected,
    catalog,
  })
  if (state !== 'synchronized') return 'unknown'
  const enabled = catalog?.maintenanceDeliveryEnabled === true
  const hasActivePolicy = (catalog?.items ?? []).some(
    item => !item.suspended && (item.allowedActions?.some(action => action !== 'ValidateOnly') ?? false),
  )
  return enabled && hasActivePolicy ? 'maintenance' : 'observe'
}

export default async function FleetPage({
  searchParams,
}: {
  searchParams: Promise<{clusterId?: string; fleetId?: string; siteId?: string; health?: string; search?: string; tab?: string}>
}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])
  const tab = query.tab === 'nodes' ? 'nodes' : 'clusters'

  const nodeQuery = new URLSearchParams({limit: '250'})
  for (const [k, v] of Object.entries({
    clusterId: query.clusterId,
    fleetId: query.fleetId,
    siteId: query.siteId,
    health: query.health,
    search: query.search,
  })) {
    if (v) nodeQuery.set(k, v)
  }

  const [clustersRes, nodesRes] = await Promise.allSettled([
    api<Page<Cluster>>(session, '/dashboard/clusters?limit=500'),
    api<Page<InventoryNode>>(session, `/nodes?${nodeQuery}`),
  ])

  const clustersUnavailable = clustersRes.status === 'rejected'
  const nodesUnavailable = nodesRes.status === 'rejected'
  const allClusters = clustersRes.status === 'fulfilled' ? clustersRes.value.items : []
  const nodes = nodesRes.status === 'fulfilled' ? nodesRes.value.items : []

  const searchNeedle = query.search?.trim().toLowerCase() ?? ''
  const filteredClusters = allClusters.filter(cluster => {
    if (query.clusterId && cluster.id !== query.clusterId) return false
    if (query.fleetId && cluster.fleetId !== query.fleetId) return false
    if (query.siteId && cluster.siteId !== query.siteId) return false
    if (query.health === 'healthy' && !cluster.connected) return false
    if (query.health === 'unknown' && cluster.connected) return false
    if (searchNeedle && !`${cluster.name} ${cluster.provider} ${cluster.kubernetesVersion ?? ''}`.toLowerCase().includes(searchNeedle)) {
      return false
    }
    return true
  })

  // Fetch policy catalogs for visible clusters (capped at 40) to accurately display Observe vs Maintenance-capable mode.
  const catalogResults = tab === 'clusters'
    ? await Promise.allSettled(
        filteredClusters.slice(0, 40).map(async cluster => {
          const catalog = await api<PolicyCatalog>(session, `/clusters/${encodeURIComponent(cluster.id)}/maintenance-policies`)
          return [cluster.id, catalog] as const
        }),
      )
    : []

  const catalogs = new Map<string, PolicyCatalog>()
  const catalogFailed = new Set<string>()
  catalogResults.forEach((result, index) => {
    const cluster = filteredClusters[index]
    if (!cluster) return
    if (result.status === 'fulfilled') catalogs.set(result.value[0], result.value[1])
    else catalogFailed.add(cluster.id)
  })

  // Aggregate node counts per cluster from the loaded node slice (when unfiltered by health/search)
  const nodesByCluster = new Map<string, {present: number; ready: number; issues: number}>()
  for (const item of nodes) {
    const entry = nodesByCluster.get(item.clusterId) ?? {present: 0, ready: 0, issues: 0}
    if (item.present) {
      entry.present += 1
      const state = nodeOperationalState(item)
      if (state === 'Ready') entry.ready += 1
      else entry.issues += 1
    }
    nodesByCluster.set(item.clusterId, entry)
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
        eyebrow="Infrastructure"
        title="Clusters & nodes"
        subtitle="Inspect cluster connectivity, operating mode, report freshness, and drill into node-level readiness."
        meta={
          <span>
            Topology (sites &amp; fleets) is managed under <Link className="table-link" href="/settings">Settings</Link>.
          </span>
        }
        actions={
          <Link className="button primary" href="/connect-cluster">
            <Plus size={14} />
            Connect cluster
          </Link>
        }
      />

      <SafetyGateNotice>
        Clusters default to <strong>Observe-only</strong> until maintenance delivery is explicitly enabled and a cluster-local policy authorizes operations.
      </SafetyGateNotice>

      {(clustersUnavailable || nodesUnavailable) && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>Some infrastructure inventory could not be loaded. Unavailable sections are not treated as empty or healthy.</span>
        </div>
      )}

      <nav className="tabs" aria-label="Infrastructure views">
        <Link className={`tab ${tab === 'clusters' ? 'active' : ''}`} href="/fleet?tab=clusters">
          Clusters <span className="secondary-cell monospace">{allClusters.length}</span>
        </Link>
        <Link className={`tab ${tab === 'nodes' ? 'active' : ''}`} href="/fleet?tab=nodes">
          All nodes <span className="secondary-cell monospace">{nodes.length}</span>
        </Link>
      </nav>

      <form className="toolbar" action="/fleet">
        <input type="hidden" name="tab" value={tab} />
        <label className="sr-only" htmlFor="infra-search">Search infrastructure</label>
        <input
          id="infra-search"
          className="search"
          name="search"
          placeholder={tab === 'clusters' ? 'Search clusters, providers, versions…' : 'Search nodes, OS, kernels…'}
          defaultValue={query.search}
        />
        {tab === 'nodes' && (
          <>
            <label className="sr-only" htmlFor="infra-cluster">Cluster</label>
            <select id="infra-cluster" className="select" name="clusterId" defaultValue={query.clusterId ?? ''}>
              <option value="">All clusters</option>
              {allClusters.map(cluster => (
                <option key={cluster.id} value={cluster.id}>{cluster.name}</option>
              ))}
            </select>
            <label className="sr-only" htmlFor="infra-health">Node health</label>
            <select id="infra-health" className="select" name="health" defaultValue={query.health ?? ''}>
              <option value="">All readiness</option>
              <option value="healthy">Ready</option>
              <option value="degraded">Under pressure</option>
              <option value="unhealthy">Not Ready</option>
              <option value="unknown">Unknown / stale</option>
            </select>
          </>
        )}
        <button className="button" type="submit">
          <Search size={13} />
          Filter
        </button>
      </form>

      <section className="card">
        <div className="table-wrap">
          {tab === 'clusters' ? (
            filteredClusters.length > 0 ? (
              <table>
                <thead>
                  <tr>
                    <th>Cluster</th>
                    <th>Health &amp; identity</th>
                    <th>Mode</th>
                    <th>Nodes</th>
                    <th>Kubernetes</th>
                    <th>Last report</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {filteredClusters.map(cluster => {
                    const counts = nodesByCluster.get(cluster.id)
                    const mode = clusterMode(cluster, catalogs.get(cluster.id), catalogFailed.has(cluster.id))
                    const nodeCount = counts?.present ?? cluster.compatibility?.nodeCount
                    return (
                      <tr key={cluster.id}>
                        <td>
                          <Link className="primary-cell row-link" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>
                            {cluster.name}
                          </Link>
                          <div className="secondary-cell monospace">
                            {cluster.provider} · {shortID(cluster.id)}
                          </div>
                        </td>
                        <td>
                          <div style={{display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center'}}>
                            <Status value={cluster.connected ? 'Connected' : 'Disconnected'} />
                            {cluster.agentIdentityStatus && cluster.agentIdentityStatus !== 'Valid' && (
                              <Status value={cluster.agentIdentityStatus} />
                            )}
                            {cluster.agentRenewalStatus && !['Valid', 'NotConfigured', 'Unknown'].includes(cluster.agentRenewalStatus) && (
                              <Status value={cluster.agentRenewalStatus} />
                            )}
                          </div>
                          {cluster.agentIdentityStatus === 'Expired' && cluster.agentRenewalStatus !== 'RenewalPending' && (
                            <div className="secondary-cell">
                              <Link className="table-link" href={`/recovery/identity?clusterId=${encodeURIComponent(cluster.id)}`}>
                                Recover expired identity
                              </Link>
                            </div>
                          )}
                          {cluster.agentRenewalStatus === 'RenewalPending' && (
                            <div className="secondary-cell">Communication key expired; reconnecting Agent can renew automatically.</div>
                          )}
                        </td>
                        <td>
                          <ModeBadge mode={mode} />
                        </td>
                        <td>
                          {nodeCount !== undefined ? (
                            <>
                              <span className="primary-cell monospace">
                                {counts ? `${counts.ready} / ${counts.present}` : nodeCount}
                              </span>
                              <div className="secondary-cell">
                                {counts
                                  ? (counts.issues > 0 ? `${counts.issues} needing attention` : 'Ready')
                                  : 'Reported'}
                              </div>
                            </>
                          ) : (
                            <span className="secondary-cell">—</span>
                          )}
                        </td>
                        <td className="monospace">{cluster.kubernetesVersion || '—'}</td>
                        <td>
                          <div>{relative(cluster.observedAt)}</div>
                          <div className="secondary-cell monospace">{date(cluster.observedAt)}</div>
                        </td>
                        <td style={{textAlign: 'right'}}>
                          <Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>
                            Inspect <ArrowRight size={12} />
                          </Link>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            ) : (
              <EmptyState
                title={allClusters.length === 0 ? 'No clusters connected' : 'No clusters match your filter'}
                description={
                  allClusters.length === 0
                    ? 'Connect an existing Kubernetes cluster to inspect node health, workloads, and maintenance readiness.'
                    : 'Clear or adjust your search criteria.'
                }
                icon={<Server size={16} />}
                action={
                  allClusters.length === 0 ? (
                    <Link className="button primary" href="/connect-cluster">
                      <Plus size={14} />
                      Connect cluster
                    </Link>
                  ) : undefined
                }
              />
            )
          ) : nodes.length > 0 ? (
            <table>
              <thead>
                <tr>
                  <th>Node</th>
                  <th>Cluster</th>
                  <th>Role</th>
                  <th>OS / Kubernetes</th>
                  <th>Readiness</th>
                  <th>Scheduling</th>
                  <th>Last report</th>
                </tr>
              </thead>
              <tbody>
                {nodes.map(item => {
                  const role = item.node.controlPlane
                    ? 'control-plane'
                    : item.node.lifecycle?.kubernetes.role || 'worker'
                  const k8sVer = item.node.lifecycle?.kubernetes.version || item.node.kubeletVersion || '—'
                  return (
                    <tr key={`${item.clusterId}/${item.node.uid}`}>
                      <td>
                        <Link
                          className="primary-cell row-link"
                          href={`/fleet/nodes/${encodeURIComponent(item.node.uid)}?clusterId=${encodeURIComponent(item.clusterId)}`}
                        >
                          {item.node.name}
                        </Link>
                        <div className="secondary-cell monospace">{item.node.architecture || '—'} · {shortID(item.node.uid)}</div>
                      </td>
                      <td>
                        <Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(item.clusterId)}`}>
                          {item.clusterName}
                        </Link>
                      </td>
                      <td className="monospace">{role}</td>
                      <td>
                        <div>{item.node.osImage || 'Not reported'}</div>
                        <div className="secondary-cell monospace">k8s {k8sVer}</div>
                      </td>
                      <td>
                        <Status value={!item.present ? 'Absent' : nodeOperationalState(item)} />
                      </td>
                      <td>
                        <Status
                          value={item.node.unschedulable ? 'Warning' : 'Healthy'}
                          label={item.node.unschedulable ? 'Cordoned' : 'Schedulable'}
                        />
                      </td>
                      <td>
                        <div>{relative(item.observedAt)}</div>
                        <div className="secondary-cell monospace">{date(item.observedAt)}</div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          ) : (
            <EmptyState
              title="No matching nodes"
              description="Nodes appear here once connected cluster agents report inventory matching your filters."
              icon={<Server size={16} />}
            />
          )}
        </div>
        <div className="table-foot">
          <span>
            {tab === 'clusters'
              ? `Showing ${filteredClusters.length} of ${allClusters.length} clusters`
              : `Showing ${nodes.length} nodes (up to 250 per view)`}
          </span>
          <span>Agent connectivity and inventory freshness are evaluated independently.</span>
        </div>
      </section>
    </Shell>
  )
}
