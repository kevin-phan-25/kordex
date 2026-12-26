import Link from 'next/link'
import {AlertTriangle, Plus} from 'lucide-react'
import {Shell} from '../../components/shell'
import {ClustersTable, type ClusterRow} from '../../components/clusters-table'
import {PageHeader, SafetyGateNotice} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {Campaign, Cluster, InventoryNode, Page, PolicyCatalog} from '../../lib/types'
import {formatClusterDistribution} from '../../lib/format'
import {nodeOperationalState} from '../../lib/node-health'
import {maintenanceCatalogState} from '../../lib/maintenance-readiness'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Clusters'}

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

export default async function ClustersPage({
  searchParams,
}: {
  searchParams: Promise<{search?: string}>
}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])

  const [clustersRes, nodesRes, campaignsRes] = await Promise.allSettled([
    api<Page<Cluster>>(session, '/dashboard/clusters?limit=500'),
    api<Page<InventoryNode>>(session, '/nodes?limit=500'),
    api<Page<Campaign>>(session, '/campaigns?limit=100'),
  ])

  const clustersUnavailable = clustersRes.status === 'rejected'
  const nodesUnavailable = nodesRes.status === 'rejected'
  const clusters = clustersRes.status === 'fulfilled' ? clustersRes.value.items : []
  const nodes = nodesRes.status === 'fulfilled' ? nodesRes.value.items : []
  const campaigns = campaignsRes.status === 'fulfilled' ? campaignsRes.value.items : []

  const catalogResults = await Promise.allSettled(
    clusters.slice(0, 40).map(async cluster => {
      const catalog = await api<PolicyCatalog>(session, `/clusters/${encodeURIComponent(cluster.id)}/maintenance-policies`)
      return [cluster.id, catalog] as const
    }),
  )
  const catalogs = new Map<string, PolicyCatalog>()
  const catalogFailed = new Set<string>()
  catalogResults.forEach((result, idx) => {
    const cluster = clusters[idx]
    if (!cluster) return
    if (result.status === 'fulfilled') catalogs.set(result.value[0], result.value[1])
    else catalogFailed.add(cluster.id)
  })

  const nodesByCluster = new Map<string, {present: number; ready: number; issues: number}>()
  for (const item of nodes) {
    const entry = nodesByCluster.get(item.clusterId) ?? {present: 0, ready: 0, issues: 0}
    if (item.present) {
      entry.present += 1
      if (nodeOperationalState(item) === 'Ready') entry.ready += 1
      else entry.issues += 1
    }
    nodesByCluster.set(item.clusterId, entry)
  }

  const activeOpsByCluster = new Map<string, number>()
  const terminal = new Set(['Succeeded', 'Failed', 'Cancelled', 'CompletedWithFailures'])
  for (const cmp of campaigns) {
    if (terminal.has(cmp.phase)) continue
    for (const cid of cmp.spec.selection?.clusterIds ?? []) {
      activeOpsByCluster.set(cid, (activeOpsByCluster.get(cid) ?? 0) + 1)
    }
  }

  const rows: ClusterRow[] = clusters.map(cluster => {
    const counts = nodesByCluster.get(cluster.id)
    const catalog = catalogs.get(cluster.id)
    const caps: string[] = []
    if (cluster.capabilities?.cniHints.state === 'Observed' && cluster.capabilities.cniHints.values.length) {
      caps.push(`CNI:${cluster.capabilities.cniHints.values[0]}`)
    }
    if (cluster.capabilities?.csiDrivers.state === 'Observed' && cluster.capabilities.csiDrivers.values.length) {
      caps.push(`${cluster.capabilities.csiDrivers.values.length} CSI`)
    }
    return {
      id: cluster.id,
      name: cluster.name,
      provider: cluster.provider || 'Unknown',
      distribution: formatClusterDistribution(cluster.compatibility?.distributionHints?.[0], cluster.provider),
      kubernetesVersion: cluster.kubernetesVersion || 'Unknown',
      connected: cluster.connected,
      agentIdentityStatus: cluster.agentIdentityStatus,
      agentRenewalStatus: cluster.agentRenewalStatus,
      observedAt: cluster.observedAt,
      mode: clusterMode(cluster, catalog, catalogFailed.has(cluster.id)),
      readyNodes: counts?.ready,
      totalNodes: counts?.present ?? cluster.compatibility?.nodeCount,
      issueNodes: counts?.issues,
      activeOperations: activeOpsByCluster.get(cluster.id) ?? 0,
      capabilitiesSummary: caps,
    }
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
        eyebrow="Fleet Control / Clusters"
        title="Clusters"
        subtitle="Manage heterogeneous Kubernetes clusters across bare metal, VMs, edge, and cloud environments."
        actions={
          <>
            <Link className="button" href="/workloads">Workloads</Link>
            <Link className="button" href="/readiness">Readiness</Link>
            {['operator', 'administrator'].includes(session.role) && (
              <Link className="button primary" href="/connect-cluster">
                <Plus size={14} />
                Connect cluster
              </Link>
            )}
          </>
        }
      />

      <SafetyGateNotice>
        Clusters default to <strong>Observe-only</strong> until maintenance delivery is explicitly enabled and a cluster-local policy authorizes changes.
      </SafetyGateNotice>

      {(clustersUnavailable || nodesUnavailable) && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>Some cluster or node telemetry is temporarily unavailable. Unavailable records are never assumed healthy.</span>
        </div>
      )}

      <ClustersTable rows={rows} initialSearch={query.search ?? ''} />
    </Shell>
  )
}
