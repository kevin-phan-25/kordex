import Link from 'next/link'
import {AlertTriangle, Plus} from 'lucide-react'
import {Shell} from '../../components/shell'
import {ClustersTable, type ClusterRow} from '../../components/clusters-table'
import {EmptyState, PageHeader, SafetyGateNotice} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import {assessPageCompleteness, classifyLoadFailure, describeLoadFailure, summarizeClusterNodeReadiness, type CollectionLoadState} from '../../lib/inventory-completeness'
import type {Campaign, Cluster, InventoryNode, Page, PolicyCatalog, Summary} from '../../lib/types'
import {formatClusterDistribution} from '../../lib/format'
import {maintenanceCatalogState} from '../../lib/maintenance-readiness'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Clusters'}

const CLUSTERS_LIMIT = 500
const NODES_LIMIT = 500
const CAMPAIGNS_LIMIT = 100
const POLICY_CATALOG_INSPECTION_CAP = 40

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

  const [summaryRes, clustersRes, nodesRes, campaignsRes] = await Promise.allSettled([
    api<Summary>(session, '/summary'),
    api<Page<Cluster>>(session, `/dashboard/clusters?limit=${CLUSTERS_LIMIT}`),
    api<Page<InventoryNode>>(session, `/nodes?limit=${NODES_LIMIT}`),
    api<Page<Campaign>>(session, `/campaigns?limit=${CAMPAIGNS_LIMIT}`),
  ])

  const summary = summaryRes.status === 'fulfilled' ? summaryRes.value : null
  const clustersCompleteness = clustersRes.status === 'fulfilled' ? assessPageCompleteness(clustersRes.value, CLUSTERS_LIMIT) : null
  const nodesCompleteness = nodesRes.status === 'fulfilled' ? assessPageCompleteness(nodesRes.value, NODES_LIMIT) : null
  const campaignsCompleteness = campaignsRes.status === 'fulfilled' ? assessPageCompleteness(campaignsRes.value, CAMPAIGNS_LIMIT) : null

  const clustersLoadState: CollectionLoadState = clustersRes.status === 'rejected'
    ? classifyLoadFailure(clustersRes.reason)
    : clustersCompleteness?.malformed || clustersCompleteness?.contradictory
      ? 'malformed'
      : 'loaded'
  const nodesLoadState: CollectionLoadState = nodesRes.status === 'rejected'
    ? classifyLoadFailure(nodesRes.reason)
    : nodesCompleteness?.malformed || nodesCompleteness?.contradictory
      ? 'malformed'
      : 'loaded'
  const campaignsLoadState: CollectionLoadState = campaignsRes.status === 'rejected'
    ? classifyLoadFailure(campaignsRes.reason)
    : campaignsCompleteness?.malformed || campaignsCompleteness?.contradictory
      ? 'malformed'
      : 'loaded'

  const clusters = clustersLoadState === 'loaded' && clustersRes.status === 'fulfilled' ? clustersRes.value.items : []
  const nodes = nodesLoadState === 'loaded' && nodesRes.status === 'fulfilled' ? nodesRes.value.items : []
  const campaigns = campaignsLoadState === 'loaded' && campaignsRes.status === 'fulfilled' ? campaignsRes.value.items : []

  const nodesFeedComplete = nodesLoadState === 'loaded' && Boolean(nodesCompleteness?.complete)

  const inspectedClusters = clusters.slice(0, POLICY_CATALOG_INSPECTION_CAP)
  const policyCatalogsTruncated = clusters.length > POLICY_CATALOG_INSPECTION_CAP
  const catalogResults = await Promise.allSettled(
    inspectedClusters.map(async cluster => {
      const catalog = await api<PolicyCatalog>(session, `/clusters/${encodeURIComponent(cluster.id)}/maintenance-policies`)
      return [cluster.id, catalog] as const
    }),
  )
  const catalogs = new Map<string, PolicyCatalog>()
  const catalogFailed = new Set<string>()
  catalogResults.forEach((result, idx) => {
    const cluster = inspectedClusters[idx]
    if (!cluster) return
    if (result.status === 'fulfilled') catalogs.set(result.value[0], result.value[1])
    else catalogFailed.add(cluster.id)
  })

  const nodesByCluster = new Map<string, InventoryNode[]>()
  for (const item of nodes) {
    const list = nodesByCluster.get(item.clusterId)
    if (list) list.push(item)
    else nodesByCluster.set(item.clusterId, [item])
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
    const clusterNodes = nodesByCluster.get(cluster.id) ?? []
    const readiness = summarizeClusterNodeReadiness(cluster, clusterNodes, nodesFeedComplete)
    const catalog = catalogs.get(cluster.id)
    const catalogInspected = catalogs.has(cluster.id) || catalogFailed.has(cluster.id)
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
      mode: catalogInspected ? clusterMode(cluster, catalog, catalogFailed.has(cluster.id)) : 'unknown',
      readyNodes: readiness.knownReady,
      totalNodes: readiness.evidenceComplete ? readiness.knownPresent : readiness.expectedTotal,
      issueNodes: readiness.knownIssues,
      nodeReadinessStatus: readiness.status,
      nodeReadinessLabel: readiness.label,
      nodeReadinessDetail: readiness.detail,
      nodeEvidenceComplete: readiness.evidenceComplete,
      activeOperations: activeOpsByCluster.get(cluster.id) ?? 0,
      capabilitiesSummary: caps,
    }
  })

  const partialWarnings: string[] = []
  if (clustersLoadState === 'loaded' && clustersCompleteness?.potentiallyIncomplete) {
    partialWarnings.push(
      `cluster list reached ${CLUSTERS_LIMIT} records without completeness confirmation${summary ? ` (Hub summary reports ${summary.clusters} total clusters)` : ''}`,
    )
  }
  if (nodesLoadState === 'loaded' && nodesCompleteness?.potentiallyIncomplete) {
    partialWarnings.push(
      `node inventory reached ${NODES_LIMIT} records without completeness confirmation${summary ? ` (Hub summary reports ${summary.nodes} total nodes)` : ''}; cluster readiness is marked Partial/Unknown rather than Healthy where node coverage may be incomplete`,
    )
  }
  if (policyCatalogsTruncated) {
    partialWarnings.push(
      `maintenance policy catalogs were inspected for the first ${POLICY_CATALOG_INSPECTION_CAP} of ${clusters.length} loaded clusters; remaining clusters show Mode unknown`,
    )
  }
  if (campaignsLoadState === 'loaded' && campaignsCompleteness?.potentiallyIncomplete) {
    partialWarnings.push(`active operations count reflects only the newest ${CAMPAIGNS_LIMIT} campaigns`)
  }
  const loadFailureMessages = [
    clustersLoadState !== 'loaded' ? describeLoadFailure(clustersLoadState, 'cluster directory') : '',
    nodesLoadState !== 'loaded' ? describeLoadFailure(nodesLoadState, 'node inventory') : '',
    campaignsLoadState !== 'loaded' ? describeLoadFailure(campaignsLoadState, 'active operations') : '',
  ].filter(Boolean)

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

      {loadFailureMessages.length > 0 && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>{loadFailureMessages.join(' ')}</span>
        </div>
      )}

      {partialWarnings.length > 0 && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>
            <strong>Partial inventory loaded:</strong> {partialWarnings.join('; ')}. Loaded counts are not presented as authoritative fleet totals.
          </span>
        </div>
      )}

      {clustersLoadState !== 'loaded' ? (
        <section className="card">
          <EmptyState
            title={clustersLoadState === 'unauthorized' ? 'Cluster inventory unauthorized' : clustersLoadState === 'malformed' ? 'Cluster inventory malformed' : 'Cluster inventory unavailable'}
            description={describeLoadFailure(clustersLoadState, 'cluster directory')}
            icon={<AlertTriangle size={16} />}
          />
        </section>
      ) : (
        <ClustersTable
          rows={rows}
          initialSearch={query.search ?? ''}
          partialInventory={Boolean(clustersCompleteness?.potentiallyIncomplete || nodesCompleteness?.potentiallyIncomplete || policyCatalogsTruncated)}
          authoritativeClusterTotal={summary?.clusters}
        />
      )}
    </Shell>
  )
}
