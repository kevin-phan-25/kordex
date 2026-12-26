import Link from 'next/link'
import {AlertTriangle, ArrowLeft, ArrowRight, Wrench} from 'lucide-react'
import {Shell} from '../../components/shell'
import {NodesTable, type NodeRow} from '../../components/nodes-table'
import {PageHeader} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import {assessPageCompleteness} from '../../lib/inventory-completeness'
import type {Cluster, InventoryNode, Page, Summary} from '../../lib/types'
import {formatClusterDistribution} from '../../lib/format'
import {nodeOperationalState} from '../../lib/node-health'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Nodes'}

const CLUSTER_DIRECTORY_LIMIT = 500
const NODES_PAGE_SIZE = 50
const VALID_SERVER_HEALTH = new Set(['healthy', 'degraded', 'unhealthy', 'unknown'])
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

function nodesPageHref(params: {clusterId?: string; health?: string; search?: string; offset?: number}): string {
  const query = new URLSearchParams()
  if (params.clusterId) query.set('clusterId', params.clusterId)
  if (params.health) query.set('health', params.health)
  if (params.search) query.set('search', params.search)
  if (params.offset && params.offset > 0) query.set('offset', String(params.offset))
  const qs = query.toString()
  return qs ? `/nodes?${qs}` : '/nodes'
}

export default async function NodesPage({
  searchParams,
}: {
  searchParams: Promise<{clusterId?: string; health?: string; search?: string; offset?: string}>
}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])
  const parsedOffset = Number.parseInt(query.offset ?? '0', 10)
  const offset = Number.isInteger(parsedOffset) && parsedOffset >= 0 && parsedOffset <= 100000 ? parsedOffset : 0
  const serverClusterId = query.clusterId && UUID_PATTERN.test(query.clusterId) ? query.clusterId : ''
  const serverHealth = query.health && VALID_SERVER_HEALTH.has(query.health) ? query.health : ''
  const serverSearch = (query.search ?? '').trim().slice(0, 128)

  const nodeQuery = new URLSearchParams({
    limit: String(NODES_PAGE_SIZE + 1),
    offset: String(offset),
  })
  if (serverClusterId) nodeQuery.set('clusterId', serverClusterId)
  if (serverHealth) nodeQuery.set('health', serverHealth)
  if (serverSearch) nodeQuery.set('search', serverSearch)

  const [summaryRes, clustersRes, nodesRes] = await Promise.allSettled([
    api<Summary>(session, '/summary'),
    api<Page<Cluster>>(session, `/dashboard/clusters?limit=${CLUSTER_DIRECTORY_LIMIT}`),
    api<Page<InventoryNode>>(session, `/nodes?${nodeQuery.toString()}`),
  ])

  const unavailable = clustersRes.status === 'rejected' || nodesRes.status === 'rejected'
  const summary = summaryRes.status === 'fulfilled' ? summaryRes.value : null
  const clustersPage = clustersRes.status === 'fulfilled' ? clustersRes.value : null
  const nodesPage = nodesRes.status === 'fulfilled' ? nodesRes.value : null

  const clusters = clustersPage?.items ?? []
  const rawNodes = nodesPage?.items ?? []
  const hasNext = rawNodes.length > NODES_PAGE_SIZE || nodesPage?.hasMore === true
  const hasPrevious = offset > 0
  const nodes = rawNodes.slice(0, NODES_PAGE_SIZE)

  const clustersCompleteness = clustersPage ? assessPageCompleteness(clustersPage, CLUSTER_DIRECTORY_LIMIT) : null
  const nodesCompleteness = nodesPage
    ? assessPageCompleteness(
        {
          items: nodes,
          limit: NODES_PAGE_SIZE,
          offset,
          total: nodesPage.total,
          hasMore: hasNext,
        },
        NODES_PAGE_SIZE,
      )
    : null

  const clusterMap = new Map(clusters.map(c => [c.id, c]))

  const rows: NodeRow[] = nodes.map(item => {
    const cluster = clusterMap.get(item.clusterId)
    return {
      uid: item.node.uid,
      name: item.node.name,
      clusterId: item.clusterId,
      clusterName: item.clusterName,
      provider: cluster?.provider || 'Unknown',
      distribution: formatClusterDistribution(item.node.lifecycle?.kubernetes.distribution || cluster?.compatibility?.distributionHints?.[0], cluster?.provider),
      role: item.node.controlPlane ? 'control-plane' : item.node.lifecycle?.kubernetes.role || 'worker',
      controlPlane: Boolean(item.node.controlPlane),
      architecture: item.node.architecture || 'Unknown',
      osImage: item.node.osImage || 'Not reported',
      kernelVersion: item.node.kernelVersion || '',
      kubernetesVersion: item.node.lifecycle?.kubernetes.version || item.node.kubeletVersion || '—',
      containerRuntime: item.node.containerRuntime || '',
      internalIp: item.node.internalIp || '',
      present: item.present,
      fresh: item.fresh,
      unschedulable: Boolean(item.node.unschedulable),
      readiness: nodeOperationalState(item),
      observedAt: item.observedAt,
    }
  })

  const hasActiveServerFilter = Boolean(serverClusterId || serverHealth || serverSearch)
  const isPartialNodeView = Boolean(nodesCompleteness?.potentiallyIncomplete || hasPrevious || hasNext)
  const authoritativeFleetNodes = !hasActiveServerFilter && summary ? summary.nodes : nodesPage?.total

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Fleet Control / Nodes"
        title="Nodes"
        subtitle="Server-paginated node inventory across managed clusters with OS, kernel, architecture, readiness, and scheduling visibility."
        actions={
          <>
            <Link className="button" href="/readiness">Readiness &amp; dry-run</Link>
            {['operator', 'administrator'].includes(session.role) && (
              <Link className="button primary" href="/campaigns/new">
                <Wrench size={14} />
                Schedule operation
              </Link>
            )}
          </>
        }
      />

      {unavailable && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>Some node inventory could not be loaded. Unavailable entries are never treated as Ready.</span>
        </div>
      )}

      {(isPartialNodeView || clustersCompleteness?.potentiallyIncomplete) && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>
            <strong>Partial inventory page loaded:</strong>{' '}
            {isPartialNodeView && (
              <>
                Showing {rows.length} node{rows.length === 1 ? '' : 's'} starting at offset {offset}
                {authoritativeFleetNodes !== undefined
                  ? ` (organization summary reports ${authoritativeFleetNodes} total nodes)`
                  : ' (more nodes exist beyond this page)'}
                . Filter counts below reflect only the loaded page, not the full fleet.{' '}
              </>
            )}
            {clustersCompleteness?.potentiallyIncomplete && (
              <>
                Cluster filter dropdown loaded {clusters.length} clusters (response limit {CLUSTER_DIRECTORY_LIMIT} reached without completeness confirmation); additional clusters may exist.
              </>
            )}
          </span>
        </div>
      )}

      <NodesTable
        rows={rows}
        clusters={clusters.map(c => ({id: c.id, name: c.name}))}
        initialClusterId={query.clusterId ?? ''}
        initialHealth={query.health ?? ''}
        initialSearch={query.search ?? ''}
        partialInventory={isPartialNodeView}
        authoritativeSummary={!hasActiveServerFilter && summary ? {
          total: summary.nodes,
          healthy: summary.healthyNodes,
          degraded: summary.degradedNodes,
          unhealthy: summary.unhealthyNodes,
          unknown: summary.unknownNodes,
        } : undefined}
        serverOffset={offset}
        serverPageSize={NODES_PAGE_SIZE}
        serverHasNext={hasNext}
      />

      {(hasPrevious || hasNext) && (
        <div className="card" style={{marginTop: 12}}>
          <div className="card-body" style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap'}}>
            <span className="secondary-cell">
              Server page offset {offset} · showing {rows.length} of up to {NODES_PAGE_SIZE} per page
              {authoritativeFleetNodes !== undefined ? ` · ${authoritativeFleetNodes} total reported by Hub` : ''}
            </span>
            <div style={{display: 'flex', gap: 8}}>
              {hasPrevious && (
                <Link
                  className="button small"
                  href={nodesPageHref({clusterId: serverClusterId, health: serverHealth, search: serverSearch, offset: Math.max(0, offset - NODES_PAGE_SIZE)})}
                >
                  <ArrowLeft size={13} />
                  Previous {NODES_PAGE_SIZE}
                </Link>
              )}
              {hasNext && (
                <Link
                  className="button small"
                  href={nodesPageHref({clusterId: serverClusterId, health: serverHealth, search: serverSearch, offset: offset + NODES_PAGE_SIZE})}
                >
                  Next {NODES_PAGE_SIZE}
                  <ArrowRight size={13} />
                </Link>
              )}
            </div>
          </div>
        </div>
      )}
    </Shell>
  )
}
