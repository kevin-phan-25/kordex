import Link from 'next/link'
import {AlertTriangle, ArrowLeft, ArrowRight, Wrench} from 'lucide-react'
import {Shell} from '../../components/shell'
import {NodesTable, type NodeRow} from '../../components/nodes-table'
import {EmptyState, PageHeader} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import {assessPageCompleteness, buildNodesFilterHref, classifyLoadFailure, describeLoadFailure, type CollectionLoadState} from '../../lib/inventory-completeness'
import type {Cluster, InventoryNode, Page, Summary} from '../../lib/types'
import {formatClusterDistribution} from '../../lib/format'
import {nodeOperationalState} from '../../lib/node-health'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Nodes'}

const CLUSTER_DIRECTORY_LIMIT = 500
const NODES_PAGE_SIZE = 50
const VALID_SERVER_HEALTH = new Set(['healthy', 'degraded', 'unhealthy', 'unknown'])
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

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

  const hasActiveServerFilter = Boolean(serverClusterId || serverHealth || serverSearch)
  const summary = summaryRes.status === 'fulfilled' ? summaryRes.value : null
  const clustersCompleteness = clustersRes.status === 'fulfilled' ? assessPageCompleteness(clustersRes.value, CLUSTER_DIRECTORY_LIMIT) : null
  const rawNodesCompleteness = nodesRes.status === 'fulfilled'
    ? assessPageCompleteness(nodesRes.value, NODES_PAGE_SIZE + 1, {filtered: hasActiveServerFilter})
    : null
  const rawOffsetMismatch = Boolean(
    nodesRes.status === 'fulfilled'
    && rawNodesCompleteness
    && !rawNodesCompleteness.malformed
    && !rawNodesCompleteness.contradictory
    && nodesRes.value.offset !== undefined
    && rawNodesCompleteness.offset !== offset,
  )

  const clustersLoadState: CollectionLoadState = clustersRes.status === 'rejected'
    ? classifyLoadFailure(clustersRes.reason)
    : clustersCompleteness?.malformed || clustersCompleteness?.contradictory
      ? 'malformed'
      : 'loaded'
  const nodesLoadState: CollectionLoadState = nodesRes.status === 'rejected'
    ? classifyLoadFailure(nodesRes.reason)
    : rawNodesCompleteness?.malformed || rawNodesCompleteness?.contradictory || rawOffsetMismatch
      ? 'malformed'
      : 'loaded'

  const clusters = clustersLoadState === 'loaded' && clustersRes.status === 'fulfilled' ? clustersRes.value.items : []
  const nodesPage = nodesLoadState === 'loaded' && nodesRes.status === 'fulfilled' ? nodesRes.value : null
  const rawNodes = nodesPage?.items ?? []
  const hasNext = nodesLoadState === 'loaded' && (
    nodesPage?.hasMore === false
      ? false
      : rawNodes.length > NODES_PAGE_SIZE
        || nodesPage?.hasMore === true
        || (nodesPage?.total !== undefined && offset + Math.min(rawNodes.length, NODES_PAGE_SIZE) < nodesPage.total)
  )
  const hasPrevious = offset > 0
  const nodes = rawNodes.slice(0, NODES_PAGE_SIZE)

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
        {filtered: hasActiveServerFilter},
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

  const isPartialNodeView = Boolean(nodesLoadState === 'loaded' && (nodesCompleteness?.potentiallyIncomplete || hasPrevious || hasNext))
  const authoritativeFleetNodes = !hasActiveServerFilter && summary ? summary.nodes : nodesPage?.total
  const loadFailureMessages = [
    nodesLoadState !== 'loaded' ? describeLoadFailure(nodesLoadState, 'node inventory') : '',
    clustersLoadState !== 'loaded' ? describeLoadFailure(clustersLoadState, 'cluster directory') : '',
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

      {loadFailureMessages.length > 0 && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>{loadFailureMessages.join(' ')}</span>
        </div>
      )}

      {(isPartialNodeView || (clustersLoadState === 'loaded' && clustersCompleteness?.potentiallyIncomplete)) && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>
            <strong>Partial inventory page loaded:</strong>{' '}
            {isPartialNodeView && (
              <>
                Showing {rows.length} node{rows.length === 1 ? '' : 's'} starting at offset {offset}
                {hasActiveServerFilter
                  ? ' for the active server filter'
                  : authoritativeFleetNodes !== undefined
                    ? ` (organization summary reports ${authoritativeFleetNodes} total nodes)`
                    : ' (more nodes exist beyond this page)'}
                . Search, Cluster, and Health filters query the Hub server-side; Cordoned, Role, Architecture, Distribution, and sort apply only to the currently loaded page.{' '}
              </>
            )}
            {clustersLoadState === 'loaded' && clustersCompleteness?.potentiallyIncomplete && (
              <>
                Cluster filter dropdown loaded {clusters.length} clusters (response limit {CLUSTER_DIRECTORY_LIMIT} reached without completeness confirmation); additional clusters may exist.
              </>
            )}
          </span>
        </div>
      )}

      {nodesLoadState !== 'loaded' ? (
        <section className="card">
          <EmptyState
            title={nodesLoadState === 'unauthorized' ? 'Node inventory unauthorized' : nodesLoadState === 'malformed' ? 'Node inventory malformed' : 'Node inventory unavailable'}
            description={describeLoadFailure(nodesLoadState, 'node inventory')}
            icon={<AlertTriangle size={16} />}
          />
        </section>
      ) : (
        <NodesTable
          key={`${serverClusterId}|${serverHealth}|${serverSearch}|${offset}`}
          rows={rows}
          clusters={clusters.map(c => ({id: c.id, name: c.name}))}
          initialClusterId={serverClusterId}
          initialHealth={serverHealth}
          initialSearch={serverSearch}
          partialInventory={isPartialNodeView}
          hasActiveServerFilter={hasActiveServerFilter}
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
      )}

      {nodesLoadState === 'loaded' && (hasPrevious || hasNext) && (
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
                  href={buildNodesFilterHref({clusterId: serverClusterId, health: serverHealth, search: serverSearch, offset: Math.max(0, offset - NODES_PAGE_SIZE)})}
                >
                  <ArrowLeft size={13} />
                  Previous {NODES_PAGE_SIZE}
                </Link>
              )}
              {hasNext && (
                <Link
                  className="button small"
                  href={buildNodesFilterHref({clusterId: serverClusterId, health: serverHealth, search: serverSearch, offset: offset + NODES_PAGE_SIZE})}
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
