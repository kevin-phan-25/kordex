import Link from 'next/link'
import {AlertTriangle, Wrench} from 'lucide-react'
import {Shell} from '../../components/shell'
import {NodesTable, type NodeRow} from '../../components/nodes-table'
import {PageHeader} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {Cluster, InventoryNode, Page} from '../../lib/types'
import {formatClusterDistribution} from '../../lib/format'
import {nodeOperationalState} from '../../lib/node-health'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Nodes'}

export default async function NodesPage({
  searchParams,
}: {
  searchParams: Promise<{clusterId?: string; health?: string; search?: string}>
}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])

  const [clustersRes, nodesRes] = await Promise.allSettled([
    api<Page<Cluster>>(session, '/dashboard/clusters?limit=500'),
    api<Page<InventoryNode>>(session, '/nodes?limit=500'),
  ])

  const unavailable = clustersRes.status === 'rejected' || nodesRes.status === 'rejected'
  const clusters = clustersRes.status === 'fulfilled' ? clustersRes.value.items : []
  const nodes = nodesRes.status === 'fulfilled' ? nodesRes.value.items : []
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
        subtitle="Global inventory across all managed clusters with OS, kernel, architecture, readiness, and scheduling visibility."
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

      <NodesTable
        rows={rows}
        clusters={clusters.map(c => ({id: c.id, name: c.name}))}
        initialClusterId={query.clusterId ?? ''}
        initialHealth={query.health ?? ''}
        initialSearch={query.search ?? ''}
      />
    </Shell>
  )
}
