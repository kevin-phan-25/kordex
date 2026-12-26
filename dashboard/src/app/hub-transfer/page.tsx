import Link from 'next/link'
import {AlertTriangle, ArrowLeft} from 'lucide-react'
import {Shell} from '../../components/shell'
import {PageHeader} from '../../components/ui'
import {HubTransferWorkflow} from '../../components/hub-transfer-workflow'
import {api} from '../../lib/api'
import {apiURL, publicBrand, publicEdition, requireSession} from '../../lib/auth'
import {assessPageCompleteness} from '../../lib/inventory-completeness'
import {fetchManagementNoRedirect} from '../../lib/proxy'
import type {Cluster, Fleet, Page, Site} from '../../lib/types'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Transfer Hub authority'}

async function loadLocalHubTransferKey(): Promise<string | null> {
  try {
    const response = await fetchManagementNoRedirect(`${apiURL()}/v1/hub/registration-transfer-key`, {
      cache: 'no-store',
      signal: AbortSignal.timeout(5000),
    })
    if (!response.ok) return null
    const payload = await response.json() as {keyId?: string}
    return typeof payload.keyId === 'string' && /^[0-9a-f]{64}$/i.test(payload.keyId) ? payload.keyId.toLowerCase() : null
  } catch {
    return null
  }
}

export default async function HubTransferPage({searchParams}: {searchParams: Promise<{clusterId?: string}>}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])
  const [clusters, fleets, sites, localHubKeyId] = await Promise.allSettled([
    api<Page<Cluster>>(session, '/dashboard/clusters?limit=500'),
    api<Page<Fleet>>(session, '/dashboard/fleets?limit=500'),
    api<Page<Site>>(session, '/dashboard/sites?limit=500'),
    loadLocalHubTransferKey(),
  ])
  const canTransfer = session.role === 'administrator'
  const partialItems: string[] = []
  if (clusters.status === 'fulfilled' && assessPageCompleteness(clusters.value, 500).potentiallyIncomplete) partialItems.push('clusters (500 limit reached)')
  if (fleets.status === 'fulfilled' && assessPageCompleteness(fleets.value, 500).potentiallyIncomplete) partialItems.push('fleets (500 limit reached)')
  if (sites.status === 'fulfilled' && assessPageCompleteness(sites.value, 500).potentiallyIncomplete) partialItems.push('sites (500 limit reached)')
  return <Shell
    brand={publicBrand()}
    edition={publicEdition()}
    identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
    organization={session.organizationID}
    organizationName={session.organizationName}
  >
    <PageHeader
      eyebrow="Recovery / Authority"
      title="Transfer Hub authority"
      subtitle="Move one cluster registration to another Hub while preserving its permanent Kubernetes identity and local safety authority."
      actions={<Link className="button" href={query.clusterId ? `/fleet/clusters/${encodeURIComponent(query.clusterId)}` : '/clusters'}><ArrowLeft size={14}/>Clusters</Link>}
    />
    <div className="banner warning" role="status">This is a two-Hub administrative workflow. Source relinquishment and destination activation require distinct authorized approvers, fresh step-up authentication, a live quiescent cluster, and destination transport credentials. The Agent remains observe-only unless separately authorized.</div>
    {partialItems.length > 0 && (
      <div className="banner warning" role="status">
        <AlertTriangle size={15} aria-hidden="true" />
        <span><strong>Partial directory loaded:</strong> {partialItems.join(', ')}. Additional registrations may exist beyond the first 500 records.</span>
      </div>
    )}
    {clusters.status === 'fulfilled' && fleets.status === 'fulfilled' && sites.status === 'fulfilled'
      ? <HubTransferWorkflow
          organizationId={session.organizationID}
          actor={session.sub}
          canTransfer={canTransfer}
          localHubKeyId={localHubKeyId.status === 'fulfilled' ? localHubKeyId.value : null}
          clusters={clusters.value.items.map(cluster => ({id: cluster.id, name: cluster.name, provider: cluster.provider, connected: cluster.connected}))}
          fleets={fleets.value.items}
          sites={sites.value.items}
          initialClusterId={query.clusterId ?? ''}
        />
      : <div className="banner warning" role="alert">Transfer controls are unavailable because current cluster, fleet, or site inventory could not be verified.</div>}
  </Shell>
}
