import Link from 'next/link'
import {ArrowLeft} from 'lucide-react'
import {Shell} from '../../components/shell'
import {PageHeader} from '../../components/ui'
import {HubTransferWorkflow} from '../../components/hub-transfer-workflow'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {Cluster, Fleet, Page, Site} from '../../lib/types'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Transfer Hub authority'}

export default async function HubTransferPage({searchParams}: {searchParams: Promise<{clusterId?: string}>}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])
  const [clusters, fleets, sites] = await Promise.allSettled([
    api<Page<Cluster>>(session, '/dashboard/clusters?limit=500'),
    api<Page<Fleet>>(session, '/dashboard/fleets?limit=500'),
    api<Page<Site>>(session, '/dashboard/sites?limit=500'),
  ])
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
      actions={<Link className="button" href={query.clusterId ? `/fleet/clusters/${encodeURIComponent(query.clusterId)}` : '/fleet?tab=clusters'}><ArrowLeft size={14}/>Infrastructure</Link>}
    />
    <div className="banner warning" role="status">This is a two-Hub administrative workflow. Source relinquishment and destination activation require distinct authorized approvers, fresh step-up authentication, a live quiescent cluster, and destination transport credentials. The Agent remains observe-only unless separately authorized.</div>
    {clusters.status === 'fulfilled' && fleets.status === 'fulfilled' && sites.status === 'fulfilled'
      ? <HubTransferWorkflow
          organizationId={session.organizationID}
          actor={session.sub}
          clusters={clusters.value.items.map(cluster => ({id: cluster.id, name: cluster.name, provider: cluster.provider, connected: cluster.connected}))}
          fleets={fleets.value.items}
          sites={sites.value.items}
          initialClusterId={query.clusterId ?? ''}
        />
      : <div className="banner warning" role="alert">Transfer controls are unavailable because current cluster, fleet, or site inventory could not be verified.</div>}
  </Shell>
}
