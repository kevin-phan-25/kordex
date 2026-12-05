import {Shield} from 'lucide-react'
import {AdminConsole} from '../../../components/admin-console'
import {Shell} from '../../../components/shell'
import {api} from '../../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../../lib/auth'
import type {ConcurrencyLimits} from '../../../lib/concurrency-policy'
import {evaluatePolicyNodeExclusions} from '../../../lib/safety-visibility'
import type {Audit,Campaign,Cluster,Fleet,InventoryNode,Membership,Page,PolicyCatalog,Role,Site} from '../../../lib/types'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Administration'}

type ConcurrencyPolicy = {limits: ConcurrencyLimits; revision: number}

export default async function AdminPage({searchParams}: {searchParams: Promise<{tab?: string}>}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])
  const validTab = query.tab === 'concurrency' || query.tab === 'policies' || query.tab === 'permissions' || query.tab === 'audit'
    ? query.tab
    : 'clusters'

  const [sites, fleets, clusters, nodes, campaigns, concurrency, audit, membershipResult] = await Promise.all([
    api<Page<Site>>(session, '/dashboard/sites?limit=500'),
    api<Page<Fleet>>(session, '/dashboard/fleets?limit=500'),
    api<Page<Cluster>>(session, '/dashboard/clusters?limit=500'),
    api<Page<InventoryNode>>(session, '/nodes?limit=500'),
    api<Page<Campaign>>(session, '/campaigns?limit=100'),
    api<ConcurrencyPolicy>(session, '/concurrency-policy'),
    api<Page<Audit>>(session, '/audit?limit=100'),
    session.role === 'administrator'
      ? api<Page<Membership>>(session, '/memberships?limit=200').catch(() => ({items: [] as Membership[], limit: 200, offset: 0}))
      : Promise.resolve({items: [] as Membership[], limit: 200, offset: 0}),
  ])

  const catalogEntries = await Promise.all(
    clusters.items.map(async cluster => {
      try {
        const catalog = await api<PolicyCatalog>(session, `/clusters/${encodeURIComponent(cluster.id)}/maintenance-policies`)
        return [cluster.id, catalog] as const
      } catch {
        return [cluster.id, {observedAt: null, fresh: false, items: []} as PolicyCatalog] as const
      }
    }),
  )
  const catalogMap = new Map<string, PolicyCatalog>(catalogEntries)
  const initialCatalogs = Object.fromEntries(catalogEntries)
  const exclusions = evaluatePolicyNodeExclusions(nodes.items, catalogMap)

  return <Shell
    brand={publicBrand()} edition={publicEdition()}
    identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
    organization={session.organizationID}
    organizationName={session.organizationName}
  >
    <div className="eyebrow">GOVERNANCE / ADMINISTRATION</div>
    <div className="page-title-row">
      <div>
        <h1 className="page-title">Organization administration</h1>
        <p className="page-subtitle">Cluster enrollment, agent lifecycle, concurrency limits, maintenance windows, policy discovery, node exclusions, RBAC, and audit history.</p>
      </div>
      <span className="status blue"><Shield size={12}/>{session.role}</span>
    </div>
    <AdminConsole
      organizationID={session.organizationID}
      organizationName={session.organizationName}
      role={(session.role === 'administrator' || session.role === 'approver' || session.role === 'operator' || session.role === 'viewer' ? session.role : 'viewer') as Role}
      subject={session.sub}
      initialSites={sites.items}
      initialFleets={fleets.items}
      initialClusters={clusters.items}
      initialCampaigns={campaigns.items}
      initialConcurrency={concurrency}
      initialCatalogs={initialCatalogs}
      initialExclusions={exclusions}
      initialMemberships={membershipResult.items}
      initialAudit={audit.items}
      renderedAt={new Date().toISOString()}
      initialTab={validTab}
    />
  </Shell>
}
