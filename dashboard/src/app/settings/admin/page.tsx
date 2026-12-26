import {Shield} from 'lucide-react'
import {AdminConsole} from '../../../components/admin-console'
import {Shell} from '../../../components/shell'
import {api} from '../../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../../lib/auth'
import type {ConcurrencyLimits} from '../../../lib/concurrency-policy'
import {assessPageCompleteness} from '../../../lib/inventory-completeness'
import {evaluatePolicyNodeExclusions} from '../../../lib/safety-visibility'
import type {Audit,Campaign,Cluster,Fleet,InventoryNode,Membership,Page,PolicyCatalog,Role,Site,Summary} from '../../../lib/types'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Administration'}

const DIRECTORY_LIMIT = 500
const CAMPAIGNS_LIMIT = 100
const AUDIT_LIMIT = 100
const MEMBERSHIPS_LIMIT = 200
const POLICY_CATALOG_CAP = 40

type ConcurrencyPolicy = {limits: ConcurrencyLimits; revision: number}

export default async function AdminPage({searchParams}: {searchParams: Promise<{tab?: string}>}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])
  const validTab = query.tab === 'concurrency' || query.tab === 'policies' || query.tab === 'permissions' || query.tab === 'audit'
    ? query.tab
    : 'clusters'

  const [summary, sites, fleets, clusters, nodes, campaigns, concurrency, audit, membershipResult] = await Promise.all([
    api<Summary>(session, '/summary').catch(() => null),
    api<Page<Site>>(session, `/dashboard/sites?limit=${DIRECTORY_LIMIT}`),
    api<Page<Fleet>>(session, `/dashboard/fleets?limit=${DIRECTORY_LIMIT}`),
    api<Page<Cluster>>(session, `/dashboard/clusters?limit=${DIRECTORY_LIMIT}`),
    api<Page<InventoryNode>>(session, `/nodes?limit=${DIRECTORY_LIMIT}`),
    api<Page<Campaign>>(session, `/campaigns?limit=${CAMPAIGNS_LIMIT}`),
    api<ConcurrencyPolicy>(session, '/concurrency-policy'),
    api<Page<Audit>>(session, `/audit?limit=${AUDIT_LIMIT}`),
    session.role === 'administrator'
      ? api<Page<Membership>>(session, `/memberships?limit=${MEMBERSHIPS_LIMIT}`).catch(() => ({items: [] as Membership[], limit: MEMBERSHIPS_LIMIT, offset: 0}))
      : Promise.resolve({items: [] as Membership[], limit: MEMBERSHIPS_LIMIT, offset: 0}),
  ])

  const inspectedClusters = clusters.items.slice(0, POLICY_CATALOG_CAP)
  const policyCapReached = clusters.items.length > POLICY_CATALOG_CAP
  const catalogEntries = await Promise.all(
    inspectedClusters.map(async cluster => {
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

  const sitesCompleteness = assessPageCompleteness(sites, DIRECTORY_LIMIT)
  const fleetsCompleteness = assessPageCompleteness(fleets, DIRECTORY_LIMIT)
  const clustersCompleteness = assessPageCompleteness(clusters, DIRECTORY_LIMIT)
  const nodesCompleteness = assessPageCompleteness(nodes, DIRECTORY_LIMIT)
  const campaignsCompleteness = assessPageCompleteness(campaigns, CAMPAIGNS_LIMIT)
  const auditCompleteness = assessPageCompleteness(audit, AUDIT_LIMIT)
  const membershipsCompleteness = assessPageCompleteness(membershipResult, MEMBERSHIPS_LIMIT)

  const partialInventoryNotices: string[] = []
  if (clustersCompleteness.potentiallyIncomplete) {
    partialInventoryNotices.push(`clusters reached ${DIRECTORY_LIMIT}${summary ? ` (Hub summary reports ${summary.clusters} total)` : ''}`)
  }
  if (nodesCompleteness.potentiallyIncomplete) {
    partialInventoryNotices.push(`nodes reached ${DIRECTORY_LIMIT}${summary ? ` (Hub summary reports ${summary.nodes} total)` : ''}`)
  }
  if (sitesCompleteness.potentiallyIncomplete) partialInventoryNotices.push(`sites reached ${DIRECTORY_LIMIT}`)
  if (fleetsCompleteness.potentiallyIncomplete) partialInventoryNotices.push(`fleets reached ${DIRECTORY_LIMIT}`)
  if (policyCapReached) partialInventoryNotices.push(`policy catalogs inspected for ${POLICY_CATALOG_CAP} of ${clusters.items.length} loaded clusters`)
  if (campaignsCompleteness.potentiallyIncomplete) partialInventoryNotices.push(`maintenance windows reflect the newest ${CAMPAIGNS_LIMIT} campaigns`)
  if (auditCompleteness.potentiallyIncomplete) partialInventoryNotices.push(`audit preview reflects the newest ${AUDIT_LIMIT} events`)
  if (session.role === 'administrator' && membershipsCompleteness.potentiallyIncomplete) {
    partialInventoryNotices.push(`memberships reached ${MEMBERSHIPS_LIMIT}`)
  }

  const policyExclusionsIncomplete =
    nodesCompleteness.potentiallyIncomplete || clustersCompleteness.potentiallyIncomplete || policyCapReached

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
      partialInventoryNotices={partialInventoryNotices}
      policyExclusionsIncomplete={policyExclusionsIncomplete}
      authoritativeTotals={summary ? {clusters: summary.clusters, nodes: summary.nodes, sites: summary.sites, fleets: summary.fleets} : undefined}
    />
  </Shell>
}
