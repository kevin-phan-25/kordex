import {Shield} from 'lucide-react'
import {AdminConsole} from '../../../components/admin-console'
import {Shell} from '../../../components/shell'
import {api} from '../../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../../lib/auth'
import type {ConcurrencyLimits} from '../../../lib/concurrency-policy'
import {assessPageCompleteness, classifyLoadFailure, describeLoadFailure, type CollectionLoadState} from '../../../lib/inventory-completeness'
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

  const [summaryRes, sitesRes, fleetsRes, clustersRes, nodesRes, campaignsRes, concurrencyRes, auditRes, membershipRes] = await Promise.allSettled([
    api<Summary>(session, '/summary'),
    api<Page<Site>>(session, `/dashboard/sites?limit=${DIRECTORY_LIMIT}`),
    api<Page<Fleet>>(session, `/dashboard/fleets?limit=${DIRECTORY_LIMIT}`),
    api<Page<Cluster>>(session, `/dashboard/clusters?limit=${DIRECTORY_LIMIT}`),
    api<Page<InventoryNode>>(session, `/nodes?limit=${DIRECTORY_LIMIT}`),
    api<Page<Campaign>>(session, `/campaigns?limit=${CAMPAIGNS_LIMIT}`),
    api<ConcurrencyPolicy>(session, '/concurrency-policy'),
    api<Page<Audit>>(session, `/audit?limit=${AUDIT_LIMIT}`),
    session.role === 'administrator'
      ? api<Page<Membership>>(session, `/memberships?limit=${MEMBERSHIPS_LIMIT}`)
      : Promise.resolve({items: [] as Membership[], limit: MEMBERSHIPS_LIMIT, offset: 0}),
  ])

  const summary = summaryRes.status === 'fulfilled' ? summaryRes.value : null
  const sitesCompleteness = sitesRes.status === 'fulfilled' ? assessPageCompleteness(sitesRes.value, DIRECTORY_LIMIT) : null
  const fleetsCompleteness = fleetsRes.status === 'fulfilled' ? assessPageCompleteness(fleetsRes.value, DIRECTORY_LIMIT) : null
  const clustersCompleteness = clustersRes.status === 'fulfilled' ? assessPageCompleteness(clustersRes.value, DIRECTORY_LIMIT) : null
  const nodesCompleteness = nodesRes.status === 'fulfilled' ? assessPageCompleteness(nodesRes.value, DIRECTORY_LIMIT) : null
  const campaignsCompleteness = campaignsRes.status === 'fulfilled' ? assessPageCompleteness(campaignsRes.value, CAMPAIGNS_LIMIT) : null
  const auditCompleteness = auditRes.status === 'fulfilled' ? assessPageCompleteness(auditRes.value, AUDIT_LIMIT) : null
  const membershipsCompleteness = membershipRes.status === 'fulfilled' ? assessPageCompleteness(membershipRes.value, MEMBERSHIPS_LIMIT) : null

  const stateOf = (res: PromiseSettledResult<unknown>, comp: ReturnType<typeof assessPageCompleteness> | null): CollectionLoadState =>
    res.status === 'rejected'
      ? classifyLoadFailure(res.reason)
      : comp?.malformed || comp?.contradictory
        ? 'malformed'
        : 'loaded'

  const sitesState = stateOf(sitesRes, sitesCompleteness)
  const fleetsState = stateOf(fleetsRes, fleetsCompleteness)
  const clustersState = stateOf(clustersRes, clustersCompleteness)
  const nodesState = stateOf(nodesRes, nodesCompleteness)
  const campaignsState = stateOf(campaignsRes, campaignsCompleteness)
  const auditState = stateOf(auditRes, auditCompleteness)
  const membershipsState = session.role === 'administrator' ? stateOf(membershipRes, membershipsCompleteness) : 'loaded'
  const concurrencyState: CollectionLoadState = concurrencyRes.status === 'rejected' ? classifyLoadFailure(concurrencyRes.reason) : 'loaded'

  const sites = sitesState === 'loaded' && sitesRes.status === 'fulfilled' ? sitesRes.value : {items: [] as Site[], limit: DIRECTORY_LIMIT, offset: 0}
  const fleets = fleetsState === 'loaded' && fleetsRes.status === 'fulfilled' ? fleetsRes.value : {items: [] as Fleet[], limit: DIRECTORY_LIMIT, offset: 0}
  const clusters = clustersState === 'loaded' && clustersRes.status === 'fulfilled' ? clustersRes.value : {items: [] as Cluster[], limit: DIRECTORY_LIMIT, offset: 0}
  const nodes = nodesState === 'loaded' && nodesRes.status === 'fulfilled' ? nodesRes.value : {items: [] as InventoryNode[], limit: DIRECTORY_LIMIT, offset: 0}
  const campaigns = campaignsState === 'loaded' && campaignsRes.status === 'fulfilled' ? campaignsRes.value : {items: [] as Campaign[], limit: CAMPAIGNS_LIMIT, offset: 0}
  const audit = auditState === 'loaded' && auditRes.status === 'fulfilled' ? auditRes.value : {items: [] as Audit[], limit: AUDIT_LIMIT, offset: 0}
  const membershipResult = membershipsState === 'loaded' && membershipRes.status === 'fulfilled' ? membershipRes.value : {items: [] as Membership[], limit: MEMBERSHIPS_LIMIT, offset: 0}
  const concurrency = concurrencyState === 'loaded' && concurrencyRes.status === 'fulfilled'
    ? concurrencyRes.value
    : {limits: {organization: 1, fleet: 1, site: 1, zone: 1, cluster: 1, node: 1, maxUnavailablePerSite: 1}, revision: 0}

  const inspectedClusters = clusters.items.slice(0, POLICY_CATALOG_CAP)
  const policyCapReached = clusters.items.length > POLICY_CATALOG_CAP
  const failedCatalogIds: string[] = []
  const catalogEntries = await Promise.all(
    inspectedClusters.map(async cluster => {
      try {
        const catalog = await api<PolicyCatalog>(session, `/clusters/${encodeURIComponent(cluster.id)}/maintenance-policies`)
        return [cluster.id, catalog] as const
      } catch {
        failedCatalogIds.push(cluster.id)
        return [cluster.id, {observedAt: null, fresh: false, items: []} as PolicyCatalog] as const
      }
    }),
  )
  const catalogMap = new Map<string, PolicyCatalog>(catalogEntries)
  const initialCatalogs = Object.fromEntries(catalogEntries)
  const exclusions = evaluatePolicyNodeExclusions(nodes.items, catalogMap)

  const unavailableNotices: string[] = []
  if (clustersState !== 'loaded') unavailableNotices.push(describeLoadFailure(clustersState, 'clusters directory'))
  if (nodesState !== 'loaded') unavailableNotices.push(describeLoadFailure(nodesState, 'node inventory'))
  if (sitesState !== 'loaded') unavailableNotices.push(describeLoadFailure(sitesState, 'sites directory'))
  if (fleetsState !== 'loaded') unavailableNotices.push(describeLoadFailure(fleetsState, 'fleets directory'))
  if (campaignsState !== 'loaded') unavailableNotices.push(describeLoadFailure(campaignsState, 'campaigns'))
  if (auditState !== 'loaded') unavailableNotices.push(describeLoadFailure(auditState, 'audit history'))
  if (concurrencyState !== 'loaded') unavailableNotices.push(describeLoadFailure(concurrencyState, 'concurrency policy'))
  if (session.role === 'administrator' && membershipsState !== 'loaded') unavailableNotices.push(describeLoadFailure(membershipsState, 'organization memberships'))

  const partialInventoryNotices: string[] = []
  if (clustersState === 'loaded' && clustersCompleteness?.potentiallyIncomplete) {
    partialInventoryNotices.push(`clusters reached ${DIRECTORY_LIMIT}${summary ? ` (Hub summary reports ${summary.clusters} total)` : ''}`)
  }
  if (nodesState === 'loaded' && nodesCompleteness?.potentiallyIncomplete) {
    partialInventoryNotices.push(`nodes reached ${DIRECTORY_LIMIT}${summary ? ` (Hub summary reports ${summary.nodes} total)` : ''}`)
  }
  if (sitesState === 'loaded' && sitesCompleteness?.potentiallyIncomplete) partialInventoryNotices.push(`sites reached ${DIRECTORY_LIMIT}`)
  if (fleetsState === 'loaded' && fleetsCompleteness?.potentiallyIncomplete) partialInventoryNotices.push(`fleets reached ${DIRECTORY_LIMIT}`)
  if (policyCapReached) partialInventoryNotices.push(`policy catalogs inspected for ${POLICY_CATALOG_CAP} of ${clusters.items.length} loaded clusters`)
  if (failedCatalogIds.length > 0) partialInventoryNotices.push(`${failedCatalogIds.length} cluster policy catalog request${failedCatalogIds.length === 1 ? '' : 's'} failed`)
  if (campaignsState === 'loaded' && campaignsCompleteness?.potentiallyIncomplete) partialInventoryNotices.push(`maintenance windows reflect the newest ${CAMPAIGNS_LIMIT} campaigns`)
  if (auditState === 'loaded' && auditCompleteness?.potentiallyIncomplete) partialInventoryNotices.push(`audit preview reflects the newest ${AUDIT_LIMIT} events`)
  if (session.role === 'administrator' && membershipsState === 'loaded' && membershipsCompleteness?.potentiallyIncomplete) {
    partialInventoryNotices.push(`memberships reached ${MEMBERSHIPS_LIMIT}`)
  }

  const policyExclusionsIncomplete =
    nodesState !== 'loaded'
    || clustersState !== 'loaded'
    || Boolean(nodesCompleteness?.potentiallyIncomplete)
    || Boolean(clustersCompleteness?.potentiallyIncomplete)
    || policyCapReached
    || failedCatalogIds.length > 0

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
      unavailableNotices={unavailableNotices}
      failedCatalogClusterIds={failedCatalogIds}
      clustersUnavailable={clustersState !== 'loaded'}
      membershipsUnavailable={session.role === 'administrator' && membershipsState !== 'loaded'}
      concurrencyUnavailable={concurrencyState !== 'loaded'}
      policyExclusionsIncomplete={policyExclusionsIncomplete}
      authoritativeTotals={summary ? {clusters: summary.clusters, nodes: summary.nodes, sites: summary.sites, fleets: summary.fleets} : undefined}
    />
  </Shell>
}
