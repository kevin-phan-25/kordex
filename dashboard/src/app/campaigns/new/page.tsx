import Link from 'next/link'
import {redirect} from 'next/navigation'
import {AlertTriangle, ArrowLeft} from 'lucide-react'
import {CampaignForm} from '../../../components/campaign-form'
import {Shell} from '../../../components/shell'
import {PageHeader} from '../../../components/ui'
import {publicBrand, publicEdition, requireSession} from '../../../lib/auth'
import {api} from '../../../lib/api'
import {assessPageCompleteness} from '../../../lib/inventory-completeness'
import type {Cluster, Fleet, InventoryNode, Page, Site} from '../../../lib/types'
import {canPlanCampaign, exactNodeCampaignTarget} from '../../../lib/campaign-target'

export const metadata = {title: 'Schedule maintenance'}

const DIRECTORY_LIMIT = 500

export default async function NewCampaign({
  searchParams,
}: {
  searchParams: Promise<{clusterId?: string; nodeUid?: string; action?: string}>
}) {
  const session = await requireSession()
  if (!canPlanCampaign(session.role)) redirect('/campaigns')

  const [{clusterId, nodeUid, action}, fleetsPage, sitesPage, clustersPage] = await Promise.all([
    searchParams,
    api<Page<Fleet>>(session, `/dashboard/fleets?limit=${DIRECTORY_LIMIT}`),
    api<Page<Site>>(session, `/dashboard/sites?limit=${DIRECTORY_LIMIT}`),
    api<Page<Cluster>>(session, `/clusters?limit=${DIRECTORY_LIMIT}`),
  ])

  const fleetsCompleteness = assessPageCompleteness(fleetsPage, DIRECTORY_LIMIT)
  const sitesCompleteness = assessPageCompleteness(sitesPage, DIRECTORY_LIMIT)
  const clustersCompleteness = assessPageCompleteness(clustersPage, DIRECTORY_LIMIT)
  const fleets = !fleetsCompleteness.malformed && !fleetsCompleteness.contradictory ? fleetsPage.items : []
  const sites = !sitesCompleteness.malformed && !sitesCompleteness.contradictory ? sitesPage.items : []
  const clusters = !clustersCompleteness.malformed && !clustersCompleteness.contradictory ? clustersPage.items : []
  const directoryPartialReasons: string[] = []
  if (clustersCompleteness.malformed || clustersCompleteness.contradictory) {
    directoryPartialReasons.push('clusters returned malformed pagination metadata')
  } else if (clustersCompleteness.potentiallyIncomplete) {
    directoryPartialReasons.push(`clusters (${clusters.length} loaded, limit ${DIRECTORY_LIMIT} reached without completeness confirmation)`)
  }
  if (fleetsCompleteness.malformed || fleetsCompleteness.contradictory) {
    directoryPartialReasons.push('fleets returned malformed pagination metadata')
  } else if (fleetsCompleteness.potentiallyIncomplete) {
    directoryPartialReasons.push(`fleets (${fleets.length} loaded, limit ${DIRECTORY_LIMIT} reached)`)
  }
  if (sitesCompleteness.malformed || sitesCompleteness.contradictory) {
    directoryPartialReasons.push('sites returned malformed pagination metadata')
  } else if (sitesCompleteness.potentiallyIncomplete) {
    directoryPartialReasons.push(`sites (${sites.length} loaded, limit ${DIRECTORY_LIMIT} reached)`)
  }

  const allowedInitialActions = new Set(['ValidateOnly', 'DrainAndVerify', 'UpgradePackages', 'UpgradeK3s'])
  const initialAction = action && allowedInitialActions.has(action) ? action : undefined

  let initialTarget: ReturnType<typeof exactNodeCampaignTarget>
  let targetNotice = ''
  if (clusterId && nodeUid && clusters.some(cluster => cluster.id === clusterId)) {
    try {
      const query = new URLSearchParams({clusterId, nodeUid, limit: '1'})
      const result = await api<Page<InventoryNode>>(session, `/nodes?${query}`)
      initialTarget = exactNodeCampaignTarget(
        result.items.length === 1 ? result.items[0] : undefined,
        clusterId,
        nodeUid,
      )
      if (!initialTarget) {
        targetNotice = 'The requested node is no longer a fresh, present worker with an exact hostname label. It was not preselected; refresh inventory and choose the node again.'
      }
    } catch {
      targetNotice = 'The selected node could not be revalidated from current inventory. It was not preselected.'
    }
  } else if (clusterId && !clusters.some(cluster => cluster.id === clusterId) && clustersCompleteness.potentiallyIncomplete) {
    targetNotice = `The requested cluster was not in the first ${DIRECTORY_LIMIT} loaded cluster records. Bulk site/fleet selection may also be incomplete until paginated cluster lookup is available.`
  }

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Maintenance / Plan"
        title="Schedule maintenance"
        subtitle="Select targets, assess readiness and blockers, confirm policy-driven authorization, then monitor execution."
        actions={
          <Link className="button" href="/campaigns">
            <ArrowLeft size={14} />
            Back to maintenance
          </Link>
        }
      />
      {directoryPartialReasons.length > 0 && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>
            <strong>Partial target directory loaded:</strong> {directoryPartialReasons.join('; ')}. Bulk site/fleet cluster selection is disabled until complete directory coverage is available; Hub campaign preview and local Operator preflight remain authoritative.
          </span>
        </div>
      )}
      {targetNotice && <div className="banner warning" role="status">{targetNotice}</div>}
      {!clusters.length ? (
        <div className="banner warning">
          Connect a cluster and install its outbound agent before scheduling maintenance.{' '}
          <Link className="table-link" href="/connect-cluster">Connect cluster</Link>
        </div>
      ) : (
        <CampaignForm
          clusters={clusters}
          fleets={fleets}
          sites={sites}
          organizationID={session.organizationID}
          initialTarget={initialTarget}
          initialClusterId={clusterId}
          initialAction={initialAction}
          directoryIncomplete={clustersCompleteness.potentiallyIncomplete}
        />
      )}
    </Shell>
  )
}
