import Link from 'next/link'
import {redirect} from 'next/navigation'
import {ArrowLeft} from 'lucide-react'
import {CampaignForm} from '../../../components/campaign-form'
import {Shell} from '../../../components/shell'
import {PageHeader} from '../../../components/ui'
import {publicBrand, publicEdition, requireSession} from '../../../lib/auth'
import {api} from '../../../lib/api'
import type {Cluster, Fleet, InventoryNode, Page, Site} from '../../../lib/types'
import {canPlanCampaign, exactNodeCampaignTarget} from '../../../lib/campaign-target'

export const metadata = {title: 'Schedule maintenance'}

async function listAll<T>(
  session: Awaited<ReturnType<typeof requireSession>>,
  path: string,
): Promise<T[]> {
  const limit = 500
  const items: T[] = []
  for (let offset = 0; offset <= 100000; offset += limit) {
    const page = await api<Page<T>>(session, `${path}?limit=${limit}&offset=${offset}`)
    items.push(...page.items)
    if (page.items.length < limit) return items
    if (page.offset !== offset || page.limit !== limit) {
      throw new Error('Unexpected pagination response while loading maintenance targets.')
    }
  }
  throw new Error('Target directory exceeds the maximum supported inventory offset.')
}

export default async function NewCampaign({
  searchParams,
}: {
  searchParams: Promise<{clusterId?: string; nodeUid?: string; action?: string}>
}) {
  const session = await requireSession()
  if (!canPlanCampaign(session.role)) redirect('/campaigns')

  const [{clusterId, nodeUid, action}, fleets, sites, clusters] = await Promise.all([
    searchParams,
    listAll<Fleet>(session, '/dashboard/fleets'),
    listAll<Site>(session, '/dashboard/sites'),
    listAll<Cluster>(session, '/clusters'),
  ])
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
        />
      )}
    </Shell>
  )
}
