import Link from 'next/link'
import {AlertTriangle, ArrowLeft} from 'lucide-react'
import {Shell} from '../../components/shell'
import {PageHeader} from '../../components/ui'
import {ConnectClusterWizard} from '../../components/connect-cluster-wizard'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import {assessPageCompleteness} from '../../lib/inventory-completeness'
import type {Fleet, Page, Role, Site} from '../../lib/types'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Connect cluster'}

const DIRECTORY_LIMIT = 500

export default async function ConnectClusterPage() {
  const session = await requireSession()
  const [sites, fleets] = await Promise.all([
    api<Page<Site>>(session, `/dashboard/sites?limit=${DIRECTORY_LIMIT}`),
    api<Page<Fleet>>(session, `/dashboard/fleets?limit=${DIRECTORY_LIMIT}`),
  ])
  const sitesPartial = assessPageCompleteness(sites, DIRECTORY_LIMIT).potentiallyIncomplete
  const fleetsPartial = assessPageCompleteness(fleets, DIRECTORY_LIMIT).potentiallyIncomplete
  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Clusters / Onboarding"
        title="Connect a Kubernetes cluster"
        subtitle="Five guided steps to register a standard Kubernetes cluster in read-only Observer mode, deploy the outbound Agent, and verify live inventory."
        actions={
          <Link className="button" href="/clusters">
            <ArrowLeft size={14} />
            Back to clusters
          </Link>
        }
      />
      {(sitesPartial || fleetsPartial) && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>
            <strong>Partial directory loaded:</strong>{' '}
            {[
              sitesPartial ? `sites reached ${DIRECTORY_LIMIT} without completeness confirmation` : '',
              fleetsPartial ? `fleets reached ${DIRECTORY_LIMIT} without completeness confirmation` : '',
            ].filter(Boolean).join('; ')}. Additional sites or fleets may exist outside this dropdown.
          </span>
        </div>
      )}
      <ConnectClusterWizard
        sites={sites.items}
        fleets={fleets.items}
        organizationID={session.organizationID}
        role={(session.role === 'administrator' || session.role === 'approver' || session.role === 'operator' || session.role === 'viewer' ? session.role : 'viewer') as Role}
      />
    </Shell>
  )
}
