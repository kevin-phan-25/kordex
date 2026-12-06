import {Shell} from '../../components/shell'
import {ConnectClusterWizard} from '../../components/connect-cluster-wizard'
import {api} from '../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../lib/auth'
import type {Fleet,Page,Role,Site} from '../../lib/types'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Connect cluster'}

export default async function ConnectClusterPage() {
  const session = await requireSession()
  const [sites,fleets] = await Promise.all([
    api<Page<Site>>(session,'/dashboard/sites?limit=500'),
    api<Page<Fleet>>(session,'/dashboard/fleets?limit=500'),
  ])
  return <Shell brand={publicBrand()} edition={publicEdition()} identity={{name:session.name,email:session.email,role:session.role,subject:session.sub}} organization={session.organizationID} organizationName={session.organizationName}>
    <div className="eyebrow">GET STARTED / CONNECT INFRASTRUCTURE</div>
    <div className="page-title-row"><div><h1 className="page-title">Connect a cluster</h1><p className="page-subtitle">Register the cluster, install the read-only observer, and confirm its first report.</p></div></div>
    <ConnectClusterWizard sites={sites.items} fleets={fleets.items} organizationID={session.organizationID} role={(session.role==='administrator'||session.role==='approver'||session.role==='operator'||session.role==='viewer'?session.role:'viewer') as Role}/>
  </Shell>
}
