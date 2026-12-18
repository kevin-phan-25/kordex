import Link from 'next/link'
import {ArrowRight,Filter,Plus,ShieldAlert} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {api} from '../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../lib/auth'
import type {Campaign,Cluster,Page} from '../../lib/types'
import {date,shortID} from '../../lib/format'
import {buildMaintenanceTaskBoard} from '../../lib/maintenance-tasks'

export const dynamic='force-dynamic'
export const metadata={title:'Maintenance campaigns'}

export default async function CampaignList({searchParams}:{searchParams:Promise<{filter?:string}>}){
  const[s,q]=await Promise.all([requireSession(),searchParams])
  const[p,clusters]=await Promise.all([
    api<Page<Campaign>>(s,'/campaigns?limit=100'),
    api<Page<Cluster>>(s,'/dashboard/clusters?limit=500'),
  ])
  const board=buildMaintenanceTaskBoard({role:s.role,campaigns:p.items,clusters:clusters.items})
  const items=q.filter==='approval'?p.items.filter(x=>x.phase==='AwaitingApproval'):p.items

  return <Shell brand={publicBrand()} edition={publicEdition()} identity={{name:s.name,email:s.email,role:s.role,subject:s.sub}} organization={s.organizationID} organizationName={s.organizationName}>
    <div className="eyebrow">OPERATIONS / TASK-ORIENTED FLEET MAINTENANCE</div>
    <div className="page-title-row">
      <div>
        <h1 className="page-title">Maintenance campaigns</h1>
        <p className="page-subtitle">Choose a supported maintenance workflow with independent approvals, signed permits, and local Operator safety gates.</p>
      </div>
      {board.canLaunch&&<Link className="button primary" href="/campaigns/new"><Plus size={14}/> New campaign</Link>}
    </div>

    <div className="metrics-grid" style={{marginBottom:16}}>
      <div className="card metric"><div className="metric-top">Connected clusters</div><div className="metric-value">{board.connectedClusters} / {board.totalClusters}</div><div className="metric-foot">Fresh authenticated inventory required</div></div>
      <Link className="card metric" href="/campaigns?filter=approval"><div className="metric-top">Awaiting approval</div><div className="metric-value">{board.awaitingApproval}</div><div className="metric-foot">Requires independent human approver</div></Link>
      <div className="card metric"><div className="metric-top">Active campaigns</div><div className="metric-value">{board.activeCount}</div><div className="metric-foot">Staged execution in progress</div></div>
      <Link className="card metric" href="/recovery"><div className="metric-top">Blocked / recovery</div><div className="metric-value">{board.blockedOrRecovery}</div><div className="metric-foot">Inspect recovery and identity status</div></Link>
    </div>

    {board.connectedClusters===0&&<div className="banner warning" style={{marginBottom:16}}><ShieldAlert size={16}/><span>No clusters are currently connected with fresh inventory. Advisory readiness and launch controls remain gated until cluster connectivity is restored. <Link className="table-link" href="/recovery">Open guided recovery</Link></span></div>}

    <section className="card" style={{marginBottom:18}}>
      <div className="card-head">
        <div>
          <h2 className="card-title">Supported maintenance workflows</h2>
          <div className="card-description">All workflows require signed authorization and preserve local Operator veto. Advisory readiness never authorizes execution.</div>
        </div>
        <Link className="button small" href="/fleet">Inspect fleet readiness <ArrowRight size={13}/></Link>
      </div>
      <div className="card-body" style={{display:'grid',gridTemplateColumns:'repeat(auto-fit,minmax(260px,1fr))',gap:14}}>
        {board.tasks.map(task=><div key={task.id} className="card" style={{padding:14,display:'flex',flexDirection:'column',justifyContent:'space-between',gap:10}}>
          <div>
            <div style={{display:'flex',justifyContent:'space-between',alignItems:'center',gap:8,marginBottom:6}}>
              <strong>{task.title}</strong>
              <span className={`status ${task.qualificationLabel==='Supported'?'green':'blue'}`}>{task.qualificationLabel}</span>
            </div>
            <div className="secondary-cell monospace" style={{marginBottom:6}}>Action: {task.apiAction}</div>
            <p className="secondary-cell" style={{margin:'0 0 8px'}}>{task.summary}</p>
            <ul style={{margin:'0 0 8px 16px',padding:0}} className="secondary-cell">
              {task.safetyGates.map(gate=><li key={gate}>{gate}</li>)}
            </ul>
          </div>
          <div>
            {task.launchHref
              ?<Link className="button small primary" href={task.launchHref}>Plan {task.title.toLowerCase()} <ArrowRight size={12}/></Link>
              :<span className="secondary-cell">{task.readinessNote}</span>}
          </div>
        </div>)}
      </div>
    </section>

    <div className="toolbar">
      <span className="status blue">{items.length} campaigns</span>
      <span className="spacer"/>
      <Link className={`button small ${q.filter==='approval'?'primary':''}`} href={q.filter==='approval'?'/campaigns':'/campaigns?filter=approval'}><Filter size={13}/>{q.filter==='approval'?'Approvals queue':'Show approvals'}</Link>
    </div>
    <section className="card">
      <div className="table-wrap"><table><thead><tr><th>Campaign</th><th>Action</th><th>Phase</th><th>Stage</th><th>Progress</th><th>Window</th><th>Last updated</th></tr></thead><tbody>
        {items.map(c=><tr key={c.id}>
          <td><Link href={`/campaigns/${c.id}`} className="primary-cell row-link">{c.spec.name}</Link><div className="secondary-cell">{shortID(c.id)} · {c.spec.approvalMode}</div></td>
          <td>{c.spec.action}</td>
          <td><Status value={c.phase}/><div className="secondary-cell">{c.reason}</div></td>
          <td>{['Canary','Small batch','Expanded','Remaining'][c.stage]??'—'}</td>
          <td><strong>{c.progress.succeeded}</strong> / {c.progress.total}<div className="secondary-cell">{c.progress.active} active · {c.progress.failedAttempts} failed attempts</div></td>
          <td>{c.spec.windows[0]?date(c.spec.windows[0].start):'—'}</td>
          <td>{date(c.updatedAt)}</td>
        </tr>)}
      </tbody></table>{!items.length&&<div className="empty"><strong>{q.filter==='approval'?'No campaigns await approval':'No campaigns yet'}</strong>{q.filter==='approval'?'New approval requests will appear here.':'Create a campaign to validate a staged maintenance plan.'}</div>}</div>
      <div className="table-foot">Showing {items.length} campaigns · Progress comes from durable operation reports</div>
    </section>
    <p className="footer-note">Blocked campaigns stop at local safety gates. Uncertain operations retain capacity reservations until terminal recovery is reported.</p>
  </Shell>
}
