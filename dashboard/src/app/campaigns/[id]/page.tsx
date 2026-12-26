import Link from 'next/link'
import {ArrowLeft,Clock3,FileCheck2,Layers,Shield} from 'lucide-react'
import {ApprovalActions,ApprovalRevocation} from '../../../components/approvals'
import {CampaignControls} from '../../../components/actions'
import {CampaignConcurrencyLimits} from '../../../components/campaign-concurrency-limits'
import {LiveRefresh} from '../../../components/live-refresh'
import {Shell} from '../../../components/shell'
import {Status} from '../../../components/status'
import {api} from '../../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../../lib/auth'
import type {Approval,Campaign,CampaignEvent,Page,Target} from '../../../lib/types'
import {approvalBlockedByParticipation} from '../../../lib/campaign-approval'
import {campaignWindowStatus} from '../../../lib/campaign-window'
import {date,dateInTimeZone,shortID} from '../../../lib/format'
import {assessPageCompleteness, classifyLoadFailure, describeLoadFailure, summarizeCampaignStageProgress, type CollectionLoadState} from '../../../lib/inventory-completeness'
import {explainBlockerCode} from '../../../lib/safety-visibility'

export const dynamic='force-dynamic'

export default async function CampaignDetail({params}:{params:Promise<{id:string}>}) {
  const session=await requireSession()
  const {id}=await params
  const [campaign,targets,approvals,clustersRes]=await Promise.all([
    api<Campaign>(session,`/campaigns/${id}`),
    api<Page<Target>>(session,`/campaigns/${id}/targets?limit=200`),
    api<{items:Approval[];limit:number;offset:number}>(session,`/campaigns/${id}/approvals?limit=100`),
    api<Page<{id:string;name:string}>>(session,'/dashboard/clusters?limit=500').then(
      value=>({ok:true as const,value}),
      error=>({ok:false as const,error}),
    ),
  ])
  const clustersCompleteness=clustersRes.ok?assessPageCompleteness(clustersRes.value,500):null
  const clustersLoadState:CollectionLoadState=!clustersRes.ok
    ? classifyLoadFailure(clustersRes.error)
    : clustersCompleteness?.malformed||clustersCompleteness?.contradictory
      ? 'malformed'
      : 'loaded'
  const clusterNames=new Map((clustersLoadState==='loaded'&&clustersRes.ok?clustersRes.value.items:[]).map(cluster=>[cluster.id,cluster.name]))
  const targetsCompleteness=assessPageCompleteness(targets,200)
  const approvalsCompleteness=assessPageCompleteness(approvals,100)
  const targetsMalformed=targetsCompleteness.malformed||targetsCompleteness.contradictory
  const approvalsMalformed=approvalsCompleteness.malformed||approvalsCompleteness.contradictory
  const loadedTargets=Array.isArray(targets?.items)?targets.items:[]
  const loadedApprovals=Array.isArray(approvals?.items)?approvals.items:[]
  const targetsComplete=!targetsMalformed&&targetsCompleteness.complete&&loadedTargets.length===campaign.progress.total
  const targetsPartial=!targetsComplete
  const approvalsPartial=approvalsMalformed||approvalsCompleteness.potentiallyIncomplete
  let events: CampaignEvent[] | undefined
  let eventsComplete = false
  try {
    const collected: CampaignEvent[] = []
    for (let offset = 0; offset < 2500; offset += 500) {
      const page = await api<Page<CampaignEvent>>(session, `/campaigns/${id}/events?limit=500&offset=${offset}`)
      collected.push(...page.items)
      if (page.items.length < 500) {
        eventsComplete = true
        break
      }
    }
    events = collected
  } catch {
    events = undefined
  }
  const participated=approvalBlockedByParticipation(campaign.createdBy,session.sub,events)
  const refreshing=campaign.progress.active>0||campaign.progress.pending>0||campaign.progress.retryWaiting>0||['Scheduled','Running','Cancelling'].includes(campaign.phase)
  const effectiveApproval=(approval:Approval)=>approval.planGeneration===campaign.planGeneration&&approval.digest===campaign.snapshotDigest&&(
    campaign.spec.approvalMode==='BeforeStart'&&!campaign.approvalRevalidationRequired
      ? approval.stage===0
      : approval.stage===campaign.stage&&approval.epoch===campaign.approvalEpoch
  )

  return <Shell brand={publicBrand()} edition={publicEdition()} identity={{name:session.name,email:session.email,role:session.role,subject:session.sub}} organization={session.organizationID} organizationName={session.organizationName}>
    <div className="eyebrow">OPERATIONS / CAMPAIGNS / DETAIL</div>
    <div className="page-title-row">
      <div>
        <Link href="/campaigns" className="breadcrumbs" style={{display:'inline-flex',marginBottom:12}}><ArrowLeft size={13}/>Campaigns</Link>
        <div className="detail-heading"><h1 className="page-title">{campaign.spec.name}</h1><Status value={campaign.phase} className="lg"/></div>
        <div className="page-subtitle">{campaign.spec.action} · {campaign.reason} · updated {date(campaign.updatedAt)}</div>
        <div className="detail-id">Campaign {campaign.id} · Plan {campaign.planGeneration} · Stage approval epoch {campaign.approvalEpoch}</div>
      </div>
      <div style={{display:'grid',gap:9,justifyItems:'end'}}>
        <LiveRefresh enabled={refreshing}/>
        <CampaignControls campaign={campaign} role={session.role} organizationID={session.organizationID}/>
        {campaign.phase==='Draft'&&['operator','administrator'].includes(session.role)&&<Link className="button primary" href={`/campaigns/${id}/start`}>Resolve targets and start</Link>}
        {campaign.phase==='AwaitingApproval'&&['approver','administrator'].includes(session.role)&&(participated?<div className="banner warning" role="status">Independent approval required. You created, edited, or started this campaign; choose a separate authorized approver.</div>:events&&eventsComplete?<ApprovalActions id={campaign.id} revision={campaign.revision} organizationID={session.organizationID}/>:<div className="banner warning" role="status">Approval controls are withheld because campaign participation could not be fully checked. Refresh the event history; the control plane remains authoritative.</div>)}
      </div>
    </div>

    <div className="metrics-grid">
      {[
        ['Target nodes',campaign.progress.total,`${campaign.progress.pending} pending · ${campaign.progress.retryWaiting} retry waiting`],
        ['Succeeded',campaign.progress.succeeded,'Verified operation status'],
        ['Active',campaign.progress.active,'Operations currently in progress'],
        ['Failed attempts',campaign.progress.failedAttempts,`${campaign.progress.consecutiveFailures} consecutive failures`],
      ].map(([label,value,foot])=><div className="card metric" key={label}>
        <div className="metric-top">{label}</div><div className="metric-value">{Number(value).toLocaleString()}</div><div className="metric-foot">{foot}</div>
      </div>)}
    </div>

    <div className="grid-two">
      <section className="card">
        <div className="card-head"><div><h2 className="card-title">Target snapshot</h2><div className="card-description">Immutable nodes selected when the campaign started</div></div><span className="status blue">{loadedTargets.length}{targetsMalformed?' (malformed metadata)':targetsPartial?` of ${campaign.progress.total} shown (partial)`:' shown'}</span></div>
        <div className="card-body">
          {(targetsPartial||approvalsPartial||clustersLoadState!=='loaded'||clustersCompleteness?.potentiallyIncomplete)&&<div className="banner warning" role="status" style={{marginBottom:14}}><strong>Partial or degraded campaign view:</strong> {[targetsMalformed?'target pagination metadata was malformed or contradictory':targetsPartial?`showing ${loadedTargets.length} of ${campaign.progress.total} target nodes (limit 200)`:'',approvalsMalformed?'approval pagination metadata was malformed or contradictory':approvalsPartial?'approval list reached 100 records without completeness confirmation':'',clustersLoadState!=='loaded'?describeLoadFailure(clustersLoadState,'cluster names'):clustersCompleteness?.potentiallyIncomplete?'cluster directory reached 500 records; some cluster names may fall back to IDs':''].filter(Boolean).join('; ')}. Stage cards below summarize only loaded targets and never mark a stage complete from a partial slice; top-level KPI tiles use authoritative Hub campaign progress totals.</div>}
          <div className="detail-stats">
            <div><div className="detail-stat-label">Selector</div><div className="detail-stat-value monospace">{campaign.spec.selection.nodeSelector||(campaign.spec.action==='UpgradeK3s'?'Whole-cluster K3s snapshot':'Hub-resolved policy selector')}</div></div>
            <div><div className="detail-stat-label">Approval</div><div className="detail-stat-value">{campaign.spec.approvalMode}</div></div>
            <div><div className="detail-stat-label">Action</div><div className="detail-stat-value">{campaign.spec.action}</div></div>
          </div>
          <CampaignConcurrencyLimits limits={campaign.spec.limits}/>
          <div className="table-wrap" style={{marginTop:18}}>
            <table><thead><tr><th>Node</th><th>Cluster</th><th>Executor</th><th>Stage</th><th>Attempts</th><th>State</th></tr></thead><tbody>
              {loadedTargets.map(target=><tr key={target.id}>
                <td className="primary-cell">{target.snapshot.node.name}<div className="secondary-cell">{shortID(target.snapshot.node.uid)}</div></td>
                <td>
                  <Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(target.snapshot.clusterId)}`}>
                    {clusterNames.get(target.snapshot.clusterId)??shortID(target.snapshot.clusterId)}
                  </Link>
                  <div className="secondary-cell monospace">{shortID(target.snapshot.clusterId)}</div>
                </td><td>{target.snapshot.action??campaign.spec.action}</td><td>{['Canary','Small batch','Expanded','Remaining'][target.snapshot.stage]}</td>
                <td>{target.attempts} <span className="secondary-cell">({target.failures} failed)</span></td>
                <td>
                  <Status value={target.state}/>
                  {target.reason&&<div className="secondary-cell">{target.reason}</div>}
                  {target.reason&&['Blocked','Failed','RecoveryRequired'].includes(target.state)&&<div className="secondary-cell">{explainBlockerCode(target.reason)}</div>}
                </td>
              </tr>)}
            </tbody></table>
            {loadedTargets.length===0&&<div className="empty"><strong>{targetsMalformed?'Target snapshot metadata malformed':'Draft has no target snapshot'}</strong>{targetsMalformed?'The Hub returned invalid target pagination metadata; refresh or verify API health.':'Start the campaign to resolve and freeze eligible nodes.'}</div>}
          </div>
        </div>
      </section>
      <section className="card">
        <div className="card-head"><div><h2 className="card-title">Maintenance window</h2><div className="card-description">Explicit window and time zone</div></div><Clock3 size={15} color="#718198"/></div>
        <div className="card-body">
          {campaign.spec.windows.map((window,index)=><div className="rollout-item" key={index}>
            <span className="rollout-step">{index+1}</span><span><span className="rollout-name" style={{display:'block'}}>{dateInTimeZone(window.start,window.timeZone)}</span><span className="rollout-meta">Until {dateInTimeZone(window.end,window.timeZone)} · {window.timeZone}</span></span>
            <Status value={campaignWindowStatus(campaign.phase,window.start,window.end)}/>
          </div>)}
          <div className="banner info" style={{marginTop:15}}><Shield size={14}/>The cluster operator independently checks health, workload disruption budgets, node identity and local policy before any disruptive step.</div>
          <Link className="table-link" href={`/campaigns/${id}/operations`}>View signed operation history →</Link>
          <div className="detail-id">Snapshot digest: {campaign.snapshotDigest||'Not resolved yet'}</div>
        </div>
      </section>
    </div>

    <div className="grid-two">
      <section className="card">
        <div className="card-head"><div><h2 className="card-title">Target progress by stage</h2><div className="card-description">{targetsComplete?'Stages advance only after prior targets reach terminal state and safety thresholds pass':'Partial target slice loaded — stage completion cannot be established from loaded rows alone'}</div></div><Layers size={15} color="#718198"/></div>
        <div className="card-body">
          {['Canary','Small batch','Expanded','Remaining'].map((name,index)=>{
            const group=loadedTargets.filter(target=>target.snapshot.stage===index)
            const summary=summarizeCampaignStageProgress(loadedTargets,index,targetsComplete)
            return <div className="rollout-item" key={name}>
              <span className={`rollout-step ${summary.stageComplete?'done':''}`}>{index+1}</span>
              <span><span className="rollout-name" style={{display:'block'}}>{name}</span><span className="rollout-meta">{summary.metaLabel}</span></span>
              <div className="phase-track">{group.slice(0,14).map(target=><i key={target.id} className={`phase-segment ${target.state==='Succeeded'?'complete':target.state==='Active'?'current':''}`}/>)}</div>
            </div>
          })}
        </div>
      </section>
      <section className="card">
        <div className="card-head"><div><h2 className="card-title">Approvals</h2><div className="card-description">Decisions bound to this plan revision and snapshot digest</div></div><FileCheck2 size={15} color="#718198"/></div>
        <div className="card-body">
          {loadedApprovals.map(approval=><div className="event" key={approval.id}><span className="event-marker"/><div>
            <div className="event-title">{approval.decision} · {['Canary','Small batch','Expanded','Remaining'][approval.stage]??'Stage'} <Status value={approval.status}/></div>
            <div className="event-meta">{approval.actor} · approved {date(approval.createdAt)} · expires {date(approval.expiresAt)}{approval.revokedAt?` · revoked ${date(approval.revokedAt)} by ${approval.revokedBy}`:''}</div>
            {approval.revocationReason&&<div className="event-meta">Revocation reason: {approval.revocationReason}</div>}
            {approval.status==='Active'&&effectiveApproval(approval)&&['approver','administrator'].includes(session.role)&&!['Succeeded','Failed','Cancelled','CompletedWithFailures'].includes(campaign.phase)&&<ApprovalRevocation campaignID={campaign.id} approvalID={approval.id} revision={campaign.revision} organizationID={session.organizationID}/>}
          </div></div>)}
          {loadedApprovals.length===0&&<div className="empty"><strong>{approvalsMalformed?'Approval metadata malformed':'No approvals recorded'}</strong>{approvalsMalformed?'Approval pagination metadata could not be verified.':'Awaiting independent review or approval is disabled.'}</div>}
        </div>
      </section>
    </div>

    <section className="card" style={{marginTop:16}}>
      <div className="card-head">
        <div>
          <h2 className="card-title">Campaign event timeline</h2>
          <div className="card-description">Durable state transitions, approvals, and operator actions for this campaign</div>
        </div>
        <span className="status blue">{events?`${events.length} event${events.length===1?'':'s'}`:'Unavailable'}</span>
      </div>
      <div className="card-body">
        {events&&events.length>0
          ? [...events].slice(-50).reverse().map(ev=><div className="event" key={ev.id}>
              <span className="event-marker"/>
              <div>
                <div className="event-title"><strong>{ev.kind}</strong> · rev {ev.revision}</div>
                <div className="event-meta">{ev.actor} · {date(ev.createdAt)}</div>
              </div>
            </div>)
          : <div className="empty"><strong>{events?'No campaign events recorded yet':'Campaign event history unavailable'}</strong>Lifecycle transitions appear here as the campaign progresses.</div>}
      </div>
    </section>
  </Shell>
}
