import Link from 'next/link'
import {AlertTriangle,ArrowRight,Boxes,HardDrive,Plus,Server,ShieldAlert,Workflow} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {HelpTip} from '../../components/help-tip'
import {api} from '../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../lib/auth'
import type {Campaign,Cluster,FleetEventPage,FleetWorkloadPage,InventoryNode,Page,Summary} from '../../lib/types'
import {relative,shortID} from '../../lib/format'
import {nodeOperationalState} from '../../lib/node-health'
import {aggregateWorkloadIssues,correlateMemoryPressureEvents} from '../../lib/workload-aggregation'
import {summarizeOverviewFleetCoverage} from '../../lib/workload-scope'

export const dynamic='force-dynamic'
export const metadata={title:'Fleet overview'}

type LoadResult<T>={value:T|null;failed:boolean}
async function load<T>(session:Awaited<ReturnType<typeof requireSession>>,path:string):Promise<LoadResult<T>>{
  try{return {value:await api<T>(session,path),failed:false}}
  catch{return {value:null,failed:true}}
}
const terminal=['Succeeded','Failed','Cancelled','CompletedWithFailures']

export default async function Overview(){
  const session=await requireSession()
  const [summaryLoad,campaignLoad,clusterLoad,nodeLoad,workloadLoad,eventLoad]=await Promise.all([
    load<Summary>(session,'/summary'),
    load<Page<Campaign>>(session,'/campaigns?limit=6'),
    load<Page<Cluster>>(session,'/dashboard/clusters?limit=5'),
    load<Page<InventoryNode>>(session,'/nodes?limit=5'),
    load<FleetWorkloadPage>(session,'/workloads/pods?limit=100&offset=0&issueState=Active'),
    load<FleetEventPage>(session,'/workloads/events?limit=100&offset=0'),
  ])
  const summary=summaryLoad.value
  const campaigns=campaignLoad.value??{items:[],limit:6,offset:0}
  const clusters=clusterLoad.value??{items:[],limit:5,offset:0}
  const nodes=nodeLoad.value??{items:[],limit:5,offset:0}
  const activeCampaigns=campaigns.items.filter(c=>!terminal.includes(c.phase))
  const workload=workloadLoad.value?.summary
  const coverage=summarizeOverviewFleetCoverage({summary,clusters:clusters.items,workloadSummary:workload,workloadItems:workloadLoad.value?.items??[]})
  const workloadGroups=aggregateWorkloadIssues(coverage.freshIssuePods)
  const staleWorkloadGroups=aggregateWorkloadIssues(coverage.staleIssuePods)
  const workloadEvents=eventLoad.value?.items??[]
  const workloadComplete=Boolean(workload&&workload.staleClusters===0&&workload.incompleteClusters===0)
  const metrics=[
    ['Clusters',summary?`${coverage.connectedClusters} / ${coverage.totalClusters} connected`:'—',summary?`${summary.disconnectedClusters} disconnected or stale${coverage.expiredIdentityClusters>0?` · ${coverage.expiredIdentityClusters} expired identity`:''}`:'Summary unavailable',Server,'orange',coverage.expiredIdentityClusters>0?'/recovery':'/fleet?tab=clusters'],
    ['Nodes ready',summary?`${summary.healthyNodes} / ${summary.nodes}`:'—',summary?`${summary.degradedNodes} under pressure · ${summary.unhealthyNodes} not Ready · ${summary.unknownNodes} unknown`:'Summary unavailable',Boxes,'teal','/fleet?tab=nodes'],
    ['Affected workloads',workloadComplete?(workload?.affectedWorkloads??0):'Unknown',workload?(coverage.freshIssuePods.length===0&&coverage.staleIssuePods.length>0?`${coverage.staleIssuePods.length} historical stale issue records (not current health) · coverage incomplete`:`${workload.affectedPods??workload.unhealthyPods} issue-bearing pods · ${workload.workloadIdentityIncompletePods??0} missing owner UID${workloadComplete?'':' · coverage incomplete'}`):'Workload observations unavailable',HardDrive,'red','/workloads?issueState=Active'],
    ['Active maintenance',summary?.activeCampaigns??'—',coverage.fleetCoverageUnavailable?'Fleet coverage unavailable — restore connectivity first':'Campaigns across the organization',Workflow,'orange','/campaigns'],
  ] as const

  return <Shell brand={publicBrand()} edition={publicEdition()} identity={{name:session.name,email:session.email,role:session.role,subject:session.sub}} organization={session.organizationID} organizationName={session.organizationName}>
    <div className="eyebrow">FLEET OPERATIONS / OVERVIEW</div>
    <div className="page-title-row"><div><h1 className="page-title">Fleet overview</h1><p className="page-subtitle">See what is connected, what needs attention, and what maintenance is underway.</p></div><div style={{display:'flex',alignItems:'center',gap:10,flexWrap:'wrap'}}><span className="secondary-cell">Dashboard refreshed {summary?relative(summary.observedAt):'—'} · Last agent report {coverage.latestAgentReportAt?relative(coverage.latestAgentReportAt):'none'}</span><Link className="button" href="/connect-cluster"><Plus size={14}/>Connect cluster</Link><Link className="button primary" href="/campaigns/new"><Workflow size={14}/>Plan maintenance</Link></div></div>
    {(summaryLoad.failed||campaignLoad.failed||clusterLoad.failed||nodeLoad.failed||workloadLoad.failed||eventLoad.failed)&&<div className="banner warning"><AlertTriangle size={16}/><span>Some dashboard data could not be loaded. The affected sections are marked unavailable; empty results are not treated as zero inventory.</span></div>}
    {summary&&(summary.disconnectedClusters>0||summary.blockedOperations>0||summary.retainedReservations>0)&&<div className="banner warning"><AlertTriangle size={16}/><span>{summary.disconnectedClusters>0&&`${summary.disconnectedClusters} clusters have stale agent or inventory evidence${coverage.expiredIdentityClusters>0?` (${coverage.expiredIdentityClusters} expired Agent identit${coverage.expiredIdentityClusters===1?'y':'ies'})`:''}. `}{summary.blockedOperations>0&&`${summary.blockedOperations} operations are blocked and need review. `}{summary.retainedReservations>0&&`${summary.retainedReservations} reservations remain held until terminal status is verified.`}{summary.disconnectedClusters>0&&<> <Link className="table-link" href="/recovery">Open guided recovery</Link></>}</span></div>}

    <div className="metrics-grid overview-metrics">{metrics.map(([label,value,foot,Icon,tone,href])=><Link className="card metric" key={label} href={href} aria-label={`${label}: ${typeof value==='number'?value.toLocaleString():value}. ${foot}`}><div className="metric-top"><span>{label}</span><span className={`metric-icon ${tone}`}><Icon size={15}/></span></div><div className="metric-value">{typeof value==='number'?value.toLocaleString():value}</div><div className="metric-foot">{foot}</div></Link>)}</div>

    <section className="card attention-card"><div className="card-head"><div><h2 className="card-title">Needs attention <HelpTip label="Needs attention help">These entries come from the latest available hub observations. Stale, incomplete, or disconnected reports stay unknown; current local checks remain authoritative for maintenance.</HelpTip></h2><div className="card-description">Items based on the latest available hub observations</div></div><Link className="table-link" href="/recovery">Review operations <ArrowRight size={12}/></Link></div><div className="attention-list">
      {summaryLoad.failed?<div className="empty"><strong>Attention summary unavailable</strong>Refresh the page or check system health.</div>:<>
        {summary&&summary.disconnectedClusters>0&&<Link className="attention-item" href={coverage.expiredIdentityClusters>0?'/recovery':'/fleet?tab=clusters'}><span className="attention-icon warning"><AlertTriangle size={15}/></span><span><strong>{summary.disconnectedClusters} cluster{summary.disconnectedClusters===1?'':'s'} disconnected or stale{coverage.expiredIdentityClusters>0?` (${coverage.expiredIdentityClusters} expired identity)`:''}</strong><small>{coverage.expiredIdentityClusters>0?'Open guided recovery to rotate keys and restore Agent identity without re-enrolling.':'Review agent connection and last report time.'}</small></span><ArrowRight size={15}/></Link>}
        {summary&&summary.degradedNodes+summary.unhealthyNodes+summary.unknownNodes>0&&<Link className="attention-item" href="/fleet?tab=nodes"><span className="attention-icon warning"><Server size={15}/></span><span><strong>{summary.degradedNodes+summary.unhealthyNodes+summary.unknownNodes} node{summary.degradedNodes+summary.unhealthyNodes+summary.unknownNodes===1?'':'s'} under pressure, not Ready, or unknown</strong><small>Pressure is based on Kubernetes node conditions; utilization remains a separate telemetry signal.</small></span><ArrowRight size={15}/></Link>}
        {coverage.freshIssuePods.length>0&&workload&&<Link className="attention-item" href="/workloads?issueState=Active"><span className="attention-icon danger"><AlertTriangle size={15}/></span><span><strong>{workload.affectedWorkloads??'Unknown'} affected workload{workload.affectedWorkloads===1?'':'s'} · {coverage.freshIssuePods.length} active issue-bearing pod{coverage.freshIssuePods.length===1?'':'s'}</strong><small>Counts use fresh, connected pod records and canonical workload identities. Open Workloads for individual evidence.</small></span><ArrowRight size={15}/></Link>}
        {coverage.freshIssuePods.length===0&&coverage.staleIssuePods.length>0&&<Link className="attention-item" href="/workloads?health=Unknown&issueState=All"><span className="attention-icon warning"><ShieldAlert size={15}/></span><span><strong>{coverage.staleIssuePods.length} historical stale issue record{coverage.staleIssuePods.length===1?'':'s'} (not current health)</strong><small>These records come from disconnected or stale clusters and are not active unhealthy workloads.</small></span><ArrowRight size={15}/></Link>}
        {workload&&!workloadComplete&&<Link className="attention-item" href="/workloads?health=Unknown&issueState=All"><span className="attention-icon warning"><ShieldAlert size={15}/></span><span><strong>Workload coverage is incomplete</strong><small>{workload.staleClusters} stale · {workload.incompleteClusters} incomplete clusters. Unknown observations are not healthy.</small></span><ArrowRight size={15}/></Link>}
        {summary&&summary.blockedOperations>0&&<Link className="attention-item" href="/recovery?phase=Blocked"><span className="attention-icon danger"><ShieldAlert size={15}/></span><span><strong>{summary.blockedOperations} operation{summary.blockedOperations===1?'':'s'} blocked</strong><small>Open the operation to read its safety reason.</small></span><ArrowRight size={15}/></Link>}
        {summary&&summary.failedOperations>0&&<Link className="attention-item" href="/recovery?phase=Failed"><span className="attention-icon warning"><AlertTriangle size={15}/></span><span><strong>{summary.failedOperations} operation{summary.failedOperations===1?'':'s'} failed</strong><small>Review the operation result and recovery status.</small></span><ArrowRight size={15}/></Link>}
        {summary&&summary.disconnectedClusters===0&&summary.degradedNodes===0&&summary.unhealthyNodes===0&&summary.unknownNodes===0&&summary.blockedOperations===0&&summary.failedOperations===0&&(!workload||(workload.affectedPods??workload.unhealthyPods)===0)&&workloadComplete&&<div className="empty"><strong>No cluster, node, workload, or operation issues were observed</strong>Counts reflect current complete observations. <Link className="table-link" href="/workloads">View workloads</Link></div>}
        {workloadLoad.failed&&<div className="empty"><strong>Workload status unavailable</strong>Reconnect workload observation and retry; no issue count is assumed.</div>}
      </>}
    </div></section>

    <section className="card workload-section" aria-labelledby="workload-summary-title"><div className="card-head"><div><h2 id="workload-summary-title" className="card-title">{coverage.workloadSectionTitle}</h2><div className="card-description">{coverage.workloadSectionDescription}</div></div><Link className="table-link" href="/workloads?issueState=Active">Detailed workloads <ArrowRight size={12}/></Link></div>
      {workloadLoad.failed?<div className="empty"><strong>Workload grouping unavailable</strong>Inventory could not be loaded; no groups are assumed.</div>:workloadGroups.length===0&&staleWorkloadGroups.length===0?<div className="empty"><strong>{coverage.fleetCoverageUnavailable?'No fresh workload observations available':'No issue-bearing pods in the current page'}</strong>{workload&&!workloadComplete?'Cluster observations are stale or disconnected; current workload health is unknown.':'The summary is based on fresh workload observations.'}</div>:<div className="card-body">
        {workloadGroups.slice(0,6).map(group=>{
          const correlated=correlateMemoryPressureEvents(group,workloadEvents)
          const controller=group.controller
          const impactLabel=group.impact==='Available'&&controller?`Controller available · ${controller.availableReplicas}/${controller.replicas} replicas`:group.impact==='Unavailable'&&controller?`Controller unavailable · 0/${controller.replicas} available`:group.impact==='Degraded'&&controller?`Controller degraded · ${controller.availableReplicas}/${controller.replicas} available`:group.impact==='ScaledToZero'?'Controller scaled to zero':group.impact==='Completed'?'Owning Job completed · pod failures retained as history':group.impact==='NoControllerEvidence'?'No supported controller health evidence':'Current impact unknown'
          return <details className="event" key={group.id} style={{display:'block',padding:'12px 0',borderBottom:'1px solid var(--border)'}}>
            <summary style={{cursor:'pointer',listStyle:'none'}}><span className="event-title"><Status value={group.fresh&&group.impact==='Available'?'Healthy':group.fresh&&group.impact==='Unavailable'?'Critical':group.fresh&&group.impact==='Degraded'?'Warning':'Unknown'}/> {group.kind}/{group.name} · {group.podCount} affected pod{group.podCount===1?'':'s'}</span><span className="event-meta">{group.clusterName} / {group.namespace} · {impactLabel} · {group.severity} issue records{!group.identityComplete?' · owner UID unavailable':''}</span></summary>
            <div style={{padding:'10px 0 0 24px'}}><div className="event-meta">Issue classifications: {group.issueCodes.join(', ')||'none'}{group.nodes.length?` · Nodes: ${group.nodes.join(', ')}`:''}</div>
              {correlated.length>0&&<div className="banner warning" style={{marginTop:8}}><span>Correlated same-node observations only; causality is unconfirmed. {correlated.slice(0,4).map(item=>`${item.reason} on ${item.nodeName} (Kubernetes event repeat count ${item.count}, not a pod eviction count)`).join('; ')}.</span></div>}
              {eventLoad.failed&&<div className="event-meta">Kubernetes event correlation unavailable; no absence of events is inferred.</div>}
              <ul style={{margin:'8px 0 0',paddingLeft:18}}>{group.pods.map(pod=><li key={`${pod.clusterId}/${pod.uid}`}><Link className="table-link" href={`/workloads/pods/${encodeURIComponent(pod.uid)}?clusterId=${encodeURIComponent(pod.clusterId)}&namespace=${encodeURIComponent(pod.namespace)}&name=${encodeURIComponent(pod.name)}`}>{pod.name}</Link> · {pod.nodeName||'unscheduled'} · {pod.phase}{pod.reason?` / ${pod.reason}`:''} · {pod.issues.filter(issue=>issue.state==='Active').map(issue=>issue.code).join(', ')}</li>)}</ul>
            </div>
          </details>
        })}
        {workloadGroups.length===0&&staleWorkloadGroups.length>0&&<div className="banner warning" style={{marginBottom:10}}><AlertTriangle size={16}/><span>{coverage.staleIssuePods.length} historical stale issue record{coverage.staleIssuePods.length===1?'':'s'} retained from disconnected clusters. Current active workload health is unknown, not unhealthy or healthy.</span></div>}
        {(workloadLoad.value?.total??0)>100&&<div className="form-note">Showing the first 100 issue-bearing pod records for group detail; fleet-wide affected pod and workload totals above are server-side counts.</div>}
      </div>}
    </section>

    <div className="grid-two">
      <section className="card"><div className="card-head"><div><h2 className="card-title">Fleet health</h2><div className="card-description">{coverage.fleetHealthDescription}</div></div><Link className="table-link" href="/fleet">View nodes <ArrowRight size={12}/></Link></div><div className="card-body">
        {summary&&[['Ready','healthyNodes','#2c9b75'],['Under pressure','degradedNodes','#e8ad48'],['Not Ready','unhealthyNodes','#d05a5d'],['Unknown / stale','unknownNodes','#a3adbb']].map(([name,key,color])=>{const count=Number(summary[key as keyof Summary]??0),total=summary.nodes;return <div className="health-row" key={name}><div className="health-label">{name}</div><div className="track"><div className="track-fill" style={{background:color,width:`${total?Math.max(count?2:0,count/total*100):0}%`}}/></div><div className="health-number">{count.toLocaleString()}</div></div>})}
        {!summary&&<div className="banner warning">Fleet health summary unavailable.</div>}{summary?.nodes===0&&<div className="empty"><strong>No node inventory yet</strong>Nodes appear after an outbound agent reports.</div>}
        {summary&&<div className="legend"><span><i style={{background:'#2c9b75'}}/>Ready</span><span><i style={{background:'#e8ad48'}}/>Under pressure</span><span><i style={{background:'#d05a5d'}}/>Not Ready</span><span><i style={{background:'#a3adbb'}}/>Evidence unknown or stale</span></div>}
      </div></section>
      <section className="card"><div className="card-head"><div><h2 className="card-title">Campaign progress</h2><div className="card-description">Approval gates and rollout stages</div></div><Link className="table-link" href="/campaigns">All campaigns <ArrowRight size={12}/></Link></div><div className="card-body">
        {!campaignLoad.failed&&activeCampaigns.slice(0,4).map((campaign,index)=><Link className="rollout-item" href={`/campaigns/${campaign.id}`} key={campaign.id}><span className={`rollout-step ${campaign.progress.succeeded?'done':''}`}>{index+1}</span><span><span className="rollout-name" style={{display:'block'}}>{campaign.spec.name}</span><span className="rollout-meta">Stage {campaign.stage+1} · {campaign.progress.succeeded}/{campaign.progress.total} complete</span></span><Status value={campaign.phase}/></Link>)}
        {campaignLoad.failed?<div className="banner warning">Campaign data unavailable.</div>:activeCampaigns.length===0&&<div className="empty"><strong>{coverage.campaignsEmptyHeading}</strong>{coverage.campaignsEmptyDetail}</div>}
        <Link className="button" href={coverage.fleetCoverageUnavailable?'/recovery':'/campaigns/new'} style={{width:'100%',marginTop:11}}><Workflow size={14}/>{coverage.fleetCoverageUnavailable?'Open guided recovery':'Create campaign'}</Link>
      </div></section>
    </div>

    <div className="grid-equal">
      <section className="card"><div className="card-head"><div><h2 className="card-title">Clusters</h2><div className="card-description">Agent connectivity, identity state, and last report</div></div><Link className="table-link" href="/fleet?tab=clusters">Inventory <ArrowRight size={12}/></Link></div><div className="table-wrap"><table><thead><tr><th>Cluster</th><th>Provider</th><th>Version</th><th>Agent & identity</th></tr></thead><tbody>{clusters.items.map(cluster=><tr key={cluster.id}><td><Link className="primary-cell row-link" href={`/fleet/clusters/${cluster.id}`}>{cluster.name}</Link><div className="secondary-cell">{shortID(cluster.id)} · Last report {cluster.observedAt?relative(cluster.observedAt):'never'}</div></td><td>{cluster.provider}</td><td>{cluster.kubernetesVersion||'—'}</td><td><Status value={cluster.connected?'Connected':'Disconnected'}/><div className="secondary-cell">Identity {cluster.agentIdentityStatus??'Unknown'}{cluster.agentIdentityStatus==='Expired'&&<> · <Link className="table-link" href="/recovery">Recover</Link></>}</div></td></tr>)}</tbody></table>{clusterLoad.failed?<div className="banner warning">Cluster inventory unavailable.</div>:clusters.items.length===0&&<div className="empty"><strong>No clusters registered</strong>Connect a cluster with the outbound agent.</div>}</div></section>
      <section className="card"><div className="card-head"><div><h2 className="card-title">Recently reported nodes</h2><div className="card-description">Latest observed node inventory</div></div><Link className="table-link" href="/fleet">All nodes <ArrowRight size={12}/></Link></div><div className="table-wrap"><table><thead><tr><th>Node</th><th>Cluster</th><th>Operating system</th><th>Health</th></tr></thead><tbody>{nodes.items.map(item=><tr key={`${item.clusterId}/${item.node.uid}`}><td className="primary-cell"><Link className="table-link" href={`/fleet/nodes/${encodeURIComponent(item.node.uid)}?clusterId=${item.clusterId}`}>{item.node.name}</Link><div className="secondary-cell">{item.node.architecture||'—'}</div></td><td>{item.clusterName}</td><td>{item.node.osImage||'—'}</td><td><Status value={nodeOperationalState(item)}/></td></tr>)}</tbody></table>{nodeLoad.failed?<div className="banner warning">Node inventory unavailable.</div>:nodes.items.length===0&&<div className="empty"><strong>No node inventory</strong>Inventory is reported by connected agents.</div>}</div></section>
    </div>
  </Shell>
}
