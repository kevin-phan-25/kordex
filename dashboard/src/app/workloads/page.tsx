import Link from 'next/link'
import {AlertTriangle,HardDrive,Search,Server,ShieldAlert} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {api} from '../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../lib/auth'
import type {Cluster,Fleet,FleetEventPage,FleetIssueIncidentPage,FleetWorkloadPage,Page,PodObservation,Site,WorkloadInventorySnapshot} from '../../lib/types'
import {date,relative} from '../../lib/format'

export const dynamic='force-dynamic'
export const metadata={title:'Workloads'}

function issueAdvice(pod:PodObservation){
  const codes=pod.issues.map(issue=>issue.code)
  const advice:string[]=[]
  if(codes.includes('OOMKilled'))advice.push('Kubernetes reports an OOMKilled termination. Compare the recorded memory requests and limits with workload and node memory evidence; this observation does not establish the root cause.')
  if(codes.includes('CrashLoopBackOff'))advice.push('Kubernetes reports a restart backoff. Check the previous container logs if your access policy permits, then review startup configuration, dependencies, probes, and resource availability.')
  if(codes.includes('Pending')||codes.includes('Unschedulable'))advice.push('This pod is Pending. Review its observed scheduling conditions and events. Kordex does not remove affinity, taints, or storage constraints automatically.')
  if(codes.includes('ImagePullBackOff')||codes.includes('ErrImagePull')||codes.includes('InvalidImageName'))advice.push('Check the image reference, registry availability, private CA trust, network access, and architecture support. Kordex does not read image-pull Secret contents.')
  if(codes.includes('NotReady'))advice.push('The pod is Running but Kubernetes does not report it Ready. Probe failure event details are not yet part of this inventory.')
  return advice
}

export default async function WorkloadsPage({searchParams}:{searchParams:Promise<{clusterId?:string;siteId?:string;fleetId?:string;search?:string;namespace?:string;node?:string;ownerKind?:string;ownerName?:string;issue?:string;issueState?:string;health?:string;freshness?:string;resourceUid?:string;eventReason?:string;eventType?:string;eventOffset?:string;incidentState?:string;incidentIssue?:string;incidentSearch?:string;incidentOffset?:string;offset?:string}>}){
  const [session,query]=await Promise.all([requireSession(),searchParams])
  let clusters:Page<Cluster>={items:[],limit:500,offset:0}
  let sites:Page<Site>={items:[],limit:500,offset:0}
  let fleets:Page<Fleet>={items:[],limit:500,offset:0}
  let inventoryError=false
  try{[clusters,sites,fleets]=await Promise.all([
    api<Page<Cluster>>(session,'/dashboard/clusters?limit=500'),
    api<Page<Site>>(session,'/dashboard/sites?limit=500'),
    api<Page<Fleet>>(session,'/dashboard/fleets?limit=500'),
  ])}catch{inventoryError=true}
  const selected=query.clusterId?clusters.items.find(cluster=>cluster.id===query.clusterId):undefined
  const requestedOffset=Number(query.offset??0)
  const offset=Number.isInteger(requestedOffset)&&requestedOffset>=0&&requestedOffset<=2000?requestedOffset:0
  const params=new URLSearchParams({limit:'50',offset:String(offset),issueState:query.issueState==='All'||query.issueState==='Historical'?query.issueState:'Active'})
  for(const key of ['clusterId','siteId','fleetId','namespace','node','ownerKind','ownerName','issue','health','freshness','search'] as const){const value=query[key]?.trim();if(value)params.set(key,value)}
  let workloadPage:FleetWorkloadPage|undefined
  let workloadError=false
  try{workloadPage=await api<FleetWorkloadPage>(session,`/workloads/pods?${params}`)}catch{workloadError=true}
  const requestedEventOffset=Number(query.eventOffset??0)
  const eventOffset=Number.isInteger(requestedEventOffset)&&requestedEventOffset>=0&&requestedEventOffset<=20000?requestedEventOffset:0
  const eventParams=new URLSearchParams({limit:'50',offset:String(eventOffset)})
  for(const [queryKey,apiKey] of [['clusterId','clusterId'],['siteId','siteId'],['fleetId','fleetId'],['namespace','namespace'],['resourceUid','resourceUid'],['search','search']] as const){const value=query[queryKey]?.trim();if(value)eventParams.set(apiKey,value)}
  if(query.eventReason)eventParams.set('reason',query.eventReason)
  if(query.eventType)eventParams.set('type',query.eventType)
  const eventViewParams=new URLSearchParams()
  for(const key of ['clusterId','siteId','fleetId','namespace','resourceUid','search'] as const){const value=query[key]?.trim();if(value)eventViewParams.set(key,value)}
  if(query.eventReason)eventViewParams.set('eventReason',query.eventReason)
  if(query.eventType)eventViewParams.set('eventType',query.eventType)
  let eventPage:FleetEventPage|undefined
  let eventError=false
  try{eventPage=await api<FleetEventPage>(session,`/workloads/events?${eventParams}`)}catch{eventError=true}
  const requestedIncidentOffset=Number(query.incidentOffset??0)
  const incidentOffset=Number.isInteger(requestedIncidentOffset)&&requestedIncidentOffset>=0&&requestedIncidentOffset<=50000?requestedIncidentOffset:0
  const incidentParams=new URLSearchParams({limit:'50',offset:String(incidentOffset),state:['Active','Resolved','ResourceDeleted','Historical'].includes(query.incidentState??'')?query.incidentState!:'All'})
  for(const [queryKey,apiKey] of [['clusterId','clusterId'],['siteId','siteId'],['fleetId','fleetId'],['namespace','namespace'],['node','node']] as const){const value=query[queryKey]?.trim();if(value)incidentParams.set(apiKey,value)}
  if(query.incidentIssue)incidentParams.set('issue',query.incidentIssue)
  if(query.incidentSearch)incidentParams.set('search',query.incidentSearch)
  const incidentViewParams=new URLSearchParams()
  for(const key of ['clusterId','siteId','fleetId','namespace','node'] as const){const value=query[key]?.trim();if(value)incidentViewParams.set(key,value)}
  if(query.incidentState)incidentViewParams.set('incidentState',query.incidentState)
  if(query.incidentIssue)incidentViewParams.set('incidentIssue',query.incidentIssue)
  if(query.incidentSearch)incidentViewParams.set('incidentSearch',query.incidentSearch)
  let incidentPage:FleetIssueIncidentPage|undefined
  let incidentError=false
  try{incidentPage=await api<FleetIssueIncidentPage>(session,`/workloads/incidents?${incidentParams}`)}catch{incidentError=true}
  let selectedSnapshot:WorkloadInventorySnapshot|undefined
  if(selected){try{selectedSnapshot=await api<WorkloadInventorySnapshot>(session,`/clusters/${encodeURIComponent(selected.id)}/workloads`)}catch{}}
  const rows=workloadPage?.items??[]
  const summary=workloadPage?.summary
  const activeIssueCounts=workloadPage?.issueCounts??{}
  const podLinks=(issue?:string,health?:string,state='Active')=>{const p=new URLSearchParams();if(query.clusterId)p.set('clusterId',query.clusterId);if(query.siteId)p.set('siteId',query.siteId);if(query.fleetId)p.set('fleetId',query.fleetId);if(issue)p.set('issue',issue);if(health)p.set('health',health);p.set('issueState',state);return `/workloads?${p}`}
  const inventory=selectedSnapshot?.inventory

  return <Shell brand={publicBrand()} edition={publicEdition()} identity={{name:session.name,email:session.email,role:session.role,subject:session.sub}} organization={session.organizationID} organizationName={session.organizationName}>
    <div className="eyebrow">OPERATIONS / WORKLOAD HEALTH</div>
    <div className="page-title-row"><div><h1 className="page-title">Workloads</h1><p className="page-subtitle">Find unhealthy pods across your connected clusters. Observations are read-only and never replace local maintenance checks.</p></div></div>
    {inventoryError&&<div className="banner warning"><AlertTriangle size={16}/><span>Cluster, site, or fleet filters are unavailable. Workload observations remain unknown until inventory loads.</span></div>}
    {!inventoryError&&clusters.items.length===0&&<section className="card"><div className="empty"><strong>No clusters connected</strong>Connect an existing cluster to view its pods and workload health.<div style={{marginTop:14}}><Link className="button primary" href="/settings/admin?tab=clusters">Connect cluster</Link></div></div></section>}
    {clusters.items.length>0&&<>
      <form className="toolbar workload-toolbar" action="/workloads">
        <label className="sr-only" htmlFor="workload-cluster">Cluster</label><select className="select" id="workload-cluster" name="clusterId" defaultValue={query.clusterId??''}><option value="">All clusters</option>{clusters.items.map(cluster=><option key={cluster.id} value={cluster.id}>{cluster.name}</option>)}</select>
        <label className="sr-only" htmlFor="workload-site">Site</label><select className="select" id="workload-site" name="siteId" defaultValue={query.siteId??''}><option value="">All sites</option>{sites.items.map(site=><option key={site.id} value={site.id}>{site.name}</option>)}</select>
        <label className="sr-only" htmlFor="workload-fleet">Fleet</label><select className="select" id="workload-fleet" name="fleetId" defaultValue={query.fleetId??''}><option value="">All fleets</option>{fleets.items.map(fleet=><option key={fleet.id} value={fleet.id}>{fleet.name}</option>)}</select>
        <label className="sr-only" htmlFor="workload-search">Search</label><input className="search" id="workload-search" name="search" placeholder="Search pods, owners, nodes" defaultValue={query.search}/>
        <label className="sr-only" htmlFor="workload-namespace">Namespace</label><input className="search" id="workload-namespace" name="namespace" placeholder="Namespace" defaultValue={query.namespace}/>
        <label className="sr-only" htmlFor="workload-node">Node</label><input className="search" id="workload-node" name="node" placeholder="Node" defaultValue={query.node}/>
        <label className="sr-only" htmlFor="workload-owner-kind">Workload kind</label><select className="select" id="workload-owner-kind" name="ownerKind" defaultValue={query.ownerKind??''}><option value="">All kinds</option>{['Deployment','ReplicaSet','StatefulSet','DaemonSet','Job','CronJob'].map(kind=><option key={kind} value={kind}>{kind}</option>)}</select>
        <label className="sr-only" htmlFor="workload-owner-name">Workload name</label><input className="search" id="workload-owner-name" name="ownerName" placeholder="Workload name" defaultValue={query.ownerName}/>
        <label className="sr-only" htmlFor="workload-issue">Issue</label><select className="select" id="workload-issue" name="issue" defaultValue={query.issue??''}><option value="">All issues</option>{['OOMKilled','CrashLoopBackOff','Pending','Unschedulable','ImagePullBackOff','ErrImagePull','CreateContainerConfigError','InitContainerFailure','NotReady','FailedScheduling','FailedMount','FailedAttachVolume'].map(issue=><option key={issue} value={issue}>{issue}</option>)}</select>
        <label className="sr-only" htmlFor="workload-state">Observation scope</label><select className="select" id="workload-state" name="issueState" defaultValue={query.issueState==='All'||query.issueState==='Historical'?query.issueState:'Active'}><option value="Active">Needs attention</option><option value="All">All pods</option><option value="Historical">Historical issues</option></select>
        <label className="sr-only" htmlFor="workload-health">Health</label><select className="select" id="workload-health" name="health" defaultValue={query.health??''}><option value="">All health</option><option value="Healthy">Healthy</option><option value="Unhealthy">Unhealthy</option><option value="Pending">Pending</option><option value="Unknown">Unknown</option></select>
        <label className="sr-only" htmlFor="workload-freshness">Freshness</label><select className="select" id="workload-freshness" name="freshness" defaultValue={query.freshness??''}><option value="">All freshness</option><option value="Fresh">Fresh</option><option value="Stale">Stale</option></select>
        <input type="hidden" name="offset" value="0"/><button className="button" type="submit"><Search size={13}/>Filter</button>
      </form>
      {workloadError&&<section className="card"><div className="empty"><strong>Fleet workload observations unavailable</strong>The authorized fleet query failed. Results are unknown, not empty.</div></section>}
      {!workloadError&&workloadPage&&<>
        {summary&&<div className="metrics-grid workload-metrics">
          <Link className="card metric" href={podLinks(undefined,undefined,'All')}><div className="metric-top">Observed pods<span className="metric-icon"><HardDrive size={15}/></span></div><div className="metric-value">{summary.observedPods.toLocaleString()}</div><div className="metric-foot">Current indexed observations</div></Link>
          <Link className="card metric" href={podLinks(undefined,'Healthy','All')}><div className="metric-top">Healthy pods<span className="metric-icon"><Server size={15}/></span></div><div className="metric-value">{summary.healthyPods.toLocaleString()}</div><div className="metric-foot">Only fresh, complete, connected reports</div></Link>
          <Link className="card metric" href={podLinks(undefined,'Unhealthy','All')}><div className="metric-top">Unhealthy pods<span className="metric-icon orange"><AlertTriangle size={15}/></span></div><div className="metric-value">{summary.unhealthyPods.toLocaleString()}</div><div className="metric-foot">Verified active status evidence</div></Link>
          <Link className="card metric" href={podLinks(undefined,'Pending','All')}><div className="metric-top">Pending pods<span className="metric-icon orange"><AlertTriangle size={15}/></span></div><div className="metric-value">{summary.pendingPods.toLocaleString()}</div><div className="metric-foot">Fresh complete cluster reports</div></Link>
          <Link className="card metric" href={podLinks(undefined,'Unknown','All')}><div className="metric-top">Unknown pods<span className="metric-icon red"><ShieldAlert size={15}/></span></div><div className="metric-value">{summary.unknownPods.toLocaleString()}</div><div className="metric-foot">{summary.staleClusters} stale · {summary.incompleteClusters} incomplete clusters</div></Link>
        </div>}
        {(summary?.staleClusters||summary?.incompleteClusters)&&<div className="banner warning"><AlertTriangle size={16}/><span>{summary.staleClusters} cluster observations are stale or disconnected and {summary.incompleteClusters} are incomplete. Missing data is unknown, not healthy.</span></div>}
        <section className="card workload-section"><div className="card-head"><div><h2 className="card-title">Needs attention</h2><div className="card-description">Active issue counts from fresh, complete agent reports across the selected scope.</div></div><span className="status gray">{workloadPage.total.toLocaleString()} matching pods</span></div>
          <div className="workload-issue-categories">{Object.entries(activeIssueCounts).sort((a,b)=>b[1]-a[1]).map(([code,count])=><Link key={code} className="status amber" href={podLinks(code)}>{code}: {count}</Link>)}{Object.keys(activeIssueCounts).length===0&&<div className="empty"><strong>No active issues were observed</strong>{summary?.staleClusters||summary?.incompleteClusters?'Some cluster data is stale or incomplete, so this does not establish fleet-wide health.':'Within the selected fresh, complete observations, no active issue was reported.'}</div>}</div>
          <div className="table-wrap"><table><thead><tr><th>Health</th><th>Pod</th><th>Cluster</th><th>Namespace</th><th>Issue</th><th>Ready containers</th><th>Restarts</th><th>Node</th><th>Last observed</th></tr></thead><tbody>
            {rows.map(pod=>{const active=pod.issues.filter(item=>item.state==='Active');const historical=pod.issues.filter(item=>item.state==='Historical');const restarts=pod.containers.reduce((sum,container)=>sum+container.restartCount,0);const valid=pod.connected&&pod.fresh&&pod.complete&&pod.state==='Observed';const health=!valid?'Unknown':active.some(item=>item.severity==='Critical')?'Critical':active.length?'Warning':pod.phase==='Pending'?'Pending':pod.phase==='Succeeded'?'Succeeded':pod.phase==='Failed'?'Failed':pod.phase==='Running'&&pod.ready?'Healthy':'Unknown';return <tr key={`${pod.clusterId}/${pod.namespace}/${pod.uid}`}>
              <td><Status value={health}/></td><td className="primary-cell"><details className="pod-evidence-details"><summary>{pod.name}</summary><div className="event-meta">UID {pod.uid} · {pod.ownerKind?`${pod.ownerKind}/${pod.ownerName??'unknown'}`:'No owner reported'} · {pod.phase} · {pod.containers.filter(item=>item.ready).length}/{pod.containers.filter(item=>item.kind!=='ephemeral').length} containers ready</div>{pod.containers.map(container=><div key={`${container.kind}/${container.name}`} className="event-meta"><strong>{container.name}</strong> · {container.kind} · {container.state}{container.waitingReason?` / ${container.waitingReason}`:''}{container.terminationReason?` / ${container.terminationReason}`:''} · restarts {container.restartCount}{container.lastTerminationReason?` · previous ${container.lastTerminationReason}`:''}{container.lastExitCode!==undefined?` · exit ${container.lastExitCode}`:''}{container.image?` · ${container.image}`:''}{container.requests&&Object.keys(container.requests).length?` · requests ${Object.entries(container.requests).map(([name,value])=>`${name}=${value}`).join(', ')}`:''}{container.limits&&Object.keys(container.limits).length?` · limits ${Object.entries(container.limits).map(([name,value])=>`${name}=${value}`).join(', ')}`:''}</div>)}{pod.conditions?.map(condition=><div key={condition.type} className="event-meta">{condition.type}: {condition.status}{condition.reason?` · ${condition.reason}`:''}</div>)}{issueAdvice(pod).map(text=><p key={text} className="event-meta">{text}</p>)}<div className="event-meta">Observation {pod.fresh?'fresh':'stale'} · report {date(pod.observedAt)} · {pod.complete?'complete':'incomplete'}</div><Link className="table-link" href={`/workloads?clusterId=${encodeURIComponent(pod.clusterId)}&namespace=${encodeURIComponent(pod.namespace)}&resourceUid=${encodeURIComponent(pod.uid)}#workload-events-title`}>View events for this pod</Link></details></td>
              <td><Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(pod.clusterId)}`}>{pod.clusterName}</Link></td><td>{pod.namespace}</td><td>{active.length?active.map(item=><span key={item.code} className={`status ${item.severity==='Critical'?'red':item.severity==='Warning'?'amber':'gray'}`}>{item.code}</span>):historical.map(item=><span key={item.code} className="status gray">Historical {item.code}</span>)}</td><td>{pod.containers.filter(item=>item.ready).length}/{pod.containers.filter(item=>item.kind!=='ephemeral').length}</td><td>{restarts}</td><td>{pod.nodeName||'Unscheduled'}</td><td>{relative(pod.observedAt)}{!pod.connected&&<div className="secondary-cell">Cluster disconnected</div>}</td>
            </tr>})}
          </tbody></table>{rows.length===0&&<div className="empty"><strong>{workloadPage.total===0?'No matching workload observations':'No pods on this page'}</strong>{summary?.staleClusters||summary?.incompleteClusters?'Some cluster inventory is stale or incomplete; Kordex cannot confirm current health.':'Try widening the filters or switch to All pods.'}</div>}</div>
          <div className="workload-page-controls"><span>Showing {workloadPage.total===0?0:workloadPage.offset+1}–{Math.min(workloadPage.offset+rows.length,workloadPage.total)} of {workloadPage.total}</span>{workloadPage.offset>0&&<Link className="button" href={`/workloads?${new URLSearchParams({...Object.fromEntries(params),offset:String(Math.max(0,workloadPage.offset-workloadPage.limit))})}`}>Previous</Link>}{workloadPage.offset+workloadPage.limit<workloadPage.total&&<Link className="button" href={`/workloads?${new URLSearchParams({...Object.fromEntries(params),offset:String(workloadPage.offset+workloadPage.limit)})}`}>Next</Link>}</div>
        </section>
      </>}
      <section className="card workload-section" aria-labelledby="workload-events-title">
        <div className="workload-section-heading"><div><h2 id="workload-events-title" className="card-title">Kubernetes events</h2><p className="card-description">Recent event observations from the selected fleet scope. Kubernetes events are best-effort troubleshooting evidence, not a security audit log.</p></div></div>
        <form className="toolbar workload-toolbar" action="/workloads">
          {(['clusterId','siteId','fleetId','namespace','resourceUid','search'] as const).map(key=>query[key]&&<input key={key} type="hidden" name={key} value={query[key]}/>)}
          <label className="sr-only" htmlFor="event-reason">Event reason</label><input className="search" id="event-reason" name="eventReason" placeholder="Event reason" defaultValue={query.eventReason}/>
          <label className="sr-only" htmlFor="event-type">Event type</label><select className="select" id="event-type" name="eventType" defaultValue={query.eventType??''}><option value="">All event types</option><option value="Warning">Warning</option><option value="Normal">Normal</option></select>
          <input type="hidden" name="eventOffset" value="0"/><button className="button" type="submit"><Search size={13}/>Filter events</button>
        </form>
        {eventError&&<div className="banner warning"><AlertTriangle size={16}/><span>Event observations are unavailable. This does not mean that no events occurred.</span></div>}
        {!eventError&&eventPage&&<>
          {(eventPage.summary.incompleteClusters>0||eventPage.summary.staleClusters>0||eventPage.summary.disconnectedClusters>0)&&<div className="banner warning"><AlertTriangle size={16}/><span>Event coverage is incomplete: {eventPage.summary.incompleteClusters} incomplete, {eventPage.summary.staleClusters} stale, and {eventPage.summary.disconnectedClusters} disconnected clusters in this scope.</span></div>}
          {eventPage.items.length===0?<div className="empty"><strong>No recent events observed</strong>{eventPage.summary.clusters===0?'Connect a cluster to begin receiving Kubernetes event observations.':'No events were returned for this scope and freshness window; incomplete or disconnected collectors may have missed events.'}</div>:<div className="table-wrap"><table><thead><tr><th>Time</th><th>Type</th><th>Reason</th><th>Resource</th><th>Cluster / namespace</th><th>Message</th><th>Count</th></tr></thead><tbody>{eventPage.items.map(event=><tr key={`${event.clusterId}/${event.eventUid}`}><td>{relative(event.lastObservedAt??event.lastReportedAt)}</td><td><Status value={event.type==='Warning'?'Warning':'Info'}/></td><td>{event.reason||'—'}</td><td>{event.resourceUid?<Link className="table-link" href={`/workloads?clusterId=${encodeURIComponent(event.clusterId)}&namespace=${encodeURIComponent(event.namespace??'')}&resourceUid=${encodeURIComponent(event.resourceUid)}#workload-events-title`}>{event.resourceKind?`${event.resourceKind}/`:''}{event.resourceName||event.name}</Link>:<>{event.resourceKind?`${event.resourceKind}/`:''}{event.resourceName||event.name}</>}</td><td><Link className="table-link" href={`/fleet/clusters/${event.clusterId}`}>{event.clusterName}</Link><div className="form-note">{event.namespace||'cluster scope'}</div></td><td className="event-message">{event.message||'No message reported'}</td><td>{event.count}</td></tr>)}</tbody></table></div>}
          <div className="workload-page-controls"><span>{eventPage.total.toLocaleString()} retained events · {eventPage.summary.clusters.toLocaleString()} clusters</span>{eventPage.offset>0&&<Link className="button" href={`/workloads?${new URLSearchParams({...Object.fromEntries(eventViewParams),eventOffset:String(Math.max(0,eventPage.offset-eventPage.limit))})}#workload-events-title`}>Previous</Link>}{eventPage.offset+eventPage.items.length<eventPage.total&&<Link className="button" href={`/workloads?${new URLSearchParams({...Object.fromEntries(eventViewParams),eventOffset:String(eventPage.offset+eventPage.limit)})}#workload-events-title`}>Next</Link>}</div>
        </>}
      </section>
      <section className="card workload-section" aria-labelledby="workload-incidents-title">
        <div className="workload-section-heading"><div><h2 id="workload-incidents-title" className="card-title">Issue history</h2><p className="card-description">Retained issue episodes from signed agent observations. A deleted Pod UID is distinct from a verified recovery.</p></div></div>
        <form className="toolbar workload-toolbar" action="/workloads">
          {(['clusterId','siteId','fleetId','namespace','node'] as const).map(key=>query[key]&&<input key={key} type="hidden" name={key} value={query[key]}/>)}
          <label className="sr-only" htmlFor="incident-state">Incident state</label><select className="select" id="incident-state" name="incidentState" defaultValue={query.incidentState??'All'}><option value="All">All states</option><option value="Active">Active</option><option value="Resolved">Resolved</option><option value="ResourceDeleted">Pod deleted</option><option value="Historical">Historical at first observation</option></select>
          <label className="sr-only" htmlFor="incident-issue">Issue type</label><input className="search" id="incident-issue" name="incidentIssue" placeholder="Issue type" defaultValue={query.incidentIssue}/>
          <label className="sr-only" htmlFor="incident-search">Search issue history</label><input className="search" id="incident-search" name="incidentSearch" placeholder="Pod, namespace, or issue" defaultValue={query.incidentSearch}/>
          <input type="hidden" name="incidentOffset" value="0"/><button className="button" type="submit"><Search size={13}/>Filter history</button>
        </form>
        {incidentError&&<div className="banner warning"><AlertTriangle size={16}/><span>Issue history is unavailable. Current pod observations and prior episodes are unknown until the history query succeeds.</span></div>}
        {!incidentError&&incidentPage&&<>
          <div className="workload-issue-categories"><span className="status amber">Active {incidentPage.summary.active}</span><span className="status green">Resolved {incidentPage.summary.resolved}</span><span className="status gray">Pod deleted {incidentPage.summary.resourceDeleted}</span><span className="status gray">Historical {incidentPage.summary.historical}</span></div>
          {(incidentPage.summary.staleClusters>0||incidentPage.summary.disconnectedClusters>0)&&<div className="banner warning"><AlertTriangle size={16}/><span>Some retained episodes belong to stale or disconnected clusters: {incidentPage.summary.staleClusters} stale, {incidentPage.summary.disconnectedClusters} disconnected. Active describes the last observed issue state.</span></div>}
          {incidentPage.items.length===0?<div className="empty"><strong>No retained issue episodes match this scope</strong>History starts when Kordex observes an issue; it does not reconstruct incidents from before collection was enabled.</div>:<div className="table-wrap"><table><thead><tr><th>State</th><th>Issue</th><th>Pod</th><th>Cluster / namespace</th><th>Recurrence</th><th>First observed</th><th>Last observed</th><th>Resolution evidence</th></tr></thead><tbody>{incidentPage.items.map(item=><tr key={item.incidentId}><td><Status value={item.state==='Active'?item.severity:item.state==='Resolved'?'Healthy':item.state==='ResourceDeleted'?'Unknown':'Info'}/>{(!item.fresh||!item.connected)&&<div className="secondary-cell">{!item.connected?'Disconnected': 'Stale observation'}</div>}</td><td>{item.issueCode}</td><td className="primary-cell"><Link className="table-link" href={`/workloads?clusterId=${encodeURIComponent(item.clusterId)}&namespace=${encodeURIComponent(item.namespace)}&search=${encodeURIComponent(item.podName)}&issueState=All`}>{item.podName}</Link><div className="secondary-cell">UID {item.podUid}</div></td><td><Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(item.clusterId)}`}>{item.clusterName}</Link><div className="secondary-cell">{item.namespace}</div></td><td>{item.recurrence}</td><td>{relative(item.firstObservedAt)}</td><td>{relative(item.lastObservedAt)}</td><td>{item.resolution||'Still present in the last observation'}</td></tr>)}</tbody></table></div>}
          <div className="workload-page-controls"><span>{incidentPage.total.toLocaleString()} retained episodes</span>{incidentPage.offset>0&&<Link className="button" href={`/workloads?${new URLSearchParams({...Object.fromEntries(incidentViewParams),incidentOffset:String(Math.max(0,incidentPage.offset-incidentPage.limit))})}#workload-incidents-title`}>Previous</Link>}{incidentPage.offset+incidentPage.items.length<incidentPage.total&&<Link className="button" href={`/workloads?${new URLSearchParams({...Object.fromEntries(incidentViewParams),incidentOffset:String(incidentPage.offset+incidentPage.limit)})}#workload-incidents-title`}>Next</Link>}</div>
        </>}
      </section>
      {selected&&inventory&&<details className="card workload-section"><summary className="card-title">Maintenance context for {selected.name}</summary><div className="banner info"><AlertTriangle size={16}/><span>This last-known cluster snapshot supports planning only. The operator makes a fresh local safety decision before execution.</span></div><div className="grid-equal workload-evidence-grid"><div><h3 className="card-title">Workload controllers</h3>{inventory.workloads.map(item=><div className="event-meta" key={`${item.kind}/${item.namespace}/${item.name}`}>{item.kind}/{item.namespace}/{item.name} · {item.readyReplicas}/{item.replicas} ready{item.blockers.length?` · ${item.blockers.join('; ')}`:''}</div>)}</div><div><h3 className="card-title">Disruption and storage evidence</h3><div>{inventory.podDisruptionBudgets.length} disruption budgets · {inventory.summary.localPersistentVolumes} local PVs · {inventory.summary.nodesWithBlockers} nodes with blockers</div><p className="form-note">Current state: {inventory.state}; pod observations complete: {inventory.podObservationsComplete?'yes':'no'}.</p></div></div></details>}
      <div className="footer-note">Workload events and issue history are available above. Optional bounded logs and resource metrics are not yet available. No logs, Secrets, or environment values are collected in workload inventory.</div>
    </>}
  </Shell>
}
