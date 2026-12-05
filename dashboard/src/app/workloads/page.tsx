import Link from 'next/link'
import {AlertTriangle,Database,HardDrive,Search,Server,ShieldAlert} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {api} from '../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../lib/auth'
import type {Cluster,Page,PodObservationsPage,WorkloadInventorySnapshot} from '../../lib/types'
import {date,relative} from '../../lib/format'

export const dynamic='force-dynamic'
export const metadata={title:'Workloads'}

function podIssueAdvice(codes:string[]){
  const advice=new Map<string,string>()
  if(codes.includes('OOMKilled'))advice.set('OOMKilled','The container termination status reports OOMKilled. Compare its configured memory request and limit with application and node memory evidence; this snapshot has no usage samples and does not establish that a specific limit was exceeded.')
  if(codes.includes('CrashLoopBackOff'))advice.set('CrashLoopBackOff','Kubernetes reports a restart backoff. The status does not identify the cause. Check the previous container logs if your access policy permits, then review startup configuration, dependencies, probes, and resource availability.')
  if(codes.includes('Pending')||codes.includes('Unschedulable'))advice.set('Pending','The pod is still pending. Unschedulable is shown only when Kubernetes reports that condition; event messages and full placement-constraint evaluation are not collected in this increment.')
  if(codes.includes('ImagePullBackOff')||codes.includes('ErrImagePull')||codes.includes('InvalidImageName'))advice.set('Image pull','Check the image reference and registry availability, credentials, private CA trust, network access, and architecture support. Kordex never reads image-pull Secret contents.')
  if(codes.includes('UnexpectedTermination')||codes.includes('ContainerError'))advice.set('Container termination','The container status reports a non-zero termination or Error reason. Review the recorded exit code and termination time; Kordex does not infer a root cause from exit code 137 alone.')
  if(codes.includes('StuckTerminating'))advice.set('Stuck termination','Inspect finalizers, storage detach state, and node health before taking action. Avoid force deletion until data and storage ownership are understood.')
  if(codes.includes('NotReady'))advice.set('Readiness','The pod is Running but not Ready according to observed pod conditions. Probe failure details are not included because Kubernetes events are not collected here.')
  return [...advice.values()]
}

export default async function WorkloadsPage({searchParams}:{searchParams:Promise<{clusterId?:string;search?:string;namespace?:string;issue?:string;issueState?:string;offset?:string}>}){
  const [session,query]=await Promise.all([requireSession(),searchParams])
  let clusters:Page<Cluster>={items:[],limit:500,offset:0}
  let clusterError=false
  try{clusters=await api<Page<Cluster>>(session,'/dashboard/clusters?limit=500')}catch{clusterError=true}
  const selected=clusters.items.find(cluster=>cluster.id===query.clusterId)??clusters.items[0]
  let snapshot:WorkloadInventorySnapshot|undefined
  let workloadError=false
  let podPage:PodObservationsPage|undefined
  let podError=false
  const requestedOffset=Number(query.offset??0)
  const offset=Number.isInteger(requestedOffset)&&requestedOffset>=0&&requestedOffset<=2000?requestedOffset:0
  if(selected){
    try{snapshot=await api<WorkloadInventorySnapshot>(session,`/clusters/${encodeURIComponent(selected.id)}/workloads`)}catch{workloadError=true}
    const params=new URLSearchParams({limit:'50',offset:String(offset)})
    if(query.search?.trim())params.set('search',query.search.trim())
    if(query.namespace?.trim())params.set('namespace',query.namespace.trim())
    if(query.issue)params.set('issue',query.issue)
    params.set('issueState',query.issueState==='All'||query.issueState==='Historical'?query.issueState:'Active')
    try{podPage=await api<PodObservationsPage>(session,`/clusters/${encodeURIComponent(selected.id)}/workloads/pods?${params}`)}catch{podError=true}
  }
  const inventory=snapshot?.inventory
  const podItems=podPage?.items??[]
  const summary=inventory?.summary
  const fresh=Boolean(snapshot?.fresh&&inventory?.state==='Observed'&&selected?.connected)
  const search=(query.search??'').trim().toLocaleLowerCase()
  const namespace=(query.namespace??'').trim().toLocaleLowerCase()
  const controllers=(inventory?.workloads??[]).filter(item=>(!search||`${item.kind} ${item.namespace} ${item.name} ${item.nodes.join(' ')}`.toLocaleLowerCase().includes(search))&&(!namespace||item.namespace.toLocaleLowerCase().includes(namespace)))
  const nodes=(inventory?.nodes??[]).filter(item=>{const pods=item.pods.filter(pod=>!namespace||pod.namespace.toLocaleLowerCase().includes(namespace));return(!search||`${item.nodeName} ${pods.map(pod=>`${pod.namespace} ${pod.name} ${pod.ownerName??''}`).join(' ')}`.toLocaleLowerCase().includes(search))&&(!namespace||pods.length>0)})

  return <Shell brand={publicBrand()} edition={publicEdition()} identity={{name:session.name,email:session.email,role:session.role,subject:session.sub}} organization={session.organizationID} organizationName={session.organizationName}>
    <div className="eyebrow">WORKLOADS / CLUSTER OBSERVATIONS</div>
    <div className="page-title-row"><div><h1 className="page-title">Workloads</h1><p className="page-subtitle">Review workload health and maintenance-related evidence reported by a connected cluster.</p></div></div>

    {clusterError&&<div className="banner warning"><AlertTriangle size={16}/><span>Cluster inventory could not be loaded. Results are unavailable, not empty.</span></div>}
    {!clusterError&&clusters.items.length===0&&<section className="card"><div className="empty"><strong>No clusters connected</strong>Connect a cluster to view its workload and maintenance observations.<div style={{marginTop:14}}><Link className="button primary" href="/settings/admin?tab=clusters">Connect cluster</Link></div></div></section>}

    {selected&&<>
      <form className="toolbar workload-toolbar" action="/workloads">
        <label className="sr-only" htmlFor="workload-cluster">Cluster</label>
        <select className="select" id="workload-cluster" name="clusterId" defaultValue={selected.id}>
          {clusters.items.map(cluster=><option key={cluster.id} value={cluster.id}>{cluster.name}</option>)}
        </select>
        <label className="sr-only" htmlFor="workload-search">Search workload evidence</label>
        <input className="search" id="workload-search" name="search" placeholder="Search pods, controllers, namespaces, nodes" defaultValue={query.search}/>
        <label className="sr-only" htmlFor="workload-namespace">Namespace</label>
        <input className="search" id="workload-namespace" name="namespace" placeholder="Namespace" defaultValue={query.namespace}/>
        <label className="sr-only" htmlFor="workload-issue">Issue category</label>
        <select className="select" id="workload-issue" name="issue" defaultValue={query.issue??''}><option value="">All issues</option>{['OOMKilled','CrashLoopBackOff','Pending','Unschedulable','ImagePullBackOff','ErrImagePull','ContainerConfigError','ContainerCreateError','ContainerRunError','ContainerCannotRun','ContainerError','UnexpectedTermination','InvalidImageName','InitContainerFailure','ContainerCreating','PodInitializing','Failed','NotReady','ExcessiveRestarts','StuckTerminating'].map(issue=><option key={issue} value={issue}>{issue}</option>)}</select>
        <label className="sr-only" htmlFor="workload-issue-state">Pod observation scope</label>
        <select className="select" id="workload-issue-state" name="issueState" defaultValue={query.issueState==='All'||query.issueState==='Historical'?query.issueState:'Active'}><option value="Active">Needs attention</option><option value="All">All pods</option><option value="Historical">Historical issues</option></select>
        <input type="hidden" name="offset" value="0"/>
        <button className="button" type="submit"><Search size={13}/>Filter</button>
        <Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(selected.id)}`}>Cluster details</Link>
      </form>

      <div className={`banner ${fresh?'info':'warning'}`}><AlertTriangle size={16}/><span>
        {workloadError?'Workload observations are unavailable.':!inventory?'This cluster has not reported workload observations.':fresh?'Workload and node evidence is current as of '+date(snapshot?.observedAt)+'.':`This is last-known evidence from ${date(snapshot?.observedAt)}. Cluster connectivity, snapshot completeness, or freshness is not confirmed.`}
        {' '}The local operator performs fresh safety checks before maintenance; this dashboard view is not execution authority.
      </span></div>

      {summary&&<div className="metrics-grid workload-metrics">
        <div className="card metric"><div className="metric-top">Pods reported<span className="metric-icon"><HardDrive size={15}/></span></div><div className="metric-value">{summary.pods.toLocaleString()}</div><div className="metric-foot">Aggregate count from this cluster snapshot</div></div>
        <div className="card metric"><div className="metric-top">Non-ready pods reported<span className="metric-icon orange"><AlertTriangle size={15}/></span></div><div className="metric-value">{summary.unhealthyPods.toLocaleString()}</div><div className="metric-foot">Aggregate from the latest agent snapshot</div></div>
        <div className="card metric"><div className="metric-top">Degraded Deployments<span className="metric-icon orange"><Server size={15}/></span></div><div className="metric-value">{summary.degradedDeployments.toLocaleString()}</div><div className="metric-foot">Deployment readiness evidence</div></div>
        <div className="card metric"><div className="metric-top">Nodes with safety blockers<span className="metric-icon red"><ShieldAlert size={15}/></span></div><div className="metric-value">{summary.nodesWithBlockers.toLocaleString()}</div><div className="metric-foot">Blockers are listed below with local evidence</div></div>
      </div>}

      {workloadError&&<section className="card"><div className="empty"><strong>Workload observation unavailable</strong>The API did not return a workload snapshot. Check the agent&apos;s observation permissions and connection state.</div></section>}
      {!workloadError&&inventory&&<>
        {inventory.state!=='Observed'&&<div className="banner warning"><AlertTriangle size={16}/><span>Snapshot state: {inventory.state}{inventory.reasonCode?` · ${inventory.reasonCode}`:''}. Partial or unknown snapshots are not treated as complete.</span></div>}

        <section className="card workload-section"><div className="card-head"><div><h2 className="card-title">Pods needing attention</h2><div className="card-description">Current and historical status evidence reported by the cluster agent. Fresh local checks remain authoritative for maintenance.</div></div><span className="status gray">{podPage?.total??0} matching</span></div>
          {podError&&<div className="banner warning"><AlertTriangle size={15}/>Pod status observations are unavailable. Results are unknown, not empty.</div>}
          {!podError&&podPage&&<>
            {(!podPage.fresh||!podPage.complete||podPage.state!=='Observed'||!selected.connected)&&<div className="banner warning"><AlertTriangle size={15}/><span>Pod observations are {podPage.fresh&&podPage.complete&&selected.connected?'current but partial or unknown':'stale, partial, or the cluster is disconnected'}. Last report: {date(podPage.observedAt)}.</span></div>}
            <div className="workload-issue-categories">{Object.entries(podPage.issueCounts).sort((a,b)=>b[1]-a[1]).map(([code,count])=><Link key={code} className="status amber" href={`/workloads?clusterId=${encodeURIComponent(selected.id)}&issue=${encodeURIComponent(code)}&issueState=Active`}>{code}: {count}</Link>)}{Object.keys(podPage.issueCounts).length===0&&<div className="empty"><strong>{podPage.complete&&podPage.fresh?'No active pod issues observed':'No active issues in this snapshot'}</strong>{!podPage.complete?'The agent snapshot is incomplete; absence of issues does not establish workload health.':`Snapshot observed ${relative(podPage.observedAt)}.`}</div>}</div>
            <div className="table-wrap"><table><thead><tr><th>Health</th><th>Pod</th><th>Namespace</th><th>Workload</th><th>Issue</th><th>Containers</th><th>Restarts</th><th>Node</th></tr></thead><tbody>
              {podItems.map(pod=>{const active=pod.issues.filter(item=>item.state==='Active');const historical=pod.issues.filter(item=>item.state==='Historical');const restarts=pod.containers.reduce((sum,container)=>sum+container.restartCount,0);const advice=podIssueAdvice(pod.issues.map(item=>item.code));const health=!podPage.fresh||!podPage.complete||!selected.connected?'Unknown':active.some(item=>item.severity==='Critical')?'Critical':active.length?'Warning':pod.phase==='Pending'?'Pending':pod.phase==='Succeeded'?'Succeeded':pod.phase==='Failed'?'Failed':pod.phase==='Running'&&pod.ready?'Healthy':'Unknown';return <tr key={`${pod.namespace}/${pod.uid}`}>
                <td><Status value={health}/></td>
                <td className="primary-cell">{pod.name}<details className="pod-evidence-details"><summary>Inspect status and suggestions</summary>{pod.containers.map(container=><div key={`${container.kind}/${container.name}`} className="event-meta"><strong>{container.name}</strong> · {container.kind} · {container.state}{container.waitingReason?` / ${container.waitingReason}`:''}{container.terminationReason?` / ${container.terminationReason}`:''} · restarts {container.restartCount}{container.lastTerminationReason?` · previous ${container.lastTerminationReason}`:''}{container.lastExitCode!==undefined?` (exit ${container.lastExitCode})`:''}{container.image?` · image ${container.image}`:''}{container.requests&&Object.keys(container.requests).length?` · requests ${Object.entries(container.requests).map(([name,value])=>`${name}=${value}`).join(', ')}`:''}{container.limits&&Object.keys(container.limits).length?` · limits ${Object.entries(container.limits).map(([name,value])=>`${name}=${value}`).join(', ')}`:''}</div>)}{pod.conditions?.map(condition=><div key={condition.type} className="event-meta">Condition {condition.type}: {condition.status}{condition.reason?` · ${condition.reason}`:''}</div>)}{advice.map(text=><p key={text} className="event-meta">{text}</p>)}</details></td>
                <td>{pod.namespace}</td><td>{pod.ownerKind?`${pod.ownerKind}/${pod.ownerName??'unknown'}`:'Unowned pod'}</td><td>{active.length?active.map(item=><span key={item.code} className={`status ${item.severity==='Critical'?'red':item.severity==='Warning'?'amber':'gray'}`}>{item.code}</span>):historical.map(item=><span key={item.code} className="status gray">Historical {item.code}</span>)}</td><td>{pod.containers.filter(item=>item.ready).length}/{pod.containers.filter(item=>item.kind!=='ephemeral').length} ready</td><td>{restarts}</td><td>{pod.nodeName||'Unscheduled'}</td>
              </tr>})}
            </tbody></table>{podItems.length===0&&podPage.complete&&<div className="empty"><strong>No matching pods</strong>Try another namespace, search term, or issue category.</div>}</div>
            <div className="workload-page-controls"><span>Showing {podPage.total===0?0:podPage.offset+1}–{Math.min(podPage.offset+podItems.length,podPage.total)} of {podPage.total}</span>{podPage.offset>0&&<Link className="button" href={`/workloads?clusterId=${encodeURIComponent(selected.id)}&offset=${Math.max(0,podPage.offset-50)}${query.search?`&search=${encodeURIComponent(query.search)}`:''}${query.namespace?`&namespace=${encodeURIComponent(query.namespace)}`:''}${query.issue?`&issue=${encodeURIComponent(query.issue)}`:''}${query.issueState?`&issueState=${encodeURIComponent(query.issueState)}`:''}`}>Previous</Link>}{podPage.offset+podPage.limit<podPage.total&&<Link className="button" href={`/workloads?clusterId=${encodeURIComponent(selected.id)}&offset=${podPage.offset+podPage.limit}${query.search?`&search=${encodeURIComponent(query.search)}`:''}${query.namespace?`&namespace=${encodeURIComponent(query.namespace)}`:''}${query.issue?`&issue=${encodeURIComponent(query.issue)}`:''}${query.issueState?`&issueState=${encodeURIComponent(query.issueState)}`:''}`}>Next</Link>}</div>
          </>}
        </section>

        <section className="card workload-section"><div className="card-head"><div><h2 className="card-title">Workload controllers</h2><div className="card-description">Deployments, StatefulSets, and DaemonSets with replica and placement evidence.</div></div><span className="status gray">{controllers.length} shown</span></div>
          <div className="table-wrap"><table><thead><tr><th>Workload</th><th>Namespace</th><th>Ready</th><th>Pods</th><th>Nodes</th><th>Maintenance evidence</th><th>Health</th></tr></thead><tbody>
            {controllers.map(item=><tr key={`${item.kind}/${item.namespace}/${item.name}`}>
              <td className="primary-cell">{item.kind}/{item.name}</td><td>{item.namespace}</td><td>{item.readyReplicas} / {item.replicas}</td><td>{item.podCount}</td><td>{item.nodes.length?item.nodes.join(', '):'—'}</td>
              <td style={{whiteSpace:'normal',maxWidth:320}}>{[item.hasLocalPv&&'local PV',item.hasPvc&&'PVC',item.hasHostPath&&'hostPath',item.hasHostNetwork&&'hostNetwork',item.hasRequiredAntiAffinity&&'required pod anti-affinity',item.blockers.length>0&&`${item.blockers.length} blocker${item.blockers.length===1?'':'s'}`].filter(Boolean).join(' · ')||'No listed placement or storage blocker'}</td>
              <td><Status value={!fresh?'Unknown':item.healthy?'Healthy':'Warning'}/></td>
            </tr>)}
          </tbody></table>{controllers.length===0&&<div className="empty"><strong>{search?'No matching controllers':'No controller evidence reported'}</strong>{search?'Try a broader search.':'The current agent snapshot may not include controller observations.'}</div>}</div>
        </section>

        <section className="card workload-section"><div className="card-head"><div><h2 className="card-title">Disruption budgets and storage</h2><div className="card-description">Current evidence that can affect safe node maintenance.</div></div></div>
          <div className="grid-equal workload-evidence-grid">
            <div><h3 className="card-title">PodDisruptionBudgets</h3><div className="table-wrap"><table><thead><tr><th>Name</th><th>Namespace</th><th>Allowed disruptions</th><th>Status</th></tr></thead><tbody>{inventory.podDisruptionBudgets.map(pdb=><tr key={`${pdb.namespace}/${pdb.name}`}><td>{pdb.name}</td><td>{pdb.namespace}</td><td>{pdb.disruptionsAllowed}</td><td><Status value={!fresh?'Unknown':pdb.blocking?'Blocked':'Observed'}/></td></tr>)}</tbody></table>{inventory.podDisruptionBudgets.length===0&&<div className="empty">No PDBs reported in this snapshot.</div>}</div></div>
            <div><h3 className="card-title">Storage systems</h3><div className="storage-evidence"><Database size={16}/><span><strong>Rook / Ceph</strong><small>{inventory.storageSystems.rookCeph.state}: {inventory.storageSystems.rookCeph.summary}</small></span></div><div className="storage-evidence"><HardDrive size={16}/><span><strong>Longhorn</strong><small>{inventory.storageSystems.longhorn.state}: {inventory.storageSystems.longhorn.summary}</small></span></div><p className="form-note">Storage state is reported evidence, not a live maintenance authorization decision.</p></div>
          </div>
        </section>

        <section className="card workload-section"><div className="card-head"><div><h2 className="card-title">Node placement and safety blockers</h2><div className="card-description">Pods, storage dependencies, destinations, and blockers reported per node.</div></div><span className="status gray">{nodes.length} nodes</span></div>
          <div className="table-wrap"><table><thead><tr><th>Node</th><th>Hosted pods</th><th>Eligible destinations</th><th>Blockers</th><th>Safety evidence</th></tr></thead><tbody>{nodes.map(node=><tr key={node.nodeUid}>
            <td className="primary-cell"><Link className="table-link" href={`/fleet/nodes/${encodeURIComponent(node.nodeUid)}?clusterId=${encodeURIComponent(selected.id)}`}>{node.nodeName}</Link></td>
            <td>{node.podCount}</td><td style={{whiteSpace:'normal',maxWidth:230}}>{node.eligibleDestinationNodes.join(', ')||'None reported'}</td>
            <td style={{whiteSpace:'normal',maxWidth:420}}>
              {node.blockers.length ? node.blockers.map(blocker => <div key={`${blocker.code}/${blocker.resource}`}>
                <strong>{blocker.code}</strong>{blocker.resource ? ` · ${blocker.resource}` : ''}{': '}{blocker.explanation}
              </div>) : 'No blockers reported'}
            </td>
            <td><Status value={!fresh?'Unknown':!node.ready?'Unhealthy':node.blockers.length?'Blocked':'Observed'}/></td>
          </tr>)}</tbody></table>{nodes.length===0&&<div className="empty">No node safety evidence reported.</div>}</div>
        </section>
        {inventory.persistentVolumeClaims.length>0&&<section className="card workload-section"><div className="card-head"><div><h2 className="card-title">Persistent volume claims</h2><div className="card-description">Claims and their observed mounts; no volume contents are collected.</div></div></div><div className="table-wrap"><table><thead><tr><th>Claim</th><th>Namespace</th><th>Phase</th><th>Storage class</th><th>Mounted by</th><th>Nodes</th></tr></thead><tbody>{inventory.persistentVolumeClaims.map(claim=><tr key={`${claim.namespace}/${claim.name}`}><td>{claim.name}</td><td>{claim.namespace}</td><td>{claim.phase}</td><td>{claim.storageClass||'—'}</td><td>{claim.mountedByPods.join(', ')||'—'}</td><td>{claim.nodes.join(', ')||'—'}</td></tr>)}</tbody></table></div></section>}
        <div className="footer-note">Snapshot observed {relative(snapshot?.observedAt)} · {date(snapshot?.observedAt)} · {inventory.state} · pod observations complete: {inventory.podObservationsComplete?'yes':'no'}. Kubernetes event history, metrics, and logs are not included in this increment.</div>
      </>}
    </>}
  </Shell>
}
