import Link from 'next/link'
import {notFound} from 'next/navigation'
import {ArrowLeft,Shield} from 'lucide-react'
import {Shell} from '../../../../components/shell'
import {Status} from '../../../../components/status'
import {ClusterWorkloadSafetyPanel} from '../../../../components/workload-safety-panel'
import {HelpTip} from '../../../../components/help-tip'
import {api} from '../../../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../../../lib/auth'
import {date,shortID} from '../../../../lib/format'
import {formatLabelSelector} from '../../../../lib/safety-visibility'
import {activeApplicationSignals,topActionableBlockers} from '../../../../lib/maintenance-readiness-view'
import {maintenanceCatalogMessage,maintenanceCatalogState,maintenanceDeliveryLabel} from '../../../../lib/maintenance-readiness'
import type {Cluster,FleetEventPage,FleetWorkloadPage,InventoryNode,MaintenanceReadinessReport,Page,PolicyCatalog,WorkloadInventorySnapshot} from '../../../../lib/types'

export const dynamic='force-dynamic'
export const metadata={title:'Cluster detail'}

const idPattern=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const value=(input:string|undefined|null)=>input||'Not reported'

export default async function ClusterDetailPage({params}:{params:Promise<{id:string}>}){
  const [session,{id}]=await Promise.all([requireSession(),params])
  if(!idPattern.test(id))notFound()
  let cluster:Cluster|undefined
  let clusterUnavailable=false
  try{
    const result=await api<Page<Cluster>>(session,'/dashboard/clusters?limit=500')
    cluster=result.items.find(item=>item.id===id)
  }catch{clusterUnavailable=true}
  if(!cluster&& !clusterUnavailable)notFound()

  let nodes:InventoryNode[]=[]
  let nodesUnavailable=false
  let policyCatalog:PolicyCatalog|undefined
  let policyCatalogUnavailable=false
  let workloadSnapshot:WorkloadInventorySnapshot|undefined
  let workloadsUnavailable=false
  let fleetWorkloads:FleetWorkloadPage|undefined
  let podEvents:FleetEventPage|undefined
  let eventsUnavailable=false
  let readinessReport:MaintenanceReadinessReport|undefined
  if(cluster){
    const [nodeResult,policyResult,workloadResult,podResult,eventResult,readinessResult]=await Promise.allSettled([
      api<Page<InventoryNode>>(session,`/nodes?clusterId=${encodeURIComponent(id)}&limit=500`),
      api<PolicyCatalog>(session,`/clusters/${encodeURIComponent(id)}/maintenance-policies`),
      api<WorkloadInventorySnapshot>(session,`/clusters/${encodeURIComponent(id)}/workloads`),
      api<FleetWorkloadPage>(session,`/workloads/pods?clusterId=${encodeURIComponent(id)}&limit=1&offset=0&issueState=Active`),
      api<FleetEventPage>(session,`/workloads/events?clusterId=${encodeURIComponent(id)}&limit=10&offset=0`),
      api<MaintenanceReadinessReport>(session,`/clusters/${encodeURIComponent(id)}/maintenance-readiness`),
    ])
    if(nodeResult.status==='fulfilled')nodes=nodeResult.value.items;else nodesUnavailable=true
    if(policyResult.status==='fulfilled')policyCatalog=policyResult.value;else policyCatalogUnavailable=true
    if(workloadResult.status==='fulfilled')workloadSnapshot=workloadResult.value;else workloadsUnavailable=true
    if(podResult.status==='fulfilled')fleetWorkloads=podResult.value
    if(eventResult.status==='fulfilled')podEvents=eventResult.value;else eventsUnavailable=true
    if(readinessResult.status==='fulfilled')readinessReport=readinessResult.value
  }
  const nodeCount=nodes.filter(item=>item.present).length
  const readyCount=nodes.filter(item=>item.present&&item.fresh&&item.node.ready).length
  const notReadyCount=nodes.filter(item=>item.present&&item.fresh&&!item.node.ready).length
  const staleCount=nodes.filter(item=>item.present&&!item.fresh).length
  const absentCount=nodes.filter(item=>!item.present).length
  const workloadCoverageComplete=Boolean(fleetWorkloads&&fleetWorkloads.summary.staleClusters===0&&fleetWorkloads.summary.incompleteClusters===0)
  const drainPolicies=(policyCatalog?.items??[]).filter(item=>!item.suspended&&item.allowedActions?.includes('DrainAndVerify'))
  const supportedOperations=[...new Set((policyCatalog?.items??[]).filter(item=>!item.suspended).flatMap(item=>item.allowedActions??[]))]
  const hostPlans=(policyCatalog?.items??[]).filter(item=>item.upgrade&&!item.upgradePlanInvalid&&item.upgradePlanDigest)
  const providerPlans=(policyCatalog?.items??[]).filter(item=>item.providerUpgrade&&!item.providerPlanInvalid&&item.providerPlanDigest)
  const maintenanceState=maintenanceCatalogState({endpointUnavailable:policyCatalogUnavailable,connected:cluster?.connected??false,catalog:policyCatalog})
  const maintenanceStateLabel={unavailable:'Unavailable',disconnected:'Agent disconnected','not-reported':'Not reported',stale:'Stale',synchronized:'Synchronized'}[maintenanceState]
  const maintenanceMessage=maintenanceCatalogMessage(maintenanceState,policyCatalog,drainPolicies.length)
  const deliveryLabel=maintenanceDeliveryLabel(policyCatalog)

  return <Shell brand={publicBrand()} edition={publicEdition()} identity={{name:session.name,email:session.email,role:session.role,subject:session.sub}} organization={session.organizationID} organizationName={session.organizationName}>
    <div className="eyebrow">INVENTORY / CLUSTER DETAIL</div>
    <div className="page-title-row">
      <div>
        <h1 className="page-title">{cluster?.name??'Cluster detail'}</h1>
        {cluster&&<div className="detail-id">{cluster.provider} · {shortID(cluster.id)}</div>}
        <p className="page-subtitle">Organization-scoped cluster and agent-reported node inventory.</p>
      </div>
      <div style={{display:'flex',gap:8,flexWrap:'wrap'}}>{session.role==='administrator'&&<Link className="button" href="/settings/admin?tab=clusters"><Shield size={14}/>Manage cluster &amp; agent</Link>}<Link className="button" href="/fleet?tab=clusters"><ArrowLeft size={14}/>Back to fleet</Link></div>
    </div>
    {clusterUnavailable&&<div className="banner warning">Cluster inventory is temporarily unavailable. Check organization access and API health.</div>}
    {cluster&&<>
      <div className="metrics-grid" id="overview">
        <div className="card metric"><div className="metric-top">Agent <HelpTip label="Cluster connectivity help">The recent heartbeat, management identity validity, Kubernetes node health, and inventory freshness are separate signals.</HelpTip></div><div className="metric-value"><Status value={cluster.connected?'Connected':'Disconnected'}/></div><div className="metric-foot">Identity <Status value={cluster.agentIdentityStatus??'Unknown'}/>{cluster.agentIdentityExpiresAt?` · expires ${date(cluster.agentIdentityExpiresAt)}`:''} · Last heartbeat {date(cluster.lastHeartbeatAt)}</div></div>
        <div className="card metric"><div className="metric-top">Current nodes</div><div className="metric-value">{nodesUnavailable?'—':nodeCount}</div><div className="metric-foot">{nodesUnavailable?'Inventory unavailable':`${readyCount} ready · ${notReadyCount} not ready · ${staleCount} stale · ${absentCount} absent`}</div></div>
        <div className="card metric"><div className="metric-top">Kubernetes</div><div className="metric-value" style={{fontSize:16}}>{value(cluster.kubernetesVersion)}</div><div className="metric-foot">Last inventory {date(cluster.observedAt)}</div></div>
        <div className="card metric"><div className="metric-top">Location</div><div className="metric-value" style={{fontSize:16}}>{value(cluster.providerMetadata?.location)}</div><div className="metric-foot">Project {value(cluster.providerMetadata?.gcpProjectId)}</div></div>
        <Link className="card metric" href={`/workloads?clusterId=${encodeURIComponent(id)}&issueState=Active`}><div className="metric-top">Active pod issues</div><div className="metric-value">{workloadCoverageComplete?fleetWorkloads!.summary.criticalIssues+fleetWorkloads!.summary.warningIssues:'Unknown'}</div><div className="metric-foot">{fleetWorkloads?`${fleetWorkloads.summary.criticalIssues} critical · ${fleetWorkloads.summary.warningIssues} warning · ${fleetWorkloads.summary.unknownPods} unknown${workloadCoverageComplete?'':' · coverage incomplete'}`: 'Workload observations unavailable'}</div></Link>
      </div>
      {cluster.agentIdentityStatus==='Expired'&&<div className="banner warning" role="alert">The Agent management identity expired {date(cluster.agentIdentityExpiresAt)}. This is different from an unreachable cluster or unhealthy Kubernetes node. Restore Hub and relay connectivity, then use the authorized two-person registration recovery workflow to replace the Agent identity and advance fencing. Do not issue a new enrollment token or recreate the cluster registration.</div>}
      {!cluster.connected&&cluster.agentIdentityStatus==='Valid'&&<div className="banner warning" role="status">The Agent identity remains valid, but a fresh heartbeat is unavailable. Check the relay path, Agent readiness, and inventory freshness separately.</div>}
      <nav className="tabs" aria-label="Cluster detail sections">{[['overview','Overview'],['nodes','Nodes'],['workloads','Workloads'],['events','Events'],['maintenance','Maintenance'],['configuration','Configuration']].map(([anchor,label])=><a key={anchor} className="tab" href={`#${anchor}`}>{label}</a>)}</nav>
      <section id="maintenance" className="card" style={{marginBottom:16}}>
        <div className="card-head"><div><h2 className="card-title">Maintenance readiness</h2><div className="card-description">Read-only policy discovery and agent-reported execution configuration</div></div><span className={`status ${maintenanceState==='synchronized'?'green':'amber'}`}>{maintenanceStateLabel}</span></div>
        <div className="card-body"><div className="detail-stats">
          <div><div className="detail-stat-label">Agent</div><div className="detail-stat-value">{cluster.connected?'Connected':'Disconnected'}</div><div className="secondary-cell">Heartbeat {date(cluster.lastHeartbeatAt)}</div></div>
          <div><div className="detail-stat-label">Inventory</div><div className="detail-stat-value">{cluster.observedAt?date(cluster.observedAt):'Not reported'}</div><div className="secondary-cell">{staleCount?`${staleCount} stale node reports`:nodesUnavailable?'Inventory unavailable':'Current node reports'}</div></div>
          <div><div className="detail-stat-label">Maintenance delivery</div><div className="detail-stat-value">{deliveryLabel}</div><div className="secondary-cell">A disabled agent still reports read-only inventory and policy data.</div></div>
          <div><div className="detail-stat-label">Drain readiness</div><div className="detail-stat-value">{maintenanceState!=='synchronized'?'Unknown':deliveryLabel==='Disabled'?'Disabled':drainPolicies.length?'Policy allows drain':'No eligible policy'}</div><div className="secondary-cell">{maintenanceState==='synchronized'?`${drainPolicies.length} current eligible policy${drainPolicies.length===1?'':'ies'}`:'Requires a synchronized policy catalog'}</div></div>
          <div><div className="detail-stat-label">Executor capabilities</div><div className="detail-stat-value">{policyCatalog?.operatorCapabilities?`${policyCatalog.operatorCapabilities.nodeMaintenance?'Node maintenance advertised':'Node maintenance not advertised'}`:'Not reported'}</div><div className="secondary-cell">Host upgrades {policyCatalog?.operatorCapabilities?.hostUpgrades?'advertised':'not advertised'} · GKE upgrades {policyCatalog?.operatorCapabilities?.gkeNodePoolUpgrade?'advertised':'not advertised'}</div></div>
        </div>
        {maintenanceMessage&&<div className="banner warning" role="status">{maintenanceMessage} No policy identity can be entered manually.</div>}
        {maintenanceState==='synchronized'&&deliveryLabel==='Disabled'&&<div className="banner warning" role="status">Maintenance command delivery is intentionally disabled by this agent’s configuration. Policy discovery remains read-only; enabling execution requires an explicit deployment configuration change.</div>}
        {readinessReport&&<div style={{marginTop:16}}>
          <div style={{display:'flex',justifyContent:'space-between',alignItems:'center',gap:8,flexWrap:'wrap',marginBottom:8}}>
            <div><h3 className="card-title">Operation-specific maintenance readiness (advisory)</h3><div className="secondary-cell">{readinessReport.notice}</div></div>
            <Status value={readinessReport.overallStatus}/>
          </div>
          <div className="table-wrap"><table>
            <thead><tr><th>Operation</th><th>Technical readiness</th><th>Execution status</th><th>Support</th><th>Execution config</th><th>Authorization</th><th>Approval</th><th>Eligible</th><th>Conditional</th><th>Blocked</th><th>Unknown</th><th>Unsupported</th></tr></thead>
            <tbody>{readinessReport.operations.map(op=><tr key={op.operation}>
              <td className="primary-cell">{op.operation}</td>
              <td><Status value={op.technicalReadiness}/></td>
              <td><Status value={op.status}/></td>
              <td>{op.executionSupport}</td>
              <td>{op.executionConfiguration}</td>
              <td>{op.executionAuthorization}</td>
              <td>{op.approvalRequirement}</td>
              <td>{op.eligibleNodes}</td>
              <td>{op.conditionalNodes}</td>
              <td>{op.blockedNodes}</td>
              <td>{op.unknownNodes}</td>
              <td>{op.unsupportedNodes}</td>
            </tr>)}</tbody>
          </table></div>
          {topActionableBlockers(readinessReport).length>0&&<div style={{marginTop:12}}><h4 className="card-title">Actionable blockers and conditions</h4>{topActionableBlockers(readinessReport).map((f,idx)=><div className="event" key={`${f.reasonCode}-${idx}`}><span className="event-marker"/><div><div className="event-title"><Status value={f.impact}/> <span className="monospace">{f.reasonCode}</span> · {f.category}</div><div className="event-meta">{f.explanation}</div><div className="secondary-cell">Remediation: {f.remediation} · Source: {f.evidenceSource} ({f.evidenceFreshness}){f.humanInterventionRequired?' · Human action required':''}</div></div></div>)}</div>}
          {activeApplicationSignals(readinessReport).length>0&&<div style={{marginTop:12}}><h4 className="card-title">Application-aware signals (read-only)</h4><div className="detail-stats">{activeApplicationSignals(readinessReport).map(sig=><div key={sig.adapter}><div className="detail-stat-label">{sig.adapter}</div><div className="detail-stat-value"><Status value={sig.health==='NotApplicable'?sig.state:sig.health}/></div><div className="secondary-cell">{sig.summary}</div></div>)}</div></div>}
        </div>}
        <div className="grid-two" style={{marginTop:12}}><div><h3 className="card-title">Discovered policies (read-only local authority)</h3>{policyCatalog?.items.map(item=><div className="event" key={item.policy.uid}><span className="event-marker"/><div><div className="event-title">{item.policy.name}{item.suspended?' · suspended':''} <span className="monospace">UID {shortID(item.policy.uid)} · gen {item.policy.generation}</span></div><div className="event-meta">Actions: {item.allowedActions?.length?item.allowedActions.join(', '):'None (deny all)'}{item.upgrade?` · ${item.upgrade.osFamily} host plan (${shortID(item.upgradePlanDigest??'')})`:''}{item.providerUpgrade?` · provider upgrade plan (${shortID(item.providerPlanDigest??'')})`:''}</div><div className="secondary-cell monospace">nodeSelector: {formatLabelSelector(item.nodeSelector)}</div><div className="secondary-cell monospace">protectedNodeSelector: {item.protectedNodeSelector?formatLabelSelector(item.protectedNodeSelector):'None configured'}</div></div></div>)}{maintenanceState==='synchronized'&&policyCatalog?.items.length===0&&<div className="empty">No MaintenancePolicy resources are configured.</div>}{maintenanceState!=='synchronized'&&policyCatalog?.items.length===0&&<div className="empty">No current policy observation is available.</div>}{maintenanceState==='stale'&&policyCatalog?.items.length!==0&&<div className="form-note">Policies shown below are last-known data, not current authorization.</div>}<div className="form-note" style={{marginTop:8}}>MaintenancePolicy resources are cluster-local authorization ceilings and cannot be mutated directly from the hub. Safe hub-driven policy mutation requires an explicit opt-in, independently approved, signed PolicyChangeProposal validated by kordex-operator.</div></div><div><h3 className="card-title">Supported operations and plans</h3><div className="form-note">Operations: {supportedOperations.length?supportedOperations.join(', '):'None reported'}</div><div className="form-note" style={{marginTop:8}}>Signed host plans: {hostPlans.length} · provider plans: {providerPlans.length}</div>{(hostPlans.length>0||providerPlans.length>0)&&<div className="form-note">Upgrade capability is revalidated by the agent and local operator at execution time.</div>}<div style={{display:'flex',gap:8,flexWrap:'wrap',marginTop:12}}><Link className="button primary" href={`/campaigns/new?clusterId=${encodeURIComponent(id)}`}>Plan maintenance</Link>{session.role==='administrator'&&<Link className="button" href="/settings/admin?tab=policies">Policy &amp; exclusion audit</Link>}</div></div></div></div>
      </section>
      <section id="workloads" className="card workload-section"><div className="card-head"><div><h2 className="card-title">Workload health <HelpTip label="Workload health help">Counts reflect the selected cluster’s bounded pod observations. Unknown includes stale, disconnected, incomplete, or unrecognized reports and is not counted as healthy.</HelpTip></h2><div className="card-description">Current pod observations and last reported disruption and storage evidence.</div></div><Link className="button" href={`/workloads?clusterId=${encodeURIComponent(id)}`}>Open cluster workloads</Link></div><div className="card-body">{!fleetWorkloads?<div className="empty"><strong>Workload observations unavailable</strong>The authorized fleet query failed; no workload count is assumed.</div>:<div className="detail-stats">{[['Observed pods',fleetWorkloads.summary.observedPods],['Healthy',fleetWorkloads.summary.healthyPods],['Unhealthy',fleetWorkloads.summary.unhealthyPods],['Pending',fleetWorkloads.summary.pendingPods],['Unknown',fleetWorkloads.summary.unknownPods]].map(([label,count])=><div key={label}><div className="detail-stat-label">{label}</div><div className="detail-stat-value">{count}</div></div>)}</div>}{((fleetWorkloads?.summary.staleClusters??0)>0||(fleetWorkloads?.summary.incompleteClusters??0)>0)&&<div className="banner warning">Workload observations are stale or incomplete. These counts do not confirm current cluster health.</div>}</div></section>
      <ClusterWorkloadSafetyPanel clusterId={id} snapshot={workloadSnapshot} capabilities={cluster.capabilities} unavailable={workloadsUnavailable}/>
      <section id="configuration" className="card" style={{marginBottom:16}}>
        <div className="card-head"><div><h2 className="card-title">Cluster metadata</h2><div className="card-description">Registration and latest successful inventory</div></div></div>
        <div className="table-wrap"><table><tbody>
          <tr><th scope="row">Provider</th><td>{cluster.provider}</td><th scope="row">Kubernetes version</th><td>{value(cluster.kubernetesVersion)}</td></tr>
          <tr><th scope="row">GCP project</th><td>{value(cluster.providerMetadata?.gcpProjectId)}</td><th scope="row">Location</th><td>{value(cluster.providerMetadata?.location)}</td></tr>
          <tr><th scope="row">Cluster UID</th><td>{value(cluster.clusterUid)}</td><th scope="row">Registered</th><td>{date(cluster.createdAt)}</td></tr>
          <tr><th scope="row">Last inventory</th><td>{date(cluster.observedAt)}</td><th scope="row">Last agent heartbeat</th><td>{date(cluster.lastHeartbeatAt)}</td></tr>
        </tbody></table></div>
      </section>
      <section className="card" id="nodes">
        <div className="card-head"><div><h2 className="card-title">Node inventory</h2><div className="card-description">Actual node records reported by the cluster agent</div></div><span className="secondary-cell">{nodesUnavailable?'Inventory unavailable':`${nodeCount} current · ${absentCount} absent retained`}</span></div>
        {nodesUnavailable&&<div className="banner warning">Node inventory is temporarily unavailable. Check API health and organization membership.</div>}
        {!nodesUnavailable&&<div className="table-wrap"><table>
          <thead><tr><th>Node</th><th>Operating system</th><th>Kernel</th><th>Architecture</th><th>Container runtime</th><th>Provider ID / IP</th><th>Node pool</th><th>Ready</th><th>Scheduling</th><th>Last report</th></tr></thead>
          <tbody>{nodes.map(item=>{const node=item.node;const health=!item.present?'Absent':!item.fresh?'Stale':node.ready?'Healthy':'Unhealthy';const pool=node.lifecycle?.kubernetes.nodePool||node.labels?.['cloud.google.com/gke-nodepool'];return <tr key={node.uid}>
            <td className="primary-cell"><Link className="table-link" href={`/fleet/nodes/${encodeURIComponent(node.uid)}?clusterId=${encodeURIComponent(id)}`}>{node.name}</Link><div className="secondary-cell">{shortID(node.uid)}</div></td>
            <td>{value(node.osImage)}<div className="secondary-cell">{node.osId||'unknown'} {node.osVersion||''}</div></td>
            <td>{value(node.kernelVersion)}<div className="secondary-cell">Kubernetes {value(node.lifecycle?.kubernetes.version||cluster.kubernetesVersion)}</div></td>
            <td>{value(node.architecture)}</td>
            <td>{value(node.containerRuntime)}</td>
            <td>{value(node.providerId)}<div className="secondary-cell">{value(node.internalIp)}</div></td>
            <td>{pool||'Not reported'}</td>
            <td><Status value={health}/></td>
            <td>{node.unschedulable?'Unschedulable':'Schedulable'}</td>
            <td>{date(item.observedAt)}</td>
          </tr>})}</tbody>
        </table>{nodes.length===0&&<div className="empty"><strong>No node inventory</strong>Nodes appear here after the agent reports a successful cluster inventory.</div>}</div>}
      </section>
      <section className="card workload-section" id="events"><div className="card-head"><div><h2 className="card-title">Recent Kubernetes events</h2><div className="card-description">Best-effort cluster event observations; not a durable audit record.</div></div><Link className="table-link" href={`/workloads?clusterId=${encodeURIComponent(id)}#workload-events-title`}>View all events</Link></div>{eventsUnavailable?<div className="empty"><strong>Events unavailable</strong>The event query failed or the agent is not reporting event observations.</div>:podEvents?.items.length?<div className="table-wrap"><table><thead><tr><th>Time</th><th>Type</th><th>Reason</th><th>Resource</th><th>Namespace</th><th>Message</th></tr></thead><tbody>{podEvents.items.map(event=><tr key={event.eventUid}><td>{date(event.lastObservedAt??event.lastReportedAt)}</td><td><Status value={event.type==='Warning'?'Warning':'Info'}/></td><td>{event.reason||'—'}</td><td>{event.resourceKind?`${event.resourceKind}/`:''}{event.resourceName||event.name}</td><td>{event.namespace||'Cluster scope'}</td><td className="event-message">{event.message||'No message reported'}</td></tr>)}</tbody></table></div>:<div className="empty"><strong>No events observed</strong>Event absence does not prove that no event occurred.</div>}</section>
    </>}
  </Shell>
}
