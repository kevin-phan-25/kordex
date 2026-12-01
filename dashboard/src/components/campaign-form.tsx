'use client'
import {FormEvent, useEffect, useState} from 'react'
import {useRouter} from 'next/navigation'
import {ArrowLeft, ArrowRight, LoaderCircle, ShieldCheck, Workflow} from 'lucide-react'
import type {CampaignPreview,Cluster,Fleet,InventoryNode,PolicyCatalog,PolicyCatalogEntry,Site} from '../lib/types'
import {concurrencyLimitFields,draftFromLimits,validateConcurrencyLimitDraft,type ConcurrencyLimitDraft,type ConcurrencyLimits} from '../lib/concurrency-policy'
import {exactWorkerSelector,isSelectableWorker,previewMatchesSelectedNodes} from '../lib/campaign-target'

type PolicyInput={name:string;uid:string;generation:string}
const MAX_CAMPAIGN_CLUSTERS=500
const DEFAULT_CAMPAIGN_LIMITS:ConcurrencyLimits={organization:1,fleet:1,site:1,zone:1,cluster:1,node:1,maxUnavailablePerSite:1}
const newID=()=>crypto.randomUUID()
const localDateTime=(minutesFromNow:number)=>{const value=new Date(Date.now()+minutesFromNow*60_000),pad=(n:number)=>String(n).padStart(2,'0');return `${value.getFullYear()}-${pad(value.getMonth()+1)}-${pad(value.getDate())}T${pad(value.getHours())}:${pad(value.getMinutes())}`}
const durationLabel=(nanoseconds:number)=>`${Math.ceil(nanoseconds/60_000_000_000)} min`
const policyAllows=(item:PolicyCatalogEntry,action:string)=>!item.allowedActions||item.allowedActions.includes(action)
const hostUpgrade=(item:PolicyCatalogEntry)=>item.upgrade?.executionBackend==='ansible-ee'&&((item.upgrade.osFamily==='debian'&&item.upgrade.playbookCatalogId==='kordex.os-upgrade.debian.v2')||(item.upgrade.osFamily==='rhel'&&item.upgrade.playbookCatalogId==='kordex.os-upgrade.rhel.v1'))&&!item.upgradePlanInvalid&&Boolean(item.upgradePlanDigest)
const fleetExecutor=(item:PolicyCatalogEntry,catalog:PolicyCatalog|undefined):'UpgradePackages'|'UpgradeNodePool'|''=>{
  const caps=catalog?.operatorCapabilities
  const host=hostUpgrade(item)&&caps?.hostUpgrades
  const gke=item.providerUpgrade?.provider==='gke'&&!item.providerPlanInvalid&&Boolean(item.providerPlanDigest)&&caps?.gkeNodePoolUpgrade
  return host?'UpgradePackages':gke?'UpgradeNodePool':''
}
const policiesForAction=(catalog:PolicyCatalog|undefined,action:string):PolicyCatalogEntry[]=>{
  if(!catalog?.fresh)return []
  return catalog.items.filter(item=>!item.suspended&&policyAllows(item,action)&&(
    action==='UpgradePackages'?hostUpgrade(item):
    action==='UpgradeNodePool'?(item.providerUpgrade?.provider==='gke'&&!item.providerPlanInvalid&&Boolean(item.providerPlanDigest)):
    action==='UpgradeFleet'?Boolean(fleetExecutor(item,catalog)):true
  ))
}
function zonedInstant(value:string,zone:string):string {
  const match=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(value)
  if(!match)throw new Error('Choose a valid maintenance window.')
  const wanted=match.slice(1).map(Number),target=Date.UTC(wanted[0],wanted[1]-1,wanted[2],wanted[3],wanted[4])
  const formatter=new Intl.DateTimeFormat('en-CA',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'})
  let candidate=target
  for(let i=0;i<4;i++) {
    const parts=formatter.formatToParts(new Date(candidate)),get=(key:string)=>Number(parts.find(part=>part.type===key)?.value)
    const shown=[get('year'),get('month'),get('day'),get('hour'),get('minute')]
    const represented=Date.UTC(shown[0],shown[1]-1,shown[2],shown[3],shown[4])
    const delta=target-represented
    if(delta===0)return new Date(candidate).toISOString()
    candidate+=delta
  }
  throw new Error('The selected local time does not exist in this time zone. Choose another time.')
}

type ClusterPolicyProps={cluster:Cluster;catalog:PolicyCatalog|undefined;action:string;value:PolicyInput|undefined;onChoose:(entry:PolicyCatalogEntry)=>void;onRefresh:()=>void}
function UpgradePlanDetails({entry}:{entry:PolicyCatalogEntry}) {
  const plan=entry.upgrade
  if(!plan)return null
  return <details style={{marginTop:6}}><summary>Review package and reboot requirements</summary><div style={{marginTop:6,overflowWrap:'anywhere'}}><div>Packages</div><ul style={{margin:'4px 0 8px',paddingLeft:18}}>{plan.packages.map(pkg=><li key={pkg.name}>{pkg.name}={pkg.version}</li>)}</ul>{plan.expectedKernelVersion&&<div>Required running kernel after reboot: {plan.expectedKernelVersion}</div>}<div>Execution environment: {plan.executionEnvironment}</div><div>Channel: {plan.channel}</div><div>Timeouts: execution {durationLabel(plan.executionTimeout)}, reboot {durationLabel(plan.rebootTimeout)}, verification {durationLabel(plan.verificationTimeout)}</div></div></details>
}
function ProviderUpgradePlanDetails({entry}:{entry:PolicyCatalogEntry}) {
  const plan=entry.providerUpgrade
  if(!plan)return null
  return <details style={{marginTop:6}}><summary>Review GKE node-pool upgrade</summary><div style={{marginTop:6,overflowWrap:'anywhere'}}><div>Resource: {plan.resource}</div><div>Kubernetes version: {plan.targetVersion}</div><div>Upgrade strategy: SURGE · max surge {plan.maxSurge} per zone · max unavailable {plan.maxUnavailable}</div><div>Maximum observation time: {durationLabel(plan.timeout)}</div></div></details>
}
function ClusterPolicy({cluster,catalog,action,value,onChoose,onRefresh}:ClusterPolicyProps) {
  const available=policiesForAction(catalog,action)
  const chosen=available.find(item=>item.policy.name===value?.name&&item.policy.uid===value?.uid&&item.policy.generation===Number(value?.generation))
  return <fieldset style={{border:'1px solid #e5eaf0',borderRadius:7,padding:12,margin:'0 0 8px'}}>
    <legend style={{fontSize:12,fontWeight:650,padding:'0 5px'}}>{cluster.name}</legend>
    {available.length>0?<>
      <select className="form-select" aria-label={`${cluster.name} maintenance policy`} required value={chosen?.policy.uid??''} onChange={event=>{const entry=available.find(item=>item.policy.uid===event.target.value);if(entry)onChoose(entry)}}>
        <option value="">Select a discovered policy</option>
        {available.map(item=><option key={item.policy.uid} value={item.policy.uid}>{item.policy.name}{item.upgrade?` · ${item.upgrade.osFamily} host upgrade plan`:''}{item.providerUpgrade?' · GKE node-pool plan':''}</option>)}
      </select>
      {chosen&&<div className="form-note" style={{marginTop:6}}>Reported by the connected cluster agent.{chosen.allowedActions&&<div>Supported operations: {chosen.allowedActions.join(', ')||'none reported'}</div>}{chosen.upgrade&&<><div>{chosen.upgrade.osFamily} / {chosen.upgrade.id} · reboot {chosen.upgrade.reboot} · attempts {chosen.upgrade.maxAttempts}</div><UpgradePlanDetails entry={chosen}/></>}{chosen.providerUpgrade&&<ProviderUpgradePlanDetails entry={chosen}/>}</div>}
      {(action==='UpgradePackages'||action==='UpgradeNodePool'||action==='UpgradeFleet')&&<div className="form-note" role="status">{!catalog?.operatorCapabilities?'Local operator capability has not been reported recently; campaign preview will block until the operator publishes a fresh status.':action==='UpgradePackages'&&!catalog.operatorCapabilities.hostUpgrades?'The local Ansible EE host-upgrade executor is disabled. Enable and verify it on this cluster before starting an upgrade campaign.':action==='UpgradeNodePool'&&!catalog.operatorCapabilities.gkeNodePoolUpgrade?'The local GKE node-pool adapter is disabled. Enable it with Workload Identity before starting an upgrade campaign.':action==='UpgradeFleet'?'The fleet campaign selects the provider-neutral host executor when its signed plan and gate are available, then falls back to an enabled provider adapter.':'Local operator reports this executor enabled. The operator still validates configuration and safety when the operation arrives.'}</div>}
    </>:<div className="banner warning" role="status">{catalog?.fresh?`No discovered maintenance policy currently allows ${action==='ValidateOnly'?'validation':action==='DrainAndVerify'?'drain and verify':action} on this cluster.`:'The policy catalog is stale or unavailable. Refresh agent reports, then reload this catalog. Policy identity cannot be entered manually.'}<div style={{marginTop:8}}><button className="button" type="button" onClick={onRefresh}>Refresh policy catalog</button></div></div>}
  </fieldset>
}

function CampaignPreviewPanel({preview,clusters,action}:{preview:CampaignPreview;clusters:Cluster[];action:string}) {
  const stageNames=['Canary','Small batch','Expanded','Remaining']
  const blockerHelp=(reason:string)=>reason==='LocalOperatorRBACIncomplete'||reason==='LocalOperatorRBACIncompleteAtAdmission'?'The operator denied a required node, eviction, PDB, NodeMaintenance status, or durable reservation permission review. Install the current operator-default RBAC profile and wait for a fresh capability report.':reason==='OperatorCapabilitiesStale'?'The operator capability report is missing or expired. Restore agent/operator reporting and refresh the preview.':''
  return <section className="card" style={{marginTop:14}}><div className="card-head"><div><h3 className="card-title">Step 5 · Safety preflight</h3><div className="card-description">Backend-resolved targets and reported policy checks; local workload safety is repeated by the operator at execution.</div></div><span className={`status ${preview.startAllowed?'green':'amber'}`}>{preview.targets.length} eligible · {preview.blockedCount} blocked</span></div><div className="card-body"><div className="detail-stats">{stageNames.map((name,index)=><div key={name}><div className="detail-stat-label">{name}</div><div className="detail-stat-value">{preview.stageCounts[index]??0}</div></div>)}</div><div className="detail-id" style={{marginTop:12}}>Campaign start: {preview.startAllowed?'preflight clear':'blocked until findings are resolved'} · observed {new Date(preview.observedAt).toLocaleString()}</div><div className="table-wrap" style={{maxHeight:360,overflow:'auto',marginTop:12}}><table><thead><tr><th>Node</th><th>Cluster</th><th>Assessment</th><th>Action</th><th>Stage</th></tr></thead><tbody>{preview.nodes.map((finding,index)=><tr key={`${finding.clusterId}/${finding.node?.uid??'none'}/${index}`}><td className="primary-cell">{finding.node?.name??'No node inventory'}</td><td>{finding.clusterName||clusters.find(cluster=>cluster.id===finding.clusterId)?.name||'Cluster unavailable'}</td><td><span className={`status ${finding.blocking?'red':finding.selected?'green':'gray'}`}>{finding.blocking?'Blocked':finding.selected?'Eligible':'Excluded'}</span><div className="secondary-cell"><strong>{finding.reason}</strong>{blockerHelp(finding.reason)&&<> · {blockerHelp(finding.reason)}</>}</div></td><td>{finding.action==='UpgradePackages'?'Ansible EE host':finding.action==='UpgradeNodePool'?'GKE node pool':finding.selected&&action==='UpgradeFleet'&&!finding.blocking?'No action resolved':'—'}</td><td>{finding.stage===undefined?'—':stageNames[finding.stage]??`Stage ${finding.stage+1}`}</td></tr>)}</tbody></table>{preview.nodes.length===0&&<div className="empty"><strong>No clusters matched</strong>Adjust the selected clusters or scope.</div>}</div><div className={`banner ${preview.startAllowed?'warning':'error'}`} style={{marginTop:12}}>{preview.startAllowed?'Stored inventory preflight is clear.':'Campaign start is blocked by the findings above; resolve them and refresh the preview.'} This preview does not run live workload, PDB, storage, quorum, capacity, or node safety checks. Each local operator repeats those checks.</div></div></section>
}

export function CampaignForm({clusters,sites,fleets,initialTarget}:{clusters:Cluster[];sites:Site[];fleets:Fleet[];initialTarget?:{clusterId:string;selector:string;nodeName:string;nodeUid:string}}) {
  const router=useRouter()
  const [busy,setBusy]=useState(false),[error,setError]=useState(''),[step,setStep]=useState(1)
  const [selectionError,setSelectionError]=useState('')
  const [name,setName]=useState(initialTarget?`Maintenance · ${initialTarget.nodeName}`:''),[action,setAction]=useState(initialTarget?'DrainAndVerify':'ValidateOnly'),[selected,setSelected]=useState<string[]>(initialTarget?[initialTarget.clusterId]:[])
  const [policies,setPolicies]=useState<Record<string,PolicyInput>>({}),[approval,setApproval]=useState('AllStages')
  const [campaignLimitDraft,setCampaignLimitDraft]=useState<ConcurrencyLimitDraft>(()=>draftFromLimits(DEFAULT_CAMPAIGN_LIMITS))
  const [canaryTopologyKey,setCanaryTopologyKey]=useState('')
  const [catalogs,setCatalogs]=useState<Record<string,PolicyCatalog>>({})
  const [catalogRefresh,setCatalogRefresh]=useState(0)
  const [inventory,setInventory]=useState<Record<string,InventoryNode[]>>({})
  const [inventoryRefresh,setInventoryRefresh]=useState(0)
  const [selectedNodeKeys,setSelectedNodeKeys]=useState<string[]>(()=>initialTarget?[`${initialTarget.clusterId}/${initialTarget.nodeUid}`]:[])
  const [advancedSelector,setAdvancedSelector]=useState(false)
  const [manualSelector,setManualSelector]=useState('')
  const [preview,setPreview]=useState<CampaignPreview>()
  const [zone,setZone]=useState(Intl.DateTimeFormat().resolvedOptions().timeZone||'UTC'),[start,setStart]=useState(()=>localDateTime(30)),[end,setEnd]=useState(()=>localDateTime(90))
  const selectedInventory=Object.values(inventory).flat().filter(item=>selected.includes(item.clusterId)&&selectedNodeKeys.includes(`${item.clusterId}/${item.node.uid}`))
  const selector=advancedSelector?manualSelector:exactWorkerSelector(selectedInventory)??''
  const inventoryLoading=selected.some(id=>inventory[id]===undefined)
  const toggle=(id:string)=>{const remove=selected.includes(id),next=remove?selected.filter(x=>x!==id):[...selected,id];if(next.length>MAX_CAMPAIGN_CLUSTERS){setSelectionError(`Campaigns support at most ${MAX_CAMPAIGN_CLUSTERS} clusters. Narrow the site or fleet selection.`);return}setSelectionError('');setSelected(next);if(remove)setSelectedNodeKeys(keys=>keys.filter(key=>!key.startsWith(`${id}/`)))}
  const toggleGroup=(ids:string[])=>{const allSelected=ids.length>0&&ids.every(id=>selected.includes(id));const next=allSelected?selected.filter(id=>!ids.includes(id)):[...new Set([...selected,...ids])];if(next.length>MAX_CAMPAIGN_CLUSTERS){setSelectionError(`This group would exceed the ${MAX_CAMPAIGN_CLUSTERS}-cluster campaign limit. Select a smaller scope.`);return}setSelectionError('');setSelected(next);if(allSelected)setSelectedNodeKeys(keys=>keys.filter(key=>!ids.some(id=>key.startsWith(`${id}/`))))}
  const toggleNode=(item:InventoryNode)=>{if(!isSelectableWorker(item))return;const key=`${item.clusterId}/${item.node.uid}`;setSelectedNodeKeys(current=>current.includes(key)?current.filter(value=>value!==key):[...current,key])}
  const eligibleWorkers=Object.values(inventory).flat().filter(item=>selected.includes(item.clusterId)&&isSelectableWorker(item))
  const allEligibleSelected=eligibleWorkers.length>0&&eligibleWorkers.every(item=>selectedNodeKeys.includes(`${item.clusterId}/${item.node.uid}`))
  const toggleAllEligible=()=>setSelectedNodeKeys(current=>allEligibleSelected?current.filter(key=>!eligibleWorkers.some(item=>key===`${item.clusterId}/${item.node.uid}`)):[...new Set([...current,...eligibleWorkers.map(item=>`${item.clusterId}/${item.node.uid}`)])])
  useEffect(()=>{let active=true;Promise.all(selected.map(async id=>{try{const response=await fetch(`/api/kordex/clusters/${id}/maintenance-policies`,{cache:'no-store'});if(!response.ok)throw new Error('catalog_unavailable');return [id,await response.json() as PolicyCatalog] as const}catch{return [id,{observedAt:null,fresh:false,items:[]}] as const}})).then(entries=>{if(active)setCatalogs(Object.fromEntries(entries))});return()=>{active=false}},[selected,catalogRefresh])
  useEffect(()=>{let active=true;Promise.all(selected.map(async id=>{try{const response=await fetch(`/api/kordex/nodes?clusterId=${encodeURIComponent(id)}&limit=500&offset=0`,{cache:'no-store'});if(!response.ok)throw new Error('inventory_unavailable');const result=await response.json() as {items?:InventoryNode[]};return [id,Array.isArray(result.items)?result.items:[]] as const}catch{return [id,[]] as const}})).then(entries=>{if(active)setInventory(current=>({...current,...Object.fromEntries(entries)}))});return()=>{active=false}},[selected,inventoryRefresh])
  const chooseCatalogPolicy=(clusterID:string,entry:PolicyCatalogEntry)=>setPolicies(current=>({...current,[clusterID]:{name:entry.policy.name,uid:entry.policy.uid,generation:String(entry.policy.generation)}}))
  const chosenPolicy=(clusterID:string,catalog:PolicyCatalog|undefined)=>{const available=policiesForAction(catalog,action),chosen=available.find(item=>item.policy.uid===policies[clusterID]?.uid&&item.policy.generation===Number(policies[clusterID]?.generation))??(available.length===1?available[0]:undefined);return chosen?{name:chosen.policy.name,uid:chosen.policy.uid,generation:String(chosen.policy.generation)}:undefined}
  const campaignLimits=validateConcurrencyLimitDraft(campaignLimitDraft)
  const editCampaignLimit=(key:keyof ConcurrencyLimits,value:string)=>setCampaignLimitDraft(current=>({...current,[key]:value}))
  const buildCampaignSpec=(startInstant:string,endInstant:string,catalogSet:Record<string,PolicyCatalog>=catalogs)=>{
    if(!selected.length)throw new Error('Select at least one cluster.')
    if(!campaignLimits.limits)throw new Error(`Invalid campaign concurrency limit: ${campaignLimits.error??'check each value.'}`)
    if(action==='UpgradeNodePool'&&canaryTopologyKey)throw new Error('GKE node-pool operations can span multiple zones; use a node-pool canary instead of a node topology canary.')
    if(!advancedSelector&&selectedInventory.length===0)throw new Error('Select at least one eligible worker from the node table.')
    if(!selector.trim())throw new Error('Select eligible workers or enter an advanced label selector.')
    const resolved=selected.map(id=>{
      const catalog=catalogSet[id]
      if(!catalog?.fresh)throw new Error(`${clusters.find(cluster=>cluster.id===id)?.name??'A selected cluster'} has a stale or unavailable maintenance-policy catalog. Refresh agent reports and retry.`)
      const eligible=policiesForAction(catalog,action)
      const selectedPolicy=chosenPolicy(id,catalog)
      const policy=eligible.find(item=>item.policy.uid===selectedPolicy?.uid&&item.policy.generation===Number(selectedPolicy?.generation))
      if(!policy)throw new Error(`${clusters.find(cluster=>cluster.id===id)?.name??'A selected cluster'} has no selected discovered policy for ${action}. Refresh the catalog or choose another operation.`)
      if(action==='UpgradePackages'&&!hostUpgrade(policy))throw new Error('A compatible signed host upgrade plan is not available for this cluster.')
      if(action==='UpgradeNodePool'&&(!policy.providerPlanDigest||policy.providerPlanInvalid))throw new Error('A compatible signed provider upgrade plan is not available for this cluster.')
      if(action==='UpgradeFleet'&&!fleetExecutor(policy,catalog))throw new Error('No enabled executor with a signed plan is available for this cluster.')
      return {clusterId:id,entry:policy}
    })
    const bindings=selected.map(clusterId=>{
      const entry=resolved.find(item=>item.clusterId===clusterId)?.entry
      if(!entry)throw new Error('A selected policy changed while the campaign was being prepared. Refresh the policy catalog.')
      const policy={name:entry.policy.name,uid:entry.policy.uid,generation:entry.policy.generation}
      if(action==='UpgradeFleet')return {clusterId,policy}
      if(action!=='UpgradePackages'&&action!=='UpgradeNodePool')return {clusterId,policy}
      const selectedAction=action
      const planDigest=selectedAction==='UpgradeNodePool'?entry?.providerPlanDigest:entry?.upgradePlanDigest
      if(!planDigest)throw new Error('Fresh upgrade plan digest is missing; refresh the cluster policy catalog.')
      return {clusterId,policy,planDigest}
    })
    return {name,action,selection:{clusterIds:selected,fleetIds:[],siteIds:[],nodeSelector:selector,canaries:[],...(canaryTopologyKey?{canaryTopologyKey}:{})},policies:bindings,windows:[{start:startInstant,end:endInstant,timeZone:zone}],limits:campaignLimits.limits,approvalMode:approval}
  }
  async function review() {
    setBusy(true);setError('')
    try {
      const startInstant=zonedInstant(start,zone),endInstant=zonedInstant(end,zone)
      if(new Date(endInstant)<=new Date(startInstant))throw new Error('The maintenance window end must be after its start.')
      const response=await fetch('/api/kordex/campaigns/preview',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(buildCampaignSpec(startInstant,endInstant))})
      const data=await response.json()
      if(!response.ok)throw new Error(data.error==='stale_report'?'Target preview is blocked because inventory or a policy catalog is stale. Refresh agent reports, then preview again.':data.error==='invalid_campaign'?'Campaign validation failed. Check cluster policies, selector, and maintenance window.':data.error??'preview_failed')
      const result=data as CampaignPreview
      setPreview(result);setStep(2)
      if(!advancedSelector&&!previewMatchesSelectedNodes(result.nodes.filter(finding=>finding.selected&&finding.node).map(finding=>({clusterId:finding.clusterId,node:finding.node!})),selectedInventory))throw new Error('The backend resolved a different node set than the workers selected. No campaign was created. Refresh inventory and review the resolved targets.')
    } catch(err) {setError(err instanceof Error?err.message:'Could not preview campaign targets')} finally {setBusy(false)}
  }
  async function create(e:FormEvent) {
    e.preventDefault();setBusy(true);setError('')
    try {
      const startInstant=zonedInstant(start,zone),endInstant=zonedInstant(end,zone)
      if(new Date(endInstant)<=new Date(startInstant))throw new Error('The maintenance window end must be after its start.')
      const refreshed=await Promise.all(selected.map(async id=>{const response=await fetch(`/api/kordex/clusters/${id}/maintenance-policies`,{cache:'no-store'});if(!response.ok)throw new Error('Could not revalidate the cluster policy catalog. Refresh the agent report and retry.');return [id,await response.json() as PolicyCatalog] as const}))
      const currentCatalogs=Object.fromEntries(refreshed)
      for(const id of selected){const current=currentCatalogs[id],old=catalogs[id];if(!current?.fresh||!old?.fresh)throw new Error('A policy catalog became stale. Refresh it and rerun preflight.');const oldChoice=chosenPolicy(id,old),newChoice=chosenPolicy(id,current);const oldEntry=policiesForAction(old,action).find(item=>item.policy.uid===oldChoice?.uid&&item.policy.generation===Number(oldChoice?.generation));const newEntry=policiesForAction(current,action).find(item=>item.policy.uid===newChoice?.uid&&item.policy.generation===Number(newChoice?.generation));if(!oldEntry||!newEntry||oldEntry.policy.uid!==newEntry.policy.uid||oldEntry.policy.generation!==newEntry.policy.generation||oldEntry.upgradePlanDigest!==newEntry.upgradePlanDigest||oldEntry.providerPlanDigest!==newEntry.providerPlanDigest)throw new Error('The discovered policy or signed execution plan changed after preflight. Refresh the catalog and run preflight again.')}
      const spec=buildCampaignSpec(startInstant,endInstant,currentCatalogs)
      const preflightResponse=await fetch('/api/kordex/campaigns/preview',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(spec)})
      const currentPreview=await preflightResponse.json() as CampaignPreview
      if(!preflightResponse.ok)throw new Error('Campaign preflight could not be refreshed. No campaign was submitted.')
      setPreview(currentPreview)
      if(!advancedSelector&&!previewMatchesSelectedNodes(currentPreview.nodes.filter(finding=>finding.selected&&finding.node).map(finding=>({clusterId:finding.clusterId,node:finding.node!})),selectedInventory))throw new Error('The current inventory resolves to a different worker set. No campaign was submitted; return to worker selection and refresh inventory.')
      if(!currentPreview.startAllowed)throw new Error('Current preflight reports blockers. Review them before submitting; no campaign was created.')
      const response=await fetch('/api/kordex/campaigns',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({id:newID(),spec})})
      const data=await response.json()
      if(!response.ok)throw new Error(data.error==='invalid_campaign'?'Campaign validation failed. Check the policy references, selector, and maintenance window.':data.error??'request_failed')
      router.push(`/campaigns/${data.id}`);router.refresh()
    } catch(err) {setError(err instanceof Error?err.message:'Could not create campaign')} finally {setBusy(false)}
  }
  return <form onSubmit={create}><div className="grid-two"><section className="card"><div className="card-head"><div><h2 className="card-title">Campaign details</h2><div className="card-description">Choose the operation and targets; Kordex resolves policy identity and rechecks it before submission.</div></div><span className="status blue">{step===1?'Steps 1–4 of 6':'Step 6 of 6'}</span></div><div className="card-body">{initialTarget&&<div className="banner info" role="status" style={{marginBottom:14}}>Started from node <strong>{initialTarget.nodeName}</strong>. The cluster and current worker selection are prefilled; current inventory and campaign preview revalidate both before a draft can be created.</div>}{step===1?<>
    <div className="form-field"><label className="form-label" htmlFor="campaign-name">Campaign name</label><input id="campaign-name" className="text-input" required maxLength={128} value={name} onChange={e=>setName(e.target.value)} placeholder="Example: November worker maintenance"/></div>
    <div className="form-grid"><div className="form-field"><label className="form-label" htmlFor="campaign-action">Step 1 · Operation</label><select id="campaign-action" className="form-select" value={action} onChange={e=>{setAction(e.target.value);setPreview(undefined);if(e.target.value==='UpgradeNodePool')setCanaryTopologyKey('');if(e.target.value!=='ValidateOnly'&&approval==='None')setApproval('AllStages')}}><option value="ValidateOnly">Validate only</option><option value="DrainAndVerify">Drain and verify</option><option value="UpgradePackages">Host package upgrade</option><option value="UpgradeNodePool">GKE node-pool upgrade</option><option value="UpgradeFleet">Fleet upgrade</option></select><div className="form-note">{action==='UpgradePackages'?'Requires a fresh signed host plan and enabled host executor for each selected cluster.':action==='UpgradeNodePool'?'GKE only; uses a discovered provider plan and local adapter capability.':action==='UpgradeFleet'?'Resolves the compatible signed plan and executor separately for each cluster.':action==='ValidateOnly'?'Runs backend policy validation without a host upgrade plan.':'Drains selected workers and verifies recovery; no host upgrade plan is required.'}</div></div><div className="form-field"><label className="form-label" htmlFor="campaign-approval">Step 4 · Approval</label><select id="campaign-approval" className="form-select" value={approval} onChange={e=>setApproval(e.target.value)}><option value="AllStages">Approval at every stage</option><option value="BeforeStart">Approval before rollout</option>{action==='ValidateOnly'&&<option value="None">No approval (validation only)</option>}</select></div></div>
    <div className="form-field"><div className="card-head" style={{padding:0,marginBottom:8}}><div><div className="form-label">Step 2 · Select clusters and workers</div><div className="form-note">Only fresh, present, Ready, schedulable workers can be selected. Control-plane nodes stay protected.</div></div><button className="button" type="button" disabled={inventoryLoading||selected.length===0} onClick={()=>setInventoryRefresh(value=>value+1)}>Refresh inventory</button></div>
      <div className="form-label">Clusters</div><div style={{maxHeight:170,overflow:'auto',border:'1px solid #e5eaf0',borderRadius:7,marginBottom:10}}>{clusters.map(cluster=><label key={cluster.id} style={{display:'grid',gridTemplateColumns:'20px 1fr auto',gap:8,alignItems:'center',padding:'9px 12px',borderBottom:'1px solid #f0f2f5',cursor:'pointer'}}><input type="checkbox" checked={selected.includes(cluster.id)} onChange={()=>toggle(cluster.id)}/><span><strong>{cluster.name}</strong><span className="secondary-cell" style={{display:'block'}}>{cluster.provider} · {cluster.kubernetesVersion||'version unknown'} · inventory {cluster.observedAt?new Date(cluster.observedAt).toLocaleString():'not reported'}</span></span><span className={`status ${cluster.connected?'green':'amber'}`}>{cluster.connected?'Connected':'Stale'}</span></label>)}</div>
      <div className="form-label">Worker nodes ({selectedInventory.length} selected)</div>{inventoryLoading&&<div className="form-note" role="status">Loading current node inventory…</div>}{selected.length>0&&!inventoryLoading&&<><div style={{display:'flex',justifyContent:'space-between',alignItems:'center',marginBottom:6}}><span className="form-note">Select the exact workers. The backend preview must resolve this same node set.</span><button className="button" type="button" disabled={!eligibleWorkers.length} onClick={toggleAllEligible}>{allEligibleSelected?'Clear eligible':'Select all eligible workers'}</button></div><div className="table-wrap" style={{maxHeight:300,overflow:'auto'}}><table><thead><tr><th>Select</th><th>Node / cluster</th><th>Role</th><th>Ready / scheduling</th><th>OS / Kubernetes</th><th>Site / zone</th><th>Eligibility</th></tr></thead><tbody>{Object.values(inventory).flat().filter(item=>selected.includes(item.clusterId)).map(item=>{const eligible=isSelectableWorker(item),checked=selectedNodeKeys.includes(`${item.clusterId}/${item.node.uid}`);const reason=!item.present?'Node is absent':!item.fresh?'Inventory is stale':!item.node.ready?'Node is not Ready':item.node.unschedulable?'Node is cordoned':item.node.controlPlane?'Control-plane nodes are protected':!item.node.labels?.['kubernetes.io/hostname']?'Hostname label is missing':'Eligible worker';return <tr key={`${item.clusterId}/${item.node.uid}`}><td><input type="checkbox" aria-label={`Select ${item.node.name}`} disabled={!eligible} checked={checked} onChange={()=>toggleNode(item)}/></td><td className="primary-cell">{item.node.name}<div className="secondary-cell">{clusters.find(cluster=>cluster.id===item.clusterId)?.name??item.clusterName}</div></td><td>{item.node.controlPlane?'Control plane':item.node.lifecycle?.kubernetes.role||'Worker'}</td><td>{item.node.ready?'Ready':'NotReady'} · {item.node.unschedulable?'Cordoned':'Schedulable'}</td><td>{item.node.osImage||item.node.osId||'Not reported'}<div className="secondary-cell">Kubernetes {item.node.lifecycle?.kubernetes.version||item.node.kubeletVersion||'Not reported'}</div></td><td>{sites.find(site=>site.id===item.siteId)?.name||'Unassigned'} · {item.node.zone||'Unknown'}</td><td><span className={`status ${eligible?'green':'amber'}`}>{reason}</span></td></tr>})}</tbody></table>{eligibleWorkers.length===0&&<div className="empty"><strong>No eligible worker nodes</strong>Refresh inventory or resolve the reported readiness and scheduling blockers.</div>}</div></>}{selected.length===0&&<div className="empty">Select a cluster to load its reported workers.</div>}
      <details style={{marginTop:10}}><summary>Advanced · use a Kubernetes label selector</summary><div className="form-field" style={{marginTop:8}}><label className="form-label" htmlFor="node-selector">Manual target selector</label><input id="node-selector" className="text-input" value={manualSelector} onChange={event=>{setAdvancedSelector(true);setManualSelector(event.target.value)}} placeholder="environment=production, maintenance=approved"/><div className="form-note">The actual backend preview will list every resolved target. Review it carefully; control-plane protections and local operator safety remain authoritative.</div></div></details>
      {!advancedSelector&&selector&&<div className="banner info" style={{marginTop:8}}>Exact target selection: {selectedInventory.map(item=>item.node.name).join(', ')} · selector generated automatically.</div>}{selectionError&&<div className="banner error" role="alert">{selectionError}</div>}
    </div>
    <details style={{marginBottom:12}}><summary>Advanced · select clusters by site or fleet</summary><div className="form-field" style={{marginTop:8}}><div className="form-label">Quick select by site or fleet</div><div className="grid-two">
      <div style={{maxHeight:190,overflow:'auto',border:'1px solid #e5eaf0',borderRadius:7,padding:'4px 10px'}}><div className="secondary-cell" style={{padding:'6px 0',fontWeight:650}}>Sites</div>{sites.map(site=>{const ids=clusters.filter(cluster=>cluster.siteId===site.id).map(cluster=>cluster.id);const count=ids.filter(id=>selected.includes(id)).length;return <label key={site.id} style={{display:'grid',gridTemplateColumns:'20px 1fr auto',gap:8,alignItems:'center',padding:'7px 0',borderBottom:'1px solid #f0f2f5',cursor:ids.length?'pointer':'default'}}><input type="checkbox" disabled={!ids.length} checked={ids.length>0&&count===ids.length} onChange={()=>toggleGroup(ids)}/><span>{site.name}<span className="secondary-cell" style={{display:'block'}}>{site.region||'Region unspecified'}</span></span><span className="secondary-cell">{count}/{ids.length}</span></label>})}{sites.length===0&&<div className="form-note">No sites are registered.</div>}</div>
      <div style={{maxHeight:190,overflow:'auto',border:'1px solid #e5eaf0',borderRadius:7,padding:'4px 10px'}}><div className="secondary-cell" style={{padding:'6px 0',fontWeight:650}}>Fleets</div>{fleets.map(fleet=>{const ids=clusters.filter(cluster=>cluster.fleetId===fleet.id).map(cluster=>cluster.id);const count=ids.filter(id=>selected.includes(id)).length;return <label key={fleet.id} style={{display:'grid',gridTemplateColumns:'20px 1fr auto',gap:8,alignItems:'center',padding:'7px 0',borderBottom:'1px solid #f0f2f5',cursor:ids.length?'pointer':'default'}}><input type="checkbox" disabled={!ids.length} checked={ids.length>0&&count===ids.length} onChange={()=>toggleGroup(ids)}/><span>{fleet.name}</span><span className="secondary-cell">{count}/{ids.length}</span></label>})}{fleets.length===0&&<div className="form-note">No fleets are registered.</div>}</div>
    </div><div className="form-note">Group selection expands to explicit cluster IDs. Review the selected clusters above. A campaign can include up to {MAX_CAMPAIGN_CLUSTERS} clusters.</div>{selectionError&&<div className="banner error" role="alert">{selectionError}</div>}</div></details>
    {selected.length > 0 && <div className="form-field">
      <div className="form-label">Step 3 · Discovered policy and execution plan</div>
      <div className="form-note" style={{marginBottom: 9}}>Choose a readable policy name. The exact Kubernetes identity and any signed plan binding stay internal and are revalidated when you submit.</div>
      {clusters.filter(cluster => selected.includes(cluster.id)).map(cluster => (
        <ClusterPolicy
          key={cluster.id}
          cluster={cluster}
          catalog={catalogs[cluster.id]}
          action={action}
          value={chosenPolicy(cluster.id,catalogs[cluster.id])}
          onChoose={entry => chooseCatalogPolicy(cluster.id, entry)}
          onRefresh={()=>setCatalogRefresh(value=>value+1)}
        />
      ))}
    </div>}
    <div className="form-field"><div className="form-label">Step 4 · Schedule</div><div className="form-grid"><input aria-label="Window starts" className="text-input" type="datetime-local" required value={start} onChange={e=>setStart(e.target.value)}/><input aria-label="Window ends" className="text-input" type="datetime-local" required value={end} onChange={e=>setEnd(e.target.value)}/></div><input aria-label="IANA time zone" className="text-input" style={{marginTop:8}} required value={zone} onChange={e=>setZone(e.target.value)} placeholder="America/New_York"/><div className="form-note">A one-hour window is prefilled. You can change it; the API validates the IANA zone and UTC offsets.</div></div>
    <details style={{marginBottom:12}}><summary>Advanced · rollout strategy and concurrency</summary><div className="form-field" style={{marginTop:8}}>
      <div className="form-label">Campaign concurrency ceilings</div>
      <div className="form-note" style={{marginBottom:9}}>These limits apply within this campaign. Organization-wide limits can be lower and are enforced separately. Unknown zone inventory conservatively overlaps every zone; one operation per cluster and node remains fixed.</div>
      <div className="form-grid">
        {concurrencyLimitFields.map(field=><div className="form-field" key={field.key}>
          <label className="form-label" htmlFor={`campaign-limit-${field.key}`}>{field.label}</label>
          <input id={`campaign-limit-${field.key}`} aria-label={`Campaign ${field.label.toLowerCase()} limit`} className="text-input" type="number" inputMode="numeric" min={1} max={field.fixed?1:1000} step={1} required disabled={field.fixed} value={campaignLimitDraft[field.key]} onChange={event=>editCampaignLimit(field.key,event.target.value)}/>
          <div className="form-note">{field.campaignDescription}{field.fixed?' Fixed at 1.':' Allowed range: 1–1000.'}</div>
        </div>)}
      </div>
      {!campaignLimits.limits&&<div className="banner error" role="alert">{campaignLimits.error}</div>}
    </div>
    <div className="form-field"><label className="form-label" htmlFor="canary-topology">Automatic canary topology (optional)</label><input id="canary-topology" className="text-input" value={canaryTopologyKey} disabled={action==='UpgradeNodePool'} onChange={e=>setCanaryTopologyKey(e.target.value)} placeholder="topology.kubernetes.io/zone"/><div className="form-note">When set, Kordex selects at least one canary per site, cluster, and observed label value. Every target must report that topology label. The canary stage size is derived from the domain count. GKE node-pool operations are pool-wide and use pool-level canaries instead.</div></div></details>
    <details><summary>Review rollout stage defaults</summary><div className="form-field">{[['1','Canary','1 target · batch 1'],['2','Small batch','5 targets · batch 2'],['3','Expanded','20 targets · batch 5'],['4','Remaining','All remaining · batch 10']].map(([n,title,detail])=><div className="rollout-item" key={n}><span className="rollout-step">{n}</span><span><b className="rollout-name">{title}</b><span className="rollout-meta" style={{display:'block'}}>{detail}</span></span></div>)}</div></details>
    <div className="banner warning"><ShieldCheck size={14}/>{action==='UpgradePackages'?'Package upgrades require a fresh signed host plan and enabled local executor for every cluster.':action==='UpgradeNodePool'?'Every selected cluster must report a matching signed GKE plan and enabled local adapter.':action==='UpgradeFleet'?'Each selected cluster must have a fresh enabled executor and signed plan.':action==='ValidateOnly'?'The backend validates the discovered policy and target selector; no host upgrade plan is required.':'The backend and local operator enforce disruption budgets, cluster safety, and verified recovery.'}</div>{error&&<div className="banner error" role="alert">{error}</div>}<div style={{display:'flex',justifyContent:'space-between'}}><button className="button" type="button" disabled={step===1} onClick={()=>setStep(1)}><ArrowLeft size={13}/>Back</button><button className="button primary" type="button" disabled={busy||!name||!selected.length||!selector.trim()||!start||!end} onClick={review}>{busy?<LoaderCircle size={13}/>:null}Step 5 · Run safety preflight <ArrowRight size={13}/></button></div>
  </>:<><h3>Review your campaign</h3><p className="page-subtitle">Review every node assessment. Starting resolves targets again and freezes a fresh immutable snapshot.</p><div className="detail-stats" style={{margin:'22px 0'}}>{[['Name',name],['Action',action],['Clusters',selected.length],['Approvals',approval]].map(([a,b])=><div key={a}><div className="detail-stat-label">{a}</div><div className="detail-stat-value">{b}</div></div>)}</div><div className="form-field"><div className="form-label">Campaign concurrency limits</div><div className="table-wrap"><table><thead><tr><th>Scope</th><th>Campaign limit</th></tr></thead><tbody>{concurrencyLimitFields.map(field=><tr key={field.key}><td>{field.label}</td><td className="primary-cell">{campaignLimitDraft[field.key]}</td></tr>)}</tbody></table></div><div className="form-note">Organization-wide limits still apply. The scheduler uses the stricter value at each scope.</div></div><div className="form-field"><div className="form-label">Selected clusters and policies</div>{clusters.filter(c=>selected.includes(c.id)).map(c=>{const selected=chosenPolicy(c.id,catalogs[c.id]);const entry=policiesForAction(catalogs[c.id],action).find(item=>item.policy.uid===selected?.uid&&item.policy.generation===Number(selected?.generation));const selectedAction=action==='UpgradeFleet'&&entry?fleetExecutor(entry,catalogs[c.id]):action;const description=selectedAction==='UpgradePackages'?`Host package plan · ${entry?.upgrade?.osFamily??'OS family unavailable'}`:selectedAction==='UpgradeNodePool'?`GKE node-pool plan · ${entry?.providerUpgrade?.targetVersion??'target version unavailable'}`:action==='UpgradeFleet'?'Executor is resolved per cluster by preflight':'Discovered maintenance policy';return <div className="rollout-item" key={c.id}><span className="rollout-step">✓</span><span className="rollout-name">{c.name}</span><span className="rollout-meta">{entry?.policy.name??'Policy selection required'} · {description}</span>{entry?.upgrade&&<UpgradePlanDetails entry={entry}/>}{entry?.providerUpgrade&&<ProviderUpgradePlanDetails entry={entry}/>}</div>})}</div>{preview&&<CampaignPreviewPanel preview={preview} clusters={clusters} action={action}/>}<div className="form-field"><div className="form-label">Window</div>{new Intl.DateTimeFormat(undefined,{timeZone:zone,dateStyle:'medium',timeStyle:'short'}).format(new Date(zonedInstant(start,zone)))} – {new Intl.DateTimeFormat(undefined,{timeZone:zone,dateStyle:'medium',timeStyle:'short'}).format(new Date(zonedInstant(end,zone)))} · {zone}</div><div className="banner info">This creates a draft with exact local policy references. The campaign does not start until an authorized operator starts it and configured approval gates are satisfied. A blocked preview can be saved as a draft, but campaign start will rerun the fail-closed resolver.</div>{error&&<div className="banner error" role="alert">{error}</div>}<div style={{display:'flex',justifyContent:'space-between'}}><button className="button" type="button" onClick={()=>setStep(1)}><ArrowLeft size={13}/>Edit plan</button><button className="button primary" type="submit" disabled={busy||!preview}>{busy?<LoaderCircle size={14}/>:<Workflow size={14}/>}Create draft</button></div></>}</div></section><aside className="card"><div className="card-head"><h2 className="card-title">Safety and rollout</h2></div><div className="card-body">{[['Targets are snapshotted','Only fresh, ready worker nodes match the immutable plan.'],['Independent approvals','Approvers cannot approve plans they created or changed.'],['Local operators decide','PDB and workload recovery checks run in each cluster.'],['Uncertain work retains capacity','Disconnected agents do not release an issued operation.']].map(([title,description])=><div className="event" key={title}><span className="event-marker"/><div><div className="event-title">{title}</div><div className="event-meta">{description}</div></div></div>)}</div></aside></div></form>
}
