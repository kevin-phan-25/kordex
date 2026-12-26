import type {FleetEventObservation,FleetPodObservation,WorkloadControllerEvidence} from './types'

export type WorkloadImpact='Available'|'Degraded'|'Unavailable'|'ScaledToZero'|'Completed'|'NoControllerEvidence'|'Unknown'
export type WorkloadIssueGroup={
  id:string
  clusterId:string
  clusterName:string
  namespace:string
  kind:string
  name:string
  uid?:string
  identityComplete:boolean
  pods:FleetPodObservation[]
  controller?:WorkloadControllerEvidence
  podCount:number
  issueCodes:string[]
  severity:'Critical'|'Warning'|'Info'
  nodes:string[]
  impact:WorkloadImpact
  fresh:boolean
}

export type CorrelatedNodeEvent={nodeName:string;reason:string;type?:string;count:number;lastReportedAt:string}

export type WorkloadImpactDescription={label:string;customControllerNote?:string}

/**
 * Separates controller-level availability evidence from pod-level active issues.
 * Custom controllers (such as KubeVirt VirtualMachineInstance) have no built-in
 * Kubernetes controller evidence and must never be assumed safe to evict or migrate.
 */
export function describeWorkloadImpact(impact:WorkloadImpact,kind:string):WorkloadImpactDescription{
  switch(impact){
    case 'Available':
      return {label:'Controller available (replicas healthy)'}
    case 'Degraded':
      return {label:'Controller degraded'}
    case 'Unavailable':
      return {label:'Controller unavailable (0 available replicas)'}
    case 'ScaledToZero':
      return {label:'Scaled to zero'}
    case 'Completed':
      return {label:'Job completed'}
    case 'NoControllerEvidence':
      return {
        label:'Controller impact unknown (no built-in controller evidence)',
        customControllerNote:kind==='VirtualMachineInstance'
          ? 'KubeVirt VirtualMachineInstance is a custom VM workload, not a built-in Kubernetes controller. Pod issues are reported directly; VM eviction or live migration safety is not assumed.'
          : kind && kind!=='Pod' && kind!=='Standalone'
            ? `Custom controller (${kind}) availability is not observed directly; pod issues are reported conservatively without assuming automated eviction safety.`
            : undefined,
      }
    default:
      return {label:'Current controller impact unknown'}
  }
}

function severityRank(value:string):number{return value==='Critical'?3:value==='Warning'?2:1}

function classifyGroupImpact(group:WorkloadIssueGroup):WorkloadImpact{
  if(!group.fresh)return 'Unknown'
  if(group.controller){
    if(group.controller.replicas===0)return 'ScaledToZero'
    if(group.controller.healthy&&group.controller.availableReplicas>=group.controller.replicas)return 'Available'
    if(group.controller.availableReplicas===0)return 'Unavailable'
    return 'Degraded'
  }
  if(group.pods.every(pod=>pod.ownerWorkloadState==='Complete'))return 'Completed'
  if(group.pods.some(pod=>pod.ownerWorkloadState==='Failed'))return 'Unavailable'
  return 'NoControllerEvidence'
}

/**
 * Groups only exact Kubernetes workload identities. UID is authoritative;
 * older reports fall back to exact namespace/kind/name and are marked
 * incomplete. Records without owner identity stay pod-scoped.
 */
export function aggregateWorkloadIssues(pods:FleetPodObservation[]):WorkloadIssueGroup[]{
  const groups=new Map<string,WorkloadIssueGroup>()
  for(const pod of pods){
    const active=pod.issues.filter(issue=>issue.state==='Active')
    if(active.length===0)continue
    const kind=pod.ownerKind||'Pod'
    const name=pod.ownerName||pod.name
    const uid=pod.ownerUid
    const hasOwner=Boolean(pod.ownerKind&&pod.ownerName)
    const identityComplete=!hasOwner||Boolean(uid)
    const identity=uid?`uid:${uid}`:hasOwner?`name:${kind}:${name}`:`pod:${pod.uid}`
    const id=[pod.clusterId,pod.namespace,kind,identity].join('\u0000')
    let group=groups.get(id)
    if(!group){
      const valid=pod.connected&&pod.fresh&&pod.complete&&pod.state==='Observed'
      const controller=pod.workloadController
      group={id,clusterId:pod.clusterId,clusterName:pod.clusterName,namespace:pod.namespace,kind,name,uid,identityComplete,pods:[],controller,podCount:0,issueCodes:[],severity:'Info',nodes:[],impact:'Unknown',fresh:valid}
      groups.set(id,group)
    }
    if(!group.pods.some(existing=>existing.uid===pod.uid))group.pods.push(pod)
    group.podCount=group.pods.length
    group.identityComplete=group.identityComplete&&identityComplete
    for(const issue of active){
      if(!group.issueCodes.includes(issue.code))group.issueCodes.push(issue.code)
      if(severityRank(issue.severity)>severityRank(group.severity))group.severity=issue.severity
    }
    if(pod.nodeName&&!group.nodes.includes(pod.nodeName))group.nodes.push(pod.nodeName)
    const valid=pod.connected&&pod.fresh&&pod.complete&&pod.state==='Observed'
    group.fresh=group.fresh&&valid
  }
  return [...groups.values()].map(group=>({
    ...group,
    pods:[...group.pods].sort((a,b)=>a.namespace.localeCompare(b.namespace)||a.name.localeCompare(b.name)||a.uid.localeCompare(b.uid)),
    issueCodes:[...group.issueCodes].sort(),
    nodes:[...group.nodes].sort(),
    impact:classifyGroupImpact(group),
  })).sort((a,b)=>severityRank(b.severity)-severityRank(a.severity)||b.podCount-a.podCount||a.clusterName.localeCompare(b.clusterName)||a.namespace.localeCompare(b.namespace)||a.name.localeCompare(b.name))
}

const memoryPressureReasons=new Set(['NodeHasInsufficientMemory','NodeHasSufficientMemory','EvictionThresholdMet'])

/** Event counts are Kubernetes repeat counters; matches are correlation only. */
export function correlateMemoryPressureEvents(group:WorkloadIssueGroup,events:FleetEventObservation[]):CorrelatedNodeEvent[]{
  const nodes=new Set(group.nodes)
  const result=events.filter(event=>event.clusterId===group.clusterId&&event.fresh&&event.observationState==='Observed'&&event.observationComplete&&event.resourceKind==='Node'&&Boolean(event.resourceName&&nodes.has(event.resourceName))&&Boolean(event.reason&&memoryPressureReasons.has(event.reason)))
  return result.map(event=>({nodeName:event.resourceName!,reason:event.reason!,type:event.type,count:event.count,lastReportedAt:event.lastReportedAt}))
    .sort((a,b)=>b.lastReportedAt.localeCompare(a.lastReportedAt)||a.nodeName.localeCompare(b.nodeName)||a.reason.localeCompare(b.reason))
}
