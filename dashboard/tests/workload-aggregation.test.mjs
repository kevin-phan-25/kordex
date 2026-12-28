import test from 'node:test'
import assert from 'node:assert/strict'
import {aggregateWorkloadIssues,correlateMemoryPressureEvents,describeWorkloadImpact} from '../src/lib/workload-aggregation.ts'

function pod(overrides={}){
  return {uid:'pod-1',clusterId:'cluster-a',clusterName:'mylab',namespace:'system',name:'nfd-abc',ownerKind:'Deployment',ownerName:'nfd',ownerUid:'deployment-uid',ownerChain:[],phase:'Failed',reason:'Evicted',nodeName:'main-cp1',ready:false,issues:[{code:'Failed',severity:'Critical',state:'Active'}],connected:true,fresh:true,complete:true,state:'Observed',observedAt:'2026-12-14T01:00:00Z',workloadController:{kind:'Deployment',namespace:'system',name:'nfd',uid:'deployment-uid',replicas:1,readyReplicas:1,availableReplicas:1,healthy:true},...overrides}
}

test('groups exact workload UID, deduplicates issue classifications, and preserves pod records',()=>{
  const groups=aggregateWorkloadIssues([
    pod(),
    pod({uid:'pod-2',name:'nfd-def',issues:[{code:'Failed',severity:'Critical',state:'Active'},{code:'Evicted',severity:'Critical',state:'Active'}]}),
    pod({uid:'pod-other',name:'nfd-abc',ownerUid:'other-deployment-uid'}),
    pod({uid:'pod-other-cluster',clusterId:'cluster-b'}),
  ])
  assert.equal(groups.length,3)
  const nfd=groups.find(group=>group.clusterId==='cluster-a'&&group.uid==='deployment-uid')
  assert.ok(nfd)
  assert.equal(nfd.podCount,2)
  assert.equal(nfd.severity,'Critical')
  assert.deepEqual(nfd.issueCodes,['Evicted','Failed'])
  assert.equal(nfd.impact,'Available')
  assert.deepEqual(nfd.pods.map(item=>item.uid),['pod-1','pod-2'])
})

test('uses exact namespace kind and name only as a visibly incomplete legacy fallback',()=>{
  const legacyA=pod({uid:'old-1',ownerUid:undefined,ownerChain:undefined})
  const legacyB=pod({uid:'old-2',name:'nfd-def',ownerUid:undefined,ownerChain:undefined})
  const otherNamespace=pod({uid:'old-3',namespace:'other',ownerUid:undefined,ownerChain:undefined})
  const groups=aggregateWorkloadIssues([legacyA,legacyB,otherNamespace])
  assert.equal(groups.length,2)
  assert.equal(groups.find(group=>group.namespace==='system').podCount,2)
  assert.equal(groups.find(group=>group.namespace==='system').identityComplete,false)
})

test('unknown freshness prevents a controller-health claim; standalone pods remain pod scoped',()=>{
  const stale=pod({connected:false})
  const standaloneA=pod({uid:'single-a',ownerKind:'Standalone',ownerName:'one',ownerUid:'single-a'})
  const standaloneB=pod({uid:'single-b',ownerKind:'Standalone',ownerName:'one',ownerUid:'single-b'})
  const groups=aggregateWorkloadIssues([stale,standaloneA,standaloneB])
  assert.equal(groups.find(group=>group.uid==='deployment-uid').impact,'Unknown')
  assert.equal(groups.filter(group=>group.kind==='Standalone').length,2)
})

test('a completed Job is shown as completed rather than an active workload failure',()=>{
  const completed=pod({ownerKind:'CronJob',ownerName:'nightly-backup',ownerUid:'cron-uid',ownerWorkloadState:'Complete',workloadController:undefined})
  const [group]=aggregateWorkloadIssues([completed])
  assert.equal(group.impact,'Completed')
  assert.equal(group.podCount,1)
  assert.equal(group.pods[0].phase,'Failed')
})

test('correlates only fresh exact-cluster node events without treating repeat count as evictions',()=>{
  const group=aggregateWorkloadIssues([pod()])[0]
  const events=[
    {clusterId:'cluster-a',fresh:true,observationState:'Observed',observationComplete:true,resourceKind:'Node',resourceName:'main-cp1',reason:'EvictionThresholdMet',count:647,lastReportedAt:'2026-12-14T01:40:00Z'},
    {clusterId:'cluster-a',fresh:true,observationState:'Observed',observationComplete:true,resourceKind:'Node',resourceName:'main-cp2',reason:'EvictionThresholdMet',count:3,lastReportedAt:'2026-12-14T01:40:00Z'},
    {clusterId:'cluster-b',fresh:true,observationState:'Observed',observationComplete:true,resourceKind:'Node',resourceName:'main-cp1',reason:'EvictionThresholdMet',count:9,lastReportedAt:'2026-12-14T01:40:00Z'},
    {clusterId:'cluster-a',fresh:false,observationState:'Observed',observationComplete:true,resourceKind:'Node',resourceName:'main-cp1',reason:'NodeHasInsufficientMemory',count:31,lastReportedAt:'2026-12-14T01:40:00Z'},
  ]
  const correlated=correlateMemoryPressureEvents(group,events)
  assert.equal(correlated.length,1)
  assert.equal(correlated[0].count,647)
  assert.equal(correlated[0].reason,'EvictionThresholdMet')
})

test('KubeVirt VirtualMachineInstance without built-in controller separates pod issues from unknown controller impact conservatively',()=>{
  const vmiPod=pod({
    uid:'vmi-pod-1',
    namespace:'vms',
    name:'virt-launcher-alma10-vm-k26fx',
    ownerKind:'VirtualMachineInstance',
    ownerName:'alma10-vm',
    ownerUid:'vmi-uid-1',
    phase:'Running',
    ready:false,
    workloadController:undefined,
    issues:[
      {code:'StuckTerminating',severity:'Critical',state:'Active'},
      {code:'ContainerError',severity:'Critical',state:'Active'},
    ],
  })
  const [group]=aggregateWorkloadIssues([vmiPod])
  assert.equal(group.impact,'NoControllerEvidence')
  assert.equal(group.severity,'Critical')
  assert.deepEqual(group.issueCodes,['ContainerError','StuckTerminating'])
  const desc=describeWorkloadImpact(group.impact,group.kind)
  assert.match(desc.label,/Controller impact unknown/i)
  assert.match(desc.customControllerNote ?? '',/KubeVirt VirtualMachineInstance/i)
  assert.match(desc.customControllerNote ?? '',/eviction or live migration safety is not assumed/i)
})
