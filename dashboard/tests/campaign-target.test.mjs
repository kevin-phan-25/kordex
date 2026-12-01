import assert from 'node:assert/strict'
import {test} from 'node:test'
import {canPlanCampaign,exactNodeCampaignTarget,exactWorkerSelector,isSelectableWorker,previewMatchesSelectedNodes} from '../src/lib/campaign-target.ts'

const item={clusterId:'cluster-a',present:true,fresh:true,node:{uid:'node-uid',name:'worker-1',controlPlane:false,ready:true,unschedulable:false,labels:{'kubernetes.io/hostname':'worker-1'}}}

test('campaign node link resolves only a fresh present worker using an exact hostname selector',()=>{
  assert.deepEqual(exactNodeCampaignTarget(item,'cluster-a','node-uid'),{
    clusterId:'cluster-a',selector:'kubernetes.io/hostname=worker-1',nodeName:'worker-1',nodeUid:'node-uid',
  })
})

test('stale, absent, control-plane, mismatched, and unsafe-selector nodes are never preselected',()=>{
  assert.equal(exactNodeCampaignTarget({...item,fresh:false},'cluster-a','node-uid'),undefined)
  assert.equal(exactNodeCampaignTarget({...item,present:false},'cluster-a','node-uid'),undefined)
  assert.equal(exactNodeCampaignTarget({...item,node:{...item.node,controlPlane:true}},'cluster-a','node-uid'),undefined)
  assert.equal(exactNodeCampaignTarget(item,'cluster-b','node-uid'),undefined)
  assert.equal(exactNodeCampaignTarget(item,'cluster-a','other-uid'),undefined)
  assert.equal(exactNodeCampaignTarget({...item,node:{...item.node,labels:{'kubernetes.io/hostname':'worker-1,other=*'}}},'cluster-a','node-uid'),undefined)
})

test('campaign planning actions are visible only to authorized planning roles',()=>{
  assert.equal(canPlanCampaign('operator'),true)
  assert.equal(canPlanCampaign('administrator'),true)
  assert.equal(canPlanCampaign('viewer'),false)
  assert.equal(canPlanCampaign('approver'),false)
})

test('graphical worker selection generates an exact safe hostname selector',()=>{
  const second={...item,node:{...item.node,uid:'node-2',name:'worker-2',labels:{'kubernetes.io/hostname':'worker-2'}}}
  assert.equal(isSelectableWorker(item),true)
  assert.equal(exactWorkerSelector([item,second]),'kubernetes.io/hostname in (worker-1,worker-2)')
  assert.equal(exactWorkerSelector([{...item,fresh:false}]),undefined)
  assert.equal(exactWorkerSelector([{...item,node:{...item.node,controlPlane:true}}]),undefined)
  assert.equal(exactWorkerSelector([{...item,node:{...item.node,unschedulable:true}}]),undefined)
  assert.equal(exactWorkerSelector([{...item,node:{...item.node,labels:{'kubernetes.io/hostname':'bad,selector'}}}]),undefined)
})

test('campaign preview cannot expand or omit the explicitly selected node set',()=>{
  const selected=[item,{...item,clusterId:'cluster-b',node:{...item.node,uid:'node-2'}}]
  assert.equal(previewMatchesSelectedNodes(selected.map(({clusterId,node})=>({clusterId,node})),selected),true)
  assert.equal(previewMatchesSelectedNodes([...selected.map(({clusterId,node})=>({clusterId,node})),{clusterId:'cluster-b',node:{uid:'unexpected'}}],selected),false)
  assert.equal(previewMatchesSelectedNodes(selected.slice(0,1).map(({clusterId,node})=>({clusterId,node})),selected),false)
})
