import test from 'node:test'
import assert from 'node:assert/strict'
import {activePressureConditions,nodeOperationalState} from '../src/lib/node-health.ts'

function inventory({fresh=true,present=true,ready=true,conditions}={}){
  return {fresh,present,node:{ready,conditions}}
}

const clearConditions=[
  {type:'MemoryPressure',status:'False'},
  {type:'DiskPressure',status:'False'},
  {type:'PIDPressure',status:'False'},
]

test('fresh Ready node with clear pressure conditions is Ready, not an inferred utilization result',()=>{
  assert.equal(nodeOperationalState(inventory({conditions:clearConditions})),'Ready')
})

test('Kubernetes pressure condition takes precedence over Ready',()=>{
  const item=inventory({conditions:clearConditions.map(condition=>condition.type==='MemoryPressure'?{...condition,status:'True',reason:'KubeletHasInsufficientMemory'}:condition)})
  assert.equal(nodeOperationalState(item),'Degraded')
  assert.deepEqual(activePressureConditions(item).map(condition=>condition.type),['MemoryPressure'])
})

test('stale, absent, or incomplete pressure evidence is never healthy',()=>{
  assert.equal(nodeOperationalState(inventory({fresh:false,conditions:clearConditions})),'Unknown')
  assert.equal(nodeOperationalState(inventory({present:false,conditions:clearConditions})),'Unknown')
  assert.equal(nodeOperationalState(inventory({conditions:[]})),'Unknown')
  assert.equal(nodeOperationalState(inventory({conditions:[{type:'MemoryPressure',status:'Unknown'},...clearConditions.slice(1)]})),'Unknown')
})

test('NotReady remains unhealthy even when pressure conditions are clear',()=>{
  assert.equal(nodeOperationalState(inventory({ready:false,conditions:clearConditions})),'Unhealthy')
})
