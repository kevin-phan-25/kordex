import test from 'node:test'
import assert from 'node:assert/strict'
import {maintenanceCatalogMessage,maintenanceCatalogState,maintenanceDeliveryLabel} from '../src/lib/maintenance-readiness.ts'

const catalog=(overrides={})=>({observedAt:'2026-12-13T20:00:00Z',fresh:true,items:[],...overrides})

test('distinguishes API failure, disconnected agent, no observation, stale data, and fresh catalog',()=>{
  assert.equal(maintenanceCatalogState({endpointUnavailable:true,connected:true}), 'unavailable')
  assert.equal(maintenanceCatalogState({endpointUnavailable:false,connected:false}), 'disconnected')
  assert.equal(maintenanceCatalogState({endpointUnavailable:false,connected:true}), 'not-reported')
  assert.equal(maintenanceCatalogState({endpointUnavailable:false,connected:true,catalog:catalog({fresh:false})}), 'stale')
  assert.equal(maintenanceCatalogState({endpointUnavailable:false,connected:true,catalog:catalog()}), 'synchronized')
})

test('describes a synchronized empty catalog as configuration, not connection failure',()=>{
  const message=maintenanceCatalogMessage('synchronized',catalog(),0)
  assert.match(message,/synchronized successfully/)
  assert.match(message,/no MaintenancePolicy resources/)
  assert.match(message,/not a connection failure/)
})

test('distinguishes policies without a drain authorization from an empty catalog',()=>{
  const message=maintenanceCatalogMessage('synchronized',catalog({items:[{policy:{name:'observe',uid:'u',generation:1}}]}),0)
  assert.match(message,/none of its policies allow DrainAndVerify/)
})

test('reports maintenance command delivery separately from read-only catalog state',()=>{
  assert.equal(maintenanceDeliveryLabel(catalog({maintenanceDeliveryEnabled:false})),'Disabled')
  assert.equal(maintenanceDeliveryLabel(catalog({maintenanceDeliveryEnabled:true})),'Enabled')
  assert.equal(maintenanceDeliveryLabel(catalog()),'Not reported')
  assert.equal(maintenanceDeliveryLabel(catalog({fresh:false,maintenanceDeliveryEnabled:false})),'Not current')
})
