import test from 'node:test'
import assert from 'node:assert/strict'
import {fleetConnectivity} from '../src/lib/fleet-connectivity.ts'

test('all disconnected registered clusters make fleet health indeterminate',()=>{
  assert.deepEqual(fleetConnectivity({clusters:2,connectedClusters:0,disconnectedClusters:2}),{
    registeredClusters:2,connectedClusters:0,disconnectedClusters:2,allDisconnected:true,
  })
})

test('partial connectivity keeps connected and registered counts distinct',()=>{
  assert.deepEqual(fleetConnectivity({clusters:3,connectedClusters:2,disconnectedClusters:1}),{
    registeredClusters:3,connectedClusters:2,disconnectedClusters:1,allDisconnected:false,
  })
})

test('older summary responses derive connected count without marking an empty fleet disconnected',()=>{
  assert.deepEqual(fleetConnectivity({clusters:2,disconnectedClusters:1}),{
    registeredClusters:2,connectedClusters:1,disconnectedClusters:1,allDisconnected:false,
  })
  assert.deepEqual(fleetConnectivity({clusters:0,disconnectedClusters:0}),{
    registeredClusters:0,connectedClusters:0,disconnectedClusters:0,allDisconnected:false,
  })
})

test('malformed counts are bounded to the registered cluster total',()=>{
  assert.deepEqual(fleetConnectivity({clusters:2,connectedClusters:9,disconnectedClusters:0}),{
    registeredClusters:2,connectedClusters:2,disconnectedClusters:0,allDisconnected:false,
  })
})
