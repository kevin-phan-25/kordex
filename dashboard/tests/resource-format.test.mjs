import assert from 'node:assert/strict'
import test from 'node:test'
import {formatResourceQuantity} from '../src/lib/format.ts'

test('formats CPU quantities in readable core and millicore units',()=>{
  assert.equal(formatResourceQuantity('cpu','8'),'8 cores')
  assert.equal(formatResourceQuantity('cpu','500m'),'500 mCPU')
  assert.equal(formatResourceQuantity('cpu','90826575n'),'90.83 mCPU')
})

test('formats memory quantities without changing unavailable values to zero',()=>{
  assert.equal(formatResourceQuantity('memory','1055072Ki'),'1.01 GiB')
  assert.equal(formatResourceQuantity('memory','15986008Ki'),'15.25 GiB')
  assert.equal(formatResourceQuantity('memory','0'),'0 bytes')
  assert.equal(formatResourceQuantity('memory',undefined),'Not reported')
})

test('formats storage and leaves specialized numeric resources intact',()=>{
  assert.equal(formatResourceQuantity('ephemeral-storage','413574438912'),'413.57 GB')
  assert.equal(formatResourceQuantity('pods','110'),'110')
})
