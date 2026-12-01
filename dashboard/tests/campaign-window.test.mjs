import assert from 'node:assert/strict'
import {test} from 'node:test'
import {zonedInstant} from '../src/lib/campaign-window.ts'

test('campaign window carries the matching IANA zone offset in winter and summer',()=>{
  assert.equal(zonedInstant('2026-12-01T07:17','America/New_York'),'2026-12-01T07:17:00-05:00')
  assert.equal(zonedInstant('2026-07-01T07:17','America/New_York'),'2026-07-01T07:17:00-04:00')
})

test('campaign windows reject nonexistent and ambiguous daylight-saving local times',()=>{
  assert.throws(()=>zonedInstant('2026-03-08T02:30','America/New_York'),/does not exist/)
  assert.throws(()=>zonedInstant('2026-11-01T01:30','America/New_York'),/ambiguous/)
})

test('campaign windows reject malformed times and unknown time zones',()=>{
  assert.throws(()=>zonedInstant('not-a-date','America/New_York'),/valid maintenance window/)
  assert.throws(()=>zonedInstant('2026-12-01T07:17','Not/AZone'),RangeError)
})
