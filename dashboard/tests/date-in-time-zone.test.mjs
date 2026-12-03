import assert from 'node:assert/strict'
import {test} from 'node:test'
import {dateInTimeZone} from '../src/lib/format.ts'

test('campaign schedule display uses the campaign IANA time zone, not server UTC',()=>{
  const value='2026-12-01T07:22:00-05:00'
  const displayed=dateInTimeZone(value,'America/New_York')
  const expected=new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short',timeZone:'America/New_York'}).format(new Date(value))
  const utc=new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short',timeZone:'UTC'}).format(new Date(value))
  assert.equal(displayed,expected)
  assert.notEqual(displayed,utc)
})
