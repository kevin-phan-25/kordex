import assert from 'node:assert/strict'
import {test} from 'node:test'
import {approvalBlockedByParticipation} from '../src/lib/campaign-approval.ts'

test('campaign creator cannot be offered self-approval',()=>{
  assert.equal(approvalBlockedByParticipation('oidc:operator-subject','operator-subject',[]),true)
})

test('plan editors and starters are treated as participants for approval separation',()=>{
  for(const kind of ['created','plan_updated','started']){
    assert.equal(approvalBlockedByParticipation('oidc:another-user','operator-subject',[{actor:'oidc:operator-subject',kind}]),true)
  }
})

test('unrelated campaign activity does not block an independent approver',()=>{
  assert.equal(approvalBlockedByParticipation('oidc:another-user','approver-subject',[{actor:'oidc:operator-subject',kind:'started'}]),false)
  assert.equal(approvalBlockedByParticipation('oidc:another-user','approver-subject',undefined),false)
})
