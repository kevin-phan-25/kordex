import assert from 'node:assert/strict'
import {test} from 'node:test'
import {defaultRegistrationRecoveryMode} from '../src/lib/recovery-mode.ts'

test('old-identity recovery is the default only for a currently connected valid identity',()=>{
  assert.equal(defaultRegistrationRecoveryMode(true,'Valid'),'old-identity')
  for(const status of ['Valid','Expired','Revoked','NotEnrolled','Unknown',undefined]){
    if(status==='Valid')assert.equal(defaultRegistrationRecoveryMode(false,status),'independent-evidence')
    else assert.equal(defaultRegistrationRecoveryMode(true,status),'independent-evidence')
  }
})
