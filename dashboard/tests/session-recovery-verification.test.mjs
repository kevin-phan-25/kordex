import {strict as assert} from 'node:assert'
import {test} from 'node:test'
import {evaluateRecoveryVerification,recoveryStepUpCallbackAccepted,recoveryVerificationDiagnostics} from '../src/lib/recovery-verification.ts'

const requiredAcr='urn:kordex:recovery:mfa'
const now=1_900_000_000_000

function token(claims) {
  const encode=value=>Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${encode({alg:'RS256',typ:'JWT'})}.${encode(claims)}.AA`
}

test('reports active only for the configured signed-token claims within the API freshness window',()=>{
  const authTime=Math.floor(now/1000)-60
  assert.deepEqual(evaluateRecoveryVerification(token({acr:requiredAcr,auth_time:authTime}),requiredAcr,now),{
    status:'active',expiresAt:new Date((authTime+300)*1000).toISOString(),
  })
})

test('marks mismatched or missing ACR and auth_time as required',()=>{
  assert.deepEqual(evaluateRecoveryVerification(token({acr:'1',auth_time:Math.floor(now/1000)}),requiredAcr,now),{status:'required'})
  assert.deepEqual(evaluateRecoveryVerification(token({acr:requiredAcr}),requiredAcr,now),{status:'required'})
  assert.deepEqual(evaluateRecoveryVerification(token({acr:requiredAcr,auth_time:Math.floor(now/1000)}),'',now),{status:'required'})
})

test('marks stale or future authentication time expired',()=>{
  const stale=Math.floor(now/1000)-301
  assert.equal(evaluateRecoveryVerification(token({acr:requiredAcr,auth_time:stale}),requiredAcr,now).status,'expired')
  const future=Math.ceil(now/1000)+31
  assert.equal(evaluateRecoveryVerification(token({acr:requiredAcr,auth_time:future}),requiredAcr,now).status,'expired')
})

test('fails closed to required for a malformed token',()=>{
  assert.deepEqual(evaluateRecoveryVerification('not-a-token',requiredAcr,now),{status:'required'})
})

test('recovery callback accepts only fresh matching assurance and rejects ordinary or stale step-up responses',()=>{
  const fresh=token({acr:requiredAcr,auth_time:Math.floor(now/1000)-30})
  const ordinary=token({acr:'1',auth_time:Math.floor(now/1000)-30})
  const stale=token({acr:requiredAcr,auth_time:Math.floor(now/1000)-301})
  assert.equal(recoveryStepUpCallbackAccepted(true,fresh,requiredAcr,now),true)
  assert.equal(recoveryStepUpCallbackAccepted(true,ordinary,requiredAcr,now),false)
  assert.equal(recoveryStepUpCallbackAccepted(true,stale,requiredAcr,now),false)
  assert.equal(recoveryStepUpCallbackAccepted(true,'not-a-token',requiredAcr,now),false)
  assert.equal(recoveryStepUpCallbackAccepted(false,ordinary,requiredAcr,now),true)
})

test('step-up rejection diagnostics expose only bounded ACR and UTC auth_time claims',()=>{
  const diagnostic=recoveryVerificationDiagnostics(token({acr:'urn:basic',auth_time:Math.floor(now/1000)-30}),requiredAcr)
  assert.deepEqual(diagnostic,{requiredAcr,receivedAcr:'urn:basic',authTimeUtc:new Date((Math.floor(now/1000)-30)*1000).toISOString()})
  assert.deepEqual(recoveryVerificationDiagnostics('not-a-token',requiredAcr),{requiredAcr,receivedAcr:'unavailable',authTimeUtc:'unavailable'})
  assert.equal(recoveryVerificationDiagnostics(token({acr:'x'.repeat(257)}),requiredAcr).receivedAcr,'invalid')
})
