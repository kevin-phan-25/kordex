import {decodeJwt} from 'jose'

export type RecoveryVerification = {
  status: 'active' | 'required' | 'expired'
  expiresAt?: string
}

// This is a dashboard indicator only. The Management API validates the signed
// OIDC token and remains authoritative for every recovery mutation.
export function evaluateRecoveryVerification(token: string, requiredAcr: string, now = Date.now()): RecoveryVerification {
  const acrRequirement = requiredAcr.trim()
  if (!acrRequirement) return {status: 'required'}
  try {
    const claims = decodeJwt(token)
    const acr = typeof claims.acr === 'string' ? claims.acr : ''
    const authTime = typeof claims.auth_time === 'number' ? claims.auth_time : 0
    if (acr !== acrRequirement || authTime <= 0) return {status: 'required'}
    const expiresMs = (authTime + 300) * 1000
    if (authTime * 1000 > now + 30_000 || now > expiresMs) {
      return {status: 'expired', expiresAt: new Date(expiresMs).toISOString()}
    }
    return {status: 'active', expiresAt: new Date(expiresMs).toISOString()}
  } catch {
    return {status: 'required'}
  }
}

// OIDC validation must run before this helper is called. It enforces the
// callback contract for a requested step-up and prevents an ordinary session
// from being retained after a recovery authentication attempt.
export function recoveryStepUpCallbackAccepted(stepUpRequested:boolean, token:string, requiredAcr:string, now=Date.now()):boolean {
  return !stepUpRequested || evaluateRecoveryVerification(token,requiredAcr,now).status==='active'
}

export function recoveryVerificationDiagnostics(token:string,requiredAcr:string) {
  let receivedAcr='missing',authTimeUtc='missing'
  try {
    const claims=decodeJwt(token)
    if(typeof claims.acr==='string')receivedAcr=claims.acr.trim()||'missing'
    if(typeof claims.auth_time==='number'&&Number.isInteger(claims.auth_time)&&claims.auth_time>0){
      const timestamp=claims.auth_time*1000
      authTimeUtc=Number.isFinite(timestamp)&&Math.abs(timestamp)<=8.64e15?new Date(timestamp).toISOString():'invalid'
    }
  } catch {
    receivedAcr='unavailable';authTimeUtc='unavailable'
  }
  const safe=(value:string)=>value.length>256||/[\x00-\x1f\x7f]/.test(value)?'invalid':value
  return {requiredAcr:safe(requiredAcr.trim()||'missing'),receivedAcr:safe(receivedAcr),authTimeUtc}
}
