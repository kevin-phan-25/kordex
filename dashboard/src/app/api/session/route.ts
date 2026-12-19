import {NextResponse} from 'next/server'
import {decodeJwt} from 'jose'
import {getSession} from '../../../lib/auth'

type RecoveryVerification = {
  status: 'active' | 'required' | 'expired'
  expiresAt?: string
}

function evaluateRecoveryVerification(token: string): RecoveryVerification {
  const requiredACR = process.env.KORDEX_RECOVERY_REQUIRED_ACR?.trim() ?? ''
  if (!requiredACR) return { status: 'required' }
  try {
    const claims = decodeJwt(token)
    const acr = typeof claims.acr === 'string' ? claims.acr : ''
    const authTime = typeof claims.auth_time === 'number' ? claims.auth_time : 0
    if (acr !== requiredACR || authTime <= 0) {
      return { status: 'required' }
    }
    const expiresMs = (authTime + 300) * 1000
    const now = Date.now()
    if (authTime * 1000 > now + 30_000 || now > expiresMs) {
      return { status: 'expired', expiresAt: new Date(expiresMs).toISOString() }
    }
    return { status: 'active', expiresAt: new Date(expiresMs).toISOString() }
  } catch {
    return { status: 'required' }
  }
}

export async function GET() {
  const s = await getSession()
  if (!s) return NextResponse.json({ error: 'unauthorized' }, { status: 401 })
  return NextResponse.json({
    subject: s.sub,
    name: s.name,
    email: s.email,
    role: s.role,
    organizationID: s.organizationID,
    organizationName: s.organizationName,
    expiresAt: s.expiresAt,
    recoveryVerification: evaluateRecoveryVerification(s.token),
  })
}
