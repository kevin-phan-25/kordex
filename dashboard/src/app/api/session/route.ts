import {NextResponse} from 'next/server'
import {getSession} from '../../../lib/auth'
import {evaluateRecoveryVerification} from '../../../lib/recovery-verification'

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
    recoveryVerification: evaluateRecoveryVerification(s.token, process.env.KORDEX_RECOVERY_REQUIRED_ACR ?? ''),
  })
}
