import {NextRequest,NextResponse} from 'next/server'
import {appURL,loginURL} from '../../../../lib/auth'
import {canonicalLoginRedirect,safeOidcErrorDetails,safeProxyErrorCode,safeRecoveryReturnTo} from '../../../../lib/oidc-contract'
export async function GET(request:NextRequest){
  try {
    const canonical=canonicalLoginRedirect(request.url,appURL(),request.headers.get('host'))
    if(canonical){canonical.search=request.nextUrl.search;return NextResponse.redirect(canonical)}
    const stepUp=request.nextUrl.searchParams.get('step_up') === '1'
    if(stepUp&&!process.env.KORDEX_RECOVERY_REQUIRED_ACR?.trim())return NextResponse.redirect(new URL('/login?error=configuration',appURL()))
    const returnToValue=request.nextUrl.searchParams.get('return_to')
    const returnTo=safeRecoveryReturnTo(returnToValue)
    if(returnToValue!==null&&!returnTo)return NextResponse.redirect(new URL('/login?error=invalid_return_path',appURL()))
    return NextResponse.redirect(await loginURL(stepUp,returnTo))
  } catch(error) {
    const details=safeOidcErrorDetails(error)
    const proxyCode=safeProxyErrorCode(error)
    console.error(`[auth] oidc_login_start_failed type=${details.type} status=${details.status} oauth_code=${details.oauthCode} proxy_code=${proxyCode}`)
    const errorCode=proxyCode==='proxy_authentication_failed'?'proxy_auth_failed':'oidc_unavailable'
    return NextResponse.redirect(new URL(`/login?error=${errorCode}`,appURL()))
  }
}
