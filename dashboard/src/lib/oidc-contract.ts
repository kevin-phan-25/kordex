export type ApiTokenMode = 'id_token' | 'access_token'
export type ApiTokenContract = { mode: ApiTokenMode; scopes: string[] }

export function callbackAuthorizationOptions(state?: string, nonce?: string, verifier?: string) {
  if (!state || !nonce || !verifier) throw new Error('Sign in expired. Please try again.')
  return { expectedState: state, expectedNonce: nonce, idTokenExpected: true as const, pkceCodeVerifier: verifier }
}

// The authorization request and the authorization-code exchange must use the
// exact same redirect_uri. NextRequest.url may reflect a request made using a
// different loopback alias (localhost vs 127.0.0.1), so the callback URL sent
// to openid-client is rebuilt from the configured dashboard origin.
export function canonicalCallbackURL(requestURL: string | URL, configuredAppURL: string): URL {
  const request = new URL(requestURL)
  if (request.pathname !== '/api/auth/callback') throw new Error('Invalid OIDC callback path')
  const callback = new URL('/api/auth/callback', configuredAppURL)
  callback.search = request.search
  return callback
}

// Avoid setting transaction cookies on a host different from the configured
// callback host. Cookies are host-only and would otherwise be absent when
// Keycloak returns the browser to the canonical callback origin.
export function canonicalLoginRedirect(requestURL: string | URL, configuredAppURL: string, observedHost?: string | null): URL | null {
  const request = new URL(requestURL)
  const app = new URL(configuredAppURL)
  // Next's development server or a trusted reverse proxy may reconstruct
  // request.url with an internal hostname. The browser-facing Host header is
  // the cookie origin; the redirect destination remains fixed by app config.
  const host = observedHost?.trim() || request.host
  let observedOrigin: string
  try { observedOrigin = new URL(`${request.protocol}//${host}`).origin }
  catch { return new URL('/api/auth/login', app) }
  if (observedOrigin === app.origin) return null
  return new URL('/api/auth/login', app)
}

const oidcErrorTypes = new Set(['TypeError','ClientError','OperationProcessingError','AuthorizationResponseError','ResponseBodyError','WWWAuthenticateChallengeError','OutboundProxyError'])
const oauthErrorCodes = new Set(['access_denied','invalid_client','invalid_grant','invalid_request','invalid_scope','server_error','temporarily_unavailable','unauthorized_client','unsupported_grant_type'])
const proxyErrorCodes = new Set(['invalid_proxy_configuration','proxy_authentication_failed','proxy_tunnel_failed','proxy_tls_failed','proxy_unreachable','proxy_plaintext_credentials_refused'])
const dnsErrorCodes = new Set(['ENOTFOUND','EAI_AGAIN','EAI_NONAME','EAI_FAIL','EAI_NODATA'])
const tlsErrorCodes = new Set([
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'CERT_UNTRUSTED',
  'CERT_REJECTED',
  'CERT_REVOKED',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'ERR_TLS_HANDSHAKE_TIMEOUT',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'HOSTNAME_MISMATCH',
])
const unavailableNetworkCodes = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EPIPE',
  'ECONNABORTED',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
  'UND_ERR_SOCKET',
  'UND_ERR_ABORTED',
])

export type OidcProviderErrorCategory =
  | 'oidc_provider_unavailable'
  | 'oidc_dns_failed'
  | 'oidc_tls_failed'
  | 'oidc_issuer_mismatch'
  | 'proxy_auth_failed'
  | 'oidc_proxy_failed'
  | 'oidc_provider_rejected'
  | 'oidc_unavailable'

function collectErrorNodes(root: unknown): object[] {
  const nodes: object[] = []
  const queue: Array<{value: unknown; depth: number}> = [{value: root, depth: 0}]
  const seen = new Set<object>()
  while (queue.length > 0 && nodes.length < 16) {
    const next = queue.shift()!
    if (!next.value || typeof next.value !== 'object' || seen.has(next.value)) continue
    seen.add(next.value)
    nodes.push(next.value)
    if (next.depth >= 5) continue
    const cause = Reflect.get(next.value, 'cause')
    if (cause && typeof cause === 'object') {
      queue.push({value: cause, depth: next.depth + 1})
    }
    const errors = Reflect.get(next.value, 'errors')
    if (Array.isArray(errors)) {
      for (const item of errors.slice(0, 4)) {
        if (item && typeof item === 'object') queue.push({value: item, depth: next.depth + 1})
      }
    }
  }
  return nodes
}

function findOutboundProxyError(error: unknown): {code: string; status: number} | null {
  for (const current of collectErrorNodes(error)) {
    const name = Reflect.get(current, 'name')
    const code = Reflect.get(current, 'code')
    if (name === 'OutboundProxyError' && typeof code === 'string' && proxyErrorCodes.has(code)) {
      const rawStatus = Reflect.get(current, 'status')
      const status = typeof rawStatus === 'number' && Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus <= 599 ? rawStatus : 0
      return {code, status}
    }
  }
  return null
}
export function safeProxyErrorCode(error: unknown): string {
  return findOutboundProxyError(error)?.code ?? 'none'
}
export function safeOidcErrorDetails(error: unknown) {
  if (!error || typeof error !== 'object') return { type: 'OtherError', status: 0, oauthCode: 'none' }
  const proxyError = findOutboundProxyError(error)
  if (proxyError) return { type: 'OutboundProxyError', status: proxyError.status, oauthCode: 'none' }
  const value = error as { name?: unknown; status?: unknown; error?: unknown; cause?: unknown }
  const type = typeof value.name === 'string' && oidcErrorTypes.has(value.name) ? value.name : 'OtherError'
  const causeStatus = value.cause && typeof value.cause === 'object' ? Reflect.get(value.cause, 'status') : undefined
  const rawStatus = typeof value.status === 'number' ? value.status : causeStatus
  const status = typeof rawStatus === 'number' && Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus <= 599 ? rawStatus : 0
  const oauthCode = typeof value.error === 'string' && oauthErrorCodes.has(value.error) ? value.error : 'none'
  return { type, status, oauthCode }
}

/**
 * Classifies an OIDC discovery/token failure into a bounded sanitized category
 * without exposing URLs, credentials, tokens, or raw provider error payloads.
 */
export function classifyOidcProviderError(error: unknown): OidcProviderErrorCategory {
  const proxyError = findOutboundProxyError(error)
  if (proxyError) {
    if (proxyError.code === 'proxy_authentication_failed') return 'proxy_auth_failed'
    if (proxyError.code === 'proxy_tls_failed') return 'oidc_tls_failed'
    return 'oidc_proxy_failed'
  }

  for (const current of collectErrorNodes(error)) {
    const name = Reflect.get(current, 'name')
    const code = Reflect.get(current, 'code')
    const message = Reflect.get(current, 'message')
    const oauthErr = Reflect.get(current, 'error')
    const rawStatus = Reflect.get(current, 'status')
    const cause = Reflect.get(current, 'cause')
    const causeStatus = cause && typeof cause === 'object' ? Reflect.get(cause, 'status') : undefined
    const status = typeof rawStatus === 'number' ? rawStatus : typeof causeStatus === 'number' ? causeStatus : 0

    if (typeof code === 'string') {
      if (dnsErrorCodes.has(code)) return 'oidc_dns_failed'
      if (tlsErrorCodes.has(code)) return 'oidc_tls_failed'
      if (unavailableNetworkCodes.has(code)) return 'oidc_provider_unavailable'
    }
    if (name === 'TimeoutError' || name === 'AbortError') return 'oidc_provider_unavailable'

    if (typeof message === 'string') {
      const lower = message.toLowerCase()
      const isOidcClientErr =
        name === 'OperationProcessingError'
        || name === 'ClientError'
        || name === 'ResponseBodyError'
        || code === 'OAUTH_JSON_ATTRIBUTE_COMPARISON_FAILED'
        || code === 'OAUTH_INVALID_RESPONSE'
      if (
        isOidcClientErr
        && (
          (lower.includes('issuer') && (lower.includes('does not match') || lower.includes('mismatch') || lower.includes('unexpected')))
          || lower.includes('"iss" claim')
        )
      ) {
        return 'oidc_issuer_mismatch'
      }
    }

    if (code === 'OAUTH_RESPONSE_IS_NOT_CONFORM' && status >= 500 && status <= 599) {
      return 'oidc_provider_unavailable'
    }

    if (
      (typeof oauthErr === 'string' && oauthErrorCodes.has(oauthErr))
      || name === 'AuthorizationResponseError'
      || name === 'WWWAuthenticateChallengeError'
      || ((name === 'ResponseBodyError' || code === 'OAUTH_RESPONSE_IS_NOT_CONFORM') && status >= 400 && status <= 499)
      || (name === 'ResponseBodyError' && status >= 500 && status <= 599)
    ) {
      return 'oidc_provider_rejected'
    }
  }

  return 'oidc_unavailable'
}

export function sessionCookieOptions(appUrl: string, nodeEnv: string | undefined, maxAge: number) {
  const url = new URL(appUrl)
  const secure = url.protocol === 'https:'
  if (!secure && (nodeEnv === 'production' || !['localhost', '127.0.0.1', '::1'].includes(url.hostname))) {
    throw new Error('The dashboard URL must use HTTPS except on localhost during development.')
  }
  return { httpOnly: true, secure, sameSite: 'lax' as const, path: '/', maxAge }
}

export type AuthCookieKind='session'|'state'|'pkce'|'nonce'|'returnTo'|'stepUp'
type AuthCookieStore={set:(name:string,value:string,options:ReturnType<typeof sessionCookieOptions>&{expires:Date})=>unknown}

export function expireAuthCookies(store:AuthCookieStore,appUrl:string,nodeEnv:string|undefined,nameFor:(kind:AuthCookieKind)=>string){
  const options={...sessionCookieOptions(appUrl,nodeEnv,0),expires:new Date(0)}
  for(const kind of ['session','state','pkce','nonce','returnTo','stepUp'] as const)store.set(nameFor(kind),'',options)
}

// Recovery assurance is checked again after the signed OIDC callback. This
// transaction marker prevents a failed step-up from silently leaving the
// previous ordinary Dashboard session in place.
export function isRecoveryStepUpTransaction(value:string|undefined):boolean{return value==='1'}

export function pkceAuthorizationParameters(codeChallenge: string): { code_challenge: string; code_challenge_method: 'S256' } {
  return { code_challenge: codeChallenge, code_challenge_method: 'S256' }
}

export function recoveryStepUpAuthorizationParameters(acrValue?: string): { prompt: 'login'; max_age: '0'; acr_values: string; claims:string } {
  const acr=acrValue?.trim()??''
  if(!acr||acr.length>256||/[\x00-\x20\x7f]/.test(acr))throw new Error('Recovery strong-authentication ACR is not configured.')
  return {prompt:'login',max_age:'0',acr_values:acr,claims:JSON.stringify({id_token:{acr:{essential:true,values:[acr]}}})}
}

const recoveryUUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

export function safeRecoveryReturnTo(value?:string|null):string|null{
  if(!value)return null
  try{
    const target=new URL(value,'https://kordex.invalid')
    if(target.origin!=='https://kordex.invalid'||target.hash)return null
    if(target.pathname==='/recovery/identity'){
      if(!recoveryUUID.test(target.searchParams.get('clusterId')??''))return null
      const recoveryID=target.searchParams.get('recoveryId')
      if(recoveryID!==null&&!recoveryUUID.test(recoveryID))return null
      for(const key of target.searchParams.keys())if(key!=='clusterId'&&key!=='recoveryId')return null
      return target.pathname+target.search
    }
    if(target.pathname==='/hub-transfer'){
      const clusterID=target.searchParams.get('clusterId')
      if(clusterID!==null&&!recoveryUUID.test(clusterID))return null
      for(const key of target.searchParams.keys())if(key!=='clusterId')return null
      return target.pathname+target.search
    }
    if(target.pathname==='/settings/admin'){
      const tab=target.searchParams.get('tab')
      const allowedTabs=new Set(['clusters','concurrency','policies','permissions','audit'])
      if(tab!==null&&!allowedTabs.has(tab))return null
      for(const key of target.searchParams.keys())if(key!=='tab')return null
      return target.pathname+target.search
    }
    return null
  }catch{return null}
}

export function resolveApiTokenContract(modeValue?: string, scopeValue?: string): ApiTokenContract {
  const mode=modeValue||'id_token',scopeText=scopeValue?.trim()||''
  if(mode!=='id_token'&&mode!=='access_token')throw new Error('KORDEX_OIDC_API_TOKEN_MODE must be id_token or access_token')
  if(mode==='access_token'&&!scopeText)throw new Error('KORDEX_OIDC_API_SCOPES is required for access-token mode')
  if(mode==='id_token'&&scopeText)throw new Error('KORDEX_OIDC_API_SCOPES requires access-token mode')
  const scopes=scopeText?scopeText.split(/\s+/):[]
  if(scopes.some(scope=>!/^[\x21-\x7e]+$/.test(scope)||/["\\]/.test(scope))||new Set(scopes).size!==scopes.length)throw new Error('KORDEX_OIDC_API_SCOPES must contain unique valid OAuth scope names')
  return {mode,scopes}
}

export function selectApiBearerToken(mode: ApiTokenMode, tokens: { id_token?: string; access_token?: string; token_type?: string }): { token: string; identityToken: string } {
  const identityToken=tokens.id_token
  if(!identityToken)throw new Error('Identity provider did not return an ID token.')
  if(mode==='access_token'&&(tokens.token_type!=='bearer'||!tokens.access_token))throw new Error('Identity provider did not return a bearer access token.')
  const token=mode==='access_token'?tokens.access_token:identityToken
  if(!token)throw new Error('Identity provider did not return the configured API token.')
  return {token,identityToken}
}

export function tokenRevocationConfirmed(status:number):boolean {
  return status===204||status===401
}
