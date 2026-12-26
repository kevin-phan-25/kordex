import http from 'node:http'
import test from 'node:test'
import assert from 'node:assert/strict'
import { callbackAuthorizationOptions, canonicalCallbackURL, canonicalLoginRedirect, classifyOidcProviderError, isRecoveryStepUpTransaction, pkceAuthorizationParameters, recoveryStepUpAuthorizationParameters, resolveApiTokenContract, safeOidcErrorDetails, safeRecoveryReturnTo, selectApiBearerToken, sessionCookieOptions } from '../src/lib/oidc-contract.ts'
import { discoverOIDC } from '../src/lib/oidc-provider.ts'

test('authorization requests explicitly require S256 PKCE', () => {
  assert.deepEqual(pkceAuthorizationParameters('challenge'), {
    code_challenge: 'challenge', code_challenge_method: 'S256',
  })
})

test('recovery step-up requires the configured ACR as an essential signed ID-token claim', () => {
  const parameters=recoveryStepUpAuthorizationParameters(' urn:kordex:recovery:mfa ')
  assert.deepEqual({...parameters,claims:undefined}, {
    prompt: 'login', max_age: '0', acr_values: 'urn:kordex:recovery:mfa', claims:undefined,
  })
  assert.deepEqual(JSON.parse(parameters.claims),{id_token:{acr:{essential:true,values:['urn:kordex:recovery:mfa']}}})
  for (const value of ['', undefined, 'urn:bad acr', 'urn:bad\nacr']) assert.throws(() => recoveryStepUpAuthorizationParameters(value))
})

test('recovery step-up callback intent is explicit and fail-closed',()=>{
  assert.equal(isRecoveryStepUpTransaction('1'),true)
  for(const value of [undefined,'0','true',''])assert.equal(isRecoveryStepUpTransaction(value),false)
})

test('step-up return path is restricted to the matching recovery workflow',()=>{
  assert.equal(safeRecoveryReturnTo('/recovery/identity?clusterId=90bd80f9-f097-4474-86f4-b80986fd5423&recoveryId=a0bd80f9-f097-4474-86f4-b80986fd5423'),'/recovery/identity?clusterId=90bd80f9-f097-4474-86f4-b80986fd5423&recoveryId=a0bd80f9-f097-4474-86f4-b80986fd5423')
  assert.equal(safeRecoveryReturnTo('/hub-transfer'),'/hub-transfer')
  assert.equal(safeRecoveryReturnTo('/hub-transfer?clusterId=90bd80f9-f097-4474-86f4-b80986fd5423'),'/hub-transfer?clusterId=90bd80f9-f097-4474-86f4-b80986fd5423')
  for(const value of ['https://evil.example/','//evil.example/','/overview','/recovery/identity?clusterId=bad','/recovery/identity?clusterId=90bd80f9-f097-4474-86f4-b80986fd5423&next=https://evil.example','/hub-transfer?clusterId=bad','/hub-transfer?next=https://evil.example','/hub-transfer#frag'])assert.equal(safeRecoveryReturnTo(value),null)
})

test('callback token exchange uses the configured canonical redirect URI and preserves only response query', () => {
  const callback = canonicalCallbackURL('http://localhost:3000/api/auth/callback?code=one-time&state=returned', 'http://127.0.0.1:3000')
  assert.equal(callback.origin, 'http://127.0.0.1:3000')
  assert.equal(callback.pathname, '/api/auth/callback')
  assert.equal(callback.search, '?code=one-time&state=returned')
  assert.equal(callback.hash, '')
  assert.throws(() => canonicalCallbackURL('http://localhost:3000/not-callback?code=x', 'http://127.0.0.1:3000'), /Invalid OIDC callback path/)
})

test('login host is canonicalized before transaction cookies are created', () => {
  assert.equal(canonicalLoginRedirect('http://localhost:3000/api/auth/login', 'http://127.0.0.1:3000')?.href, 'http://127.0.0.1:3000/api/auth/login')
  assert.equal(canonicalLoginRedirect('http://127.0.0.1:3000/api/auth/login', 'http://127.0.0.1:3000'), null)
  assert.equal(canonicalLoginRedirect('http://localhost:3000/api/auth/login', 'http://127.0.0.1:3000', '127.0.0.1:3000'), null)
  assert.equal(canonicalLoginRedirect('http://attacker.invalid/api/auth/login', 'http://127.0.0.1:3000')?.origin, 'http://127.0.0.1:3000')
})

test('callback grant requires stored state, nonce, and PKCE verifier', () => {
  assert.deepEqual(callbackAuthorizationOptions('state', 'nonce', 'verifier'), {
    expectedState: 'state', expectedNonce: 'nonce', idTokenExpected: true, pkceCodeVerifier: 'verifier',
  })
  for (const values of [[undefined, 'nonce', 'verifier'], ['state', undefined, 'verifier'], ['state', 'nonce', '']]) {
    assert.throws(() => callbackAuthorizationOptions(...values), /Sign in expired/)
  }
})

test('OIDC callback diagnostics expose only allowlisted error category fields', () => {
  assert.deepEqual(safeOidcErrorDetails({name: 'ResponseBodyError', status: 400, error: 'invalid_grant', error_description: 'secret payload'}), {
    type: 'ResponseBodyError', status: 400, oauthCode: 'invalid_grant',
  })
  assert.deepEqual(safeOidcErrorDetails({name: 'Error', status: 503, error: 'sensitive provider text'}), {
    type: 'OtherError', status: 503, oauthCode: 'none',
  })
})

test('OIDC provider failures are classified into sanitized boundary categories without leaking details', () => {
  // 1. Provider unavailable
  assert.equal(
    classifyOidcProviderError(Object.assign(new TypeError('fetch failed'), {cause: Object.assign(new Error('connect ECONNREFUSED 10.233.64.158:8443'), {code: 'ECONNREFUSED'})})),
    'oidc_provider_unavailable',
  )
  assert.equal(classifyOidcProviderError(Object.assign(new Error('timed out'), {name: 'TimeoutError'})), 'oidc_provider_unavailable')

  // 2. DNS failure
  assert.equal(
    classifyOidcProviderError(Object.assign(new TypeError('fetch failed'), {cause: Object.assign(new Error('getaddrinfo ENOTFOUND keycloak.internal'), {code: 'ENOTFOUND'})})),
    'oidc_dns_failed',
  )

  // 3. TLS trust failure
  assert.equal(
    classifyOidcProviderError(Object.assign(new TypeError('fetch failed'), {cause: Object.assign(new Error('unable to verify'), {code: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE'})})),
    'oidc_tls_failed',
  )
  assert.equal(
    classifyOidcProviderError({name: 'OutboundProxyError', code: 'proxy_tls_failed', status: 0}),
    'oidc_tls_failed',
  )

  // 4. Issuer mismatch
  assert.equal(
    classifyOidcProviderError({name: 'OperationProcessingError', code: 'OAUTH_JSON_ATTRIBUTE_COMPARISON_FAILED', message: 'unexpected "issuer" value'}),
    'oidc_issuer_mismatch',
  )

  // 5. Proxy failure
  assert.equal(
    classifyOidcProviderError({name: 'OutboundProxyError', code: 'proxy_authentication_failed', status: 407}),
    'proxy_auth_failed',
  )
  assert.equal(
    classifyOidcProviderError({name: 'OutboundProxyError', code: 'proxy_unreachable', status: 502}),
    'oidc_proxy_failed',
  )

  // 6. Provider rejection
  assert.equal(
    classifyOidcProviderError({name: 'ResponseBodyError', status: 400, error: 'invalid_client', error_description: 'secret'}),
    'oidc_provider_rejected',
  )
  assert.equal(
    classifyOidcProviderError({name: 'AuthorizationResponseError', error: 'access_denied'}),
    'oidc_provider_rejected',
  )

  // 7. Unknown provider error fallback
  assert.equal(
    classifyOidcProviderError(new Error('unclassified internal token=abc')),
    'oidc_unavailable',
  )
  assert.equal(classifyOidcProviderError('non-object'), 'oidc_unavailable')

  // 8. Node 22 AggregateError with code only on child errors
  const agg = new AggregateError([Object.assign(new Error('dns failed'), {code: 'ENOTFOUND'})], '')
  assert.equal(classifyOidcProviderError(Object.assign(new TypeError('fetch failed'), {cause: agg})), 'oidc_dns_failed')
})

test('OIDC classification handles real openid-client and Node.js discovery error shapes', async () => {
  // Real ECONNREFUSED against a closed loopback port
  const server = http.createServer()
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const {port} = server.address()
  await new Promise(resolve => server.close(resolve))

  await assert.rejects(
    () => discoverOIDC(`https://127.0.0.1:${port}/realms/kordex`, 'kordex-dashboard'),
    error => {
      assert.equal(classifyOidcProviderError(error), 'oidc_provider_unavailable')
      return true
    },
  )

  // Real openid-client ClientError on issuer mismatch
  await assert.rejects(
    () => discoverOIDC('https://issuer.example/realms/expected', 'kordex-dashboard', async () =>
      new Response(JSON.stringify({issuer: 'https://issuer.example/realms/wrong'}), {status: 200, headers: {'content-type': 'application/json'}}),
    ),
    error => {
      assert.equal(classifyOidcProviderError(error), 'oidc_issuer_mismatch')
      return true
    },
  )

  // Real openid-client ClientError on HTTP 400 provider rejection
  await assert.rejects(
    () => discoverOIDC('https://issuer.example/realms/expected', 'kordex-dashboard', async () =>
      new Response(JSON.stringify({error: 'invalid_request'}), {status: 400, headers: {'content-type': 'application/json'}}),
    ),
    error => {
      assert.equal(classifyOidcProviderError(error), 'oidc_provider_rejected')
      assert.equal(safeOidcErrorDetails(error).status, 400)
      return true
    },
  )

  // Real openid-client ClientError on HTTP 503 provider unavailable
  await assert.rejects(
    () => discoverOIDC('https://issuer.example/realms/expected', 'kordex-dashboard', async () =>
      new Response('temporarily down', {status: 503, headers: {'content-type': 'text/plain'}}),
    ),
    error => {
      assert.equal(classifyOidcProviderError(error), 'oidc_provider_unavailable')
      assert.equal(safeOidcErrorDetails(error).status, 503)
      return true
    },
  )
})

test('session cookies are encrypted by the caller and HTTP-only with local HTTP policy', () => {
  assert.deepEqual(sessionCookieOptions('http://127.0.0.1:3000', 'development', 120), {
    httpOnly: true, secure: false, sameSite: 'lax', path: '/', maxAge: 120,
  })
  assert.equal(sessionCookieOptions('https://dashboard.example', 'production', 120).secure, true)
  assert.throws(() => sessionCookieOptions('http://dashboard.example', 'production', 120), /must use HTTPS/)
})

test('ID-token mode stays compatible and rejects access-only settings', () => {
  assert.deepEqual(resolveApiTokenContract(), { mode: 'id_token', scopes: [] })
  assert.deepEqual(resolveApiTokenContract('id_token', ''), { mode: 'id_token', scopes: [] })
  assert.throws(() => resolveApiTokenContract('id_token', 'kordex.read'), /requires access-token mode/)
})

test('access-token mode requires unique valid scopes', () => {
  assert.deepEqual(resolveApiTokenContract('access_token', 'kordex.read kordex.operate'), {
    mode: 'access_token', scopes: ['kordex.read', 'kordex.operate'],
  })
  assert.throws(() => resolveApiTokenContract('access_token', ''), /is required/)
  assert.throws(() => resolveApiTokenContract('access_token', 'kordex.read kordex.read'), /unique/)
  assert.throws(() => resolveApiTokenContract('access_token', 'bad"scope'), /valid OAuth scope/)
  assert.throws(() => resolveApiTokenContract('jwt', 'kordex.read'), /must be id_token or access_token/)
})

test('API bearer selection uses access token while retaining ID token for claims', () => {
  assert.deepEqual(selectApiBearerToken('access_token', {
    id_token: 'signed-id-token', access_token: 'signed-api-token', token_type: 'bearer',
  }), { token: 'signed-api-token', identityToken: 'signed-id-token' })
  assert.deepEqual(selectApiBearerToken('id_token', {
    id_token: 'signed-id-token', access_token: 'unused-token', token_type: 'bearer',
  }), { token: 'signed-id-token', identityToken: 'signed-id-token' })
  assert.throws(() => selectApiBearerToken('access_token', {
    id_token: 'signed-id-token', access_token: 'signed-api-token', token_type: 'dpop',
  }), /bearer access token/)
  assert.throws(() => selectApiBearerToken('access_token', { id_token: 'signed-id-token' }), /bearer access token/)
})
