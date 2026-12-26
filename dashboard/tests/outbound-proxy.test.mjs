import assert from 'node:assert/strict'
import {execFile, execFileSync} from 'node:child_process'
import fs from 'node:fs/promises'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import {test} from 'node:test'
import {promisify} from 'node:util'
import * as oidc from 'openid-client'
import {exportJWK, generateKeyPair, SignJWT} from 'jose'
import {callbackAuthorizationOptions, canonicalCallbackURL, safeOidcErrorDetails, safeProxyErrorCode} from '../src/lib/oidc-contract.ts'
import {discoverEndSessionEndpoint, discoverOIDC} from '../src/lib/oidc-provider.ts'
import {createOutboundFetch, MAX_CACHED_PROXY_AGENTS, OutboundProxyError, resolveProxyForURL, shouldBypassProxy} from '../src/lib/outbound-http.ts'
import {fetchManagementNoRedirect, proxyManagementRequest} from '../src/lib/proxy.ts'

const execFileAsync = promisify(execFile)

async function createEnterprisePKI() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'kordex-proxy-pki-'))
  const runOpenSSL = (args) => execFileSync('openssl', args, {cwd: dir, stdio: 'pipe'})

  const writeExt = async (name, content) => {
    const file = path.join(dir, name)
    await fs.writeFile(file, content, 'utf8')
    return file
  }

  runOpenSSL(['req', '-x509', '-newkey', 'rsa:2048', '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '2', '-nodes', '-subj', '/CN=Kordex Test Enterprise CA'])
  runOpenSSL(['req', '-x509', '-newkey', 'rsa:2048', '-keyout', 'untrusted-ca.key', '-out', 'untrusted-ca.crt', '-days', '2', '-nodes', '-subj', '/CN=Untrusted Rogue CA'])

  const signLeaf = async (prefix, caPrefix, san) => {
    const ext = await writeExt(`${prefix}.ext`, `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=${san}\n`)
    runOpenSSL(['req', '-newkey', 'rsa:2048', '-keyout', `${prefix}.key`, '-out', `${prefix}.csr`, '-nodes', '-subj', `/CN=${prefix}.test`])
    runOpenSSL(['x509', '-req', '-in', `${prefix}.csr`, '-CA', `${caPrefix}.crt`, '-CAkey', `${caPrefix}.key`, '-CAcreateserial', '-out', `${prefix}.crt`, '-days', '2', '-extfile', ext])
    return {
      key: await fs.readFile(path.join(dir, `${prefix}.key`)),
      cert: await fs.readFile(path.join(dir, `${prefix}.crt`)),
    }
  }

  const trustedLeaf = await signLeaf('idp', 'ca', 'IP:127.0.0.1,DNS:localhost')
  const trustedProxy = await signLeaf('proxy', 'ca', 'IP:127.0.0.1,DNS:localhost')
  const untrustedProxy = await signLeaf('untrusted-proxy', 'untrusted-ca', 'IP:127.0.0.1,DNS:localhost')
  const wrongHostLeaf = await signLeaf('wrong-host', 'ca', 'DNS:other-host.example.test')

  return {
    dir,
    caPath: path.join(dir, 'ca.crt'),
    caPem: await fs.readFile(path.join(dir, 'ca.crt')),
    trustedLeaf,
    trustedProxy,
    untrustedProxy,
    wrongHostLeaf,
    cleanup: () => fs.rm(dir, {recursive: true, force: true}),
  }
}

async function createOIDCServer(tlsCreds, overrides = {}) {
  const {privateKey, publicKey} = await generateKeyPair('RS256')
  const publicJWK = await exportJWK(publicKey)
  Object.assign(publicJWK, {kid: 'proxy-test-key', use: 'sig', alg: 'RS256'})

  const requests = []
  let connectionCount = 0
  let issuer = ''
  const clientId = 'kordex-dashboard'
  const nonce = 'nonce-proxy-test'

  const server = https.createServer({key: tlsCreds.key, cert: tlsCreds.cert}, async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const body = Buffer.concat(chunks).toString('utf8')
    requests.push({method: req.method, url: req.url, headers: {...req.headers}, body})

    const advertisedIssuer = overrides.metadataIssuer ?? issuer
    if (req.url === '/realms/kordex/.well-known/openid-configuration') {
      if (overrides.redirectDiscovery) {
        res.writeHead(302, {location: 'https://evil.example/metadata'})
        res.end()
        return
      }
      res.writeHead(200, {'content-type': 'application/json'})
      res.end(JSON.stringify({
        issuer: advertisedIssuer,
        authorization_endpoint: `${issuer}/protocol/openid-connect/auth`,
        token_endpoint: `${issuer}/protocol/openid-connect/token`,
        jwks_uri: `${issuer}/protocol/openid-connect/certs`,
        end_session_endpoint: `${issuer}/protocol/openid-connect/logout`,
        response_types_supported: ['code'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256'],
        token_endpoint_auth_methods_supported: ['none'],
      }))
      return
    }
    if (req.url === '/realms/kordex/protocol/openid-connect/certs') {
      res.writeHead(200, {'content-type': 'application/json'})
      res.end(JSON.stringify({keys: [publicJWK]}))
      return
    }
    if (req.url === '/realms/kordex/protocol/openid-connect/token') {
      const idToken = await new SignJWT({nonce})
        .setProtectedHeader({alg: 'RS256', kid: 'proxy-test-key'})
        .setIssuer(overrides.tokenIssuer ?? issuer)
        .setSubject('oidc-proxy-user')
        .setAudience(clientId)
        .setIssuedAt()
        .setExpirationTime(Math.floor(Date.now() / 1000) + 300)
        .sign(privateKey)
      res.writeHead(200, {'content-type': 'application/json'})
      res.end(JSON.stringify({
        access_token: 'fixture-access-token',
        token_type: 'Bearer',
        expires_in: 300,
        id_token: idToken,
      }))
      return
    }
    res.writeHead(404)
    res.end()
  })
  server.on('connection', () => { connectionCount += 1 })

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const {port} = server.address()
  issuer = `https://127.0.0.1:${port}/realms/kordex`

  return {
    issuer,
    port,
    clientId,
    nonce,
    requests,
    get connectionCount() { return connectionCount },
    close: () => new Promise((resolve) => {
      server.closeAllConnections?.()
      server.close(resolve)
    }),
  }
}

async function createForwardProxy(options = {}) {
  const events = []
  const expectedAuth = options.credentials
    ? `Basic ${Buffer.from(`${options.credentials.user}:${options.credentials.pass}`).toString('base64')}`
    : null

  const handleRequest = (req, res) => {
    events.push({type: 'request', method: req.method, url: req.url, headers: {...req.headers}})
    if (expectedAuth && req.headers['proxy-authorization'] !== expectedAuth) {
      res.writeHead(407, {'proxy-authenticate': 'Basic realm="corp-proxy"'})
      res.end('proxy-secret-diagnostic-body-must-not-leak')
      return
    }
    const target = new URL(req.url)
    const upstream = http.request({
      host: target.hostname,
      port: Number(target.port) || 80,
      method: req.method,
      path: `${target.pathname}${target.search}`,
      headers: {...req.headers, 'proxy-authorization': undefined},
    }, (upRes) => {
      res.writeHead(upRes.statusCode ?? 502, upRes.headers)
      upRes.pipe(res)
    })
    upstream.on('error', () => {
      res.writeHead(502)
      res.end()
    })
    req.pipe(upstream)
  }

  const sockets = new Set()
  const server = options.tls
    ? https.createServer({key: options.tls.key, cert: options.tls.cert}, handleRequest)
    : http.createServer(handleRequest)
  server.on('connection', (socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
  })
  server.on('secureConnection', (socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
  })

  server.on('connect', (req, clientSocket, head) => {
    sockets.add(clientSocket)
    clientSocket.on('close', () => sockets.delete(clientSocket))
    events.push({type: 'connect', url: req.url, headers: {...req.headers}})
    if (expectedAuth && req.headers['proxy-authorization'] !== expectedAuth) {
      clientSocket.write('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="corp-proxy"\r\nContent-Length: 41\r\n\r\nproxy-secret-diagnostic-body-must-not-leak')
      clientSocket.end()
      return
    }
    const [host, portStr] = req.url.split(':')
    const serverSocket = net.connect(Number(portStr), host, () => {
      sockets.add(serverSocket)
      serverSocket.on('close', () => sockets.delete(serverSocket))
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length > 0) serverSocket.write(head)
      serverSocket.pipe(clientSocket)
      clientSocket.pipe(serverSocket)
    })
    serverSocket.on('error', () => clientSocket.destroy())
    clientSocket.on('error', () => serverSocket.destroy())
  })

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const {port} = server.address()
  const scheme = options.tls ? 'https' : 'http'
  const url = `${scheme}://127.0.0.1:${port}`

  return {
    url,
    port,
    events,
    close: () => new Promise((resolve) => {
      for (const socket of sockets) socket.destroy()
      server.closeAllConnections?.()
      server.close(resolve)
    }),
  }
}

async function closedLocalPort() {
  const server = net.createServer()
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const {port} = server.address()
  await new Promise((resolve) => server.close(resolve))
  return port
}

test('proxy env contract covers precedence, empty values, loopback, IPv4/IPv6, CIDR, suffixes, ports, wildcards, and K8s services', () => {
  // Uppercase takes precedence over lowercase (matching Go net/http.ProxyFromEnvironment)
  assert.equal(
    resolveProxyForURL('https://idp.example.com/.well-known/openid-configuration', {
      HTTPS_PROXY: 'http://upper-proxy.corp:8080',
      https_proxy: 'http://lower-proxy.corp:8080',
    })?.href,
    'http://upper-proxy.corp:8080/',
  )
  assert.equal(
    resolveProxyForURL('https://idp.example.com/.well-known/openid-configuration', {
      HTTPS_PROXY: '   ',
      https_proxy: 'http://lower-proxy.corp:8080',
    })?.href,
    'http://lower-proxy.corp:8080/',
  )
  assert.equal(
    resolveProxyForURL('http://api.example.com/v1/organizations', {
      HTTP_PROXY: 'http://upper-http.corp:3128',
      http_proxy: 'http://lower-http.corp:3128',
    })?.href,
    'http://upper-http.corp:3128/',
  )
  assert.equal(
    resolveProxyForURL('http://api.example.com/v1/organizations', {
      HTTP_PROXY: '',
      http_proxy: 'http://lower-http.corp:3128',
    })?.href,
    'http://lower-http.corp:3128/',
  )
  // HTTPS target does not silently fall back to HTTP_PROXY
  assert.equal(
    resolveProxyForURL('https://idp.example.com', {HTTP_PROXY: 'http://only-http.corp:3128'}),
    null,
  )
  // Ordinary installation with empty proxy env stays direct
  assert.equal(resolveProxyForURL('https://idp.example.com', {}), null)
  assert.equal(resolveProxyForURL('https://idp.example.com', {HTTPS_PROXY: '', HTTP_PROXY: '', NO_PROXY: ''}), null)

  // NO_PROXY takes precedence over no_proxy
  assert.equal(
    resolveProxyForURL('https://kordex-api.kordex-management.svc.cluster.local/v1/summary', {
      HTTPS_PROXY: 'http://proxy.corp:3128',
      NO_PROXY: '.svc,.svc.cluster.local',
      no_proxy: 'other.example',
    }),
    null,
  )
  assert.equal(
    resolveProxyForURL('https://idp.example.com', {
      HTTPS_PROXY: 'http://proxy.corp:3128',
      NO_PROXY: 'other.example',
      no_proxy: 'idp.example.com',
    })?.href,
    'http://proxy.corp:3128/',
  )

  // Loopback is bypassed only when listed in NO_PROXY (intentional documented difference from Go)
  assert.equal(
    resolveProxyForURL('https://127.0.0.1:8443/realms/kordex', {HTTPS_PROXY: 'http://proxy.corp:3128'})?.href,
    'http://proxy.corp:3128/',
  )
  assert.equal(
    resolveProxyForURL('https://localhost:8443/realms/kordex', {
      HTTPS_PROXY: 'http://proxy.corp:3128',
      NO_PROXY: 'localhost,127.0.0.1,::1',
    }),
    null,
  )
  assert.equal(
    resolveProxyForURL('https://[::1]:8443/realms/kordex', {
      HTTPS_PROXY: 'http://proxy.corp:3128',
      NO_PROXY: 'localhost,127.0.0.1,::1',
    }),
    null,
  )

  // NO_PROXY matching rules: suffixes, exact, trailing-dot FQDN, K8s services, ports, IPv4/IPv6, CIDR, wildcard
  assert.equal(shouldBypassProxy(new URL('https://kordex-api.kordex-management.svc.cluster.local:8443'), '.svc.cluster.local'), true)
  assert.equal(shouldBypassProxy(new URL('https://kordex-api.kordex-management.svc'), '.svc'), true)
  assert.equal(shouldBypassProxy(new URL('https://evilsvc.cluster.local'), '.svc.cluster.local'), false)
  assert.equal(shouldBypassProxy(new URL('https://idp.example.com.'), 'idp.example.com'), true)
  assert.equal(shouldBypassProxy(new URL('https://api.internal:8443'), 'api.internal:8443'), true)
  assert.equal(shouldBypassProxy(new URL('https://api.internal:9443'), 'api.internal:8443'), false)
  assert.equal(shouldBypassProxy(new URL('https://10.96.0.15/v1/summary'), '10.0.0.0/8'), true)
  assert.equal(shouldBypassProxy(new URL('https://11.0.0.1/v1/summary'), '10.0.0.0/8'), false)
  assert.equal(shouldBypassProxy(new URL('https://127.0.0.1:8080/v1/summary'), '127.0.0.0/8'), true)
  assert.equal(shouldBypassProxy(new URL('https://[::1]:8443/v1/summary'), '[::1]:8443'), true)
  assert.equal(shouldBypassProxy(new URL('https://[::1]:9443/v1/summary'), '[::1]:8443'), false)
  assert.equal(shouldBypassProxy(new URL('https://[fd00::12]/v1/summary'), 'fc00::/7'), true)
  assert.equal(shouldBypassProxy(new URL('https://anything.example.com'), '*'), true)

  // Required proxy with empty values fails closed unless destination matches NO_PROXY
  assert.throws(
    () => resolveProxyForURL('https://idp.example.com', {KORDEX_PROXY_REQUIRED: 'true', HTTPS_PROXY: '', HTTP_PROXY: '', NO_PROXY: '.svc,.cluster.local'}),
    (error) => error instanceof OutboundProxyError && error.code === 'invalid_proxy_configuration',
  )
  assert.equal(
    resolveProxyForURL('https://kordex-api.kordex-management.svc.cluster.local', {
      KORDEX_PROXY_REQUIRED: 'true',
      HTTPS_PROXY: '',
      NO_PROXY: '.svc,.cluster.local',
    }),
    null,
  )

  // Invalid proxy URLs fail closed without leaking credentials
  for (const badProxy of [
    'socks5://alice:super-secret@proxy.corp:1080',
    'not-a-valid-url',
    'http://alice:super-secret@proxy.corp:3128/extra-path',
    'http://alice:super-secret@proxy.corp:3128?q=1',
  ]) {
    assert.throws(
      () => resolveProxyForURL('https://idp.example.com', {HTTPS_PROXY: badProxy}),
      (error) => {
        assert.ok(error instanceof OutboundProxyError)
        assert.equal(error.code, 'invalid_proxy_configuration')
        assert.equal(error.message.includes('super-secret'), false)
        return true
      },
    )
  }
})

test('direct OIDC discovery, token exchange, JWKS, and logout discovery remain functional without a proxy', async () => {
  const pki = await createEnterprisePKI()
  const idp = await createOIDCServer(pki.trustedLeaf)
  try {
    const fetcher = createOutboundFetch({env: {}, ca: pki.caPem})
    const config = await discoverOIDC(idp.issuer, idp.clientId, fetcher)
    const verifier = 'v'.repeat(43)
    const state = 'direct-state'
    const incoming = new URL(`http://127.0.0.1:3000/api/auth/callback?code=direct-code&state=${state}`)
    const tokens = await oidc.authorizationCodeGrant(
      config,
      canonicalCallbackURL(incoming, 'http://127.0.0.1:3000'),
      callbackAuthorizationOptions(state, idp.nonce, verifier),
    )
    assert.ok(tokens.id_token)
    const endSession = await discoverEndSessionEndpoint(idp.issuer, fetcher)
    assert.equal(endSession, `${idp.issuer}/protocol/openid-connect/logout`)
    assert.ok(idp.requests.some((r) => r.url.endsWith('/.well-known/openid-configuration')))
    assert.ok(idp.requests.some((r) => r.url.endsWith('/protocol/openid-connect/token')))
    assert.ok(idp.requests.some((r) => r.url.endsWith('/protocol/openid-connect/certs')))
  } finally {
    await idp.close()
    await pki.cleanup()
  }
})

test('OIDC discovery, token exchange, JWKS retrieval, and logout discovery succeed through an authenticated forward proxy', async () => {
  const pki = await createEnterprisePKI()
  const idp = await createOIDCServer(pki.trustedLeaf)
  const proxy = await createForwardProxy({credentials: {user: 'svc-dash', pass: 'p@ss:word/123'}})
  try {
    const proxyURL = `http://svc-dash:${encodeURIComponent('p@ss:word/123')}@127.0.0.1:${proxy.port}`
    const fetcher = createOutboundFetch({env: {HTTPS_PROXY: proxyURL}, ca: pki.caPem})

    const config = await discoverOIDC(idp.issuer, idp.clientId, fetcher)
    const verifier = 'p'.repeat(43)
    const state = 'proxied-state'
    const incoming = new URL(`http://127.0.0.1:3000/api/auth/callback?code=proxied-code&state=${state}`)
    const tokens = await oidc.authorizationCodeGrant(
      config,
      canonicalCallbackURL(incoming, 'http://127.0.0.1:3000'),
      callbackAuthorizationOptions(state, idp.nonce, verifier),
    )
    assert.ok(tokens.id_token)

    const endSession = await discoverEndSessionEndpoint(idp.issuer, fetcher)
    assert.equal(endSession, `${idp.issuer}/protocol/openid-connect/logout`)

    // undici ProxyAgent pools keep-alive CONNECT tunnels: every TCP connection to
    // the IdP must correspond to an authenticated CONNECT tunnel through the proxy.
    const connects = proxy.events.filter((e) => e.type === 'connect')
    assert.ok(connects.length >= 1, `expected >= 1 proxied CONNECT tunnel, got ${connects.length}`)
    assert.equal(idp.connectionCount, connects.length, 'every IdP connection must arrive through the proxy')
    for (const c of connects) {
      assert.equal(c.url, `127.0.0.1:${idp.port}`)
      assert.match(c.headers['proxy-authorization'] ?? '', /^Basic /)
      assert.equal('authorization' in c.headers, false)
      assert.equal('cookie' in c.headers, false)
    }
    assert.equal(idp.requests.filter((r) => r.url.endsWith('/.well-known/openid-configuration')).length, 2)
    assert.ok(idp.requests.some((r) => r.url.endsWith('/protocol/openid-connect/certs')))
    assert.ok(idp.requests.some((r) => r.url.endsWith('/protocol/openid-connect/token')))
  } finally {
    await proxy.close()
    await idp.close()
    await pki.cleanup()
  }
})

test('NO_PROXY intentionally permits direct Hub API connections with zero proxy attempts', async () => {
  const pki = await createEnterprisePKI()
  const proxy = await createForwardProxy()
  const hubRequests = []
  let hubConnections = 0
  const hub = https.createServer({key: pki.trustedLeaf.key, cert: pki.trustedLeaf.cert}, (req, res) => {
    hubRequests.push({url: req.url, auth: req.headers.authorization})
    res.writeHead(200, {'content-type': 'application/json'})
    res.end(JSON.stringify({items: []}))
  })
  hub.on('connection', () => { hubConnections += 1 })
  await new Promise((resolve) => hub.listen(0, '127.0.0.1', resolve))
  const hubPort = hub.address().port

  try {
    const fetcher = createOutboundFetch({
      env: {
        KORDEX_PROXY_REQUIRED: 'true',
        HTTPS_PROXY: proxy.url,
        NO_PROXY: `127.0.0.1:${hubPort},.svc,.cluster.local`,
      },
      ca: pki.caPem,
    })
    const response = await fetchManagementNoRedirect(
      `https://127.0.0.1:${hubPort}/v1/organizations`,
      {headers: {authorization: 'Bearer internal-hub-token'}},
      fetcher,
    )
    assert.equal(response.status, 200)
    assert.equal(hubConnections, 1)
    assert.equal(hubRequests.length, 1)
    assert.equal(hubRequests[0].auth, 'Bearer internal-hub-token')
    assert.equal(proxy.events.length, 0)
  } finally {
    await new Promise((resolve) => {
      hub.closeAllConnections?.()
      hub.close(resolve)
    })
    await proxy.close()
    await pki.cleanup()
  }
})

test('proxy failures (empty required, invalid URL, unreachable, 407 auth, untrusted proxy CA) fail closed with ZERO direct target connections', async () => {
  const pki = await createEnterprisePKI()
  const idp = await createOIDCServer(pki.trustedLeaf)
  const authProxy = await createForwardProxy({credentials: {user: 'real-user', pass: 'real-pass'}})
  const untrustedHttpsProxy = await createForwardProxy({tls: pki.untrustedProxy})
  const unreachablePort = await closedLocalPort()

  try {
    const cases = [
      {
        name: 'empty required proxy config',
        env: {KORDEX_PROXY_REQUIRED: 'true', HTTPS_PROXY: '', HTTP_PROXY: '', NO_PROXY: '.svc,.cluster.local'},
        expectedCode: 'invalid_proxy_configuration',
      },
      {
        name: 'invalid proxy URL',
        env: {HTTPS_PROXY: 'socks5://user:pass@127.0.0.1:1080'},
        expectedCode: 'invalid_proxy_configuration',
      },
      {
        name: 'unreachable proxy',
        env: {HTTPS_PROXY: `http://127.0.0.1:${unreachablePort}`},
        expectedCode: 'proxy_unreachable',
      },
      {
        name: 'proxy authentication failure (407)',
        env: {HTTPS_PROXY: `http://wrong:bad-secret@127.0.0.1:${authProxy.port}`},
        expectedCode: 'proxy_authentication_failed',
      },
      {
        name: 'untrusted HTTPS proxy CA',
        env: {HTTPS_PROXY: untrustedHttpsProxy.url},
        expectedCode: 'proxy_tls_failed',
      },
    ]

    for (const tc of cases) {
      const beforeConns = idp.connectionCount
      const beforeReqs = idp.requests.length
      const fetcher = createOutboundFetch({env: tc.env, ca: pki.caPem})

      await assert.rejects(
        discoverOIDC(idp.issuer, idp.clientId, fetcher),
        (error) => {
          assert.equal(safeProxyErrorCode(error), tc.expectedCode, `${tc.name}: unexpected proxy error code`)
          return true
        },
      )
      await assert.rejects(
        discoverEndSessionEndpoint(idp.issuer, fetcher),
        (error) => {
          assert.equal(safeProxyErrorCode(error), tc.expectedCode, `${tc.name}: logout unexpected proxy error code`)
          return true
        },
      )
      assert.equal(idp.connectionCount, beforeConns, `${tc.name}: direct TCP connection to IdP must NEVER be attempted`)
      assert.equal(idp.requests.length, beforeReqs, `${tc.name}: direct HTTP request to IdP must NEVER be attempted`)
    }
  } finally {
    await untrustedHttpsProxy.close()
    await authProxy.close()
    await idp.close()
    await pki.cleanup()
  }
})

test('HTTPS proxy with untrusted CA fails closed and trusted enterprise CA succeeds via NODE_EXTRA_CA_CERTS', async () => {
  const pki = await createEnterprisePKI()
  const idp = await createOIDCServer(pki.trustedLeaf)
  const untrustedHttpsProxy = await createForwardProxy({tls: pki.untrustedProxy})
  const trustedHttpsProxy = await createForwardProxy({tls: pki.trustedProxy})
  const wrongHostIdp = await createOIDCServer(pki.wrongHostLeaf)
  try {
    // 1. Untrusted HTTPS proxy CA fails closed with zero direct target connections
    const fetcherWithTrustedOnly = createOutboundFetch({
      env: {HTTPS_PROXY: untrustedHttpsProxy.url},
      ca: pki.caPem,
    })
    await assert.rejects(
      discoverOIDC(idp.issuer, idp.clientId, fetcherWithTrustedOnly),
      (error) => safeProxyErrorCode(error) === 'proxy_tls_failed',
    )
    assert.equal(idp.connectionCount, 0)

    // 2. Hostname mismatch on target certificate behind proxy fails closed
    const fetcherTrustedProxy = createOutboundFetch({
      env: {HTTPS_PROXY: trustedHttpsProxy.url},
      ca: pki.caPem,
    })
    await assert.rejects(
      discoverOIDC(wrongHostIdp.issuer, wrongHostIdp.clientId, fetcherTrustedProxy),
      (error) => {
        let cur = error
        while (cur && typeof cur === 'object') {
          if (Reflect.get(cur, 'code') === 'ERR_TLS_CERT_ALTNAME_INVALID') return true
          cur = Reflect.get(cur, 'cause')
        }
        return false
      },
    )

    // 3. Real Node.js child process with NODE_EXTRA_CA_CERTS succeeds through HTTPS proxy -> HTTPS IdP
    const childScript = `
      import {discoverEndSessionEndpoint, discoverOIDC} from './src/lib/oidc-provider.ts'
      const config = await discoverOIDC(process.env.TEST_ISSUER, 'kordex-dashboard')
      const endSession = await discoverEndSessionEndpoint(process.env.TEST_ISSUER)
      console.log(JSON.stringify({issuer: config.serverMetadata().issuer, endSession}))
    `
    const {stdout} = await execFileAsync(
      process.execPath,
      ['--experimental-strip-types', '--input-type=module', '-e', childScript],
      {
        cwd: path.resolve(import.meta.dirname, '..'),
        env: {
          PATH: process.env.PATH,
          NODE_EXTRA_CA_CERTS: pki.caPath,
          HTTPS_PROXY: trustedHttpsProxy.url,
          TEST_ISSUER: idp.issuer,
        },
        timeout: 15000,
      },
    )
    const result = JSON.parse(stdout.trim())
    assert.equal(result.issuer, idp.issuer)
    assert.equal(result.endSession, `${idp.issuer}/protocol/openid-connect/logout`)
    assert.ok(trustedHttpsProxy.events.some((e) => e.type === 'connect' && e.url === `127.0.0.1:${idp.port}`))

    // 4. Real Node.js child process WITHOUT NODE_EXTRA_CA_CERTS fails closed against the same enterprise CA
    const connsBefore = idp.connectionCount
    await assert.rejects(
      execFileAsync(
        process.execPath,
        ['--experimental-strip-types', '--input-type=module', '-e', childScript],
        {
          cwd: path.resolve(import.meta.dirname, '..'),
          env: {
            PATH: process.env.PATH,
            HTTPS_PROXY: trustedHttpsProxy.url,
            TEST_ISSUER: idp.issuer,
          },
          timeout: 15000,
        },
      ),
    )
    assert.equal(idp.connectionCount, connsBefore)
  } finally {
    await wrongHostIdp.close()
    await trustedHttpsProxy.close()
    await untrustedHttpsProxy.close()
    await idp.close()
    await pki.cleanup()
  }
})

test('incorrect OIDC issuer and discovery redirects remain rejected through the proxy', async () => {
  const pki = await createEnterprisePKI()
  const badMetaIdp = await createOIDCServer(pki.trustedLeaf, {metadataIssuer: 'https://attacker.example/realms/kordex'})
  const badTokenIdp = await createOIDCServer(pki.trustedLeaf, {tokenIssuer: 'https://attacker.example/realms/kordex'})
  const redirectIdp = await createOIDCServer(pki.trustedLeaf, {redirectDiscovery: true})
  const proxy = await createForwardProxy()
  try {
    const fetcher = createOutboundFetch({env: {HTTPS_PROXY: proxy.url}, ca: pki.caPem})
    await assert.rejects(discoverOIDC(badMetaIdp.issuer, badMetaIdp.clientId, fetcher))
    await assert.rejects(discoverEndSessionEndpoint(badMetaIdp.issuer, fetcher))
    await assert.rejects(discoverEndSessionEndpoint(redirectIdp.issuer, fetcher))

    const config = await discoverOIDC(badTokenIdp.issuer, badTokenIdp.clientId, fetcher)
    const verifier = 'x'.repeat(43)
    const state = 'bad-iss-state'
    const incoming = new URL(`http://127.0.0.1:3000/api/auth/callback?code=code&state=${state}`)
    await assert.rejects(
      oidc.authorizationCodeGrant(
        config,
        canonicalCallbackURL(incoming, 'http://127.0.0.1:3000'),
        callbackAuthorizationOptions(state, badTokenIdp.nonce, verifier),
      ),
    )
  } finally {
    await proxy.close()
    await redirectIdp.close()
    await badTokenIdp.close()
    await badMetaIdp.close()
    await pki.cleanup()
  }
})

test('proxy authentication failure produces an actionable sanitized error without leaking credentials', async () => {
  const pki = await createEnterprisePKI()
  const idp = await createOIDCServer(pki.trustedLeaf)
  const proxy = await createForwardProxy({credentials: {user: 'real-user', pass: 'real-pass'}})
  const secretPass = 'super-sensitive-proxy-password-98765'
  const badProxyURL = `http://wrong-user:${secretPass}@127.0.0.1:${proxy.port}`
  try {
    const fetcher = createOutboundFetch({env: {HTTPS_PROXY: badProxyURL}, ca: pki.caPem})
    let capturedError
    try {
      await discoverOIDC(idp.issuer, idp.clientId, fetcher)
    } catch (error) {
      capturedError = error
    }
    assert.ok(capturedError instanceof Error)
    assert.equal(safeProxyErrorCode(capturedError), 'proxy_authentication_failed')
    assert.deepEqual(safeOidcErrorDetails(capturedError), {
      type: 'OutboundProxyError',
      status: 407,
      oauthCode: 'none',
    })
    assert.equal(idp.connectionCount, 0)
    const cause = Reflect.get(capturedError, 'cause')
    assert.ok(cause instanceof OutboundProxyError)
    assert.equal(cause.code, 'proxy_authentication_failed')
    assert.equal(cause.status, 407)
    const serialized = `${capturedError.message}\n${capturedError.stack ?? ''}\n${cause.message}\n${cause.stack ?? ''}`
    assert.equal(serialized.includes(secretPass), false)
    assert.equal(serialized.includes('wrong-user'), false)
    assert.equal(serialized.includes('proxy-secret-diagnostic-body-must-not-leak'), false)

    // Logout discovery through failing proxy returns the same sanitized error
    await assert.rejects(discoverEndSessionEndpoint(idp.issuer, fetcher), (error) => {
      assert.ok(error instanceof OutboundProxyError)
      assert.equal(error.code, 'proxy_authentication_failed')
      assert.equal(error.message.includes(secretPass), false)
      return true
    })

    // Management proxy returns sanitized 502 error without leaking proxy credentials
    const org = '80bd80f9-f097-4474-86f4-b80986fd5423'
    const proxyRes = await proxyManagementRequest(
      new Request('https://dashboard.example/api/kordex/nodes'),
      ['nodes'],
      {
        appURL: () => 'https://dashboard.example',
        apiURL: () => `https://127.0.0.1:${idp.port}`,
        getSession: async () => ({token: 'hub-secret-token', organizationID: org}),
        fetch: fetcher,
      },
    )
    assert.equal(proxyRes.status, 502)
    const body = await proxyRes.json()
    assert.equal(body.error, 'outbound_proxy_authentication_failed')
    assert.equal(JSON.stringify(body).includes(secretPass), false)
    assert.equal(JSON.stringify(body).includes('hub-secret-token'), false)
    assert.equal(idp.connectionCount, 0)
  } finally {
    await proxy.close()
    await idp.close()
    await pki.cleanup()
  }
})

test('internal credentials are refused over plaintext HTTP proxies and proxy config is never exposed to client code', async () => {
  const proxy = await createForwardProxy()
  try {
    const fetcher = createOutboundFetch({env: {HTTP_PROXY: proxy.url}})
    await assert.rejects(
      fetchManagementNoRedirect(
        'http://hub.internal.example:8080/v1/organizations',
        {headers: {authorization: 'Bearer internal-hub-jwt'}},
        fetcher,
      ),
      (error) => {
        assert.ok(error instanceof OutboundProxyError)
        assert.equal(error.code, 'proxy_plaintext_credentials_refused')
        return true
      },
    )
    assert.equal(proxy.events.length, 0)
  } finally {
    await proxy.close()
  }

  // Client components must never reference server-side proxy env vars or outbound-http
  const componentsDir = path.resolve(import.meta.dirname, '../src/components')
  const files = await fs.readdir(componentsDir)
  for (const file of files) {
    if (!file.endsWith('.ts') && !file.endsWith('.tsx')) continue
    const content = await fs.readFile(path.join(componentsDir, file), 'utf8')
    for (const forbidden of ['HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'https_proxy', 'http_proxy', 'no_proxy', 'KORDEX_PROXY_REQUIRED', 'NODE_EXTRA_CA_CERTS', 'outbound-http', 'undici']) {
      assert.equal(content.includes(forbidden), false, `${file} must not reference ${forbidden}`)
    }
  }
})

test('invalid KORDEX_PROXY_REQUIRED values fail closed with zero direct target connections', async () => {
  const pki = await createEnterprisePKI()
  const idp = await createOIDCServer(pki.trustedLeaf)
  try {
    for (const badValue of ['yes', '1', '0', 'on', 'off', 'enabled', 'typo']) {
      assert.throws(
        () => resolveProxyForURL(idp.issuer, {KORDEX_PROXY_REQUIRED: badValue, NO_PROXY: '*'}),
        (error) => error instanceof OutboundProxyError && error.code === 'invalid_proxy_configuration',
      )
      const fetcher = createOutboundFetch({env: {KORDEX_PROXY_REQUIRED: badValue, NO_PROXY: '*'}, ca: pki.caPem})
      try {
        await assert.rejects(
          discoverOIDC(idp.issuer, idp.clientId, fetcher),
          (error) => safeProxyErrorCode(error) === 'invalid_proxy_configuration',
        )
      } finally {
        await fetcher.close()
      }
    }
    assert.equal(idp.connectionCount, 0, 'invalid KORDEX_PROXY_REQUIRED must never connect directly')

    for (const allowedOff of [undefined, '', '   ', 'false', 'FALSE']) {
      assert.equal(resolveProxyForURL(idp.issuer, {KORDEX_PROXY_REQUIRED: allowedOff}), null)
    }
  } finally {
    await idp.close()
    await pki.cleanup()
  }
})

test('abort during CONNECT and request timeouts cancel cleanly without leaking sockets or falling back direct', async () => {
  const pki = await createEnterprisePKI()
  const idp = await createOIDCServer(pki.trustedLeaf)
  const stalledSockets = new Set()
  const stalledProxy = http.createServer()
  stalledProxy.on('connect', (_req, socket) => {
    stalledSockets.add(socket)
    socket.on('close', () => stalledSockets.delete(socket))
    // Intentionally stall before replying 200 Connection Established.
  })
  await new Promise((resolve) => stalledProxy.listen(0, '127.0.0.1', resolve))
  const stalledPort = stalledProxy.address().port

  const fetcher = createOutboundFetch({env: {HTTPS_PROXY: `http://127.0.0.1:${stalledPort}`}, ca: pki.caPem})
  try {
    // 1. Explicit AbortController during CONNECT
    const controller = new AbortController()
    setTimeout(() => controller.abort(), 60)
    await assert.rejects(
      fetcher(`${idp.issuer}/.well-known/openid-configuration`, {signal: controller.signal, redirect: 'error'}),
      (error) => error instanceof Error && (error.name === 'AbortError' || Reflect.get(error, 'cause')?.name === 'AbortError'),
    )
    assert.equal(idp.connectionCount, 0)

    // 2. AbortSignal.timeout during CONNECT
    await assert.rejects(
      fetcher(`${idp.issuer}/.well-known/openid-configuration`, {signal: AbortSignal.timeout(80), redirect: 'error'}),
      (error) => error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError' || Reflect.get(error, 'cause')?.name === 'TimeoutError'),
    )
    assert.equal(idp.connectionCount, 0)
  } finally {
    await fetcher.close()
    for (const s of stalledSockets) s.destroy()
    stalledProxy.closeAllConnections?.()
    await new Promise((resolve) => stalledProxy.close(resolve))
    await idp.close()
    await pki.cleanup()
  }
})

test('streaming proxied responses consume incrementally and abort cleanly mid-stream', async () => {
  const pki = await createEnterprisePKI()
  const proxy = await createForwardProxy()
  const timers = new Set()
  const streamServer = https.createServer({key: pki.trustedLeaf.key, cert: pki.trustedLeaf.cert}, (req, res) => {
    res.writeHead(200, {'content-type': 'text/plain'})
    if (req.url === '/stream-complete') {
      const chunks = ['chunk-1\n', 'chunk-2\n', 'chunk-3\n', 'chunk-4\n']
      chunks.forEach((chunk, index) => {
        const t = setTimeout(() => {
          timers.delete(t)
          if (!res.destroyed) {
            res.write(chunk)
            if (index === chunks.length - 1) res.end()
          }
        }, index * 20)
        timers.add(t)
      })
      return
    }
    if (req.url === '/stream-stall') {
      res.write('first-chunk\n')
      // Hold stream open until client aborts.
      req.on('close', () => { if (!res.destroyed) res.end() })
      return
    }
    res.end('ok')
  })
  await new Promise((resolve) => streamServer.listen(0, '127.0.0.1', resolve))
  const port = streamServer.address().port
  const fetcher = createOutboundFetch({env: {HTTPS_PROXY: proxy.url}, ca: pki.caPem})

  try {
    // 1. Full incremental streaming consumption through proxy
    const res = await fetcher(`https://127.0.0.1:${port}/stream-complete`, {redirect: 'manual'})
    assert.equal(res.status, 200)
    assert.ok(res.body)
    const reader = res.body.getReader()
    const decoder = new TextDecoder()
    let collected = ''
    let readCount = 0
    for (;;) {
      const {done, value} = await reader.read()
      if (done) break
      readCount += 1
      collected += decoder.decode(value, {stream: true})
    }
    collected += decoder.decode()
    assert.equal(collected, 'chunk-1\nchunk-2\nchunk-3\nchunk-4\n')
    assert.ok(readCount >= 2, `expected incremental chunk reads, got ${readCount}`)

    // 2. Abort during response body consumption
    const controller = new AbortController()
    const stalledRes = await fetcher(`https://127.0.0.1:${port}/stream-stall`, {
      signal: controller.signal,
      redirect: 'manual',
    })
    assert.equal(stalledRes.status, 200)
    const stalledReader = stalledRes.body.getReader()
    const first = await stalledReader.read()
    assert.equal(first.done, false)
    assert.equal(new TextDecoder().decode(first.value), 'first-chunk\n')
    setTimeout(() => controller.abort(), 40)
    await assert.rejects(stalledReader.read(), (error) => error instanceof Error)
  } finally {
    for (const t of timers) clearTimeout(t)
    await fetcher.close()
    assert.equal(fetcher.activeDispatcherCount(), 0)
    streamServer.closeAllConnections?.()
    await new Promise((resolve) => streamServer.close(resolve))
    await proxy.close()
    await pki.cleanup()
  }
})

test('concurrent requests survive bounded dispatcher cache eviction and cleanup releases all dispatchers', async () => {
  const pki = await createEnterprisePKI()
  // Open forward proxy that accepts any Basic proxy-authorization credential so
  // each distinct credential produces a distinct cached ProxyAgent entry.
  const proxy = await createForwardProxy()
  let completed = 0
  const target = https.createServer({key: pki.trustedLeaf.key, cert: pki.trustedLeaf.cert}, (req, res) => {
    setTimeout(() => {
      completed += 1
      res.writeHead(200, {'content-type': 'application/json'})
      res.end(JSON.stringify({path: req.url}))
    }, 40)
  })
  await new Promise((resolve) => target.listen(0, '127.0.0.1', resolve))
  const targetPort = target.address().port

  const dynamicEnv = {HTTPS_PROXY: ''}
  const fetcher = createOutboundFetch({env: dynamicEnv, ca: pki.caPem})
  const totalRequests = MAX_CACHED_PROXY_AGENTS + 8

  try {
    const inFlight = []
    let maxObservedDispatchers = 0
    for (let i = 0; i < totalRequests; i += 1) {
      dynamicEnv.HTTPS_PROXY = `http://user-${i}:pass-${i}@127.0.0.1:${proxy.port}`
      inFlight.push(fetcher(`https://127.0.0.1:${targetPort}/req/${i}`, {redirect: 'manual'}))
      maxObservedDispatchers = Math.max(maxObservedDispatchers, fetcher.activeDispatcherCount())
    }
    const responses = await Promise.all(inFlight)
    assert.equal(responses.length, totalRequests)
    for (let i = 0; i < totalRequests; i += 1) {
      assert.equal(responses[i].status, 200)
      assert.deepEqual(await responses[i].json(), {path: `/req/${i}`})
    }
    assert.equal(completed, totalRequests)
    assert.ok(
      maxObservedDispatchers <= MAX_CACHED_PROXY_AGENTS,
      `dispatcher cache must stay bounded at ${MAX_CACHED_PROXY_AGENTS}, saw ${maxObservedDispatchers}`,
    )
    assert.equal(fetcher.activeDispatcherCount(), MAX_CACHED_PROXY_AGENTS)
  } finally {
    await fetcher.close()
    assert.equal(fetcher.activeDispatcherCount(), 0, 'close() must release all cached dispatchers')
    target.closeAllConnections?.()
    await new Promise((resolve) => target.close(resolve))
    await proxy.close()
    await pki.cleanup()
  }
})
