import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import tls from 'node:tls'

export type OutboundProxyErrorCode =
  | 'invalid_proxy_configuration'
  | 'proxy_authentication_failed'
  | 'proxy_tunnel_failed'
  | 'proxy_tls_failed'
  | 'proxy_unreachable'
  | 'proxy_plaintext_credentials_refused'

export class OutboundProxyError extends Error {
  readonly code: OutboundProxyErrorCode
  readonly status: number
  readonly tlsCode: string | undefined

  constructor(code: OutboundProxyErrorCode, status: number, message: string, tlsCode?: string) {
    super(message)
    this.name = 'OutboundProxyError'
    this.code = code
    this.status = status
    this.tlsCode = tlsCode && /^[A-Z0-9_]{1,64}$/.test(tlsCode) ? tlsCode : undefined
  }
}

export type ProxyEnv = Record<string, string | undefined>

export type OutboundFetchOptions = {
  env?: ProxyEnv
  directFetch?: typeof fetch
  ca?: string | Buffer | Array<string | Buffer>
}

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304])
const TLS_ERROR_CODES = new Set([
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

function firstNonEmpty(...values: Array<string | undefined>): string {
  for (const value of values) {
    const trimmed = value?.trim()
    if (trimmed) return trimmed
  }
  return ''
}

function stripBrackets(host: string): string {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host
}

function normalizeHost(host: string): string {
  return stripBrackets(host).toLowerCase().replace(/\.+$/, '')
}

function effectivePort(url: URL): number {
  if (url.port) return Number(url.port)
  return url.protocol === 'https:' ? 443 : 80
}

function parseIPv4(ip: string): bigint | null {
  if (!net.isIPv4(ip)) return null
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  let value = 0n
  for (const part of parts) {
    const octet = Number(part)
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null
    value = (value << 8n) | BigInt(octet)
  }
  return value
}

function parseIPv6(raw: string): bigint | null {
  const withoutZone = raw.split('%', 1)[0]
  if (!net.isIPv6(withoutZone)) return null
  let addr = withoutZone.toLowerCase()
  const lastColon = addr.lastIndexOf(':')
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const v4 = parseIPv4(addr.slice(lastColon + 1))
    if (v4 === null) return null
    const high = Number((v4 >> 16n) & 0xffffn).toString(16)
    const low = Number(v4 & 0xffffn).toString(16)
    addr = `${addr.slice(0, lastColon + 1)}${high}:${low}`
  }
  const halves = addr.split('::')
  if (halves.length > 2) return null
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = 8 - (left.length + right.length)
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 0)) return null
  const groups = [...left, ...Array<string>(missing).fill('0'), ...right]
  if (groups.length !== 8) return null
  let value = 0n
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null
    value = (value << 16n) | BigInt(parseInt(group, 16))
  }
  return value
}

function matchesCIDR(targetHost: string, entry: string): boolean {
  const slash = entry.indexOf('/')
  if (slash === -1) return false
  const networkStr = stripBrackets(entry.slice(0, slash))
  const prefixStr = entry.slice(slash + 1)
  if (!/^\d+$/.test(prefixStr)) return false
  const prefix = Number(prefixStr)

  const targetV4 = parseIPv4(targetHost)
  const networkV4 = parseIPv4(networkStr)
  if (targetV4 !== null && networkV4 !== null) {
    if (prefix < 0 || prefix > 32) return false
    if (prefix === 0) return true
    const shift = BigInt(32 - prefix)
    return (targetV4 >> shift) === (networkV4 >> shift)
  }

  const targetV6 = parseIPv6(targetHost)
  const networkV6 = parseIPv6(networkStr)
  if (targetV6 !== null && networkV6 !== null) {
    if (prefix < 0 || prefix > 128) return false
    if (prefix === 0) return true
    const shift = BigInt(128 - prefix)
    return (targetV6 >> shift) === (networkV6 >> shift)
  }
  return false
}

function splitNoProxyHostPort(rawEntry: string): {host: string; port: number | null} | null {
  const entry = rawEntry.trim()
  if (!entry) return null
  if (entry.includes('/')) return {host: entry, port: null}
  if (entry.startsWith('[')) {
    const end = entry.indexOf(']')
    if (end === -1) return null
    const host = entry.slice(1, end)
    const rest = entry.slice(end + 1)
    if (!rest) return {host, port: null}
    if (!rest.startsWith(':')) return null
    const portStr = rest.slice(1)
    if (!/^\d+$/.test(portStr)) return null
    return {host, port: Number(portStr)}
  }
  const firstColon = entry.indexOf(':')
  const lastColon = entry.lastIndexOf(':')
  if (firstColon !== -1 && firstColon === lastColon) {
    const portStr = entry.slice(lastColon + 1)
    if (/^\d+$/.test(portStr)) {
      return {host: entry.slice(0, lastColon), port: Number(portStr)}
    }
  }
  return {host: entry, port: null}
}

export function shouldBypassProxy(target: URL, noProxyRaw: string): boolean {
  const trimmed = noProxyRaw.trim()
  if (!trimmed) return false
  const targetHost = normalizeHost(target.hostname)
  const targetPort = effectivePort(target)
  const targetV4 = parseIPv4(targetHost)
  const targetV6 = parseIPv6(targetHost)

  for (const rawToken of trimmed.split(',')) {
    const token = rawToken.trim()
    if (!token) continue
    if (token === '*') return true

    const parsed = splitNoProxyHostPort(token)
    if (!parsed) continue
    if (parsed.port !== null && parsed.port !== targetPort) continue

    if (parsed.host.includes('/')) {
      if (matchesCIDR(targetHost, parsed.host)) return true
      continue
    }

    const pattern = normalizeHost(parsed.host)
    if (!pattern) continue

    if (targetV4 !== null) {
      const patternV4 = parseIPv4(pattern)
      if (patternV4 !== null && patternV4 === targetV4) return true
      continue
    }
    if (targetV6 !== null) {
      const patternV6 = parseIPv6(pattern)
      if (patternV6 !== null && patternV6 === targetV6) return true
      continue
    }

    const bare = pattern.replace(/^\.+/, '')
    if (!bare) continue
    if (targetHost === bare || targetHost.endsWith(`.${bare}`)) return true
  }
  return false
}

// Precedence matches Go's net/http.ProxyFromEnvironment (used by the Hub API):
// uppercase variables take precedence over lowercase equivalents when non-empty.
export function resolveProxyForURL(target: string | URL, env: ProxyEnv = process.env): URL | null {
  const url = target instanceof URL ? target : new URL(target)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null

  const rawProxy = url.protocol === 'https:'
    ? firstNonEmpty(env.HTTPS_PROXY, env.https_proxy)
    : firstNonEmpty(env.HTTP_PROXY, env.http_proxy)
  if (!rawProxy) return null

  const noProxy = firstNonEmpty(env.NO_PROXY, env.no_proxy)
  if (noProxy && shouldBypassProxy(url, noProxy)) return null

  let proxyURL: URL
  try {
    proxyURL = new URL(rawProxy)
  } catch {
    throw new OutboundProxyError('invalid_proxy_configuration', 0, 'Outbound proxy configuration is invalid')
  }
  if ((proxyURL.protocol !== 'http:' && proxyURL.protocol !== 'https:') ||
      !proxyURL.hostname ||
      (proxyURL.pathname && proxyURL.pathname !== '/') ||
      proxyURL.search ||
      proxyURL.hash) {
    throw new OutboundProxyError('invalid_proxy_configuration', 0, 'Outbound proxy configuration is invalid')
  }
  return proxyURL
}

function proxyAuthorizationHeader(proxyURL: URL): string | undefined {
  if (!proxyURL.username && !proxyURL.password) return undefined
  let username: string
  let password: string
  try {
    username = decodeURIComponent(proxyURL.username)
    password = decodeURIComponent(proxyURL.password)
  } catch {
    throw new OutboundProxyError('invalid_proxy_configuration', 0, 'Outbound proxy credentials encoding is invalid')
  }
  return `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`
}

function classifyTransportError(error: unknown, phase: 'proxy' | 'target'): Error {
  if (error instanceof OutboundProxyError) return error
  const code = error && typeof error === 'object' ? Reflect.get(error, 'code') : undefined
  const tlsCode = typeof code === 'string' && TLS_ERROR_CODES.has(code) ? code : undefined
  if (phase === 'proxy') {
    if (tlsCode || (typeof code === 'string' && code.startsWith('ERR_TLS_'))) {
      return new OutboundProxyError('proxy_tls_failed', 0, 'Forward proxy TLS verification failed', tlsCode ?? (typeof code === 'string' ? code : undefined))
    }
    return new OutboundProxyError('proxy_unreachable', 0, 'Forward proxy connection failed')
  }
  if (error instanceof Error) return error
  return new TypeError('fetch failed')
}

async function toBodyBuffer(body: BodyInit | null | undefined): Promise<Buffer | undefined> {
  if (body === null || body === undefined) return undefined
  if (typeof body === 'string') return Buffer.from(body, 'utf8')
  if (body instanceof URLSearchParams) return Buffer.from(body.toString(), 'utf8')
  if (body instanceof ArrayBuffer) return Buffer.from(body)
  if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength)
  if (body instanceof Blob) return Buffer.from(await body.arrayBuffer())
  if (body instanceof ReadableStream) {
    const reader = body.getReader()
    const chunks: Uint8Array[] = []
    let total = 0
    try {
      for (;;) {
        const {done, value} = await reader.read()
        if (done) break
        chunks.push(value)
        total += value.byteLength
      }
    } finally {
      reader.releaseLock()
    }
    return Buffer.concat(chunks, total)
  }
  return Buffer.from(String(body), 'utf8')
}

function buildResponseFromIncoming(res: http.IncomingMessage, bodyChunks: Buffer[], redirectMode: RequestRedirect): Response {
  const status = res.statusCode ?? 502
  if (status >= 300 && status < 400) {
    if (redirectMode === 'error') {
      throw new TypeError('Redirect was refused')
    }
    if (redirectMode !== 'manual') {
      throw new OutboundProxyError('proxy_tunnel_failed', status, 'Automatic redirects are disabled for proxied outbound requests')
    }
  }
  const headers = new Headers()
  for (const [key, value] of Object.entries(res.headers)) {
    if (value === undefined) continue
    if (Array.isArray(value)) {
      for (const item of value) headers.append(key, item)
    } else {
      headers.append(key, value)
    }
  }
  if (NULL_BODY_STATUSES.has(status)) {
    return new Response(null, {status, statusText: res.statusMessage ?? '', headers})
  }
  const body = Buffer.concat(bodyChunks)
  return new Response(body, {status, statusText: res.statusMessage ?? '', headers})
}

function toNodeHeaders(headers: Headers): Record<string, string> {
  const result: Record<string, string> = {}
  headers.forEach((value, key) => {
    const lower = key.toLowerCase()
    if (lower === 'proxy-authorization' || lower === 'proxy-connection') return
    result[lower] = value
  })
  return result
}

function abortReason(signal: AbortSignal): Error {
  if (signal.reason instanceof Error) return signal.reason
  return new DOMException('The operation was aborted.', 'AbortError')
}

async function openConnectTunnel(
  proxyURL: URL,
  targetURL: URL,
  signal: AbortSignal | null | undefined,
  ca?: string | Buffer | Array<string | Buffer>,
): Promise<tls.TLSSocket> {
  if (signal?.aborted) throw abortReason(signal)

  const targetHost = stripBrackets(targetURL.hostname)
  const targetPort = effectivePort(targetURL)
  const connectAuthority = `${net.isIPv6(targetHost) ? `[${targetHost}]` : targetHost}:${targetPort}`

  const proxyHost = stripBrackets(proxyURL.hostname)
  const proxyPort = effectivePort(proxyURL)
  const proxyAuth = proxyAuthorizationHeader(proxyURL)
  const connectHeaders: Record<string, string> = {host: connectAuthority}
  if (proxyAuth) connectHeaders['proxy-authorization'] = proxyAuth

  return new Promise<tls.TLSSocket>((resolve, reject) => {
    let settled = false
    let tunnelSocket: net.Socket | undefined
    let tlsSocket: tls.TLSSocket | undefined

    const finish = (err?: Error, socket?: tls.TLSSocket) => {
      if (settled) return
      settled = true
      signal?.removeEventListener('abort', onAbort)
      if (err) {
        tlsSocket?.destroy()
        tunnelSocket?.destroy()
        reject(err)
      } else if (socket) {
        resolve(socket)
      }
    }

    const onAbort = () => {
      connectReq.destroy()
      finish(abortReason(signal!))
    }
    signal?.addEventListener('abort', onAbort, {once: true})

    const connectReq = proxyURL.protocol === 'https:'
      ? https.request({
          host: proxyHost,
          port: proxyPort,
          method: 'CONNECT',
          path: connectAuthority,
          headers: connectHeaders,
          agent: false,
          rejectUnauthorized: true,
          servername: net.isIP(proxyHost) === 0 ? proxyHost : undefined,
          checkServerIdentity: (_host, cert) => tls.checkServerIdentity(proxyHost, cert),
          ...(ca ? {ca} : {}),
        })
      : http.request({
          host: proxyHost,
          port: proxyPort,
          method: 'CONNECT',
          path: connectAuthority,
          headers: connectHeaders,
          agent: false,
        })

    connectReq.on('connect', (proxyRes, socket, head) => {
      tunnelSocket = socket
      const status = proxyRes.statusCode ?? 0
      if (status === 407) {
        finish(new OutboundProxyError('proxy_authentication_failed', 407, 'Forward proxy authentication failed (HTTP 407)'))
        return
      }
      if (status !== 200) {
        finish(new OutboundProxyError('proxy_tunnel_failed', status, `Forward proxy refused CONNECT tunnel (HTTP ${status})`))
        return
      }
      if (head.length > 0) socket.unshift(head)

      tlsSocket = tls.connect({
        socket,
        host: targetHost,
        servername: net.isIP(targetHost) === 0 ? targetHost : undefined,
        rejectUnauthorized: true,
        checkServerIdentity: (_host, cert) => tls.checkServerIdentity(targetHost, cert),
        ...(ca ? {ca} : {}),
      })
      tlsSocket.once('secureConnect', () => {
        if (!tlsSocket!.authorized) {
          finish(new Error(`Target TLS authorization failed: ${tlsSocket!.authorizationError ?? 'unknown'}`))
          return
        }
        finish(undefined, tlsSocket)
      })
      tlsSocket.once('error', (error) => {
        finish(classifyTransportError(error, 'target'))
      })
    })

    // Some proxies reply with a non-tunnel HTTP response (e.g. 407 or 403)
    // without triggering 'connect' in edge cases.
    connectReq.on('response', (proxyRes) => {
      proxyRes.resume()
      const status = proxyRes.statusCode ?? 0
      if (status === 407) {
        finish(new OutboundProxyError('proxy_authentication_failed', 407, 'Forward proxy authentication failed (HTTP 407)'))
        return
      }
      finish(new OutboundProxyError('proxy_tunnel_failed', status, `Forward proxy rejected CONNECT request (HTTP ${status})`))
    })

    connectReq.on('error', (error) => {
      finish(classifyTransportError(error, 'proxy'))
    })

    connectReq.end()
  })
}

async function sendNodeHTTPRequest(params: {
  targetURL: URL
  proxyURL?: URL
  tlsSocket?: tls.TLSSocket
  method: string
  headers: Headers
  body?: Buffer
  redirectMode: RequestRedirect
  signal?: AbortSignal | null
  ca?: string | Buffer | Array<string | Buffer>
}): Promise<Response> {
  const {targetURL, proxyURL, tlsSocket, method, headers, body, redirectMode, signal, ca} = params
  if (signal?.aborted) {
    tlsSocket?.destroy()
    throw abortReason(signal)
  }

  const nodeHeaders = toNodeHeaders(headers)
  if (!nodeHeaders.host) nodeHeaders.host = targetURL.host
  nodeHeaders.connection = 'close'
  if (body !== undefined && !nodeHeaders['content-length']) {
    nodeHeaders['content-length'] = String(body.byteLength)
  }

  let req: http.ClientRequest
  if (tlsSocket) {
    const targetHost = stripBrackets(targetURL.hostname)
    // tlsSocket is already TLS-upgraded and certificate/hostname-verified;
    // omit agent so Node's ClientRequest uses createConnection directly.
    req = http.request({
      hostname: targetHost,
      port: effectivePort(targetURL),
      method,
      path: `${targetURL.pathname}${targetURL.search}`,
      headers: nodeHeaders,
      createConnection: () => tlsSocket,
    })
  } else if (proxyURL) {
    const proxyHost = stripBrackets(proxyURL.hostname)
    const proxyAuth = proxyAuthorizationHeader(proxyURL)
    if (proxyAuth) nodeHeaders['proxy-authorization'] = proxyAuth
    const requestOptions: http.RequestOptions = {
      host: proxyHost,
      port: effectivePort(proxyURL),
      method,
      path: targetURL.href,
      headers: nodeHeaders,
      agent: false,
    }
    req = proxyURL.protocol === 'https:'
      ? https.request({
          ...requestOptions,
          rejectUnauthorized: true,
          servername: net.isIP(proxyHost) === 0 ? proxyHost : undefined,
          checkServerIdentity: (_host, cert) => tls.checkServerIdentity(proxyHost, cert),
          ...(ca ? {ca} : {}),
        })
      : http.request(requestOptions)
  } else {
    const targetHost = stripBrackets(targetURL.hostname)
    const requestOptions: http.RequestOptions = {
      hostname: targetHost,
      port: effectivePort(targetURL),
      method,
      path: `${targetURL.pathname}${targetURL.search}`,
      headers: nodeHeaders,
      agent: false,
    }
    req = targetURL.protocol === 'https:'
      ? https.request({
          ...requestOptions,
          rejectUnauthorized: true,
          servername: net.isIP(targetHost) === 0 ? targetHost : undefined,
          checkServerIdentity: (_host, cert) => tls.checkServerIdentity(targetHost, cert),
          ...(ca ? {ca} : {}),
        })
      : http.request(requestOptions)
  }

  return new Promise<Response>((resolve, reject) => {
    let settled = false
    const finish = (err?: Error, response?: Response) => {
      if (settled) return
      settled = true
      signal?.removeEventListener('abort', onAbort)
      if (err) {
        req.destroy()
        tlsSocket?.destroy()
        reject(err)
      } else if (response) {
        resolve(response)
      }
    }

    const onAbort = () => {
      finish(abortReason(signal!))
    }
    signal?.addEventListener('abort', onAbort, {once: true})

    req.on('response', (res) => {
      if (proxyURL && !tlsSocket && res.statusCode === 407) {
        res.resume()
        finish(new OutboundProxyError('proxy_authentication_failed', 407, 'Forward proxy authentication failed (HTTP 407)'))
        return
      }
      const chunks: Buffer[] = []
      res.on('data', (chunk: Buffer | string) => {
        chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk)
      })
      res.on('end', () => {
        try {
          const response = buildResponseFromIncoming(res, chunks, redirectMode)
          tlsSocket?.destroy()
          finish(undefined, response)
        } catch (error) {
          finish(error instanceof Error ? error : new TypeError('Invalid response'))
        }
      })
      res.on('error', (error) => {
        finish(classifyTransportError(error, proxyURL && !tlsSocket ? 'proxy' : 'target'))
      })
    })

    req.on('error', (error) => {
      finish(classifyTransportError(error, proxyURL && !tlsSocket ? 'proxy' : 'target'))
    })

    if (body !== undefined) req.write(body)
    req.end()
  })
}

export function createOutboundFetch(options?: OutboundFetchOptions): typeof fetch {
  const directFetch = options?.directFetch
  const ca = options?.ca

  return async function outboundFetchImpl(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const env = options?.env ?? process.env
    const targetURL = input instanceof Request
      ? new URL(input.url)
      : input instanceof URL
        ? input
        : new URL(input)

    const proxyURL = resolveProxyForURL(targetURL, env)
    if (!proxyURL) {
      if (directFetch) return directFetch(input, init)
      const hasAmbientProxy = Boolean(firstNonEmpty(env.HTTPS_PROXY, env.https_proxy, env.HTTP_PROXY, env.http_proxy))
      // If NODE_USE_ENV_PROXY=1 was externally injected into the pod, keep an
      // explicit NO_PROXY bypass from being re-proxied by Node's global fetch.
      if (ca || (hasAmbientProxy && env.NODE_USE_ENV_PROXY === '1')) {
        const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase()
        const headers = new Headers(input instanceof Request ? input.headers : undefined)
        if (init?.headers) {
          new Headers(init.headers).forEach((value, key) => headers.set(key, value))
        }
        const rawBody = init?.body !== undefined
          ? init.body
          : input instanceof Request && method !== 'GET' && method !== 'HEAD'
            ? await input.clone().arrayBuffer()
            : undefined
        const body = await toBodyBuffer(rawBody)
        const redirectMode: RequestRedirect = init?.redirect ?? (input instanceof Request ? input.redirect : 'manual')
        const signal = init?.signal ?? (input instanceof Request ? input.signal : undefined)
        return sendNodeHTTPRequest({targetURL, method, headers, body, redirectMode, signal, ca})
      }
      return globalThis.fetch(input, init)
    }

    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase()
    const headers = new Headers(input instanceof Request ? input.headers : undefined)
    if (init?.headers) {
      new Headers(init.headers).forEach((value, key) => headers.set(key, value))
    }
    const rawBody = init?.body !== undefined
      ? init.body
      : input instanceof Request && method !== 'GET' && method !== 'HEAD'
        ? await input.clone().arrayBuffer()
        : undefined
    if (rawBody instanceof URLSearchParams && !headers.has('content-type')) {
      headers.set('content-type', 'application/x-www-form-urlencoded;charset=UTF-8')
    }
    const body = await toBodyBuffer(rawBody)
    const redirectMode: RequestRedirect = init?.redirect ?? (input instanceof Request ? input.redirect : 'manual')
    const signal = init?.signal ?? (input instanceof Request ? input.signal : undefined)

    if (targetURL.protocol === 'http:' && (headers.has('authorization') || headers.has('cookie'))) {
      throw new OutboundProxyError(
        'proxy_plaintext_credentials_refused',
        0,
        'Refused to send credentials over plaintext HTTP through an outbound proxy; configure NO_PROXY for internal services or use HTTPS',
      )
    }

    if (targetURL.protocol === 'https:') {
      const tlsSocket = await openConnectTunnel(proxyURL, targetURL, signal, ca)
      return sendNodeHTTPRequest({targetURL, tlsSocket, method, headers, body, redirectMode, signal, ca})
    }

    return sendNodeHTTPRequest({targetURL, proxyURL, method, headers, body, redirectMode, signal, ca})
  }
}

export const outboundFetch: typeof fetch = createOutboundFetch()
