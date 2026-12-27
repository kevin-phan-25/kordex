import crypto from 'node:crypto'
import net from 'node:net'
import {Agent, Client, ProxyAgent, fetch as undiciFetch, type Dispatcher, type RequestInit as UndiciRequestInit} from 'undici'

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

export type OutboundFetch = typeof fetch & {
  close: () => Promise<void>
  activeDispatcherCount: () => number
}

export const MAX_CACHED_PROXY_AGENTS = 16
const PROXY_CONNECT_TIMEOUT_MS = 10_000
const PROXY_HEADERS_TIMEOUT_MS = 15_000
const PROXY_BODY_TIMEOUT_MS = 30_000
const MAX_CONNECTIONS_PER_PROXY = 16
const DISPATCHER_CLOSE_GRACE_MS = 500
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
    addr = `${addr.slice(0, lastColon + 1)}${Number((v4 >> 16n) & 0xffffn).toString(16)}:${Number(v4 & 0xffffn).toString(16)}`
  }
  const halves = addr.split('::')
  if (halves.length > 2) return null
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = 8 - (left.length + right.length)
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 0)) return null
  let value = 0n
  for (const group of [...left, ...Array<string>(missing).fill('0'), ...right]) {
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
    return prefix === 0 || (targetV4 >> BigInt(32 - prefix)) === (networkV4 >> BigInt(32 - prefix))
  }

  const targetV6 = parseIPv6(targetHost)
  const networkV6 = parseIPv6(networkStr)
  if (targetV6 !== null && networkV6 !== null) {
    if (prefix < 0 || prefix > 128) return false
    return prefix === 0 || (targetV6 >> BigInt(128 - prefix)) === (networkV6 >> BigInt(128 - prefix))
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
    if (!rest.startsWith(':') || !/^\d+$/.test(rest.slice(1))) return null
    return {host, port: Number(rest.slice(1))}
  }
  const firstColon = entry.indexOf(':')
  if (firstColon !== -1 && firstColon === entry.lastIndexOf(':')) {
    const portStr = entry.slice(firstColon + 1)
    if (/^\d+$/.test(portStr)) return {host: entry.slice(0, firstColon), port: Number(portStr)}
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
    if (!parsed || (parsed.port !== null && parsed.port !== targetPort)) continue
    if (parsed.host.includes('/')) {
      if (matchesCIDR(targetHost, parsed.host)) return true
      continue
    }

    const pattern = normalizeHost(parsed.host)
    if (!pattern) continue
    if (targetV4 !== null) {
      if (parseIPv4(pattern) === targetV4) return true
      continue
    }
    if (targetV6 !== null) {
      if (parseIPv6(pattern) === targetV6) return true
      continue
    }

    const bare = pattern.replace(/^\.+/, '')
    if (bare && (targetHost === bare || targetHost.endsWith(`.${bare}`))) return true
  }
  return false
}

function isProxyRequired(env: ProxyEnv): boolean {
  if (env.KORDEX_PROXY_REQUIRED === undefined) return false
  const normalized = env.KORDEX_PROXY_REQUIRED.trim().toLowerCase()
  if (normalized === '' || normalized === 'false') return false
  if (normalized === 'true') return true
  throw new OutboundProxyError(
    'invalid_proxy_configuration',
    0,
    'KORDEX_PROXY_REQUIRED must be true or false when set',
  )
}

// Uppercase proxy variables take precedence over lowercase equivalents when non-empty.
// Unlike Go's httpproxy (which prioritizes lowercase and auto-bypasses loopback),
// loopback hosts are bypassed only when listed in NO_PROXY; Helm/Kustomize inject
// uppercase variables only to avoid case conflicts across components.
export function resolveProxyForURL(target: string | URL, env: ProxyEnv = process.env): URL | null {
  const url = target instanceof URL ? target : new URL(target)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null

  const proxyRequired = isProxyRequired(env)

  const noProxy = firstNonEmpty(env.NO_PROXY, env.no_proxy)
  if (noProxy && shouldBypassProxy(url, noProxy)) return null

  const rawProxy = url.protocol === 'https:'
    ? firstNonEmpty(env.HTTPS_PROXY, env.https_proxy)
    : firstNonEmpty(env.HTTP_PROXY, env.http_proxy)
  if (!rawProxy) {
    if (proxyRequired) {
      throw new OutboundProxyError(
        'invalid_proxy_configuration',
        0,
        'Required outbound proxy configuration is empty for this destination',
      )
    }
    return null
  }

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

function extractTlsErrorCode(error: unknown): string | undefined {
  let current: unknown = error
  for (let depth = 0; depth < 5 && current && typeof current === 'object'; depth++) {
    const code = Reflect.get(current, 'code')
    if (typeof code === 'string' && (TLS_ERROR_CODES.has(code) || code.startsWith('ERR_TLS_'))) return code
    current = Reflect.get(current, 'cause')
  }
  return undefined
}

function sanitizeProxyError(error: unknown): unknown {
  let current: unknown = error
  for (let depth = 0; depth < 6 && current && typeof current === 'object'; depth++) {
    if (current instanceof OutboundProxyError) return current
    const name = Reflect.get(current, 'name')
    const message = Reflect.get(current, 'message')
    if (typeof message === 'string' && message.includes('Proxy Authentication Required (407)')) {
      return new OutboundProxyError('proxy_authentication_failed', 407, 'Forward proxy authentication failed (HTTP 407)')
    }
    if (name === 'SecureProxyConnectionError') {
      return new OutboundProxyError('proxy_tls_failed', 0, 'Forward proxy TLS verification failed', extractTlsErrorCode(current))
    }
    if (name === 'ProxyConnectionError') {
      return new OutboundProxyError('proxy_unreachable', 0, 'Forward proxy connection failed')
    }
    current = Reflect.get(current, 'cause')
  }
  return error
}

function buildProxyAgent(proxyURL: URL, ca?: string | Buffer | Array<string | Buffer>): {agent: ProxyAgent; cacheKey: string} {
  const token = proxyAuthorizationHeader(proxyURL)
  const sanitizedOrigin = `${proxyURL.protocol}//${proxyURL.host}`
  const authDigest = token ? crypto.createHash('sha256').update(token).digest('hex') : 'none'
  const tlsOpts = {rejectUnauthorized: true, ...(ca ? {ca} : {})}

  const agent = new ProxyAgent({
    uri: sanitizedOrigin,
    ...(token ? {token} : {}),
    connectTimeout: PROXY_CONNECT_TIMEOUT_MS,
    connections: MAX_CONNECTIONS_PER_PROXY,
    proxyTls: tlsOpts,
    requestTls: tlsOpts,
    clientFactory: (origin, opts) => {
      const client = new Client(origin, {
        ...opts,
        connectTimeout: PROXY_CONNECT_TIMEOUT_MS,
        headersTimeout: PROXY_HEADERS_TIMEOUT_MS,
        bodyTimeout: PROXY_BODY_TIMEOUT_MS,
      })
      const originalConnect = client.connect.bind(client) as (connectOpts: Dispatcher.ConnectOptions) => Promise<Dispatcher.ConnectData>
      client.connect = (async (connectOpts: Dispatcher.ConnectOptions): Promise<Dispatcher.ConnectData> => {
        let result: Dispatcher.ConnectData
        try {
          result = await originalConnect(connectOpts)
        } catch (error) {
          const tlsCode = extractTlsErrorCode(error)
          if (tlsCode) throw new OutboundProxyError('proxy_tls_failed', 0, 'Forward proxy TLS verification failed', tlsCode)
          throw new OutboundProxyError('proxy_unreachable', 0, 'Forward proxy connection failed')
        }
        const status = result.statusCode ?? 0
        if (status === 407) {
          result.socket?.destroy()
          throw new OutboundProxyError('proxy_authentication_failed', 407, 'Forward proxy authentication failed (HTTP 407)')
        }
        if (status !== 200) {
          result.socket?.destroy()
          throw new OutboundProxyError('proxy_tunnel_failed', status, `Forward proxy refused CONNECT tunnel (HTTP ${status})`)
        }
        return result
      }) as unknown as Client['connect']
      return client
    },
  })

  return {agent, cacheKey: `${sanitizedOrigin}|${authDigest}`}
}

export function createOutboundFetch(options?: OutboundFetchOptions): OutboundFetch {
  const directFetch = options?.directFetch
  const ca = options?.ca
  const proxyAgents = new Map<string, ProxyAgent>()
  let directAgent: Agent | undefined

  function getDirectAgent(): Dispatcher {
    directAgent ??= new Agent({connect: {rejectUnauthorized: true, ...(ca ? {ca} : {})}})
    return directAgent
  }

  function getProxyAgent(proxyURL: URL): ProxyAgent {
    const token = proxyAuthorizationHeader(proxyURL)
    const sanitizedOrigin = `${proxyURL.protocol}//${proxyURL.host}`
    const authDigest = token ? crypto.createHash('sha256').update(token).digest('hex') : 'none'
    const cacheKey = `${sanitizedOrigin}|${authDigest}`
    const existing = proxyAgents.get(cacheKey)
    if (existing) {
      // Refresh LRU order so active dispatchers stay hot.
      proxyAgents.delete(cacheKey)
      proxyAgents.set(cacheKey, existing)
      return existing
    }

    if (proxyAgents.size >= MAX_CACHED_PROXY_AGENTS) {
      const oldestKey = proxyAgents.keys().next().value
      if (oldestKey !== undefined) {
        const evicted = proxyAgents.get(oldestKey)
        proxyAgents.delete(oldestKey)
        evicted?.close().catch(() => {})
      }
    }
    const {agent} = buildProxyAgent(proxyURL, ca)
    proxyAgents.set(cacheKey, agent)
    return agent
  }

  const outboundFetchImpl = async function outboundFetchImpl(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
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
      // Use an explicit direct undici Agent when a test CA is supplied or when
      // NODE_USE_ENV_PROXY=1 was externally injected and NO_PROXY bypassed it.
      if (ca || (hasAmbientProxy && env.NODE_USE_ENV_PROXY === '1')) {
        const undiciInit: UndiciRequestInit = {...(init as unknown as UndiciRequestInit), dispatcher: getDirectAgent()}
        return await undiciFetch(input as unknown as Parameters<typeof undiciFetch>[0], undiciInit) as unknown as Response
      }
      return globalThis.fetch(input, init)
    }

    const redirectMode: RequestRedirect = init?.redirect ?? (input instanceof Request ? input.redirect : 'manual')
    if (redirectMode === 'follow') {
      throw new OutboundProxyError('proxy_tunnel_failed', 0, 'Automatic redirects are disabled for proxied outbound requests')
    }

    const headers = new Headers(input instanceof Request ? input.headers : undefined)
    if (init?.headers) new Headers(init.headers).forEach((value, key) => headers.set(key, value))
    if (targetURL.protocol === 'http:' && (headers.has('authorization') || headers.has('cookie'))) {
      throw new OutboundProxyError(
        'proxy_plaintext_credentials_refused',
        0,
        'Refused to send credentials over plaintext HTTP through an outbound proxy; configure NO_PROXY for internal services or use HTTPS',
      )
    }

    const dispatcher = getProxyAgent(proxyURL)
    const undiciInit: UndiciRequestInit = {
      ...(init as unknown as UndiciRequestInit),
      redirect: redirectMode,
      dispatcher,
    }
    try {
      return await undiciFetch(input as unknown as Parameters<typeof undiciFetch>[0], undiciInit) as unknown as Response
    } catch (error) {
      throw sanitizeProxyError(error)
    }
  } as OutboundFetch

  async function closeDispatcherBounded(dispatcher: Dispatcher): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      await Promise.race([
        dispatcher.close(),
        new Promise<void>((resolve) => {
          timer = setTimeout(() => {
            dispatcher.destroy().catch(() => {})
            resolve()
          }, DISPATCHER_CLOSE_GRACE_MS)
          timer.unref?.()
        }),
      ])
    } catch {
      await dispatcher.destroy().catch(() => {})
    } finally {
      if (timer) clearTimeout(timer)
    }
  }

  outboundFetchImpl.close = async () => {
    const closers: Array<Promise<void>> = []
    for (const agent of proxyAgents.values()) closers.push(closeDispatcherBounded(agent))
    proxyAgents.clear()
    if (directAgent) {
      const agent = directAgent
      directAgent = undefined
      closers.push(closeDispatcherBounded(agent))
    }
    await Promise.all(closers)
  }

  outboundFetchImpl.activeDispatcherCount = () => proxyAgents.size + (directAgent ? 1 : 0)

  return outboundFetchImpl
}

export const outboundFetch: OutboundFetch = createOutboundFetch()
