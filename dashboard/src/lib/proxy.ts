// HTTP boundary helpers shared by Next routes and security regression tests.
import {OutboundProxyError, outboundFetch} from './outbound-http.ts'

export class ProxyError extends Error {
  status: number
  constructor(status: number, message: string) { super(message); this.status = status }
}
export function fetchManagementNoRedirect(input: RequestInfo | URL, init: RequestInit = {}, fetcher: typeof fetch = outboundFetch): Promise<Response> {
  return fetcher(input, {...init, redirect: 'manual'})
}
const uuid = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}'
const organizationID = new RegExp(`^${uuid}$`)
const routes: Array<[RegExp, string[]]> = [
  [/^(summary|identity|nodes|audit|lifecycle-drivers|kubernetes-compatibility|operations|maintenance-readiness)$/, ['GET']],
  [/^maintenance-plans\/dry-run$/, ['POST']],
  [/^audit\/export$/, ['GET']],
  [/^(sites|fleets|clusters|campaigns)$/, ['GET', 'POST']],
  [/^dashboard\/(sites|fleets|clusters)$/, ['GET']],
  [/^dashboard\/search$/, ['GET']],
  [/^workloads\/pods$/, ['GET']],
  [/^workloads\/events$/, ['GET']],
  [/^workloads\/incidents$/, ['GET']],
  [/^workloads\/log-requests$/, ['POST']],
  [new RegExp(`^workloads/log-requests/${uuid}$`), ['GET']],
  [/^(memberships|concurrency-policy|recovery-policy)$/, ['GET', 'PUT']],
  [/^campaigns\/preview$/, ['POST']],
  [new RegExp(`^campaigns/${uuid}$`), ['GET', 'PUT']],
  [new RegExp(`^campaigns/${uuid}/(targets|operations|events|approvals)$`), ['GET']],
  [new RegExp(`^campaigns/${uuid}/(start|approve|reject|pause|resume|cancel)$`), ['POST']],
  [new RegExp(`^campaigns/${uuid}/approvals/${uuid}/revoke$`), ['POST']],
  [new RegExp(`^clusters/${uuid}/(nodes|maintenance-policies|maintenance-readiness|workloads|workloads/pods)$`), ['GET']],
  [new RegExp(`^clusters/${uuid}/operations$`), ['GET', 'POST']],
  [new RegExp(`^clusters/${uuid}/(enrollment-tokens|revoke|abandon)$`), ['POST']],
  [new RegExp(`^clusters/${uuid}/enrollment-tokens/cancel$`), ['POST']],
  [new RegExp(`^clusters/${uuid}/registration-retirements$`), ['POST']],
  [new RegExp(`^clusters/${uuid}/registration-retirements/${uuid}$`), ['GET']],
  [new RegExp(`^clusters/${uuid}/registration-retirements/${uuid}/(approve|reject)$`), ['POST']],
  [new RegExp(`^clusters/${uuid}/operations/${uuid}/cancel$`), ['POST']],
  [new RegExp(`^clusters/${uuid}/registration-recovery-operator-key$`), ['PUT']],
  [new RegExp(`^clusters/${uuid}/registration-recovery-operator-keys$`), ['GET']],
  [new RegExp(`^clusters/${uuid}/registration-recovery-operator-key-rotations$`), ['POST']],
  [new RegExp(`^clusters/${uuid}/registration-recovery-operator-key-rotations/${uuid}/(approve|reject)$`), ['POST']],
  [new RegExp(`^clusters/${uuid}/registration-recoveries$`), ['GET', 'POST']],
  [new RegExp(`^clusters/${uuid}/registration-recovery-candidates/retire$`), ['POST']],
  [new RegExp(`^clusters/${uuid}/registration-recoveries/${uuid}$`), ['GET']],
  [new RegExp(`^clusters/${uuid}/registration-recoveries/${uuid}/(approve|cancel)$`), ['POST']],
  [new RegExp(`^clusters/${uuid}/hub-registration-transfers$`), ['POST']],
  [new RegExp(`^clusters/${uuid}/hub-registration-transfers/${uuid}$`), ['GET']],
  [new RegExp(`^clusters/${uuid}/hub-registration-transfers/${uuid}/(approve|authorize)$`), ['POST']],
  [/^hub-registration-transfer-imports$/, ['POST']],
]
export function scopedProxyTarget(origin: string, org: string, path: string[], method: string, search: string): URL {
  if (!organizationID.test(org)) throw new ProxyError(401, 'invalid_session')
  // Next has decoded parameters. Reject separators, escapes (including double
  // encoding), dots, controls and URL delimiters before URL normalization.
  if (!path.length || path.some(segment => !/^[A-Za-z0-9_-]+$/.test(segment))) throw new ProxyError(400, 'invalid_path')
  const relative = path.join('/')
  const matches = routes.filter(([pattern]) => pattern.test(relative))
  if (!matches.length) throw new ProxyError(404, 'route_not_allowed')
  if (!matches.some(([, methods]) => methods.includes(method))) throw new ProxyError(405, 'method_not_allowed')
  const base = new URL(origin)
  if (base.pathname !== '/' || base.search || base.hash || base.username || base.password ||
      !['http:', 'https:'].includes(base.protocol)) throw new Error('Management API must be an HTTP(S) origin')
  const target = new URL(`/v1/organizations/${org}/${relative}`, base)
  target.search = search
  return target
}
export async function readLimitedBody(request: Request, limit: number): Promise<string> {
  const declared = request.headers.get('content-length')
  if (declared !== null && !/^\d+$/.test(declared)) throw new ProxyError(400, 'invalid_content_length')
  if (declared !== null && Number(declared) > limit) {
    await request.body?.cancel().catch(() => {})
    throw new ProxyError(413, 'request_too_large')
  }
  if (!request.body) return ''
  const reader = request.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    for (;;) {
      const {done, value} = await reader.read()
      if (done) break
      total += value.byteLength
      if (total > limit) {
        await reader.cancel().catch(() => {})
        throw new ProxyError(413, 'request_too_large')
      }
      chunks.push(value)
    }
  } finally { reader.releaseLock() }
  const bytes = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength }
  try { return new TextDecoder('utf-8', {fatal: true}).decode(bytes) }
  catch { throw new ProxyError(400, 'invalid_utf8') }
}
type Dependencies = {
  appURL: () => string
  apiURL: () => string
  getSession: () => Promise<{token: string; organizationID: string} | null>
  fetch?: typeof fetch
}
const recoveryStates = ['PendingApproval','Authorized','Rejected','Applied','Expired','Cancelled'] as const
const recoveryModes = ['old-identity','independent-evidence'] as const
function recoveryProjection(value: unknown, clusterID: string, recoveryID?: string, includeEvidence = true) {
  if (!value || typeof value !== 'object') return null
  const payload = value as Record<string, unknown>
  const raw = payload.recovery as Record<string, unknown> | undefined
  if (raw === null && recoveryID === undefined) return {recovery:null}
  const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
  if (!raw || typeof raw.id !== 'string' || recoveryID !== undefined && raw.id !== recoveryID || !uuidPattern.test(raw.id) ||
      raw.clusterId !== clusterID || typeof raw.clusterId !== 'string' ||
      !recoveryStates.includes(raw.state as typeof recoveryStates[number]) ||
      !recoveryModes.includes(raw.mode as typeof recoveryModes[number]) ||
      typeof raw.initiatedBy !== 'string' || typeof raw.createdAt !== 'string' || !Number.isFinite(Date.parse(raw.createdAt)) ||
      raw.approvedBy !== undefined && typeof raw.approvedBy !== 'string') return null
  const recovery = {
    id: raw.id, clusterId: raw.clusterId, state: raw.state, mode: raw.mode,
    initiatedBy: raw.initiatedBy,
    ...(typeof raw.approvedBy === 'string' ? {approvedBy: raw.approvedBy} : {}),
    createdAt: raw.createdAt,
  }
  if (!includeEvidence) return {recovery}
  const evidence = payload.evidence as Record<string, unknown> | undefined
  if (!evidence || typeof evidence.clusterUid !== 'string' || typeof evidence.newIdentityKeyId !== 'string' ||
      !/^[0-9a-f]{64}$/i.test(evidence.newIdentityKeyId) ||
      typeof evidence.fencingGeneration !== 'number' || !Number.isSafeInteger(evidence.fencingGeneration) || evidence.fencingGeneration < 0 ||
      typeof evidence.nodeMaintenanceCount !== 'number' || !Number.isSafeInteger(evidence.nodeMaintenanceCount) || evidence.nodeMaintenanceCount < 0 ||
      typeof evidence.activeOperationCount !== 'number' || !Number.isSafeInteger(evidence.activeOperationCount) || evidence.activeOperationCount < 0 ||
      typeof evidence.pendingAcknowledgementCount !== 'number' || !Number.isSafeInteger(evidence.pendingAcknowledgementCount) || evidence.pendingAcknowledgementCount < 0 ||
      typeof evidence.activeReservationCount !== 'number' || !Number.isSafeInteger(evidence.activeReservationCount) || evidence.activeReservationCount < 0 ||
      typeof evidence.observedAt !== 'string' || !Number.isFinite(Date.parse(evidence.observedAt))) return null
  return {recovery, evidence: {
    managedClusterId: typeof evidence.managedClusterId === 'string' ? evidence.managedClusterId : clusterID,
    clusterUid: evidence.clusterUid,
    newIdentityKeyId: evidence.newIdentityKeyId, fencingGeneration: evidence.fencingGeneration,
    nodeMaintenanceCount: evidence.nodeMaintenanceCount, activeOperationCount: evidence.activeOperationCount,
    pendingAcknowledgementCount: evidence.pendingAcknowledgementCount,
    activeReservationCount: evidence.activeReservationCount, observedAt: evidence.observedAt,
  }}
}
export async function proxyManagementRequest(request: Request, path: string[], deps: Dependencies): Promise<Response> {
  const requestID = crypto.randomUUID()
  const failure = (status: number, error: string) => Response.json({error, requestId:requestID}, {
    status, headers: {'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'x-request-id':requestID},
  })
  if (!['GET', 'POST', 'PUT'].includes(request.method)) return failure(405, 'method_not_allowed')
  if (request.method !== 'GET' && request.headers.get('origin') !== deps.appURL()) return failure(403, 'invalid_origin')
  const session = await deps.getSession()
  if (!session) return failure(401, 'unauthorized')
  const expectedOrganization = request.headers.get('x-kordex-expected-organization')
  if (request.method !== 'GET' && expectedOrganization !== null && expectedOrganization !== session.organizationID) {
    return failure(409, 'organization_changed')
  }
  try {
    const target = scopedProxyTarget(deps.apiURL(), session.organizationID, path, request.method, new URL(request.url).search)
    const headers = new Headers({authorization: `Bearer ${session.token}`, 'x-request-id':requestID})
    let body: string | undefined
    if (request.method !== 'GET') {
      if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') return failure(415, 'json_required')
      headers.set('content-type', 'application/json')
      body = await readLimitedBody(request, 256 << 10)
    }
    const upstream = await fetchManagementNoRedirect(target, {
      method: request.method, headers, body, cache: 'no-store', signal: AbortSignal.timeout(12000),
    }, deps.fetch ?? outboundFetch)
    if (upstream.status >= 300 && upstream.status < 400) return failure(502, 'upstream_redirect_refused')
    // The API returns a short-lived signed authorization so the Agent can
    // fetch it through its authenticated recovery channel. A dashboard user
    // must not become an alternate transport for that authorization.
    const recoveryCollection = request.method === 'GET' && path.length === 3 &&
      path[0] === 'clusters' && path[2] === 'registration-recoveries'
    const recoveryDetail = request.method === 'GET' && path.length === 4 &&
      path[0] === 'clusters' && path[2] === 'registration-recoveries'
    const recoveryApproval = request.method === 'POST' && path.length === 5 &&
      path[0] === 'clusters' && path[2] === 'registration-recoveries' && path[4] === 'approve'
    if ((recoveryCollection || recoveryDetail || recoveryApproval) && upstream.ok) {
      const reader = upstream.body?.getReader()
      const errorCode = recoveryApproval ? 'invalid_recovery_approval_response' : 'invalid_recovery_review_response'
      if (!reader) return failure(502, errorCode)
      const chunks: Uint8Array[] = []
      let size = 0
      try {
        for (;;) {
          const {done, value} = await reader.read()
          if (done) break
          size += value.byteLength
          if (size > 64 << 10) {
            await reader.cancel().catch(() => {})
            return failure(502, errorCode)
          }
          chunks.push(value)
        }
      } finally { reader.releaseLock() }
      const bytes = new Uint8Array(size)
      let offset = 0
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength }
      try {
        const parsed = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes)) as unknown
        const projection = recoveryProjection(parsed, path[1], recoveryCollection ? undefined : path[3], !recoveryApproval)
        if (!projection) return failure(502, errorCode)
        return Response.json(projection, {status: upstream.status, headers: {
          'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
          'x-request-id':upstream.headers.get('x-request-id') ?? requestID,
        }})
      } catch { return failure(502, errorCode) }
    }
    return new Response(upstream.body, {status: upstream.status, headers: {
      'content-type': upstream.headers.get('content-type') ?? 'application/json',
      'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
      'x-request-id':upstream.headers.get('x-request-id') ?? requestID,
    }})
  } catch (error) {
    if(error instanceof ProxyError)return failure(error.status,error.message)
    const route=path.map(segment=>/^[0-9a-f-]{36}$/i.test(segment)?':id':segment).join('/')
    if(error instanceof OutboundProxyError){
      console.error('[proxy] management_api_proxy_error',JSON.stringify({request_id:requestID,route,code:error.code,status:error.status}))
      if(error.code==='proxy_authentication_failed')return failure(502,'outbound_proxy_authentication_failed')
      if(error.code==='proxy_tls_failed')return failure(502,'outbound_proxy_tls_failed')
      return failure(503,'management_api_unavailable')
    }
    const category=error instanceof DOMException&&error.name==='TimeoutError'?'timeout':
      error instanceof Error&&error.name==='AbortError'?'aborted':'connection'
    console.error('[proxy] management_api_unreachable',JSON.stringify({request_id:requestID,route,category}))
    return failure(503,category==='timeout'?'management_api_timeout':'management_api_unavailable')
  }
}
