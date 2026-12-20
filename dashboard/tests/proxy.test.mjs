import assert from 'node:assert/strict'
import {test} from 'node:test'
import {fetchManagementNoRedirect,proxyManagementRequest, readLimitedBody, scopedProxyTarget} from '../src/lib/proxy.ts'
import {tokenRevocationConfirmed} from '../src/lib/oidc-contract.ts'

const org = '80bd80f9-f097-4474-86f4-b80986fd5423'
const id = '90bd80f9-f097-4474-86f4-b80986fd5423'
const origin = 'https://dashboard.example'
function dependencies(status = 200) {
  const calls = []
  return {calls, appURL: () => origin, apiURL: () => 'https://hub.example',
    getSession: async () => ({token: 'private-token', organizationID: org}),
    fetch: async (url, options) => { calls.push({url, options}); return Response.json({ok: true}, {status}) },
  }
}
function request(method = 'GET', body, headers = {}) {
  return new Request(`${origin}/api/kordex/campaigns`, {method, body,
    headers: {origin, 'content-type': 'application/json', ...headers},
    ...(body instanceof ReadableStream ? {duplex: 'half'} : {}),
  })
}
test('decoded and multiply encoded path escapes never reach the upstream', async () => {
  for (const path of [['../../agent', 'report'], ['..'], ['%2e%2e'], ['%252e%252e'],
    ['campaigns%2f..'], ['campaigns\\..'], ['campaigns/../memberships'], ['campaigns?x=y'],
    ['campaigns#x'], ['campaigns', ''], ['campaigns', '\0'], ['organizations', id, 'nodes']]) {
    const deps = dependencies()
    const result = await proxyManagementRequest(request(), path, deps)
    assert.ok([400, 404].includes(result.status), JSON.stringify(path))
    assert.equal(deps.calls.length, 0)
  }
})
test('allowlist constrains method and organization while preserving queries', async () => {
  const deps = dependencies()
  const result = await proxyManagementRequest(request('POST', '{"revision":1}'), ['campaigns', id, 'approve'], deps)
  assert.equal(result.status, 200)
  assert.equal(deps.calls[0].url.pathname, `/v1/organizations/${org}/campaigns/${id}/approve`)
  assert.equal(deps.calls[0].options.headers.get('authorization'), 'Bearer private-token')
  assert.equal(deps.calls[0].options.redirect, 'manual')
  assert.equal(scopedProxyTarget('https://hub.example', org, ['nodes'], 'GET', '?search=a%2Fb').search, '?search=a%2Fb')
  const search = dependencies()
  assert.equal((await proxyManagementRequest(new Request(`${origin}/api/kordex/dashboard/search?q=prod`), ['dashboard','search'], search)).status, 200)
  assert.equal(search.calls[0].url.pathname, `/v1/organizations/${org}/dashboard/search`)
  assert.equal(search.calls[0].url.search, '?q=prod')
  assert.equal(scopedProxyTarget('https://hub.example', org, ['operations'], 'GET', '?phase=RecoveryRequired').pathname,
    `/v1/organizations/${org}/operations`)
  assert.equal(scopedProxyTarget('https://hub.example', org, ['kubernetes-compatibility'], 'GET', '').pathname,
    `/v1/organizations/${org}/kubernetes-compatibility`)
  const retirement = dependencies()
  assert.equal((await proxyManagementRequest(request('POST', JSON.stringify({reason:'suspected exposure'})),
    ['clusters', id, 'registration-recovery-candidates', 'retire'], retirement)).status, 200)
  assert.equal(retirement.calls[0].url.pathname,
    `/v1/organizations/${org}/clusters/${id}/registration-recovery-candidates/retire`)
  const deniedRetirementRead = dependencies()
  assert.equal((await proxyManagementRequest(request('GET'),
    ['clusters', id, 'registration-recovery-candidates', 'retire'], deniedRetirementRead)).status, 405)
  assert.equal(deniedRetirementRead.calls.length, 0)
  const attention = dependencies()
  assert.equal((await proxyManagementRequest(new Request(`${origin}/api/kordex/operations?phase=RecoveryRequired`), ['operations'], attention)).status, 200)
  assert.equal(attention.calls[0].url.search, '?phase=RecoveryRequired')
  assert.equal(scopedProxyTarget('https://hub.example', org, ['audit', 'export'], 'GET', '').pathname,
    `/v1/organizations/${org}/audit/export`)
  assert.equal((await proxyManagementRequest(request('POST', '{}'), ['audit'], deps)).status, 405)
})
test('approval revocation is POST-only and remains organization scoped', async () => {
  const deps = dependencies()
  const approval = 'a0bd80f9-f097-4474-86f4-b80986fd5423'
  const path = ['campaigns', id, 'approvals', approval, 'revoke']
  const result = await proxyManagementRequest(request('POST', JSON.stringify({revision:3,reason:'review withdrawn'})), path, deps)
  assert.equal(result.status, 200)
  assert.equal(deps.calls[0].url.pathname, `/v1/organizations/${org}/campaigns/${id}/approvals/${approval}/revoke`)
  assert.equal(deps.calls[0].options.method, 'POST')
  for (const method of ['GET','PUT','DELETE']) assert.throws(() => scopedProxyTarget('https://hub.example', org, path, method, ''))
})
test('registration recovery routes are narrowly method-scoped and organization-scoped', async () => {
  const deps = dependencies()
  const recovery = ['clusters', id, 'registration-recoveries']
  const initiated = await proxyManagementRequest(request('POST', '{"mode":"independent-evidence"}'), recovery, deps)
  assert.equal(initiated.status, 200)
  assert.equal(deps.calls[0].url.pathname, `/v1/organizations/${org}/clusters/${id}/registration-recoveries`)
  assert.equal(deps.calls[0].options.method, 'POST')

  const active={recovery:{id:'a0bd80f9-f097-4474-86f4-b80986fd5423',clusterId:id,state:'PendingApproval',mode:'independent-evidence',initiatedBy:'oidc:owner',createdAt:'2026-12-18T12:00:00Z'},evidence:{managedClusterId:id,clusterUid:'uid',newIdentityKeyId:'a'.repeat(64),fencingGeneration:2,nodeMaintenanceCount:0,activeOperationCount:0,pendingAcknowledgementCount:0,activeReservationCount:0,observedAt:'2026-12-18T12:00:00Z',newIdentitySignature:'must-not-leak'}}
  deps.fetch=async(url,options)=>{deps.calls.push({url,options});return Response.json(active)}
  const currentPath=['clusters',id,'registration-recoveries']
  assert.equal(scopedProxyTarget('https://hub.example',org,currentPath,'GET','').pathname,`/v1/organizations/${org}/clusters/${id}/registration-recoveries`)
  const current=await proxyManagementRequest(request('GET'),currentPath,deps)
  assert.equal(current.status,200)
  const currentBody=await current.json()
  assert.equal(currentBody.recovery.id,active.recovery.id)
  assert.equal('newIdentitySignature' in currentBody.evidence,false)
  assert.equal(current.headers.get('x-request-id')!==null,true)
  assert.equal(deps.calls.at(-1).options.headers.get('x-request-id'),current.headers.get('x-request-id'))
  const empty=dependencies()
  empty.fetch=async()=>Response.json({recovery:null})
  assert.deepEqual(await (await proxyManagementRequest(request('GET'),currentPath,empty)).json(),{recovery:null})

  const recoveryID = 'a0bd80f9-f097-4474-86f4-b80986fd5423'
  const detail = [...recovery, recoveryID]
  assert.equal(scopedProxyTarget('https://hub.example', org, detail, 'GET', '').pathname,
    `/v1/organizations/${org}/clusters/${id}/registration-recoveries/${recoveryID}`)
  const approved = [...detail, 'approve']
  deps.fetch = async (url, options) => {
    deps.calls.push({url, options})
    return Response.json({recovery:{id:recoveryID,clusterId:id,state:'Authorized',mode:'independent-evidence',initiatedBy:'oidc:operator',approvedBy:'oidc:approver',createdAt:'2026-12-18T12:00:00Z',authorization:'unexpected-nested-data'},authorization:{signed:'sensitive-short-lived-authorization'}})
  }
  const approval = await proxyManagementRequest(request('POST', '{}'), approved, deps)
  assert.equal(approval.status, 200)
  assert.equal(deps.calls.at(-1).url.pathname, `/v1/organizations/${org}/clusters/${id}/registration-recoveries/${recoveryID}/approve`)
  const approvalBody = await approval.json()
  assert.equal(approvalBody.recovery.state, 'Authorized')
  assert.equal('authorization' in approvalBody, false)
  assert.equal(JSON.stringify(approvalBody).includes('sensitive-short-lived-authorization'), false)
  assert.equal(JSON.stringify(approvalBody).includes('unexpected-nested-data'), false)
  const operatorKey = ['clusters', id, 'registration-recovery-operator-key']
  assert.equal(scopedProxyTarget('https://hub.example', org, operatorKey, 'PUT', '').pathname,
    `/v1/organizations/${org}/clusters/${id}/registration-recovery-operator-key`)

  for (const method of ['PUT', 'DELETE']) assert.throws(() => scopedProxyTarget('https://hub.example', org, recovery, method, ''))
  for (const method of ['POST', 'PUT', 'DELETE']) assert.throws(() => scopedProxyTarget('https://hub.example', org, detail, method, ''))
  for (const method of ['GET', 'PUT', 'DELETE']) assert.throws(() => scopedProxyTarget('https://hub.example', org, approved, method, ''))
  assert.throws(() => scopedProxyTarget('https://hub.example', org,
    ['clusters', id, 'registration-recoveries', recoveryID, 'unapproved-action'], 'POST', ''))
})
test('malformed recovery approval response fails closed instead of reaching the browser', async () => {
  const deps=dependencies()
  deps.fetch=async(url,options)=>{
    deps.calls.push({url,options})
    return Response.json({recovery:{id,clusterId:id,state:'Authorized'},authorization:{signed:'sensitive'}})
  }
  const path=['clusters',id,'registration-recoveries','a0bd80f9-f097-4474-86f4-b80986fd5423','approve']
  const result=await proxyManagementRequest(request('POST','{}'),path,deps)
  assert.equal(result.status,502)
  assert.equal((await result.json()).error,'invalid_recovery_approval_response')
})
test('recovery review returns only the comparison fields needed by the approver', async () => {
  const deps=dependencies()
  const recoveryID='a0bd80f9-f097-4474-86f4-b80986fd5423'
  deps.fetch=async(url,options)=>{
    deps.calls.push({url,options})
    return Response.json({
      recovery:{id:recoveryID,clusterId:id,state:'PendingApproval',mode:'independent-evidence',initiatedBy:'oidc:operator',createdAt:'2026-12-18T12:00:00Z',internal:'must-not-leak'},
      evidence:{managedClusterId:id,clusterUid:'cluster-uid',newIdentityKeyId:'a'.repeat(64),fencingGeneration:7,nodeMaintenanceCount:2,activeOperationCount:0,pendingAcknowledgementCount:0,activeReservationCount:0,observedAt:'2026-12-18T12:00:00Z',newIdentityPublicKey:'public-material',newIdentitySignature:'signed-material',operations:[{name:'internal-operation'}]},
    })
  }
  const path=['clusters',id,'registration-recoveries',recoveryID]
  const result=await proxyManagementRequest(new Request(`${origin}/api/kordex/${path.join('/')}`),path,deps)
  assert.equal(result.status,200)
  const review=await result.json()
  assert.equal(review.recovery.id,recoveryID)
  assert.equal(review.evidence.fencingGeneration,7)
  assert.equal('newIdentityPublicKey' in review.evidence,false)
  assert.equal('newIdentitySignature' in review.evidence,false)
  assert.equal('operations' in review.evidence,false)
  assert.equal('internal' in review.recovery,false)
})
test('registration retirement exposes only the approved two-person lifecycle routes', async () => {
  const deps = dependencies()
  const retirement = ['clusters', id, 'registration-retirements']
  const requested = await proxyManagementRequest(request('POST', JSON.stringify({expectedClusterUid:'uid', recoveryOperatorKeyId:'a'.repeat(64), reason:'compromised'})), retirement, deps)
  assert.equal(requested.status, 200)
  assert.equal(deps.calls[0].url.pathname, `/v1/organizations/${org}/clusters/${id}/registration-retirements`)
  const retirementID = 'a0bd80f9-f097-4474-86f4-b80986fd5423'
  const detail = [...retirement, retirementID]
  assert.equal(scopedProxyTarget('https://hub.example', org, detail, 'GET', '').pathname,
    `/v1/organizations/${org}/clusters/${id}/registration-retirements/${retirementID}`)
  const approve = [...detail, 'approve']
  assert.equal((await proxyManagementRequest(request('POST', '{}'), approve, deps)).status, 200)
  assert.equal(deps.calls[1].url.pathname, `/v1/organizations/${org}/clusters/${id}/registration-retirements/${retirementID}/approve`)
  const reject = [...detail, 'reject']
  assert.equal((await proxyManagementRequest(request('POST', '{"reason":"rejected"}'), reject, deps)).status, 200)
  assert.equal(deps.calls[2].url.pathname, `/v1/organizations/${org}/clusters/${id}/registration-retirements/${retirementID}/reject`)
  for (const method of ['GET','PUT','DELETE']) assert.throws(() => scopedProxyTarget('https://hub.example', org, retirement, method, ''))
  for (const method of ['POST','PUT','DELETE']) assert.throws(() => scopedProxyTarget('https://hub.example', org, detail, method, ''))
  for (const method of ['GET','PUT','DELETE']) assert.throws(() => scopedProxyTarget('https://hub.example', org, approve, method, ''))
  assert.throws(() => scopedProxyTarget('https://hub.example', org, [...detail,'unapproved-action'], 'POST', ''))
})
test('concurrency policy reads and revision-checked updates stay under the active organization', async () => {
  const deps = dependencies()
  const target = scopedProxyTarget('https://hub.example', org, ['concurrency-policy'], 'PUT', '')
  assert.equal(target.pathname, `/v1/organizations/${org}/concurrency-policy`)
  assert.equal((await proxyManagementRequest(request('PUT', JSON.stringify({revision:4,limits:{organization:2}}), {'x-kordex-expected-organization':org}), ['concurrency-policy'], deps)).status, 200)
  assert.equal(deps.calls[0].url.pathname, `/v1/organizations/${org}/concurrency-policy`)
  assert.equal(deps.calls[0].options.method, 'PUT')
  for (const method of ['POST', 'DELETE']) assert.throws(() => scopedProxyTarget('https://hub.example', org, ['concurrency-policy'], method, ''))

  const stale = dependencies()
  const changedOrganization = 'a0bd80f9-f097-4474-86f4-b80986fd5423'
  const staleResponse = await proxyManagementRequest(request('PUT', JSON.stringify({revision:4,limits:{organization:2}}), {'x-kordex-expected-organization':changedOrganization}), ['concurrency-policy'], stale)
  assert.equal(staleResponse.status, 409)
  assert.equal((await staleResponse.json()).error, 'organization_changed')
  assert.equal(stale.calls.length, 0)
})
test('recovery governance read and explicit update use the organization-scoped management proxy', async () => {
  const deps = dependencies()
  const target = scopedProxyTarget('https://hub.example', org, ['recovery-policy'], 'GET', '')
  assert.equal(target.pathname, `/v1/organizations/${org}/recovery-policy`)
  assert.equal((await proxyManagementRequest(request('GET'), ['recovery-policy'], deps)).status, 200)
  assert.equal(deps.calls[0].url.pathname, `/v1/organizations/${org}/recovery-policy`)
  assert.equal((await proxyManagementRequest(request('PUT', JSON.stringify({expectedMode:'two_person',mode:'single_owner',reason:'personal recovery profile'}), {'x-kordex-expected-organization':org}), ['recovery-policy'], deps)).status, 200)
  assert.equal(deps.calls[1].options.method, 'PUT')
  for (const method of ['POST','DELETE']) assert.throws(() => scopedProxyTarget('https://hub.example', org, ['recovery-policy'], method, ''))
  const stale = dependencies()
  const changedOrganization = 'a0bd80f9-f097-4474-86f4-b80986fd5423'
  const response = await proxyManagementRequest(request('PUT', JSON.stringify({expectedMode:'two_person',mode:'single_owner',reason:'profile'}), {'x-kordex-expected-organization':changedOrganization}), ['recovery-policy'], stale)
  assert.equal(response.status, 409)
  assert.equal(stale.calls.length, 0)
})
test('mutations require same origin and a session; API authorization errors propagate', async () => {
  const deps = dependencies(403)
  assert.equal((await proxyManagementRequest(request('POST', '{}', {origin: 'https://other.example'}), ['campaigns'], deps)).status, 403)
  assert.equal(deps.calls.length, 0)
  deps.getSession = async () => null
  assert.equal((await proxyManagementRequest(request(), ['campaigns'], deps)).status, 401)
  assert.equal(deps.calls.length, 0)
  const denied = dependencies(403)
  assert.equal((await proxyManagementRequest(request('POST', '{}'), ['campaigns'], denied)).status, 403)
})
test('management connection failures return a traceable fixed diagnostic without leaking fetch errors', async () => {
  const deps=dependencies()
  deps.fetch=async()=>{throw new Error('https://user:password@hub.example/path?token=secret')}
  const response=await proxyManagementRequest(request('GET'),['recovery-policy'],deps)
  const body=await response.json()
  assert.equal(response.status,503)
  assert.equal(body.error,'management_api_unavailable')
  assert.match(body.requestId,/^[0-9a-f-]{36}$/i)
  assert.equal(response.headers.get('x-request-id'),body.requestId)
  assert.equal(JSON.stringify(body).includes('password'),false)
  assert.equal(JSON.stringify(body).includes('secret'),false)
})
test('chunked input is cancelled as soon as its byte limit is exceeded', async () => {
  for (const headers of [{}, {'content-length': '1'}]) {
    let cancelled = false
    const body = new ReadableStream({start(c) { c.enqueue(new Uint8Array((256 << 10) + 1)) },
      cancel() { cancelled = true }})
    const deps = dependencies()
    assert.equal((await proxyManagementRequest(request('POST', body, headers), ['campaigns'], deps)).status, 413)
    assert.equal(cancelled, true)
    assert.equal(deps.calls.length, 0)
  }
})
test('declared oversized and multibyte input fail before upstream access', async () => {
  for (const [body, headers] of [['{}', {'content-length': '999999999'}], ['💥'.repeat(70000), {}]]) {
    const deps = dependencies()
    assert.equal((await proxyManagementRequest(request('POST', body, headers), ['campaigns'], deps)).status, 413)
    assert.equal(deps.calls.length, 0)
  }
  await assert.rejects(readLimitedBody(request('POST', '💥'.repeat(600)), 2048), {status: 413})
})
test('invalid UTF-8 and non-JSON content types are refused', async () => {
  const deps = dependencies()
  assert.equal((await proxyManagementRequest(request('POST', new Uint8Array([0xff])), ['campaigns'], deps)).status, 400)
  assert.equal((await proxyManagementRequest(request('POST', '{}', {'content-type': 'text/plain'}), ['campaigns'], deps)).status, 415)
  assert.equal(deps.calls.length, 0)
})
test('redirects are refused instead of changing the authorized target', async () => {
  const deps = dependencies()
  deps.fetch = async () => new Response(null, {status: 307, headers: {location: `/v1/organizations/${id}/nodes`}})
  assert.equal((await proxyManagementRequest(request(), ['nodes'], deps)).status, 502)
})
test('all management API fetches disable automatic redirects', async () => {
  let options
  const response=await fetchManagementNoRedirect('https://hub.example/v1/organizations',{},async(_url,init)=>{
    options=init
    return new Response(null,{status:302,headers:{location:'https://attacker.example/collect'}})
  })
  assert.equal(options.redirect,'manual')
  assert.equal(response.status,302)
})
test('logout accepts completed or already-invalid API token revocation only', () => {
  assert.equal(tokenRevocationConfirmed(204), true)
  assert.equal(tokenRevocationConfirmed(401), true)
  for (const status of [200, 302, 403, 500, 503]) assert.equal(tokenRevocationConfirmed(status), false)
})
