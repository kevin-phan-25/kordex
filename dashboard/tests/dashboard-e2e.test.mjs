import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'

import {proxyManagementRequest} from '../src/lib/proxy.ts'
import {encryptSession, decryptSession} from '../src/lib/session-contract.ts'
import {
  classifyClusterLifecycle,
  classifyConnectionHealth,
  explainClusterActionAvailability,
  explainMaintenanceActionAvailability,
  explainCampaignControlAvailability,
} from '../src/lib/safety-visibility.ts'

const ORG_ID = '11111111-1111-4111-8111-111111111111'
const OTHER_ORG_ID = '22222222-2222-4222-8222-222222222222'
const CLUSTER_ID = '33333333-3333-4333-8333-333333333333'
const CAMPAIGN_ID = '44444444-4444-4444-8444-444444444444'
const ROTATION_ID = '55555555-5555-4555-8555-555555555555'
const APP_ORIGIN = 'https://dashboard.kordex.local'
const SESSION_SECRET = 'kordex-e2e-test-session-secret-0123456789abcdef'

test('actionable availability helpers always explain why, prerequisite, next step, and approval', () => {
  const neverEnrolled = {registrationRetiredAt: null, registrationAbandonedAt: null, registrationLifecycleState: 'NeverEnrolled', connected: false, clusterUid: null}
  const activeConnected = {registrationRetiredAt: null, registrationAbandonedAt: null, registrationLifecycleState: 'Active', connected: true, clusterUid: 'k8s-uid-1'}
  const activeDisconnected = {registrationRetiredAt: null, registrationAbandonedAt: null, registrationLifecycleState: 'Active', connected: false, clusterUid: 'k8s-uid-1'}
  const legacyDisconnected = {registrationRetiredAt: null, registrationAbandonedAt: null, connected: false, clusterUid: 'k8s-uid-1'}
  const recovering = {registrationRetiredAt: null, registrationAbandonedAt: null, registrationLifecycleState: 'Recovering', connected: false, clusterUid: 'k8s-uid-1'}
  const revoked = {registrationRetiredAt: null, registrationAbandonedAt: null, registrationLifecycleState: 'Revoked', connected: false, clusterUid: 'k8s-uid-1'}
  const abandoned = {registrationRetiredAt: null, registrationAbandonedAt: '2026-12-12T00:00:00Z', registrationLifecycleState: 'Abandoned', connected: false, clusterUid: null}
  const retired = {registrationRetiredAt: '2026-12-12T00:00:00Z', registrationAbandonedAt: null, registrationLifecycleState: 'Retired', connected: false, clusterUid: 'k8s-uid-1'}

  assert.equal(classifyClusterLifecycle(neverEnrolled), 'NeverEnrolled')
  assert.equal(classifyClusterLifecycle(activeConnected), 'Active')
  // Disconnected active identity MUST remain Active (never misclassified as Revoked), with separate connection health
  assert.equal(classifyClusterLifecycle(activeDisconnected), 'Active')
  assert.equal(classifyClusterLifecycle(legacyDisconnected), 'Active')
  assert.equal(classifyConnectionHealth(activeConnected), 'Connected')
  assert.equal(classifyConnectionHealth(activeDisconnected), 'Disconnected')
  assert.equal(classifyConnectionHealth(neverEnrolled), 'NotEnrolled')
  assert.equal(classifyClusterLifecycle(recovering), 'Recovering')
  assert.equal(classifyClusterLifecycle(revoked), 'Revoked')
  assert.equal(classifyClusterLifecycle(abandoned), 'Abandoned')
  assert.equal(classifyClusterLifecycle(retired), 'Retired')

  // Recovering blocks issue_token, abandon, and retire
  assert.equal(explainClusterActionAvailability(recovering, 'issue_token', 'administrator').classification, 'safety_blocked')
  assert.equal(explainClusterActionAvailability(recovering, 'retire', 'administrator').classification, 'safety_blocked')
  // Disconnected active cannot be retired before revocation
  assert.equal(explainClusterActionAvailability(activeDisconnected, 'retire', 'administrator').allowed, false)
  const active = activeConnected

  // Never-enrolled can be abandoned by admin, cannot be retired
  assert.equal(explainClusterActionAvailability(neverEnrolled, 'abandon', 'administrator').allowed, true)
  const retireNever = explainClusterActionAvailability(neverEnrolled, 'retire', 'administrator')
  assert.equal(retireNever.allowed, false)
  assert.equal(retireNever.classification, 'configuration_missing')
  assert.ok(retireNever.why && retireNever.missingPrerequisite && retireNever.nextStep)

  // Active cluster cannot be abandoned or retired before revocation
  const abandonActive = explainClusterActionAvailability(active, 'abandon', 'administrator')
  assert.equal(abandonActive.allowed, false)
  assert.equal(abandonActive.classification, 'safety_blocked')
  const retireActive = explainClusterActionAvailability(active, 'retire', 'administrator')
  assert.equal(retireActive.allowed, false)
  assert.equal(retireActive.adminApprovalRequired, true)

  // Revoked cluster can initiate retirement
  assert.equal(explainClusterActionAvailability(revoked, 'retire', 'administrator').allowed, true)

  // Viewer cannot cancel tokens or abandon
  const viewerCancel = explainClusterActionAvailability(neverEnrolled, 'cancel_tokens', 'viewer')
  assert.equal(viewerCancel.allowed, false)
  assert.equal(viewerCancel.classification, 'authorization_required')

  // Disabled hostUpgrades capability is clearly distinguished from safety blocks
  const disabledHostUpgrade = explainMaintenanceActionAvailability('UpgradePackages', {
    observedAt: '2026-12-12T00:00:00Z',
    fresh: true,
    operatorCapabilities: {observedAt: '2026-12-12T00:00:00Z', nodeMaintenance: true, hostUpgrades: false, gkeNodePoolUpgrade: false, k3sUpgrade: false},
    items: [],
  }, 'operator')
  assert.equal(disabledHostUpgrade.allowed, false)
  assert.equal(disabledHostUpgrade.classification, 'capability_disabled')
  assert.match(disabledHostUpgrade.missingPrerequisite, /hostUpgrades=true/)

  // Campaign controls unavailable for viewer or terminal campaign
  const viewerCtrl = explainCampaignControlAvailability({phase: 'Running'}, 'viewer')
  assert.equal(viewerCtrl.allowed, false)
  assert.equal(viewerCtrl.classification, 'authorization_required')
  const doneCtrl = explainCampaignControlAvailability({phase: 'Succeeded'}, 'administrator')
  assert.equal(doneCtrl.allowed, false)
  assert.equal(doneCtrl.classification, 'safety_blocked')
})

test('end-to-end dashboard-to-backend flow: session, fleet, planning, approval, lifecycle, audit, and authz rejection', async () => {
  const seenRequests = []
  let revoked = false

  const server = http.createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const rawBody = Buffer.concat(chunks).toString('utf8')
    seenRequests.push({method: req.method, url: req.url, auth: req.headers.authorization, body: rawBody})

    if (revoked) {
      res.writeHead(401, {'content-type': 'application/json'})
      res.end(JSON.stringify({error: 'token_revoked'}))
      return
    }
    res.writeHead(200, {'content-type': 'application/json'})
    if (req.url === `/v1/organizations/${ORG_ID}/dashboard/clusters`) {
      res.end(JSON.stringify({items: [{id: CLUSTER_ID, name: 'alma-lab', connected: true}]}))
    } else if (req.url === `/v1/organizations/${ORG_ID}/nodes?clusterId=${CLUSTER_ID}`) {
      res.end(JSON.stringify({items: [{clusterId: CLUSTER_ID, node: {uid: 'node-1', name: 'worker-1'}}]}))
    } else if (req.url === `/v1/organizations/${ORG_ID}/campaigns/preview`) {
      res.end(JSON.stringify({targets: [], nodes: [], stageCounts: [1, 0, 0, 0], blockedCount: 0, startAllowed: true, observedAt: '2026-12-12T00:00:00Z'}))
    } else if (req.url === `/v1/organizations/${ORG_ID}/campaigns/${CAMPAIGN_ID}/approve`) {
      res.end(JSON.stringify({decision: 'Approved'}))
    } else if (req.url === `/v1/organizations/${ORG_ID}/clusters/${CLUSTER_ID}/enrollment-tokens/cancel`) {
      res.end(JSON.stringify({tokensCancelled: 1}))
    } else if (req.url === `/v1/organizations/${ORG_ID}/clusters/${CLUSTER_ID}/abandon`) {
      res.end(JSON.stringify({clusterId: CLUSTER_ID, state: 'Abandoned', tokensRevoked: 1}))
    } else if (req.url === `/v1/organizations/${ORG_ID}/clusters/${CLUSTER_ID}/registration-recovery-operator-key-rotations`) {
      res.end(JSON.stringify({id: ROTATION_ID, state: 'PendingApproval'}))
    } else if (req.url === `/v1/organizations/${ORG_ID}/clusters/${CLUSTER_ID}/registration-recovery-operator-keys`) {
      res.end(JSON.stringify({items: []}))
    } else if (req.url === `/v1/organizations/${ORG_ID}/audit`) {
      res.end(JSON.stringify({items: [{id: 1, action: 'agent.enrolled'}]}))
    } else {
      res.end(JSON.stringify({ok: true}))
    }
  })

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const {port} = server.address()
  const apiOrigin = `http://127.0.0.1:${port}`

  try {
    // 1. Login: seal & open encrypted session cookie
    const sealed = await encryptSession({
      token: 'oidc-access-token-e2e',
      organizationID: ORG_ID,
      organizationName: 'Kordex Local',
      role: 'administrator',
      sub: 'admin-sub',
      name: 'Local Admin',
      email: 'admin@kordex.local',
      expiresAt: Date.now() + 3600_000,
    }, SESSION_SECRET)
    const opened = await decryptSession(sealed, SESSION_SECRET)
    assert.equal(opened?.organizationID, ORG_ID)

    const deps = {
      appURL: () => APP_ORIGIN,
      apiURL: () => apiOrigin,
      getSession: async () => (revoked ? null : {token: opened.token, organizationID: opened.organizationID}),
    }

    const call = (method, path, body, extraHeaders = {}) =>
      proxyManagementRequest(
        new Request(`${APP_ORIGIN}/api/kordex/${path.join('/')}`, {
          method,
          headers: {
            ...(method !== 'GET' ? {origin: APP_ORIGIN, 'content-type': 'application/json'} : {}),
            ...extraHeaders,
          },
          body: method !== 'GET' ? JSON.stringify(body ?? {}) : undefined,
        }),
        path,
        deps,
      )

    // 2. Fleet navigation & cluster/node inspection
    const clustersRes = await call('GET', ['dashboard', 'clusters'])
    assert.equal(clustersRes.status, 200)
    assert.equal((await clustersRes.json()).items[0].name, 'alma-lab')

    const nodesRes = await proxyManagementRequest(
      new Request(`${APP_ORIGIN}/api/kordex/nodes?clusterId=${CLUSTER_ID}`),
      ['nodes'],
      deps,
    )
    assert.equal(nodesRes.status, 200)

    // 3. Maintenance planning preview & approval
    const previewRes = await call('POST', ['campaigns', 'preview'], {action: 'ValidateOnly'})
    assert.equal(previewRes.status, 200)
    assert.equal((await previewRes.json()).startAllowed, true)

    const approveRes = await call('POST', ['campaigns', CAMPAIGN_ID, 'approve'], {stage: 0})
    assert.equal(approveRes.status, 200)

    // 4. Security lifecycle: cancel tokens, abandon, recovery key rotation
    const cancelRes = await call('POST', ['clusters', CLUSTER_ID, 'enrollment-tokens', 'cancel'], {})
    assert.equal(cancelRes.status, 200)
    assert.equal((await cancelRes.json()).tokensCancelled, 1)

    const abandonRes = await call('POST', ['clusters', CLUSTER_ID, 'abandon'], {reason: 'unused'})
    assert.equal(abandonRes.status, 200)
    assert.equal((await abandonRes.json()).state, 'Abandoned')

    const keysRes = await call('GET', ['clusters', CLUSTER_ID, 'registration-recovery-operator-keys'])
    assert.equal(keysRes.status, 200)

    const rotateRes = await call('POST', ['clusters', CLUSTER_ID, 'registration-recovery-operator-key-rotations'], {
      publicKeyPem: '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA...\n-----END PUBLIC KEY-----\n',
      proofOfPossessionSignature: 'sig-b64url',
      reason: 'routine rotation',
    })
    assert.equal(rotateRes.status, 200)
    assert.equal((await rotateRes.json()).id, ROTATION_ID)

    // 5. Audit history
    const auditRes = await call('GET', ['audit'])
    assert.equal(auditRes.status, 200)

    // 6. Unauthorized / CSRF / cross-org / unallowlisted route rejections
    const badOrigin = await call('POST', ['clusters', CLUSTER_ID, 'abandon'], {reason: 'csrf'}, {origin: 'https://evil.example'})
    assert.equal(badOrigin.status, 403)

    const orgMismatch = await call('POST', ['clusters', CLUSTER_ID, 'abandon'], {reason: 'wrong-org'}, {'x-kordex-expected-organization': OTHER_ORG_ID})
    assert.equal(orgMismatch.status, 409)

    const unknownRoute = await call('GET', ['internal', 'secrets'])
    assert.equal(unknownRoute.status, 404)

    // 7. Logout: session cleared -> 401
    revoked = true
    const afterLogout = await call('GET', ['dashboard', 'clusters'])
    assert.equal(afterLogout.status, 401)
    assert.ok(seenRequests.length >= 7)
  } finally {
    await new Promise(resolve => server.close(resolve))
  }
})
