import assert from 'node:assert/strict'
import {readdirSync, readFileSync} from 'node:fs'
import {resolve} from 'node:path'
import {test} from 'node:test'
import {proxyManagementRequest, scopedProxyTarget} from '../src/lib/proxy.ts'
import {safeRecoveryReturnTo} from '../src/lib/oidc-contract.ts'
import {formatClusterDistribution} from '../src/lib/format.ts'
import {
  effectivePermissionsForRole,
  explainCampaignControlAvailability,
  explainClusterActionAvailability,
} from '../src/lib/safety-visibility.ts'

const org = '80bd80f9-f097-4474-86f4-b80986fd5423'
const clusterID = '90bd80f9-f097-4474-86f4-b80986fd5423'
const opID = 'a0bd80f9-f097-4474-86f4-b80986fd5423'
const origin = 'https://dashboard.example'

function deps(status = 200) {
  const calls = []
  return {
    calls,
    appURL: () => origin,
    apiURL: () => 'https://hub.example',
    getSession: async () => ({token: 'private-token', organizationID: org}),
    fetch: async (url, options) => {
      calls.push({url, options})
      return Response.json({ok: true}, {status})
    },
  }
}

test('maintenance readiness and dry-run proxy routes enforce strict method, origin, and tenant allowlists', async () => {
  // 1. Fleet readiness GET allowed, POST/PUT rejected
  const fleet = deps()
  const fleetRes = await proxyManagementRequest(
    new Request(`${origin}/api/kordex/maintenance-readiness?operation=DrainAndVerify`, {method: 'GET'}),
    ['maintenance-readiness'],
    fleet,
  )
  assert.equal(fleetRes.status, 200)
  assert.equal(fleet.calls[0].url.pathname, `/v1/organizations/${org}/maintenance-readiness`)
  assert.equal(fleet.calls[0].url.search, '?operation=DrainAndVerify')
  assert.throws(() => scopedProxyTarget('https://hub.example', org, ['maintenance-readiness'], 'POST', ''))

  // 2. Cluster readiness GET allowed with valid UUID, rejected on bad UUID or POST
  const cluster = deps()
  const clusterRes = await proxyManagementRequest(
    new Request(`${origin}/api/kordex/clusters/${clusterID}/maintenance-readiness?operation=UpgradeK3s`, {method: 'GET'}),
    ['clusters', clusterID, 'maintenance-readiness'],
    cluster,
  )
  assert.equal(clusterRes.status, 200)
  assert.equal(cluster.calls[0].url.pathname, `/v1/organizations/${org}/clusters/${clusterID}/maintenance-readiness`)
  assert.throws(() => scopedProxyTarget('https://hub.example', org, ['clusters', 'not-a-uuid', 'maintenance-readiness'], 'GET', ''))
  assert.throws(() => scopedProxyTarget('https://hub.example', org, ['clusters', clusterID, 'maintenance-readiness'], 'POST', ''))

  // 3. Dry-run POST allowed with valid origin + JSON + tenant header; GET/bad-origin/wrong-org rejected
  const dryRun = deps()
  const dryRunRes = await proxyManagementRequest(
    new Request(`${origin}/api/kordex/maintenance-plans/dry-run`, {
      method: 'POST',
      headers: {
        origin,
        'content-type': 'application/json',
        'x-kordex-expected-organization': org,
      },
      body: JSON.stringify({operation: 'DrainAndVerify', canaryCount: 1}),
    }),
    ['maintenance-plans', 'dry-run'],
    dryRun,
  )
  assert.equal(dryRunRes.status, 200)
  assert.equal(dryRun.calls[0].url.pathname, `/v1/organizations/${org}/maintenance-plans/dry-run`)
  assert.equal(dryRun.calls[0].options.method, 'POST')

  const badOrigin = deps()
  const badOriginRes = await proxyManagementRequest(
    new Request(`${origin}/api/kordex/maintenance-plans/dry-run`, {
      method: 'POST',
      headers: {origin: 'https://evil.example', 'content-type': 'application/json'},
      body: '{}',
    }),
    ['maintenance-plans', 'dry-run'],
    badOrigin,
  )
  assert.equal(badOriginRes.status, 403)
  assert.equal(badOrigin.calls.length, 0)

  const wrongOrg = deps()
  const wrongOrgRes = await proxyManagementRequest(
    new Request(`${origin}/api/kordex/maintenance-plans/dry-run`, {
      method: 'POST',
      headers: {
        origin,
        'content-type': 'application/json',
        'x-kordex-expected-organization': opID,
      },
      body: '{}',
    }),
    ['maintenance-plans', 'dry-run'],
    wrongOrg,
  )
  assert.equal(wrongOrgRes.status, 409)
  assert.equal(wrongOrg.calls.length, 0)

  assert.throws(() => scopedProxyTarget('https://hub.example', org, ['maintenance-plans', 'dry-run'], 'GET', ''))
  assert.throws(() => scopedProxyTarget('https://hub.example', org, ['maintenance-plans', 'execute'], 'POST', ''))
})

test('safeRecoveryReturnTo allows strict /settings/admin tabs and rejects untrusted targets', () => {
  assert.equal(safeRecoveryReturnTo('/settings/admin'), '/settings/admin')
  assert.equal(safeRecoveryReturnTo('/settings/admin?tab=clusters'), '/settings/admin?tab=clusters')
  assert.equal(safeRecoveryReturnTo('/settings/admin?tab=permissions'), '/settings/admin?tab=permissions')
  for (const rejected of [
    '/settings/admin?tab=evil',
    '/settings/admin?tab=clusters&next=https://evil.example',
    '/settings/admin#section',
    'https://evil.example/settings/admin',
    '//evil.example/settings/admin',
  ]) {
    assert.equal(safeRecoveryReturnTo(rejected), null, `expected null for ${rejected}`)
  }
})

test('RBAC helper contracts match backend routeAccess for approver Resume and operator lifecycle controls', () => {
  // Approver can resume Paused campaigns (routeOperatorOrApprover), but cannot control Running campaigns
  assert.equal(explainCampaignControlAvailability({phase: 'Paused'}, 'approver').allowed, true)
  assert.equal(explainCampaignControlAvailability({phase: 'Running'}, 'approver').allowed, false)
  assert.equal(explainCampaignControlAvailability({phase: 'Paused'}, 'viewer').allowed, false)
  assert.equal(explainCampaignControlAvailability({phase: 'Running'}, 'operator').allowed, true)

  // Operator can issue/cancel tokens and revoke agents; admin-only actions remain blocked for operator
  const enrolledCluster = {
    connected: true,
    clusterUid: 'uid-1',
    registrationLifecycleState: 'Active',
    registrationRetiredAt: null,
    registrationAbandonedAt: null,
  }
  assert.equal(explainClusterActionAvailability(enrolledCluster, 'issue_token', 'operator').allowed, true)
  assert.equal(explainClusterActionAvailability(enrolledCluster, 'revoke_agent', 'operator').allowed, true)
  assert.equal(explainClusterActionAvailability(enrolledCluster, 'cancel_tokens', 'operator').allowed, true)
  assert.equal(explainClusterActionAvailability(enrolledCluster, 'retire', 'operator').allowed, false)
  assert.equal(explainClusterActionAvailability(enrolledCluster, 'rotate_recovery_key', 'operator').allowed, false)
  assert.equal(explainClusterActionAvailability(enrolledCluster, 'issue_token', 'viewer').allowed, false)

  const operatorPerms = effectivePermissionsForRole('operator')
  assert.equal(operatorPerms.find(p => p.scope.includes('/clusters'))?.allowed, true)
  assert.equal(operatorPerms.find(p => p.scope.includes('/memberships'))?.allowed, false)
})

test('source-level capability parity & fail-closed safety invariants hold', () => {
  const srcRoot = resolve(import.meta.dirname, '..', 'src')

  // 1. Cluster detail never shows stale operatorCapabilities as Advertised
  const clusterDetail = readFileSync(resolve(srcRoot, 'app/fleet/clusters/[id]/page.tsx'), 'utf8')
  assert.match(clusterDetail, /!policyCatalog\?\.fresh\s*\?\s*'Unknown \(stale\)'/)
  assert.match(clusterDetail, /\/clusters\/\$\{encodeURIComponent\(id\)\}\/operations/)
  assert.match(clusterDetail, /<th>Conditional<\/th>/)
  assert.match(clusterDetail, /<th>Unsupported<\/th>/)

  // 2. Campaign form verifies k3sUpgradePlanDigest drift before submit
  const campaignForm = readFileSync(resolve(srcRoot, 'components/campaign-form.tsx'), 'utf8')
  assert.match(campaignForm, /oldEntry\.k3sUpgradePlanDigest !== newEntry\.k3sUpgradePlanDigest/)

  // 3. Dry-run planner never allows NodeReboot or UpgradeKernel as standalone campaign actions
  //    and binds dry-run POST requests to the active organization header
  const planner = readFileSync(resolve(srcRoot, 'components/readiness-planner.tsx'), 'utf8')
  assert.match(planner, /op === 'DrainAndVerify' \|\| op === 'UpgradePackages' \|\| op === 'UpgradeK3s'/)
  assert.match(planner, /\/api\/kordex\/maintenance-plans\/dry-run/)
  assert.match(planner, /\/api\/kordex\/maintenance-readiness/)
  assert.match(planner, /'x-kordex-expected-organization':\s*organizationID/)

  // 4. Audit page preserves public key IDs while redacting real secrets
  const auditPage = readFileSync(resolve(srcRoot, 'app/audit/page.tsx'), 'utf8')
  assert.match(auditPage, /destinationhubkeyid/)
  assert.match(auditPage, /recoveryoperatorkeyid/)
  assert.match(auditPage, /secretKeyPattern = \/\(token\|secret\|password\|private\|authorization\|cookie/)

  // 5. Hub transfer links back to /clusters and displays local Hub signing key ID
  const hubTransferPage = readFileSync(resolve(srcRoot, 'app/hub-transfer/page.tsx'), 'utf8')
  assert.match(hubTransferPage, /\/v1\/hub\/registration-transfer-key/)
  assert.doesNotMatch(hubTransferPage, /\/fleet\?tab=clusters/)

  // 6. Every client component mutating /api/kordex/ binds x-kordex-expected-organization
  const componentsDir = resolve(srcRoot, 'components')
  for (const file of readdirSync(componentsDir)) {
    if (!file.endsWith('.tsx') && !file.endsWith('.ts')) continue
    const source = readFileSync(resolve(componentsDir, file), 'utf8')
    const mutatesKordexAPI = source.includes('/api/kordex/') && /method:\s*['"](POST|PUT|PATCH|DELETE)['"]/.test(source)
    if (mutatesKordexAPI) {
      assert.match(
        source,
        /x-kordex-expected-organization/,
        `${file} mutates /api/kordex/ without binding x-kordex-expected-organization`,
      )
    }
  }

  // 7. Signature metadata disclosure (unverified in browser), recovery guided link, and compatibility qualification boundary
  const operationsPage = readFileSync(resolve(srcRoot, 'app/campaigns/[id]/operations/page.tsx'), 'utf8')
  assert.match(operationsPage, /extractOperationSignedEvidence/)
  assert.match(operationsPage, /Signature metadata \(unverified in browser\)/)
  assert.doesNotMatch(operationsPage, /Hub permit signed|Agent report attested/)

  const recoveryPage = readFileSync(resolve(srcRoot, 'app/recovery/page.tsx'), 'utf8')
  assert.doesNotMatch(recoveryPage, /This page is read-only\./)
  assert.match(recoveryPage, /\/recovery\/identity\?clusterId=/)

  const compatibilityPage = readFileSync(resolve(srcRoot, 'app/compatibility/page.tsx'), 'utf8')
  assert.match(compatibilityPage, /Capability, qualification, and release boundaries are separate/)

  // 8. Observed distribution hints win; a self-managed provider fallback is labeled as registration metadata.
  assert.equal(formatClusterDistribution('unknown', 'self-managed'), 'Registered as self-managed; distribution unverified')
  assert.equal(formatClusterDistribution(undefined, 'self-managed'), 'Registered as self-managed; distribution unverified')
  assert.equal(formatClusterDistribution('unknown', 'gke'), 'Distribution unverified')
  assert.equal(formatClusterDistribution('unknown', undefined), 'Distribution unverified')
  assert.equal(formatClusterDistribution('k3s', 'self-managed'), 'k3s')

  // 9. Dashboard Dockerfile carries verifiable OCI source revision metadata
  const dockerfile = readFileSync(resolve(srcRoot, '..', 'Dockerfile'), 'utf8')
  assert.match(dockerfile, /ARG KORDEX_SOURCE_REVISION=/)
  assert.match(dockerfile, /org\.opencontainers\.image\.revision=/)
  assert.match(dockerfile, /org\.opencontainers\.image\.source=/)
  assert.match(dockerfile, /KORDEX_BUILD_REVISION=/)
})
