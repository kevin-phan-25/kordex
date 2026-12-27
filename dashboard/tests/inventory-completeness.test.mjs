import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {resolve} from 'node:path'
import {test} from 'node:test'
import {
  assessPageCompleteness,
  assessPageNavigation,
  assessPlannerClusterInventory,
  buildNodesFilterHref,
  classifyLoadFailure,
  describeLoadFailure,
  resolveClusterLookup,
  summarizeCampaignStageProgress,
  summarizeClusterNodeReadiness,
} from '../src/lib/inventory-completeness.ts'
import {pollClusterRegistrationStatus} from '../src/lib/connect-cluster.ts'
import {exactWorkerSelector, previewMatchesSelectedNodes} from '../src/lib/campaign-target.ts'

function makeNode(index, overrides = {}) {
  const uid = `node-uid-${String(index).padStart(4, '0')}`
  const name = `worker-${String(index).padStart(4, '0')}`
  const ready = overrides.ready ?? true
  const fresh = overrides.fresh ?? true
  const present = overrides.present ?? true
  const unschedulable = overrides.unschedulable ?? false
  const controlPlane = overrides.controlPlane ?? false
  return {
    clusterId: overrides.clusterId ?? '11111111-1111-4111-8111-111111111111',
    clusterName: overrides.clusterName ?? 'cluster-alpha',
    fleetId: '22222222-2222-4222-8222-222222222222',
    siteId: '33333333-3333-4333-8333-333333333333',
    observedAt: '2026-12-26T10:00:00Z',
    fresh,
    present,
    node: {
      uid,
      name,
      osImage: 'Ubuntu 24.04 LTS',
      kernelVersion: '6.8.0',
      kubeletVersion: 'v1.34.1',
      architecture: 'amd64',
      containerRuntime: 'containerd://2.0',
      ready,
      unschedulable,
      controlPlane,
      zone: 'us-east-1a',
      labels: {'kubernetes.io/hostname': name},
      conditions: [
        {type: 'Ready', status: ready ? 'True' : 'False'},
        {type: 'MemoryPressure', status: 'False'},
        {type: 'DiskPressure', status: 'False'},
        {type: 'PIDPressure', status: 'False'},
      ],
    },
  }
}

function makeCluster(index, overrides = {}) {
  return {
    id: overrides.id ?? `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
    name: `cluster-${String(index).padStart(4, '0')}`,
    connected: overrides.connected ?? true,
    compatibility: overrides.compatibility ?? null,
  }
}

test('499-node result with limit 500 is provably complete and classifies healthy readiness accurately', () => {
  const nodes = Array.from({length: 499}, (_, idx) => makeNode(idx + 1))
  const completeness = assessPageCompleteness({items: nodes, limit: 500, offset: 0}, 500)
  assert.equal(completeness.complete, true)
  assert.equal(completeness.potentiallyIncomplete, false)
  assert.equal(completeness.reason, 'complete')

  const readiness = summarizeClusterNodeReadiness(
    makeCluster(1, {connected: true}),
    nodes,
    completeness.complete,
  )
  assert.equal(readiness.status, 'Healthy')
  assert.equal(readiness.canClaimAllReady, true)
  assert.equal(readiness.evidenceComplete, true)
  assert.equal(readiness.knownReady, 499)
  assert.equal(readiness.label, '499 / 499')
  assert.equal(readiness.detail, 'Ready')
})

test('exact 500-node result without total or hasMore fails closed as potentially incomplete', () => {
  const nodes = Array.from({length: 500}, (_, idx) => makeNode(idx + 1))
  const completeness = assessPageCompleteness({items: nodes, limit: 500, offset: 0}, 500)
  assert.equal(completeness.complete, false)
  assert.equal(completeness.potentiallyIncomplete, true)
  assert.equal(completeness.reason, 'reached_limit_without_total')
})

test('501-node fixture truncated at 500 never claims healthy readiness and surfaces unobserved nodes', () => {
  const allNodes = Array.from({length: 501}, (_, idx) => makeNode(idx + 1))
  const firstPage = allNodes.slice(0, 500)

  // Legacy Hub response (no total / hasMore)
  const legacyCompleteness = assessPageCompleteness({items: firstPage, limit: 500, offset: 0}, 500)
  assert.equal(legacyCompleteness.potentiallyIncomplete, true)

  // Forward-compatible Hub responses with total or hasMore
  const totalCompleteness = assessPageCompleteness({items: firstPage, limit: 500, offset: 0, total: 501}, 500)
  assert.equal(totalCompleteness.potentiallyIncomplete, true)
  assert.equal(totalCompleteness.reason, 'total_exceeds_loaded')

  const hasMoreCompleteness = assessPageCompleteness({items: firstPage, limit: 500, offset: 0, hasMore: true}, 500)
  assert.equal(hasMoreCompleteness.potentiallyIncomplete, true)
  assert.equal(hasMoreCompleteness.reason, 'has_more')

  // Compatibility metadata reports 501 nodes while only 500 loaded -> distinguishes known Ready vs unobserved
  const readiness = summarizeClusterNodeReadiness(
    makeCluster(1, {
      connected: true,
      compatibility: {status: 'Unknown', distributionHints: [], nodeCount: 501, distinctOSImages: 1, distinctArchitectures: 1, reasonCodes: []},
    }),
    firstPage,
    false,
  )
  assert.equal(readiness.status, 'Partial')
  assert.equal(readiness.canClaimAllReady, false)
  assert.equal(readiness.knownReady, 500)
  assert.equal(readiness.unobservedCount, 1)
  assert.match(readiness.label, /500 known Ready \(1 unobserved\)/)
})

test('partial inventory containing only Ready nodes never classifies cluster as Healthy', () => {
  const readySlice = Array.from({length: 12}, (_, idx) => makeNode(idx + 1, {ready: true}))
  const readiness = summarizeClusterNodeReadiness(
    makeCluster(1, {connected: true}),
    readySlice,
    false,
  )
  assert.notEqual(readiness.status, 'Healthy')
  assert.equal(readiness.status, 'Partial')
  assert.equal(readiness.canClaimAllReady, false)
  assert.equal(readiness.evidenceComplete, false)
  assert.equal(readiness.knownReady, 12)
  assert.match(readiness.label, /12 known Ready \(incomplete\)/)
  assert.match(readiness.detail, /unobserved nodes may be NotReady or stale/i)
})

test('hidden NotReady node at position 501 prevents Healthy classification on truncated page and degrades when complete', () => {
  const allNodes = [
    ...Array.from({length: 500}, (_, idx) => makeNode(idx + 1, {ready: true})),
    makeNode(501, {ready: false}),
  ]
  const truncatedPage = allNodes.slice(0, 500)
  const pageCompleteness = assessPageCompleteness({items: truncatedPage, limit: 500, offset: 0}, 500)
  assert.equal(pageCompleteness.complete, false)

  const partialReadiness = summarizeClusterNodeReadiness(
    makeCluster(1, {connected: true}),
    truncatedPage,
    pageCompleteness.complete,
  )
  assert.notEqual(partialReadiness.status, 'Healthy')
  assert.equal(partialReadiness.canClaimAllReady, false)
  assert.equal(partialReadiness.knownReady, 500)

  // Once full evidence including node 501 is available, NotReady is surfaced as Degraded
  const fullReadiness = summarizeClusterNodeReadiness(
    makeCluster(1, {connected: true}),
    allNodes,
    true,
  )
  assert.equal(fullReadiness.status, 'Degraded')
  assert.equal(fullReadiness.knownReady, 500)
  assert.equal(fullReadiness.knownNotReady, 1)
  assert.equal(fullReadiness.canClaimAllReady, false)
})

test('cluster beyond the first 500 records resolves as incomplete_lookup rather than definitive not_found', () => {
  const allClusters = Array.from({length: 501}, (_, idx) => makeCluster(idx + 1))
  const page500 = {items: allClusters.slice(0, 500), limit: 500, offset: 0}
  const cluster501 = allClusters[500]

  const beyondResult = resolveClusterLookup(page500, cluster501.id, 500)
  assert.equal(beyondResult.kind, 'incomplete_lookup')
  assert.equal(beyondResult.completeness.potentiallyIncomplete, true)

  const foundResult = resolveClusterLookup(page500, allClusters[0].id, 500)
  assert.equal(foundResult.kind, 'found')
  assert.equal(foundResult.cluster.id, allClusters[0].id)

  // Genuinely missing cluster in a complete (<500) response still returns not_found
  const completePage = {items: allClusters.slice(0, 499), limit: 500, offset: 0}
  const missingResult = resolveClusterLookup(completePage, cluster501.id, 500)
  assert.equal(missingResult.kind, 'not_found')
  assert.equal(missingResult.completeness.complete, true)
})

test('incomplete campaign planner inventory blocks bulk select-all while preserving explicit individual selection', () => {
  const clusterA = '11111111-1111-4111-8111-111111111111'
  const clusterB = '22222222-2222-4222-8222-222222222222'
  const full500 = Array.from({length: 500}, (_, idx) => makeNode(idx + 1, {clusterId: clusterA}))
  const small499 = Array.from({length: 499}, (_, idx) => makeNode(idx + 1, {clusterId: clusterB}))

  const completenessByCluster = {
    [clusterA]: assessPageCompleteness({items: full500, limit: 500, offset: 0}, 500),
    [clusterB]: assessPageCompleteness({items: small499, limit: 500, offset: 0}, 500),
  }

  // Cluster A (500 nodes, unknown completeness) blocks select-all
  const incompleteState = assessPlannerClusterInventory([clusterA], completenessByCluster, {})
  assert.equal(incompleteState.hasIncompleteInventory, true)
  assert.equal(incompleteState.canSelectAllEligible, false)
  assert.deepEqual(incompleteState.incompleteClusterIds, [clusterA])
  assert.ok(incompleteState.selectAllBlockedReason)

  // Cluster B (499 nodes, complete) allows select-all
  const completeState = assessPlannerClusterInventory([clusterB], completenessByCluster, {})
  assert.equal(completeState.hasIncompleteInventory, false)
  assert.equal(completeState.canSelectAllEligible, true)
  assert.equal(completeState.selectAllBlockedReason, null)

  // Mixed selection (one complete, one incomplete) fails closed and blocks bulk select-all
  const mixedState = assessPlannerClusterInventory([clusterA, clusterB], completenessByCluster, {})
  assert.equal(mixedState.hasIncompleteInventory, true)
  assert.equal(mixedState.canSelectAllEligible, false)
  assert.deepEqual(mixedState.incompleteClusterIds, [clusterA])

  // Reload error also blocks bulk select-all fail-closed
  const erroredState = assessPlannerClusterInventory([clusterB], completenessByCluster, {[clusterB]: true})
  assert.equal(erroredState.hasIncompleteInventory, true)
  assert.equal(erroredState.canSelectAllEligible, false)

  // Explicit individual target selection still produces exact hostname selector
  const explicitTwo = [full500[0], full500[1]]
  assert.equal(exactWorkerSelector(explicitTwo), 'kubernetes.io/hostname in (worker-0001,worker-0002)')
})

test('preview target mismatch fails closed when Hub resolves extra unobserved or missing nodes', () => {
  const selected = [makeNode(1), makeNode(2)]
  const exactPreview = selected.map(({clusterId, node}) => ({clusterId, node}))
  const expandedPreview = [...exactPreview, {clusterId: selected[0].clusterId, node: makeNode(501).node}]
  const narrowedPreview = [exactPreview[0]]

  assert.equal(previewMatchesSelectedNodes(exactPreview, selected), true)
  assert.equal(previewMatchesSelectedNodes(expandedPreview, selected), false)
  assert.equal(previewMatchesSelectedNodes(narrowedPreview, selected), false)
})

test('older Hub responses without total/hasMore and newer Hub responses with total/hasMore both evaluate deterministically', () => {
  const items500 = Array.from({length: 500}, (_, idx) => makeNode(idx + 1))

  // Older Hub: no total, no hasMore, omitted limit/offset -> uses requestedLimit
  const missingMeta = assessPageCompleteness({items: items500}, 500)
  assert.equal(missingMeta.potentiallyIncomplete, true)
  assert.equal(missingMeta.reason, 'reached_limit_without_total')

  // Newer Hub: explicit total === 500 at offset 0 -> provably complete!
  const exactTotal = assessPageCompleteness({items: items500, limit: 500, offset: 0, total: 500}, 500)
  assert.equal(exactTotal.complete, true)
  assert.equal(exactTotal.potentiallyIncomplete, false)

  // Newer Hub: explicit hasMore === false at offset 0 -> provably complete!
  const explicitNoMore = assessPageCompleteness({items: items500, limit: 500, offset: 0, hasMore: false}, 500)
  assert.equal(explicitNoMore.complete, true)
  assert.equal(explicitNoMore.potentiallyIncomplete, false)

  // Offset > 0 slice is never treated as complete whole-fleet inventory
  const offsetSlice = assessPageCompleteness({items: items500.slice(0, 10), limit: 50, offset: 50}, 50)
  assert.equal(offsetSlice.complete, false)
  assert.equal(offsetSlice.potentiallyIncomplete, true)
  assert.equal(offsetSlice.reason, 'partial_offset_slice')
})

test('connect-cluster wizard and onboarding page remove unsupported universal distribution and OpenShift claims', () => {
  const srcRoot = resolve(import.meta.dirname, '..', 'src')
  const wizard = readFileSync(resolve(srcRoot, 'components/connect-cluster-wizard.tsx'), 'utf8')
  const connectPage = readFileSync(resolve(srcRoot, 'app/connect-cluster/page.tsx'), 'utf8')

  assert.doesNotMatch(wizard, /Works with any Kubernetes distribution/i)
  assert.doesNotMatch(wizard, /Distribution and OS are discovered automatically/i)
  assert.doesNotMatch(wizard, /Self-managed \(K3s, kubeadm, RKE2, OpenShift/i)
  assert.doesNotMatch(connectPage, /register any Kubernetes cluster/i)

  assert.match(wizard, /Architecturally compatible with standard Kubernetes APIs/i)
  assert.match(wizard, /Observer registration/i)
  assert.match(wizard, /Tested connectivity/i)
  assert.match(wizard, /qualified lifecycle operations/i)
  assert.match(wizard, /OpenShift restricted SCC compatibility.*remain unqualified/i)
})

test('larger synthetic inventory fixtures (1,000 / 5,000 / 10,000 nodes and 250 / 500 clusters) preserve fail-closed partial semantics', () => {
  for (const totalNodes of [1000, 5000, 10000]) {
    // Only the first 500 nodes are loaded; the final node in the fleet is NotReady.
    const page1 = Array.from({length: 500}, (_, idx) => makeNode(idx + 1, {ready: true}))
    const legacy = assessPageCompleteness({items: page1, limit: 500, offset: 0}, 500)
    assert.equal(legacy.potentiallyIncomplete, true)

    const withTotal = assessPageCompleteness({items: page1, limit: 500, offset: 0, total: totalNodes}, 500)
    assert.equal(withTotal.potentiallyIncomplete, true)
    assert.equal(withTotal.reason, 'total_exceeds_loaded')

    const readiness = summarizeClusterNodeReadiness(
      makeCluster(1, {
        connected: true,
        compatibility: {status: 'Unknown', distributionHints: [], nodeCount: totalNodes, distinctOSImages: 1, distinctArchitectures: 1, reasonCodes: []},
      }),
      page1,
      false,
    )
    assert.equal(readiness.status, 'Partial')
    assert.equal(readiness.canClaimAllReady, false)
    assert.equal(readiness.knownReady, 500)
    assert.equal(readiness.unobservedCount, totalNodes - 500)

    // Final server-paginated slice (offset = totalNodes - 50, limit = 50) never claims whole-fleet completeness
    const tailSlice = Array.from({length: 50}, (_, idx) => makeNode(totalNodes - 49 + idx, {ready: idx !== 49}))
    const tailCompleteness = assessPageCompleteness({items: tailSlice, limit: 50, offset: totalNodes - 50}, 50)
    assert.equal(tailCompleteness.complete, false)
    assert.equal(tailCompleteness.potentiallyIncomplete, true)
    assert.equal(tailCompleteness.reason, 'partial_offset_slice')
  }

  // 250 clusters with limit 500 is provably complete; 500 clusters without total fails closed as potentially incomplete
  const clusters250 = Array.from({length: 250}, (_, idx) => makeCluster(idx + 1))
  assert.equal(assessPageCompleteness({items: clusters250, limit: 500, offset: 0}, 500).complete, true)

  const clusters500 = Array.from({length: 500}, (_, idx) => makeCluster(idx + 1))
  const lookup501 = resolveClusterLookup({items: clusters500, limit: 500, offset: 0}, makeCluster(501).id, 500)
  assert.equal(lookup501.kind, 'incomplete_lookup')
})

test('all affected Dashboard inventory surfaces wire completeness checks and fail-closed warnings', () => {
  const srcRoot = resolve(import.meta.dirname, '..', 'src')
  const nodesPage = readFileSync(resolve(srcRoot, 'app/nodes/page.tsx'), 'utf8')
  const clustersPage = readFileSync(resolve(srcRoot, 'app/clusters/page.tsx'), 'utf8')
  const clusterDetail = readFileSync(resolve(srcRoot, 'app/fleet/clusters/[id]/page.tsx'), 'utf8')
  const identityRecovery = readFileSync(resolve(srcRoot, 'app/recovery/identity/page.tsx'), 'utf8')
  const campaignForm = readFileSync(resolve(srcRoot, 'components/campaign-form.tsx'), 'utf8')
  const newCampaign = readFileSync(resolve(srcRoot, 'app/campaigns/new/page.tsx'), 'utf8')
  const campaignsPage = readFileSync(resolve(srcRoot, 'app/campaigns/page.tsx'), 'utf8')
  const campaignDetail = readFileSync(resolve(srcRoot, 'app/campaigns/[id]/page.tsx'), 'utf8')
  const campaignOperations = readFileSync(resolve(srcRoot, 'app/campaigns/[id]/operations/page.tsx'), 'utf8')
  const connectPage = readFileSync(resolve(srcRoot, 'app/connect-cluster/page.tsx'), 'utf8')
  const connectWizard = readFileSync(resolve(srcRoot, 'components/connect-cluster-wizard.tsx'), 'utf8')
  const hubTransfer = readFileSync(resolve(srcRoot, 'app/hub-transfer/page.tsx'), 'utf8')
  const policiesPage = readFileSync(resolve(srcRoot, 'app/policies/page.tsx'), 'utf8')
  const adminPage = readFileSync(resolve(srcRoot, 'app/settings/admin/page.tsx'), 'utf8')
  const settingsPage = readFileSync(resolve(srcRoot, 'app/settings/page.tsx'), 'utf8')
  const recoveryPage = readFileSync(resolve(srcRoot, 'app/recovery/page.tsx'), 'utf8')

  assert.match(nodesPage, /assessPageCompleteness/)
  assert.match(nodesPage, /Partial inventory page loaded/)
  assert.match(clustersPage, /summarizeClusterNodeReadiness/)
  assert.match(clustersPage, /Partial inventory loaded/)
  assert.match(clusterDetail, /resolveClusterLookup/)
  assert.match(clusterDetail, /Cluster lookup incomplete/)
  assert.match(identityRecovery, /resolveClusterLookup/)
  assert.match(identityRecovery, /Cluster lookup incomplete/)
  assert.match(campaignForm, /assessPlannerClusterInventory/)
  assert.match(campaignForm, /Select all blocked \(partial inventory\)/)
  assert.match(campaignForm, /previewMatchesSelectedNodes/)
  assert.match(newCampaign, /assessPageCompleteness/)
  assert.doesNotMatch(newCampaign, /offset <= 100000/)
  assert.match(campaignsPage, /Partial operations inventory loaded/)
  assert.match(campaignDetail, /Partial or degraded campaign view/)
  assert.match(campaignDetail, /summarizeCampaignStageProgress/)
  assert.doesNotMatch(campaignDetail, /\|\|'All eligible workers'/)
  assert.match(campaignOperations, /assessPageNavigation/)
  assert.match(connectPage, /Partial directory loaded/)
  assert.match(connectWizard, /pollClusterRegistrationStatus/)
  assert.match(hubTransfer, /Partial directory loaded/)
  assert.match(policiesPage, /Partial policy inventory/)
  assert.match(adminPage, /policyExclusionsIncomplete/)
  assert.match(settingsPage, /Partial inventory loaded/)
  assert.match(settingsPage, /clustersLoadState !== 'loaded'/)
  assert.match(recoveryPage, /Partial cluster directory/)
  assert.match(recoveryPage, /assessPageNavigation/)
})

test('all eight reproduced malformed metadata cases and additional contradictory boundary cases fail closed', () => {
  const tenItems = Array.from({length: 10}, (_, idx) => makeNode(idx + 1))

  const malformedCases = [
    {label: 'negative offset', input: {items: tenItems, limit: 500, offset: -1}},
    {label: 'string offset', input: {items: tenItems, limit: 500, offset: '50'}},
    {label: 'float offset', input: {items: tenItems, limit: 500, offset: 1.5}},
    {label: 'negative total', input: {items: tenItems, limit: 500, offset: 0, total: -5}},
    {label: 'string total', input: {items: tenItems, limit: 500, offset: 0, total: '500'}},
    {label: 'NaN total', input: {items: tenItems, limit: 500, offset: 0, total: Number.NaN}},
    {label: 'string hasMore', input: {items: tenItems, limit: 500, offset: 0, hasMore: 'true'}},
    {label: 'numeric hasMore', input: {items: tenItems, limit: 500, offset: 0, hasMore: 1}},
    {label: 'negative limit', input: {items: tenItems, limit: -10, offset: 0}},
    {label: 'zero limit', input: {items: tenItems, limit: 0, offset: 0}},
    {label: 'non-array items null', input: {items: null, limit: 500, offset: 0}},
    {label: 'non-array items object', input: {items: {}, limit: 500, offset: 0}},
    {label: 'null envelope', input: null},
    {label: 'unsafe integer total', input: {items: tenItems, limit: 500, offset: 0, total: Number.MAX_SAFE_INTEGER + 1}},
  ]

  for (const tc of malformedCases) {
    const result = assessPageCompleteness(tc.input, 500)
    assert.equal(result.complete, false, `malformed case "${tc.label}" must not be complete`)
    assert.equal(result.collectionComplete, false, `malformed case "${tc.label}" must not be collectionComplete`)
    assert.equal(result.pageComplete, false, `malformed case "${tc.label}" must not be pageComplete`)
    assert.equal(result.potentiallyIncomplete, true, `malformed case "${tc.label}" must fail closed`)
    assert.equal(result.malformed, true, `malformed case "${tc.label}" must flag malformed=true`)
    assert.equal(result.reason, 'malformed_metadata', `malformed case "${tc.label}" reason`)
  }

  const contradictoryCases = [
    {label: 'total < loaded', input: {items: tenItems, limit: 500, offset: 0, total: 5}},
    {label: 'loaded > limit', input: {items: tenItems, limit: 5, offset: 0}},
    {label: 'offset + loaded > total', input: {items: tenItems, limit: 50, offset: 45, total: 50}},
    {label: 'hasMore=false with total > offset+loaded', input: {items: tenItems, limit: 50, offset: 0, total: 20, hasMore: false}},
    {label: 'hasMore=true with total == offset+loaded', input: {items: tenItems, limit: 50, offset: 0, total: 10, hasMore: true}},
  ]

  for (const tc of contradictoryCases) {
    const result = assessPageCompleteness(tc.input, 500)
    assert.equal(result.complete, false, `contradictory case "${tc.label}" must not be complete`)
    assert.equal(result.collectionComplete, false)
    assert.equal(result.pageComplete, false)
    assert.equal(result.potentiallyIncomplete, true)
    assert.equal(result.contradictory, true)
    assert.equal(result.reason, 'contradictory_metadata')
  }

  // Malformed cluster lookup never produces definitive not_found
  const malformedLookup = resolveClusterLookup({items: null, limit: 500, offset: 0}, makeCluster(1).id, 500)
  assert.equal(malformedLookup.kind, 'malformed_response')
})

test('valid empty responses, final pages, and filtered completeness distinguish page, collection, and filtered scope', () => {
  // Valid empty unfiltered response (older Hub and newer Hub)
  const emptyOlder = assessPageCompleteness({items: [], limit: 500, offset: 0}, 500)
  assert.equal(emptyOlder.complete, true)
  assert.equal(emptyOlder.collectionComplete, true)
  assert.equal(emptyOlder.pageComplete, true)
  assert.equal(emptyOlder.potentiallyIncomplete, false)

  const emptyNewer = assessPageCompleteness({items: [], limit: 500, offset: 0, total: 0, hasMore: false}, 500)
  assert.equal(emptyNewer.complete, true)
  assert.equal(emptyNewer.collectionComplete, true)
  assert.equal(emptyNewer.pageComplete, true)

  // Final page with offset > 0 establishes pageComplete but NEVER whole-collection completeness
  const finalOffsetPage = assessPageCompleteness(
    {items: Array.from({length: 10}, (_, i) => makeNode(i + 501)), limit: 50, offset: 500, total: 510, hasMore: false},
    50,
  )
  assert.equal(finalOffsetPage.pageComplete, true)
  assert.equal(finalOffsetPage.collectionComplete, false)
  assert.equal(finalOffsetPage.complete, false)
  assert.equal(finalOffsetPage.potentiallyIncomplete, true)
  assert.equal(finalOffsetPage.reason, 'partial_offset_slice')

  // Filtered response at offset 0 can establish filteredComplete without claiming whole-collection completeness
  const filteredComplete = assessPageCompleteness(
    {items: Array.from({length: 5}, (_, i) => makeNode(i + 1)), limit: 50, offset: 0},
    50,
    {filtered: true},
  )
  assert.equal(filteredComplete.scope, 'filtered')
  assert.equal(filteredComplete.filteredComplete, true)
  assert.equal(filteredComplete.collectionComplete, false)
  assert.equal(filteredComplete.pageComplete, true)
})

test('failed upstream requests classify unauthorized vs unavailable vs malformed distinctly', () => {
  assert.equal(classifyLoadFailure({status: 401}), 'unauthorized')
  assert.equal(classifyLoadFailure({status: 403}), 'unauthorized')
  assert.equal(classifyLoadFailure({status: 503}), 'unavailable')
  assert.equal(classifyLoadFailure(new Error('network_reset')), 'unavailable')

  assert.match(describeLoadFailure('unauthorized', 'cluster directory'), /not authorized/i)
  assert.match(describeLoadFailure('malformed', 'cluster directory'), /malformed/i)
  assert.match(describeLoadFailure('unavailable', 'cluster directory'), /never treated as healthy or empty/i)
})

test('campaign stage progress never marks a stage complete from a truncated target slice with hidden incomplete/failed targets', () => {
  const loaded200Succeeded = Array.from({length: 200}, () => ({
    state: 'Succeeded',
    snapshot: {stage: 0},
  }))

  // 200 loaded Succeeded targets out of 250 total (50 hidden Pending/Failed/RecoveryRequired targets beyond page)
  const partialStage0 = summarizeCampaignStageProgress(loaded200Succeeded, 0, false)
  assert.equal(partialStage0.stageComplete, false)
  assert.equal(partialStage0.completenessUnknown, true)
  assert.equal(partialStage0.loadedCount, 200)
  assert.equal(partialStage0.terminalCount, 200)
  assert.match(partialStage0.metaLabel, /200\/200 loaded terminal.*remainder unknown \(partial\)/i)

  // Stage 1 has 0 targets in the first 200 loaded slice when hidden targets belong to Stage 1
  const partialStage1 = summarizeCampaignStageProgress(loaded200Succeeded, 1, false)
  assert.equal(partialStage1.stageComplete, false)
  assert.equal(partialStage1.completenessUnknown, true)
  assert.match(partialStage1.metaLabel, /0 in loaded slice.*remainder unknown \(partial\)/i)

  // When target collection IS verified complete and all targets are terminal without blockers, stageComplete is true
  const completeStage0 = summarizeCampaignStageProgress(loaded200Succeeded, 0, true)
  assert.equal(completeStage0.stageComplete, true)
  assert.equal(completeStage0.completenessUnknown, false)

  // Complete target collection containing a Blocked or RecoveryRequired target is NOT complete
  const blockedTargets = [
    {state: 'Succeeded', snapshot: {stage: 0}},
    {state: 'RecoveryRequired', snapshot: {stage: 0}},
  ]
  const blockedStage0 = summarizeCampaignStageProgress(blockedTargets, 0, true)
  assert.equal(blockedStage0.stageComplete, false)
  assert.equal(blockedStage0.blockedOrRecoveryCount, 1)
})

test('multiple selected clusters preserve mixed request failure, malformed, and incomplete-inventory warnings independently', () => {
  const clusterFailed = '11111111-1111-4111-8111-111111111111'
  const clusterPartial = '22222222-2222-4222-8222-222222222222'
  const clusterComplete = '33333333-3333-4333-8333-333333333333'
  const clusterMalformed = '44444444-4444-4444-8444-444444444444'

  const completenessByCluster = {
    [clusterPartial]: assessPageCompleteness({items: Array.from({length: 500}, (_, i) => makeNode(i + 1)), limit: 500, offset: 0}, 500),
    [clusterComplete]: assessPageCompleteness({items: Array.from({length: 10}, (_, i) => makeNode(i + 1)), limit: 500, offset: 0}, 500),
    [clusterMalformed]: assessPageCompleteness({items: null, limit: 500, offset: 0}, 500),
  }

  const state = assessPlannerClusterInventory(
    [clusterFailed, clusterPartial, clusterComplete, clusterMalformed],
    completenessByCluster,
    {[clusterFailed]: true, [clusterMalformed]: true},
  )

  assert.equal(state.canSelectAllEligible, false)
  assert.equal(state.hasInventoryErrors, true)
  assert.equal(state.hasIncompleteOnlyInventory, true)
  assert.deepEqual(state.erroredClusterIds, [clusterFailed, clusterMalformed])
  assert.deepEqual(state.incompleteOnlyClusterIds, [clusterPartial])
  assert.deepEqual(state.malformedClusterIds, [clusterMalformed])
})

test('node server-side filter href preserves cluster, health, search, and offset across pagination and rejects unsupported health values', () => {
  const clusterId = '11111111-1111-4111-8111-111111111111'
  assert.equal(
    buildNodesFilterHref({clusterId, health: 'unhealthy', search: 'worker-0450', offset: 50}),
    `/nodes?clusterId=${clusterId}&health=unhealthy&search=worker-0450&offset=50`,
  )
  // Unsupported Hub filter value ('cordoned') is never forwarded as a backend health query parameter
  assert.equal(
    buildNodesFilterHref({clusterId, health: 'cordoned', search: 'worker', offset: 0}),
    `/nodes?clusterId=${clusterId}&search=worker`,
  )
  // Resetting filters returns clean /nodes path
  assert.equal(buildNodesFilterHref({clusterId: '', health: '', search: '', offset: 0}), '/nodes')
})

test('connect-cluster bounded polling finds newly registered cluster beyond first 500 records and reports incomplete verification beyond cap', async () => {
  const cluster501Id = makeCluster(501).id
  const cluster2501Id = makeCluster(2501).id

  // Scenario 1: Cluster 501 resides on page 2 (offset=500) and is connected with heartbeat
  const requestedOffsets = []
  const foundBeyond500 = await pollClusterRegistrationStatus(cluster501Id, async (limit, offset) => {
    requestedOffsets.push(offset)
    if (offset === 0) {
      return {ok: true, status: 200, payload: {items: Array.from({length: 500}, (_, i) => makeCluster(i + 1)), limit, offset}}
    }
    if (offset === 500) {
      return {
        ok: true,
        status: 200,
        payload: {
          items: [{...makeCluster(501, {connected: true}), lastHeartbeatAt: '2026-12-26T14:00:00Z'}],
          limit,
          offset,
        },
      }
    }
    return {ok: true, status: 200, payload: {items: [], limit, offset}}
  })
  assert.equal(foundBeyond500.kind, 'connected')
  assert.equal(foundBeyond500.cluster.id, cluster501Id)
  assert.equal(foundBeyond500.pagesChecked, 2)
  assert.deepEqual(requestedOffsets, [0, 500])

  // Scenario 2: Cluster >2000 exceeds bounded 4-page scan -> verification_incomplete (never claims registration failed!)
  let callCount = 0
  const truncatedBeyondCap = await pollClusterRegistrationStatus(cluster2501Id, async (limit, offset) => {
    callCount += 1
    return {
      ok: true,
      status: 200,
      payload: {items: Array.from({length: 500}, (_, i) => makeCluster(offset + i + 1)), limit, offset},
    }
  })
  assert.equal(truncatedBeyondCap.kind, 'verification_incomplete')
  assert.equal(truncatedBeyondCap.reason, 'directory_truncated')
  assert.equal(truncatedBeyondCap.pagesChecked, 4)
  assert.equal(truncatedBeyondCap.loadedCount, 2000)
  assert.equal(callCount, 4)

  // Scenario 3: Malformed response fails closed as verification_incomplete
  const malformedPoll = await pollClusterRegistrationStatus(cluster501Id, async () => ({
    ok: true,
    status: 200,
    payload: {items: null, limit: 500, offset: 0},
  }))
  assert.equal(malformedPoll.kind, 'verification_incomplete')
  assert.equal(malformedPoll.reason, 'malformed_response')
})

test('pagination navigation honors explicit hasMore=false on exact-size page, rejects malformed metadata, and supports older Hub', () => {
  const items100 = Array.from({length: 100}, (_, idx) => ({id: `op-${idx}`}))

  // Exact-size page with explicit hasMore=false MUST NOT expose Next
  const exactFinal = assessPageNavigation({items: items100, limit: 100, offset: 0, hasMore: false}, 100, 0)
  assert.equal(exactFinal.hasNext, false)
  assert.equal(exactFinal.finalPageVerified, true)
  assert.equal(exactFinal.malformedOrContradictory, false)

  // Exact-size page with explicit total === offset + loaded MUST NOT expose Next
  const exactTotalFinal = assessPageNavigation({items: items100, limit: 100, offset: 100, total: 200}, 100, 100)
  assert.equal(exactTotalFinal.hasPrevious, true)
  assert.equal(exactTotalFinal.hasNext, false)
  assert.equal(exactTotalFinal.finalPageVerified, true)

  // Older Hub exact-size page without total/hasMore exposes Next with uncertainty
  const olderFull = assessPageNavigation({items: items100, limit: 100, offset: 0}, 100, 0)
  assert.equal(olderFull.hasNext, true)
  assert.equal(olderFull.nextUncertain, true)
  assert.equal(olderFull.finalPageVerified, false)

  // Malformed metadata or offset mismatch MUST NOT establish a trustworthy final page
  const malformedNav = assessPageNavigation({items: items100, limit: 100, offset: 0, hasMore: 'false'}, 100, 0)
  assert.equal(malformedNav.malformedOrContradictory, true)
  assert.equal(malformedNav.finalPageVerified, false)
  assert.equal(malformedNav.hasNext, false)

  const mismatchedOffset = assessPageNavigation({items: items100.slice(0, 10), limit: 100, offset: 0}, 100, 100)
  assert.equal(mismatchedOffset.malformedOrContradictory, true)
  assert.equal(mismatchedOffset.finalPageVerified, false)
})
