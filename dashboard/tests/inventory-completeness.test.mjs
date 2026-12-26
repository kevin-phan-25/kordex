import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {resolve} from 'node:path'
import {test} from 'node:test'
import {
  assessPageCompleteness,
  assessPlannerClusterInventory,
  resolveClusterLookup,
  summarizeClusterNodeReadiness,
} from '../src/lib/inventory-completeness.ts'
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
  const connectPage = readFileSync(resolve(srcRoot, 'app/connect-cluster/page.tsx'), 'utf8')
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
  assert.match(campaignDetail, /Partial campaign view/)
  assert.doesNotMatch(campaignDetail, /\|\|'All eligible workers'/)
  assert.match(connectPage, /Partial directory loaded/)
  assert.match(hubTransfer, /Partial directory loaded/)
  assert.match(policiesPage, /Partial policy inventory/)
  assert.match(adminPage, /policyExclusionsIncomplete/)
  assert.match(settingsPage, /Partial inventory loaded/)
  assert.match(recoveryPage, /Partial cluster directory/)
})
