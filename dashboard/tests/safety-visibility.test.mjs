import assert from 'node:assert/strict'
import {test} from 'node:test'
import {
  effectivePermissionsForRole,
  evaluatePolicyNodeExclusions,
  explainBlockerCode,
  formatLabelSelector,
} from '../src/lib/safety-visibility.ts'
import {scopedProxyTarget} from '../src/lib/proxy.ts'

test('formatLabelSelector formats matchLabels and matchExpressions deterministically', () => {
  assert.equal(formatLabelSelector(null), 'None configured')
  assert.equal(
    formatLabelSelector({
      matchLabels: {b: '2', a: '1'},
      matchExpressions: [{key: 'pool', operator: 'In', values: ['dev', 'stage']}],
    }),
    'a=1 AND b=2 AND pool In [dev, stage]',
  )
})

test('evaluatePolicyNodeExclusions classifies eligible, protected, and excluded nodes accurately', () => {
  const catalog = new Map([
    [
      'c1',
      {
        observedAt: '2026-12-01T12:00:00Z',
        fresh: true,
        items: [
          {
            policy: {name: 'dev-lab-drain-policy', uid: 'u1', generation: 1},
            nodeSelector: {matchLabels: {'kordex.local/maintenance-pool': 'dev-lab'}},
            protectedNodeSelector: {matchLabels: {'node-role.kubernetes.io/control-plane': 'true'}},
            allowedActions: ['ValidateOnly', 'DrainAndVerify'],
            suspended: false,
          },
        ],
      },
    ],
  ])
  const baseNode = {
    osImage: 'Debian',
    kernelVersion: '6.12',
    kubeletVersion: 'v1.36.6',
    architecture: 'amd64',
    containerRuntime: 'containerd',
    ready: true,
    unschedulable: false,
    controlPlane: false,
    zone: 'us-east1-b',
  }
  const nodes = [
    {
      clusterId: 'c1',
      clusterName: 'gcp-managed-k3s',
      fleetId: 'f1',
      siteId: 's1',
      observedAt: '2026-12-01T12:00:00Z',
      fresh: true,
      present: true,
      node: {
        ...baseNode,
        uid: 'n-cp',
        name: 'k3s-server',
        controlPlane: true,
        labels: {'node-role.kubernetes.io/control-plane': 'true'},
      },
    },
    {
      clusterId: 'c1',
      clusterName: 'gcp-managed-k3s',
      fleetId: 'f1',
      siteId: 's1',
      observedAt: '2026-12-01T12:00:00Z',
      fresh: true,
      present: true,
      node: {
        ...baseNode,
        uid: 'n-w1',
        name: 'k3s-worker-1',
        labels: {'kordex.local/maintenance-pool': 'dev-lab', 'operations.kordex.local/maintenance': 'stateless'},
      },
    },
    {
      clusterId: 'c1',
      clusterName: 'gcp-managed-k3s',
      fleetId: 'f1',
      siteId: 's1',
      observedAt: '2026-12-01T12:00:00Z',
      fresh: true,
      present: true,
      node: {
        ...baseNode,
        uid: 'n-w2',
        name: 'k3s-worker-2',
        labels: {'kordex.local/maintenance-pool': 'dev-lab'},
      },
    },
  ]
  const evals = evaluatePolicyNodeExclusions(nodes, catalog)
  assert.equal(evals[0].status, 'Protected')
  assert.equal(evals[1].status, 'Eligible')
  assert.deepEqual(evals[1].eligiblePolicies, ['dev-lab-drain-policy'])
  assert.equal(evals[2].status, 'Excluded')
  assert.ok(evals[2].excludedBy.some(r => r.includes('stateless')))
})

test('proxy allows organization-scoped GET workload inventory and pod observations while rejecting POST', () => {
  const org = '80bd80f9-f097-4474-86f4-b80986fd5423'
  const cluster = '90bd80f9-f097-4474-86f4-b80986fd5423'
  assert.equal(
    scopedProxyTarget('https://hub.example', org, ['memberships'], 'GET', '').pathname,
    `/v1/organizations/${org}/memberships`,
  )
  assert.equal(
    scopedProxyTarget('https://hub.example', org, ['clusters', cluster, 'workloads'], 'GET', '').pathname,
    `/v1/organizations/${org}/clusters/${cluster}/workloads`,
  )
  assert.equal(
    scopedProxyTarget('https://hub.example', org, ['clusters', cluster, 'workloads', 'pods'], 'GET', '?limit=50').pathname,
    `/v1/organizations/${org}/clusters/${cluster}/workloads/pods`,
  )
  assert.throws(() => scopedProxyTarget('https://hub.example', org, ['clusters', cluster, 'workloads'], 'POST', ''))
  assert.throws(() => scopedProxyTarget('https://hub.example', org, ['clusters', cluster, 'workloads', 'pods'], 'POST', ''))
  assert.equal(
    scopedProxyTarget('https://hub.example', org, ['workloads', 'pods'], 'GET', '?issueState=Active').pathname,
    `/v1/organizations/${org}/workloads/pods`,
  )
  assert.equal(
    scopedProxyTarget('https://hub.example', org, ['workloads', 'events'], 'GET', '?resourceUid=pod-uid').pathname,
    `/v1/organizations/${org}/workloads/events`,
  )
  assert.equal(
    scopedProxyTarget('https://hub.example', org, ['workloads', 'incidents'], 'GET', '?state=Active&limit=50').pathname,
    `/v1/organizations/${org}/workloads/incidents`,
  )
  assert.equal(
    scopedProxyTarget('https://hub.example', org, ['workloads', 'log-requests'], 'POST', '').pathname,
    `/v1/organizations/${org}/workloads/log-requests`,
  )
  assert.equal(
    scopedProxyTarget('https://hub.example', org, ['workloads', 'log-requests', '00000000-0000-4000-8000-000000000001'], 'GET', '').pathname,
    `/v1/organizations/${org}/workloads/log-requests/00000000-0000-4000-8000-000000000001`,
  )
  assert.throws(() => scopedProxyTarget('https://hub.example', org, ['workloads', 'events'], 'POST', ''))
  assert.throws(() => scopedProxyTarget('https://hub.example', org, ['workloads', 'pods'], 'POST', ''))
  assert.throws(() => scopedProxyTarget('https://hub.example', org, ['workloads', 'incidents'], 'POST', ''))
})

test('effectivePermissionsForRole and explainBlockerCode cover key governance and safety codes', () => {
  const adminPerms = effectivePermissionsForRole('administrator')
  const viewerPerms = effectivePermissionsForRole('viewer')
  assert.ok(adminPerms.find(p => p.scope.includes('memberships'))?.allowed)
  assert.equal(viewerPerms.find(p => p.scope.includes('memberships'))?.allowed, false)
  assert.equal(adminPerms.find(p => p.scope.includes('Cluster-local authority'))?.allowed, false)
  for (const code of ['PDBBlocked', 'HostNetworkWorkloadOnTarget', 'RequiredNodeAffinityBlocksDrain', 'NoEligibleDestinationNode', 'TopologySpreadConstraintRequiresManualReview', 'NodeLocalPersistentVolumePresent', 'UnsupportedOrUnmanagedWorkload', 'ClusterDeploymentDegraded', 'ClusterSlotBusy']) {
    assert.ok(explainBlockerCode(code).length > 20, code)
  }
  assert.match(explainBlockerCode('TopologySpreadConstraintRequiresManualReview'), /blocked before eviction/)
})
