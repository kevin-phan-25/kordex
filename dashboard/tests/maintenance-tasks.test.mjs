import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { buildMaintenanceTaskBoard } from '../src/lib/maintenance-tasks.ts'

const connectedCluster = {
  id: 'c-1',
  organizationId: 'org-1',
  fleetId: 'f-1',
  siteId: 's-1',
  name: 'prod-k3s',
  provider: 'self-managed',
  clusterUid: 'uid-1',
  kubernetesVersion: 'v1.34.1+k3s1',
  snapshotVersion: 5,
  observedAt: '2026-12-18T18:00:00Z',
  lastHeartbeatAt: '2026-12-18T18:00:00Z',
  createdAt: '2026-12-01T00:00:00Z',
  connected: true,
}

const disconnectedCluster = { ...connectedCluster, id: 'c-2', name: 'alma-lab', connected: false }

test('administrator with connected cluster can launch supported DrainAndVerify only', () => {
  const board = buildMaintenanceTaskBoard({
    role: 'administrator',
    campaigns: [
      { id: 'cmp-1', phase: 'AwaitingApproval', reason: '', stage: 0, spec: { name: 'c1', action: 'DrainAndVerify', approvalMode: 'TwoPerson', windows: [] }, progress: { total: 2, pending: 2, active: 0, retryWaiting: 0, succeeded: 0, failed: 0, cancelled: 0, completedAttempts: 0, failedAttempts: 0, consecutiveFailures: 0 }, updatedAt: '' },
      { id: 'cmp-2', phase: 'Blocked', reason: 'PDB', stage: 0, spec: { name: 'c2', action: 'UpgradePackages', approvalMode: 'TwoPerson', windows: [] }, progress: { total: 1, pending: 0, active: 0, retryWaiting: 0, succeeded: 0, failed: 0, cancelled: 0, completedAttempts: 0, failedAttempts: 0, consecutiveFailures: 0 }, updatedAt: '' },
    ],
    clusters: [connectedCluster, disconnectedCluster],
  })
  assert.equal(board.canLaunch, true)
  assert.equal(board.connectedClusters, 1)
  assert.equal(board.totalClusters, 2)
  assert.equal(board.awaitingApproval, 1)
  assert.equal(board.blockedOrRecovery, 1)
  assert.equal(board.activeCount, 0)
  assert.equal(board.tasks.length, 4)
  const drainTask = board.tasks.find(t => t.id === 'drain-and-verify')
  assert.equal(drainTask?.qualificationLabel, 'Supported')
  assert.equal(drainTask?.launchHref, '/campaigns/new')
  // Host, kernel, and Kubernetes upgrades remain unavailable until separately qualified.
  const kernelTask = board.tasks.find(t => t.id === 'kernel-update-reboot')
  assert.equal(kernelTask?.apiAction, 'UpgradePackages')
  assert.equal(kernelTask?.qualificationLabel, 'Not qualified for Preview')
  assert.equal(kernelTask?.launchHref, null)
  const k3sTask = board.tasks.find(t => t.id === 'kubernetes-k3s-upgrade')
  assert.equal(k3sTask?.apiAction, 'UpgradeK3s')
  assert.equal(k3sTask?.launchHref, null)
  assert.equal(board.tasks.find(t => t.id === 'host-package-upgrade')?.launchHref, null)
})

test('viewer role never receives maintenance launch links', () => {
  const board = buildMaintenanceTaskBoard({
    role: 'viewer',
    campaigns: [],
    clusters: [connectedCluster],
  })
  assert.equal(board.canLaunch, false)
  assert.ok(board.tasks.every(t => t.launchHref === null))
})

test('disconnected fleet gates all launch links until connectivity is restored', () => {
  const board = buildMaintenanceTaskBoard({
    role: 'administrator',
    campaigns: [
      { id: 'cmp-active', phase: 'Executing', reason: '', stage: 0, spec: { name: 'active', action: 'DrainAndVerify', approvalMode: 'TwoPerson', windows: [] }, progress: { total: 1, pending: 0, active: 1, retryWaiting: 0, succeeded: 0, failed: 0, cancelled: 0, completedAttempts: 0, failedAttempts: 0, consecutiveFailures: 0 }, updatedAt: '' },
      { id: 'cmp-recovery', phase: 'RecoveryRequired', reason: 'uncertain', stage: 0, spec: { name: 'recovery', action: 'DrainAndVerify', approvalMode: 'TwoPerson', windows: [] }, progress: { total: 1, pending: 0, active: 0, retryWaiting: 0, succeeded: 0, failed: 0, cancelled: 0, completedAttempts: 0, failedAttempts: 0, consecutiveFailures: 0 }, updatedAt: '' },
    ],
    clusters: [disconnectedCluster],
  })
  assert.equal(board.connectedClusters, 0)
  assert.equal(board.totalClusters, 1)
  assert.equal(board.activeCount, 1)
  assert.equal(board.blockedOrRecovery, 1)
  assert.ok(board.tasks.every(t => t.launchHref === null))
})

test('maintenance page summarizes approvals, active runs, recovery, and directs a fully disconnected fleet to recovery', () => {
  const page = readFileSync(new URL('../src/app/campaigns/page.tsx', import.meta.url), 'utf8')
  assert.match(page, /label="Awaiting approval"/)
  assert.match(page, /label="Active runs"/)
  assert.match(page, /label="Blocked or recovery"/)
  assert.match(page, /board\.totalClusters > 0 && board\.connectedClusters === 0/)
  assert.match(page, /Open cluster recovery/)
})
