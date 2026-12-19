import type { Campaign, Cluster } from './types'

export type MaintenanceTaskId =
  | 'drain-and-verify'
  | 'host-package-upgrade'
  | 'kernel-update-reboot'
  | 'kubernetes-k3s-upgrade'

export interface MaintenanceTaskCard {
  id: MaintenanceTaskId
  title: string
  apiAction: string
  qualificationLabel: 'Supported' | 'Not qualified for Preview'
  summary: string
  safetyGates: string[]
  launchHref: string | null
  readinessNote: string
}

export interface CampaignBoardSummary {
  totalCampaigns: number
  awaitingApproval: number
  activeCount: number
  blockedOrRecovery: number
  connectedClusters: number
  totalClusters: number
  canLaunch: boolean
  tasks: MaintenanceTaskCard[]
}

const LAUNCH_ROLES = new Set(['administrator', 'operator'])

export function buildMaintenanceTaskBoard(input: {
  role: string
  campaigns: ReadonlyArray<Campaign>
  clusters: ReadonlyArray<Cluster>
}): CampaignBoardSummary {
  const canLaunch = LAUNCH_ROLES.has(input.role)
  const connectedClusters = input.clusters.filter(c => c.connected).length
  const totalClusters = input.clusters.length
  const hasConnectedCluster = connectedClusters > 0

  const readinessNote = !hasConnectedCluster
    ? 'No connected clusters currently reporting fresh inventory. Restore cluster connectivity before launching maintenance.'
    : !canLaunch
      ? 'Read-only role: you can inspect readiness, dry-run plans, and campaign audit evidence, but cannot launch maintenance.'
      : `${connectedClusters} of ${totalClusters} clusters connected. Execution still requires signed campaign approval and local Operator safety checks.`

  const supportedHref = canLaunch && hasConnectedCluster ? '/campaigns/new' : null
  const notQualifiedNote = 'Not available in Community Preview: this operation still requires separate real-environment qualification.'

  const tasks: MaintenanceTaskCard[] = [
    {
      id: 'drain-and-verify',
      title: 'Drain and verify node',
      apiAction: 'DrainAndVerify',
      qualificationLabel: 'Supported',
      summary: 'Cordon, PDB-aware evict, verify workload recovery, and uncordon managed nodes with local Operator veto.',
      safetyGates: ['Signed campaign + separate human approval', 'PDB and replacement-capacity checks', 'Local Operator veto & fencing'],
      launchHref: supportedHref,
      readinessNote,
    },
    {
      id: 'host-package-upgrade',
      title: 'OS package maintenance',
      apiAction: 'UpgradePackages',
      qualificationLabel: 'Not qualified for Preview',
      summary: 'Execute digest-pinned Debian or RHEL package upgrades through restricted non-root SSH and signed execution permits.',
      safetyGates: ['Exact pinned package names & SHA-256 digests', 'Restricted root-owned host helper', 'Signed execution receipts'],
      launchHref: null,
      readinessNote: notQualifiedNote,
    },
    {
      id: 'kernel-update-reboot',
      title: 'Kernel update and reboot recovery',
      apiAction: 'UpgradePackages',
      qualificationLabel: 'Not qualified for Preview',
      summary: 'Apply pinned kernel packages via UpgradePackages with explicit reboot policy, boot-ID advancement, and checkpointed Operator continuation.',
      safetyGates: ['Explicit ExpectedKernelVersion & opt-in reboot policy', 'Durable pre-reboot checkpoint', 'Post-reboot boot_id & running-kernel verification'],
      launchHref: null,
      readinessNote: notQualifiedNote,
    },
    {
      id: 'kubernetes-k3s-upgrade',
      title: 'Kubernetes version upgrade (SUC)',
      apiAction: 'UpgradeK3s',
      qualificationLabel: 'Not qualified for Preview',
      summary: 'Run server-first K3s upgrades through digest-pinned System Upgrade Controller with least-privilege RBAC and admission enforcement.',
      safetyGates: ['Digest-pinned SUC controller & target version', 'Server-first control-plane sequencing', 'Admission-enforced signed KORDEX Plan'],
      launchHref: null,
      readinessNote: notQualifiedNote,
    },
  ]

  return {
    totalCampaigns: input.campaigns.length,
    awaitingApproval: input.campaigns.filter(c => c.phase === 'AwaitingApproval').length,
    activeCount: input.campaigns.filter(c => c.phase === 'Running' || c.phase === 'Executing' || c.phase === 'Validating').length,
    blockedOrRecovery: input.campaigns.filter(c => c.phase === 'Blocked' || c.phase === 'RecoveryRequired' || c.phase === 'Failed').length,
    connectedClusters,
    totalClusters,
    canLaunch,
    tasks,
  }
}
