import {
  AlertTriangle,
  CheckCircle2,
  Database,
  HardDrive,
  Network,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
} from 'lucide-react'
import {Status} from './status'
import {explainBlockerCode} from '../lib/safety-visibility'
import type {MaintenanceReadinessReport, WorkloadInventorySnapshot} from '../lib/types'

export type SafetySignal = {
  id: string
  title: string
  state: 'clear' | 'warning' | 'blocked' | 'unknown'
  badge: string
  summary: string
  detail: string
  icon: 'pdb' | 'storage' | 'network' | 'systems' | 'controlplane' | 'concurrency'
}

export function buildProductionSafetySignals({
  snapshot,
  readiness,
  controlPlaneCount,
}: {
  snapshot?: WorkloadInventorySnapshot
  readiness?: MaintenanceReadinessReport
  controlPlaneCount: number
}): SafetySignal[] {
  const inv = snapshot?.inventory
  const sum = inv?.summary
  const fresh = Boolean(snapshot?.fresh && inv?.state === 'Observed')

  const zeroPdbs = sum?.zeroDisruptionPdbs ?? 0
  const totalPdbs = sum?.podDisruptionBudgets ?? 0
  const localPvs = sum?.localPersistentVolumes ?? 0
  const hostNet = sum?.hostNetworkPods ?? 0
  const hostPath = sum?.hostPathPods ?? 0
  const rookState = inv?.storageSystems.rookCeph.state
  const longhornState = inv?.storageSystems.longhorn.state
  const appSignals = (readiness?.applicationSignals ?? []).filter(s => s.state !== 'NotDetected' && s.health !== 'NotApplicable')

  const signals: SafetySignal[] = [
    {
      id: 'pdb',
      title: 'PodDisruptionBudgets',
      state: !fresh ? 'unknown' : zeroPdbs > 0 ? 'blocked' : 'clear',
      badge: !fresh ? 'Unknown' : zeroPdbs > 0 ? `${zeroPdbs} blocking` : `${totalPdbs} healthy`,
      summary: !fresh
        ? 'Fresh PDB evidence is unavailable; drain safety cannot be assumed.'
        : zeroPdbs > 0
          ? `${zeroPdbs} of ${totalPdbs} PDBs currently allow 0 voluntary disruptions, pausing drain on affected nodes.`
          : totalPdbs > 0
            ? `All ${totalPdbs} observed PDBs permit voluntary eviction.`
            : 'No PDBs observed; workloads without disruption budgets remain guarded by local policy.',
      detail: 'Evaluated live from policy/v1 before eviction',
      icon: 'pdb',
    },
    {
      id: 'local-pv',
      title: 'Local storage & PVs',
      state: !fresh ? 'unknown' : localPvs > 0 ? 'blocked' : 'clear',
      badge: !fresh ? 'Unknown' : localPvs > 0 ? `${localPvs} local PV${localPvs === 1 ? '' : 's'}` : 'No local PVs',
      summary: !fresh
        ? 'Persistent volume placement is stale or unobserved.'
        : localPvs > 0
          ? `${localPvs} node-pinned local PersistentVolume${localPvs === 1 ? '' : 's'} detected. Nodes hosting local volumes are blocked unless replica safety is verified.`
          : `${sum?.persistentVolumes ?? 0} PVs / ${sum?.persistentVolumeClaims ?? 0} PVCs observed with no node-local pins.`,
      detail: 'Protects stateful workloads from data loss',
      icon: 'storage',
    },
    {
      id: 'host-constraints',
      title: 'Host network & hostPath',
      state: !fresh ? 'unknown' : (hostNet > 0 || hostPath > 0) ? 'warning' : 'clear',
      badge: !fresh ? 'Unknown' : (hostNet > 0 || hostPath > 0) ? `${hostNet} net · ${hostPath} path` : 'None observed',
      summary: !fresh
        ? 'Host-level pod constraints are unknown until fresh inventory arrives.'
        : (hostNet > 0 || hostPath > 0)
          ? `${hostNet} hostNetwork and ${hostPath} hostPath pods require careful peer capacity verification before drain.`
          : 'No non-DaemonSet hostNetwork or hostPath pods blocking relocation.',
      detail: 'Checked per node against eligible destinations',
      icon: 'network',
    },
    {
      id: 'distributed-storage',
      title: 'Storage & stateful adapters',
      state: !fresh
        ? 'unknown'
        : appSignals.some(s => s.health === 'Degraded' && s.humanInterventionRequired)
          ? 'blocked'
          : appSignals.some(s => s.health === 'Degraded' || s.health === 'Unknown') || rookState === 'Observed' || longhornState === 'Observed'
            ? 'warning'
            : 'clear',
      badge: !fresh
        ? 'Unknown'
        : appSignals.length > 0
          ? `${appSignals.length} active signal${appSignals.length === 1 ? '' : 's'}`
          : rookState === 'Observed'
            ? 'Rook/Ceph observed'
            : longhornState === 'Observed'
              ? 'Longhorn observed'
              : 'No adapters',
      summary: !fresh
        ? 'Distributed storage and database health signals require fresh observations.'
        : appSignals.length > 0
          ? appSignals.map(s => `${s.adapter}: ${s.summary}`).join(' · ')
          : rookState === 'Observed'
            ? inv?.storageSystems.rookCeph.summary || 'Rook/Ceph detected; cluster health is verified before drain.'
            : longhornState === 'Observed'
              ? inv?.storageSystems.longhorn.summary || 'Longhorn detected; replica health is verified before drain.'
              : 'No Rook/Ceph, Longhorn, or stateful database adapters observed.',
      detail: 'Read-only quorum & replication safety signals',
      icon: 'systems',
    },
    {
      id: 'control-plane',
      title: 'Control-plane protection',
      state: controlPlaneCount > 0 ? 'clear' : 'unknown',
      badge: controlPlaneCount > 0 ? `${controlPlaneCount} protected` : 'Unknown',
      summary: controlPlaneCount > 0
        ? `${controlPlaneCount} control-plane node${controlPlaneCount === 1 ? '' : 's'} automatically excluded from worker drain flows to protect API & etcd quorum.`
        : 'Control-plane node topology has not been reported yet.',
      detail: 'Hard local Operator safeguard (cannot be bypassed)',
      icon: 'controlplane',
    },
    {
      id: 'concurrency',
      title: 'Concurrency & local veto',
      state: 'clear',
      badge: '1 node / cluster',
      summary: 'Cluster concurrency is bounded to 1 node at a time. Local Operator independently re-evaluates live state and can veto any operation.',
      detail: 'Enforced by scheduler ceilings + local Operator',
      icon: 'concurrency',
    },
  ]

  return signals
}

function SignalIcon({kind}: {kind: SafetySignal['icon']}) {
  if (kind === 'pdb') return <ShieldAlert size={14} aria-hidden="true" />
  if (kind === 'storage') return <HardDrive size={14} aria-hidden="true" />
  if (kind === 'network') return <Network size={14} aria-hidden="true" />
  if (kind === 'systems') return <Database size={14} aria-hidden="true" />
  if (kind === 'controlplane') return <Shield size={14} aria-hidden="true" />
  return <SlidersHorizontal size={14} aria-hidden="true" />
}

export function ProductionSafetyVisualizer({
  snapshot,
  readiness,
  controlPlaneCount,
}: {
  snapshot?: WorkloadInventorySnapshot
  readiness?: MaintenanceReadinessReport
  controlPlaneCount: number
}) {
  const signals = buildProductionSafetySignals({snapshot, readiness, controlPlaneCount})
  const blockingCount = signals.filter(s => s.state === 'blocked').length
  const warningCount = signals.filter(s => s.state === 'warning').length
  const unknownCount = signals.filter(s => s.state === 'unknown').length

  return (
    <section className="card workload-section" aria-labelledby="production-safety-heading">
      <div className="card-head">
        <div>
          <h2 id="production-safety-heading" className="card-title">Production safety gates</h2>
          <div className="card-description">
            Human-readable summary of disruption budgets, storage pins, stateful systems, and quorum protections.
          </div>
        </div>
        <Status
          value={blockingCount > 0 ? 'Blocked' : warningCount > 0 ? 'Warning' : unknownCount > 0 ? 'Unknown' : 'Healthy'}
          label={blockingCount > 0 ? `${blockingCount} safety gate${blockingCount === 1 ? '' : 's'} blocking` : warningCount > 0 ? `${warningCount} advisory notice${warningCount === 1 ? '' : 's'}` : unknownCount > 0 ? 'Preflight unknown' : 'Preflight clear'}
        />
      </div>
      <div className="card-body">
        <div className="safety-grid">
          {signals.map(signal => (
            <article key={signal.id} className={`safety-check-card ${signal.state}`}>
              <div className="safety-check-head">
                <span className="safety-check-title">
                  <SignalIcon kind={signal.icon} />
                  {signal.title}
                </span>
                <Status
                  value={signal.state === 'clear' ? 'Healthy' : signal.state === 'blocked' ? 'Blocked' : signal.state === 'warning' ? 'Warning' : 'Unknown'}
                  label={signal.badge}
                />
              </div>
              <div className="safety-check-desc">{signal.summary}</div>
              <div className="safety-check-meta">{signal.detail}</div>
            </article>
          ))}
        </div>

        {(snapshot?.inventory?.nodes ?? []).some(n => n.blockers.length > 0) && (
          <details className="disclosure" style={{marginTop: 12, marginBottom: 0}}>
            <summary>
              <span style={{display: 'inline-flex', alignItems: 'center', gap: 7}}>
                <AlertTriangle size={14} aria-hidden="true" />
                Inspect exact node-level safety blockers ({snapshot?.inventory?.summary.nodesWithBlockers ?? 0} nodes)
              </span>
              <span className="secondary-cell">Raw reason codes &amp; affected resources</span>
            </summary>
            <div className="disclosure-body">
              <div className="stack" style={{gap: 8}}>
                {(snapshot?.inventory?.nodes ?? [])
                  .filter(n => n.blockers.length > 0)
                  .map(node => (
                    <div key={node.nodeUid} style={{paddingBottom: 8, borderBottom: '1px solid var(--border)'}}>
                      <div className="primary-cell" style={{marginBottom: 4}}>{node.nodeName}</div>
                      {node.blockers.map((b, i) => (
                        <div className="operation-block-reason" style={{maxWidth: '100%'}} key={`${b.code}-${i}`}>
                          <div>{b.code}{b.resource ? ` · ${b.resource}` : ''}</div>
                          <div style={{fontWeight: 400, marginTop: 2}}>{b.explanation || explainBlockerCode(b.code)}</div>
                        </div>
                      ))}
                    </div>
                  ))}
              </div>
            </div>
          </details>
        )}

        {blockingCount === 0 && warningCount === 0 && unknownCount === 0 && (
          <div className="banner info" style={{marginTop: 12, marginBottom: 0}}>
            <CheckCircle2 size={14} aria-hidden="true" />
            <span>Advisory safety signals are clear. The cluster-local Operator always performs fresh live checks before any node drain or upgrade.</span>
          </div>
        )}
        {blockingCount === 0 && warningCount === 0 && unknownCount > 0 && (
          <div className="banner warning" style={{marginTop: 12, marginBottom: 0}}>
            <AlertTriangle size={14} aria-hidden="true" />
            <span>Safety signals cannot be verified while cluster observations are stale or incomplete. Unknown is not healthy; restore fresh Agent reporting before evaluating maintenance.</span>
          </div>
        )}
      </div>
    </section>
  )
}
