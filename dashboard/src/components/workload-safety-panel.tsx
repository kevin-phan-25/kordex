import Link from 'next/link'
import {Database,HardDrive,Layers,ShieldAlert} from 'lucide-react'
import {Status} from './status'
import {HelpTip} from './help-tip'
import {date} from '../lib/format'
import {explainBlockerCode} from '../lib/safety-visibility'
import type {ClusterCapabilities,NodeSafetyEvidence,WorkloadInventorySnapshot} from '../lib/types'

function storageBadge(state: 'Observed' | 'NotInstalled' | 'Unknown') {
  if (state === 'Observed') return <span className="status amber">Observed</span>
  if (state === 'NotInstalled') return <span className="status gray">Not installed</span>
  return <span className="status red">Unknown</span>
}

export function ClusterWorkloadSafetyPanel({
  clusterId,
  snapshot,
  capabilities,
  unavailable,
}: {
  clusterId: string
  snapshot?: WorkloadInventorySnapshot
  capabilities?: ClusterCapabilities
  unavailable?: boolean
}) {
  const inv = snapshot?.inventory
  const sum = inv?.summary
  const requiredSnapshotResources = ['nodes','pods','deployments','replicaSets','statefulSets','daemonSets','podDisruptionBudgets','persistentVolumes','persistentVolumeClaims']
  const snapshotVersion = inv?.resourceVersions?.nodes
  const snapshotComplete = inv?.state === 'Observed' && Boolean(snapshotVersion) && requiredSnapshotResources.every(name => inv.resourceVersions?.[name] === snapshotVersion)
  const inventoryStatus = !inv ? 'Not reported' : inv.state === 'Observed' && !snapshotComplete
    ? `${inv.state} · ${snapshot?.fresh ? 'Fresh' : 'Stale'} · completeness unknown`
    : `${inv.state} · ${snapshot?.fresh ? 'Fresh' : 'Stale'}`

  return <section className="card" style={{marginBottom: 16}} aria-labelledby="workload-storage-safety-title">
    <div className="card-head">
      <div>
        <h2 id="workload-storage-safety-title" className="card-title">Workload, scheduling &amp; storage safety visibility</h2>
        <div className="card-description">Agent-reported read-only inventory of Deployments, StatefulSets, DaemonSets, Pods, PDBs, affinity, taints/tolerations, PVs/PVCs, hostPath, hostNetwork, Rook/Ceph, and Longhorn. Local operator re-evaluates live API state before any mutation.</div>
      </div>
      <div style={{display: 'flex', gap: 8, alignItems: 'center'}}>
        <span className={`status ${unavailable ? 'gray' : snapshot?.fresh && snapshotComplete ? 'green' : inv?.state === 'Partial' || (snapshot?.fresh && inv?.state === 'Observed' && !snapshotComplete) ? 'amber' : 'gray'}`}>
          {unavailable ? 'Unavailable' : inventoryStatus}
        </span>
      </div>
    </div>
    <div className="card-body">
      {unavailable && <div className="banner warning">Workload and storage inventory endpoint is temporarily unavailable.</div>}
      {!unavailable && !inv && <div className="banner info">No workload or storage inventory snapshot has been reported by the cluster agent yet. Ensure the cluster agent runs a build with read-only workload visibility enabled.</div>}
      {inv && inv.state !== 'Observed' && <div className="banner warning">Workload inventory state is <strong>{inv.state}</strong>{inv.reasonCode ? ` (${inv.reasonCode})` : ''}. Missing Kubernetes read permissions or unavailable resources are never fabricated.</div>}
      {inv?.state === 'Observed' && !snapshotComplete && <div className="banner warning">This inventory predates or lacks a shared resource-version snapshot across required resources. Treat its completeness as unknown; restore agent connectivity and wait for a complete report before planning. Reloading the dashboard cannot request one.</div>}

      {inv && sum && <>
        <div className="metrics-grid" style={{marginBottom: 16}}>
          <div className="card metric">
            <div className="metric-top">Controllers<span className="metric-icon teal"><Layers size={15}/></span></div>
            <div className="metric-value">{sum.deployments}D · {sum.statefulSets}S · {sum.daemonSets}DS</div>
            <div className="metric-foot">{sum.degradedDeployments} degraded deployments · {sum.pods} pods ({sum.unhealthyPods} non-ready)</div>
          </div>
          <div className="card metric">
            <div className="metric-top">Disruption budgets<span className="metric-icon orange"><ShieldAlert size={15}/></span></div>
            <div className="metric-value">{sum.podDisruptionBudgets} PDBs</div>
            <div className="metric-foot">{sum.zeroDisruptionPdbs} allowing 0 disruptions · observed {date(snapshot?.observedAt)}</div>
          </div>
          <div className="card metric">
            <div className="metric-top">Storage &amp; local state<span className="metric-icon"><HardDrive size={15}/></span></div>
            <div className="metric-value">{sum.persistentVolumes} PV · {sum.persistentVolumeClaims} PVC</div>
            <div className="metric-foot">{sum.localPersistentVolumes} local PVs · {sum.hostPathPods} hostPath pods · {sum.hostNetworkPods} hostNetwork pods</div>
          </div>
          <div className="card metric">
            <div className="metric-top">Storage systems<span className="metric-icon"><Database size={15}/></span></div>
            <div className="metric-value" style={{fontSize: 15}}>Rook: {inv.storageSystems.rookCeph.state} · Longhorn: {inv.storageSystems.longhorn.state}</div>
            <div className="metric-foot">{sum.nodesWithBlockers} of {inv.nodes.length} nodes have active safety blockers</div>
          </div>
        </div>

        {/* Storage systems & CSI/provisioner evidence */}
        <div className="grid-equal" style={{marginBottom: 16}}>
          <div className="card">
            <div className="card-head">
              <div><h3 className="card-title">Rook / Ceph evidence</h3><div className="card-description">Source: {inv.storageSystems.rookCeph.source}</div></div>
              {storageBadge(inv.storageSystems.rookCeph.state)}
            </div>
            <div className="card-body">
              <div className="secondary-cell" style={{whiteSpace: 'normal'}}>{inv.storageSystems.rookCeph.summary}</div>
              {inv.storageSystems.rookCeph.resources.length > 0 && <div className="monospace" style={{marginTop: 8, whiteSpace: 'normal'}}>{inv.storageSystems.rookCeph.resources.join(' · ')}</div>}
              {inv.storageSystems.rookCeph.pods.length > 0 && <div className="secondary-cell" style={{marginTop: 6}}>Pods: {inv.storageSystems.rookCeph.pods.slice(0, 8).join(', ')}</div>}
            </div>
          </div>
          <div className="card">
            <div className="card-head">
              <div><h3 className="card-title">Longhorn evidence</h3><div className="card-description">Source: {inv.storageSystems.longhorn.source}</div></div>
              {storageBadge(inv.storageSystems.longhorn.state)}
            </div>
            <div className="card-body">
              <div className="secondary-cell" style={{whiteSpace: 'normal'}}>{inv.storageSystems.longhorn.summary}</div>
              {inv.storageSystems.longhorn.resources.length > 0 && <div className="monospace" style={{marginTop: 8, whiteSpace: 'normal'}}>{inv.storageSystems.longhorn.resources.slice(0, 8).join(' · ')}</div>}
              {inv.storageSystems.longhorn.pods.length > 0 && <div className="secondary-cell" style={{marginTop: 6}}>Pods: {inv.storageSystems.longhorn.pods.slice(0, 8).join(', ')}</div>}
            </div>
          </div>
        </div>

        {capabilities && <div className="banner info" style={{marginBottom: 16}}>
          <div>
            <strong>Cluster storage &amp; runtime capabilities ({date(capabilities.observedAt)}):</strong>{' '}
            CSI drivers: <code className="monospace">{capabilities.csiDrivers.state === 'Observed' ? (capabilities.csiDrivers.values.join(', ') || 'none') : capabilities.csiDrivers.reasonCode ?? 'Unknown'}</code> ·{' '}
            StorageClass provisioners: <code className="monospace">{capabilities.storageProvisioners.state === 'Observed' ? (capabilities.storageProvisioners.values.join(', ') || 'none') : capabilities.storageProvisioners.reasonCode ?? 'Unknown'}</code> ·{' '}
            CNI hints: <code className="monospace">{capabilities.cniHints.state === 'Observed' ? (capabilities.cniHints.values.join(', ') || 'none') : capabilities.cniHints.reasonCode ?? 'Unknown'}</code>
          </div>
        </div>}

        {/* Node-to-Workload safety matrix */}
        <div className="card" style={{marginBottom: 16}}>
          <div className="card-head">
            <div><h3 className="card-title">Workload-to-node safety matrix &amp; active blockers</h3><div className="card-description">Per-node hosted workloads, eligible drain destination peers, local PVs, and exact preflight blockers.</div></div>
          </div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Node</th><th>Hosted Pods &amp; Controllers</th><th>Local PVs</th><th>Eligible Destinations</th><th>Safety Status &amp; Blockers</th></tr></thead>
              <tbody>
                {inv.nodes.map(n => <tr key={n.nodeUid}>
                  <td className="primary-cell">
                    <Link className="table-link" href={`/fleet/nodes/${encodeURIComponent(n.nodeUid)}?clusterId=${encodeURIComponent(clusterId)}`}>{n.nodeName}</Link>
                    <div className="secondary-cell">{n.controlPlane ? 'control-plane' : n.statelessOptIn ? 'worker (stateless)' : 'worker (no opt-in)'} · {n.podCount} pods</div>
                  </td>
                  <td style={{whiteSpace: 'normal', maxWidth: 320}}>
                    {n.pods.length === 0 ? <span className="secondary-cell">No active pods</span> : n.pods.map(p => <div key={`${p.namespace}/${p.name}`} style={{marginBottom: 4}}>
                      <strong>{p.ownerKind}/{p.ownerName || p.name}</strong> <span className="secondary-cell">({p.namespace})</span>
                      {p.hostNetwork && <span className="status red" style={{marginLeft: 4}}>hostNetwork</span>}
                      {p.hostPathVolumes.length > 0 && <span className="status red" style={{marginLeft: 4}}>hostPath</span>}
                      {p.pvcNames.length > 0 && <span className="status amber" style={{marginLeft: 4}}>PVC:{p.pvcNames.join(',')}</span>}
                      {p.requiredNodeAffinity && <span className="status amber" style={{marginLeft: 4}}>reqNodeAffinity</span>}
                      {p.podAntiAffinity && <span className="status blue" style={{marginLeft: 4}}>antiAffinity</span>}
                      {p.matchingPdbs.length > 0 && <span className={`status ${(p.minPdbDisruptions ?? 0) < 1 ? 'red' : 'green'}`} style={{marginLeft: 4}}>PDB:{p.matchingPdbs.join(',')} (allow {p.minPdbDisruptions ?? 0})</span>}
                    </div>)}
                  </td>
                  <td className="monospace">{n.localPvNames.length ? n.localPvNames.join(', ') : 'None'}</td>
                  <td>{n.eligibleDestinationNodes.length ? n.eligibleDestinationNodes.join(', ') : <span className="status red">None eligible</span>}</td>
                  <td style={{whiteSpace: 'normal', maxWidth: 400}}>
                    {n.blockers.length === 0
                      ? <span className="status green">No preflight blockers</span>
                      : n.blockers.map((b, idx) => <div className="operation-block-reason" key={`${b.code}-${b.resource}-${idx}`}>
                          <div>{b.code}{b.resource ? ` · ${b.resource}` : ''}</div>
                          <div style={{fontWeight: 400, marginTop: 2}}>{b.explanation || explainBlockerCode(b.code)}</div>
                        </div>)}
                  </td>
                </tr>)}
              </tbody>
            </table>
          </div>
        </div>

        {/* Workloads table */}
        <div className="card" style={{marginBottom: 16}}>
          <div className="card-head">
            <div><h3 className="card-title">Workloads (Deployments, StatefulSets, DaemonSets)</h3><div className="card-description">Controller health, node placement, PDB bindings, affinity, tolerations, host mounts, and blockers.</div></div>
            <span className="status gray">{inv.workloads.length} controllers</span>
          </div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Workload</th><th>Health</th><th>Nodes</th><th>PDBs</th><th>Scheduling &amp; Host Constraints</th><th>Tolerations</th><th>Blockers</th></tr></thead>
              <tbody>
                {inv.workloads.map(w => <tr key={`${w.kind}/${w.namespace}/${w.name}`}>
                  <td className="primary-cell">{w.kind}/{w.name}<div className="secondary-cell">{w.namespace} · {w.readyReplicas}/{w.replicas} ready</div></td>
                  <td><Status value={w.healthy ? 'Healthy' : 'Unhealthy'}/></td>
                  <td>{w.nodes.length ? w.nodes.join(', ') : 'None'}</td>
                  <td>{w.pdbNames.length ? w.pdbNames.join(', ') : <span className="secondary-cell">None</span>}</td>
                  <td style={{whiteSpace: 'normal', maxWidth: 300}}>
                    <div style={{display: 'flex', gap: 4, flexWrap: 'wrap', marginBottom: 4}}>
                      {w.hasHostNetwork && <span className="status red">hostNetwork</span>}
                      {w.hasHostPath && <span className="status red">hostPath</span>}
                      {w.hasLocalPv && <span className="status red">LocalPV</span>}
                      {w.hasPvc && <span className="status amber">PVC</span>}
                      {w.hasRequiredNodeAffinity && <span className="status amber">RequiredNodeAffinity</span>}
                      {w.hasRequiredAntiAffinity && <span className="status amber">RequiredAntiAffinity</span>}
                      {w.hasPodAntiAffinity && !w.hasRequiredAntiAffinity && <span className="status blue">PreferredAntiAffinity</span>}
                    </div>
                    {w.nodeSelectorSummary && <div className="monospace">nodeSelector: {w.nodeSelectorSummary}</div>}
                    {w.affinitySummary && <div className="secondary-cell" style={{whiteSpace: 'normal'}}>{w.affinitySummary}</div>}
                  </td>
                  <td className="monospace" style={{whiteSpace: 'normal', maxWidth: 180}}>{w.tolerations.length ? w.tolerations.join(', ') : 'None'}</td>
                  <td style={{whiteSpace: 'normal', maxWidth: 260}}>
                    {w.blockers.length ? w.blockers.map(b => <span key={b} className="status red" style={{marginRight: 4, marginBottom: 4}}>{b}</span>) : <span className="status green">None</span>}
                  </td>
                </tr>)}
              </tbody>
            </table>
            {inv.workloads.length === 0 && <div className="empty"><strong>No workload controllers reported</strong></div>}
          </div>
        </div>

        {/* PDBs + PVs/PVCs side-by-side */}
        <div className="grid-equal">
          <div className="card">
            <div className="card-head">
              <div><h3 className="card-title">PodDisruptionBudgets <HelpTip label="Pod disruption budget help">A PDB limits voluntary pod disruption while maintaining the workload’s configured availability. An allowance of zero can block drain; the local operator checks current Kubernetes state again before maintenance.</HelpTip></h3><div className="card-description">Live disruption allowances observed from policy/v1.</div></div>
              <span className="status gray">{inv.podDisruptionBudgets.length}</span>
            </div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>PDB</th><th>Budget</th><th>Healthy / Expected</th><th>Allowed</th></tr></thead>
                <tbody>
                  {inv.podDisruptionBudgets.map(p => <tr key={`${p.namespace}/${p.name}`}>
                    <td className="primary-cell">{p.name}<div className="secondary-cell">{p.namespace} · {p.selectorSummary}</div></td>
                    <td>{p.minAvailable ? `minAvailable=${p.minAvailable}` : `maxUnavailable=${p.maxUnavailable || '—'}`}</td>
                    <td>{p.currentHealthy} / {p.expectedPods} (desired {p.desiredHealthy})</td>
                    <td><span className={`status ${p.disruptionsAllowed < 1 ? 'red' : 'green'}`}>{p.disruptionsAllowed}</span></td>
                  </tr>)}
                </tbody>
              </table>
              {inv.podDisruptionBudgets.length === 0 && <div className="empty"><strong>No PodDisruptionBudgets found</strong>Workloads without PDBs are blocked from drain by default.</div>}
            </div>
          </div>

          <div className="card">
            <div className="card-head">
              <div><h3 className="card-title">PersistentVolumes &amp; Claims <HelpTip label="Local persistent volume help">A local PV is tied to node-local storage and may not move with its pod. Kordex shows observed placement evidence; it does not infer storage replication or repairability.</HelpTip></h3><div className="card-description">Actual PVs, local PV node affinity, and mounted PVCs.</div></div>
              <span className="status gray">{inv.persistentVolumes.length} PV · {inv.persistentVolumeClaims.length} PVC</span>
            </div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Resource</th><th>Type / Class</th><th>Phase</th><th>Nodes / Affinity</th></tr></thead>
                <tbody>
                  {inv.persistentVolumes.map(pv => <tr key={`pv-${pv.name}`}>
                    <td className="primary-cell">PV/{pv.name}<div className="secondary-cell">{pv.claimRef || 'Unbound'}</div></td>
                    <td>{pv.volumeType}{pv.local ? ' (LOCAL)' : ''}<div className="secondary-cell">{pv.storageClass || pv.provisioner || '—'}</div></td>
                    <td><Status value={pv.phase === 'Bound' ? 'Healthy' : 'Pending'}/></td>
                    <td style={{whiteSpace: 'normal', maxWidth: 220}}>
                      {pv.matchedNodes.length ? pv.matchedNodes.join(', ') : pv.local ? (pv.placementKnown ? 'No matching node' : 'Placement unknown (fail-closed)') : 'Cluster-scoped'}
                      {pv.nodeAffinitySummary && <div className="monospace">{pv.nodeAffinitySummary}</div>}
                    </td>
                  </tr>)}
                  {inv.persistentVolumeClaims.map(pvc => <tr key={`pvc-${pvc.namespace}/${pvc.name}`}>
                    <td className="primary-cell">PVC/{pvc.name}<div className="secondary-cell">{pvc.namespace} → {pvc.volumeName || 'Pending'}</div></td>
                    <td>{pvc.local ? 'Local PVC' : 'PVC'}<div className="secondary-cell">{pvc.storageClass || 'default'}</div></td>
                    <td><Status value={pvc.phase === 'Bound' ? 'Healthy' : 'Pending'}/></td>
                    <td style={{whiteSpace: 'normal', maxWidth: 220}}>
                      {pvc.nodes.length ? `Nodes: ${pvc.nodes.join(', ')}` : 'Not mounted'}
                      {pvc.mountedByPods.length > 0 && <div className="secondary-cell">Pods: {pvc.mountedByPods.join(', ')}</div>}
                    </td>
                  </tr>)}
                </tbody>
              </table>
              {inv.persistentVolumes.length === 0 && inv.persistentVolumeClaims.length === 0 && <div className="empty"><strong>No PersistentVolumes or Claims</strong>No persistent storage objects observed in this cluster.</div>}
            </div>
          </div>
        </div>
      </>}
    </div>
  </section>
}

export function NodeWorkloadSafetyPanel({
  nodeSafety,
  observedAt,
  fresh,
}: {
  nodeSafety?: NodeSafetyEvidence
  observedAt?: string | null
  fresh?: boolean
}) {
  return <section className="card" style={{marginBottom: 16}} aria-labelledby="node-workload-safety-title">
    <div className="card-head">
      <div>
        <h2 id="node-workload-safety-title" className="card-title">Hosted workloads, storage &amp; maintenance blockers</h2>
        <div className="card-description">Real workload-to-node relationships, scheduling constraints, PDB allowances, and preflight safety blockers for this node.</div>
      </div>
      <span className={`status ${!nodeSafety ? 'gray' : nodeSafety.blockers.length > 0 ? 'red' : fresh ? 'green' : 'amber'}`}>
        {!nodeSafety ? 'Not reported' : nodeSafety.blockers.length > 0 ? `${nodeSafety.blockers.length} blocker${nodeSafety.blockers.length === 1 ? '' : 's'}` : 'No blockers'}
      </span>
    </div>
    <div className="card-body">
      {!nodeSafety && <div className="banner info">No per-node workload safety evidence has been reported yet.</div>}
      {nodeSafety && <>
        <div className="detail-stats" style={{marginBottom: 14, flexWrap: 'wrap'}}>
          <div><div className="detail-stat-label">Active Pods</div><div className="detail-stat-value">{nodeSafety.podCount}</div></div>
          <div><div className="detail-stat-label">Local PVs</div><div className="detail-stat-value">{nodeSafety.localPvNames.length ? nodeSafety.localPvNames.join(', ') : 'None'}</div></div>
          <div><div className="detail-stat-label">Eligible Drain Destinations</div><div className="detail-stat-value">{nodeSafety.eligibleDestinationNodes.length ? nodeSafety.eligibleDestinationNodes.join(', ') : 'None'}</div></div>
          <div><div className="detail-stat-label">Observed</div><div className="detail-stat-value" style={{fontSize: 13}}>{date(observedAt)}</div></div>
        </div>
        {nodeSafety.blockers.length > 0 && <div style={{marginBottom: 14}}>
          {nodeSafety.blockers.map((b, idx) => <div className="operation-block-reason" style={{maxWidth: '100%'}} key={`${b.code}-${b.resource}-${idx}`}>
            <div>{b.code}{b.resource ? ` · ${b.resource}` : ''} ({b.category})</div>
            <div style={{fontWeight: 400, marginTop: 2}}>{b.explanation || explainBlockerCode(b.code)}</div>
          </div>)}
        </div>}
        <div className="table-wrap">
          <table>
            <thead><tr><th>Pod &amp; Owner</th><th>Ready</th><th>Storage / Host</th><th>Affinity, Anti-Affinity &amp; Tolerations</th><th>PDB</th><th>Destinations</th><th>Blockers</th></tr></thead>
            <tbody>
              {nodeSafety.pods.map(p => <tr key={`${p.namespace}/${p.name}`}>
                <td className="primary-cell">{p.name}<div className="secondary-cell">{p.namespace} · {p.ownerKind}/{p.ownerName || p.name}</div></td>
                <td><Status value={p.ready ? 'Healthy' : 'Unhealthy'}/></td>
                <td style={{whiteSpace: 'normal', maxWidth: 200}}>
                  {p.hostNetwork && <span className="status red" style={{marginRight: 4}}>hostNetwork</span>}
                  {p.hostPathVolumes.length > 0 && <div className="monospace">hostPath: {p.hostPathVolumes.join(', ')}</div>}
                  {p.pvcNames.length > 0 && <div className="monospace">PVC: {p.pvcNames.join(', ')}</div>}
                  {p.emptyDirOrEphemeral && <div className="secondary-cell">emptyDir/ephemeral</div>}
                  {!p.hostNetwork && !p.hostPathVolumes.length && !p.pvcNames.length && !p.emptyDirOrEphemeral && <span className="secondary-cell">Stateless</span>}
                </td>
                <td style={{whiteSpace: 'normal', maxWidth: 260}}>
                  {p.nodeSelector && <div className="monospace">nodeSelector: {p.nodeSelector}</div>}
                  {p.requiredNodeAffinity && <div className="secondary-cell" style={{whiteSpace: 'normal'}}>nodeAffinity: {p.requiredNodeAffinity}</div>}
                  {p.podAntiAffinity && <div className="secondary-cell" style={{whiteSpace: 'normal'}}>antiAffinity: {p.podAntiAffinity}</div>}
                  {p.tolerations.length > 0 && <div className="monospace">tolerations: {p.tolerations.join(', ')}</div>}
                  {!p.nodeSelector && !p.requiredNodeAffinity && !p.podAntiAffinity && !p.tolerations.length && <span className="secondary-cell">Default</span>}
                </td>
                <td>{p.matchingPdbs.length ? <span className={`status ${(p.minPdbDisruptions ?? 0) < 1 ? 'red' : 'green'}`}>{p.matchingPdbs.join(', ')} (allow {p.minPdbDisruptions ?? 0})</span> : <span className="secondary-cell">None</span>}</td>
                <td>{p.ownerKind === 'DaemonSet' ? <span className="secondary-cell">DaemonSet (stays)</span> : p.eligibleDestinations.length ? p.eligibleDestinations.join(', ') : <span className="status red">None</span>}</td>
                <td style={{whiteSpace: 'normal', maxWidth: 220}}>{p.blockers.length ? p.blockers.map(b => <span key={b} className="status red" style={{marginRight: 4, marginBottom: 4}}>{b}</span>) : <span className="status green">None</span>}</td>
              </tr>)}
            </tbody>
          </table>
          {nodeSafety.pods.length === 0 && <div className="empty"><strong>No active pods on this node</strong></div>}
        </div>
      </>}
    </div>
  </section>
}
