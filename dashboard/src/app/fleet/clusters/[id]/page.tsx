import Link from 'next/link'
import {notFound} from 'next/navigation'
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  HardDrive,
  Server,
  Shield,
  ShieldAlert,
  Wrench,
} from 'lucide-react'
import {Shell} from '../../../../components/shell'
import {Status} from '../../../../components/status'
import {
  BlockedNotice,
  EmptyState,
  ModeBadge,
  PageHeader,
  StatTile,
} from '../../../../components/ui'
import {ClusterWorkloadSafetyPanel} from '../../../../components/workload-safety-panel'
import {api} from '../../../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../../../lib/auth'
import {date, relative, shortID} from '../../../../lib/format'
import {formatLabelSelector} from '../../../../lib/safety-visibility'
import {activeApplicationSignals, topActionableBlockers} from '../../../../lib/maintenance-readiness-view'
import {maintenanceCatalogMessage, maintenanceCatalogState, maintenanceDeliveryLabel} from '../../../../lib/maintenance-readiness'
import {nodeOperationalState} from '../../../../lib/node-health'
import type {
  Cluster,
  FleetEventPage,
  FleetWorkloadPage,
  InventoryNode,
  MaintenanceReadinessReport,
  Page,
  PolicyCatalog,
  WorkloadInventorySnapshot,
} from '../../../../lib/types'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Cluster detail'}

const idPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const display = (input: string | undefined | null) => input || 'Not reported'

export default async function ClusterDetailPage({params}: {params: Promise<{id: string}>}) {
  const [session, {id}] = await Promise.all([requireSession(), params])
  if (!idPattern.test(id)) notFound()

  let cluster: Cluster | undefined
  let clusterUnavailable = false
  try {
    const result = await api<Page<Cluster>>(session, '/dashboard/clusters?limit=500')
    cluster = result.items.find(item => item.id === id)
  } catch {
    clusterUnavailable = true
  }
  if (!cluster && !clusterUnavailable) notFound()

  let nodes: InventoryNode[] = []
  let nodesUnavailable = false
  let policyCatalog: PolicyCatalog | undefined
  let policyCatalogUnavailable = false
  let workloadSnapshot: WorkloadInventorySnapshot | undefined
  let workloadsUnavailable = false
  let fleetWorkloads: FleetWorkloadPage | undefined
  let podEvents: FleetEventPage | undefined
  let eventsUnavailable = false
  let readinessReport: MaintenanceReadinessReport | undefined

  if (cluster) {
    const [nodeResult, policyResult, workloadResult, podResult, eventResult, readinessResult] = await Promise.allSettled([
      api<Page<InventoryNode>>(session, `/nodes?clusterId=${encodeURIComponent(id)}&limit=500`),
      api<PolicyCatalog>(session, `/clusters/${encodeURIComponent(id)}/maintenance-policies`),
      api<WorkloadInventorySnapshot>(session, `/clusters/${encodeURIComponent(id)}/workloads`),
      api<FleetWorkloadPage>(session, `/workloads/pods?clusterId=${encodeURIComponent(id)}&limit=1&offset=0&issueState=Active`),
      api<FleetEventPage>(session, `/workloads/events?clusterId=${encodeURIComponent(id)}&limit=10&offset=0`),
      api<MaintenanceReadinessReport>(session, `/clusters/${encodeURIComponent(id)}/maintenance-readiness`),
    ])
    if (nodeResult.status === 'fulfilled') nodes = nodeResult.value.items
    else nodesUnavailable = true
    if (policyResult.status === 'fulfilled') policyCatalog = policyResult.value
    else policyCatalogUnavailable = true
    if (workloadResult.status === 'fulfilled') workloadSnapshot = workloadResult.value
    else workloadsUnavailable = true
    if (podResult.status === 'fulfilled') fleetWorkloads = podResult.value
    if (eventResult.status === 'fulfilled') podEvents = eventResult.value
    else eventsUnavailable = true
    if (readinessResult.status === 'fulfilled') readinessReport = readinessResult.value
  }

  const nodeCount = nodes.filter(item => item.present).length
  const readyCount = nodes.filter(item => item.present && item.fresh && item.node.ready).length
  const notReadyCount = nodes.filter(item => item.present && item.fresh && !item.node.ready).length
  const staleCount = nodes.filter(item => item.present && !item.fresh).length
  const absentCount = nodes.filter(item => !item.present).length
  const workloadCoverageComplete = Boolean(
    fleetWorkloads && fleetWorkloads.summary.staleClusters === 0 && fleetWorkloads.summary.incompleteClusters === 0,
  )

  const drainPolicies = (policyCatalog?.items ?? []).filter(
    item => !item.suspended && item.allowedActions?.includes('DrainAndVerify'),
  )
  const maintenanceState = maintenanceCatalogState({
    endpointUnavailable: policyCatalogUnavailable,
    connected: cluster?.connected ?? false,
    catalog: policyCatalog,
  })
  const maintenanceMessage = maintenanceCatalogMessage(maintenanceState, policyCatalog, drainPolicies.length)
  const deliveryLabel = maintenanceDeliveryLabel(policyCatalog)
  const mode: 'observe' | 'maintenance' | 'unknown' =
    maintenanceState !== 'synchronized'
      ? 'unknown'
      : policyCatalog?.maintenanceDeliveryEnabled && (policyCatalog.items ?? []).some(i => !i.suspended && (i.allowedActions?.some(a => a !== 'ValidateOnly') ?? false))
        ? 'maintenance'
        : 'observe'

  // Build per-node blocker summaries from workload safety + readiness report
  const safetyByNode = new Map(
    (workloadSnapshot?.inventory?.nodes ?? []).map(n => [n.nodeUid || n.nodeName, n]),
  )
  const readinessBlockersByNode = new Map<string, {blockers: number; reasons: string[]}>()
  for (const op of readinessReport?.operations ?? []) {
    for (const nodeOp of op.nodes) {
      const existing = readinessBlockersByNode.get(nodeOp.nodeUid) ?? {blockers: 0, reasons: []}
      existing.blockers += nodeOp.blockerCount
      for (const finding of nodeOp.findings) {
        if (finding.impact === 'Blocked' && !existing.reasons.includes(finding.reasonCode)) {
          existing.reasons.push(finding.reasonCode)
        }
      }
      readinessBlockersByNode.set(nodeOp.nodeUid, existing)
    }
  }

  const actionableBlockers = readinessReport ? topActionableBlockers(readinessReport) : []

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Infrastructure / Cluster"
        title={cluster?.name ?? 'Cluster detail'}
        subtitle={cluster ? `${cluster.provider} · Kubernetes ${display(cluster.kubernetesVersion)}` : 'Cluster details'}
        meta={
          cluster && (
            <>
              <Status value={cluster.connected ? 'Connected' : 'Disconnected'} />
              <ModeBadge mode={mode} />
              <span className="monospace">{shortID(cluster.id)}</span>
              <span>Last report: {relative(cluster.observedAt)}</span>
            </>
          )
        }
        actions={
          <>
            <Link className="button" href="/fleet?tab=clusters">
              <ArrowLeft size={14} />
              Infrastructure
            </Link>
            {cluster && (
              <Link className="button" href={`/hub-transfer?clusterId=${encodeURIComponent(id)}`}>
                <Shield size={14} />
                Transfer Hub authority
              </Link>
            )}
            {cluster && (
              <Link className="button primary" href={`/campaigns/new?clusterId=${encodeURIComponent(id)}`}>
                <Wrench size={14} />
                Schedule maintenance
              </Link>
            )}
          </>
        }
      />

      {clusterUnavailable && (
        <div className="banner warning" role="alert">
          <AlertTriangle size={15} />
          <span>Cluster inventory is temporarily unavailable. Check organization access and API health.</span>
        </div>
      )}

      {cluster && (
        <>
          {cluster.agentIdentityStatus === 'Expired' && cluster.agentRenewalStatus === 'RenewalPending' && (
            <BlockedNotice
              what="Communication key expired; renewal is available"
              why="The short-lived Agent communication key has expired, but its separate, bounded renewal authority is still valid."
              evidence="The Hub reports that bounded renewal authority is still valid. Its secret material is never displayed."
              kind="temporary"
              nextStep="Restore the Agent's outbound connection to the Hub. It can renew its communication key automatically. Do not start emergency registration recovery unless the Hub rejects renewal authority."
            />
          )}

          {cluster.agentIdentityStatus === 'Expired' && cluster.agentRenewalStatus !== 'RenewalPending' && (
            <BlockedNotice
              what="Agent management identity expired"
              why={`Identity expired ${date(cluster.agentIdentityExpiresAt)}. This is distinct from network disconnection or Kubernetes node health.`}
              kind="hard"
              nextStep={cluster.agentRenewalStatus === 'Expired' || cluster.agentRenewalStatus === 'RenewalRejected' || cluster.agentRenewalStatus === 'Rejected' || cluster.agentRenewalStatus === 'RecoveryRequired'
                ? "Renewal authorization is no longer valid. Use the audited registration-recovery workflow; do not issue a new enrollment token or recreate the cluster registration."
                : "Check the renewal authorization status, then use the audited registration-recovery workflow only when required. Do not issue a new enrollment token or recreate the cluster registration."}
              action={
                <Link className="button small primary" href={`/recovery/identity?clusterId=${encodeURIComponent(id)}`}>
                  Start identity recovery
                </Link>
              }
            />
          )}

          {cluster.agentRenewalStatus === 'Expired' && cluster.agentIdentityStatus !== 'Expired' && (
            <BlockedNotice
              what="Agent renewal authority expired"
              why="The current communication key is still distinct from the bounded credential that renews it. The Hub will reject the expired renewal authority."
              evidence="Renewal authority status is expired; credential material is not exposed."
              kind="temporary"
              nextStep="Use the audited identity-recovery workflow before the communication key expires. Do not extend, copy, or reuse the expired renewal credential."
            />
          )}

          {cluster.agentRenewalStatus === 'RenewalRejected' && (
            <BlockedNotice
              what="Agent renewal authority rejected"
              why="The Hub has retired this renewal credential. It cannot be reused to restore management connectivity."
              evidence="Renewal rejection or revocation is recorded by the Hub; credential material is not exposed."
              kind="hard"
              nextStep="Use the audited identity-recovery workflow after confirming the protected Lease and current management authority."
              action={
                <Link className="button small primary" href={`/recovery/identity?clusterId=${encodeURIComponent(id)}`}>
                  Start identity recovery
                </Link>
              }
            />
          )}

          {!cluster.connected && cluster.agentIdentityStatus === 'Valid' && (
            <BlockedNotice
              what="Cluster agent is disconnected"
              why="The Agent identity is still valid, but a fresh heartbeat is missing."
              evidence={`Last heartbeat ${date(cluster.lastHeartbeatAt)} · Last inventory ${date(cluster.observedAt)}`}
              kind="temporary"
              nextStep="Check the outbound agent pod, relay path, and network connectivity. Health remains unknown until a fresh report arrives."
            />
          )}

          {cluster.registrationLifecycleState === 'TransferPending' && (
            <BlockedNotice
              what="Hub transfer is in progress"
              why="The existing Hub authority has a pending transfer record. A second Hub cannot take maintenance authority while this transfer is unresolved."
              kind="temporary"
              nextStep="Continue or safely cancel the guided Hub transfer. Keep maintenance disabled until the destination confirms the local Operator receipt."
            />
          )}

          <div className="metrics-grid">
            <StatTile
              label="Reporting nodes"
              value={nodesUnavailable ? '—' : `${readyCount} / ${nodeCount}`}
              detail={
                nodesUnavailable
                  ? 'Node inventory unavailable'
                  : `${notReadyCount} not Ready · ${staleCount} stale · ${absentCount} absent`
              }
              icon={<Server size={14} />}
              tone={nodesUnavailable || notReadyCount > 0 ? 'critical' : staleCount > 0 ? 'warning' : 'healthy'}
            />
            <StatTile
              label="Readiness status"
              value={readinessReport ? readinessReport.overallStatus : 'Unknown'}
              detail={
                readinessReport
                  ? `${actionableBlockers.length} actionable blocker${actionableBlockers.length === 1 ? '' : 's'} · delivery ${deliveryLabel}`
                  : `Delivery ${deliveryLabel} · catalog ${maintenanceState}`
              }
              icon={<CheckCircle2 size={14} />}
              tone={
                readinessReport?.overallStatus === 'Eligible'
                  ? 'healthy'
                  : readinessReport?.overallStatus === 'Blocked'
                    ? 'critical'
                    : 'warning'
              }
            />
            <StatTile
              label="Active pod issues"
              value={
                workloadCoverageComplete
                  ? fleetWorkloads!.summary.criticalIssues + fleetWorkloads!.summary.warningIssues
                  : 'Unknown'
              }
              detail={
                fleetWorkloads
                  ? `${fleetWorkloads.summary.criticalIssues} critical · ${fleetWorkloads.summary.warningIssues} warning · ${fleetWorkloads.summary.unknownPods} unknown`
                  : 'Workload observations unavailable'
              }
              icon={<HardDrive size={14} />}
              tone={
                !workloadCoverageComplete
                  ? 'warning'
                  : (fleetWorkloads?.summary.criticalIssues ?? 0) > 0
                    ? 'critical'
                    : 'healthy'
              }
              href={`/workloads?clusterId=${encodeURIComponent(id)}&issueState=Active`}
            />
            <StatTile
              label="Agent identity"
              value={cluster.agentRenewalStatus === 'RenewalPending' ? 'RenewalPending' : cluster.agentIdentityStatus ?? 'Unknown'}
              detail={
                `${cluster.agentRenewalStatus ? `Renewal authority ${cluster.agentRenewalStatus.toLowerCase()} · ` : ''}${cluster.agentIdentityExpiresAt
                  ? `Communication key expires ${date(cluster.agentIdentityExpiresAt)}`
                  : `Last heartbeat ${relative(cluster.lastHeartbeatAt)}`}`
              }
              icon={<Shield size={14} />}
              tone={
                cluster.agentRenewalStatus === 'RenewalRejected' || cluster.agentRenewalStatus === 'Rejected' || cluster.agentRenewalStatus === 'RecoveryRequired' || cluster.agentRenewalStatus === 'Expired'
                  ? 'critical'
                  : cluster.agentIdentityStatus === 'Valid' && cluster.agentRenewalStatus === 'Valid'
                  ? 'healthy'
                  : cluster.agentIdentityStatus === 'Revoked'
                    ? 'critical'
                    : cluster.agentIdentityStatus === 'Expired' || cluster.agentRenewalStatus === 'RenewalPending'
                      ? 'warning'
                    : 'warning'
              }
            />
          </div>

          <section className="card workload-section" id="nodes">
            <div className="card-head">
              <div>
                <h2 className="card-title">Nodes</h2>
                <div className="card-description">Role, versions, readiness, scheduling, and maintenance blockers per node</div>
              </div>
              <span className="secondary-cell monospace">
                {nodesUnavailable ? 'Unavailable' : `${nodeCount} current${absentCount ? ` · ${absentCount} absent` : ''}`}
              </span>
            </div>
            {nodesUnavailable ? (
              <div className="card-body">
                <div className="banner warning">Node inventory is temporarily unavailable. Check API health and organization membership.</div>
              </div>
            ) : nodes.length === 0 ? (
              <EmptyState
                title="No node inventory reported"
                description="Nodes appear here once the cluster agent completes its first inventory report."
                icon={<Server size={16} />}
              />
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Node</th>
                      <th>Role</th>
                      <th>OS / Kubernetes</th>
                      <th>Readiness</th>
                      <th>Schedulable</th>
                      <th>Maintenance blockers</th>
                      <th>Last report</th>
                    </tr>
                  </thead>
                  <tbody>
                    {nodes.map(item => {
                      const node = item.node
                      const state = !item.present ? 'Absent' : nodeOperationalState(item)
                      const role = node.controlPlane ? 'control-plane' : node.lifecycle?.kubernetes.role || 'worker'
                      const k8sVer = node.lifecycle?.kubernetes.version || node.kubeletVersion || cluster.kubernetesVersion || '—'
                      const safety = safetyByNode.get(node.uid) ?? safetyByNode.get(node.name)
                      const readinessBlocker = readinessBlockersByNode.get(node.uid)
                      const blockerReasons = [
                        ...(safety?.blockers.map(b => b.code) ?? []),
                        ...(readinessBlocker?.reasons ?? []),
                      ]
                      const uniqueBlockers = [...new Set(blockerReasons)]
                      const blockerSummary = node.controlPlane
                        ? 'Protected control-plane'
                        : !item.fresh || !item.present
                          ? 'Stale/absent inventory'
                          : uniqueBlockers.length > 0
                            ? uniqueBlockers.slice(0, 2).join(', ') + (uniqueBlockers.length > 2 ? ` +${uniqueBlockers.length - 2}` : '')
                            : 'None observed'

                      return (
                        <tr key={node.uid}>
                          <td>
                            <Link
                              className="primary-cell row-link"
                              href={`/fleet/nodes/${encodeURIComponent(node.uid)}?clusterId=${encodeURIComponent(id)}`}
                            >
                              {node.name}
                            </Link>
                            <div className="secondary-cell monospace">{node.architecture || '—'} · {node.internalIp || shortID(node.uid)}</div>
                          </td>
                          <td className="monospace">{role}</td>
                          <td>
                            <div>{display(node.osImage)}</div>
                            <div className="secondary-cell monospace">k8s {k8sVer}</div>
                          </td>
                          <td>
                            <Status value={state} />
                          </td>
                          <td>
                            <Status
                              value={node.unschedulable ? 'Warning' : 'Healthy'}
                              label={node.unschedulable ? 'Cordoned' : 'Schedulable'}
                            />
                          </td>
                          <td>
                            {uniqueBlockers.length > 0 ? (
                              <Status value="Blocked" label={blockerSummary} />
                            ) : node.controlPlane || !item.fresh || !item.present ? (
                              <Status value="Unknown" label={blockerSummary} />
                            ) : (
                              <span className="secondary-cell">{blockerSummary}</span>
                            )}
                          </td>
                          <td className="secondary-cell">{relative(item.observedAt)}</td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section id="maintenance" className="card workload-section">
            <div className="card-head">
              <div>
                <h2 className="card-title">Maintenance readiness</h2>
                <div className="card-description">Advisory assessment of blockers, policy ceilings, and execution capabilities</div>
              </div>
              <Status value={readinessReport?.overallStatus ?? maintenanceState} />
            </div>
            <div className="card-body">
              {maintenanceMessage && (
                <BlockedNotice
                  what="Policy catalog not synchronized"
                  why={maintenanceMessage}
                  kind={cluster.connected ? 'temporary' : 'hard'}
                  nextStep="Wait for a fresh agent report or verify MaintenancePolicy resources on the cluster."
                />
              )}

              {maintenanceState === 'synchronized' && deliveryLabel === 'Disabled' && (
                <BlockedNotice
                  what="Observe-only mode active"
                  why="Maintenance command delivery is intentionally disabled in this agent's deployment configuration."
                  kind="hard"
                  nextStep="Enable maintenance delivery in the agent deployment configuration if you want to authorize changes."
                />
              )}

              {actionableBlockers.map((finding, idx) => (
                <BlockedNotice
                  key={`${finding.reasonCode}-${idx}`}
                  what={`${finding.reasonCode} (${finding.category})`}
                  why={finding.explanation}
                  evidence={`${finding.evidenceSource} · ${finding.evidenceFreshness}`}
                  kind={finding.autoReassessable && !finding.humanInterventionRequired ? 'temporary' : 'hard'}
                  nextStep={finding.remediation}
                />
              ))}

              {readinessReport && (
                <div style={{marginTop: 12}}>
                  <div className="secondary-cell" style={{marginBottom: 8}}>{readinessReport.notice}</div>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Operation</th>
                          <th>Technical readiness</th>
                          <th>Execution status</th>
                          <th>Support</th>
                          <th>Execution config</th>
                          <th>Authorization</th>
                          <th>Approval</th>
                          <th>Eligible</th>
                          <th>Blocked</th>
                          <th>Unknown</th>
                        </tr>
                      </thead>
                      <tbody>
                        {readinessReport.operations.map(op => (
                          <tr key={op.operation}>
                            <td className="primary-cell">{op.operation}</td>
                            <td><Status value={op.technicalReadiness} /></td>
                            <td><Status value={op.status} /></td>
                            <td>{op.executionSupport}</td>
                            <td>{op.executionConfiguration}</td>
                            <td>{op.executionAuthorization}</td>
                            <td>{op.approvalRequirement}</td>
                            <td className="monospace">{op.eligibleNodes}</td>
                            <td className="monospace">{op.blockedNodes}</td>
                            <td className="monospace">{op.unknownNodes}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {readinessReport && activeApplicationSignals(readinessReport).length > 0 && (
                <div style={{marginTop: 14}}>
                  <div className="form-label">Application-aware signals (read-only)</div>
                  <div className="detail-stats">
                    {activeApplicationSignals(readinessReport).map(sig => (
                      <div key={sig.adapter}>
                        <div className="detail-stat-label">{sig.adapter}</div>
                        <div className="detail-stat-value">
                          <Status value={sig.health === 'NotApplicable' ? sig.state : sig.health} />
                        </div>
                        <div className="secondary-cell">{sig.summary}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </section>

          <ClusterWorkloadSafetyPanel
            clusterId={id}
            snapshot={workloadSnapshot}
            capabilities={cluster.capabilities}
            unavailable={workloadsUnavailable}
          />

          <details className="disclosure">
            <summary>
              <span>Advanced · Cluster metadata, discovered policies, and recent events</span>
              <span className="secondary-cell">{policyCatalog?.items.length ?? 0} policies · {podEvents?.items.length ?? 0} events</span>
            </summary>
            <div className="disclosure-body stack">
              <div>
                <h3 className="card-title" style={{marginBottom: 8}}>Discovered cluster-local policies</h3>
                {policyCatalog?.items.length ? (
                  policyCatalog.items.map(item => (
                    <div className="event" key={item.policy.uid}>
                      <span className="event-marker" />
                      <div>
                        <div className="event-title">
                          {item.policy.name}{item.suspended ? ' · suspended' : ''}{' '}
                          <span className="monospace">gen {item.policy.generation}</span>
                        </div>
                        <div className="event-meta">
                          Allowed actions: {item.allowedActions?.length ? item.allowedActions.join(', ') : 'None (deny all)'}
                        </div>
                        <div className="secondary-cell monospace">
                          nodeSelector: {formatLabelSelector(item.nodeSelector)}
                        </div>
                      </div>
                    </div>
                  ))
                ) : (
                  <div className="secondary-cell">No MaintenancePolicy resources discovered.</div>
                )}
              </div>

              <div>
                <h3 className="card-title" style={{marginBottom: 8}}>Registration metadata</h3>
                <dl className="kv-list">
                  <div className="kv-row"><dt>Cluster UID</dt><dd className="monospace">{display(cluster.clusterUid)}</dd></div>
                  <div className="kv-row"><dt>Provider</dt><dd>{cluster.provider}</dd></div>
                  <div className="kv-row"><dt>Location / Project</dt><dd>{display(cluster.providerMetadata?.location)} · {display(cluster.providerMetadata?.gcpProjectId)}</dd></div>
                  <div className="kv-row"><dt>Registered</dt><dd className="monospace">{date(cluster.createdAt)}</dd></div>
                  <div className="kv-row"><dt>Last heartbeat</dt><dd className="monospace">{date(cluster.lastHeartbeatAt)}</dd></div>
                  <div className="kv-row"><dt>Last inventory</dt><dd className="monospace">{date(cluster.observedAt)}</dd></div>
                </dl>
              </div>

              <div>
                <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8}}>
                  <h3 className="card-title">Recent Kubernetes events</h3>
                  <Link className="table-link" href={`/workloads?clusterId=${encodeURIComponent(id)}#workload-events-title`}>
                    All cluster events
                  </Link>
                </div>
                {eventsUnavailable ? (
                  <div className="banner warning"><ShieldAlert size={14} />Event observations unavailable.</div>
                ) : podEvents?.items.length ? (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr><th>Time</th><th>Type</th><th>Reason</th><th>Resource</th><th>Message</th></tr>
                      </thead>
                      <tbody>
                        {podEvents.items.map(event => (
                          <tr key={event.eventUid}>
                            <td className="secondary-cell">{relative(event.lastObservedAt ?? event.lastReportedAt)}</td>
                            <td><Status value={event.type === 'Warning' ? 'Warning' : 'Info'} /></td>
                            <td className="monospace">{event.reason || '—'}</td>
                            <td className="monospace">{event.resourceKind ? `${event.resourceKind}/` : ''}{event.resourceName || event.name}</td>
                            <td className="event-message">{event.message || 'No message'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="secondary-cell">No recent Kubernetes events observed.</div>
                )}
              </div>
            </div>
          </details>
        </>
      )}
    </Shell>
  )
}
