import Link from 'next/link'
import {notFound} from 'next/navigation'
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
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
import {ClusterDetailTabs, type ClusterTabId} from '../../../../components/cluster-detail-tabs'
import {ProductionSafetyVisualizer} from '../../../../components/safety-visualizer'
import {ClusterWorkloadSafetyPanel} from '../../../../components/workload-safety-panel'
import {OperationCancelButton} from '../../../../components/operation-cancel-button'
import {api} from '../../../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../../../lib/auth'
import {canPlanCampaign} from '../../../../lib/campaign-target'
import {date, formatClusterDistribution, relative, shortID} from '../../../../lib/format'
import {assessPageCompleteness, classifyLoadFailure, describeLoadFailure, resolveClusterLookup, summarizeClusterNodeReadiness, type CollectionLoadState, type PageCompleteness} from '../../../../lib/inventory-completeness'
import {formatLabelSelector} from '../../../../lib/safety-visibility'
import {activeApplicationSignals, topActionableBlockers} from '../../../../lib/maintenance-readiness-view'
import {maintenanceCatalogMessage, maintenanceCatalogState, maintenanceDeliveryLabel} from '../../../../lib/maintenance-readiness'
import {nodeOperationalState} from '../../../../lib/node-health'
import type {
  Campaign,
  Cluster,
  FleetEventPage,
  FleetWorkloadPage,
  InventoryNode,
  MaintenanceReadinessReport,
  Operation,
  Page,
  PolicyCatalog,
  WorkloadInventorySnapshot,
} from '../../../../lib/types'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Cluster detail'}

const idPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const display = (input: string | undefined | null) => input || 'Not reported'

function friendlyBlockerTag(code: string): string {
  const map: Record<string, string> = {
    PDBZeroDisruptionsAllowed: 'PDB (0 disruptions)',
    LocalPersistentVolumePinned: 'Local PV pinned',
    HostNetworkPodPresent: 'hostNetwork pod',
    HostPathVolumePresent: 'hostPath volume',
    ControlPlaneProtected: 'Control-plane',
  }
  return map[code] ?? code
}

export default async function ClusterDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{id: string}>
  searchParams: Promise<{tab?: string}>
}) {
  const [session, {id}, query] = await Promise.all([requireSession(), params, searchParams])
  if (!idPattern.test(id)) notFound()

  const CLUSTERS_LIMIT = 500
  const NODES_LIMIT = 500
  const CAMPAIGNS_LIMIT = 50
  const OPERATIONS_LIMIT = 50

  let cluster: Cluster | undefined
  let clusterLookupError: Exclude<CollectionLoadState, 'loaded'> | null = null
  let clusterLookupIncomplete = false
  try {
    const result = await api<Page<Cluster>>(session, `/dashboard/clusters?limit=${CLUSTERS_LIMIT}`)
    const lookup = resolveClusterLookup(result, id, CLUSTERS_LIMIT)
    if (lookup.kind === 'found') cluster = lookup.cluster
    else if (lookup.kind === 'incomplete_lookup') clusterLookupIncomplete = true
    else if (lookup.kind === 'malformed_response') clusterLookupError = 'malformed'
  } catch (error) {
    clusterLookupError = classifyLoadFailure(error)
  }
  if (!cluster && !clusterLookupError && !clusterLookupIncomplete) notFound()

  let nodes: InventoryNode[] = []
  let nodesLoadState: CollectionLoadState = 'loaded'
  let nodesCompleteness: PageCompleteness | null = null
  let policyCatalog: PolicyCatalog | undefined
  let policyCatalogUnavailable = false
  let workloadSnapshot: WorkloadInventorySnapshot | undefined
  let workloadsUnavailable = false
  let fleetWorkloads: FleetWorkloadPage | undefined
  let podEvents: FleetEventPage | undefined
  let eventsUnavailable = false
  let readinessReport: MaintenanceReadinessReport | undefined
  let campaigns: Campaign[] = []
  let campaignsLoadState: CollectionLoadState = 'loaded'
  let campaignsCompleteness: PageCompleteness | null = null
  let clusterOperations: Operation[] = []
  let operationsLoadState: CollectionLoadState = 'loaded'
  let operationsCompleteness: PageCompleteness | null = null

  if (cluster) {
    const [nodeResult, policyResult, workloadResult, podResult, eventResult, readinessResult, campaignResult, operationResult] = await Promise.allSettled([
      api<Page<InventoryNode>>(session, `/nodes?clusterId=${encodeURIComponent(id)}&limit=${NODES_LIMIT}`),
      api<PolicyCatalog>(session, `/clusters/${encodeURIComponent(id)}/maintenance-policies`),
      api<WorkloadInventorySnapshot>(session, `/clusters/${encodeURIComponent(id)}/workloads`),
      api<FleetWorkloadPage>(session, `/workloads/pods?clusterId=${encodeURIComponent(id)}&limit=1&offset=0&issueState=Active`),
      api<FleetEventPage>(session, `/workloads/events?clusterId=${encodeURIComponent(id)}&limit=25&offset=0`),
      api<MaintenanceReadinessReport>(session, `/clusters/${encodeURIComponent(id)}/maintenance-readiness`),
      api<Page<Campaign>>(session, `/campaigns?limit=${CAMPAIGNS_LIMIT}`),
      api<Page<Operation>>(session, `/clusters/${encodeURIComponent(id)}/operations?limit=${OPERATIONS_LIMIT}`),
    ])
    if (nodeResult.status === 'fulfilled') {
      nodesCompleteness = assessPageCompleteness(nodeResult.value, NODES_LIMIT)
      if (nodesCompleteness.malformed || nodesCompleteness.contradictory) {
        nodesLoadState = 'malformed'
      } else {
        nodes = nodeResult.value.items
      }
    } else {
      nodesLoadState = classifyLoadFailure(nodeResult.reason)
    }
    if (policyResult.status === 'fulfilled') policyCatalog = policyResult.value
    else policyCatalogUnavailable = true
    if (workloadResult.status === 'fulfilled') workloadSnapshot = workloadResult.value
    else workloadsUnavailable = true
    if (podResult.status === 'fulfilled') fleetWorkloads = podResult.value
    if (eventResult.status === 'fulfilled') podEvents = eventResult.value
    else eventsUnavailable = true
    if (readinessResult.status === 'fulfilled') readinessReport = readinessResult.value
    if (campaignResult.status === 'fulfilled') {
      campaignsCompleteness = assessPageCompleteness(campaignResult.value, CAMPAIGNS_LIMIT)
      if (campaignsCompleteness.malformed || campaignsCompleteness.contradictory) {
        campaignsLoadState = 'malformed'
      } else {
        campaigns = campaignResult.value.items.filter(c => c.spec.selection?.clusterIds?.includes(id))
      }
    } else {
      campaignsLoadState = classifyLoadFailure(campaignResult.reason)
    }
    if (operationResult.status === 'fulfilled') {
      operationsCompleteness = assessPageCompleteness(operationResult.value, OPERATIONS_LIMIT)
      if (operationsCompleteness.malformed || operationsCompleteness.contradictory) {
        operationsLoadState = 'malformed'
      } else {
        clusterOperations = operationResult.value.items
      }
    } else {
      operationsLoadState = classifyLoadFailure(operationResult.reason)
    }
  }
  const nodesUnavailable = nodesLoadState !== 'loaded'
  const canPlan = canPlanCampaign(session.role)
  const canAdmin = session.role === 'administrator'

  const nodeCount = nodes.filter(item => item.present).length
  const controlPlaneCount = nodes.filter(item => item.present && item.node.controlPlane).length
  const readyCount = nodes.filter(item => item.present && item.fresh && item.node.ready).length
  const notReadyCount = nodes.filter(item => item.present && item.fresh && !item.node.ready).length
  const staleCount = nodes.filter(item => item.present && !item.fresh).length
  const absentCount = nodes.filter(item => !item.present).length
  const nodesPotentiallyIncomplete = Boolean(nodesCompleteness?.potentiallyIncomplete)
  const nodeReadiness = cluster
    ? summarizeClusterNodeReadiness(cluster, nodes, !nodesUnavailable && Boolean(nodesCompleteness?.complete))
    : null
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
  const validTabs: ClusterTabId[] = ['overview', 'nodes', 'workloads', 'operations', 'capabilities', 'events', 'configuration']
  const initialTab: ClusterTabId = validTabs.includes(query.tab as ClusterTabId) ? (query.tab as ClusterTabId) : 'overview'

  const nodesSection = (
    <section className="card workload-section" id="nodes">
      <div className="card-head">
        <div>
          <h2 className="card-title">Cluster nodes</h2>
          <div className="card-description">Role, OS, Kubernetes version, readiness, scheduling, and preflight safety blockers</div>
        </div>
        <span className="secondary-cell monospace">
          {nodesUnavailable
            ? 'Unavailable'
            : nodesPotentiallyIncomplete
              ? `${nodeCount} loaded (partial — may be incomplete)`
              : `${nodeCount} current${absentCount ? ` · ${absentCount} absent` : ''}`}
        </span>
      </div>
      {nodesPotentiallyIncomplete && (
        <div className="card-body" style={{paddingBottom: 0}}>
          <div className="banner warning" role="status">
            <AlertTriangle size={15} aria-hidden="true" />
            <span>
              <strong>Partial node inventory:</strong> Response reached {NODES_LIMIT} nodes without completeness confirmation. Loaded counts are not authoritative cluster totals, and unobserved nodes may be NotReady or stale.{' '}
              <Link className="table-link" href={`/nodes?clusterId=${encodeURIComponent(id)}`}>Open paginated Nodes view →</Link>
            </span>
          </div>
        </div>
      )}
      {nodesLoadState !== 'loaded' ? (
        <div className="card-body">
          <div className="banner warning">{describeLoadFailure(nodesLoadState, 'node inventory')}</div>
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
                <th>Safety blockers</th>
                <th>Last report</th>
              </tr>
            </thead>
            <tbody>
              {nodes.map(item => {
                const node = item.node
                const state = !item.present ? 'Absent' : nodeOperationalState(item)
                const role = node.controlPlane ? 'control-plane' : node.lifecycle?.kubernetes.role || 'worker'
                const k8sVer = node.lifecycle?.kubernetes.version || node.kubeletVersion || cluster?.kubernetesVersion || '—'
                const safety = safetyByNode.get(node.uid) ?? safetyByNode.get(node.name)
                const readinessBlocker = readinessBlockersByNode.get(node.uid)
                const uniqueBlockers = [...new Set([
                  ...(safety?.blockers.map(b => b.code) ?? []),
                  ...(readinessBlocker?.reasons ?? []),
                ])]
                const friendlySummary = node.controlPlane
                  ? 'Protected control-plane'
                  : !item.fresh || !item.present
                    ? 'Stale / absent inventory'
                    : uniqueBlockers.length > 0
                      ? uniqueBlockers.slice(0, 2).map(friendlyBlockerTag).join(' · ') + (uniqueBlockers.length > 2 ? ` +${uniqueBlockers.length - 2}` : '')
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
                    <td className="monospace table-nowrap">{role}</td>
                    <td>
                      <div>{display(node.osImage)}</div>
                      <div className="secondary-cell monospace table-nowrap">k8s {k8sVer}</div>
                    </td>
                    <td className="table-nowrap"><Status value={state} /></td>
                    <td className="table-nowrap">
                      <Status
                        value={node.unschedulable ? 'Warning' : 'Healthy'}
                        label={node.unschedulable ? 'Cordoned' : 'Schedulable'}
                      />
                    </td>
                    <td>
                      {uniqueBlockers.length > 0 ? (
                        <Status value="Blocked" label={friendlySummary} />
                      ) : node.controlPlane || !item.fresh || !item.present ? (
                        <Status value="Unknown" label={friendlySummary} />
                      ) : (
                        <span className="secondary-cell">{friendlySummary}</span>
                      )}
                    </td>
                    <td className="secondary-cell table-nowrap">{relative(item.observedAt)}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )

  const readinessAndOperationsSection = (
    <div className="stack">
      <section id="maintenance" className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title">Maintenance readiness &amp; operation matrix</h2>
            <div className="card-description">Separates technical readiness from qualification support, execution configuration, authorization, and approval gates</div>
          </div>
          <Status value={readinessReport?.overallStatus ?? maintenanceState} />
        </div>
        <div className="card-body">
          {maintenanceMessage && (
            <BlockedNotice
              what="Policy catalog not synchronized"
              why={maintenanceMessage}
              kind={cluster?.connected ? 'temporary' : 'hard'}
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
              <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 8}}>
                <span className="secondary-cell">{readinessReport.notice}</span>
                <Link className="table-link" href="/readiness">
                  Simulate fleet dry-run plan <ArrowRight size={12} />
                </Link>
              </div>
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
                      <th>Conditional</th>
                      <th>Blocked</th>
                      <th>Unknown</th>
                      <th>Unsupported</th>
                    </tr>
                  </thead>
                  <tbody>
                    {readinessReport.operations.map(op => (
                      <tr key={op.operation}>
                        <td className="primary-cell table-nowrap">{op.operation}</td>
                        <td className="table-nowrap"><Status value={op.technicalReadiness} /></td>
                        <td className="table-nowrap"><Status value={op.status} /></td>
                        <td className="table-nowrap">{op.executionSupport}</td>
                        <td className="table-nowrap">{op.executionConfiguration}</td>
                        <td className="table-nowrap">{op.executionAuthorization}</td>
                        <td className="table-nowrap">{op.approvalRequirement}</td>
                        <td className="monospace">{op.eligibleNodes}</td>
                        <td className="monospace">{op.conditionalNodes}</td>
                        <td className="monospace">{op.blockedNodes}</td>
                        <td className="monospace">{op.unknownNodes}</td>
                        <td className="monospace">{op.unsupportedNodes}</td>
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

      <section className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title">Recent campaigns targeting this cluster</h2>
            <div className="card-description">Maintenance runs linked to {cluster?.name}</div>
          </div>
          {canPlan && (
            <Link className="table-link" href={`/campaigns/new?clusterId=${encodeURIComponent(id)}`}>
              Schedule operation <ArrowRight size={12} />
            </Link>
          )}
        </div>
        {campaignsLoadState !== 'loaded' ? (
          <div className="card-body">
            <div className="banner warning" role="status">{describeLoadFailure(campaignsLoadState, 'recent campaigns')}</div>
          </div>
        ) : campaigns.length > 0 ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Operation</th><th>Action</th><th>Status</th><th>Progress</th><th>Updated</th></tr>
              </thead>
              <tbody>
                {campaigns.map(cmp => (
                  <tr key={cmp.id}>
                    <td><Link className="primary-cell row-link" href={`/campaigns/${cmp.id}`}>{cmp.spec.name}</Link></td>
                    <td className="monospace">{cmp.spec.action}</td>
                    <td><Status value={cmp.phase} /></td>
                    <td className="monospace">{cmp.progress.succeeded} / {cmp.progress.total}</td>
                    <td className="secondary-cell">{relative(cmp.updatedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            title="No campaigns recorded for this cluster"
            description="Schedule a readiness validation or policy-gated maintenance run when ready."
            icon={<Wrench size={16} />}
          />
        )}
      </section>

      <section className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title">Cluster node operations</h2>
            <div className="card-description">Direct and campaign-dispatched operations reported for {cluster?.name}</div>
          </div>
          <span className="secondary-cell monospace">{operationsLoadState !== 'loaded' ? 'Unavailable' : `${clusterOperations.length} shown`}</span>
        </div>
        {operationsLoadState !== 'loaded' ? (
          <div className="card-body">
            <div className="banner warning" role="status">{describeLoadFailure(operationsLoadState, 'cluster operations')}</div>
          </div>
        ) : clusterOperations.length > 0 ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Operation</th><th>Node</th><th>Action</th><th>Phase</th><th>Reason</th><th>Created</th><th>Control</th></tr>
              </thead>
              <tbody>
                {clusterOperations.map(op => (
                  <tr key={op.id}>
                    <td className="monospace">
                      {op.campaignId
                        ? <Link className="table-link" href={`/campaigns/${op.campaignId}/operations`}>{shortID(op.id)}</Link>
                        : shortID(op.id)}
                    </td>
                    <td className="primary-cell">{op.request.nodeName}</td>
                    <td className="monospace table-nowrap">{op.request.action}</td>
                    <td><Status value={op.phase} /></td>
                    <td className="secondary-cell">{op.status?.reason ?? '—'}</td>
                    <td className="secondary-cell table-nowrap">{relative(op.createdAt)}</td>
                    <td className="table-nowrap">
                      <OperationCancelButton
                        clusterId={id}
                        operationId={op.id}
                        organizationId={session.organizationID}
                        phase={op.phase}
                        cancelRequestedAt={op.cancelRequestedAt}
                        role={session.role}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            title="No cluster operations recorded"
            description="Node-level operations issued to this cluster appear here with per-operation cancellation controls."
            icon={<Wrench size={16} />}
          />
        )}
      </section>
    </div>
  )

  const capabilitiesSection = (
    <div className="grid-equal">
      <section className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title">Discovered cluster capabilities</h2>
            <div className="card-description">Observed read-only infrastructure signals (discovery does not imply execution qualification)</div>
          </div>
          <Status value={cluster?.capabilities ? 'Observed' : 'Unknown'} label={cluster?.capabilities ? 'Discovered' : 'Not reported'} />
        </div>
        <div className="card-body">
          <dl className="kv-list">
            <div className="kv-row">
              <dt>Distribution</dt>
              <dd className="monospace">
                {cluster?.compatibility?.distributionHints && cluster.compatibility.distributionHints.length > 1
                  ? cluster.compatibility.distributionHints.map(hint => formatClusterDistribution(hint, cluster.provider)).join(', ')
                  : formatClusterDistribution(cluster?.compatibility?.distributionHints?.[0], cluster?.provider)}
              </dd>
            </div>
            <div className="kv-row">
              <dt>Compatibility status</dt>
              <dd><Status value={cluster?.compatibility?.status || 'Unknown'} /></dd>
            </div>
            <div className="kv-row">
              <dt>CNI hints</dt>
              <dd className="monospace">
                {cluster?.capabilities?.cniHints.state === 'Observed'
                  ? (cluster.capabilities.cniHints.values.join(', ') || 'None observed')
                  : cluster?.capabilities?.cniHints.reasonCode ?? 'Unknown'}
              </dd>
            </div>
            <div className="kv-row">
              <dt>CSI drivers</dt>
              <dd className="monospace">
                {cluster?.capabilities?.csiDrivers.state === 'Observed'
                  ? (cluster.capabilities.csiDrivers.values.join(', ') || 'None observed')
                  : cluster?.capabilities?.csiDrivers.reasonCode ?? 'Unknown'}
              </dd>
            </div>
            <div className="kv-row">
              <dt>Storage provisioners</dt>
              <dd className="monospace">
                {cluster?.capabilities?.storageProvisioners.state === 'Observed'
                  ? (cluster.capabilities.storageProvisioners.values.join(', ') || 'None observed')
                  : cluster?.capabilities?.storageProvisioners.reasonCode ?? 'Unknown'}
              </dd>
            </div>
          </dl>
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title">Operator execution capabilities</h2>
            <div className="card-description">
              {policyCatalog?.fresh
                ? 'Explicitly enabled vs disabled local Operator adapters from the current fresh report'
                : 'Operator capability evidence is stale or unavailable; capabilities are marked Unknown'}
            </div>
          </div>
          <ModeBadge mode={mode} />
        </div>
        <div className="card-body">
          <dl className="kv-list">
            <div className="kv-row">
              <dt>Maintenance delivery</dt>
              <dd><Status value={!policyCatalog?.fresh ? 'Unknown' : deliveryLabel === 'Enabled' ? 'Healthy' : 'Disabled'} label={!policyCatalog?.fresh ? 'Unknown (stale)' : deliveryLabel} /></dd>
            </div>
            <div className="kv-row">
              <dt>Node drain &amp; verify</dt>
              <dd><Status value={!policyCatalog?.fresh ? 'Unknown' : policyCatalog.operatorCapabilities?.nodeMaintenance ? 'Supported' : 'Unsupported'} label={!policyCatalog?.fresh ? 'Unknown (stale)' : policyCatalog.operatorCapabilities?.nodeMaintenance ? 'Advertised' : 'Disabled'} /></dd>
            </div>
            <div className="kv-row">
              <dt>Host OS upgrades</dt>
              <dd><Status value={!policyCatalog?.fresh ? 'Unknown' : policyCatalog.operatorCapabilities?.hostUpgrades ? 'Conditional' : 'Unsupported'} label={!policyCatalog?.fresh ? 'Unknown (stale)' : policyCatalog.operatorCapabilities?.hostUpgrades ? 'Advertised' : 'Disabled'} /></dd>
            </div>
            <div className="kv-row">
              <dt>Native K3s upgrades</dt>
              <dd><Status value={!policyCatalog?.fresh ? 'Unknown' : policyCatalog.operatorCapabilities?.k3sUpgrade ? 'Conditional' : 'Unsupported'} label={!policyCatalog?.fresh ? 'Unknown (stale)' : policyCatalog.operatorCapabilities?.k3sUpgrade ? 'Advertised' : 'Disabled'} /></dd>
            </div>
            <div className="kv-row">
              <dt>GKE node-pool upgrades</dt>
              <dd><Status value={!policyCatalog?.fresh ? 'Unknown' : policyCatalog.operatorCapabilities?.gkeNodePoolUpgrade ? 'Conditional' : 'Unsupported'} label={!policyCatalog?.fresh ? 'Unknown (stale)' : policyCatalog.operatorCapabilities?.gkeNodePoolUpgrade ? 'Advertised' : 'Disabled'} /></dd>
            </div>
          </dl>
        </div>
      </section>
    </div>
  )

  const eventsSection = (
    <section className="card">
      <div className="card-head">
        <div>
          <h2 className="card-title">Recent Kubernetes events</h2>
          <div className="card-description">Best-effort cluster observations; durable audit trails live under Activity</div>
        </div>
        <Link className="table-link" href={`/workloads?clusterId=${encodeURIComponent(id)}&view=events`}>
          All events <ArrowRight size={12} />
        </Link>
      </div>
      {eventsUnavailable ? (
        <div className="card-body"><div className="banner warning"><ShieldAlert size={14} />Event observations unavailable.</div></div>
      ) : podEvents?.items.length ? (
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Time</th><th>Type</th><th>Reason</th><th>Resource</th><th>Message</th></tr>
            </thead>
            <tbody>
              {podEvents.items.map(event => (
                <tr key={event.eventUid}>
                  <td className="secondary-cell table-nowrap">{relative(event.lastObservedAt ?? event.lastReportedAt)}</td>
                  <td className="table-nowrap"><Status value={event.type === 'Warning' ? 'Warning' : 'Info'} /></td>
                  <td className="monospace table-nowrap">{event.reason || '—'}</td>
                  <td className="monospace table-nowrap">{event.resourceKind ? `${event.resourceKind}/` : ''}{event.resourceName || event.name}</td>
                  <td className="event-message">{event.message || 'No message'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyState title="No recent Kubernetes events" description="No recent warning or normal events were reported in this window." />
      )}
    </section>
  )

  const configurationSection = (
    <div className="grid-equal">
      <section className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title">Registration &amp; identity metadata</h2>
            <div className="card-description">Permanent cluster identity and heartbeat timestamps</div>
          </div>
        </div>
        <div className="card-body">
          <dl className="kv-list">
            <div className="kv-row"><dt>Cluster ID</dt><dd className="monospace">{cluster?.id}</dd></div>
            <div className="kv-row"><dt>Kubernetes UID</dt><dd className="monospace">{display(cluster?.clusterUid)}</dd></div>
            <div className="kv-row"><dt>Provider</dt><dd>{cluster?.provider || 'Unknown'}</dd></div>
            <div className="kv-row"><dt>Location / Project</dt><dd>{display(cluster?.providerMetadata?.location)} · {display(cluster?.providerMetadata?.gcpProjectId)}</dd></div>
            <div className="kv-row"><dt>Registered</dt><dd className="monospace">{date(cluster?.createdAt)}</dd></div>
            <div className="kv-row"><dt>Last heartbeat</dt><dd className="monospace">{date(cluster?.lastHeartbeatAt)}</dd></div>
            <div className="kv-row"><dt>Last inventory</dt><dd className="monospace">{date(cluster?.observedAt)}</dd></div>
          </dl>
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title">Discovered MaintenancePolicies</h2>
            <div className="card-description">Cluster-local policy ceilings synced by the agent</div>
          </div>
          <span className="secondary-cell monospace">{policyCatalog?.items.length ?? 0} policies</span>
        </div>
        <div className="card-body">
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
            <div className="secondary-cell">No MaintenancePolicy resources discovered on this cluster.</div>
          )}
        </div>
      </section>
    </div>
  )

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Fleet Control / Cluster"
        title={cluster?.name ?? 'Cluster detail'}
        subtitle={cluster ? `${formatClusterDistribution(cluster.compatibility?.distributionHints?.[0], cluster.provider)} · Kubernetes ${display(cluster.kubernetesVersion)}` : 'Cluster details'}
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
            <Link className="button" href="/clusters">
              <ArrowLeft size={14} />
              Clusters
            </Link>
            {cluster && canAdmin && (
              <Link className="button" href={`/hub-transfer?clusterId=${encodeURIComponent(id)}`}>
                <Shield size={14} />
                Transfer Hub
              </Link>
            )}
            {cluster && canPlan && (
              <Link className="button primary" href={`/campaigns/new?clusterId=${encodeURIComponent(id)}`}>
                <Wrench size={14} />
                Schedule operation
              </Link>
            )}
          </>
        }
      />

      {clusterLookupError && (
        <div className="banner warning" role="alert">
          <AlertTriangle size={15} />
          <span>{describeLoadFailure(clusterLookupError, 'cluster inventory')}</span>
        </div>
      )}

      {clusterLookupIncomplete && !cluster && (
        <section className="card">
          <div className="card-body">
            <div className="banner warning" role="status" style={{marginBottom: 14}}>
              <AlertTriangle size={15} />
              <span>
                <strong>Cluster lookup incomplete:</strong> Cluster <code className="monospace">{id}</code> was not present in the first {CLUSTERS_LIMIT} loaded cluster records, and the Hub response did not establish list completeness. This does not confirm that the cluster does not exist; direct cluster-ID lookup requires a Hub API endpoint.
              </span>
            </div>
            <EmptyState
              title="Cluster not in first 500 loaded records"
              description="Use Global Search or return to Clusters. Direct lookup by cluster ID is tracked as a Core API dependency."
              icon={<Server size={16} />}
              action={<Link className="button primary" href="/clusters">Back to clusters</Link>}
            />
          </div>
        </section>
      )}

      {cluster && (nodesPotentiallyIncomplete || campaignsCompleteness?.potentiallyIncomplete || operationsCompleteness?.potentiallyIncomplete) && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} aria-hidden="true" />
          <span>
            <strong>Partial inventory loaded:</strong>{' '}
            {[
              nodesPotentiallyIncomplete ? `node list reached ${NODES_LIMIT} records without completeness confirmation (cluster readiness cannot be confirmed as Healthy)` : '',
              campaignsCompleteness?.potentiallyIncomplete ? `recent campaigns reflect only the newest ${CAMPAIGNS_LIMIT} organization campaigns` : '',
              operationsCompleteness?.potentiallyIncomplete ? `cluster operations reflect only the newest ${OPERATIONS_LIMIT} records` : '',
            ].filter(Boolean).join('; ')}.
          </span>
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
              nextStep="Restore the Agent's outbound connection to the Hub. It can renew its communication key automatically."
            />
          )}

          {cluster.agentIdentityStatus === 'Expired' && cluster.agentRenewalStatus !== 'RenewalPending' && (
            <BlockedNotice
              what="Agent management identity expired"
              why={`Identity expired ${date(cluster.agentIdentityExpiresAt)}. This is distinct from network disconnection or Kubernetes node health.`}
              kind="hard"
              nextStep="Use the audited registration-recovery workflow; do not issue a new enrollment token or recreate the cluster registration."
              action={
                <Link className="button small primary" href={`/recovery/identity?clusterId=${encodeURIComponent(id)}`}>
                  Start identity recovery
                </Link>
              }
            />
          )}

          {cluster.agentIdentityStatus === 'Revoked' && (
            <BlockedNotice
              what="Agent management identity revoked"
              why="This cluster's Agent identity has been revoked and cannot authenticate control-plane communication or maintenance commands."
              kind="hard"
              nextStep="Use the audited registration-recovery workflow if restoring authority, or verify permanent retirement in Administration."
              action={
                <Link className="button small primary" href={`/recovery/identity?clusterId=${encodeURIComponent(id)}`}>
                  Open identity recovery
                </Link>
              }
            />
          )}

          {cluster.agentRenewalStatus === 'Expired' && cluster.agentIdentityStatus !== 'Expired' && (
            <BlockedNotice
              what="Agent renewal authority expired"
              why="The Hub will reject the expired renewal authority once the current communication key expires."
              evidence="Renewal authority status is expired; credential material is not exposed."
              kind="temporary"
              nextStep="Use the audited identity-recovery workflow before the communication key expires."
              action={
                <Link className="button small primary" href={`/recovery/identity?clusterId=${encodeURIComponent(id)}`}>
                  Start identity recovery
                </Link>
              }
            />
          )}

          {(cluster.registrationLifecycleState === 'Retired' || cluster.registrationLifecycleState === 'Abandoned') && (
            <BlockedNotice
              what={`Cluster registration ${cluster.registrationLifecycleState.toLowerCase()}`}
              why={`This registration is permanently ${cluster.registrationLifecycleState.toLowerCase()} and retains historical audit records only.`}
              kind="hard"
              nextStep="No operations can execute against this registration. Register a replacement cluster if needed."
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
              value={
                nodesUnavailable
                  ? '—'
                  : !cluster.connected
                    ? 'Unknown'
                    : nodeReadiness && !nodeReadiness.evidenceComplete
                      ? nodeReadiness.label
                      : `${readyCount} / ${nodeCount}`
              }
              detail={
                nodesUnavailable
                  ? 'Node inventory unavailable'
                  : !cluster.connected
                    ? `${nodeCount} last reported (stale)`
                    : nodeReadiness && !nodeReadiness.evidenceComplete
                      ? nodeReadiness.detail
                      : `${notReadyCount} not Ready · ${staleCount} stale · ${absentCount} absent`
              }
              icon={<Server size={14} />}
              tone={
                nodesUnavailable || !cluster.connected || notReadyCount > 0
                  ? 'critical'
                  : (nodeReadiness && !nodeReadiness.evidenceComplete) || staleCount > 0
                    ? 'warning'
                    : 'healthy'
              }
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
                `${cluster.agentRenewalStatus ? `Renewal ${cluster.agentRenewalStatus.toLowerCase()} · ` : ''}${cluster.agentIdentityExpiresAt
                  ? `Expires ${date(cluster.agentIdentityExpiresAt)}`
                  : `Heartbeat ${relative(cluster.lastHeartbeatAt)}`}`
              }
              icon={<Shield size={14} />}
              tone={
                cluster.agentRenewalStatus === 'RenewalRejected' || cluster.agentRenewalStatus === 'Rejected' || cluster.agentRenewalStatus === 'RecoveryRequired' || cluster.agentRenewalStatus === 'Expired'
                  ? 'critical'
                  : cluster.agentIdentityStatus === 'Valid' && cluster.agentRenewalStatus === 'Valid'
                    ? 'healthy'
                    : cluster.agentIdentityStatus === 'Revoked'
                      ? 'critical'
                      : 'warning'
              }
            />
          </div>

          <ClusterDetailTabs
            initialTab={initialTab}
            tabs={[
              {
                id: 'overview',
                label: 'Overview',
                content: (
                  <div className="stack">
                    <ProductionSafetyVisualizer
                      snapshot={workloadSnapshot}
                      readiness={readinessReport}
                      controlPlaneCount={controlPlaneCount}
                    />
                    {nodesSection}
                  </div>
                ),
              },
              {
                id: 'nodes',
                label: 'Nodes',
                badge: nodesPotentiallyIncomplete ? `${nodeCount}+` : nodeCount,
                content: nodesSection,
              },
              {
                id: 'workloads',
                label: 'Workloads & Safety',
                badge: workloadSnapshot?.inventory?.summary.pods,
                content: (
                  <ClusterWorkloadSafetyPanel
                    clusterId={id}
                    snapshot={workloadSnapshot}
                    capabilities={cluster.capabilities}
                    unavailable={workloadsUnavailable}
                  />
                ),
              },
              {
                id: 'operations',
                label: 'Operations',
                badge: campaigns.length,
                content: readinessAndOperationsSection,
              },
              {
                id: 'capabilities',
                label: 'Capabilities',
                content: capabilitiesSection,
              },
              {
                id: 'events',
                label: 'Events',
                badge: podEvents?.items.length ?? 0,
                content: eventsSection,
              },
              {
                id: 'configuration',
                label: 'Configuration',
                content: configurationSection,
              },
            ]}
          />
        </>
      )}
    </Shell>
  )
}
