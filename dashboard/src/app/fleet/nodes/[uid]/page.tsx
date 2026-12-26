import Link from 'next/link'
import {ArrowLeft, Cpu, HardDrive, Server, Wrench} from 'lucide-react'
import {Shell} from '../../../../components/shell'
import {Status} from '../../../../components/status'
import {EmptyState, PageHeader, StatTile} from '../../../../components/ui'
import {ClusterDetailTabs} from '../../../../components/cluster-detail-tabs'
import {NodeWorkloadSafetyPanel} from '../../../../components/workload-safety-panel'
import {NodePressureAlert} from '../../../../components/node-pressure-alert'
import {HelpTip} from '../../../../components/help-tip'
import {api} from '../../../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../../../lib/auth'
import type {FleetEventPage, FleetWorkloadPage, InventoryNode, Page, WorkloadInventorySnapshot} from '../../../../lib/types'
import {date, formatResourceQuantity, relative} from '../../../../lib/format'
import {metricsReasonMessage} from '../../../../lib/metrics'
import {activePressureConditions, nodeOperationalState} from '../../../../lib/node-health'
import {canPlanCampaign, exactNodeCampaignTarget} from '../../../../lib/campaign-target'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Node detail'}

function value(input: string | undefined | null) {
  return input || 'Not reported'
}

export default async function NodeDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{uid: string}>
  searchParams: Promise<{clusterId?: string}>
}) {
  const [session, {uid}, {clusterId}] = await Promise.all([requireSession(), params, searchParams])
  let item: InventoryNode | undefined
  let unavailable = false
  let workloadSnapshot: WorkloadInventorySnapshot | undefined
  let podPage: FleetWorkloadPage | undefined
  let podEvents: FleetEventPage | undefined
  let podsUnavailable = false
  let eventsUnavailable = false

  if (clusterId) {
    const query = new URLSearchParams({clusterId, nodeUid: uid, limit: '1'})
    const [nodeRes, wlRes] = await Promise.allSettled([
      api<Page<InventoryNode>>(session, `/nodes?${query}`),
      api<WorkloadInventorySnapshot>(session, `/clusters/${encodeURIComponent(clusterId)}/workloads`),
    ])
    if (nodeRes.status === 'fulfilled') {
      item = nodeRes.value.items.length === 1 && nodeRes.value.items[0].node.uid === uid ? nodeRes.value.items[0] : undefined
    } else {
      unavailable = true
    }
    if (wlRes.status === 'fulfilled') workloadSnapshot = wlRes.value
    if (item?.node.name) {
      const [pods, events] = await Promise.allSettled([
        api<FleetWorkloadPage>(session, `/workloads/pods?clusterId=${encodeURIComponent(clusterId)}&node=${encodeURIComponent(item.node.name)}&issueState=All&limit=100&offset=0`),
        api<FleetEventPage>(session, `/workloads/events?clusterId=${encodeURIComponent(clusterId)}&resourceUid=${encodeURIComponent(uid)}&limit=50&offset=0`),
      ])
      if (pods.status === 'fulfilled') podPage = pods.value
      else podsUnavailable = true
      if (events.status === 'fulfilled') podEvents = events.value
      else eventsUnavailable = true
    }
  }

  const node = item?.node
  const nodeSafety = workloadSnapshot?.inventory?.nodes.find(n => n.nodeUid === uid || n.nodeName === node?.name)
  const metrics = workloadSnapshot?.inventory?.metrics
  const health = nodeOperationalState(item)
  const activePressure = activePressureConditions(item)
  const pressureEvidenceComplete = Boolean(
    item?.fresh
    && item.present
    && ['MemoryPressure', 'DiskPressure', 'PIDPressure'].every(type =>
      node?.conditions?.some(condition => condition.type === type && ['True', 'False'].includes(condition.status)),
    ),
  )
  const maintenanceTarget = Boolean(item && node && canPlanCampaign(session.role) && exactNodeCampaignTarget(item, item.clusterId, node.uid))
  const maintenanceReason = !item
    ? 'Node is not present in the current inventory.'
    : !item.fresh
      ? 'The node inventory is stale.'
      : !node?.ready
        ? 'The node is not Ready.'
        : node.unschedulable
          ? 'The node is cordoned.'
          : node.controlPlane
            ? 'Control-plane nodes are protected from worker maintenance flows.'
            : !canPlanCampaign(session.role)
              ? 'Your role cannot create maintenance drafts.'
              : 'No exact eligible worker target is available.'

  const role = node?.controlPlane ? 'control-plane' : node?.lifecycle?.kubernetes.role || 'worker'

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Fleet Control / Node"
        title={node?.name ?? 'Node detail'}
        subtitle={item && node ? `${item.clusterName} · ${role} · ${value(node.osImage)}` : 'Node inventory evidence'}
        meta={
          item && node && (
            <>
              <Status value={item.present ? health : 'Absent'} />
              <Status value={node.unschedulable ? 'Warning' : 'Healthy'} label={node.unschedulable ? 'Cordoned' : 'Schedulable'} />
              <span className="monospace">UID {uid}</span>
              <span>Observed {relative(item.observedAt)}</span>
            </>
          )
        }
        actions={
          <>
            {maintenanceTarget && item && node && (
              <Link className="button primary" href={`/campaigns/new?clusterId=${encodeURIComponent(item.clusterId)}&nodeUid=${encodeURIComponent(node.uid)}`}>
                <Wrench size={14} />
                Plan maintenance
              </Link>
            )}
            <Link className="button" href={clusterId ? `/nodes?clusterId=${encodeURIComponent(clusterId)}` : '/nodes'}>
              <ArrowLeft size={14} />
              Back to nodes
            </Link>
          </>
        }
      />

      {!clusterId && <div className="banner warning">A cluster must be selected to look up a node identity.</div>}
      {unavailable && <div className="banner warning">Node inventory is temporarily unavailable. Check organization access and API health.</div>}
      {clusterId && !item && !unavailable && (
        <div className="banner info">No node with this UID exists in the selected cluster, or its inventory has not been reported.</div>
      )}
      {item && node && (!item.fresh || !item.present) && (
        <div className="banner warning">
          Maintenance planning is unavailable because this node is stale or absent from the latest agent report. Restore agent connectivity and wait for a fresh report.
        </div>
      )}

      {item && node && (
        <>
          <div className="metrics-grid">
            <StatTile
              label="Node state"
              value={item.present ? health : 'Absent'}
              detail={
                health === 'Degraded'
                  ? 'Active Kubernetes pressure condition'
                  : health === 'Unknown'
                    ? 'Fresh condition evidence incomplete'
                    : item.fresh
                      ? 'Fresh readiness & pressure conditions'
                      : 'Inventory or agent is stale'
              }
              icon={<Cpu size={14} />}
              tone={health === 'Ready' ? 'healthy' : health === 'Degraded' || health === 'Unknown' ? 'warning' : 'critical'}
            />
            <StatTile
              label="Operating system"
              value={node.architecture || 'Unknown'}
              detail={value(node.osImage)}
              icon={<Server size={14} />}
            />
            <StatTile
              label="Kubernetes / Kernel"
              value={node.lifecycle?.kubernetes.version || node.kubeletVersion || '—'}
              detail={value(node.kernelVersion)}
              icon={<HardDrive size={14} />}
            />
            <StatTile
              label="Safety blockers"
              value={nodeSafety ? nodeSafety.blockers.length : 'Unknown'}
              detail={
                nodeSafety
                  ? nodeSafety.blockers.length > 0
                    ? `${nodeSafety.blockers.map(b => b.code).slice(0, 2).join(', ')}`
                    : 'No preflight blockers observed'
                  : 'Workload safety evidence not reported'
              }
              icon={<Wrench size={14} />}
              tone={!nodeSafety ? 'warning' : nodeSafety.blockers.length > 0 ? 'critical' : 'healthy'}
            />
          </div>

          {activePressure.length > 0 && (
            <div className="banner warning" role="status">
              <strong>Active node pressure observed:</strong>{' '}
              {activePressure.map(condition => `${condition.type}${condition.reason ? ` (${condition.reason})` : ''}`).join(', ')}.
            </div>
          )}
          {item.fresh && item.present && !pressureEvidenceComplete && (
            <div className="banner warning" role="status">
              One or more Kubernetes pressure conditions were not reported with a current True/False value. Pressure state remains Unknown.
            </div>
          )}
          <NodePressureAlert
            node={node}
            fresh={item.fresh}
            present={item.present}
            metricsObservedAt={workloadSnapshot?.fresh && metrics?.state === 'Observed' ? metrics.observedAt : undefined}
          />

          <ClusterDetailTabs
            initialTab="overview"
            tabs={[
              {
                id: 'overview',
                label: 'Safety & Eligibility',
                badge: nodeSafety?.blockers.length ?? 0,
                content: (
                  <div className="stack">
                    <NodeWorkloadSafetyPanel
                      nodeSafety={nodeSafety}
                      observedAt={workloadSnapshot?.observedAt}
                      fresh={workloadSnapshot?.fresh}
                    />
                    <section className="card">
                      <div className="card-head">
                        <div>
                          <h2 className="card-title">Maintenance eligibility &amp; available operations</h2>
                          <div className="card-description">Inventory-level planning indication; local Operator safety checks remain authoritative</div>
                        </div>
                        <HelpTip label="Maintenance eligibility help">
                          Unsupported operations are never shown as available. Fresh local checks remain mandatory before any drain or upgrade.
                        </HelpTip>
                      </div>
                      <div className="card-body">
                        {maintenanceTarget ? (
                          <>
                            <div className="banner info">
                              This worker node can be added to a maintenance draft. The control plane and local Operator re-verify policy, PDBs, local storage, and concurrency reservations prior to execution.
                            </div>
                            <Link className="button primary" href={`/campaigns/new?clusterId=${encodeURIComponent(item.clusterId)}&nodeUid=${encodeURIComponent(node.uid)}`}>
                              <Wrench size={14} />
                              Plan maintenance
                            </Link>
                          </>
                        ) : (
                          <div className="banner warning" style={{marginBottom: 0}}>
                            {maintenanceReason} Control-plane and local safety protections cannot be bypassed from this console.
                          </div>
                        )}
                      </div>
                    </section>
                  </div>
                ),
              },
              {
                id: 'workloads',
                label: 'Pods',
                badge: podPage?.items.length ?? 0,
                content: (
                  <section className="card">
                    <div className="card-head">
                      <div>
                        <h2 className="card-title">Pods on {node.name}</h2>
                        <div className="card-description">Live pod status observations reported by the cluster agent</div>
                      </div>
                    </div>
                    {podsUnavailable ? (
                      <EmptyState title="Pod inventory unavailable" description="Check the authorized workload API and cluster reporting state." />
                    ) : podPage?.items.length ? (
                      <div className="table-wrap">
                        <table>
                          <thead>
                            <tr><th>Pod</th><th>Namespace</th><th>Workload</th><th>Status</th><th>Ready</th><th>Restarts</th><th>Issues</th><th>Observed</th></tr>
                          </thead>
                          <tbody>
                            {podPage.items.map(pod => (
                              <tr key={`${pod.clusterId}/${pod.namespace}/${pod.uid}`}>
                                <td className="primary-cell">
                                  <Link className="table-link" href={`/workloads/pods/${encodeURIComponent(pod.uid)}?clusterId=${encodeURIComponent(pod.clusterId)}&namespace=${encodeURIComponent(pod.namespace)}&name=${encodeURIComponent(pod.name)}`}>
                                    {pod.name}
                                  </Link>
                                </td>
                                <td className="monospace">{pod.namespace}</td>
                                <td className="monospace">
                                  {pod.ownerKind && pod.ownerName ? (
                                    <Link className="table-link" href={`/workloads?clusterId=${encodeURIComponent(pod.clusterId)}&namespace=${encodeURIComponent(pod.namespace)}&ownerKind=${encodeURIComponent(pod.ownerKind)}&ownerName=${encodeURIComponent(pod.ownerName)}&issueState=All`}>
                                      {pod.ownerKind}/{pod.ownerName}
                                    </Link>
                                  ) : '—'}
                                </td>
                                <td>{pod.phase}{(!pod.fresh || !pod.complete) && <div className="secondary-cell">Observation stale or incomplete</div>}</td>
                                <td className="monospace">{pod.containers.filter(c => c.ready).length}/{pod.containers.filter(c => c.kind !== 'ephemeral').length}</td>
                                <td className="monospace">{pod.containers.reduce((t, c) => t + c.restartCount, 0)}</td>
                                <td>{pod.issues.filter(i => i.state === 'Active').map(i => <Status key={i.code} value={i.severity} label={i.code} />)}</td>
                                <td className="secondary-cell table-nowrap">{relative(pod.observedAt)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <EmptyState title="No pod observations on this node" description="No pods were reported on this node in the current observation window." />
                    )}
                  </section>
                ),
              },
              {
                id: 'capabilities',
                label: 'Resources & Conditions',
                content: (
                  <div className="stack">
                    <div className="grid-equal">
                      <section className="card">
                        <div className="card-head">
                          <div>
                            <h2 className="card-title">Capacity, allocatable, and usage</h2>
                            <div className="card-description">Utilization appears only when the Metrics API reports it</div>
                          </div>
                        </div>
                        <div className="table-wrap">
                          <table>
                            <thead><tr><th>Resource</th><th>Capacity</th><th>Allocatable</th><th>Usage</th></tr></thead>
                            <tbody>
                              {Array.from(new Set([...Object.keys(node.capacity ?? {}), ...Object.keys(node.allocatable ?? {}), 'cpu', 'memory'])).sort().map(name => (
                                <tr key={name}>
                                  <td className="primary-cell monospace">{name}</td>
                                  <td className="monospace">{node.capacity?.[name] ? formatResourceQuantity(name, node.capacity[name]) : '—'}</td>
                                  <td className="monospace">{node.allocatable?.[name] ? formatResourceQuantity(name, node.allocatable[name]) : '—'}</td>
                                  <td className="monospace">{node.usage?.[name] ? formatResourceQuantity(name, node.usage[name]) : 'Unavailable'}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                        <div className="card-body">
                          <div className={`banner ${metrics?.state === 'Observed' ? 'info' : 'warning'}`} style={{marginBottom: 0}}>
                            {metrics?.state === 'Observed' ? 'Metrics source: Kubernetes Metrics API.' : metricsReasonMessage(metrics?.reasonCode)}
                            {node.usageObservedAt ? ` Sample ${date(node.usageObservedAt)}.` : ''}
                          </div>
                        </div>
                      </section>

                      <section className="card">
                        <div className="card-head">
                          <div>
                            <h2 className="card-title">Node conditions</h2>
                            <div className="card-description">Kubernetes node health and pressure signals</div>
                          </div>
                        </div>
                        <div className="table-wrap">
                          <table>
                            <thead><tr><th>Type</th><th>Status</th><th>Reason</th><th>Last transition</th></tr></thead>
                            <tbody>
                              {(node.conditions ?? []).map((condition, index) => (
                                <tr key={`${condition.type}-${index}`}>
                                  <td className="primary-cell">{condition.type}</td>
                                  <td className="monospace">{condition.status}</td>
                                  <td>{value(condition.reason)}</td>
                                  <td className="secondary-cell table-nowrap">{date(condition.lastTransitionTime)}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                          {!node.conditions?.length && <EmptyState title="No conditions reported" description="No node conditions were observed." />}
                        </div>
                      </section>
                    </div>

                    <section className="card">
                      <div className="card-head">
                        <div>
                          <h2 className="card-title">Scheduling taints</h2>
                          <div className="card-description">Observed Kubernetes taints (never automatically removed by Kordex)</div>
                        </div>
                      </div>
                      <div className="table-wrap">
                        <table>
                          <thead><tr><th>Key</th><th>Value</th><th>Effect</th></tr></thead>
                          <tbody>
                            {(node.taints ?? []).map((taint, index) => (
                              <tr key={`${taint.key}-${index}`}>
                                <td className="primary-cell monospace">{taint.key}</td>
                                <td className="monospace">{taint.value || '—'}</td>
                                <td className="monospace">{taint.effect}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                        {!node.taints?.length && <EmptyState title="No taints reported" description="This node has no observed scheduling taints." />}
                      </div>
                    </section>
                  </div>
                ),
              },
              {
                id: 'events',
                label: 'Events',
                badge: podEvents?.items.length ?? 0,
                content: (
                  <section className="card">
                    <div className="card-head">
                      <div>
                        <h2 className="card-title">Node events</h2>
                        <div className="card-description">Best-effort Kubernetes API events; not a security audit log</div>
                      </div>
                    </div>
                    {eventsUnavailable ? (
                      <EmptyState title="Event observations unavailable" description="The authorized event query failed or event collection is disabled." />
                    ) : podEvents?.items.length ? (
                      <div className="table-wrap">
                        <table>
                          <thead><tr><th>Time</th><th>Type</th><th>Reason</th><th>Message</th><th>Count</th></tr></thead>
                          <tbody>
                            {podEvents.items.map(event => (
                              <tr key={event.eventUid}>
                                <td className="secondary-cell table-nowrap">{relative(event.lastObservedAt ?? event.lastReportedAt)}</td>
                                <td><Status value={event.type === 'Warning' ? 'Warning' : 'Info'} /></td>
                                <td className="monospace">{event.reason || '—'}</td>
                                <td className="event-message">{event.message || 'No message reported'}</td>
                                <td className="monospace">{event.count}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <EmptyState title="No events observed for this node" description="Event absence does not prove that no issue occurred." />
                    )}
                  </section>
                ),
              },
              {
                id: 'configuration',
                label: 'Attributes & Labels',
                badge: Object.keys(node.labels ?? {}).length,
                content: (
                  <div className="grid-equal">
                    <section className="card">
                      <div className="card-head">
                        <div>
                          <h2 className="card-title">Node attributes</h2>
                          <div className="card-description">Agent-reported OS, runtime, and cluster placement metadata</div>
                        </div>
                        <Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(item.clusterId)}`}>Cluster {item.clusterName}</Link>
                      </div>
                      <div className="card-body">
                        <dl className="kv-list">
                          <div className="kv-row"><dt>Cluster</dt><dd>{item.clusterName}</dd></div>
                          <div className="kv-row"><dt>Distribution hint</dt><dd className="monospace">{value(node.lifecycle?.kubernetes.distribution)}</dd></div>
                          <div className="kv-row"><dt>Kubernetes version</dt><dd className="monospace">{value(node.lifecycle?.kubernetes.version || node.kubeletVersion)}</dd></div>
                          <div className="kv-row"><dt>OS identity</dt><dd>{value(node.osId)} {node.osVersion || ''}</dd></div>
                          <div className="kv-row"><dt>Operating system</dt><dd>{value(node.osImage)}</dd></div>
                          <div className="kv-row"><dt>Architecture</dt><dd className="monospace">{value(node.architecture)}</dd></div>
                          <div className="kv-row"><dt>Container runtime</dt><dd className="monospace">{value(node.containerRuntime)}</dd></div>
                          <div className="kv-row"><dt>Internal / External IP</dt><dd className="monospace">{value(node.internalIp)} / {value(node.externalIp)}</dd></div>
                          <div className="kv-row"><dt>Zone / Node pool</dt><dd className="monospace">{value(node.zone)} · {value(node.lifecycle?.kubernetes.nodePool)}</dd></div>
                          <div className="kv-row"><dt>Created</dt><dd className="monospace">{date(node.createdAt)}</dd></div>
                        </dl>
                      </div>
                    </section>

                    <section className="card">
                      <div className="card-head">
                        <div>
                          <h2 className="card-title">Node labels</h2>
                          <div className="card-description">Diagnostic metadata; labels do not grant authorization</div>
                        </div>
                        <span className="secondary-cell monospace">{Object.keys(node.labels ?? {}).length} labels</span>
                      </div>
                      <div className="table-wrap">
                        <table>
                          <thead><tr><th>Key</th><th>Value</th></tr></thead>
                          <tbody>
                            {Object.entries(node.labels ?? {}).sort(([a], [b]) => a.localeCompare(b)).map(([key, label]) => (
                              <tr key={key}>
                                <td className="primary-cell monospace">{key}</td>
                                <td className="monospace">{label}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                        {!Object.keys(node.labels ?? {}).length && <EmptyState title="No labels reported" description="Label inventory is empty for this node." />}
                      </div>
                    </section>
                  </div>
                ),
              },
            ]}
          />
        </>
      )}
    </Shell>
  )
}
