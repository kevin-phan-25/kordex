'use client'

import Link from 'next/link'
import {FormEvent, useState} from 'react'
import {AlertTriangle, ArrowRight, CheckCircle2, Layers, LoaderCircle, Play, RefreshCw, ShieldAlert, ShieldCheck} from 'lucide-react'
import {Status} from './status'
import {EmptyState, SafetyGateNotice, StatTile} from './ui'
import type {
  AdvisoryMaintenancePlan,
  FleetMaintenanceReadinessSummary,
  ReadinessOperation,
} from '../lib/types'
import {relative, shortID} from '../lib/format'

const OPERATIONS: Array<{value: ReadinessOperation; label: string; executableAction: string | null; note: string}> = [
  {
    value: 'DrainAndVerify',
    label: 'Drain & verify node',
    executableAction: 'DrainAndVerify',
    note: 'Cordon, PDB-aware eviction, workload recovery verification, and uncordon.',
  },
  {
    value: 'UpgradePackages',
    label: 'OS package update',
    executableAction: 'UpgradePackages',
    note: 'Requires explicit Operator host-upgrade enablement and signed MaintenancePolicy (unqualified for M3 production).',
  },
  {
    value: 'UpgradeK3s',
    label: 'K3s cluster upgrade (SUC)',
    executableAction: 'UpgradeK3s',
    note: 'Requires K3s distribution evidence, Operator K3s upgrade enablement, and digest-pinned SUC policy (unqualified for M3 production).',
  },
  {
    value: 'UpgradeKernel',
    label: 'Kernel update (policy check)',
    executableAction: null,
    note: 'Advisory readiness view only — kernel updates execute through a signed UpgradePackages plan, never as a standalone action.',
  },
  {
    value: 'NodeReboot',
    label: 'Node reboot (policy check)',
    executableAction: null,
    note: 'Advisory readiness view only — reboots execute only as part of an explicit UpgradePackages lifecycle, never as a standalone action.',
  },
]

export function executableCampaignActionForReadiness(op: ReadinessOperation): 'DrainAndVerify' | 'UpgradePackages' | 'UpgradeK3s' | null {
  if (op === 'DrainAndVerify' || op === 'UpgradePackages' || op === 'UpgradeK3s') return op
  return null
}

export function ReadinessPlanner({
  initialSummary,
  canPlan,
  organizationID,
}: {
  initialSummary: FleetMaintenanceReadinessSummary | null
  canPlan: boolean
  organizationID: string
}) {
  const [operation, setOperation] = useState<ReadinessOperation>(initialSummary?.operation ?? 'DrainAndVerify')
  const [summary, setSummary] = useState<FleetMaintenanceReadinessSummary | null>(initialSummary)
  const [loadingReadiness, setLoadingReadiness] = useState(false)
  const [readinessError, setReadinessError] = useState('')

  const [selectedClusters, setSelectedClusters] = useState<string[]>([])
  const [canaryCount, setCanaryCount] = useState(1)
  const [maxConcurrentPerCluster, setMaxConcurrentPerCluster] = useState(1)
  const [maxNodesPerWave, setMaxNodesPerWave] = useState(5)
  const [failureDomainLabel, setFailureDomainLabel] = useState('topology.kubernetes.io/zone')
  const [planning, setPlanning] = useState(false)
  const [planError, setPlanError] = useState('')
  const [plan, setPlan] = useState<AdvisoryMaintenancePlan | null>(null)

  const opMeta = OPERATIONS.find(item => item.value === operation) ?? OPERATIONS[0]

  async function loadReadiness(nextOp: ReadinessOperation) {
    setOperation(nextOp)
    setLoadingReadiness(true)
    setReadinessError('')
    setPlan(null)
    try {
      const response = await fetch(`/api/kordex/maintenance-readiness?operation=${encodeURIComponent(nextOp)}`, {cache: 'no-store'})
      const data = await response.json().catch(() => ({}))
      if (!response.ok) {
        throw new Error(typeof data.error === 'string' ? data.error : 'readiness_unavailable')
      }
      setSummary(data as FleetMaintenanceReadinessSummary)
    } catch (err) {
      setReadinessError(err instanceof Error ? err.message : 'Unable to assess fleet maintenance readiness.')
    } finally {
      setLoadingReadiness(false)
    }
  }

  function toggleCluster(clusterId: string) {
    setSelectedClusters(current =>
      current.includes(clusterId) ? current.filter(id => id !== clusterId) : [...current, clusterId],
    )
  }

  async function runDryRun(event: FormEvent) {
    event.preventDefault()
    setPlanning(true)
    setPlanError('')
    try {
      const payload = {
        operation,
        ...(selectedClusters.length > 0 ? {clusterIds: selectedClusters} : {}),
        canaryCount,
        maxConcurrentPerCluster,
        maxNodesPerWave,
        failureDomainLabel: failureDomainLabel.trim() || 'topology.kubernetes.io/zone',
      }
      const response = await fetch('/api/kordex/maintenance-plans/dry-run', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-kordex-expected-organization': organizationID,
        },
        body: JSON.stringify(payload),
      })
      const data = await response.json().catch(() => ({}))
      if (!response.ok) {
        throw new Error(typeof data.error === 'string' ? data.error : 'dry_run_failed')
      }
      setPlan(data as AdvisoryMaintenancePlan)
    } catch (err) {
      setPlanError(err instanceof Error ? err.message : 'Unable to generate dry-run maintenance plan.')
    } finally {
      setPlanning(false)
    }
  }

  const executableAction = executableCampaignActionForReadiness(operation)
  const plannedClusterIds = plan
    ? [...new Set(plan.waves.flatMap(wave => wave.targets.map(target => target.clusterId)))]
    : []
  const campaignHandoffHref = plan && canPlan && executableAction && plan.plannedNodes > 0
    ? `/campaigns/new?${new URLSearchParams({
      action: executableAction,
      ...(plannedClusterIds.length === 1 ? {clusterId: plannedClusterIds[0]} : {}),
    }).toString()}`
    : null

  return (
    <>
      <SafetyGateNotice>
        {summary?.notice ?? 'Maintenance readiness and dry-run plans are read-only advisory visibility. Technical eligibility never authorizes execution; cluster-local Operators enforce live safety gates.'}
      </SafetyGateNotice>

      <div className="toolbar" role="region" aria-label="Readiness operation selector">
        <label className="form-label" htmlFor="readiness-operation" style={{marginBottom: 0}}>
          Assess operation
        </label>
        <select
          id="readiness-operation"
          className="form-select"
          style={{width: 'auto', minWidth: 240}}
          value={operation}
          disabled={loadingReadiness}
          onChange={event => void loadReadiness(event.target.value as ReadinessOperation)}
        >
          {OPERATIONS.map(item => (
            <option key={item.value} value={item.value}>{item.label}</option>
          ))}
        </select>
        <button
          type="button"
          className="button small"
          disabled={loadingReadiness}
          onClick={() => void loadReadiness(operation)}
        >
          {loadingReadiness ? <LoaderCircle size={13} className="spin" /> : <RefreshCw size={13} />}
          Reassess
        </button>
        <span className="secondary-cell">{opMeta.note}</span>
      </div>

      {readinessError && (
        <div className="banner warning" role="alert">
          <AlertTriangle size={15} />
          <span>Readiness assessment failed ({readinessError}). Unknown or missing data is never treated as eligible.</span>
        </div>
      )}

      {summary ? (
        <>
          <div className="metrics-grid" aria-label="Fleet readiness summary">
            <StatTile
              label="Eligible nodes"
              value={summary.eligibleNodes}
              detail={`Out of ${summary.totalNodes} evaluated across ${summary.totalClusters} cluster${summary.totalClusters === 1 ? '' : 's'}.`}
              icon={<CheckCircle2 size={14} />}
              tone={summary.eligibleNodes > 0 ? 'healthy' : 'neutral'}
            />
            <StatTile
              label="Conditional"
              value={summary.conditionalNodes}
              detail="Requires operator review or policy authorization before execution."
              icon={<ShieldCheck size={14} />}
              tone={summary.conditionalNodes > 0 ? 'warning' : 'neutral'}
            />
            <StatTile
              label="Blocked"
              value={summary.blockedNodes}
              detail="Hard safety, credential, capacity, or PDB blockers detected."
              icon={<ShieldAlert size={14} />}
              tone={summary.blockedNodes > 0 ? 'critical' : 'neutral'}
            />
            <StatTile
              label="Unknown / stale"
              value={summary.unknownNodes}
              detail={`${summary.disconnectedClusters} disconnected · ${summary.staleInventoryClusters} stale inventory cluster${summary.staleInventoryClusters === 1 ? '' : 's'}.`}
              icon={<AlertTriangle size={14} />}
              tone={summary.unknownNodes > 0 || summary.disconnectedClusters > 0 ? 'warning' : 'neutral'}
            />
          </div>

          <section className="card" style={{marginBottom: 16}} aria-labelledby="fleet-readiness-clusters-title">
            <div className="card-head">
              <div>
                <h2 className="card-title" id="fleet-readiness-clusters-title">Cluster readiness breakdown ({operation})</h2>
                <div className="card-description">
                  Evaluated {relative(summary.evaluatedAt)}. Check clusters below to scope the advisory dry-run wave planner.
                </div>
              </div>
              <span className="status cyan">Advisory only</span>
            </div>
            <div className="table-wrap">
              {summary.clusters.length > 0 ? (
                <table>
                  <thead>
                    <tr>
                      <th style={{width: 36}}>Plan</th>
                      <th>Cluster</th>
                      <th>Connectivity</th>
                      <th>Overall</th>
                      <th>Technical</th>
                      <th>Authorization</th>
                      <th className="table-nowrap">Eligible</th>
                      <th className="table-nowrap">Conditional</th>
                      <th className="table-nowrap">Blocked</th>
                      <th className="table-nowrap">Unknown</th>
                      <th className="table-nowrap">Unsupported</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.clusters.map(cluster => (
                      <tr key={cluster.clusterId}>
                        <td>
                          <input
                            type="checkbox"
                            aria-label={`Include ${cluster.clusterName || cluster.clusterId} in dry-run`}
                            checked={selectedClusters.includes(cluster.clusterId)}
                            onChange={() => toggleCluster(cluster.clusterId)}
                          />
                        </td>
                        <td>
                          <Link className="primary-cell row-link" href={`/fleet/clusters/${cluster.clusterId}`}>
                            {cluster.clusterName || shortID(cluster.clusterId)}
                          </Link>
                          <div className="secondary-cell monospace">{shortID(cluster.clusterId)}</div>
                        </td>
                        <td className="table-nowrap">
                          <Status value={cluster.connected ? 'Connected' : 'Disconnected'} />
                          <div className="secondary-cell">
                            {cluster.inventoryFresh ? 'Fresh inventory' : 'Stale / missing'}
                          </div>
                        </td>
                        <td><Status value={cluster.overallStatus} /></td>
                        <td><Status value={cluster.technicalReadiness} /></td>
                        <td className="secondary-cell table-nowrap">{cluster.executionAuthorization}</td>
                        <td className="monospace">{cluster.eligibleNodes}</td>
                        <td className="monospace">{cluster.conditionalNodes}</td>
                        <td className="monospace">{cluster.blockedNodes}</td>
                        <td className="monospace">{cluster.unknownNodes}</td>
                        <td className="monospace">{cluster.unsupportedNodes}</td>
                        <td style={{textAlign: 'right'}} className="table-nowrap">
                          <Link className="table-link" href={`/fleet/clusters/${cluster.clusterId}`}>
                            Inspect <ArrowRight size={12} />
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <EmptyState
                  title="No clusters registered"
                  description="Connect a cluster to evaluate maintenance readiness and simulate wave plans."
                />
              )}
            </div>
          </section>

          {summary.topBlockers.length > 0 && (
            <section className="card" style={{marginBottom: 16}} aria-labelledby="top-blockers-title">
              <div className="card-head">
                <div>
                  <h2 className="card-title" id="top-blockers-title">Top blockers &amp; conditions</h2>
                  <div className="card-description">Deterministic reasons preventing or conditioning {operation} across the fleet.</div>
                </div>
                <span className="status amber">{summary.topBlockers.length} finding{summary.topBlockers.length === 1 ? '' : 's'}</span>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Reason</th>
                      <th>Severity</th>
                      <th>Category</th>
                      <th>Scope</th>
                      <th>Remediation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.topBlockers.map(blocker => (
                      <tr key={blocker.reasonCode}>
                        <td className="primary-cell monospace">{blocker.reasonCode}</td>
                        <td><Status value={blocker.severity} /></td>
                        <td className="secondary-cell">{blocker.category}</td>
                        <td className="secondary-cell table-nowrap">
                          {blocker.affectedClusters} cluster{blocker.affectedClusters === 1 ? '' : 's'}
                          {blocker.affectedNodes > 0 ? ` · ${blocker.affectedNodes} node${blocker.affectedNodes === 1 ? '' : 's'}` : ''}
                        </td>
                        <td className="secondary-cell">{blocker.remediation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </>
      ) : (
        <div className="card" style={{marginBottom: 16}}>
          <EmptyState
            title="Readiness summary unavailable"
            description="Could not load fleet maintenance readiness. Use Reassess above to retry."
          />
        </div>
      )}

      <section className="card" aria-labelledby="dry-run-planner-title">
        <div className="card-head">
          <div>
            <h2 className="card-title" id="dry-run-planner-title">Advisory dry-run wave planner</h2>
            <div className="card-description">
              Simulate canary, control-plane, and failure-domain-aware worker waves with cumulative disruption bounds. Dry-run never mutates clusters or grants authorization.
            </div>
          </div>
          <span className="status cyan">
            <Layers size={12} style={{marginRight: 4}} />
            Read-only simulation
          </span>
        </div>
        <div className="card-body">
          <form onSubmit={runDryRun}>
            <div className="grid-equal" style={{marginBottom: 12}}>
              <div className="form-field">
                <label className="form-label" htmlFor="dry-run-canary">Canary nodes (0–3)</label>
                <input
                  id="dry-run-canary"
                  className="text-input"
                  type="number"
                  min={0}
                  max={3}
                  value={canaryCount}
                  onChange={event => setCanaryCount(Number(event.target.value))}
                />
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="dry-run-concurrent">Max concurrent per cluster (1–10)</label>
                <input
                  id="dry-run-concurrent"
                  className="text-input"
                  type="number"
                  min={1}
                  max={10}
                  value={maxConcurrentPerCluster}
                  onChange={event => setMaxConcurrentPerCluster(Number(event.target.value))}
                />
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="dry-run-wave-max">Max nodes per wave (1–50)</label>
                <input
                  id="dry-run-wave-max"
                  className="text-input"
                  type="number"
                  min={1}
                  max={50}
                  value={maxNodesPerWave}
                  onChange={event => setMaxNodesPerWave(Number(event.target.value))}
                />
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="dry-run-fd">Failure domain label</label>
                <input
                  id="dry-run-fd"
                  className="text-input monospace"
                  value={failureDomainLabel}
                  onChange={event => setFailureDomainLabel(event.target.value)}
                />
              </div>
            </div>

            <div className="toolbar" style={{marginBottom: 0}}>
              <button className="button primary" type="submit" disabled={planning}>
                {planning ? <LoaderCircle size={14} className="spin" /> : <Play size={14} />}
                Simulate dry-run plan ({operation})
              </button>
              <span className="secondary-cell">
                Scope: {selectedClusters.length === 0 ? 'All clusters in organization' : `${selectedClusters.length} selected cluster${selectedClusters.length === 1 ? '' : 's'}`}
              </span>
              {selectedClusters.length > 0 && (
                <button type="button" className="button small" onClick={() => setSelectedClusters([])}>
                  Reset cluster selection
                </button>
              )}
            </div>
          </form>

          {planError && (
            <div className="banner warning" role="alert" style={{marginTop: 14, marginBottom: 0}}>
              <AlertTriangle size={15} />
              <span>Dry-run simulation failed ({planError}).</span>
            </div>
          )}

          {plan && (
            <div style={{marginTop: 18}}>
              <div className="banner info" role="status">
                <span>
                  <strong>Advisory plan generated {relative(plan.generatedAt)}</strong> — {plan.plannedNodes} planned · {plan.deferredCount} deferred · {plan.excludedCount} excluded (out of {plan.totalCandidateNodes} candidate node{plan.totalCandidateNodes === 1 ? '' : 's'}). {plan.notice}
                </span>
              </div>

              {campaignHandoffHref ? (
                <div className="toolbar" style={{marginTop: 12}}>
                  <Link className="button primary" href={campaignHandoffHref}>
                    Create campaign from dry-run ({executableAction}) <ArrowRight size={13} />
                  </Link>
                  <span className="secondary-cell">
                    {executableAction === 'DrainAndVerify'
                      ? 'Opens the signed campaign wizard with fresh policy & inventory revalidation.'
                      : 'Unqualified for M3 production; requires Operator feature enablement and signed cluster MaintenancePolicy.'}
                  </span>
                </div>
              ) : (
                <p className="form-note">
                  {!executableAction
                    ? `${operation} is an advisory readiness track and cannot be launched as a standalone campaign action.`
                    : !canPlan
                      ? 'Read-only role: operator or administrator permissions are required to create a maintenance campaign.'
                      : 'No technically eligible nodes were planned in this dry-run. Resolve deferred or excluded blockers first.'}
                </p>
              )}

              {plan.waves.length > 0 && (
                <div style={{display: 'grid', gap: 12, marginTop: 14}}>
                  {plan.waves.map(wave => (
                    <div key={wave.waveNumber} className="safety-check-card">
                      <div className="safety-check-head">
                        <strong>Wave {wave.waveNumber} · {wave.kind}</strong>
                        <span className="status cyan">
                          {wave.targets.length} node{wave.targets.length === 1 ? '' : 's'} · max {wave.maxConcurrentPerCluster}/cluster · {wave.estimatedMinMinutes}–{wave.estimatedMaxMinutes} min
                        </span>
                      </div>
                      <div className="secondary-cell" style={{marginBottom: 6}}>
                        Failure domains: {wave.failureDomains.join(', ') || 'unknown-zone'} · Duration basis: {wave.durationEstimateSource}
                      </div>
                      <ul className="secondary-cell" style={{margin: '0 0 8px', paddingLeft: 18}}>
                        {wave.constraints.map(constraint => <li key={constraint}>{constraint}</li>)}
                      </ul>
                      <div className="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th>Cluster</th>
                              <th>Node</th>
                              <th>Failure domain</th>
                              <th>Technical</th>
                              <th>Authorization</th>
                            </tr>
                          </thead>
                          <tbody>
                            {wave.targets.map(target => (
                              <tr key={`${target.clusterId}/${target.nodeUid}`}>
                                <td>{target.clusterName || shortID(target.clusterId)}</td>
                                <td className="primary-cell monospace">{target.nodeName}</td>
                                <td className="secondary-cell">{target.failureDomain}</td>
                                <td><Status value={target.technicalReadiness} /></td>
                                <td className="secondary-cell">{target.executionAuthorization}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {(plan.deferredNodes.length > 0 || plan.excludedNodes.length > 0) && (
                <div style={{marginTop: 16}}>
                  <h3 className="card-title" style={{marginBottom: 8}}>Deferred &amp; excluded nodes</h3>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Cluster</th>
                          <th>Node</th>
                          <th>Disposition</th>
                          <th>Status</th>
                          <th>Reasons</th>
                          <th>Remediation</th>
                        </tr>
                      </thead>
                      <tbody>
                        {[...plan.deferredNodes, ...plan.excludedNodes].map(item => (
                          <tr key={`${item.clusterId}/${item.nodeUid}/${item.disposition}`}>
                            <td>{item.clusterName || shortID(item.clusterId)}</td>
                            <td className="primary-cell monospace">{item.nodeName}</td>
                            <td><Status value={item.disposition === 'Deferred' ? 'Conditional' : 'Blocked'} label={item.disposition} /></td>
                            <td><Status value={item.status} /></td>
                            <td className="secondary-cell monospace">{item.reasonCodes.join(', ') || '—'}</td>
                            <td className="secondary-cell">{item.remediation.join(' ')}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {plan.recoveryPrerequisites.length > 0 && (
                <div style={{marginTop: 14}}>
                  <h3 className="card-title" style={{marginBottom: 6}}>Recovery prerequisites</h3>
                  <ul className="secondary-cell" style={{margin: 0, paddingLeft: 18}}>
                    {plan.recoveryPrerequisites.map(item => <li key={item}>{item}</li>)}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      </section>
    </>
  )
}
