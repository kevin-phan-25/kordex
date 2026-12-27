'use client'
import {FormEvent, useEffect, useState} from 'react'
import {useRouter} from 'next/navigation'
import {ArrowLeft, ArrowRight, LoaderCircle, ShieldCheck, Wrench} from 'lucide-react'
import {HelpTip} from './help-tip'
import {Status} from './status'
import {BlockedNotice} from './ui'
import type {CampaignPreview, Cluster, Fleet, InventoryNode, Page, PolicyCatalog, PolicyCatalogEntry, Site} from '../lib/types'
import {concurrencyLimitFields, draftFromLimits, validateConcurrencyLimitDraft, type ConcurrencyLimitDraft, type ConcurrencyLimits} from '../lib/concurrency-policy'
import {exactWorkerSelector, isSelectableWorker, previewMatchesSelectedNodes} from '../lib/campaign-target'
import {assessPageCompleteness, assessPlannerClusterInventory, type PageCompleteness} from '../lib/inventory-completeness'
import {explainMaintenanceActionAvailability} from '../lib/safety-visibility'
import {zonedInstant} from '../lib/campaign-window'

type PolicyInput = {name: string; uid: string; generation: string}
const MAX_CAMPAIGN_CLUSTERS = 500
const CLUSTER_NODES_LIMIT = 500
const DEFAULT_CAMPAIGN_LIMITS: ConcurrencyLimits = {organization: 1, fleet: 1, site: 1, zone: 1, cluster: 1, node: 1, maxUnavailablePerSite: 1}
const newID = () => crypto.randomUUID()
const localDateTime = (minutesFromNow: number) => {
  const value = new Date(Date.now() + minutesFromNow * 60_000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${value.getFullYear()}-${pad(value.getMonth() + 1)}-${pad(value.getDate())}T${pad(value.getHours())}:${pad(value.getMinutes())}`
}
const durationLabel = (nanoseconds: number) => `${Math.ceil(nanoseconds / 60_000_000_000)} min`
const policyAllows = (item: PolicyCatalogEntry, action: string) => !item.allowedActions || item.allowedActions.includes(action)
const hostUpgrade = (item: PolicyCatalogEntry) =>
  item.upgrade?.executionBackend === 'ansible-ee'
  && ((item.upgrade.osFamily === 'debian' && item.upgrade.playbookCatalogId === 'kordex.os-upgrade.debian.v2')
    || (item.upgrade.osFamily === 'rhel' && item.upgrade.playbookCatalogId === 'kordex.os-upgrade.rhel.v1'))
  && !item.upgradePlanInvalid
  && Boolean(item.upgradePlanDigest)

const fleetExecutor = (item: PolicyCatalogEntry, catalog: PolicyCatalog | undefined): 'UpgradePackages' | 'UpgradeNodePool' | '' => {
  const caps = catalog?.operatorCapabilities
  const host = hostUpgrade(item) && caps?.hostUpgrades
  const gke = item.providerUpgrade?.provider === 'gke' && !item.providerPlanInvalid && Boolean(item.providerPlanDigest) && caps?.gkeNodePoolUpgrade
  return host ? 'UpgradePackages' : gke ? 'UpgradeNodePool' : ''
}
const k3sExecutor = (item: PolicyCatalogEntry, catalog: PolicyCatalog | undefined) =>
  Boolean(item.k3sUpgrade && !item.k3sUpgradePlanInvalid && item.k3sUpgradePlanDigest && catalog?.operatorCapabilities?.k3sUpgrade && catalog.operatorCapabilities.nodeMaintenance)

const policiesForAction = (catalog: PolicyCatalog | undefined, action: string): PolicyCatalogEntry[] => {
  if (!catalog?.fresh) return []
  return catalog.items.filter(item => !item.suspended && policyAllows(item, action) && (
    action === 'UpgradePackages' ? hostUpgrade(item)
      : action === 'UpgradeNodePool' ? (item.providerUpgrade?.provider === 'gke' && !item.providerPlanInvalid && Boolean(item.providerPlanDigest))
        : action === 'UpgradeK3s' ? k3sExecutor(item, catalog)
          : action === 'UpgradeFleet' ? Boolean(fleetExecutor(item, catalog))
            : true
  ))
}

function classifyPreviewBlocker(reason: string): {why: string; kind: 'temporary' | 'hard'; nextStep: string} {
  if (reason === 'LocalOperatorRBACIncomplete' || reason === 'LocalOperatorRBACIncompleteAtAdmission') {
    return {
      why: 'The local operator denied a required node, eviction, PDB, NodeMaintenance status, or reservation permission check.',
      kind: 'hard',
      nextStep: 'Install the required operator RBAC profile on the cluster and wait for a fresh capability report.',
    }
  }
  if (reason === 'OperatorCapabilitiesStale' || reason.toLowerCase().includes('stale')) {
    return {
      why: 'Agent inventory or operator capability evidence is missing or expired.',
      kind: 'temporary',
      nextStep: 'Restore agent connectivity, wait for a fresh report, and re-run readiness assessment.',
    }
  }
  if (reason.toLowerCase().includes('control') || reason.toLowerCase().includes('protected')) {
    return {
      why: 'Node is protected by control-plane or policy exclusion rules.',
      kind: 'hard',
      nextStep: 'Select eligible worker nodes instead; protected nodes cannot be overridden from the dashboard.',
    }
  }
  return {
    why: `Blocked by control-plane preflight check (${reason}).`,
    kind: 'hard',
    nextStep: 'Resolve the reported condition on the cluster and re-run readiness assessment.',
  }
}

type ClusterPolicyProps = {
  cluster: Cluster
  catalog: PolicyCatalog | undefined
  action: string
  value: PolicyInput | undefined
  onChoose: (entry: PolicyCatalogEntry) => void
  onRefresh: () => void
}

function UpgradePlanDetails({entry}: {entry: PolicyCatalogEntry}) {
  const plan = entry.upgrade
  if (!plan) return null
  return (
    <details style={{marginTop: 6}}>
      <summary>Review package and reboot requirements</summary>
      <div style={{marginTop: 6, overflowWrap: 'anywhere'}}>
        <div>Packages</div>
        <ul style={{margin: '4px 0 8px', paddingLeft: 18}}>
          {plan.packages.map(pkg => <li key={pkg.name} className="monospace">{pkg.name}={pkg.version}</li>)}
        </ul>
        {plan.expectedKernelVersion && <div>Required running kernel after reboot: <span className="monospace">{plan.expectedKernelVersion}</span></div>}
        <div>Execution environment: <span className="monospace">{plan.executionEnvironment}</span></div>
        <div>Channel: {plan.channel}</div>
        <div>Timeouts: execution {durationLabel(plan.executionTimeout)}, reboot {durationLabel(plan.rebootTimeout)}, verification {durationLabel(plan.verificationTimeout)}</div>
      </div>
    </details>
  )
}

function ProviderUpgradePlanDetails({entry}: {entry: PolicyCatalogEntry}) {
  const plan = entry.providerUpgrade
  if (!plan) return null
  return (
    <details style={{marginTop: 6}}>
      <summary>Review GKE node-pool upgrade</summary>
      <div style={{marginTop: 6, overflowWrap: 'anywhere'}}>
        <div>Resource: <span className="monospace">{plan.resource}</span></div>
        <div>Kubernetes version: <span className="monospace">{plan.targetVersion}</span></div>
        <div>Strategy: SURGE · max surge {plan.maxSurge}/zone · max unavailable {plan.maxUnavailable}</div>
        <div>Observation timeout: {durationLabel(plan.timeout)}</div>
      </div>
    </details>
  )
}

function K3sUpgradePlanDetails({entry}: {entry: PolicyCatalogEntry}) {
  const plan = entry.k3sUpgrade
  if (!plan) return null
  return (
    <details style={{marginTop: 6}}>
      <summary>Review native K3s upgrade</summary>
      <div style={{marginTop: 6, overflowWrap: 'anywhere'}}>
        <div>Target: <span className="monospace">{plan.targetVersion}</span></div>
        <div>Upgrade image: <span className="monospace">{plan.upgradeImage}</span></div>
        <div>SUC controller: <span className="monospace">{plan.sucNamespace}/{plan.sucControllerName}</span></div>
        <div>Observation timeout: {durationLabel(plan.timeout)}</div>
      </div>
    </details>
  )
}

function ClusterPolicy({cluster, catalog, action, value, onChoose, onRefresh}: ClusterPolicyProps) {
  const available = policiesForAction(catalog, action)
  const chosen = available.find(item => item.policy.name === value?.name && item.policy.uid === value?.uid && item.policy.generation === Number(value?.generation))
  const actionAvail = explainMaintenanceActionAvailability(action, catalog, 'operator')

  return (
    <fieldset className="policy-fieldset">
      <legend>{cluster.name}</legend>
      {available.length > 0 ? (
        <>
          <select
            className="form-select"
            aria-label={`${cluster.name} maintenance policy`}
            required
            value={chosen?.policy.uid ?? ''}
            onChange={event => {
              const entry = available.find(item => item.policy.uid === event.target.value)
              if (entry) onChoose(entry)
            }}
          >
            <option value="">Select a discovered policy</option>
            {available.map(item => (
              <option key={item.policy.uid} value={item.policy.uid}>
                {item.policy.name}
                {item.upgrade ? ` · ${item.upgrade.osFamily} host plan` : ''}
                {item.providerUpgrade ? ' · GKE node-pool plan' : ''}
              </option>
            ))}
          </select>
          {chosen && (
            <div className="form-note" style={{marginTop: 6}}>
              Cluster-local policy ceiling.{chosen.allowedActions && <div>Allowed actions: {chosen.allowedActions.join(', ') || 'none'}</div>}
              {chosen.upgrade && (
                <>
                  <div>{chosen.upgrade.osFamily} / {chosen.upgrade.id} · reboot {chosen.upgrade.reboot}</div>
                  <UpgradePlanDetails entry={chosen} />
                </>
              )}
              {chosen.providerUpgrade && <ProviderUpgradePlanDetails entry={chosen} />}
              {chosen.k3sUpgrade && <K3sUpgradePlanDetails entry={chosen} />}
            </div>
          )}
          {!actionAvail.allowed && (
            <div style={{marginTop: 10}}>
              <BlockedNotice
                what={`Operation unavailable (${actionAvail.classification})`}
                why={actionAvail.why}
                evidence={`Missing prerequisite: ${actionAvail.missingPrerequisite}`}
                kind="hard"
                nextStep={`${actionAvail.nextStep}${actionAvail.adminApprovalRequired ? ' Administrator approval required.' : ''}`}
              />
            </div>
          )}
        </>
      ) : (
        <BlockedNotice
          what={`No eligible policy on ${cluster.name}`}
          why={catalog?.fresh ? `No discovered cluster policy allows ${action} on this cluster.` : actionAvail.why}
          evidence={`Missing prerequisite: ${actionAvail.missingPrerequisite}`}
          kind={catalog?.fresh ? 'hard' : 'temporary'}
          nextStep={`${actionAvail.nextStep}${actionAvail.adminApprovalRequired ? ' Administrator approval required.' : ''}`}
          action={
            <button className="button small" type="button" onClick={onRefresh}>
              Reload stored policy report
            </button>
          }
        />
      )}
    </fieldset>
  )
}

function ReadinessAssessmentPanel({preview, clusters, action}: {preview: CampaignPreview; clusters: Cluster[]; action: string}) {
  const blockers = preview.nodes.filter(node => node.blocking)
  return (
    <section className="card" style={{marginTop: 14}}>
      <div className="card-head">
        <div>
          <h3 className="card-title">Readiness assessment</h3>
          <div className="card-description">
            Backend target resolution and policy checks · observed {new Date(preview.observedAt).toLocaleString()}
          </div>
        </div>
        <Status
          value={preview.startAllowed ? 'Eligible' : 'Blocked'}
          label={`${preview.targets.length} eligible · ${preview.blockedCount} blocked`}
        />
      </div>
      <div className="card-body">
        {blockers.length > 0 && (
          <div style={{marginBottom: 14}}>
            {blockers.slice(0, 5).map((finding, idx) => {
              const info = classifyPreviewBlocker(finding.reason)
              const clusterName = finding.clusterName || clusters.find(c => c.id === finding.clusterId)?.name || 'Cluster'
              return (
                <BlockedNotice
                  key={`${finding.clusterId}/${finding.node?.uid ?? idx}`}
                  what={`${finding.node?.name ?? clusterName} blocked (${finding.reason})`}
                  why={info.why}
                  evidence={`Cluster ${clusterName} · stored inventory observed ${new Date(preview.observedAt).toLocaleString()}`}
                  kind={info.kind}
                  nextStep={info.nextStep}
                />
              )
            })}
          </div>
        )}

        <div className="table-wrap" style={{maxHeight: 340, overflow: 'auto'}}>
          <table>
            <thead>
              <tr>
                <th>Node</th>
                <th>Cluster</th>
                <th>Readiness</th>
                <th>Reason</th>
                <th>Executor</th>
              </tr>
            </thead>
            <tbody>
              {preview.nodes.map((finding, index) => (
                <tr key={`${finding.clusterId}/${finding.node?.uid ?? 'none'}/${index}`}>
                  <td className="primary-cell">{finding.node?.name ?? 'No node inventory'}</td>
                  <td>{finding.clusterName || clusters.find(cluster => cluster.id === finding.clusterId)?.name || 'Unavailable'}</td>
                  <td>
                    <Status
                      value={finding.blocking ? 'Blocked' : finding.selected ? 'Eligible' : 'Unknown'}
                      label={finding.blocking ? 'Blocked' : finding.selected ? 'Eligible' : 'Excluded'}
                    />
                  </td>
                  <td className="secondary-cell">{finding.reason}</td>
                  <td className="secondary-cell">
                    {finding.action === 'UpgradePackages' ? 'Host package update'
                      : finding.action === 'UpgradeNodePool' ? 'GKE node pool'
                        : finding.action === 'UpgradeK3s' ? 'Native K3s'
                          : finding.selected && action === 'UpgradeFleet' && !finding.blocking ? 'Unresolved' : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {preview.nodes.length === 0 && (
            <div className="empty">
              <strong>No targets resolved</strong>
              Adjust the selected clusters or worker nodes.
            </div>
          )}
        </div>

        <div className={`banner ${preview.startAllowed ? 'info' : 'error'}`} style={{marginTop: 12, marginBottom: 0}}>
          {preview.startAllowed
            ? 'Advisory preflight is clear. Each cluster-local operator will repeat live workload, PDB, storage, and node safety checks before execution.'
            : 'Readiness assessment found blockers. Resolve the findings above and re-run readiness assessment before submitting.'}
        </div>
      </div>
    </section>
  )
}

export function CampaignForm({
  clusters,
  sites,
  fleets,
  organizationID,
  initialTarget,
  initialClusterId,
  initialAction,
  directoryIncomplete = false,
}: {
  clusters: Cluster[]
  sites: Site[]
  fleets: Fleet[]
  organizationID: string
  initialTarget?: {clusterId: string; selector: string; nodeName: string; nodeUid: string}
  initialClusterId?: string
  initialAction?: string
  directoryIncomplete?: boolean
}) {
  const router = useRouter()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [step, setStep] = useState(1)
  const [selectionError, setSelectionError] = useState('')
  const [name, setName] = useState(initialTarget ? `Maintenance · ${initialTarget.nodeName}` : '')
  const [action, setAction] = useState(initialAction ?? (initialTarget ? 'DrainAndVerify' : 'ValidateOnly'))
  const [selected, setSelected] = useState<string[]>(
    initialTarget ? [initialTarget.clusterId] : initialClusterId && clusters.some(c => c.id === initialClusterId) ? [initialClusterId] : [],
  )
  const [policies, setPolicies] = useState<Record<string, PolicyInput>>({})
  const [approval, setApproval] = useState('AllStages')
  const [campaignLimitDraft, setCampaignLimitDraft] = useState<ConcurrencyLimitDraft>(() => draftFromLimits(DEFAULT_CAMPAIGN_LIMITS))
  const [canaryTopologyKey, setCanaryTopologyKey] = useState('')
  const [catalogs, setCatalogs] = useState<Record<string, PolicyCatalog>>({})
  const [catalogRefresh, setCatalogRefresh] = useState(0)
  const [inventory, setInventory] = useState<Record<string, InventoryNode[]>>({})
  const [inventoryCompleteness, setInventoryCompleteness] = useState<Record<string, PageCompleteness>>({})
  const [inventoryErrors, setInventoryErrors] = useState<Record<string, boolean>>({})
  const [inventoryReloading, setInventoryReloading] = useState(false)
  const [inventoryRefresh, setInventoryRefresh] = useState(0)
  const [selectedNodeKeys, setSelectedNodeKeys] = useState<string[]>(() => initialTarget ? [`${initialTarget.clusterId}/${initialTarget.nodeUid}`] : [])
  const [advancedSelector, setAdvancedSelector] = useState(false)
  const [manualSelector, setManualSelector] = useState('')
  const [preview, setPreview] = useState<CampaignPreview>()
  const [zone, setZone] = useState(Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC')
  const [start, setStart] = useState(() => localDateTime(30))
  const [end, setEnd] = useState(() => localDateTime(90))

  const selectedInventory = Object.values(inventory).flat().filter(item => selected.includes(item.clusterId) && selectedNodeKeys.includes(`${item.clusterId}/${item.node.uid}`))
  const selector = action === 'UpgradeK3s' ? '' : advancedSelector ? manualSelector : exactWorkerSelector(selectedInventory) ?? ''
  const inventoryLoading = selected.some(id => inventory[id] === undefined && !inventoryErrors[id])

  const toggle = (id: string) => {
    const remove = selected.includes(id)
    const next = remove ? selected.filter(x => x !== id) : [...selected, id]
    if (next.length > MAX_CAMPAIGN_CLUSTERS) {
      setSelectionError(`Maintenance runs support at most ${MAX_CAMPAIGN_CLUSTERS} clusters. Narrow the selection.`)
      return
    }
    setSelectionError('')
    setInventoryReloading(next.length > 0)
    setSelected(next)
    if (remove) setSelectedNodeKeys(keys => keys.filter(key => !key.startsWith(`${id}/`)))
  }

  const toggleGroup = (ids: string[]) => {
    const allSelected = ids.length > 0 && ids.every(id => selected.includes(id))
    const next = allSelected ? selected.filter(id => !ids.includes(id)) : [...new Set([...selected, ...ids])]
    if (next.length > MAX_CAMPAIGN_CLUSTERS) {
      setSelectionError(`This group would exceed the ${MAX_CAMPAIGN_CLUSTERS}-cluster limit.`)
      return
    }
    setSelectionError('')
    setInventoryReloading(next.length > 0)
    setSelected(next)
    if (allSelected) setSelectedNodeKeys(keys => keys.filter(key => !ids.some(id => key.startsWith(`${id}/`))))
  }

  const toggleNode = (item: InventoryNode) => {
    if (!isSelectableWorker(item)) return
    const key = `${item.clusterId}/${item.node.uid}`
    setSelectedNodeKeys(current => current.includes(key) ? current.filter(value => value !== key) : [...current, key])
  }

  const eligibleWorkers = Object.values(inventory).flat().filter(item => selected.includes(item.clusterId) && isSelectableWorker(item))
  const plannerCompleteness = assessPlannerClusterInventory(selected, inventoryCompleteness, inventoryErrors)
  const erroredClusterNames = plannerCompleteness.erroredClusterIds
    .map(id => clusters.find(cluster => cluster.id === id)?.name ?? id)
  const incompleteOnlyClusterNames = plannerCompleteness.incompleteOnlyClusterIds
    .map(id => clusters.find(cluster => cluster.id === id)?.name ?? id)
  const allEligibleSelected = eligibleWorkers.length > 0 && eligibleWorkers.every(item => selectedNodeKeys.includes(`${item.clusterId}/${item.node.uid}`))
  const toggleAllEligible = () => {
    if (!allEligibleSelected && !plannerCompleteness.canSelectAllEligible) return
    setSelectedNodeKeys(current => allEligibleSelected
      ? current.filter(key => !eligibleWorkers.some(item => key === `${item.clusterId}/${item.node.uid}`))
      : [...new Set([...current, ...eligibleWorkers.map(item => `${item.clusterId}/${item.node.uid}`)])])
  }

  useEffect(() => {
    let active = true
    Promise.all(selected.map(async id => {
      try {
        const response = await fetch(`/api/kordex/clusters/${id}/maintenance-policies`, {cache: 'no-store'})
        if (!response.ok) throw new Error('catalog_unavailable')
        return [id, await response.json() as PolicyCatalog] as const
      } catch {
        return [id, {observedAt: null, fresh: false, items: []}] as const
      }
    })).then(entries => {
      if (active) setCatalogs(Object.fromEntries(entries))
    })
    return () => { active = false }
  }, [selected, catalogRefresh])

  useEffect(() => {
    let active = true
    if (!selected.length) return () => { active = false }
    Promise.all(selected.map(async id => {
      try {
        const response = await fetch(`/api/kordex/nodes?clusterId=${encodeURIComponent(id)}&limit=${CLUSTER_NODES_LIMIT}&offset=0`, {cache: 'no-store'})
        if (!response.ok) throw new Error('inventory_unavailable')
        const raw = await response.json() as unknown
        const completeness = assessPageCompleteness<InventoryNode>(raw, CLUSTER_NODES_LIMIT)
        if (completeness.malformed || completeness.contradictory) {
          return {id, completeness, failed: true} as const
        }
        const items = (raw as Page<InventoryNode>).items
        return {id, items, completeness, failed: false} as const
      } catch {
        return {id, completeness: undefined, failed: true} as const
      }
    })).then(entries => {
      if (!active) return
      const successful = entries.filter((entry): entry is Extract<typeof entry, {failed: false}> => !entry.failed)
      const failed = entries.filter((entry): entry is Extract<typeof entry, {failed: true}> => entry.failed)
      setInventory(current => {
        const next = {...current, ...Object.fromEntries(successful.map(entry => [entry.id, entry.items]))}
        for (const entry of failed) if (next[entry.id]) next[entry.id] = next[entry.id].map(item => ({...item, fresh: false}))
        return next
      })
      setInventoryCompleteness(current => {
        const next = {...current, ...Object.fromEntries(successful.map(entry => [entry.id, entry.completeness]))}
        for (const entry of failed) {
          if (entry.completeness) next[entry.id] = entry.completeness
          else delete next[entry.id]
        }
        return next
      })
      setInventoryErrors(Object.fromEntries(failed.map(entry => [entry.id, true])))
      setInventoryReloading(false)
    })
    return () => { active = false }
  }, [selected, inventoryRefresh])

  const chooseCatalogPolicy = (clusterID: string, entry: PolicyCatalogEntry) =>
    setPolicies(current => ({...current, [clusterID]: {name: entry.policy.name, uid: entry.policy.uid, generation: String(entry.policy.generation)}}))

  const chosenPolicy = (clusterID: string, catalog: PolicyCatalog | undefined) => {
    const available = policiesForAction(catalog, action)
    const chosen = available.find(item => item.policy.uid === policies[clusterID]?.uid && item.policy.generation === Number(policies[clusterID]?.generation)) ?? (available.length === 1 ? available[0] : undefined)
    return chosen ? {name: chosen.policy.name, uid: chosen.policy.uid, generation: String(chosen.policy.generation)} : undefined
  }

  const campaignLimits = validateConcurrencyLimitDraft(campaignLimitDraft)
  const editCampaignLimit = (key: keyof ConcurrencyLimits, value: string) => setCampaignLimitDraft(current => ({...current, [key]: value}))

  const buildCampaignSpec = (startInstant: string, endInstant: string, catalogSet: Record<string, PolicyCatalog> = catalogs) => {
    if (!selected.length) throw new Error('Select at least one cluster.')
    if (!campaignLimits.limits) throw new Error(`Invalid concurrency limit: ${campaignLimits.error ?? 'check each value.'}`)
    if (action === 'UpgradeNodePool' && canaryTopologyKey) throw new Error('GKE node-pool operations do not support node topology canaries.')
    if (action === 'UpgradeK3s' && canaryTopologyKey) throw new Error('K3s upgrades use server-first sequencing and do not support topology canaries.')
    if (action !== 'UpgradeK3s' && !advancedSelector && selectedInventory.length === 0) throw new Error('Select at least one eligible worker node.')
    if (action !== 'UpgradeK3s' && !selector.trim()) throw new Error('Select eligible workers or enter an advanced label selector.')

    const resolved = selected.map(id => {
      const catalog = catalogSet[id]
      if (!catalog?.fresh) throw new Error(`${clusters.find(cluster => cluster.id === id)?.name ?? 'A selected cluster'} has a stale or unavailable policy catalog. Refresh agent reports and retry.`)
      const eligible = policiesForAction(catalog, action)
      const selectedPolicy = chosenPolicy(id, catalog)
      const policy = eligible.find(item => item.policy.uid === selectedPolicy?.uid && item.policy.generation === Number(selectedPolicy?.generation))
      if (!policy) throw new Error(`${clusters.find(cluster => cluster.id === id)?.name ?? 'A selected cluster'} has no selected policy for ${action}.`)
      if (action === 'UpgradePackages' && !hostUpgrade(policy)) throw new Error('A compatible signed host upgrade plan is not available for this cluster.')
      if (action === 'UpgradeNodePool' && (!policy.providerPlanDigest || policy.providerPlanInvalid)) throw new Error('A compatible signed provider upgrade plan is not available for this cluster.')
      if (action === 'UpgradeK3s' && !k3sExecutor(policy, catalog)) throw new Error('A fresh, enabled, signed K3s execution plan is not available for this cluster.')
      if (action === 'UpgradeFleet' && !fleetExecutor(policy, catalog)) throw new Error('No enabled executor with a signed plan is available for this cluster.')
      return {clusterId: id, entry: policy}
    })

    const bindings = selected.map(clusterId => {
      const entry = resolved.find(item => item.clusterId === clusterId)?.entry
      if (!entry) throw new Error('A selected policy changed while preparing this plan. Refresh the policy catalog.')
      const policy = {name: entry.policy.name, uid: entry.policy.uid, generation: entry.policy.generation}
      if (action === 'UpgradeFleet') return {clusterId, policy}
      if (action !== 'UpgradePackages' && action !== 'UpgradeNodePool' && action !== 'UpgradeK3s') return {clusterId, policy}
      const planDigest = action === 'UpgradeNodePool' ? entry?.providerPlanDigest : action === 'UpgradeK3s' ? entry?.k3sUpgradePlanDigest : entry?.upgradePlanDigest
      if (!planDigest) throw new Error('Fresh upgrade plan digest is missing; refresh the cluster policy catalog.')
      return {clusterId, policy, planDigest}
    })

    return {
      name,
      action,
      selection: {
        clusterIds: selected,
        fleetIds: [],
        siteIds: [],
        nodeSelector: action === 'UpgradeK3s' ? '' : selector,
        canaries: [],
        ...(canaryTopologyKey ? {canaryTopologyKey} : {}),
      },
      policies: bindings,
      windows: [{start: startInstant, end: endInstant, timeZone: zone}],
      limits: campaignLimits.limits,
      approvalMode: approval,
    }
  }

  async function review() {
    setBusy(true)
    setError('')
    try {
      const startInstant = zonedInstant(start, zone)
      const endInstant = zonedInstant(end, zone)
      if (new Date(endInstant) <= new Date(startInstant)) throw new Error('The maintenance window end must be after its start.')
      const response = await fetch('/api/kordex/campaigns/preview', {
        method: 'POST',
        headers: {'content-type': 'application/json', 'x-kordex-expected-organization': organizationID},
        body: JSON.stringify(buildCampaignSpec(startInstant, endInstant)),
      })
      const data = await response.json()
      if (!response.ok) {
        throw new Error(
          data.error === 'stale_report'
            ? 'Readiness assessment is blocked because inventory or a policy catalog is stale. Refresh agent reports and retry.'
            : data.error === 'invalid_campaign'
              ? 'Validation failed. Check cluster policies, target selection, and maintenance window.'
              : data.error ?? 'preview_failed',
        )
      }
      const result = data as CampaignPreview
      setPreview(result)
      setStep(3)
      if (action !== 'UpgradeK3s' && !advancedSelector && !previewMatchesSelectedNodes(result.nodes.filter(finding => finding.selected && finding.node).map(finding => ({clusterId: finding.clusterId, node: finding.node!})), selectedInventory)) {
        throw new Error('The backend resolved a different node set than the workers selected. Refresh inventory and review the resolved targets.')
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not run readiness assessment')
    } finally {
      setBusy(false)
    }
  }

  async function create(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      const startInstant = zonedInstant(start, zone)
      const endInstant = zonedInstant(end, zone)
      if (new Date(endInstant) <= new Date(startInstant)) throw new Error('The maintenance window end must be after its start.')
      const refreshed = await Promise.all(selected.map(async id => {
        const response = await fetch(`/api/kordex/clusters/${id}/maintenance-policies`, {cache: 'no-store'})
        if (!response.ok) throw new Error('Could not revalidate the cluster policy catalog. Refresh the agent report and retry.')
        return [id, await response.json() as PolicyCatalog] as const
      }))
      const currentCatalogs = Object.fromEntries(refreshed)
      for (const id of selected) {
        const current = currentCatalogs[id]
        const old = catalogs[id]
        if (!current?.fresh || !old?.fresh) throw new Error('A policy catalog became stale. Refresh it and rerun readiness assessment.')
        const oldChoice = chosenPolicy(id, old)
        const newChoice = chosenPolicy(id, current)
        const oldEntry = policiesForAction(old, action).find(item => item.policy.uid === oldChoice?.uid && item.policy.generation === Number(oldChoice?.generation))
        const newEntry = policiesForAction(current, action).find(item => item.policy.uid === newChoice?.uid && item.policy.generation === Number(newChoice?.generation))
        if (!oldEntry || !newEntry || oldEntry.policy.uid !== newEntry.policy.uid || oldEntry.policy.generation !== newEntry.policy.generation || oldEntry.upgradePlanDigest !== newEntry.upgradePlanDigest || oldEntry.providerPlanDigest !== newEntry.providerPlanDigest || oldEntry.k3sUpgradePlanDigest !== newEntry.k3sUpgradePlanDigest) {
          throw new Error('The discovered policy or signed execution plan changed after assessment. Refresh and rerun.')
        }
      }
      const spec = buildCampaignSpec(startInstant, endInstant, currentCatalogs)
      const preflightResponse = await fetch('/api/kordex/campaigns/preview', {
        method: 'POST',
        headers: {'content-type': 'application/json', 'x-kordex-expected-organization': organizationID},
        body: JSON.stringify(spec),
      })
      const currentPreview = await preflightResponse.json() as CampaignPreview
      if (!preflightResponse.ok) throw new Error('Readiness assessment could not be refreshed. No maintenance run was created.')
      setPreview(currentPreview)
      if (action !== 'UpgradeK3s' && !advancedSelector && !previewMatchesSelectedNodes(currentPreview.nodes.filter(finding => finding.selected && finding.node).map(finding => ({clusterId: finding.clusterId, node: finding.node!})), selectedInventory)) {
        throw new Error('The current inventory resolves to a different worker set. Return to target selection and refresh inventory.')
      }
      if (!currentPreview.startAllowed) throw new Error('Current readiness assessment reports blockers. Resolve them before submitting.')
      const response = await fetch('/api/kordex/campaigns', {
        method: 'POST',
        headers: {'content-type': 'application/json', 'x-kordex-expected-organization': organizationID},
        body: JSON.stringify({id: newID(), spec}),
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.error === 'invalid_campaign' ? 'Validation failed. Check policy references, selector, and window.' : data.error ?? 'request_failed')
      router.push(`/campaigns/${data.id}`)
      router.refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not submit maintenance run')
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={create}>
      <div className="grid-two">
        <section className="card">
          <div className="card-head">
            <div>
              <h2 className="card-title">Maintenance task flow</h2>
              <div className="card-description">Select operation and targets, run readiness assessment, then submit for authorization.</div>
            </div>
            <span className="status cyan">Step {step} of 4</span>
          </div>

          <div className="campaign-wizard-steps" aria-label="Maintenance flow progress">
            {['Operation', 'Select target', 'Readiness', 'Authorize'].map((label, index) => (
              <div
                key={label}
                className={`campaign-wizard-step ${step === index + 1 ? 'active' : step > index + 1 ? 'complete' : ''}`}
                aria-current={step === index + 1 ? 'step' : undefined}
              >
                <span>{step > index + 1 ? '✓' : index + 1}</span>
                <span>{label}</span>
              </div>
            ))}
          </div>

          <div className="card-body">
            {initialTarget && (
              <div className="banner info" role="status" style={{marginBottom: 14}}>
                Prefilled from node <strong>{initialTarget.nodeName}</strong>. Inventory and readiness will revalidate before submission.
              </div>
            )}

            <fieldset className="campaign-wizard-content wizard-fieldset" hidden={step !== 1} disabled={step !== 1}>
              <div className="form-field">
                <label className="form-label" htmlFor="campaign-name">Maintenance title</label>
                <input
                  id="campaign-name"
                  className="text-input"
                  required
                  maxLength={128}
                  value={name}
                  onChange={e => setName(e.target.value)}
                  placeholder="Example: Weekly worker node drain"
                />
              </div>

              <div className="form-field">
                <div className="form-label">
                  Operation{' '}
                  <HelpTip label="Maintenance operation help">
                    Choose the operational outcome. Availability is verified against each cluster&apos;s fresh capabilities and signed local policies in the next step.
                  </HelpTip>
                </div>
                <div className="campaign-action-grid" role="radiogroup" aria-label="Maintenance operation">
                  {[
                    {value: 'ValidateOnly', title: 'Assess maintenance safety', description: 'Verify policies and node eligibility without changing infrastructure.'},
                    {value: 'DrainAndVerify', title: 'Drain & verify node', description: 'Evict eligible workloads and verify node recovery. No OS upgrade.'},
                    {value: 'UpgradePackages', title: 'Update OS packages', description: 'Apply a discovered signed host plan using the local executor.'},
                    {value: 'UpgradeNodePool', title: 'Update Kubernetes · GKE', description: 'Apply a discovered GKE node-pool plan via the local adapter.'},
                    {value: 'UpgradeK3s', title: 'Update Kubernetes · K3s', description: 'Server-first native K3s cluster upgrade with live admission.'},
                    {value: 'UpgradeFleet', title: 'Update supported infrastructure', description: 'Resolve the signed plan and executor separately per cluster.'},
                  ].map(option => (
                    <label key={option.value} className="campaign-action-card">
                      <input
                        type="radio"
                        name="campaign-action"
                        value={option.value}
                        checked={action === option.value}
                        onChange={() => {
                          setAction(option.value)
                          setPreview(undefined)
                          if (option.value === 'UpgradeNodePool' || option.value === 'UpgradeK3s') setCanaryTopologyKey('')
                          if (option.value === 'UpgradeK3s') {
                            setAdvancedSelector(false)
                            setManualSelector('')
                          }
                          if (option.value !== 'ValidateOnly' && approval === 'None') setApproval('AllStages')
                        }}
                      />
                      <span>
                        <strong>{option.title}</strong>
                        <small>{option.description}</small>
                      </span>
                    </label>
                  ))}
                </div>
              </div>

              <div className="wizard-actions">
                <span />
                <button className="button primary" type="button" disabled={!name.trim()} onClick={() => setStep(2)}>
                  Select targets <ArrowRight size={14} />
                </button>
              </div>
            </fieldset>

            <fieldset className="campaign-wizard-content wizard-fieldset" hidden={step !== 2} disabled={step !== 2}>
              <div className="form-field">
                <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8}}>
                  <div>
                    <div className="form-label" style={{marginBottom: 2}}>Target clusters</div>
                    <div className="secondary-cell">Choose clusters to inspect eligible worker nodes and local policies.</div>
                  </div>
                  <button
                    className="button small"
                    type="button"
                    disabled={inventoryLoading || inventoryReloading || selected.length === 0}
                    onClick={() => {
                      setInventoryReloading(true)
                      setInventoryRefresh(value => value + 1)
                    }}
                  >
                    {inventoryReloading || inventoryLoading ? 'Reloading…' : 'Reload stored inventory'}
                  </button>
                </div>

                <div className="picker-list">
                  {clusters.map(cluster => (
                    <label key={cluster.id} className="picker-row">
                      <input type="checkbox" checked={selected.includes(cluster.id)} onChange={() => toggle(cluster.id)} />
                      <span>
                        <strong className="primary-cell">{cluster.name}</strong>
                        <span className="secondary-cell" style={{display: 'block'}}>
                          {cluster.provider} · k8s {cluster.kubernetesVersion || 'unknown'}
                        </span>
                      </span>
                      <Status value={cluster.connected ? 'Connected' : 'Stale'} />
                    </label>
                  ))}
                </div>

                {plannerCompleteness.hasInventoryErrors && (
                  <div className="banner warning" role="status">
                    <strong>Inventory load failed or malformed ({erroredClusterNames.join(', ')}):</strong>{' '}
                    Stored node inventory could not be verified for these cluster{erroredClusterNames.length === 1 ? '' : 's'}. Stale or unverified rows cannot be selected and bulk selection is blocked.
                  </div>
                )}

                {selected.length > 0 && !inventoryLoading && plannerCompleteness.hasIncompleteOnlyInventory && (
                  <div className="banner warning" role="status">
                    <strong>Incomplete node inventory ({incompleteOnlyClusterNames.join(', ')}):</strong>{' '}
                    {plannerCompleteness.selectAllBlockedReason}
                  </div>
                )}

                <div className="form-label">
                  {action === 'UpgradeK3s'
                    ? 'Cluster nodes (whole-cluster snapshot)'
                    : plannerCompleteness.hasIncompleteInventory
                      ? `Loaded worker nodes (${selectedInventory.length} selected · partial inventory)`
                      : `Target worker nodes (${selectedInventory.length} selected)`}
                </div>
                {inventoryLoading && <div className="form-note" role="status">Loading stored node inventory…</div>}
                {selected.length > 0 && !inventoryLoading && (
                  <>
                    <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6}}>
                      <span className="form-note">
                        {action === 'UpgradeK3s'
                          ? 'K3s sequences server nodes before workers.'
                          : plannerCompleteness.hasIncompleteInventory
                            ? 'Only loaded fresh, Ready, schedulable workers are shown; bulk select-all is blocked while inventory may be incomplete.'
                            : 'Only fresh, Ready, schedulable worker nodes can be selected.'}
                      </span>
                      <button
                        className="button small"
                        type="button"
                        disabled={action === 'UpgradeK3s' || !eligibleWorkers.length || (!allEligibleSelected && !plannerCompleteness.canSelectAllEligible)}
                        title={plannerCompleteness.selectAllBlockedReason ?? undefined}
                        onClick={toggleAllEligible}
                      >
                        {allEligibleSelected
                          ? (plannerCompleteness.hasIncompleteInventory ? 'Clear loaded selection' : 'Clear eligible')
                          : plannerCompleteness.hasIncompleteInventory
                            ? 'Select all blocked (partial inventory)'
                            : 'Select all eligible'}
                      </button>
                    </div>
                    <div className="table-wrap" style={{maxHeight: 280, overflow: 'auto', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)'}}>
                      <table>
                        <thead>
                          <tr>
                            <th>{action === 'UpgradeK3s' ? 'Scope' : 'Select'}</th>
                            <th>Node</th>
                            <th>Role</th>
                            <th>Readiness</th>
                            <th>Eligibility</th>
                          </tr>
                        </thead>
                        <tbody>
                          {Object.values(inventory).flat().filter(item => selected.includes(item.clusterId)).map(item => {
                            const eligible = isSelectableWorker(item)
                            const checked = selectedNodeKeys.includes(`${item.clusterId}/${item.node.uid}`)
                            const reason = !item.present ? 'Absent' : !item.fresh ? 'Stale inventory' : !item.node.ready ? 'Not Ready' : item.node.unschedulable ? 'Cordoned' : item.node.controlPlane ? 'Protected control-plane' : !item.node.labels?.['kubernetes.io/hostname'] ? 'Missing hostname label' : 'Eligible'
                            return (
                              <tr key={`${item.clusterId}/${item.node.uid}`}>
                                <td>
                                  {action === 'UpgradeK3s' ? 'Cluster' : (
                                    <input
                                      type="checkbox"
                                      aria-label={`Select ${item.node.name}`}
                                      disabled={!eligible}
                                      checked={checked}
                                      onChange={() => toggleNode(item)}
                                    />
                                  )}
                                </td>
                                <td className="primary-cell">
                                  {item.node.name}
                                  <div className="secondary-cell">{clusters.find(cluster => cluster.id === item.clusterId)?.name ?? item.clusterName}</div>
                                </td>
                                <td className="monospace">{item.node.controlPlane ? 'control-plane' : item.node.lifecycle?.kubernetes.role || 'worker'}</td>
                                <td className="secondary-cell">{item.node.ready ? 'Ready' : 'NotReady'} · {item.node.unschedulable ? 'Cordoned' : 'Schedulable'}</td>
                                <td><Status value={eligible ? 'Eligible' : 'Blocked'} label={reason} /></td>
                              </tr>
                            )
                          })}
                        </tbody>
                      </table>
                      {eligibleWorkers.length === 0 && (
                        <div className="empty">
                          <strong>No eligible worker nodes</strong>
                          Resolve reported readiness or scheduling blockers before proceeding.
                        </div>
                      )}
                    </div>
                  </>
                )}
                {selected.length === 0 && <div className="empty">Select a cluster above to load its reported nodes.</div>}
                {selectionError && <div className="banner error" role="alert">{selectionError}</div>}
              </div>

              {selected.length > 0 && (
                <div className="form-field">
                  <div className="form-label">Cluster-local policy binding</div>
                  {clusters.filter(cluster => selected.includes(cluster.id)).map(cluster => (
                    <ClusterPolicy
                      key={cluster.id}
                      cluster={cluster}
                      catalog={catalogs[cluster.id]}
                      action={action}
                      value={chosenPolicy(cluster.id, catalogs[cluster.id])}
                      onChoose={entry => chooseCatalogPolicy(cluster.id, entry)}
                      onRefresh={() => setCatalogRefresh(value => value + 1)}
                    />
                  ))}
                </div>
              )}

              <div className="form-field">
                <div className="form-label">Maintenance window</div>
                <div className="form-grid">
                  <label className="form-field">
                    <span className="secondary-cell">Starts</span>
                    <input aria-label="Window starts" className="text-input" type="datetime-local" required value={start} onChange={e => setStart(e.target.value)} />
                  </label>
                  <label className="form-field">
                    <span className="secondary-cell">Ends</span>
                    <input aria-label="Window ends" className="text-input" type="datetime-local" required value={end} onChange={e => setEnd(e.target.value)} />
                  </label>
                </div>
                <label className="form-field">
                  <span className="secondary-cell">IANA time zone</span>
                  <input aria-label="IANA time zone" className="text-input" required value={zone} onChange={e => setZone(e.target.value)} placeholder="America/New_York" />
                </label>
              </div>

              <div className="form-field">
                <div className="form-label">Authorization gate</div>
                <select id="campaign-approval" className="form-select" value={approval} onChange={e => setApproval(e.target.value)}>
                  <option value="AllStages">Independent approval at every rollout stage</option>
                  <option value="BeforeStart">Independent approval before execution</option>
                  {action === 'ValidateOnly' && <option value="None">No approval (readiness check only)</option>}
                </select>
                <div className="form-note">Organization and cluster-local policy rules remain authoritative and cannot be weakened here.</div>
              </div>

              <details className="disclosure">
                <summary>
                  <span>Advanced · Campaign controls (label selector, site/fleet scope, concurrency, canary)</span>
                  <span className="secondary-cell">Optional</span>
                </summary>
                <div className="disclosure-body stack">
                  {action !== 'UpgradeK3s' && (
                    <div className="form-field">
                      <label className="form-label" htmlFor="node-selector">Manual Kubernetes label selector</label>
                      <input
                        id="node-selector"
                        className="text-input monospace"
                        value={manualSelector}
                        onChange={event => {
                          setAdvancedSelector(Boolean(event.target.value.trim()))
                          setManualSelector(event.target.value)
                        }}
                        placeholder="environment=production, maintenance=approved"
                      />
                    </div>
                  )}

                  <div>
                    <div className="form-label">Bulk select clusters by site or fleet</div>
                    {directoryIncomplete && (
                      <div className="banner warning" role="status" style={{marginBottom: 8}}>
                        Bulk site and fleet cluster selection is disabled because the loaded cluster list may be incomplete (500-cluster limit reached). Select individual clusters explicitly above.
                      </div>
                    )}
                    <div className="grid-equal">
                      <div className="picker-list">
                        {sites.map(site => {
                          const ids = clusters.filter(cluster => cluster.siteId === site.id).map(cluster => cluster.id)
                          const count = ids.filter(id => selected.includes(id)).length
                          return (
                            <label key={site.id} className="picker-row">
                              <input type="checkbox" disabled={!ids.length || directoryIncomplete} checked={ids.length > 0 && count === ids.length} onChange={() => toggleGroup(ids)} />
                              <span>{site.name}<span className="secondary-cell" style={{display: 'block'}}>{site.region || 'Site'}</span></span>
                              <span className="secondary-cell monospace">{count}/{ids.length}</span>
                            </label>
                          )
                        })}
                        {sites.length === 0 && <div className="card-body secondary-cell">No sites registered.</div>}
                      </div>
                      <div className="picker-list">
                        {fleets.map(fleet => {
                          const ids = clusters.filter(cluster => cluster.fleetId === fleet.id).map(cluster => cluster.id)
                          const count = ids.filter(id => selected.includes(id)).length
                          return (
                            <label key={fleet.id} className="picker-row">
                              <input type="checkbox" disabled={!ids.length || directoryIncomplete} checked={ids.length > 0 && count === ids.length} onChange={() => toggleGroup(ids)} />
                              <span>{fleet.name}</span>
                              <span className="secondary-cell monospace">{count}/{ids.length}</span>
                            </label>
                          )
                        })}
                        {fleets.length === 0 && <div className="card-body secondary-cell">No fleets registered.</div>}
                      </div>
                    </div>
                  </div>

                  <div>
                    <div className="form-label">Concurrency ceilings (narrowing only)</div>
                    <div className="form-grid">
                      {concurrencyLimitFields.map(field => (
                        <div className="form-field" key={field.key}>
                          <label className="form-label" htmlFor={`campaign-limit-${field.key}`}>{field.label}</label>
                          <input
                            id={`campaign-limit-${field.key}`}
                            aria-label={`Campaign ${field.label.toLowerCase()} limit`}
                            className="text-input monospace"
                            type="number"
                            inputMode="numeric"
                            min={1}
                            max={field.fixed ? 1 : 1000}
                            step={1}
                            required
                            disabled={field.fixed}
                            value={campaignLimitDraft[field.key]}
                            onChange={event => editCampaignLimit(field.key, event.target.value)}
                          />
                        </div>
                      ))}
                    </div>
                    {!campaignLimits.limits && <div className="banner error" role="alert">{campaignLimits.error}</div>}
                  </div>

                  <div className="form-field">
                    <label className="form-label" htmlFor="canary-topology">Canary topology label (optional)</label>
                    <input
                      id="canary-topology"
                      className="text-input monospace"
                      value={canaryTopologyKey}
                      disabled={action === 'UpgradeNodePool' || action === 'UpgradeK3s'}
                      onChange={e => setCanaryTopologyKey(e.target.value)}
                      placeholder="topology.kubernetes.io/zone"
                    />
                  </div>
                </div>
              </details>

              {error && <div className="banner error" role="alert">{error}</div>}
              <div className="wizard-actions">
                <button className="button" type="button" onClick={() => setStep(1)}>
                  <ArrowLeft size={13} />
                  Back
                </button>
                <button
                  className="button primary"
                  type="button"
                  disabled={busy || !name.trim() || !selected.length || (action !== 'UpgradeK3s' && !selector.trim()) || !start || !end}
                  onClick={review}
                >
                  {busy && <LoaderCircle size={13} className="search-spinner" />}
                  Run readiness assessment
                  <ArrowRight size={13} />
                </button>
              </div>
            </fieldset>

            {step === 3 && (
              <div className="campaign-wizard-content">
                {preview ? (
                  <ReadinessAssessmentPanel preview={preview} clusters={clusters} action={action} />
                ) : (
                  <div className="empty">
                    <strong>Readiness assessment unavailable</strong>
                    Check cluster connectivity and re-run the assessment.
                  </div>
                )}
                {error && <div className="banner error" role="alert" style={{marginTop: 12}}>{error}</div>}
                <div className="wizard-actions">
                  <button className="button" type="button" onClick={() => setStep(2)}>
                    <ArrowLeft size={13} />
                    Edit targets
                  </button>
                  <button className="button primary" type="button" disabled={busy || !preview?.startAllowed} onClick={() => setStep(4)}>
                    Continue to authorization <ArrowRight size={13} />
                  </button>
                </div>
              </div>
            )}

            {step === 4 && (
              <div className="campaign-wizard-content">
                <div className="detail-stats" style={{marginBottom: 16}}>
                  <div><div className="detail-stat-label">Title</div><div className="detail-stat-value">{name}</div></div>
                  <div><div className="detail-stat-label">Operation</div><div className="detail-stat-value">{action}</div></div>
                  <div><div className="detail-stat-label">Clusters</div><div className="detail-stat-value monospace">{selected.length}</div></div>
                  <div><div className="detail-stat-label">Authorization</div><div className="detail-stat-value">{approval}</div></div>
                </div>

                <div className="banner info">
                  <ShieldCheck size={15} />
                  <span>Submitting creates a draft bound to the current policy and target snapshot. Execution does not begin until started and independently approved.</span>
                </div>

                {preview && <ReadinessAssessmentPanel preview={preview} clusters={clusters} action={action} />}
                {error && <div className="banner error" role="alert" style={{marginTop: 12}}>{error}</div>}
                <div className="wizard-actions">
                  <button className="button" type="button" onClick={() => setStep(3)}>
                    <ArrowLeft size={13} />
                    Back to readiness
                  </button>
                  <button className="button primary" type="submit" disabled={busy || !preview?.startAllowed}>
                    {busy ? <LoaderCircle size={14} className="search-spinner" /> : <Wrench size={14} />}
                    Create maintenance draft
                  </button>
                </div>
              </div>
            )}
          </div>
        </section>

        <aside className="card">
          <div className="card-head">
            <h2 className="card-title">Safety guarantees</h2>
          </div>
          <div className="card-body">
            {[
              ['Immutable target snapshot', 'Only fresh, Ready worker nodes are included when the run starts.'],
              ['Independent authorization', 'Approvers cannot approve maintenance they created, edited, or started.'],
              ['Fail-closed local execution', 'Cluster-local operators re-verify PDBs, storage, and node health before draining.'],
              ['Durable checkpoints', 'Disconnected agents never release capacity reservations until recovery is verified.'],
            ].map(([title, description]) => (
              <div className="event" key={title}>
                <span className="event-marker" />
                <div>
                  <div className="event-title">{title}</div>
                  <div className="event-meta">{description}</div>
                </div>
              </div>
            ))}
          </div>
        </aside>
      </div>
    </form>
  )
}
