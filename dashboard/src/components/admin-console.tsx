'use client'
import Link from 'next/link'
import {useRouter} from 'next/navigation'
import {useState, type ChangeEvent, type FormEvent} from 'react'
import {
  Activity,
  CalendarClock,
  Check,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  UserCheck,
} from 'lucide-react'
import {AuditExport} from './audit-export'
import {ConcurrencyPolicyForm} from './concurrency-policy-form'
import {GovernanceApprovalsPanel} from './governance-approvals-panel'
import {Status} from './status'
import type {ConcurrencyLimits} from '../lib/concurrency-policy'
import {date,shortID} from '../lib/format'
import {parseRecoveryKeyRotationRequest} from '../lib/recovery-key-rotation'
import {
  classifyClusterLifecycle,
  classifyConnectionHealth,
  effectivePermissionsForRole,
  explainClusterActionAvailability,
  formatLabelSelector,
  type NodePolicyEvaluation,
} from '../lib/safety-visibility'
import type {
  Audit,
  Campaign,
  Cluster,
  EnrollmentToken,
  Fleet,
  Membership,
  PolicyCatalog,
  Role,
  Site,
} from '../lib/types'

type AdminTab = 'clusters' | 'concurrency' | 'policies' | 'permissions' | 'audit'

export type AdminConsoleProps = {
  organizationID: string
  organizationName: string
  role: Role
  subject: string
  initialSites: Site[]
  initialFleets: Fleet[]
  initialClusters: Cluster[]
  initialCampaigns: Campaign[]
  initialConcurrency: {limits: ConcurrencyLimits; revision: number}
  initialCatalogs: Record<string, PolicyCatalog>
  initialExclusions: NodePolicyEvaluation[]
  initialMemberships: Membership[]
  initialAudit: Audit[]
  renderedAt: string
  initialTab?: AdminTab
  partialInventoryNotices?: string[]
  unavailableNotices?: string[]
  failedCatalogClusterIds?: string[]
  clustersUnavailable?: boolean
  membershipsUnavailable?: boolean
  concurrencyUnavailable?: boolean
  policyExclusionsIncomplete?: boolean
  authoritativeTotals?: {clusters: number; nodes: number; sites: number; fleets: number}
}

const providerOptions = ['self-managed', 'gke', 'eks', 'aks'] as const
const roleOptions: Role[] = ['viewer', 'operator', 'approver', 'administrator']

async function apiErrorText(response: Response, fallback: string): Promise<string> {
  const payload = await response.json().catch(() => null) as {error?: string} | null
  if (payload?.error) return `${fallback} (${payload.error})`
  return `${fallback} (HTTP ${response.status})`
}

export function AdminConsole({
  organizationID,
  organizationName,
  role,
  subject,
  initialSites,
  initialFleets,
  initialClusters,
  initialCampaigns,
  initialConcurrency,
  initialCatalogs,
  initialExclusions,
  initialMemberships,
  initialAudit,
  renderedAt,
  initialTab = 'clusters',
  partialInventoryNotices = [],
  unavailableNotices = [],
  failedCatalogClusterIds = [],
  clustersUnavailable = false,
  membershipsUnavailable = false,
  concurrencyUnavailable = false,
  policyExclusionsIncomplete = false,
  authoritativeTotals,
}: AdminConsoleProps) {
  const router = useRouter()
  const canEdit = role === 'administrator'
  const canOperate = role === 'administrator' || role === 'operator'
  const [tab, setTab] = useState<AdminTab>(initialTab)
  const [lastRetirementId, setLastRetirementId] = useState('')
  const [lastRotationId, setLastRotationId] = useState('')

  const [sites, setSites] = useState<Site[]>(initialSites)
  const [fleets, setFleets] = useState<Fleet[]>(initialFleets)
  const [clusters, setClusters] = useState<Cluster[]>(initialClusters)
  const [memberships, setMemberships] = useState<Membership[]>(initialMemberships)

  // Site creation state
  const [siteName, setSiteName] = useState('')
  const [siteRegion, setSiteRegion] = useState('')
  const [siteStatus, setSiteStatus] = useState<{kind: 'success' | 'error'; text: string} | null>(null)
  const [siteBusy, setSiteBusy] = useState(false)

  // Fleet creation state
  const [fleetName, setFleetName] = useState('')
  const [fleetStatus, setFleetStatus] = useState<{kind: 'success' | 'error'; text: string} | null>(null)
  const [fleetBusy, setFleetBusy] = useState(false)

  // Cluster registration state
  const [clusterName, setClusterName] = useState('')
  const [clusterFleetId, setClusterFleetId] = useState(initialFleets[0]?.id ?? '')
  const [clusterSiteId, setClusterSiteId] = useState(initialSites[0]?.id ?? '')
  const [clusterProvider, setClusterProvider] = useState<(typeof providerOptions)[number]>('self-managed')
  const [gcpProjectId, setGcpProjectId] = useState('')
  const [gcpLocation, setGcpLocation] = useState('')
  const [clusterStatus, setClusterStatus] = useState<{kind: 'success' | 'error'; text: string} | null>(null)
  const [clusterBusy, setClusterBusy] = useState(false)

  // Agent enrollment token & security lifecycle state
  const [issuedToken, setIssuedToken] = useState<(EnrollmentToken & {clusterName: string}) | null>(null)
  const [agentMessage, setAgentMessage] = useState<{kind: 'success' | 'error' | 'warning'; text: string} | null>(null)
  const [agentBusyId, setAgentBusyId] = useState<string | null>(null)
  const [revokeTarget, setRevokeTarget] = useState<Cluster | null>(null)
  const [revokeConfirmName, setRevokeConfirmName] = useState('')
  const [abandonTarget, setAbandonTarget] = useState<Cluster | null>(null)
  const [abandonReason, setAbandonReason] = useState('')
  const [retireTarget, setRetireTarget] = useState<Cluster | null>(null)
  const [retireRecoveryKeyId, setRetireRecoveryKeyId] = useState('')
  const [retireReason, setRetireReason] = useState('')
  const [rotateTarget, setRotateTarget] = useState<Cluster | null>(null)
  const [rotateRequestId, setRotateRequestId] = useState('')
  const [rotatePublicKey, setRotatePublicKey] = useState('')
  const [rotatePopSignature, setRotatePopSignature] = useState('')
  const [rotateReason, setRotateReason] = useState('')

  // RBAC membership form state
  const [memberSubject, setMemberSubject] = useState('')
  const [memberRole, setMemberRole] = useState<Role>('operator')
  const [memberStatus, setMemberStatus] = useState<{kind: 'success' | 'error'; text: string} | null>(null)
  const [memberBusy, setMemberBusy] = useState(false)

  // Audit filter state
  const [auditFilter, setAuditFilter] = useState('')

  const headers = {
    'content-type': 'application/json',
    'x-kordex-expected-organization': organizationID,
  }

  async function createSite(event: FormEvent) {
    event.preventDefault()
    if (!canOperate) return
    setSiteBusy(true)
    setSiteStatus(null)
    try {
      const response = await fetch('/api/kordex/sites', {
        method: 'POST',
        headers,
        body: JSON.stringify({name: siteName.trim(), region: siteRegion.trim()}),
        cache: 'no-store',
      })
      if (!response.ok) {
        setSiteStatus({kind: 'error', text: await apiErrorText(response, 'Site creation rejected')})
        return
      }
      const created = await response.json() as Site
      setSites(prev => [...prev, created])
      if (!clusterSiteId) setClusterSiteId(created.id)
      setSiteName('')
      setSiteRegion('')
      setSiteStatus({kind: 'success', text: `Created site ${created.name} (${created.region}).`})
      router.refresh()
    } catch {
      setSiteStatus({kind: 'error', text: 'Site creation failed due to network or API error.'})
    } finally {
      setSiteBusy(false)
    }
  }

  async function createFleet(event: FormEvent) {
    event.preventDefault()
    if (!canOperate) return
    setFleetBusy(true)
    setFleetStatus(null)
    try {
      const response = await fetch('/api/kordex/fleets', {
        method: 'POST',
        headers,
        body: JSON.stringify({name: fleetName.trim()}),
        cache: 'no-store',
      })
      if (!response.ok) {
        setFleetStatus({kind: 'error', text: await apiErrorText(response, 'Fleet creation rejected')})
        return
      }
      const created = await response.json() as Fleet
      setFleets(prev => [...prev, created])
      if (!clusterFleetId) setClusterFleetId(created.id)
      setFleetName('')
      setFleetStatus({kind: 'success', text: `Created fleet ${created.name}.`})
      router.refresh()
    } catch {
      setFleetStatus({kind: 'error', text: 'Fleet creation failed due to network or API error.'})
    } finally {
      setFleetBusy(false)
    }
  }

  async function registerCluster(event: FormEvent) {
    event.preventDefault()
    if (!canOperate) return
    setClusterBusy(true)
    setClusterStatus(null)
    try {
      const payload: Record<string, unknown> = {
        name: clusterName.trim(),
        fleetId: clusterFleetId,
        siteId: clusterSiteId,
        provider: clusterProvider,
      }
      if (clusterProvider === 'gke') {
        payload.providerMetadata = {
          gcpProjectId: gcpProjectId.trim(),
          location: gcpLocation.trim(),
        }
      }
      const response = await fetch('/api/kordex/clusters', {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        cache: 'no-store',
      })
      if (!response.ok) {
        setClusterStatus({kind: 'error', text: await apiErrorText(response, 'Cluster registration rejected')})
        return
      }
      const created = await response.json() as Cluster
      setClusters(prev => (prev.some(c => c.id === created.id) ? prev : [...prev, created]))
      setClusterName('')
      setGcpProjectId('')
      setGcpLocation('')
      setClusterStatus({kind: 'success', text: `Registered cluster ${created.name} (${shortID(created.id)}). Issue an enrollment token below to bootstrap its agent.`})
      router.refresh()
    } catch {
      setClusterStatus({kind: 'error', text: 'Cluster registration failed due to network or API error.'})
    } finally {
      setClusterBusy(false)
    }
  }

  async function issueEnrollmentToken(cluster: Cluster) {
    if (!canOperate) return
    setAgentBusyId(cluster.id)
    setAgentMessage(null)
    setIssuedToken(null)
    try {
      const response = await fetch(`/api/kordex/clusters/${encodeURIComponent(cluster.id)}/enrollment-tokens`, {
        method: 'POST',
        headers,
        body: '{}',
        cache: 'no-store',
      })
      if (!response.ok) {
        if (response.status === 409) {
          setAgentMessage({
            kind: 'warning',
            text: `Cluster ${cluster.name} already has an active, unrevoked agent identity. Revoke the existing agent identity first before issuing a new enrollment token.`,
          })
          return
        }
        setAgentMessage({kind: 'error', text: await apiErrorText(response, `Enrollment token failed for ${cluster.name}`)})
        return
      }
      const token = await response.json() as EnrollmentToken
      setIssuedToken({...token, clusterName: cluster.name})
      setAgentMessage({kind: 'success', text: `Issued single-use enrollment token for ${cluster.name}. Valid until ${date(token.expiresAt)}.`})
      router.refresh()
    } catch {
      setAgentMessage({kind: 'error', text: `Failed to issue enrollment token for ${cluster.name}.`})
    } finally {
      setAgentBusyId(null)
    }
  }

  async function confirmRevokeAgent(event: FormEvent) {
    event.preventDefault()
    if (!canOperate || !revokeTarget || revokeConfirmName.trim() !== revokeTarget.name) return
    setAgentBusyId(revokeTarget.id)
    setAgentMessage(null)
    try {
      const response = await fetch(`/api/kordex/clusters/${encodeURIComponent(revokeTarget.id)}/revoke`, {
        method: 'POST',
        headers,
        body: '{}',
        cache: 'no-store',
      })
      if (!response.ok) {
        setAgentMessage({kind: 'error', text: await apiErrorText(response, `Revocation rejected for ${revokeTarget.name}`)})
        return
      }
      const targetName = revokeTarget.name
      setClusters(prev => prev.map(c => (c.id === revokeTarget.id ? {...c, connected: false, registrationLifecycleState: 'Revoked'} : c)))
      setRevokeTarget(null)
      setRevokeConfirmName('')
      setAgentMessage({kind: 'success', text: `Revoked agent identity and invalidated pending enrollment tokens for ${targetName}. Action recorded in audit history.`})
      router.refresh()
    } catch {
      setAgentMessage({kind: 'error', text: `Failed to revoke agent for ${revokeTarget.name}.`})
    } finally {
      setAgentBusyId(null)
    }
  }

  async function cancelUnusedTokens(cluster: Cluster) {
    const avail = explainClusterActionAvailability(cluster, 'cancel_tokens', role)
    if (!avail.allowed) {
      setAgentMessage({kind: 'warning', text: `${avail.why} Missing prerequisite: ${avail.missingPrerequisite}. Next step: ${avail.nextStep}`})
      return
    }
    setAgentBusyId(cluster.id)
    setAgentMessage(null)
    try {
      const response = await fetch(`/api/kordex/clusters/${encodeURIComponent(cluster.id)}/enrollment-tokens/cancel`, {
        method: 'POST',
        headers,
        body: '{}',
        cache: 'no-store',
      })
      if (!response.ok) {
        setAgentMessage({kind: 'error', text: await apiErrorText(response, `Cancel enrollment tokens rejected for ${cluster.name}`)})
        return
      }
      const payload = await response.json().catch(() => ({tokensCancelled: 0})) as {tokensCancelled?: number}
      setIssuedToken(null)
      setAgentMessage({kind: 'success', text: `Cancelled ${payload.tokensCancelled ?? 0} unused enrollment token(s) for ${cluster.name}. Active agent identity was not modified.`})
      router.refresh()
    } catch {
      setAgentMessage({kind: 'error', text: `Failed to cancel enrollment tokens for ${cluster.name}.`})
    } finally {
      setAgentBusyId(null)
    }
  }

  async function confirmAbandonRegistration(event: FormEvent) {
    event.preventDefault()
    if (!canEdit || !abandonTarget || !abandonReason.trim()) return
    setAgentBusyId(abandonTarget.id)
    setAgentMessage(null)
    try {
      const response = await fetch(`/api/kordex/clusters/${encodeURIComponent(abandonTarget.id)}/abandon`, {
        method: 'POST',
        headers,
        body: JSON.stringify({reason: abandonReason.trim()}),
        cache: 'no-store',
      })
      if (!response.ok) {
        setAgentMessage({kind: 'error', text: await apiErrorText(response, `Abandonment rejected for ${abandonTarget.name}`)})
        return
      }
      const result = await response.json() as {abandonedAt?: string; tokensRevoked?: number}
      const targetName = abandonTarget.name
      setClusters(prev => prev.map(c => (c.id === abandonTarget.id ? {...c, registrationAbandonedAt: result.abandonedAt ?? new Date().toISOString(), registrationLifecycleState: 'Abandoned'} : c)))
      setAbandonTarget(null)
      setAbandonReason('')
      setAgentMessage({kind: 'success', text: `Permanently abandoned never-enrolled registration ${targetName} (${result.tokensRevoked ?? 0} token(s) cancelled).`})
      router.refresh()
    } catch {
      setAgentMessage({kind: 'error', text: `Failed to abandon registration ${abandonTarget.name}.`})
    } finally {
      setAgentBusyId(null)
    }
  }

  async function confirmInitiateRetirement(event: FormEvent) {
    event.preventDefault()
    if (!canEdit || !retireTarget || !retireTarget.clusterUid || !retireRecoveryKeyId.trim() || !retireReason.trim()) return
    setAgentBusyId(retireTarget.id)
    setAgentMessage(null)
    try {
      const response = await fetch(`/api/kordex/clusters/${encodeURIComponent(retireTarget.id)}/registration-retirements`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          expectedClusterUid: retireTarget.clusterUid,
          recoveryOperatorKeyId: retireRecoveryKeyId.trim(),
          reason: retireReason.trim(),
        }),
        cache: 'no-store',
      })
      if (!response.ok) {
        setAgentMessage({kind: 'error', text: await apiErrorText(response, `Retirement initiation rejected for ${retireTarget.name}`)})
        return
      }
      const created = await response.json() as {id?: string}
      const targetName = retireTarget.name
      if (created.id) setLastRetirementId(created.id)
      setRetireTarget(null)
      setRetireRecoveryKeyId('')
      setRetireReason('')
      setAgentMessage({kind: 'success', text: `Initiated two-person retirement ${created.id ?? ''} for ${targetName}. An independent approver must approve it in the governance review panel below before the cluster UID guard is released.`})
      router.refresh()
    } catch {
      setAgentMessage({kind: 'error', text: `Failed to initiate retirement for ${retireTarget.name}.`})
    } finally {
      setAgentBusyId(null)
    }
  }

  async function confirmInitiateKeyRotation(event: FormEvent) {
    event.preventDefault()
    if (!canEdit || !rotateTarget || !rotateRequestId || !rotatePublicKey.trim() || !rotatePopSignature.trim() || !rotateReason.trim()) return
    setAgentBusyId(rotateTarget.id)
    setAgentMessage(null)
    try {
      const response = await fetch(`/api/kordex/clusters/${encodeURIComponent(rotateTarget.id)}/registration-recovery-operator-key-rotations`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          requestId: rotateRequestId,
          publicKeyPem: rotatePublicKey.trim(),
          proofOfPossessionSignature: rotatePopSignature.trim(),
          reason: rotateReason.trim(),
        }),
        cache: 'no-store',
      })
      if (!response.ok) {
        setAgentMessage({kind: 'error', text: await apiErrorText(response, `Recovery key rotation rejected for ${rotateTarget.name}`)})
        return
      }
      const created = await response.json() as {id?: string}
      const targetName = rotateTarget.name
      if (created.id) setLastRotationId(created.id)
      setRotateTarget(null)
      setRotateRequestId('')
      setRotatePublicKey('')
      setRotatePopSignature('')
      setRotateReason('')
      setAgentMessage({kind: 'success', text: `Initiated recovery receipt key rotation ${created.id ?? ''} for ${targetName}. Independent administrator approval is required in the governance review panel below to activate the replacement public key.`})
      router.refresh()
    } catch {
      setAgentMessage({kind: 'error', text: `Failed to initiate recovery key rotation for ${rotateTarget.name}.`})
    } finally {
      setAgentBusyId(null)
    }
  }

  async function importRecoveryKeyRotationRequest(event: ChangeEvent<HTMLInputElement>) {
    const file=event.currentTarget.files?.[0]
    event.currentTarget.value=''
    if(!file)return
    try{
      const request=parseRecoveryKeyRotationRequest(await file.text())
      if(request.organizationId!==organizationID||request.clusterId!==rotateTarget?.id)throw new Error('Prepared recovery rotation request belongs to a different organization or cluster.')
      setRotateRequestId(request.requestId)
      setRotatePublicKey(request.publicKeyPem)
      setRotatePopSignature(request.proofOfPossessionSignature)
      setRotateReason(request.reason)
      setAgentMessage({kind:'success',text:'Signed recovery-key rotation request loaded. Private key material is not accepted or uploaded.'})
    }catch(error){
      setAgentMessage({kind:'error',text:error instanceof Error?error.message:'Recovery rotation request could not be loaded.'})
    }
  }

  async function saveMembership(event: FormEvent) {
    event.preventDefault()
    if (!canEdit) return
    setMemberBusy(true)
    setMemberStatus(null)
    try {
      const targetSubject = memberSubject.trim()
      const response = await fetch('/api/kordex/memberships', {
        method: 'PUT',
        headers,
        body: JSON.stringify({subject: targetSubject, role: memberRole}),
        cache: 'no-store',
      })
      if (!response.ok) {
        setMemberStatus({kind: 'error', text: await apiErrorText(response, 'Membership update rejected')})
        return
      }
      setMemberships(prev => {
        const next = prev.filter(m => m.subject !== targetSubject)
        next.push({subject: targetSubject, role: memberRole})
        next.sort((a, b) => a.role.localeCompare(b.role) || a.subject.localeCompare(b.subject))
        return next
      })
      setMemberSubject('')
      setMemberStatus({kind: 'success', text: `Updated membership for ${targetSubject} to ${memberRole}. Audited.`})
      router.refresh()
    } catch {
      setMemberStatus({kind: 'error', text: 'Membership update failed due to network or API error.'})
    } finally {
      setMemberBusy(false)
    }
  }

  const nowMs = Date.parse(renderedAt) || 0
  const campaignWindows = initialCampaigns.flatMap(c =>
    (c.spec.windows ?? []).map((w, idx) => {
      const startMs = Date.parse(w.start)
      const endMs = Date.parse(w.end)
      const state =
        ['Succeeded', 'Failed', 'Cancelled', 'CompletedWithFailures'].includes(c.phase) ? 'Completed'
        : Number.isFinite(startMs) && Number.isFinite(endMs) && nowMs >= startMs && nowMs <= endMs ? 'Open'
        : Number.isFinite(startMs) && nowMs < startMs ? 'Upcoming'
        : 'Elapsed'
      return {campaign: c, window: w, idx, state}
    }),
  )

  const filteredAudit = initialAudit.filter(item => {
    if (!auditFilter.trim()) return true
    const needle = auditFilter.trim().toLowerCase()
    return (
      item.action.toLowerCase().includes(needle) ||
      item.actor.toLowerCase().includes(needle) ||
      item.resourceId.toLowerCase().includes(needle) ||
      JSON.stringify(item.metadata ?? {}).toLowerCase().includes(needle)
    )
  })

  const permissions = effectivePermissionsForRole(role)
  const fleetNameById = new Map(fleets.map(f => [f.id, f.name]))
  const siteNameById = new Map(sites.map(s => [s.id, s.name]))
  const totalPolicies = Object.values(initialCatalogs).reduce((sum, cat) => sum + (cat.items?.length ?? 0), 0)

  const hasPartialInventory = partialInventoryNotices.length > 0
  const failedCatalogSet = new Set(failedCatalogClusterIds)

  return <>
    {!canEdit && <div className="banner warning" role="status"><ShieldAlert size={14}/>You are signed in as <strong>{role}</strong>. {canOperate ? 'Operators may register sites, fleets, clusters, manage enrollment tokens, and revoke agents; governance, RBAC, and concurrency policy changes require administrator.' : role === 'approver' ? 'Approvers may review and approve/reject pending registration retirements; administrative mutations require administrator.' : 'Administrative mutations require the administrator role; read-only inspection remains available.'}</div>}

    {unavailableNotices.length > 0 && <div className="banner warning" role="status"><ShieldAlert size={14}/><span><strong>Some administrative data could not be loaded:</strong> {unavailableNotices.join(' ')}</span></div>}

    {hasPartialInventory && <div className="banner warning" role="status"><ShieldAlert size={14}/><span><strong>Partial administrative inventory loaded:</strong> {partialInventoryNotices.join('; ')}. Loaded counts below are not authoritative fleet totals.</span></div>}

    <div className="metrics-grid">
      <div className="card metric">
        <div className="metric-top">{authoritativeTotals && authoritativeTotals.clusters > clusters.length ? 'Loaded clusters' : 'Clusters'}<span className="metric-icon teal"><Server size={15}/></span></div>
        <div className="metric-value">{clustersUnavailable ? 'Unknown' : `${clusters.length}${authoritativeTotals && authoritativeTotals.clusters > clusters.length ? ` / ${authoritativeTotals.clusters}` : clusters.length >= 500 ? '+' : ''}`}</div>
        <div className="metric-foot">{clustersUnavailable ? 'Cluster directory unavailable' : `${clusters.filter(c => c.connected).length} connected${clusters.length >= 500 ? ' (loaded)' : ''} · ${sites.length} sites · ${fleets.length} fleets`}</div>
      </div>
      <div className="card metric">
        <div className="metric-top">Concurrency caps<span className="metric-icon"><SlidersHorizontal size={15}/></span></div>
        <div className="metric-value">{concurrencyUnavailable ? 'Unknown' : `Org ${initialConcurrency.limits.organization} · Zone ${initialConcurrency.limits.zone}`}</div>
        <div className="metric-foot">{concurrencyUnavailable ? 'Concurrency policy unavailable' : `Fleet ${initialConcurrency.limits.fleet} · Site ${initialConcurrency.limits.site} · Cluster/Node locked to 1`}</div>
      </div>
      <div className="card metric">
        <div className="metric-top">{policyExclusionsIncomplete ? 'Discovered policies (partial)' : 'Discovered policies'}<span className="metric-icon orange"><Shield size={15}/></span></div>
        <div className="metric-value">{clustersUnavailable ? 'Unknown' : totalPolicies}</div>
        <div className="metric-foot">{clustersUnavailable ? 'Policy catalogs unavailable' : `${initialExclusions.filter(e => e.status === 'Eligible').length} eligible · ${initialExclusions.filter(e => e.status !== 'Eligible').length} excluded/protected${policyExclusionsIncomplete ? ' (loaded slice only)' : ' nodes'}`}</div>
      </div>
      <div className="card metric">
        <div className="metric-top">Organization RBAC<span className="metric-icon"><UserCheck size={15}/></span></div>
        <div className="metric-value">{membershipsUnavailable ? 'Unknown' : memberships.length || '—'}</div>
        <div className="metric-foot">{membershipsUnavailable ? 'Memberships request failed' : `Active role: ${role} · ${organizationName}`}</div>
      </div>
    </div>

    <div className="tabs" role="tablist" aria-label="Administration sections">
      <button type="button" role="tab" aria-selected={tab === 'clusters'} className={`tab ${tab === 'clusters' ? 'active' : ''}`} onClick={() => setTab('clusters')}>Enrollment &amp; Agents ({clusters.length})</button>
      <button type="button" role="tab" aria-selected={tab === 'concurrency'} className={`tab ${tab === 'concurrency' ? 'active' : ''}`} onClick={() => setTab('concurrency')}>Concurrency &amp; Windows</button>
      <button type="button" role="tab" aria-selected={tab === 'policies'} className={`tab ${tab === 'policies' ? 'active' : ''}`} onClick={() => setTab('policies')}>Policies &amp; Node Exclusions ({totalPolicies})</button>
      <button type="button" role="tab" aria-selected={tab === 'permissions'} className={`tab ${tab === 'permissions' ? 'active' : ''}`} onClick={() => setTab('permissions')}>Effective Permissions &amp; RBAC</button>
      <button type="button" role="tab" aria-selected={tab === 'audit'} className={`tab ${tab === 'audit' ? 'active' : ''}`} onClick={() => setTab('audit')}>Audit History ({initialAudit.length})</button>
    </div>

    {tab === 'clusters' && <>
      <section className="card" style={{marginBottom: 16}}>
        <div className="card-head">
          <div><h2 className="card-title">Registered clusters &amp; agent lifecycle</h2><div className="card-description">Cluster configuration, live agent connectivity, single-use enrollment tokens, and agent revocation.</div></div>
          <button type="button" className="button small" onClick={() => router.refresh()}><RefreshCw size={12}/>Refresh</button>
        </div>
        <div className="card-body">
          {agentMessage && <div className={`banner ${agentMessage.kind}`} role="status">{agentMessage.text}</div>}
          {issuedToken && <div className="banner info" role="status" style={{flexDirection: 'column', gap: 6}}>
            <strong>One-time enrollment token for {issuedToken.clusterName} (expires {date(issuedToken.expiresAt)} — shown once):</strong>
            <code className="monospace" data-testid="issued-enrollment-token" style={{wordBreak: 'break-all', color: '#142238'}}>{issuedToken.token}</code>
            <div className="secondary-cell">Bootstrap command: <code className="monospace">kubectl -n kordex-system create secret generic kordex-enrollment --from-literal=token=&lt;TOKEN&gt;</code></div>
          </div>}
          {revokeTarget && <form className="banner error" onSubmit={confirmRevokeAgent} style={{flexDirection: 'column', gap: 10}}>
            <div><strong>Confirm agent revocation for {revokeTarget.name}</strong> ({shortID(revokeTarget.id)}). Revoking immediately blocks the agent&apos;s Ed25519 identity and invalidates pending enrollment tokens. Type the exact cluster name to confirm:</div>
            <div style={{display: 'flex', gap: 8, width: '100%', maxWidth: 520}}>
              <input className="text-input" value={revokeConfirmName} onChange={e => setRevokeConfirmName(e.target.value)} placeholder={revokeTarget.name} aria-label="Confirm cluster name for revocation"/>
              <button type="submit" className="button danger" disabled={agentBusyId === revokeTarget.id || revokeConfirmName.trim() !== revokeTarget.name}>Confirm revoke</button>
              <button type="button" className="button" onClick={() => { setRevokeTarget(null); setRevokeConfirmName('') }}>Cancel</button>
            </div>
          </form>}
          {abandonTarget && <form className="banner warning" onSubmit={confirmAbandonRegistration} style={{flexDirection: 'column', gap: 10}}>
            <div><strong>Abandon never-enrolled registration {abandonTarget.name}</strong> ({shortID(abandonTarget.id)}). This permanently closes the unused registration and cancels any pending enrollment tokens.</div>
            <div style={{display: 'flex', gap: 8, width: '100%', maxWidth: 620}}>
              <input className="text-input" required value={abandonReason} onChange={e => setAbandonReason(e.target.value)} placeholder="Reason (e.g. superseded before enrollment)" aria-label="Abandonment reason"/>
              <button type="submit" className="button danger" disabled={agentBusyId === abandonTarget.id || !abandonReason.trim()}>Confirm abandon</button>
              <button type="button" className="button" onClick={() => { setAbandonTarget(null); setAbandonReason('') }}>Cancel</button>
            </div>
          </form>}
          {retireTarget && <form className="banner warning" onSubmit={confirmInitiateRetirement} style={{flexDirection: 'column', gap: 10}}>
            <div><strong>Initiate two-person retirement for {retireTarget.name}</strong> (UID: <code className="monospace">{retireTarget.clusterUid}</code>). Requires independent approver sign-off before releasing the Kubernetes UID guard.</div>
            <div style={{display: 'flex', gap: 8, flexWrap: 'wrap', width: '100%'}}>
              <input className="text-input" required value={retireRecoveryKeyId} onChange={e => setRetireRecoveryKeyId(e.target.value)} placeholder="64-hex recovery operator key ID" aria-label="Recovery operator key ID" style={{flex: 1, minWidth: 220}}/>
              <input className="text-input" required value={retireReason} onChange={e => setRetireReason(e.target.value)} placeholder="Retirement reason" aria-label="Retirement reason" style={{flex: 1, minWidth: 220}}/>
              <button type="submit" className="button danger" disabled={agentBusyId === retireTarget.id || !retireRecoveryKeyId.trim() || !retireReason.trim()}>Initiate retirement</button>
              <button type="button" className="button" onClick={() => { setRetireTarget(null); setRetireRecoveryKeyId(''); setRetireReason('') }}>Cancel</button>
            </div>
          </form>}
          {rotateTarget && <form className="banner info" onSubmit={confirmInitiateKeyRotation} style={{flexDirection: 'column', gap: 10}}>
            <div><strong>Initiate recovery receipt key rotation for {rotateTarget.name}</strong>. Import the prepared, signed request for organization <code>{shortID(organizationID)}</code> and cluster <code>{shortID(rotateTarget.id)}</code>. The request ID is part of the Proof of Possession; private keys are never accepted or uploaded.</div>
            <label className="form-note">Prepared signed request (JSON)<input className="text-input" type="file" accept="application/json,.json" aria-label="Import signed recovery key rotation request" onChange={event=>void importRecoveryKeyRotationRequest(event)} style={{display:'block',marginTop:8}}/></label>
            <div style={{display: 'flex', gap: 8, flexWrap: 'wrap', width: '100%'}}>
              <input className="text-input" required value={rotateRequestId} readOnly placeholder="Request ID bound to proof" aria-label="Proof-bound rotation request ID" style={{flex: 1, minWidth: 220}}/>
              <input className="text-input" required value={rotateRequestId ? organizationID : ''} readOnly placeholder="Organization scope" aria-label="Rotation request organization scope" style={{flex: 1, minWidth: 220}}/>
              <input className="text-input" required value={rotateRequestId ? rotateTarget.id : ''} readOnly placeholder="Cluster scope" aria-label="Rotation request cluster scope" style={{flex: 1, minWidth: 220}}/>
              <input className="text-input" required value={rotatePublicKey} readOnly placeholder="PKIX PEM replacement Ed25519 public key" aria-label="Replacement public key PEM" style={{flex: 1, minWidth: 220}}/>
              <input className="text-input" required value={rotatePopSignature} readOnly placeholder="Base64 Proof of Possession signature" aria-label="Proof of possession signature" style={{flex: 1, minWidth: 220}}/>
              <input className="text-input" required value={rotateReason} onChange={e => setRotateReason(e.target.value)} placeholder="Rotation reason" aria-label="Key rotation reason" style={{flex: 1, minWidth: 180}}/>
              <button type="submit" className="button primary" disabled={agentBusyId === rotateTarget.id || !rotateRequestId || !rotatePublicKey.trim() || !rotatePopSignature.trim() || !rotateReason.trim()}>Initiate rotation</button>
              <button type="button" className="button" onClick={() => { setRotateTarget(null); setRotateRequestId(''); setRotatePublicKey(''); setRotatePopSignature(''); setRotateReason('') }}>Cancel</button>
            </div>
          </form>}
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Cluster</th><th>Provider &amp; Config</th><th>Fleet / Site</th><th>Kubernetes</th><th>Registration Lifecycle &amp; Connection Health</th><th>Last Heartbeat</th><th>Agent Controls</th></tr>
            </thead>
            <tbody>
              {clusters.map(c => {
                const lifecycle = classifyClusterLifecycle(c)
                const connHealth = classifyConnectionHealth(c)
                const issueAvail = explainClusterActionAvailability(c, 'issue_token', role)
                const cancelAvail = explainClusterActionAvailability(c, 'cancel_tokens', role)
                const revokeAvail = explainClusterActionAvailability(c, 'revoke_agent', role)
                const abandonAvail = explainClusterActionAvailability(c, 'abandon', role)
                const retireAvail = explainClusterActionAvailability(c, 'retire', role)
                const rotateAvail = explainClusterActionAvailability(c, 'rotate_recovery_key', role)
                return <tr key={c.id}>
                <td className="primary-cell">
                  <Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(c.id)}`}>{c.name}</Link>
                  <div className="secondary-cell monospace">{c.id}</div>
                </td>
                <td>
                  <div>{c.provider}</div>
                  {c.providerMetadata && <div className="secondary-cell">{c.providerMetadata.gcpProjectId} · {c.providerMetadata.location}</div>}
                  <div className="secondary-cell">UID: {c.clusterUid ? shortID(c.clusterUid) : 'Not yet enrolled'}</div>
                </td>
                <td>
                  <div>{fleetNameById.get(c.fleetId) ?? shortID(c.fleetId)}</div>
                  <div className="secondary-cell">{siteNameById.get(c.siteId) ?? shortID(c.siteId)}</div>
                </td>
                <td>{c.kubernetesVersion || 'Not reported'}<div className="secondary-cell">Observed {date(c.observedAt)}</div></td>
                <td>
                  <div style={{display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center'}}>
                    <Status value={lifecycle}/>
                    <Status value={connHealth === 'Connected' ? 'Connected' : connHealth === 'NotEnrolled' ? 'Pending' : 'Stale'}/>
                  </div>
                  <div className="secondary-cell">Lifecycle: {lifecycle} · Connection: {connHealth}</div>
                  {c.registrationRetiredAt && <div className="secondary-cell">Registration retired {date(c.registrationRetiredAt)}</div>}
                  {c.registrationAbandonedAt && <div className="secondary-cell">Registration abandoned {date(c.registrationAbandonedAt)}</div>}
                </td>
                <td>{date(c.lastHeartbeatAt)}</td>
                <td>
                  <div style={{display: 'flex', gap: 6, flexWrap: 'wrap'}}>
                    <button type="button" className="button small" title={issueAvail.allowed ? issueAvail.nextStep : `${issueAvail.why} Next: ${issueAvail.nextStep}`} disabled={!issueAvail.allowed || agentBusyId === c.id} onClick={() => issueEnrollmentToken(c)}><KeyRound size={12}/>Issue token</button>
                    <button type="button" className="button small" title={cancelAvail.allowed ? cancelAvail.nextStep : `${cancelAvail.why} Next: ${cancelAvail.nextStep}`} disabled={!cancelAvail.allowed || agentBusyId === c.id} onClick={() => cancelUnusedTokens(c)}>Cancel tokens</button>
                    <button type="button" className="button small danger" title={revokeAvail.allowed ? revokeAvail.nextStep : `${revokeAvail.why} Next: ${revokeAvail.nextStep}`} disabled={!revokeAvail.allowed || agentBusyId === c.id} onClick={() => { setRevokeTarget(c); setRevokeConfirmName('') }}>Revoke agent</button>
                    {lifecycle === 'NeverEnrolled' && <button type="button" className="button small danger" title={abandonAvail.allowed ? abandonAvail.nextStep : `${abandonAvail.why} Next: ${abandonAvail.nextStep}`} disabled={!abandonAvail.allowed || agentBusyId === c.id} onClick={() => { setAbandonTarget(c); setAbandonReason('') }}>Abandon</button>}
                    {lifecycle !== 'NeverEnrolled' && <button type="button" className="button small danger" title={retireAvail.allowed ? retireAvail.nextStep : `${retireAvail.why} Next: ${retireAvail.nextStep}`} disabled={!retireAvail.allowed || agentBusyId === c.id} onClick={() => { setRetireTarget(c); setRetireRecoveryKeyId(''); setRetireReason('') }}>Retire</button>}
                    {lifecycle !== 'NeverEnrolled' && <button type="button" className="button small" title={rotateAvail.allowed ? rotateAvail.nextStep : `${rotateAvail.why} Next: ${rotateAvail.nextStep}`} disabled={!rotateAvail.allowed || agentBusyId === c.id} onClick={() => { setRotateTarget(c); setRotateRequestId(''); setRotatePublicKey(''); setRotatePopSignature(''); setRotateReason('') }}>Rotate recovery key</button>}
                    <Link className="button small" href={`/fleet/clusters/${encodeURIComponent(c.id)}`}>Inspect</Link>
                  </div>
                </td>
              </tr>})}
            </tbody>
          </table>
          {clusters.length === 0 && <div className="empty"><strong>No clusters registered</strong>Create a site, fleet, and cluster below to begin enrollment.</div>}
        </div>
      </section>

      <GovernanceApprovalsPanel
        organizationID={organizationID}
        role={role}
        clusters={clusters}
        initialRetirementId={lastRetirementId}
        initialRotationId={lastRotationId}
      />

      <div className="grid-two">
        <form className="card" onSubmit={registerCluster}>
          <div className="card-head"><div><h2 className="card-title">Register cluster</h2><div className="card-description">POST /v1/organizations/{shortID(organizationID)}/clusters</div></div></div>
          <div className="card-body">
            <div className="form-grid">
              <div className="form-field">
                <label className="form-label" htmlFor="admin-cluster-name">Cluster name</label>
                <input id="admin-cluster-name" className="text-input" required maxLength={128} value={clusterName} onChange={e => setClusterName(e.target.value)} placeholder="prod-eu-k3s-01" disabled={!canOperate || clusterBusy}/>
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="admin-cluster-provider">Provider</label>
                <select id="admin-cluster-provider" className="form-select" value={clusterProvider} onChange={e => setClusterProvider(e.target.value as (typeof providerOptions)[number])} disabled={!canOperate || clusterBusy}>
                  {providerOptions.map(p => <option key={p} value={p}>{p}</option>)}
                </select>
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="admin-cluster-fleet">Fleet</label>
                <select id="admin-cluster-fleet" className="form-select" required value={clusterFleetId} onChange={e => setClusterFleetId(e.target.value)} disabled={!canOperate || clusterBusy}>
                  <option value="">Select fleet…</option>
                  {fleets.map(f => <option key={f.id} value={f.id}>{f.name}</option>)}
                </select>
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="admin-cluster-site">Site</label>
                <select id="admin-cluster-site" className="form-select" required value={clusterSiteId} onChange={e => setClusterSiteId(e.target.value)} disabled={!canOperate || clusterBusy}>
                  <option value="">Select site…</option>
                  {sites.map(s => <option key={s.id} value={s.id}>{s.name} ({s.region})</option>)}
                </select>
              </div>
            </div>
            {clusterProvider === 'gke' && <div className="form-grid">
              <div className="form-field">
                <label className="form-label" htmlFor="admin-gcp-project">GCP project ID</label>
                <input id="admin-gcp-project" className="text-input" required value={gcpProjectId} onChange={e => setGcpProjectId(e.target.value)} placeholder="my-gcp-project-123" disabled={!canOperate || clusterBusy}/>
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="admin-gcp-location">GKE location (region or zone)</label>
                <input id="admin-gcp-location" className="text-input" required value={gcpLocation} onChange={e => setGcpLocation(e.target.value)} placeholder="us-east1-b" disabled={!canOperate || clusterBusy}/>
              </div>
            </div>}
            {clusterStatus && <div className={`banner ${clusterStatus.kind}`} role="status">{clusterStatus.text}</div>}
            <button type="submit" className="button primary" disabled={!canOperate || clusterBusy || !clusterName.trim() || !clusterFleetId || !clusterSiteId}><Plus size={13}/>Register cluster</button>
          </div>
        </form>

        <div style={{display: 'flex', flexDirection: 'column', gap: 16}}>
          <form className="card" onSubmit={createSite}>
            <div className="card-head"><div><h2 className="card-title">Create site</h2><div className="card-description">Sites define failure domains for site concurrency limits ({sites.length} configured)</div></div></div>
            <div className="card-body">
              <div className="form-grid">
                <div className="form-field">
                  <label className="form-label" htmlFor="admin-site-name">Site name</label>
                  <input id="admin-site-name" className="text-input" required maxLength={128} value={siteName} onChange={e => setSiteName(e.target.value)} placeholder="dc-ashburn-01" disabled={!canOperate || siteBusy}/>
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="admin-site-region">Region</label>
                  <input id="admin-site-region" className="text-input" required maxLength={128} value={siteRegion} onChange={e => setSiteRegion(e.target.value)} placeholder="us-east1" disabled={!canOperate || siteBusy}/>
                </div>
              </div>
              {siteStatus && <div className={`banner ${siteStatus.kind}`} role="status">{siteStatus.text}</div>}
              <button type="submit" className="button primary" disabled={!canOperate || siteBusy || !siteName.trim() || !siteRegion.trim()}><Plus size={13}/>Create site</button>
            </div>
          </form>

          <form className="card" onSubmit={createFleet}>
            <div className="card-head"><div><h2 className="card-title">Create fleet</h2><div className="card-description">Fleets group clusters for rollout selection &amp; fleet concurrency limits ({fleets.length} configured)</div></div></div>
            <div className="card-body">
              <div className="form-field">
                <label className="form-label" htmlFor="admin-fleet-name">Fleet name</label>
                <input id="admin-fleet-name" className="text-input" required maxLength={128} value={fleetName} onChange={e => setFleetName(e.target.value)} placeholder="edge-k3s-prod" disabled={!canOperate || fleetBusy}/>
              </div>
              {fleetStatus && <div className={`banner ${fleetStatus.kind}`} role="status">{fleetStatus.text}</div>}
              <button type="submit" className="button primary" disabled={!canOperate || fleetBusy || !fleetName.trim()}><Plus size={13}/>Create fleet</button>
            </div>
          </form>
        </div>
      </div>
    </>}

    {tab === 'concurrency' && <>
      <ConcurrencyPolicyForm initial={initialConcurrency} canEdit={canEdit} organizationID={organizationID}/>

      <section className="card" style={{marginTop: 16}}>
        <div className="card-head">
          <div><h2 className="card-title">Maintenance windows across organization</h2><div className="card-description">Explicit campaign maintenance windows enforced by the scheduler. Operations are only dispatched inside an open window with sufficient remaining time.</div></div>
          <Link className="button primary small" href="/campaigns/new"><CalendarClock size={12}/>Schedule new window</Link>
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Campaign</th><th>Action</th><th>Campaign Phase</th><th>Window State</th><th>Start (UTC)</th><th>End (UTC)</th><th>Time Zone</th><th>Approval Mode</th></tr></thead>
            <tbody>
              {campaignWindows.map(({campaign, window: w, idx, state}) => <tr key={`${campaign.id}-${idx}`}>
                <td className="primary-cell"><Link className="table-link" href={`/campaigns/${encodeURIComponent(campaign.id)}`}>{campaign.spec.name}</Link></td>
                <td>{campaign.spec.action}</td>
                <td><Status value={campaign.phase}/></td>
                <td><Status value={state === 'Open' ? 'Healthy' : state === 'Upcoming' ? 'Pending' : state === 'Completed' ? 'Succeeded' : 'Stale'}/> <span className="secondary-cell">{state}</span></td>
                <td>{date(w.start)}</td>
                <td>{date(w.end)}</td>
                <td className="monospace">{w.timeZone}</td>
                <td>{campaign.spec.approvalMode}</td>
              </tr>)}
            </tbody>
          </table>
          {campaignWindows.length === 0 && <div className="empty"><strong>No maintenance windows scheduled</strong>Create a maintenance campaign to define explicit execution windows.</div>}
        </div>
      </section>
    </>}

    {tab === 'policies' && <>
      <div className="banner info" role="status">
        <Lock size={15}/>
        <div>
          <strong>MaintenancePolicy local authority boundary (read-only from hub):</strong> Kordex intentionally does not grant the hub unrestricted Kubernetes cluster-admin credentials. Each cluster&apos;s <code className="monospace">MaintenancePolicy</code> CRD is the local authorization ceiling verified by <code className="monospace">kordex-operator</code> by exact Kubernetes <code className="monospace">(name, UID, generation)</code>. Direct dashboard policy mutation is not enabled; safe hub-initiated policy changes require an explicit opt-in, independently approved, Ed25519-signed <code className="monospace">PolicyChangeProposal</code> validated and applied by the local operator with optimistic <code className="monospace">UID + generation</code> checks and full audit records.
        </div>
      </div>

      <section className="card" style={{marginBottom: 16}}>
        <div className="card-head">
          <div><h2 className="card-title">Discovered MaintenancePolicy catalog</h2><div className="card-description">Read-only agent-reported cluster policies, Kubernetes identity, selectors, action ceilings, and executor capabilities.</div></div>
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Cluster</th><th>Policy &amp; Identity</th><th>Status</th><th>Allowed Actions</th><th>Node Selector</th><th>Protected Node Exclusions</th><th>Upgrade Plans</th><th>Catalog Freshness</th></tr></thead>
            <tbody>
              {clusters.flatMap(cluster => {
                const catalog = initialCatalogs[cluster.id]
                const catalogFailed = failedCatalogSet.has(cluster.id)
                const catalogUninspected = catalog === undefined && !catalogFailed
                const items = catalog?.items ?? []
                if (catalogFailed || catalogUninspected) {
                  return [<tr key={`unavailable-${cluster.id}`}>
                    <td className="primary-cell"><Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>{cluster.name}</Link></td>
                    <td colSpan={6} className="secondary-cell">{catalogFailed ? 'Policy catalog could not be loaded from the Hub.' : 'Policy catalog was not inspected due to the per-page inspection cap.'}</td>
                    <td><Status value="Unknown"/></td>
                  </tr>]
                }
                if (!items.length) {
                  return [<tr key={`empty-${cluster.id}`}>
                    <td className="primary-cell"><Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>{cluster.name}</Link></td>
                    <td colSpan={6} className="secondary-cell">No MaintenancePolicy resources reported for this cluster.</td>
                    <td><Status value={catalog?.fresh ? 'Fresh' : 'Stale'}/></td>
                  </tr>]
                }
                return items.map(entry => <tr key={`${cluster.id}-${entry.policy.uid}`}>
                  <td className="primary-cell"><Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>{cluster.name}</Link></td>
                  <td>
                    <div className="primary-cell">{entry.policy.name}</div>
                    <div className="secondary-cell monospace">UID {shortID(entry.policy.uid)} · gen {entry.policy.generation}</div>
                  </td>
                  <td><Status value={entry.suspended ? 'Blocked' : 'Healthy'}/> <span className="secondary-cell">{entry.suspended ? 'Suspended' : 'Active'}</span></td>
                  <td>{entry.allowedActions?.length ? entry.allowedActions.join(', ') : 'None (deny all)'}</td>
                  <td className="monospace" style={{whiteSpace: 'normal', maxWidth: 240}}>{formatLabelSelector(entry.nodeSelector)}</td>
                  <td className="monospace" style={{whiteSpace: 'normal', maxWidth: 240}}>{entry.protectedNodeSelector ? formatLabelSelector(entry.protectedNodeSelector) : 'None (control-plane still guarded by quorum)'}</td>
                  <td>
                    {entry.upgrade ? <div className="secondary-cell">Host: {entry.upgrade.osFamily} ({entry.upgradePlanInvalid ? 'INVALID' : shortID(entry.upgradePlanDigest ?? '')})</div> : null}
                    {entry.providerUpgrade ? <div className="secondary-cell">Provider: {entry.providerUpgrade.provider} ({entry.providerPlanInvalid ? 'INVALID' : shortID(entry.providerPlanDigest ?? '')})</div> : null}
                    {!entry.upgrade && !entry.providerUpgrade && <span className="secondary-cell">Drain / Validate only</span>}
                  </td>
                  <td>
                    <Status value={catalog?.fresh ? 'Healthy' : 'Stale'}/>
                    <div className="secondary-cell">{date(catalog?.observedAt)}</div>
                  </td>
                </tr>)
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <div><h2 className="card-title">Node exclusions &amp; policy eligibility</h2><div className="card-description">Evaluation of loaded nodes against MaintenancePolicy selectors, protectedNodeSelector vetoes, control-plane protection, and stateless opt-in labels.</div></div>
          {policyExclusionsIncomplete && <Status value="Warning" label="Partial inventory"/>}
        </div>
        {policyExclusionsIncomplete && (
          <div className="card-body" style={{paddingBottom: 0}}>
            <div className="banner warning" role="status">
              <ShieldAlert size={14}/>
              <span>
                <strong>Partial policy exclusion review:</strong> Node or cluster policy inventory may be incomplete (response limits reached without completeness confirmation). Additional excluded, protected, or uninspected nodes may exist outside this loaded slice.
              </span>
            </div>
          </div>
        )}
        <div className="table-wrap">
          <table>
            <thead><tr><th>Node</th><th>Cluster</th><th>Role &amp; Opt-In</th><th>Scheduling</th><th>Eligibility</th><th>Matched Policies</th><th>Exclusion / Protection Reasons</th></tr></thead>
            <tbody>
              {initialExclusions.map(row => <tr key={`${row.clusterId}-${row.nodeUid}`}>
                <td className="primary-cell"><Link className="table-link" href={`/fleet/nodes/${encodeURIComponent(row.nodeUid)}?clusterId=${encodeURIComponent(row.clusterId)}`}>{row.nodeName}</Link></td>
                <td>{row.clusterName}</td>
                <td>{row.controlPlane ? 'control-plane' : 'worker'}<div className="secondary-cell">stateless opt-in: {row.statelessOptIn ? 'yes' : 'no'}</div></td>
                <td>{row.unschedulable ? 'Cordoned' : 'Schedulable'}</td>
                <td><Status value={row.status === 'Eligible' ? 'Healthy' : row.status === 'Protected' ? 'Blue' : row.status === 'Stale' ? 'Stale' : 'Blocked'}/> <span className="secondary-cell">{row.status}</span></td>
                <td>{row.eligiblePolicies.length ? row.eligiblePolicies.join(', ') : '—'}</td>
                <td style={{whiteSpace: 'normal', maxWidth: 380}}>{row.excludedBy.length ? row.excludedBy.join(' · ') : 'Eligible for allowed policy actions (subject to live workload & storage preflight)'}</td>
              </tr>)}
            </tbody>
          </table>
          {initialExclusions.length === 0 && <div className="empty"><strong>No nodes observed</strong>Nodes appear here once an enrolled agent reports inventory.</div>}
        </div>
      </section>
    </>}

    {tab === 'permissions' && <>
      <div className="grid-two">
        <section className="card">
          <div className="card-head">
            <div><h2 className="card-title">Effective permissions ({role})</h2><div className="card-description">Authoritative API route boundaries enforced for subject <code className="monospace">{subject}</code></div></div>
            <span className="status blue">{role}</span>
          </div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Capability</th><th>Access</th><th>API Boundary</th><th>Enforcement Note</th></tr></thead>
              <tbody>
                {permissions.map(p => <tr key={p.area}>
                  <td className="primary-cell">{p.area}</td>
                  <td><Status value={p.allowed ? 'Healthy' : 'Blocked'}/> <span className="secondary-cell">{p.allowed ? 'Allowed' : 'Denied'}</span></td>
                  <td className="monospace">{p.scope}</td>
                  <td style={{whiteSpace: 'normal', maxWidth: 320}}>{p.notes}</td>
                </tr>)}
              </tbody>
            </table>
          </div>
        </section>

        <div style={{display: 'flex', flexDirection: 'column', gap: 16}}>
          <section className="card">
            <div className="card-head">
              <div><h2 className="card-title">Organization memberships</h2><div className="card-description">Active RBAC role bindings from GET /v1/organizations/{shortID(organizationID)}/memberships</div></div>
              <span className="status gray">{membershipsUnavailable ? 'Unavailable' : `${memberships.length} principals`}</span>
            </div>
            <div className="table-wrap">
              {membershipsUnavailable ? (
                <div className="card-body"><div className="banner warning" role="status">Organization memberships could not be loaded. Refresh or verify API connectivity before changing RBAC bindings.</div></div>
              ) : (
                <>
                  <table>
                    <thead><tr><th>OIDC Subject</th><th>Role</th></tr></thead>
                    <tbody>
                      {memberships.map(m => <tr key={m.subject}>
                        <td className="monospace">{m.subject}{m.subject === subject && <span className="status teal" style={{marginLeft: 8}}>You</span>}</td>
                        <td><Status value={m.role === 'administrator' ? 'Blue' : m.role === 'approver' ? 'Healthy' : 'Gray'}/> <span className="primary-cell">{m.role}</span></td>
                      </tr>)}
                    </tbody>
                  </table>
                  {memberships.length === 0 && <div className="empty"><strong>No memberships visible</strong>Only administrators can list organization role bindings.</div>}
                </>
              )}
            </div>
          </section>

          <form className="card" onSubmit={saveMembership}>
            <div className="card-head">
              <div><h2 className="card-title">Assign or update membership</h2><div className="card-description">PUT /v1/organizations/{shortID(organizationID)}/memberships · audited · last-admin protected</div></div>
            </div>
            <div className="card-body">
              <div className="form-field">
                <label className="form-label" htmlFor="admin-member-subject">OIDC subject (sub claim)</label>
                <input id="admin-member-subject" className="text-input" required maxLength={255} value={memberSubject} onChange={e => setMemberSubject(e.target.value)} placeholder="oidc-subject-uuid-or-principal" disabled={!canEdit || memberBusy}/>
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="admin-member-role">Organization role</label>
                <select id="admin-member-role" className="form-select" value={memberRole} onChange={e => setMemberRole(e.target.value as Role)} disabled={!canEdit || memberBusy}>
                  {roleOptions.map(r => <option key={r} value={r}>{r}</option>)}
                </select>
                <div className="form-note">Separation of duties: assign distinct principals to operator and approver roles for production approvals.</div>
              </div>
              {memberStatus && <div className={`banner ${memberStatus.kind}`} role="status">{memberStatus.text}</div>}
              <button type="submit" className="button primary" disabled={!canEdit || memberBusy || !memberSubject.trim()}><Check size={13}/>Save role binding</button>
            </div>
          </form>
        </div>
      </div>
    </>}

    {tab === 'audit' && <>
      <section className="card">
        <div className="card-head">
          <div><h2 className="card-title">Recent organization audit history</h2><div className="card-description">Durable, hash-chained governance, administrative, and maintenance audit records.</div></div>
          <div style={{display: 'flex', gap: 10, alignItems: 'center'}}>
            <AuditExport organizationId={organizationID}/>
            <Link className="button small" href="/audit"><Activity size={12}/>Full audit log</Link>
          </div>
        </div>
        <div className="card-body" style={{paddingBottom: 0}}>
          <div className="toolbar">
            <input className="search" value={auditFilter} onChange={e => setAuditFilter(e.target.value)} placeholder="Filter recent events by action, actor, or metadata…"/>
            <span className="status gray">{filteredAudit.length} shown</span>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Time</th><th>Action</th><th>Actor</th><th>Resource</th><th>Integrity</th><th>Details</th></tr></thead>
            <tbody>
              {filteredAudit.map(e => <tr key={e.id}>
                <td>{date(e.occurredAt)}</td>
                <td className="primary-cell">{e.action}</td>
                <td>{e.actor}</td>
                <td className="monospace">{shortID(e.resourceId)}</td>
                <td>{e.eventHash ? <span className="status green" title={e.eventHash}>Chained · {shortID(e.eventHash)}</span> : <span className="status gray">Legacy</span>}</td>
                <td className="monospace" style={{whiteSpace: 'normal', maxWidth: 320}}>{JSON.stringify(e.metadata ?? {})}</td>
              </tr>)}
            </tbody>
          </table>
          {filteredAudit.length === 0 && <div className="empty"><strong>No matching audit events</strong>Administrative actions appear here immediately after execution.</div>}
        </div>
      </section>
    </>}
  </>
}
