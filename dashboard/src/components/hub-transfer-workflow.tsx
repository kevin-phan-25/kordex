'use client'

import {useEffect, useMemo, useState} from 'react'
import {Check, Clipboard, LoaderCircle, RefreshCw, ShieldAlert, ShieldCheck} from 'lucide-react'
import type {Fleet, Site} from '../lib/types'

type Transfer = {
  transferId: string
  clusterId: string
  direction: string
  state: string
  approvalPolicy?: 'two_person' | 'single_owner'
  destinationHubKeyId: string
  initiatedBy: string
  approvedBy?: string
  sourceHubPublicKey?: string
  sourceRelease?: unknown
  operatorConsent?: unknown
  destinationAuthorization?: unknown
}
type TransferPackage = {sourceHubPublicKey: string; sourceRelease: unknown; operatorConsent: unknown}

async function request<T>(path: string, method: string, body?: unknown): Promise<T> {
  const response = await fetch(`/api/kordex/${path}`, {
    method,
    headers: {'content-type': 'application/json'},
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: 'no-store',
  })
  const value = await response.json().catch(() => ({})) as T & {error?: string}
  if (!response.ok) throw new Error(value.error || `request_failed_${response.status}`)
  return value
}

export function HubTransferWorkflow({
  organizationId,
  actor,
  clusters,
  fleets,
  sites,
  initialClusterId = '',
}: {
  organizationId: string
  actor: string
  clusters: Array<{id: string; name: string; provider: string}>
  fleets: Fleet[]
  sites: Site[]
  initialClusterId?: string
}) {
  const [clusterId, setClusterId] = useState(initialClusterId)
  const [destinationKeyId, setDestinationKeyId] = useState('')
  const [transferId, setTransferId] = useState('')
  const [transfer, setTransfer] = useState<Transfer | null>(null)
  const [packageText, setPackageText] = useState('')
  const [importText, setImportText] = useState('')
  const [fleetId, setFleetId] = useState(fleets[0]?.id ?? '')
  const [siteId, setSiteId] = useState(sites[0]?.id ?? '')
  const [name, setName] = useState('')
  const [provider, setProvider] = useState('self-managed')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<{kind: 'success' | 'error'; text: string} | null>(null)
  const [copied, setCopied] = useState(false)
  const [governance, setGovernance] = useState<{mode: 'two_person' | 'single_owner'; enterpriseTwoPersonEnforced: boolean} | null>(null)

  const sourceCluster = useMemo(() => clusters.find(item => item.id === clusterId), [clusters, clusterId])
  const stepUpReturn = `/hub-transfer${clusterId ? `?clusterId=${encodeURIComponent(clusterId)}` : ''}`
  const stepUpHref = `/api/auth/login?step_up=1&return_to=${encodeURIComponent(stepUpReturn)}`
  const sameInitiator = Boolean(transfer && transfer.initiatedBy === actor)
  const sameOwnerTransferAllowed = Boolean(governance?.mode === 'single_owner' && !governance.enterpriseTwoPersonEnforced && transfer?.approvalPolicy === 'single_owner')
  const maySelfApprove = sameInitiator && sameOwnerTransferAllowed

  useEffect(() => {
    let active = true
    void request<{mode: 'two_person' | 'single_owner'; enterpriseTwoPersonEnforced: boolean}>(`organizations/${encodeURIComponent(organizationId)}/recovery-policy`, 'GET')
      .then(value => { if (active) setGovernance(value) })
      .catch(() => { if (active) setGovernance(null) })
    return () => { active = false }
  }, [organizationId])

  async function act(work: () => Promise<void>) {
    setBusy(true)
    setMessage(null)
    try {
      await work()
      setMessage({kind: 'success', text: 'Transfer state refreshed. The local Operator remains the authority that applies the handoff.'})
    } catch (error) {
      const code = error instanceof Error ? error.message : 'transfer_request_failed'
      setMessage({kind: 'error', text: code === 'step_up_required' || code === 'recovery_assurance_required'
        ? 'Complete the fresh recovery verification, then retry this action.'
        : `Transfer action was rejected (${code}). Confirm cluster ownership, transfer identity, approvals, and live quiescence before retrying.`})
    } finally {
      setBusy(false)
    }
  }

  async function refresh(id = transferId) {
    if (!clusterId || !id) return
    await act(async () => {
      const result = await request<Transfer>(`organizations/${encodeURIComponent(organizationId)}/clusters/${encodeURIComponent(clusterId)}/hub-registration-transfers/${encodeURIComponent(id)}`, 'GET')
      setTransfer(result)
      setTransferId(result.transferId)
      if (result.sourceHubPublicKey && result.sourceRelease && result.operatorConsent) {
        setPackageText(JSON.stringify({sourceHubPublicKey: result.sourceHubPublicKey, sourceRelease: result.sourceRelease, operatorConsent: result.operatorConsent}, null, 2))
      }
    })
  }

  async function beginTransfer() {
    if (!clusterId) return
    await act(async () => {
      const result = await request<Transfer>(`organizations/${encodeURIComponent(organizationId)}/clusters/${encodeURIComponent(clusterId)}/hub-registration-transfers`, 'POST', {destinationHubKeyId: destinationKeyId.trim()})
      setTransfer(result)
      setTransferId(result.transferId)
    })
  }

  async function approveSource() {
    if (!clusterId || !transferId) return
    await act(async () => {
      const result = await request<Transfer>(`organizations/${encodeURIComponent(organizationId)}/clusters/${encodeURIComponent(clusterId)}/hub-registration-transfers/${encodeURIComponent(transferId)}/approve`, 'POST', {})
      setTransfer(result)
      if (result.sourceRelease && result.sourceHubPublicKey && result.operatorConsent) {
        setPackageText(JSON.stringify({sourceHubPublicKey: result.sourceHubPublicKey, sourceRelease: result.sourceRelease, operatorConsent: result.operatorConsent}, null, 2))
      }
    })
  }

  async function importTransfer() {
	await act(async () => {
	  let value: TransferPackage
	  try { value = JSON.parse(importText) as TransferPackage } catch { throw new Error('transfer_package_is_not_valid_JSON') }
	  if (!fleetId || !siteId || !name.trim()) throw new Error('choose_a_destination_fleet_site_and_cluster_name')
      const result = await request<{cluster: {id: string}; transfer: Transfer}>(`organizations/${encodeURIComponent(organizationId)}/hub-registration-transfer-imports`, 'POST', {
        fleetId, siteId, name: name.trim(), provider, ...value,
      })
      setClusterId(result.cluster.id)
      setTransfer(result.transfer)
      setTransferId(result.transfer.transferId)
    })
  }

  async function authorizeDestination() {
    if (!clusterId || !transferId) return
    await act(async () => {
      const result = await request<Transfer>(`organizations/${encodeURIComponent(organizationId)}/clusters/${encodeURIComponent(clusterId)}/hub-registration-transfers/${encodeURIComponent(transferId)}/authorize`, 'POST', {})
      setTransfer(result)
    })
  }

  return <section className="card" aria-labelledby="hub-transfer-title">
    <div className="card-header">
      <div><h2 id="hub-transfer-title">Transfer Hub authority</h2><p className="form-note">Preserves the permanent cluster identity. Source relinquishment and destination activation each require fresh recovery MFA, a verified destination, and independent local Operator consent.</p></div>
      <ShieldAlert size={19} aria-hidden="true" />
    </div>
    <div className="form-grid">
      <label>Source cluster
        <select className="select" value={clusterId} onChange={event => {setClusterId(event.target.value); setTransfer(null); setTransferId('')}}>
          <option value="">Select cluster</option>
          {clusters.map(item => <option key={item.id} value={item.id}>{item.name} · {item.provider}</option>)}
        </select>
      </label>
      <label>Destination Hub signing key ID
        <input className="input monospace" value={destinationKeyId} onChange={event => setDestinationKeyId(event.target.value)} maxLength={64} placeholder="64-character key ID" />
      </label>
      <button className="button primary" type="button" disabled={busy || !clusterId || destinationKeyId.trim().length !== 64} onClick={() => void beginTransfer()}>
        {busy ? <LoaderCircle size={14} /> : <ShieldCheck size={14} />}Request source release
      </button>
    </div>
    <div className="form-grid" style={{marginTop: 16}}>
      <label>Transfer ID
        <input className="input monospace" value={transferId} onChange={event => setTransferId(event.target.value)} placeholder="ID from the source transfer request" />
      </label>
      <button className="button" type="button" disabled={busy || !clusterId || !transferId} onClick={() => void refresh()}>
        {busy ? <LoaderCircle size={14} /> : <RefreshCw size={14} />}Refresh source status
      </button>
      <button className="button" type="button" disabled={busy || !transfer || sameInitiator && !maySelfApprove || transfer.state !== 'PendingApproval'} onClick={() => void approveSource()}>
        {busy ? <LoaderCircle size={14} /> : <ShieldCheck size={14} />}Approve source relinquishment
      </button>
    </div>
    {governance && <div className="banner info" role="status">Organization transfer governance: {governance.mode === 'single_owner' ? 'single-owner personal/development profile' : 'two-person approval'}{governance.enterpriseTwoPersonEnforced ? ' · deployment policy enforces two-person approval' : ''}. A transfer records and signs the selected profile for each Hub.</div>}
    {!governance && <div className="banner warning" role="status">Transfer governance could not be verified. Approval stays unavailable until the organization policy can be read.</div>}
    {governance && <p className="form-note">Change this profile only in <a href="/recovery/identity">Recovery Governance</a>, using fresh recovery MFA. Enterprise deployment policy cannot be overridden here.</p>}
    {transfer && <div className="banner info" role="status">{sourceCluster?.name ?? 'Cluster'} · {transfer.direction} · {transfer.state} · {transfer.approvalPolicy ?? 'governance not reported'} · transfer {transfer.transferId}.</div>}
    {sameInitiator && transfer?.state === 'PendingApproval' && !maySelfApprove && <div className="banner warning" role="status">A different authorized administrator must approve source relinquishment. Single-owner approval is available only when the organization explicitly enables that profile and deployment policy permits it.</div>}
    {sameInitiator && transfer?.state === 'PendingApproval' && maySelfApprove && <div className="banner warning" role="status">You may authorize source relinquishment as the single owner after fresh recovery MFA. The local Operator must still independently consent, and the destination requires its own explicit authorization.</div>}
    {packageText && <div className="form-grid">
      <label>Signed transfer package for the destination Hub
        <textarea className="input monospace" rows={8} readOnly value={packageText} />
      </label>
      <button className="button" type="button" onClick={() => {void navigator.clipboard.writeText(packageText).then(() => setCopied(true))}}>
        {copied ? <Check size={14} /> : <Clipboard size={14} />}{copied ? 'Copied' : 'Copy signed package'}
      </button>
    </div>}
    <hr />
    <h3>Import at the destination Hub</h3>
    <p className="form-note">Import is accepted only after the source identity is relinquished and the source-signed package includes fresh local Operator consent.</p>
    <div className="form-grid">
      <label>Destination fleet<select className="select" value={fleetId} onChange={event => setFleetId(event.target.value)}>{fleets.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
      <label>Destination site<select className="select" value={siteId} onChange={event => setSiteId(event.target.value)}>{sites.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
      <label>Cluster name<input className="input" value={name} onChange={event => setName(event.target.value)} maxLength={128} /></label>
      <label>Provider<select className="select" value={provider} onChange={event => setProvider(event.target.value)}><option value="self-managed">Self-managed</option><option value="gke">GKE</option><option value="eks">EKS</option><option value="aks">AKS</option></select></label>
      <label>Signed transfer package<textarea className="input monospace" rows={8} value={importText} onChange={event => setImportText(event.target.value)} placeholder="Paste the signed source release and Operator consent package" /></label>
      <button className="button primary" type="button" disabled={busy || !importText || !fleetId || !siteId || !name.trim()} onClick={() => void importTransfer()}>{busy ? <LoaderCircle size={14} /> : <ShieldCheck size={14} />}Import transfer</button>
    </div>
    {transfer?.direction === 'Destination' && <div className="form-grid" style={{marginTop: 16}}>
      <button className="button primary" type="button" disabled={busy || transfer.state !== 'Imported' || sameInitiator && !maySelfApprove} onClick={() => void authorizeDestination()}>{busy ? <LoaderCircle size={14} /> : <ShieldCheck size={14} />}Authorize destination</button>
      {sameInitiator && transfer.state === 'Imported' && !maySelfApprove && <span className="form-note">Destination activation requires a different administrator unless this organization explicitly uses permitted single-owner governance.</span>}
      {sameInitiator && transfer.state === 'Imported' && maySelfApprove && <span className="form-note">Fresh recovery MFA is required for destination activation. The local Operator remains an independent veto.</span>}
    </div>}
    {message && <div className={`banner ${message.kind === 'error' ? 'warning' : 'success'}`} role="status">{message.text}</div>}
    <p className="form-note">After authorization, the Agent uses its separately configured destination mTLS transport. The local Operator verifies workload quiescence, cluster UID, signed approvals, trusted Hub keys, and fencing before changing the connection Lease. Maintenance remains subject to the destination policy.</p>
    <a className="button small" href={stepUpHref}>Complete fresh recovery verification</a>
  </section>
}
