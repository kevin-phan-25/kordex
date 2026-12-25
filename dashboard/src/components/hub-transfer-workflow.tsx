'use client'

import {useEffect, useMemo, useState} from 'react'
import {Check, Clipboard, LoaderCircle, RefreshCw, ShieldAlert, ShieldCheck} from 'lucide-react'
import type {Fleet, Site} from '../lib/types'
import {date} from '../lib/format'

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
type RecoveryVerification = {status: 'active' | 'required' | 'expired'; expiresAt?: string}

const STEP_UP_ERRORS = new Set([
  'step_up_required',
  'recovery_assurance_required',
  'recent_strong_authentication_required',
  'recovery_acr_missing',
  'recovery_acr_mismatch',
  'recovery_auth_time_missing',
  'recovery_auth_time_in_future',
  'recovery_auth_time_stale',
])

function normalizeHexKey(raw: string): string {
  return raw.trim().replace(/^sha256:/i, '').replace(/[\s"'`]+/g, '').toLowerCase()
}

async function request<T>(path: string, method: string, organizationId: string, body?: unknown): Promise<T> {
  const response = await fetch(`/api/kordex/${path}`, {
    method,
    headers: {
      'content-type': 'application/json',
      ...(method !== 'GET' ? {'x-kordex-expected-organization': organizationId} : {}),
    },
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
  canTransfer = true,
  localHubKeyId = null,
  clusters,
  fleets,
  sites,
  initialClusterId = '',
}: {
  organizationId: string
  actor: string
  canTransfer?: boolean
  localHubKeyId?: string | null
  clusters: Array<{id: string; name: string; provider: string; connected?: boolean}>
  fleets: Fleet[]
  sites: Site[]
  initialClusterId?: string
}) {
  const defaultClusterId = useMemo(() => {
    if (initialClusterId && clusters.some(item => item.id === initialClusterId)) return initialClusterId
    const connected = clusters.filter(item => item.connected)
    if (connected.length === 1) return connected[0].id
    if (clusters.length === 1) return clusters[0].id
    return initialClusterId
  }, [clusters, initialClusterId])

  const [clusterId, setClusterId] = useState(defaultClusterId)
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
  const [copiedLocalKey, setCopiedLocalKey] = useState(false)
  const [governance, setGovernance] = useState<{mode: 'two_person' | 'single_owner'; enterpriseTwoPersonEnforced: boolean} | null>(null)
  const [verification, setVerification] = useState<RecoveryVerification | null>(null)

  const normalizedKeyId = normalizeHexKey(destinationKeyId)
  const validDestinationKey = /^[0-9a-f]{64}$/.test(normalizedKeyId)
  const sourceCluster = useMemo(() => clusters.find(item => item.id === clusterId), [clusters, clusterId])
  const stepUpReturn = `/hub-transfer${clusterId ? `?clusterId=${encodeURIComponent(clusterId)}` : ''}`
  const stepUpHref = `/api/auth/login?step_up=1&return_to=${encodeURIComponent(stepUpReturn)}`
  const sameInitiator = Boolean(transfer && transfer.initiatedBy === actor)
  const sameOwnerTransferAllowed = Boolean(governance?.mode === 'single_owner' && !governance.enterpriseTwoPersonEnforced && transfer?.approvalPolicy === 'single_owner')
  const maySelfApprove = sameInitiator && sameOwnerTransferAllowed

  useEffect(() => {
    let active = true
    const loadVerification = () => {
      void fetch('/api/session', {cache: 'no-store'}).then(async response => {
        if (!response.ok) return
        const value = await response.json() as {recoveryVerification?: RecoveryVerification}
        if (active && value.recoveryVerification) setVerification(value.recoveryVerification)
      }).catch(() => {})
    }
    loadVerification()
    const onFocus = () => loadVerification()
    const onVisible = () => { if (document.visibilityState === 'visible') loadVerification() }
    window.addEventListener('focus', onFocus)
    document.addEventListener('visibilitychange', onVisible)
    return () => { active = false; window.removeEventListener('focus', onFocus); document.removeEventListener('visibilitychange', onVisible) }
  }, [organizationId])

  useEffect(() => {
    let active = true
    void request<{mode: 'two_person' | 'single_owner'; enterpriseTwoPersonEnforced: boolean}>(`recovery-policy`, 'GET', organizationId)
      .then(value => { if (active) setGovernance(value) })
      .catch(() => { if (active) setGovernance(null) })
    return () => { active = false }
  }, [organizationId])

  useEffect(() => {
    if (!clusterId || !transferId || !transfer || transfer.direction !== 'Source' || transfer.state !== 'Relinquished' || packageText) return
    let active = true
    const poll = () => {
      void request<Transfer>(`clusters/${encodeURIComponent(clusterId)}/hub-registration-transfers/${encodeURIComponent(transferId)}`, 'GET', organizationId)
        .then(result => {
          if (!active) return
          setTransfer(result)
          if (result.sourceHubPublicKey && result.sourceRelease && result.operatorConsent) {
            setPackageText(JSON.stringify({sourceHubPublicKey: result.sourceHubPublicKey, sourceRelease: result.sourceRelease, operatorConsent: result.operatorConsent}, null, 2))
            setMessage({kind: 'success', text: 'Local Operator consent received. Copy the signed transfer package below and import it on the destination Hub.'})
          }
        })
        .catch(() => {})
    }
    const timer = window.setInterval(poll, 4000)
    return () => { active = false; window.clearInterval(timer) }
  }, [clusterId, organizationId, packageText, transfer, transferId])

  async function act(work: () => Promise<void>) {
    setBusy(true)
    setMessage(null)
    try {
      await work()
      setMessage({kind: 'success', text: 'Transfer state refreshed. The local Operator remains the authority that applies the handoff.'})
    } catch (error) {
      const code = error instanceof Error ? error.message : 'transfer_request_failed'
      setMessage({kind: 'error', text: STEP_UP_ERRORS.has(code)
        ? `Fresh recovery MFA verification is required (${code}). Click "Sign in with recovery verification" above, then retry.`
        : `Transfer action was rejected (${code}). Confirm cluster ownership, fresh candidate evidence, transfer identity, approvals, and live quiescence before retrying.`})
    } finally {
      setBusy(false)
    }
  }

  async function refresh(id = transferId) {
    if (!clusterId || !id) {
      setMessage({kind: 'error', text: !clusterId ? 'Select a source cluster first.' : 'Enter a Transfer ID before refreshing.'})
      return
    }
    await act(async () => {
      const result = await request<Transfer>(`clusters/${encodeURIComponent(clusterId)}/hub-registration-transfers/${encodeURIComponent(id)}`, 'GET', organizationId)
      setTransfer(result)
      setTransferId(result.transferId)
      if (result.sourceHubPublicKey && result.sourceRelease && result.operatorConsent) {
        setPackageText(JSON.stringify({sourceHubPublicKey: result.sourceHubPublicKey, sourceRelease: result.sourceRelease, operatorConsent: result.operatorConsent}, null, 2))
      }
    })
  }

  async function beginTransfer() {
    if (!clusterId) {
      setMessage({kind: 'error', text: 'Select a source cluster first.'})
      return
    }
    if (!validDestinationKey) {
      setMessage({kind: 'error', text: `Paste a valid 64-character hexadecimal Destination Hub signing key ID (currently ${normalizedKeyId.length} / 64).`})
      return
    }
    await act(async () => {
      const result = await request<Transfer>(`clusters/${encodeURIComponent(clusterId)}/hub-registration-transfers`, 'POST', organizationId, {destinationHubKeyId: normalizedKeyId})
      setTransfer(result)
      setTransferId(result.transferId)
    })
  }

  async function approveSource() {
    if (!clusterId || !transferId) return
    await act(async () => {
      const result = await request<Transfer>(`clusters/${encodeURIComponent(clusterId)}/hub-registration-transfers/${encodeURIComponent(transferId)}/approve`, 'POST', organizationId, {})
      setTransfer(result)
      if (result.sourceRelease && result.sourceHubPublicKey && result.operatorConsent) {
        setPackageText(JSON.stringify({sourceHubPublicKey: result.sourceHubPublicKey, sourceRelease: result.sourceRelease, operatorConsent: result.operatorConsent}, null, 2))
      }
    })
  }

  async function importTransfer() {
    if (!fleetId || !siteId || !name.trim() || !importText.trim()) {
      setMessage({kind: 'error', text: 'Select a destination fleet and site, enter a cluster name, and paste the signed transfer package JSON.'})
      return
    }
    await act(async () => {
      let value: TransferPackage
      try { value = JSON.parse(importText) as TransferPackage } catch { throw new Error('transfer_package_is_not_valid_JSON') }
      const result = await request<{cluster: {id: string}; transfer: Transfer}>(`hub-registration-transfer-imports`, 'POST', organizationId, {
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
      const result = await request<Transfer>(`clusters/${encodeURIComponent(clusterId)}/hub-registration-transfers/${encodeURIComponent(transferId)}/authorize`, 'POST', organizationId, {})
      setTransfer(result)
    })
  }

  return <section className="card" aria-labelledby="hub-transfer-title">
    <div className="card-head">
      <div><h2 id="hub-transfer-title" className="card-title">Transfer Hub authority</h2><p className="card-description">Preserves the permanent cluster identity. Source relinquishment and destination activation each require fresh recovery MFA, a verified destination, and independent local Operator consent.</p></div>
      <ShieldAlert size={18} aria-hidden="true" />
    </div>
    <div className="card-body">
    {!canTransfer && (
      <div className="banner warning" role="status" style={{marginBottom: 14}}>
        Read-only access: requesting, approving, importing, or authorizing Hub transfers requires the <strong>administrator</strong> role.
      </div>
    )}
    {localHubKeyId && (
      <div className="banner info" role="status" style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginBottom: 14}}>
        <span>
          <strong>This Hub&apos;s Destination Signing Key ID: </strong>
          <code className="monospace" style={{wordBreak: 'break-all'}}>{localHubKeyId}</code>
          <span className="secondary-cell"> (Paste this into the source Hub when transferring a cluster here.)</span>
        </span>
        <button
          className="button small"
          type="button"
          onClick={() => { void navigator.clipboard.writeText(localHubKeyId).then(() => setCopiedLocalKey(true)) }}
        >
          {copiedLocalKey ? <Check size={13} /> : <Clipboard size={13} />}
          {copiedLocalKey ? 'Copied key ID' : 'Copy key ID'}
        </button>
      </div>
    )}
    <div className={`banner ${verification?.status === 'active' ? 'success' : 'warning'}`} role="status" style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginBottom: 14}}>
      <span>
        <strong>Recovery MFA verification: </strong>
        {verification?.status === 'active'
          ? `Active${verification.expiresAt ? ` until ${date(verification.expiresAt)}` : ''}. This session satisfies the strong-authentication policy.`
          : verification?.status === 'expired'
            ? 'Expired. Complete a fresh recovery MFA sign-in before requesting, approving, importing, or authorizing a transfer.'
            : 'Required. Complete fresh recovery MFA sign-in before mutating transfer state.'}
      </span>
      <a className={`button small ${verification?.status === 'active' ? '' : 'primary'}`} href={stepUpHref}>Sign in with recovery verification</a>
    </div>
    <div className="form-grid" style={{alignItems: 'end'}}>
      <div className="form-field">
        <label className="form-label" htmlFor="transfer-source-cluster">Source cluster</label>
        <select id="transfer-source-cluster" className="form-select" value={clusterId} onChange={event => {setClusterId(event.target.value); setTransfer(null); setTransferId(''); setPackageText(''); setMessage(null)}}>
          <option value="">Select cluster</option>
          {clusters.map(item => <option key={item.id} value={item.id}>{item.name} · {item.provider}{item.connected ? ' (Connected)' : ''}</option>)}
        </select>
      </div>
      <div className="form-field">
        <label className="form-label" htmlFor="transfer-dest-key-id">Destination Hub signing key ID <span className="secondary-cell monospace">({normalizedKeyId.length} / 64{validDestinationKey ? ' valid hex' : ''})</span></label>
        <input id="transfer-dest-key-id" className="text-input monospace" value={destinationKeyId} onChange={event => {setDestinationKeyId(normalizeHexKey(event.target.value)); setMessage(null)}} placeholder="Paste 64-character hex key ID" autoComplete="off" />
      </div>
      <div className="form-field">
        <button className="button primary" type="button" disabled={busy || !canTransfer} onClick={() => void beginTransfer()}>
          {busy ? <LoaderCircle size={14} /> : <ShieldCheck size={14} />}Request source release
        </button>
      </div>
    </div>
    <div className="form-grid" style={{marginTop: 8, alignItems: 'end'}}>
      <div className="form-field">
        <label className="form-label" htmlFor="transfer-id-input">Transfer ID</label>
        <input id="transfer-id-input" className="text-input monospace" value={transferId} onChange={event => {setTransferId(event.target.value.trim()); setMessage(null)}} placeholder="UUID auto-filled after requesting source release" autoComplete="off" />
      </div>
      <div className="form-field" style={{display: 'flex', gap: 8, flexWrap: 'wrap'}}>
        <button className="button" type="button" disabled={busy || !clusterId || !transferId} onClick={() => void refresh()}>
          {busy ? <LoaderCircle size={14} /> : <RefreshCw size={14} />}Refresh source status
        </button>
        <button className="button primary" type="button" disabled={busy || !canTransfer || !transfer || (sameInitiator && !maySelfApprove) || transfer.state !== 'PendingApproval'} onClick={() => void approveSource()}>
          {busy ? <LoaderCircle size={14} /> : <ShieldCheck size={14} />}Approve source relinquishment
        </button>
      </div>
    </div>
    {governance && <div className="banner info" role="status">Organization transfer governance: {governance.mode === 'single_owner' ? 'single-owner personal/development profile' : 'two-person approval'}{governance.enterpriseTwoPersonEnforced ? ' · deployment policy enforces two-person approval' : ''}. A transfer records and signs the selected profile for each Hub.</div>}
    {!governance && <div className="banner warning" role="status">Transfer governance could not be verified. Approval stays unavailable until the organization policy can be read.</div>}
    {governance && <p className="form-note">Change this profile only in <a className="table-link" href="/recovery/identity">Recovery Governance</a>, using fresh recovery MFA. Enterprise deployment policy cannot be overridden here.</p>}
    {transfer && <div className="banner info" role="status">{sourceCluster?.name ?? 'Cluster'} · {transfer.direction} · {transfer.state} · {transfer.approvalPolicy ?? 'governance not reported'} · transfer {transfer.transferId}.{transfer.direction === 'Source' && transfer.state === 'Relinquished' && !packageText ? ' Waiting for cluster-local Operator consent (auto-refreshing every 4s)...' : ''}</div>}
    {sameInitiator && transfer?.state === 'PendingApproval' && !maySelfApprove && <div className="banner warning" role="status">A different authorized administrator must approve source relinquishment. Single-owner approval is available only when the organization explicitly enables that profile and deployment policy permits it.</div>}
    {sameInitiator && transfer?.state === 'PendingApproval' && maySelfApprove && <div className="banner warning" role="status">You may authorize source relinquishment as the single owner after fresh recovery MFA. The local Operator must still independently consent, and the destination requires its own explicit authorization.</div>}
    {message && <div className={`banner ${message.kind === 'error' ? 'warning' : 'success'}`} role="status" style={{marginTop: 10}}>{message.text}</div>}
    {packageText && <div className="form-field" style={{marginTop: 12}}>
      <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6}}>
        <label className="form-label" htmlFor="transfer-signed-package" style={{marginBottom: 0}}>Signed transfer package for the destination Hub</label>
        <button className="button small primary" type="button" onClick={() => {void navigator.clipboard.writeText(packageText).then(() => setCopied(true))}}>
          {copied ? <Check size={14} /> : <Clipboard size={14} />}{copied ? 'Copied' : 'Copy signed package'}
        </button>
      </div>
      <textarea id="transfer-signed-package" className="form-textarea monospace" rows={8} readOnly value={packageText} />
    </div>}
    <hr style={{border: 0, borderTop: '1px solid var(--border)', margin: '20px 0'}} />
    <h3 className="card-title" style={{marginBottom: 4}}>Import at the destination Hub</h3>
    <p className="card-description" style={{marginBottom: 14}}>Import is accepted only after the source identity is relinquished and the source-signed package includes fresh local Operator consent.</p>
    <div className="form-grid">
      <div className="form-field"><label className="form-label" htmlFor="transfer-dest-fleet">Destination fleet</label><select id="transfer-dest-fleet" className="form-select" value={fleetId} onChange={event => setFleetId(event.target.value)}>{fleets.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></div>
      <div className="form-field"><label className="form-label" htmlFor="transfer-dest-site">Destination site</label><select id="transfer-dest-site" className="form-select" value={siteId} onChange={event => setSiteId(event.target.value)}>{sites.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></div>
      <div className="form-field"><label className="form-label" htmlFor="transfer-dest-name">Cluster name</label><input id="transfer-dest-name" className="text-input" value={name} onChange={event => setName(event.target.value)} maxLength={128} placeholder="gcp-community-p1" /></div>
      <div className="form-field"><label className="form-label" htmlFor="transfer-dest-provider">Provider</label><select id="transfer-dest-provider" className="form-select" value={provider} onChange={event => setProvider(event.target.value)}><option value="self-managed">Self-managed</option><option value="gke">GKE</option><option value="eks">EKS</option><option value="aks">AKS</option></select></div>
    </div>
    <div className="form-field">
      <label className="form-label" htmlFor="transfer-import-json">Signed transfer package</label>
      <textarea id="transfer-import-json" className="form-textarea monospace" rows={8} value={importText} onChange={event => setImportText(event.target.value)} placeholder="Paste the signed source release and Operator consent package" />
    </div>
    <div style={{display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 12}}>
      <button className="button primary" type="button" disabled={busy || !canTransfer} onClick={() => void importTransfer()}>{busy ? <LoaderCircle size={14} /> : <ShieldCheck size={14} />}Import transfer</button>
      {transfer?.direction === 'Destination' && <button className="button primary" type="button" disabled={busy || !canTransfer || transfer.state !== 'Imported' || (sameInitiator && !maySelfApprove)} onClick={() => void authorizeDestination()}>{busy ? <LoaderCircle size={14} /> : <ShieldCheck size={14} />}Authorize destination</button>}
    </div>
    {transfer?.direction === 'Destination' && sameInitiator && transfer.state === 'Imported' && !maySelfApprove && <div className="banner warning">Destination activation requires a different administrator unless this organization explicitly uses permitted single-owner governance.</div>}
    {transfer?.direction === 'Destination' && sameInitiator && transfer.state === 'Imported' && maySelfApprove && <div className="banner info">Fresh recovery MFA is required for destination activation. The local Operator remains an independent veto.</div>}
    <p className="form-note">After authorization, the Agent uses its separately configured destination mTLS transport. The local Operator verifies workload quiescence, cluster UID, signed approvals, trusted Hub keys, and fencing before changing the connection Lease. Maintenance remains subject to the destination policy.</p>
    <div style={{marginTop: 12}}>
      <a className="button small" href={stepUpHref}>Complete fresh recovery verification</a>
    </div>
    </div>
  </section>
}
