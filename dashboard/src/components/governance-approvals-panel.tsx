'use client'

import {FormEvent, useEffect, useState} from 'react'
import {useRouter} from 'next/navigation'
import {Ban, CheckCircle2, KeyRound, LoaderCircle, RefreshCw, ShieldCheck} from 'lucide-react'
import {Status} from './status'
import type {
  Cluster,
  RecoveryOperatorKeyRecord,
  RegistrationRetirement,
  Role,
} from '../lib/types'
import {date, shortID} from '../lib/format'

type RecoveryVerification = {status: 'active' | 'required' | 'expired'; expiresAt?: string}

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

export function GovernanceApprovalsPanel({
  organizationID,
  role,
  clusters,
  initialRetirementId = '',
  initialRotationId = '',
}: {
  organizationID: string
  role: Role
  clusters: Cluster[]
  initialRetirementId?: string
  initialRotationId?: string
}) {
  const router = useRouter()
  const canAdmin = role === 'administrator'
  const canApproveRetirement = role === 'approver' || role === 'administrator'

  const [verification, setVerification] = useState<RecoveryVerification | null>(null)
  const [selectedClusterId, setSelectedClusterId] = useState(clusters[0]?.id ?? '')

  // Recovery operator keys (GET / PUT)
  const [keys, setKeys] = useState<RecoveryOperatorKeyRecord[] | null>(null)
  const [keysBusy, setKeysBusy] = useState(false)
  const [registerPublicKeyPem, setRegisterPublicKeyPem] = useState('')
  const [keyStatus, setKeyStatus] = useState<{kind: 'success' | 'error'; text: string} | null>(null)

  // Registration retirement inspect / approve / reject
  const [retirementIdDraft, setRetirementIdDraft] = useState<string | null>(null)
  const retirementId = retirementIdDraft ?? initialRetirementId
  const [retirement, setRetirement] = useState<RegistrationRetirement | null>(null)
  const [retirementRejectReason, setRetirementRejectReason] = useState('')
  const [retirementBusy, setRetirementBusy] = useState(false)
  const [retirementStatus, setRetirementStatus] = useState<{kind: 'success' | 'error'; text: string} | null>(null)

  // Recovery operator key rotation approve / reject
  const [rotationIdDraft, setRotationIdDraft] = useState<string | null>(null)
  const rotationId = rotationIdDraft ?? initialRotationId
  const [rotationBusy, setRotationBusy] = useState(false)
  const [rotationStatus, setRotationStatus] = useState<{kind: 'success' | 'error'; text: string} | null>(null)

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
    window.addEventListener('focus', loadVerification)
    return () => { active = false; window.removeEventListener('focus', loadVerification) }
  }, [])

  const headers = {
    'content-type': 'application/json',
    'x-kordex-expected-organization': organizationID,
  }
  const stepUpHref = `/api/auth/login?step_up=1&return_to=${encodeURIComponent('/settings/admin?tab=clusters')}`

  async function loadRecoveryKeys() {
    if (!selectedClusterId) return
    setKeysBusy(true)
    setKeyStatus(null)
    try {
      const response = await fetch(`/api/kordex/clusters/${encodeURIComponent(selectedClusterId)}/registration-recovery-operator-keys`, {cache: 'no-store'})
      const payload = await response.json().catch(() => ({})) as {items?: RecoveryOperatorKeyRecord[]; error?: string}
      if (!response.ok) {
        setKeyStatus({kind: 'error', text: `Failed to load recovery operator keys (${payload.error ?? response.status}).`})
        return
      }
      setKeys(payload.items ?? [])
    } catch {
      setKeyStatus({kind: 'error', text: 'Failed to load recovery operator keys.'})
    } finally {
      setKeysBusy(false)
    }
  }

  async function registerInitialRecoveryKey(event: FormEvent) {
    event.preventDefault()
    if (!canAdmin || !selectedClusterId || !registerPublicKeyPem.trim()) return
    setKeysBusy(true)
    setKeyStatus(null)
    try {
      const response = await fetch(`/api/kordex/clusters/${encodeURIComponent(selectedClusterId)}/registration-recovery-operator-key`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({publicKeyPem: registerPublicKeyPem.trim()}),
        cache: 'no-store',
      })
      const payload = await response.json().catch(() => ({})) as {keyId?: string; error?: string}
      if (!response.ok) {
        setKeyStatus({kind: 'error', text: `Registration rejected (${payload.error ?? response.status}).`})
        return
      }
      setRegisterPublicKeyPem('')
      setKeyStatus({kind: 'success', text: `Registered recovery operator public key ${payload.keyId ? shortID(payload.keyId) : ''}.`})
      await loadRecoveryKeys()
      router.refresh()
    } catch {
      setKeyStatus({kind: 'error', text: 'Failed to register recovery operator public key.'})
    } finally {
      setKeysBusy(false)
    }
  }

  async function inspectRetirement() {
    if (!selectedClusterId || !UUID_PATTERN.test(retirementId.trim())) {
      setRetirementStatus({kind: 'error', text: 'Select a cluster and enter a valid Retirement UUID.'})
      return
    }
    setRetirementBusy(true)
    setRetirementStatus(null)
    try {
      const response = await fetch(`/api/kordex/clusters/${encodeURIComponent(selectedClusterId)}/registration-retirements/${encodeURIComponent(retirementId.trim())}`, {cache: 'no-store'})
      const payload = await response.json().catch(() => ({})) as RegistrationRetirement & {error?: string}
      if (!response.ok) {
        setRetirement(null)
        setRetirementStatus({kind: 'error', text: `Retirement lookup failed (${payload.error ?? response.status}).`})
        return
      }
      setRetirement(payload)
      setRetirementStatus({kind: 'success', text: `Loaded retirement ${shortID(payload.id)} (${payload.state}).`})
    } catch {
      setRetirementStatus({kind: 'error', text: 'Failed to load retirement record.'})
    } finally {
      setRetirementBusy(false)
    }
  }

  async function decideRetirement(decision: 'approve' | 'reject') {
    if (!canApproveRetirement || !selectedClusterId || !UUID_PATTERN.test(retirementId.trim())) return
    if (decision === 'reject' && !retirementRejectReason.trim()) {
      setRetirementStatus({kind: 'error', text: 'Enter a rejection reason before rejecting a retirement.'})
      return
    }
    setRetirementBusy(true)
    setRetirementStatus(null)
    try {
      const response = await fetch(`/api/kordex/clusters/${encodeURIComponent(selectedClusterId)}/registration-retirements/${encodeURIComponent(retirementId.trim())}/${decision}`, {
        method: 'POST',
        headers,
        body: JSON.stringify(decision === 'reject' ? {reason: retirementRejectReason.trim()} : {}),
        cache: 'no-store',
      })
      const payload = await response.json().catch(() => ({})) as RegistrationRetirement & {error?: string; status?: string}
      if (!response.ok) {
        setRetirementStatus({kind: 'error', text: `Retirement ${decision} rejected (${payload.error ?? response.status}).`})
        return
      }
      if (decision === 'approve' && payload.id) setRetirement(payload)
      else setRetirement(current => (current ? {...current, state: 'Rejected', rejectionReason: retirementRejectReason.trim()} : null))
      setRetirementRejectReason('')
      setRetirementStatus({kind: 'success', text: `Retirement ${shortID(retirementId.trim())} ${decision === 'approve' ? 'approved' : 'rejected'}.`})
      router.refresh()
    } catch {
      setRetirementStatus({kind: 'error', text: `Failed to ${decision} retirement.`})
    } finally {
      setRetirementBusy(false)
    }
  }

  async function decideRotation(decision: 'approve' | 'reject') {
    if (!canAdmin || !selectedClusterId || !UUID_PATTERN.test(rotationId.trim())) {
      setRotationStatus({kind: 'error', text: 'Select a cluster and enter a valid Rotation UUID.'})
      return
    }
    setRotationBusy(true)
    setRotationStatus(null)
    try {
      const response = await fetch(`/api/kordex/clusters/${encodeURIComponent(selectedClusterId)}/registration-recovery-operator-key-rotations/${encodeURIComponent(rotationId.trim())}/${decision}`, {
        method: 'POST',
        headers,
        body: JSON.stringify({}),
        cache: 'no-store',
      })
      const payload = await response.json().catch(() => ({})) as {error?: string; state?: string; newKeyId?: string}
      if (!response.ok) {
        setRotationStatus({kind: 'error', text: `Key rotation ${decision} rejected (${payload.error ?? response.status}).`})
        return
      }
      setRotationStatus({kind: 'success', text: `Recovery key rotation ${shortID(rotationId.trim())} ${decision === 'approve' ? 'approved' : 'rejected'}${payload.newKeyId ? ` (new key ${shortID(payload.newKeyId)})` : ''}.`})
      router.refresh()
    } catch {
      setRotationStatus({kind: 'error', text: `Failed to ${decision} key rotation.`})
    } finally {
      setRotationBusy(false)
    }
  }

  return (
    <section className="card" style={{marginBottom: 16}} aria-labelledby="governance-review-title">
      <div className="card-head">
        <div>
          <h2 className="card-title" id="governance-review-title">Two-person governance review &amp; recovery operator keys</h2>
          <div className="card-description">
            Inspect cluster recovery operator keys, register an initial key, and approve or reject two-person registration retirements and recovery key rotations.
          </div>
        </div>
        <ShieldCheck size={16} aria-hidden="true" />
      </div>
      <div className="card-body">
        <div className={`banner ${verification?.status === 'active' ? 'success' : 'warning'}`} role="status" style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginBottom: 14}}>
          <span>
            <strong>Recovery MFA verification: </strong>
            {verification?.status === 'active'
              ? `Active${verification.expiresAt ? ` until ${date(verification.expiresAt)}` : ''}.`
              : 'Required for single-owner key rotation approvals and high-assurance recovery mutations.'}
          </span>
          <a className={`button small ${verification?.status === 'active' ? '' : 'primary'}`} href={stepUpHref}>
            Sign in with recovery verification
          </a>
        </div>

        <div className="form-field" style={{maxWidth: 420}}>
          <label className="form-label" htmlFor="gov-cluster-select">Target cluster</label>
          <select
            id="gov-cluster-select"
            className="form-select"
            value={selectedClusterId}
            onChange={event => {
              setSelectedClusterId(event.target.value)
              setKeys(null)
              setRetirement(null)
            }}
          >
            <option value="">Select cluster…</option>
            {clusters.map(c => (
              <option key={c.id} value={c.id}>{c.name} ({shortID(c.id)})</option>
            ))}
          </select>
        </div>

        <div className="grid-equal" style={{marginTop: 14}}>
          {/* 1. Recovery Operator Keys */}
          <div className="safety-check-card">
            <div className="safety-check-head">
              <strong>Recovery operator keys</strong>
              <button type="button" className="button small" disabled={!selectedClusterId || keysBusy} onClick={() => void loadRecoveryKeys()}>
                {keysBusy ? <LoaderCircle size={12} className="spin" /> : <RefreshCw size={12} />}
                Load keys
              </button>
            </div>
            <div className="secondary-cell" style={{marginBottom: 8}}>
              Public Ed25519 keys authorized to sign cluster-local recovery &amp; retirement receipts.
            </div>
            {keys && (
              keys.length > 0 ? (
                <ul className="secondary-cell monospace" style={{margin: '0 0 10px', paddingLeft: 18}}>
                  {keys.map(k => (
                    <li key={k.keyId}>{shortID(k.keyId)} · {k.state}{k.activatedAt ? ` · active ${date(k.activatedAt)}` : ''}</li>
                  ))}
                </ul>
              ) : (
                <div className="secondary-cell" style={{marginBottom: 8}}>No recovery operator keys registered yet.</div>
              )
            )}
            {canAdmin && (
              <form onSubmit={registerInitialRecoveryKey}>
                <label className="form-label" htmlFor="gov-register-key-pem">Register initial public key (PKIX PEM)</label>
                <textarea
                  id="gov-register-key-pem"
                  className="form-textarea monospace"
                  rows={3}
                  value={registerPublicKeyPem}
                  onChange={e => setRegisterPublicKeyPem(e.target.value)}
                  placeholder="-----BEGIN PUBLIC KEY-----"
                  disabled={!selectedClusterId || keysBusy}
                />
                <button type="submit" className="button small primary" style={{marginTop: 8}} disabled={!selectedClusterId || keysBusy || !registerPublicKeyPem.trim()}>
                  <KeyRound size={12} />Register key
                </button>
              </form>
            )}
            {keyStatus && <div className={`banner ${keyStatus.kind}`} role="status" style={{marginTop: 8, marginBottom: 0}}>{keyStatus.text}</div>}
          </div>

          {/* 2. Registration Retirement Review */}
          <div className="safety-check-card">
            <div className="safety-check-head">
              <strong>Registration retirement review</strong>
              <Status value={retirement?.state ?? 'Pending'} label={retirement?.state ?? 'Lookup by ID'} />
            </div>
            <div className="form-field" style={{marginBottom: 8}}>
              <label className="form-label" htmlFor="gov-retirement-id">Retirement UUID</label>
              <div style={{display: 'flex', gap: 6}}>
                <input
                  id="gov-retirement-id"
                  className="text-input monospace"
                  value={retirementId}
                  onChange={e => setRetirementIdDraft(e.target.value)}
                  placeholder="Paste retirement UUID"
                />
                <button type="button" className="button small" disabled={!selectedClusterId || retirementBusy} onClick={() => void inspectRetirement()}>
                  Inspect
                </button>
              </div>
            </div>
            {retirement && (
              <div className="secondary-cell" style={{marginBottom: 8}}>
                <div>State: <strong>{retirement.state}</strong> · Initiated by {retirement.initiatedBy ?? '—'}</div>
                {retirement.reason && <div>Reason: {retirement.reason}</div>}
                {retirement.recoveryOperatorKeyId && <div className="monospace">Key: {shortID(retirement.recoveryOperatorKeyId)}</div>}
              </div>
            )}
            {canApproveRetirement && (
              <div style={{display: 'flex', flexDirection: 'column', gap: 6}}>
                <input
                  className="text-input"
                  value={retirementRejectReason}
                  onChange={e => setRetirementRejectReason(e.target.value)}
                  placeholder="Rejection reason (required only to reject)"
                  aria-label="Retirement rejection reason"
                />
                <div style={{display: 'flex', gap: 6, flexWrap: 'wrap'}}>
                  <button type="button" className="button small primary" disabled={!selectedClusterId || retirementBusy || !UUID_PATTERN.test(retirementId.trim())} onClick={() => void decideRetirement('approve')}>
                    <CheckCircle2 size={12} />Approve retirement
                  </button>
                  <button type="button" className="button small danger" disabled={!selectedClusterId || retirementBusy || !UUID_PATTERN.test(retirementId.trim()) || !retirementRejectReason.trim()} onClick={() => void decideRetirement('reject')}>
                    <Ban size={12} />Reject retirement
                  </button>
                </div>
              </div>
            )}
            {retirementStatus && <div className={`banner ${retirementStatus.kind}`} role="status" style={{marginTop: 8, marginBottom: 0}}>{retirementStatus.text}</div>}
          </div>

          {/* 3. Recovery Operator Key Rotation Review */}
          <div className="safety-check-card">
            <div className="safety-check-head">
              <strong>Recovery key rotation approval</strong>
              <span className="secondary-cell">Administrator</span>
            </div>
            <div className="secondary-cell" style={{marginBottom: 8}}>
              Approve or reject a pending recovery receipt key rotation initiated by another administrator (or single-owner with fresh recovery MFA).
            </div>
            <div className="form-field" style={{marginBottom: 8}}>
              <label className="form-label" htmlFor="gov-rotation-id">Rotation UUID</label>
              <input
                id="gov-rotation-id"
                className="text-input monospace"
                value={rotationId}
                onChange={e => setRotationIdDraft(e.target.value)}
                placeholder="Paste rotation UUID"
              />
            </div>
            {canAdmin && (
              <div style={{display: 'flex', gap: 6, flexWrap: 'wrap'}}>
                <button type="button" className="button small primary" disabled={!selectedClusterId || rotationBusy || !UUID_PATTERN.test(rotationId.trim())} onClick={() => void decideRotation('approve')}>
                  <CheckCircle2 size={12} />Approve rotation
                </button>
                <button type="button" className="button small danger" disabled={!selectedClusterId || rotationBusy || !UUID_PATTERN.test(rotationId.trim())} onClick={() => void decideRotation('reject')}>
                  <Ban size={12} />Reject rotation
                </button>
              </div>
            )}
            {rotationStatus && <div className={`banner ${rotationStatus.kind}`} role="status" style={{marginTop: 8, marginBottom: 0}}>{rotationStatus.text}</div>}
          </div>
        </div>
      </div>
    </section>
  )
}
