'use client'
import {useState} from 'react'
import {useRouter} from 'next/navigation'
import {Check, LoaderCircle, Pause, Play, Trash2} from 'lucide-react'
import {explainCampaignControlAvailability} from '../lib/safety-visibility'

export function CampaignControls({
  campaign,
  role,
  organizationID,
}: {
  campaign: {id: string; phase: string; revision: number; progress: {failedAttempts: number}}
  role: string
  organizationID: string
}) {
  const router = useRouter()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const op = role === 'operator' || role === 'administrator'
  const canResume = op || role === 'approver'
  const base = `/api/kordex/campaigns/${campaign.id}`
  const availability = explainCampaignControlAvailability(campaign, role)

  async function act(action: string) {
    setBusy(true)
    setError('')
    try {
      const response = await fetch(`${base}/${action}`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-kordex-expected-organization': organizationID,
        },
        body: JSON.stringify({
          revision: campaign.revision,
          ...(action === 'resume' ? {acknowledgedFailures: campaign.progress.failedAttempts} : {}),
        }),
      })
      if (!response.ok) {
        const body = await response.json().catch(() => ({error: 'request_failed'}))
        throw new Error(
          response.status === 409
            ? 'Campaign changed elsewhere. Reload and review the current state.'
            : body.error ?? 'request_failed',
        )
      }
      router.refresh()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Request failed')
    } finally {
      setBusy(false)
    }
  }

  const button = (action: string, label: string, tone = 'button', Icon?: typeof Check) => (
    <button type="button" className={tone} disabled={busy} onClick={() => act(action)}>
      {busy ? <LoaderCircle size={13} /> : Icon && <Icon size={13} />} {label}
    </button>
  )

  const showPause = ['Scheduled', 'Running'].includes(campaign.phase) && op
  const showResume = campaign.phase === 'Paused' && canResume
  const showCancel = !['Draft', 'Cancelled', 'Failed', 'Succeeded', 'CompletedWithFailures', 'Cancelling'].includes(campaign.phase) && op

  return (
    <div>
      {(showPause || showResume || showCancel) ? (
        <div style={{display: 'flex', gap: 8, flexWrap: 'wrap'}}>
          {showPause && button('pause', 'Pause', 'button', Pause)}
          {showResume && button('resume', 'Resume', 'button', Play)}
          {showCancel && button('cancel', 'Cancel campaign', 'button danger', Trash2)}
        </div>
      ) : (
        <div className="secondary-cell" role="status" data-testid="campaign-controls-unavailable">
          <strong>Controls unavailable ({availability.classification}):</strong> {availability.why} Missing prerequisite: {availability.missingPrerequisite}. Next step: {availability.nextStep}
        </div>
      )}
      {error && (
        <div className="banner error" role="alert" style={{marginTop: 8}}>
          {error}
        </div>
      )}
    </div>
  )
}
