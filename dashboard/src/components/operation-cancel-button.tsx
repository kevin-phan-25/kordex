'use client'

import {useState} from 'react'
import {useRouter} from 'next/navigation'
import {Ban, LoaderCircle} from 'lucide-react'

const TERMINAL_PHASES = new Set(['Succeeded', 'Failed', 'Cancelled', 'Completed'])

export function isOperationCancellable(phase: string, cancelRequestedAt: string | null | undefined, role: string): boolean {
  if (role !== 'operator' && role !== 'administrator') return false
  if (cancelRequestedAt) return false
  return !TERMINAL_PHASES.has(phase)
}

export function OperationCancelButton({
  clusterId,
  operationId,
  organizationId,
  phase,
  cancelRequestedAt,
  role,
}: {
  clusterId: string
  operationId: string
  organizationId: string
  phase: string
  cancelRequestedAt?: string | null
  role: string
}) {
  const router = useRouter()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [requested, setRequested] = useState(Boolean(cancelRequestedAt))

  if (requested) {
    return <span className="secondary-cell">Cancel requested</span>
  }
  if (!isOperationCancellable(phase, cancelRequestedAt, role)) {
    return null
  }

  async function cancelOperation() {
    setBusy(true)
    setError('')
    try {
      const response = await fetch(
        `/api/kordex/clusters/${encodeURIComponent(clusterId)}/operations/${encodeURIComponent(operationId)}/cancel`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-kordex-expected-organization': organizationId,
          },
          body: JSON.stringify({}),
          cache: 'no-store',
        },
      )
      const data = await response.json().catch(() => ({})) as {error?: string}
      if (!response.ok) {
        setError(data.error ?? `cancel_failed_${response.status}`)
        return
      }
      setRequested(true)
      router.refresh()
    } catch {
      setError('cancel_request_failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div style={{display: 'flex', flexDirection: 'column', gap: 4}}>
      <button
        type="button"
        className="button small danger"
        disabled={busy}
        onClick={() => void cancelOperation()}
      >
        {busy ? <LoaderCircle size={12} className="spin" /> : <Ban size={12} />}
        Cancel op
      </button>
      {error && <span className="secondary-cell" role="alert">Rejected ({error})</span>}
    </div>
  )
}
