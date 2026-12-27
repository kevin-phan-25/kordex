'use client'

import Link from 'next/link'
import {useEffect} from 'react'
import {AlertTriangle, RefreshCw} from 'lucide-react'

export default function ErrorPage({error, reset}: {error: Error & {digest?: string}; reset: () => void}) {
  useEffect(() => {
    console.error('Dashboard route failed', error.digest)
  }, [error.digest])

  return (
    <main className="error-page">
      <div className="empty-state-icon" aria-hidden="true">
        <AlertTriangle size={18} />
      </div>
      <div className="eyebrow">Operations / Request failed</div>
      <h1 className="page-title">This view could not load</h1>
      <p className="page-subtitle">
        The management API request failed. Your last change may not have been saved. Refresh to verify current state; missing data is never assumed healthy.
      </p>
      <div style={{display: 'flex', gap: 8, marginTop: 8, flexWrap: 'wrap', justifyContent: 'center'}}>
        <button className="button primary" type="button" onClick={() => reset()}>
          <RefreshCw size={14} />
          Retry view
        </button>
        <Link className="button" href="/overview">Return to overview</Link>
      </div>
      <details style={{marginTop: 14, color: 'var(--muted)', fontSize: 11.5}}>
        <summary style={{cursor: 'pointer'}}>Technical details</summary>
        <p className="monospace" style={{marginTop: 6}}>Request reference: {error.digest ?? 'not available'}</p>
      </details>
    </main>
  )
}
