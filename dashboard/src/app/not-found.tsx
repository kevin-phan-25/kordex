import Link from 'next/link'
import {ArrowLeft, SearchX} from 'lucide-react'

export default function NotFound() {
  return (
    <main className="error-page">
      <div className="empty-state-icon" aria-hidden="true">
        <SearchX size={18} />
      </div>
      <div className="eyebrow">Operations / Not found</div>
      <h1 className="page-title">This record is unavailable</h1>
      <p className="page-subtitle">
        It may have been retired, removed, or belong to another organization.
      </p>
      <div style={{display: 'flex', gap: 8, marginTop: 8}}>
        <Link className="button primary" href="/overview">
          <ArrowLeft size={14} />
          Return to overview
        </Link>
        <Link className="button" href="/clusters">View clusters</Link>
      </div>
    </main>
  )
}
