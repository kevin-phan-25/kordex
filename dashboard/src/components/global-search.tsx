'use client'

import Link from 'next/link'
import {useRouter} from 'next/navigation'
import {useEffect, useId, useMemo, useRef, useState} from 'react'
import {LoaderCircle, Search} from 'lucide-react'

type Result = {kind: 'Cluster' | 'Node' | 'Pod' | 'Campaign' | 'Go to'; name: string; context: string; href: string}
type SearchResponse = {items: Result[]}

const quickDestinations: Result[] = [
  {kind: 'Go to', name: 'Fleet Overview', context: 'Health summary & attention queue', href: '/overview'},
  {kind: 'Go to', name: 'Clusters', context: 'Managed clusters & readiness', href: '/clusters'},
  {kind: 'Go to', name: 'Connect Cluster', context: 'Register and onboard a Kubernetes cluster', href: '/connect-cluster'},
  {kind: 'Go to', name: 'Nodes', context: 'Global node inventory & safety blockers', href: '/nodes'},
  {kind: 'Go to', name: 'Operations', context: 'Maintenance campaigns & approvals', href: '/campaigns'},
  {kind: 'Go to', name: 'Schedule Operation', context: 'Guided safe maintenance wizard', href: '/campaigns/new'},
  {kind: 'Go to', name: 'Workloads', context: 'Unhealthy pods, incidents & Kubernetes events', href: '/workloads'},
  {kind: 'Go to', name: 'Policies', context: 'Concurrency limits, safety policies & governance', href: '/policies'},
  {kind: 'Go to', name: 'Activity', context: 'Durable audit log & signed exports', href: '/audit'},
  {kind: 'Go to', name: 'Settings', context: 'Session, topology, RBAC & Hub transfers', href: '/settings'},
]

export function GlobalSearch() {
  const id = useId()
  const router = useRouter()
  const [query, setQuery] = useState('')
  const [items, setItems] = useState<Result[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [open, setOpen] = useState(false)
  const [activeIndex, setActiveIndex] = useState(0)
  const root = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)

  const trimmed = query.trim()

  const matchingQuick = useMemo(() => {
    if (!trimmed) return quickDestinations.slice(0, 6)
    const needle = trimmed.toLowerCase()
    return quickDestinations.filter(
      item => item.name.toLowerCase().includes(needle) || item.context.toLowerCase().includes(needle),
    ).slice(0, 4)
  }, [trimmed])

  const activeItems = useMemo(() => (trimmed.length >= 2 ? items : []), [items, trimmed.length])
  const activeError = trimmed.length >= 2 ? error : ''

  const combined = useMemo(() => {
    if (trimmed.length < 2) return matchingQuick
    return [...activeItems, ...matchingQuick]
  }, [activeItems, matchingQuick, trimmed.length])

  useEffect(() => {
    if (trimmed.length < 2) return
    const controller = new AbortController()
    const timer = setTimeout(async () => {
      setLoading(true)
      setError('')
      try {
        const response = await fetch(`/api/kordex/dashboard/search?q=${encodeURIComponent(trimmed)}`, {
          signal: controller.signal,
          cache: 'no-store',
        })
        if (!response.ok) {
          throw new Error(response.status === 403 ? 'You do not have access to these resources.' : 'Search is temporarily unavailable.')
        }
        const result = (await response.json()) as SearchResponse
        setItems(result.items ?? [])
      } catch (cause) {
        if (!controller.signal.aborted) {
          setItems([])
          setError(cause instanceof Error ? cause.message : 'Search is temporarily unavailable.')
        }
      } finally {
        if (!controller.signal.aborted) setLoading(false)
      }
    }, 200)
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [trimmed])

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setOpen(false)
        inputRef.current?.blur()
        return
      }
      const target = event.target as HTMLElement | null
      const typing = target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT' || target.isContentEditable)
      if ((event.key === 'k' && (event.metaKey || event.ctrlKey)) || (event.key === '/' && !typing && !event.metaKey && !event.ctrlKey && !event.altKey)) {
        event.preventDefault()
        inputRef.current?.focus()
        setOpen(true)
      }
    }
    function outside(event: MouseEvent) {
      if (!root.current?.contains(event.target as Node)) setOpen(false)
    }
    window.addEventListener('keydown', onKey)
    window.addEventListener('mousedown', outside)
    return () => {
      window.removeEventListener('keydown', onKey)
      window.removeEventListener('mousedown', outside)
    }
  }, [])

  function handleKeyDown(event: React.KeyboardEvent<HTMLInputElement>) {
    if (!open || combined.length === 0) return
    if (event.key === 'ArrowDown') {
      event.preventDefault()
      setActiveIndex(current => (current + 1) % combined.length)
    } else if (event.key === 'ArrowUp') {
      event.preventDefault()
      setActiveIndex(current => (current - 1 + combined.length) % combined.length)
    } else if (event.key === 'Enter' && combined[activeIndex]) {
      event.preventDefault()
      const selected = combined[activeIndex]
      setOpen(false)
      setQuery('')
      router.push(selected.href)
    }
  }

  return (
    <div className="global-search" ref={root}>
      <label className="global-search-field" htmlFor={`${id}-input`}>
        <Search size={14} aria-hidden="true" />
        <input
          ref={inputRef}
          id={`${id}-input`}
          role="combobox"
          aria-autocomplete="list"
          aria-haspopup="listbox"
          value={query}
          onFocus={() => { setOpen(true); setActiveIndex(0) }}
          onChange={event => { setQuery(event.target.value); setOpen(true); setActiveIndex(0) }}
          onKeyDown={handleKeyDown}
          placeholder="Search clusters, nodes, or jump…"
          autoComplete="off"
          aria-label="Search authorized clusters, nodes, pods, operations, or quick jump"
          aria-expanded={open}
          aria-controls={`${id}-results`}
          aria-describedby={`${id}-hint`}
        />
        {loading && trimmed.length >= 2 && <LoaderCircle size={14} className="search-spinner" aria-label="Searching" />}
        <span className="search-shortcut" aria-hidden="true">/</span>
      </label>
      <span className="sr-only" id={`${id}-hint`}>
        Press slash or Command+K to search clusters, nodes, pods, and operations, or jump to a section. Use arrow keys and Enter to navigate, Escape to close.
      </span>
      {open && (
        <div id={`${id}-results`} className="global-search-results" role="listbox" aria-label="Search results and quick navigation">
          {loading && trimmed.length >= 2 && activeItems.length === 0 && (
            <div className="global-search-message" role="status">Searching authorized inventory…</div>
          )}
          {activeError && <div className="global-search-message error" role="alert">{activeError}</div>}
          {!loading && trimmed.length >= 2 && activeItems.length === 0 && !activeError && (
            <div className="global-search-message">No matching inventory resources for &ldquo;{trimmed}&rdquo;.</div>
          )}
          {activeItems.length > 0 && <div className="global-search-group">Inventory</div>}
          {activeItems.map((item, idx) => (
            <Link
              role="option"
              aria-selected={activeIndex === idx}
              className={`global-search-result ${activeIndex === idx ? 'selected' : ''}`}
              key={`${item.kind}:${item.href}:${idx}`}
              href={item.href}
              onMouseEnter={() => setActiveIndex(idx)}
              onClick={() => { setOpen(false); setQuery('') }}
            >
              <span className="global-search-kind">{item.kind}</span>
              <span className="global-search-copy">
                <strong>{item.name}</strong>
                <small>{item.context}</small>
              </span>
            </Link>
          ))}
          {matchingQuick.length > 0 && (
            <>
              <div className="global-search-group">Quick navigation</div>
              {matchingQuick.map((item, idx) => {
                const fullIdx = trimmed.length >= 2 ? activeItems.length + idx : idx
                return (
                  <Link
                    role="option"
                    aria-selected={activeIndex === fullIdx}
                    className={`global-search-result ${activeIndex === fullIdx ? 'selected' : ''}`}
                    key={`quick:${item.href}`}
                    href={item.href}
                    onMouseEnter={() => setActiveIndex(fullIdx)}
                    onClick={() => { setOpen(false); setQuery('') }}
                  >
                    <span className="global-search-kind">{item.kind}</span>
                    <span className="global-search-copy">
                      <strong>{item.name}</strong>
                      <small>{item.context}</small>
                    </span>
                  </Link>
                )
              })}
            </>
          )}
          <div className="global-search-foot">
            <span>Scoped to your organization</span>
            <span className="monospace">↑↓ · Enter · Esc</span>
          </div>
        </div>
      )}
    </div>
  )
}
