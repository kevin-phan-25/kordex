'use client'

import Link from 'next/link'
import {useMemo, useState} from 'react'
import {ArrowDown, ArrowRight, ArrowUp, ArrowUpDown, Plus, Search, Server} from 'lucide-react'
import {Status} from './status'
import {EmptyState, ModeBadge} from './ui'
import {date, relative, shortID} from '../lib/format'

export type ClusterRow = {
  id: string
  name: string
  provider: string
  distribution: string
  kubernetesVersion: string
  connected: boolean
  agentIdentityStatus?: string
  agentRenewalStatus?: string
  observedAt?: string | null
  mode: 'observe' | 'maintenance' | 'unknown'
  readyNodes?: number
  totalNodes?: number
  issueNodes?: number
  nodeReadinessStatus?: 'Healthy' | 'Degraded' | 'Unknown' | 'Partial'
  nodeReadinessLabel?: string
  nodeReadinessDetail?: string
  nodeEvidenceComplete?: boolean
  activeOperations: number
  capabilitiesSummary: string[]
}

type SortKey = 'name' | 'connected' | 'nodes' | 'version' | 'observedAt'

function ClusterSortIcon({active, dir}: {active: boolean; dir: 'asc' | 'desc'}) {
  if (!active) return <ArrowUpDown size={11} aria-hidden="true" />
  return dir === 'asc' ? <ArrowUp size={11} aria-hidden="true" /> : <ArrowDown size={11} aria-hidden="true" />
}

export function ClustersTable({
  rows,
  initialSearch = '',
  partialInventory = false,
  authoritativeClusterTotal,
}: {
  rows: ClusterRow[]
  initialSearch?: string
  partialInventory?: boolean
  authoritativeClusterTotal?: number
}) {
  const [search, setSearch] = useState(initialSearch)
  const [statusFilter, setStatusFilter] = useState<'all' | 'connected' | 'disconnected' | 'attention'>('all')
  const [providerFilter, setProviderFilter] = useState('')
  const [modeFilter, setModeFilter] = useState('')
  const [sortKey, setSortKey] = useState<SortKey>('name')
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc')
  const [page, setPage] = useState(0)
  const pageSize = 25

  const providers = useMemo(
    () => Array.from(new Set(rows.map(r => r.provider || 'Unknown'))).sort(),
    [rows],
  )

  const counts = useMemo(() => ({
    all: rows.length,
    connected: rows.filter(r => r.connected).length,
    disconnected: rows.filter(r => !r.connected).length,
    attention: rows.filter(r => !r.connected || (r.agentIdentityStatus && r.agentIdentityStatus !== 'Valid') || (r.issueNodes ?? 0) > 0 || r.nodeEvidenceComplete === false).length,
  }), [rows])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    const list = rows.filter(row => {
      if (statusFilter === 'connected' && !row.connected) return false
      if (statusFilter === 'disconnected' && row.connected) return false
      if (statusFilter === 'attention') {
        const needsAttention = !row.connected || (row.agentIdentityStatus && row.agentIdentityStatus !== 'Valid') || (row.issueNodes ?? 0) > 0 || row.nodeEvidenceComplete === false
        if (!needsAttention) return false
      }
      if (providerFilter && (row.provider || 'Unknown') !== providerFilter) return false
      if (modeFilter && row.mode !== modeFilter) return false
      if (q) {
        const hay = `${row.name} ${row.id} ${row.provider} ${row.distribution} ${row.kubernetesVersion} ${row.capabilitiesSummary.join(' ')}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })

    const sorted = [...list].sort((a, b) => {
      let cmp = 0
      if (sortKey === 'name') cmp = a.name.localeCompare(b.name)
      else if (sortKey === 'connected') cmp = Number(b.connected) - Number(a.connected)
      else if (sortKey === 'nodes') cmp = (a.totalNodes ?? -1) - (b.totalNodes ?? -1)
      else if (sortKey === 'version') cmp = (a.kubernetesVersion || '').localeCompare(b.kubernetesVersion || '')
      else if (sortKey === 'observedAt') {
        const ta = a.observedAt ? Date.parse(a.observedAt) : 0
        const tb = b.observedAt ? Date.parse(b.observedAt) : 0
        cmp = ta - tb
      }
      return sortDir === 'asc' ? cmp : -cmp
    })
    return sorted
  }, [rows, search, statusFilter, providerFilter, modeFilter, sortKey, sortDir])

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize))
  const safePage = Math.min(page, totalPages - 1)
  const visible = filtered.slice(safePage * pageSize, (safePage + 1) * pageSize)

  function toggleSort(nextKey: SortKey) {
    if (sortKey === nextKey) setSortDir(d => (d === 'asc' ? 'desc' : 'asc'))
    else {
      setSortKey(nextKey)
      setSortDir('asc')
    }
    setPage(0)
  }

  return (
    <>
      <div className="filter-chips" role="group" aria-label="Cluster status filters">
        {(
          [
            ['all', partialInventory ? 'Loaded clusters' : 'All clusters', counts.all],
            ['connected', 'Connected', counts.connected],
            ['disconnected', 'Disconnected / stale', counts.disconnected],
            ['attention', 'Needs attention', counts.attention],
          ] as const
        ).map(([key, label, count]) => (
          <button
            key={key}
            type="button"
            className={`filter-chip ${statusFilter === key ? 'active' : ''}`}
            aria-pressed={statusFilter === key}
            onClick={() => { setStatusFilter(key); setPage(0) }}
          >
            <span>{label}</span>
            <span className="filter-chip-count">{count}</span>
          </button>
        ))}
      </div>

      <div className="toolbar">
        <label className="search" htmlFor="clusters-search">
          <Search size={14} aria-hidden="true" />
          <input
            id="clusters-search"
            value={search}
            onChange={e => { setSearch(e.target.value); setPage(0) }}
            placeholder="Filter by cluster name, provider, distribution, or version…"
          />
        </label>
        <label className="sr-only" htmlFor="clusters-provider">Provider</label>
        <select
          id="clusters-provider"
          className="select"
          value={providerFilter}
          onChange={e => { setProviderFilter(e.target.value); setPage(0) }}
        >
          <option value="">All providers</option>
          {providers.map(p => <option key={p} value={p}>{p}</option>)}
        </select>
        <label className="sr-only" htmlFor="clusters-mode">Operating mode</label>
        <select
          id="clusters-mode"
          className="select"
          value={modeFilter}
          onChange={e => { setModeFilter(e.target.value); setPage(0) }}
        >
          <option value="">All modes</option>
          <option value="observe">Observe-only</option>
          <option value="maintenance">Maintenance-capable</option>
          <option value="unknown">Mode unknown</option>
        </select>
        {(search || statusFilter !== 'all' || providerFilter || modeFilter) && (
          <button
            type="button"
            className="button small ghost"
            onClick={() => {
              setSearch('')
              setStatusFilter('all')
              setProviderFilter('')
              setModeFilter('')
              setPage(0)
            }}
          >
            Reset
          </button>
        )}
      </div>

      <section className="card">
        <div className="table-wrap">
          {visible.length > 0 ? (
            <table>
              <thead>
                <tr>
                  <th>
                    <button type="button" className={`sort-button ${sortKey === 'name' ? 'active' : ''}`} onClick={() => toggleSort('name')}>
                      Cluster <ClusterSortIcon active={sortKey === 'name'} dir={sortDir} />
                    </button>
                  </th>
                  <th>
                    <button type="button" className={`sort-button ${sortKey === 'connected' ? 'active' : ''}`} onClick={() => toggleSort('connected')}>
                      Connectivity &amp; identity <ClusterSortIcon active={sortKey === 'connected'} dir={sortDir} />
                    </button>
                  </th>
                  <th>Mode &amp; capabilities</th>
                  <th>
                    <button type="button" className={`sort-button ${sortKey === 'nodes' ? 'active' : ''}`} onClick={() => toggleSort('nodes')}>
                      Nodes <ClusterSortIcon active={sortKey === 'nodes'} dir={sortDir} />
                    </button>
                  </th>
                  <th>
                    <button type="button" className={`sort-button ${sortKey === 'version' ? 'active' : ''}`} onClick={() => toggleSort('version')}>
                      Kubernetes <ClusterSortIcon active={sortKey === 'version'} dir={sortDir} />
                    </button>
                  </th>
                  <th>
                    <button type="button" className={`sort-button ${sortKey === 'observedAt' ? 'active' : ''}`} onClick={() => toggleSort('observedAt')}>
                      Last report <ClusterSortIcon active={sortKey === 'observedAt'} dir={sortDir} />
                    </button>
                  </th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {visible.map(cluster => (
                  <tr key={cluster.id}>
                    <td>
                      <Link className="primary-cell row-link" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>
                        {cluster.name}
                      </Link>
                      <div className="secondary-cell monospace">
                        {cluster.distribution || 'Distribution unverified'}
                        {cluster.provider && !cluster.distribution.toLowerCase().includes(cluster.provider.toLowerCase()) ? ` · ${cluster.provider}` : ''}
                        {' · '}{shortID(cluster.id)}
                      </div>
                    </td>
                    <td>
                      <div style={{display: 'flex', flexWrap: 'wrap', gap: 5, alignItems: 'center'}}>
                        <Status value={cluster.connected ? 'Connected' : 'Disconnected'} />
                        {cluster.agentIdentityStatus && cluster.agentIdentityStatus !== 'Valid' && (
                          <Status value={cluster.agentIdentityStatus} />
                        )}
                        {cluster.agentRenewalStatus && !['Valid', 'NotConfigured', 'Unknown'].includes(cluster.agentRenewalStatus) && (
                          <Status value={cluster.agentRenewalStatus} />
                        )}
                      </div>
                      {cluster.agentIdentityStatus === 'Expired' && cluster.agentRenewalStatus !== 'RenewalPending' && (
                        <div className="secondary-cell" style={{marginTop: 4}}>
                          <Link className="table-link" href={`/recovery/identity?clusterId=${encodeURIComponent(cluster.id)}`}>
                            Recover expired identity →
                          </Link>
                        </div>
                      )}
                      {cluster.agentRenewalStatus === 'RenewalPending' && (
                        <div className="secondary-cell" style={{marginTop: 3}}>
                          Communication key expired; reconnecting Agent renews automatically.
                        </div>
                      )}
                    </td>
                    <td>
                      <div style={{display: 'flex', flexWrap: 'wrap', gap: 5, alignItems: 'center'}}>
                        <ModeBadge mode={cluster.mode} />
                        {cluster.activeOperations > 0 && (
                          <Status value="Active" label={`${cluster.activeOperations} op${cluster.activeOperations === 1 ? '' : 's'}`} />
                        )}
                      </div>
                      {cluster.capabilitiesSummary.length > 0 && (
                        <div className="secondary-cell monospace" style={{marginTop: 3}}>
                          {cluster.capabilitiesSummary.slice(0, 2).join(' · ')}
                        </div>
                      )}
                    </td>
                    <td className="table-nowrap">
                      {!cluster.connected ? (
                        <>
                          <span className="primary-cell monospace">Unknown</span>
                          <div className="secondary-cell">
                            {cluster.totalNodes !== undefined ? `${cluster.totalNodes} last reported (stale)` : 'Disconnected'}
                          </div>
                        </>
                      ) : cluster.nodeEvidenceComplete === false ? (
                        <>
                          <div style={{display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap'}}>
                            <Status value={cluster.nodeReadinessStatus === 'Degraded' ? 'Degraded' : 'Warning'} label={cluster.nodeReadinessStatus === 'Degraded' ? 'Issues (partial)' : 'Partial'} />
                            <span className="primary-cell monospace">{cluster.nodeReadinessLabel ?? `${cluster.readyNodes ?? 0} known Ready (incomplete)`}</span>
                          </div>
                          <div className="secondary-cell" style={{whiteSpace: 'normal', maxWidth: 260}}>
                            {cluster.nodeReadinessDetail ?? 'Partial node inventory — unobserved nodes may be NotReady or stale'}
                          </div>
                        </>
                      ) : cluster.totalNodes !== undefined ? (
                        <>
                          <span className="primary-cell monospace">
                            {cluster.readyNodes !== undefined ? `${cluster.readyNodes} / ${cluster.totalNodes}` : cluster.totalNodes}
                          </span>
                          <div className="secondary-cell">
                            {(cluster.issueNodes ?? 0) > 0 ? `${cluster.issueNodes} needing attention` : (cluster.nodeReadinessDetail ?? 'Ready')}
                          </div>
                        </>
                      ) : (
                        <span className="secondary-cell">—</span>
                      )}
                    </td>
                    <td className="monospace table-nowrap">{cluster.kubernetesVersion || 'Unknown'}</td>
                    <td className="table-nowrap">
                      <div>{relative(cluster.observedAt)}</div>
                      <div className="secondary-cell monospace">{date(cluster.observedAt)}</div>
                    </td>
                    <td style={{textAlign: 'right'}} className="table-nowrap">
                      <Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>
                        Inspect <ArrowRight size={12} />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <EmptyState
              title={rows.length === 0 ? 'No clusters connected' : 'No clusters match these filters'}
              description={
                rows.length === 0
                  ? 'Connect an existing Kubernetes cluster to observe readiness, workloads, and safety gates.'
                  : 'Adjust or reset your search and filter selections.'
              }
              icon={<Server size={16} />}
              action={
                rows.length === 0 ? (
                  <Link className="button primary" href="/connect-cluster">
                    <Plus size={14} />
                    Connect cluster
                  </Link>
                ) : undefined
              }
            />
          )}
        </div>
        <div className="table-foot">
          <span>
            Showing {filtered.length === 0 ? 0 : safePage * pageSize + 1}–{Math.min((safePage + 1) * pageSize, filtered.length)} of {filtered.length} {partialInventory ? 'loaded ' : ''}cluster{filtered.length === 1 ? '' : 's'}
            {partialInventory && authoritativeClusterTotal !== undefined ? ` (Hub summary reports ${authoritativeClusterTotal} total)` : partialInventory ? ' (inventory may be incomplete)' : ''}
          </span>
          <div style={{display: 'flex', alignItems: 'center', gap: 8}}>
            {totalPages > 1 && (
              <>
                <button type="button" className="button small" disabled={safePage === 0} onClick={() => setPage(p => Math.max(0, p - 1))}>
                  Previous
                </button>
                <span className="monospace">Page {safePage + 1} / {totalPages}</span>
                <button type="button" className="button small" disabled={safePage >= totalPages - 1} onClick={() => setPage(p => Math.min(totalPages - 1, p + 1))}>
                  Next
                </button>
              </>
            )}
            <span>Disconnected clusters never display stale health as Ready.</span>
          </div>
        </div>
      </section>
    </>
  )
}
