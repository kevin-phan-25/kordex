'use client'

import Link from 'next/link'
import {useMemo, useState} from 'react'
import {ArrowDown, ArrowRight, ArrowUp, ArrowUpDown, Columns3, Cpu, Search} from 'lucide-react'
import {Status} from './status'
import {EmptyState} from './ui'
import {date, relative, shortID} from '../lib/format'

export type NodeRow = {
  uid: string
  name: string
  clusterId: string
  clusterName: string
  provider: string
  distribution: string
  role: string
  controlPlane: boolean
  architecture: string
  osImage: string
  kernelVersion: string
  kubernetesVersion: string
  containerRuntime: string
  internalIp: string
  present: boolean
  fresh: boolean
  unschedulable: boolean
  readiness: string
  observedAt?: string | null
}

type SortKey = 'name' | 'clusterName' | 'role' | 'readiness' | 'kubernetesVersion' | 'observedAt'

function NodeSortIcon({active, dir}: {active: boolean; dir: 'asc' | 'desc'}) {
  if (!active) return <ArrowUpDown size={11} aria-hidden="true" />
  return dir === 'asc' ? <ArrowUp size={11} aria-hidden="true" /> : <ArrowDown size={11} aria-hidden="true" />
}

export function NodesTable({
  rows,
  clusters,
  initialClusterId = '',
  initialHealth = '',
  initialSearch = '',
  partialInventory = false,
  authoritativeSummary,
  serverOffset = 0,
  serverPageSize = 50,
  serverHasNext = false,
}: {
  rows: NodeRow[]
  clusters: Array<{id: string; name: string}>
  initialClusterId?: string
  initialHealth?: string
  initialSearch?: string
  partialInventory?: boolean
  authoritativeSummary?: {total: number; healthy: number; degraded: number; unhealthy: number; unknown: number}
  serverOffset?: number
  serverPageSize?: number
  serverHasNext?: boolean
}) {
  const [search, setSearch] = useState(initialSearch)
  const [clusterFilter, setClusterFilter] = useState(initialClusterId)
  const [healthFilter, setHealthFilter] = useState(initialHealth)
  const [roleFilter, setRoleFilter] = useState('')
  const [archFilter, setArchFilter] = useState('')
  const [distroFilter, setDistroFilter] = useState('')
  const [sortKey, setSortKey] = useState<SortKey>('name')
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc')
  const [page, setPage] = useState(0)
  const [showCols, setShowCols] = useState({kernel: false, runtime: false, ip: true, arch: true})
  const [colMenuOpen, setColMenuOpen] = useState(false)
  const pageSize = 25

  const archOptions = useMemo(() => Array.from(new Set(rows.map(r => r.architecture).filter(Boolean))).sort(), [rows])
  const distroOptions = useMemo(() => Array.from(new Set(rows.map(r => r.distribution).filter(Boolean))).sort(), [rows])

  const counts = useMemo(() => ({
    all: rows.length,
    healthy: rows.filter(r => r.present && r.readiness === 'Ready').length,
    degraded: rows.filter(r => r.present && r.readiness === 'Degraded').length,
    unhealthy: rows.filter(r => r.present && r.readiness === 'Unhealthy').length,
    unknown: rows.filter(r => !r.present || r.readiness === 'Unknown' || !r.fresh).length,
    cordoned: rows.filter(r => r.unschedulable).length,
  }), [rows])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    const list = rows.filter(row => {
      if (clusterFilter && row.clusterId !== clusterFilter) return false
      if (healthFilter === 'healthy' && !(row.present && row.readiness === 'Ready')) return false
      if (healthFilter === 'degraded' && !(row.present && row.readiness === 'Degraded')) return false
      if (healthFilter === 'unhealthy' && !(row.present && row.readiness === 'Unhealthy')) return false
      if (healthFilter === 'unknown' && !(!row.present || row.readiness === 'Unknown' || !row.fresh)) return false
      if (healthFilter === 'cordoned' && !row.unschedulable) return false
      if (roleFilter === 'control-plane' && !row.controlPlane) return false
      if (roleFilter === 'worker' && row.controlPlane) return false
      if (archFilter && row.architecture !== archFilter) return false
      if (distroFilter && row.distribution !== distroFilter) return false
      if (q) {
        const hay = `${row.name} ${row.clusterName} ${row.osImage} ${row.kernelVersion} ${row.kubernetesVersion} ${row.architecture} ${row.internalIp} ${row.distribution}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })

    return [...list].sort((a, b) => {
      let cmp = 0
      if (sortKey === 'name') cmp = a.name.localeCompare(b.name)
      else if (sortKey === 'clusterName') cmp = a.clusterName.localeCompare(b.clusterName)
      else if (sortKey === 'role') cmp = a.role.localeCompare(b.role)
      else if (sortKey === 'readiness') cmp = a.readiness.localeCompare(b.readiness)
      else if (sortKey === 'kubernetesVersion') cmp = a.kubernetesVersion.localeCompare(b.kubernetesVersion)
      else if (sortKey === 'observedAt') {
        cmp = (a.observedAt ? Date.parse(a.observedAt) : 0) - (b.observedAt ? Date.parse(b.observedAt) : 0)
      }
      return sortDir === 'asc' ? cmp : -cmp
    })
  }, [rows, search, clusterFilter, healthFilter, roleFilter, archFilter, distroFilter, sortKey, sortDir])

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

  const hasFilters = Boolean(search || clusterFilter || healthFilter || roleFilter || archFilter || distroFilter)

  return (
    <>
      <div className="filter-chips" role="group" aria-label="Node health filters">
        {(
          [
            ['', partialInventory ? 'Loaded page' : 'All nodes', counts.all],
            ['healthy', 'Ready', counts.healthy],
            ['degraded', 'Under pressure', counts.degraded],
            ['unhealthy', 'Not Ready', counts.unhealthy],
            ['unknown', 'Unknown / stale', counts.unknown],
            ['cordoned', 'Cordoned', counts.cordoned],
          ] as const
        ).map(([key, label, count]) => (
          <button
            key={label}
            type="button"
            className={`filter-chip ${healthFilter === key ? 'active' : ''}`}
            aria-pressed={healthFilter === key}
            onClick={() => { setHealthFilter(key); setPage(0) }}
          >
            <span>{label}</span>
            <span className="filter-chip-count">{count}</span>
          </button>
        ))}
      </div>
      {authoritativeSummary && partialInventory && (
        <div className="secondary-cell" style={{marginBottom: 10}}>
          Organization summary totals: {authoritativeSummary.total} total · {authoritativeSummary.healthy} Ready · {authoritativeSummary.degraded} under pressure · {authoritativeSummary.unhealthy} Not Ready · {authoritativeSummary.unknown} unknown/stale.
        </div>
      )}

      <div className="toolbar">
        <label className="search" htmlFor="nodes-search">
          <Search size={14} aria-hidden="true" />
          <input
            id="nodes-search"
            value={search}
            onChange={e => { setSearch(e.target.value); setPage(0) }}
            placeholder="Search node name, OS, kernel, IP, or version…"
          />
        </label>
        <label className="sr-only" htmlFor="nodes-cluster">Cluster</label>
        <select id="nodes-cluster" className="select" value={clusterFilter} onChange={e => { setClusterFilter(e.target.value); setPage(0) }}>
          <option value="">All clusters</option>
          {clusters.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}
        </select>
        <label className="sr-only" htmlFor="nodes-role">Role</label>
        <select id="nodes-role" className="select" value={roleFilter} onChange={e => { setRoleFilter(e.target.value); setPage(0) }}>
          <option value="">All roles</option>
          <option value="control-plane">Control plane</option>
          <option value="worker">Worker</option>
        </select>
        {archOptions.length > 0 && (
          <>
            <label className="sr-only" htmlFor="nodes-arch">Architecture</label>
            <select id="nodes-arch" className="select" value={archFilter} onChange={e => { setArchFilter(e.target.value); setPage(0) }}>
              <option value="">All architectures</option>
              {archOptions.map(a => <option key={a} value={a}>{a}</option>)}
            </select>
          </>
        )}
        {distroOptions.length > 1 && (
          <>
            <label className="sr-only" htmlFor="nodes-distro">Distribution</label>
            <select id="nodes-distro" className="select" value={distroFilter} onChange={e => { setDistroFilter(e.target.value); setPage(0) }}>
              <option value="">All distributions</option>
              {distroOptions.map(d => <option key={d} value={d}>{d}</option>)}
            </select>
          </>
        )}
        <div className="column-picker">
          <button
            type="button"
            className="button small"
            aria-expanded={colMenuOpen}
            onClick={() => setColMenuOpen(v => !v)}
          >
            <Columns3 size={13} />
            Columns
          </button>
          {colMenuOpen && (
            <div className="column-picker-menu" role="menu" aria-label="Toggle columns">
              {(
                [
                  ['arch', 'Architecture'],
                  ['ip', 'Internal IP'],
                  ['kernel', 'Kernel version'],
                  ['runtime', 'Container runtime'],
                ] as const
              ).map(([key, label]) => (
                <label key={key} className="column-picker-item">
                  <input
                    type="checkbox"
                    checked={showCols[key]}
                    onChange={() => setShowCols(curr => ({...curr, [key]: !curr[key]}))}
                  />
                  <span>{label}</span>
                </label>
              ))}
            </div>
          )}
        </div>
        {hasFilters && (
          <button
            type="button"
            className="button small ghost"
            onClick={() => {
              setSearch('')
              setClusterFilter('')
              setHealthFilter('')
              setRoleFilter('')
              setArchFilter('')
              setDistroFilter('')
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
                      Node <NodeSortIcon active={sortKey === 'name'} dir={sortDir} />
                    </button>
                  </th>
                  <th>
                    <button type="button" className={`sort-button ${sortKey === 'clusterName' ? 'active' : ''}`} onClick={() => toggleSort('clusterName')}>
                      Cluster <NodeSortIcon active={sortKey === 'clusterName'} dir={sortDir} />
                    </button>
                  </th>
                  <th>
                    <button type="button" className={`sort-button ${sortKey === 'role' ? 'active' : ''}`} onClick={() => toggleSort('role')}>
                      Role <NodeSortIcon active={sortKey === 'role'} dir={sortDir} />
                    </button>
                  </th>
                  <th>
                    <button type="button" className={`sort-button ${sortKey === 'kubernetesVersion' ? 'active' : ''}`} onClick={() => toggleSort('kubernetesVersion')}>
                      OS / Kubernetes <NodeSortIcon active={sortKey === 'kubernetesVersion'} dir={sortDir} />
                    </button>
                  </th>
                  {showCols.kernel && <th>Kernel</th>}
                  {showCols.runtime && <th>Runtime</th>}
                  <th>
                    <button type="button" className={`sort-button ${sortKey === 'readiness' ? 'active' : ''}`} onClick={() => toggleSort('readiness')}>
                      Readiness <NodeSortIcon active={sortKey === 'readiness'} dir={sortDir} />
                    </button>
                  </th>
                  <th>Scheduling</th>
                  <th>
                    <button type="button" className={`sort-button ${sortKey === 'observedAt' ? 'active' : ''}`} onClick={() => toggleSort('observedAt')}>
                      Last report <NodeSortIcon active={sortKey === 'observedAt'} dir={sortDir} />
                    </button>
                  </th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {visible.map(item => (
                  <tr key={`${item.clusterId}/${item.uid}`}>
                    <td>
                      <Link
                        className="primary-cell row-link"
                        href={`/fleet/nodes/${encodeURIComponent(item.uid)}?clusterId=${encodeURIComponent(item.clusterId)}`}
                      >
                        {item.name}
                      </Link>
                      <div className="secondary-cell monospace">
                        {showCols.arch ? `${item.architecture || '—'} · ` : ''}
                        {showCols.ip && item.internalIp ? `${item.internalIp} · ` : ''}
                        {shortID(item.uid)}
                      </div>
                    </td>
                    <td className="table-nowrap">
                      <Link className="table-link" href={`/fleet/clusters/${encodeURIComponent(item.clusterId)}`}>
                        {item.clusterName}
                      </Link>
                      <div className="secondary-cell monospace">{item.distribution}</div>
                    </td>
                    <td className="monospace table-nowrap">{item.role}</td>
                    <td>
                      <div>{item.osImage || 'Not reported'}</div>
                      <div className="secondary-cell monospace table-nowrap">k8s {item.kubernetesVersion || '—'}</div>
                    </td>
                    {showCols.kernel && <td className="monospace">{item.kernelVersion || '—'}</td>}
                    {showCols.runtime && <td className="monospace table-nowrap">{item.containerRuntime || '—'}</td>}
                    <td className="table-nowrap">
                      <Status value={!item.present ? 'Absent' : item.readiness} />
                    </td>
                    <td className="table-nowrap">
                      <Status
                        value={item.unschedulable ? 'Warning' : 'Healthy'}
                        label={item.unschedulable ? 'Cordoned' : 'Schedulable'}
                      />
                    </td>
                    <td className="table-nowrap">
                      <div>{relative(item.observedAt)}</div>
                      <div className="secondary-cell monospace">{date(item.observedAt)}</div>
                    </td>
                    <td style={{textAlign: 'right'}} className="table-nowrap">
                      <Link className="table-link" href={`/fleet/nodes/${encodeURIComponent(item.uid)}?clusterId=${encodeURIComponent(item.clusterId)}`}>
                        Inspect <ArrowRight size={12} />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <EmptyState
              title="No matching nodes"
              description="Adjust your filters or wait for connected cluster agents to report inventory."
              icon={<Cpu size={16} />}
            />
          )}
        </div>
        <div className="table-foot">
          <span>
            Showing {filtered.length === 0 ? 0 : serverOffset + safePage * pageSize + 1}–{serverOffset + Math.min((safePage + 1) * pageSize, filtered.length)} of {filtered.length} loaded node{filtered.length === 1 ? '' : 's'}
            {partialInventory
              ? authoritativeSummary
                ? ` (page size ${serverPageSize}; Hub summary reports ${authoritativeSummary.total} total)`
                : serverHasNext
                  ? ' (more nodes exist on subsequent pages)'
                  : ' (partial view)'
              : ''}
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
            <span>Stale or absent nodes are never counted as Ready.</span>
          </div>
        </div>
      </section>
    </>
  )
}
