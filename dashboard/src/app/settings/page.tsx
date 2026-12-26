import Link from 'next/link'
import {AlertTriangle, ArrowRight, KeyRound, Layers, Shield, SlidersHorizontal, UserCheck} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {PageHeader} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {ConcurrencyLimits} from '../../lib/concurrency-policy'
import {assessPageCompleteness, classifyLoadFailure, describeLoadFailure, type CollectionLoadState} from '../../lib/inventory-completeness'
import type {Cluster, Fleet, Page, PolicyCatalog, Site, Summary} from '../../lib/types'
import {date, shortID} from '../../lib/format'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Settings'}

const DIRECTORY_LIMIT = 500
const CATALOG_SAMPLE_CAP = 25

type ConcurrencyPolicy = {limits: ConcurrencyLimits; revision: number}

export default async function SettingsPage() {
  const session = await requireSession()
  const isAdmin = session.role === 'administrator'

  const [summaryRes, sitesRes, fleetsRes, clustersRes, concurrencyRes] = await Promise.allSettled([
    api<Summary>(session, '/summary'),
    api<Page<Site>>(session, `/dashboard/sites?limit=${DIRECTORY_LIMIT}`),
    api<Page<Fleet>>(session, `/dashboard/fleets?limit=${DIRECTORY_LIMIT}`),
    api<Page<Cluster>>(session, `/dashboard/clusters?limit=${DIRECTORY_LIMIT}`),
    api<ConcurrencyPolicy>(session, '/concurrency-policy'),
  ])

  const summary = summaryRes.status === 'fulfilled' ? summaryRes.value : null
  const sitesCompleteness = sitesRes.status === 'fulfilled' ? assessPageCompleteness(sitesRes.value, DIRECTORY_LIMIT) : null
  const fleetsCompleteness = fleetsRes.status === 'fulfilled' ? assessPageCompleteness(fleetsRes.value, DIRECTORY_LIMIT) : null
  const clustersCompleteness = clustersRes.status === 'fulfilled' ? assessPageCompleteness(clustersRes.value, DIRECTORY_LIMIT) : null

  const sitesLoadState: CollectionLoadState = sitesRes.status === 'rejected'
    ? classifyLoadFailure(sitesRes.reason)
    : sitesCompleteness?.malformed || sitesCompleteness?.contradictory
      ? 'malformed'
      : 'loaded'
  const fleetsLoadState: CollectionLoadState = fleetsRes.status === 'rejected'
    ? classifyLoadFailure(fleetsRes.reason)
    : fleetsCompleteness?.malformed || fleetsCompleteness?.contradictory
      ? 'malformed'
      : 'loaded'
  const clustersLoadState: CollectionLoadState = clustersRes.status === 'rejected'
    ? classifyLoadFailure(clustersRes.reason)
    : clustersCompleteness?.malformed || clustersCompleteness?.contradictory
      ? 'malformed'
      : 'loaded'
  const concurrencyLoadState: CollectionLoadState = concurrencyRes.status === 'rejected'
    ? classifyLoadFailure(concurrencyRes.reason)
    : 'loaded'

  const sites = sitesLoadState === 'loaded' && sitesRes.status === 'fulfilled' ? sitesRes.value.items : []
  const fleets = fleetsLoadState === 'loaded' && fleetsRes.status === 'fulfilled' ? fleetsRes.value.items : []
  const clusters = clustersLoadState === 'loaded' && clustersRes.status === 'fulfilled' ? clustersRes.value.items : []
  const concurrency = concurrencyLoadState === 'loaded' && concurrencyRes.status === 'fulfilled' ? concurrencyRes.value : null
  const loadFailureMessages = [
    clustersLoadState !== 'loaded' ? describeLoadFailure(clustersLoadState, 'cluster directory') : '',
    sitesLoadState !== 'loaded' ? describeLoadFailure(sitesLoadState, 'sites directory') : '',
    fleetsLoadState !== 'loaded' ? describeLoadFailure(fleetsLoadState, 'fleets directory') : '',
    concurrencyLoadState !== 'loaded' ? describeLoadFailure(concurrencyLoadState, 'concurrency policy') : '',
  ].filter(Boolean)

  const sampledClusters = clusters.slice(0, CATALOG_SAMPLE_CAP)
  const catalogsSampled = clusters.length > CATALOG_SAMPLE_CAP
  const catalogResults = await Promise.allSettled(
    sampledClusters.map(async cluster => {
      const catalog = await api<PolicyCatalog>(session, `/clusters/${encodeURIComponent(cluster.id)}/maintenance-policies`)
      return [cluster.id, catalog] as const
    }),
  )
  const catalogs = new Map<string, PolicyCatalog>()
  let failedCatalogCount = 0
  for (const result of catalogResults) {
    if (result.status === 'fulfilled') catalogs.set(result.value[0], result.value[1])
    else failedCatalogCount += 1
  }

  const validIdentities = clusters.filter(c => c.agentIdentityStatus === 'Valid').length
  const expiredIdentities = clusters.filter(c => c.agentIdentityStatus === 'Expired').length
  const revokedIdentities = clusters.filter(c => c.agentIdentityStatus === 'Revoked').length
  const renewalPending = clusters.filter(c => c.agentRenewalStatus === 'RenewalPending').length
  const recoveryRequired = clusters.filter(c =>
    c.agentRenewalStatus === 'RecoveryRequired'
    || c.agentRenewalStatus === 'RenewalRejected'
    || c.agentIdentityStatus === 'Revoked'
    || c.agentIdentityStatus === 'NotEnrolled'
    || (c.agentIdentityStatus === 'Expired' && c.agentRenewalStatus !== 'RenewalPending'),
  ).length
  const maintenanceCapableCount = [...catalogs.values()].filter(c => c.fresh && c.maintenanceDeliveryEnabled).length
  const hostUpgradeCapableCount = [...catalogs.values()].filter(c => c.fresh && c.operatorCapabilities?.hostUpgrades).length
  const gkeCapableCount = [...catalogs.values()].filter(c => c.fresh && c.operatorCapabilities?.gkeNodePoolUpgrade).length
  const k3sCapableCount = [...catalogs.values()].filter(c => c.fresh && c.operatorCapabilities?.k3sUpgrade).length

  const partialReasons: string[] = []
  if (clustersLoadState === 'loaded' && clustersCompleteness?.potentiallyIncomplete) {
    partialReasons.push(`clusters reached ${DIRECTORY_LIMIT} without completeness confirmation${summary ? ` (Hub summary reports ${summary.clusters} total)` : ''}`)
  }
  if (sitesLoadState === 'loaded' && sitesCompleteness?.potentiallyIncomplete) {
    partialReasons.push(`sites reached ${DIRECTORY_LIMIT} without completeness confirmation${summary ? ` (Hub summary reports ${summary.sites} total)` : ''}`)
  }
  if (fleetsLoadState === 'loaded' && fleetsCompleteness?.potentiallyIncomplete) {
    partialReasons.push(`fleets reached ${DIRECTORY_LIMIT} without completeness confirmation${summary ? ` (Hub summary reports ${summary.fleets} total)` : ''}`)
  }
  if (catalogsSampled) {
    partialReasons.push(`advertised capabilities were inspected for ${sampledClusters.length} of ${clusters.length} loaded clusters`)
  }
  if (failedCatalogCount > 0) {
    partialReasons.push(`${failedCatalogCount} cluster capability report${failedCatalogCount === 1 ? '' : 's'} could not be loaded`)
  }
  const hasPartialDirectory = Boolean(
    (clustersLoadState === 'loaded' && clustersCompleteness?.potentiallyIncomplete)
    || (sitesLoadState === 'loaded' && sitesCompleteness?.potentiallyIncomplete)
    || (fleetsLoadState === 'loaded' && fleetsCompleteness?.potentiallyIncomplete),
  )
  const hasPartialCapabilities = Boolean(
    clustersLoadState !== 'loaded'
    || clustersCompleteness?.potentiallyIncomplete
    || catalogsSampled
    || failedCatalogCount > 0,
  )

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Fleet Control / Settings"
        title="Settings & administration"
        subtitle="Session authentication, RBAC roles, topology (sites & fleets), trust posture, Hub transfers, and compatibility."
        actions={
          <>
            {isAdmin && <Link className="button" href="/hub-transfer">Hub transfer</Link>}
            <Link className="button" href="/compatibility">Compatibility</Link>
            {isAdmin && (
              <Link className="button primary" href="/settings/admin">
                <Shield size={14} />
                Organization administration
              </Link>
            )}
          </>
        }
      />

      {loadFailureMessages.length > 0 && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} />
          <span>{loadFailureMessages.join(' ')}</span>
        </div>
      )}

      {partialReasons.length > 0 && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} />
          <span>
            <strong>Partial inventory loaded:</strong> {partialReasons.join('; ')}. Loaded counts below are not authoritative fleet totals.
          </span>
        </div>
      )}

      <div className="settings-grid">
        <section className="card">
          <div className="card-head">
            <div>
              <h2 className="card-title">Authentication &amp; session</h2>
              <div className="card-description">OIDC identity and active organization boundary</div>
            </div>
            <UserCheck size={15} color="var(--muted)" />
          </div>
          <div className="card-body">
            <dl className="kv-list">
              <div className="kv-row"><dt>Display name</dt><dd>{session.name}</dd></div>
              <div className="kv-row"><dt>Email</dt><dd>{session.email || 'Not provided by OIDC'}</dd></div>
              <div className="kv-row"><dt>Subject</dt><dd className="monospace">{shortID(session.sub)}</dd></div>
              <div className="kv-row"><dt>Effective role</dt><dd><Status value="Info" label={session.role} /></dd></div>
              <div className="kv-row"><dt>Active organization</dt><dd>{session.organizationName || shortID(session.organizationID)}</dd></div>
              <div className="kv-row"><dt>Session transport</dt><dd>Encrypted HTTP-only cookie (A256GCM)</dd></div>
            </dl>
          </div>
        </section>

        <section className="card">
          <div className="card-head">
            <div>
              <h2 className="card-title">Trust &amp; signing posture</h2>
              <div className="card-description">Public Agent identity lifecycle status (no private keys displayed)</div>
            </div>
            <KeyRound size={15} color="var(--muted)" />
          </div>
          <div className="card-body">
            <dl className="kv-list">
              <div className="kv-row">
                <dt>Valid Ed25519 agent identities</dt>
                <dd className="monospace">
                  {clustersLoadState !== 'loaded'
                    ? <Status value="Unknown" label={clustersLoadState === 'unauthorized' ? 'Unauthorized' : clustersLoadState === 'malformed' ? 'Malformed response' : 'Unavailable'} />
                    : `${validIdentities} / ${clusters.length}${clustersCompleteness?.potentiallyIncomplete ? ' loaded (partial)' : ''}`}
                </dd>
              </div>
              <div className="kv-row">
                <dt>Expired identities</dt>
                <dd>
                  {clustersLoadState !== 'loaded'
                    ? <Status value="Unknown" label={`Unknown (${clustersLoadState})`} />
                    : expiredIdentities > 0
                      ? <Status value="Expired" label={`${expiredIdentities} expired${clustersCompleteness?.potentiallyIncomplete ? ' (loaded)' : ''}`} />
                      : clustersCompleteness?.potentiallyIncomplete
                        ? <Status value="Warning" label="0 in loaded slice (partial)" />
                        : <Status value="Healthy" label="0 expired" />}
                </dd>
              </div>
              <div className="kv-row">
                <dt>Revoked identities</dt>
                <dd className="monospace">
                  {clustersLoadState !== 'loaded' ? 'Unknown' : `${revokedIdentities}${clustersCompleteness?.potentiallyIncomplete ? ' (loaded)' : ''}`}
                </dd>
              </div>
              <div className="kv-row">
                <dt>Automatic renewals pending</dt>
                <dd>
                  {clustersLoadState !== 'loaded'
                    ? <Status value="Unknown" label={`Unknown (${clustersLoadState})`} />
                    : renewalPending > 0
                      ? <Status value="RenewalPending" label={`${renewalPending} pending`} />
                      : clustersCompleteness?.potentiallyIncomplete
                        ? <Status value="Warning" label="0 in loaded slice (partial)" />
                        : <Status value="Healthy" label="0 pending" />}
                </dd>
              </div>
              <div className="kv-row">
                <dt>Registration recovery required</dt>
                <dd className="monospace">
                  {clustersLoadState !== 'loaded' ? 'Unknown' : `${recoveryRequired}${clustersCompleteness?.potentiallyIncomplete ? ' (loaded)' : ''}`}
                </dd>
              </div>
              <div className="kv-row"><dt>Audit snapshot signing</dt><dd>Signed high-water chain (Ed25519)</dd></div>
            </dl>
          </div>
        </section>

        <section className="card">
          <div className="card-head">
            <div>
              <h2 className="card-title">Concurrency &amp; safety policies</h2>
              <div className="card-description">Organization blast-radius ceilings managed under Policies</div>
            </div>
            <Link className="table-link" href="/policies">
              Open Policies <ArrowRight size={12} />
            </Link>
          </div>
          <div className="card-body">
            {concurrency ? (
              <dl className="kv-list">
                <div className="kv-row"><dt>Organization ceiling</dt><dd className="monospace">{concurrency.limits.organization}</dd></div>
                <div className="kv-row"><dt>Fleet / Site ceiling</dt><dd className="monospace">{concurrency.limits.fleet} / {concurrency.limits.site}</dd></div>
                <div className="kv-row"><dt>Max unavailable / site</dt><dd className="monospace">{concurrency.limits.maxUnavailablePerSite}</dd></div>
                <div className="kv-row"><dt>Cluster / node ceiling</dt><dd className="monospace">Fixed at 1 / 1</dd></div>
                <div className="kv-row"><dt>Policy revision</dt><dd className="monospace">rev {concurrency.revision}</dd></div>
              </dl>
            ) : (
              <div className="secondary-cell">Concurrency policy unavailable.</div>
            )}
          </div>
        </section>

        <section className="card">
          <div className="card-head">
            <div>
              <h2 className="card-title">Edition &amp; advertised capabilities</h2>
              <div className="card-description">Runtime distribution and operator capabilities reported by inspected clusters</div>
            </div>
            <SlidersHorizontal size={15} color="var(--muted)" />
          </div>
          <div className="card-body">
            <dl className="kv-list">
              <div className="kv-row"><dt>Console edition</dt><dd className="monospace">{publicEdition()}</dd></div>
              <div className="kv-row">
                <dt>Maintenance-capable clusters</dt>
                <dd className="monospace">
                  {clustersLoadState !== 'loaded'
                    ? `Unknown (${clustersLoadState})`
                    : `${maintenanceCapableCount} / ${catalogs.size}${hasPartialCapabilities ? ' inspected (partial)' : ''}`}
                </dd>
              </div>
              <div className="kv-row"><dt>Host OS package upgrades</dt><dd className="monospace">{clustersLoadState !== 'loaded' ? 'Unknown' : `${hostUpgradeCapableCount} ${hasPartialCapabilities ? 'inspected ' : ''}clusters`}</dd></div>
              <div className="kv-row"><dt>GKE node-pool upgrades</dt><dd className="monospace">{clustersLoadState !== 'loaded' ? 'Unknown' : `${gkeCapableCount} ${hasPartialCapabilities ? 'inspected ' : ''}clusters`}</dd></div>
              <div className="kv-row"><dt>Native K3s upgrades</dt><dd className="monospace">{clustersLoadState !== 'loaded' ? 'Unknown' : `${k3sCapableCount} ${hasPartialCapabilities ? 'inspected ' : ''}clusters`}</dd></div>
              <div className="kv-row"><dt>Compatibility registry</dt><dd><Link className="table-link" href="/compatibility">Inspect matrix →</Link></dd></div>
            </dl>
          </div>
        </section>
      </div>

      <details className="disclosure" open>
        <summary>
          <span style={{display: 'inline-flex', alignItems: 'center', gap: 8}}>
            <Layers size={14} aria-hidden="true" />
            Topology · Sites ({sitesLoadState !== 'loaded' ? 'Unknown' : `${sites.length}${sitesCompleteness?.potentiallyIncomplete ? '+' : ''}`}) &amp; Fleets ({fleetsLoadState !== 'loaded' ? 'Unknown' : `${fleets.length}${fleetsCompleteness?.potentiallyIncomplete ? '+' : ''}`})
          </span>
          {isAdmin && <span className="secondary-cell">Manage in Administration</span>}
        </summary>
        <div className="disclosure-body">
          {hasPartialDirectory && (
            <div className="secondary-cell" style={{marginBottom: 10}}>
              Cluster counts per site and fleet reflect only loaded directory pages and are not authoritative fleet totals.
            </div>
          )}
          <div className="grid-equal" style={{marginBottom: 0}}>
            <div>
              <h3 className="card-title" style={{marginBottom: 8}}>Sites</h3>
              {sitesLoadState !== 'loaded' ? (
                <div className="banner warning" role="status">{describeLoadFailure(sitesLoadState, 'sites directory')}</div>
              ) : sites.length > 0 ? (
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Site</th><th>Region</th><th>Clusters{clustersCompleteness?.potentiallyIncomplete ? ' (loaded)' : ''}</th><th>Connected</th></tr></thead>
                    <tbody>
                      {sites.map(site => {
                        const cs = clusters.filter(c => c.siteId === site.id)
                        return (
                          <tr key={site.id}>
                            <td className="primary-cell">{site.name}</td>
                            <td className="secondary-cell">{site.region || '—'}</td>
                            <td className="monospace">{clustersLoadState !== 'loaded' ? 'Unknown' : cs.length}</td>
                            <td className="monospace">{clustersLoadState !== 'loaded' ? 'Unknown' : `${cs.filter(c => c.connected).length} / ${cs.length}`}</td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="secondary-cell">No sites registered.</div>
              )}
            </div>

            <div>
              <h3 className="card-title" style={{marginBottom: 8}}>Fleets</h3>
              {fleetsLoadState !== 'loaded' ? (
                <div className="banner warning" role="status">{describeLoadFailure(fleetsLoadState, 'fleets directory')}</div>
              ) : fleets.length > 0 ? (
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Fleet</th><th>Clusters{clustersCompleteness?.potentiallyIncomplete ? ' (loaded)' : ''}</th><th>Created</th></tr></thead>
                    <tbody>
                      {fleets.map(fleet => {
                        const cs = clusters.filter(c => c.fleetId === fleet.id)
                        return (
                          <tr key={fleet.id}>
                            <td className="primary-cell">{fleet.name}</td>
                            <td className="monospace">{clustersLoadState !== 'loaded' ? 'Unknown' : cs.length}</td>
                            <td className="secondary-cell">{date(fleet.createdAt)}</td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="secondary-cell">No fleets registered.</div>
              )}
            </div>
          </div>

          {isAdmin && (
            <div style={{marginTop: 14, display: 'flex', gap: 8, flexWrap: 'wrap'}}>
              <Link className="button small" href="/settings/admin?tab=clusters">Manage sites, fleets &amp; clusters</Link>
              <Link className="button small" href="/settings/admin?tab=permissions">Manage RBAC memberships</Link>
              <Link className="button small" href="/settings/concurrency">Edit concurrency ceilings</Link>
            </div>
          )}
        </div>
      </details>
    </Shell>
  )
}
