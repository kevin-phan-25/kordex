import Link from 'next/link'
import {AlertTriangle, ArrowRight, KeyRound, Layers, Shield, SlidersHorizontal, UserCheck} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {PageHeader} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {ConcurrencyLimits} from '../../lib/concurrency-policy'
import type {Cluster, Fleet, Page, PolicyCatalog, Site} from '../../lib/types'
import {date, shortID} from '../../lib/format'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Settings'}

type ConcurrencyPolicy = {limits: ConcurrencyLimits; revision: number}

export default async function SettingsPage() {
  const session = await requireSession()
  const isAdmin = session.role === 'administrator'

  const [sitesRes, fleetsRes, clustersRes, concurrencyRes] = await Promise.allSettled([
    api<Page<Site>>(session, '/dashboard/sites?limit=500'),
    api<Page<Fleet>>(session, '/dashboard/fleets?limit=500'),
    api<Page<Cluster>>(session, '/dashboard/clusters?limit=500'),
    api<ConcurrencyPolicy>(session, '/concurrency-policy'),
  ])

  const sites = sitesRes.status === 'fulfilled' ? sitesRes.value.items : []
  const fleets = fleetsRes.status === 'fulfilled' ? fleetsRes.value.items : []
  const clusters = clustersRes.status === 'fulfilled' ? clustersRes.value.items : []
  const concurrency = concurrencyRes.status === 'fulfilled' ? concurrencyRes.value : null
  const partialFailure =
    sitesRes.status === 'rejected'
    || fleetsRes.status === 'rejected'
    || clustersRes.status === 'rejected'
    || concurrencyRes.status === 'rejected'

  const catalogResults = await Promise.allSettled(
    clusters.slice(0, 25).map(async cluster => {
      const catalog = await api<PolicyCatalog>(session, `/clusters/${encodeURIComponent(cluster.id)}/maintenance-policies`)
      return [cluster.id, catalog] as const
    }),
  )
  const catalogs = new Map<string, PolicyCatalog>()
  for (const result of catalogResults) {
    if (result.status === 'fulfilled') catalogs.set(result.value[0], result.value[1])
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

      {partialFailure && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} />
          <span>Some organization settings could not be loaded. Unavailable fields are shown as unknown.</span>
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
              <div className="kv-row"><dt>Valid Ed25519 agent identities</dt><dd className="monospace">{validIdentities} / {clusters.length}</dd></div>
              <div className="kv-row">
                <dt>Expired identities</dt>
                <dd>{expiredIdentities > 0 ? <Status value="Expired" label={`${expiredIdentities} expired`} /> : <Status value="Healthy" label="0 expired" />}</dd>
              </div>
              <div className="kv-row"><dt>Revoked identities</dt><dd className="monospace">{revokedIdentities}</dd></div>
              <div className="kv-row">
                <dt>Automatic renewals pending</dt>
                <dd>{renewalPending > 0 ? <Status value="RenewalPending" label={`${renewalPending} pending`} /> : <Status value="Healthy" label="0 pending" />}</dd>
              </div>
              <div className="kv-row"><dt>Registration recovery required</dt><dd className="monospace">{recoveryRequired}</dd></div>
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
              <div className="card-description">Runtime distribution and operator capabilities reported by connected clusters</div>
            </div>
            <SlidersHorizontal size={15} color="var(--muted)" />
          </div>
          <div className="card-body">
            <dl className="kv-list">
              <div className="kv-row"><dt>Console edition</dt><dd className="monospace">{publicEdition()}</dd></div>
              <div className="kv-row"><dt>Maintenance-capable clusters</dt><dd className="monospace">{maintenanceCapableCount} / {clusters.length}</dd></div>
              <div className="kv-row"><dt>Host OS package upgrades</dt><dd className="monospace">{hostUpgradeCapableCount} clusters</dd></div>
              <div className="kv-row"><dt>GKE node-pool upgrades</dt><dd className="monospace">{gkeCapableCount} clusters</dd></div>
              <div className="kv-row"><dt>Native K3s upgrades</dt><dd className="monospace">{k3sCapableCount} clusters</dd></div>
              <div className="kv-row"><dt>Compatibility registry</dt><dd><Link className="table-link" href="/compatibility">Inspect matrix →</Link></dd></div>
            </dl>
          </div>
        </section>
      </div>

      <details className="disclosure" open>
        <summary>
          <span style={{display: 'inline-flex', alignItems: 'center', gap: 8}}>
            <Layers size={14} aria-hidden="true" />
            Topology · Sites ({sites.length}) &amp; Fleets ({fleets.length})
          </span>
          {isAdmin && <span className="secondary-cell">Manage in Administration</span>}
        </summary>
        <div className="disclosure-body">
          <div className="grid-equal" style={{marginBottom: 0}}>
            <div>
              <h3 className="card-title" style={{marginBottom: 8}}>Sites</h3>
              {sites.length > 0 ? (
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Site</th><th>Region</th><th>Clusters</th><th>Connected</th></tr></thead>
                    <tbody>
                      {sites.map(site => {
                        const cs = clusters.filter(c => c.siteId === site.id)
                        return (
                          <tr key={site.id}>
                            <td className="primary-cell">{site.name}</td>
                            <td className="secondary-cell">{site.region || '—'}</td>
                            <td className="monospace">{cs.length}</td>
                            <td className="monospace">{cs.filter(c => c.connected).length} / {cs.length}</td>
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
              {fleets.length > 0 ? (
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Fleet</th><th>Clusters</th><th>Created</th></tr></thead>
                    <tbody>
                      {fleets.map(fleet => {
                        const cs = clusters.filter(c => c.fleetId === fleet.id)
                        return (
                          <tr key={fleet.id}>
                            <td className="primary-cell">{fleet.name}</td>
                            <td className="monospace">{cs.length}</td>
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
