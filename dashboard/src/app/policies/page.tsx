import Link from 'next/link'
import {AlertTriangle, ArrowRight, KeyRound, Shield, ShieldCheck, SlidersHorizontal} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {EmptyState, PageHeader, SafetyGateNotice, StatTile} from '../../components/ui'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import type {ConcurrencyLimits} from '../../lib/concurrency-policy'
import {assessPageCompleteness, classifyLoadFailure, describeLoadFailure, type CollectionLoadState} from '../../lib/inventory-completeness'
import {formatLabelSelector} from '../../lib/safety-visibility'
import type {Cluster, Page, PolicyCatalog, Summary} from '../../lib/types'
import {relative} from '../../lib/format'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Policies'}

const CLUSTERS_LIMIT = 500
const POLICY_INSPECTION_CAP = 40

type ConcurrencyPolicy = {limits: ConcurrencyLimits; revision: number}
type RecoveryPolicy = {mode: string; enterpriseTwoPersonEnforced?: boolean}

export default async function PoliciesPage() {
  const session = await requireSession()
  const isAdmin = session.role === 'administrator'

  const [summaryRes, clustersRes, concurrencyRes, recoveryRes] = await Promise.allSettled([
    api<Summary>(session, '/summary'),
    api<Page<Cluster>>(session, `/dashboard/clusters?limit=${CLUSTERS_LIMIT}`),
    api<ConcurrencyPolicy>(session, '/concurrency-policy'),
    api<RecoveryPolicy>(session, '/recovery-policy'),
  ])

  const summary = summaryRes.status === 'fulfilled' ? summaryRes.value : null
  const clustersCompleteness = clustersRes.status === 'fulfilled' ? assessPageCompleteness(clustersRes.value, CLUSTERS_LIMIT) : null
  const clustersLoadState: CollectionLoadState = clustersRes.status === 'rejected'
    ? classifyLoadFailure(clustersRes.reason)
    : clustersCompleteness?.malformed || clustersCompleteness?.contradictory
      ? 'malformed'
      : 'loaded'
  const concurrencyLoadState: CollectionLoadState = concurrencyRes.status === 'rejected'
    ? classifyLoadFailure(concurrencyRes.reason)
    : 'loaded'
  const recoveryLoadState: CollectionLoadState = recoveryRes.status === 'rejected'
    ? classifyLoadFailure(recoveryRes.reason)
    : 'loaded'

  const clusters = clustersLoadState === 'loaded' && clustersRes.status === 'fulfilled' ? clustersRes.value.items : []
  const concurrency = concurrencyLoadState === 'loaded' && concurrencyRes.status === 'fulfilled' ? concurrencyRes.value : null
  const recoveryPolicy = recoveryLoadState === 'loaded' && recoveryRes.status === 'fulfilled' ? recoveryRes.value : null
  const loadFailureMessages = [
    clustersLoadState !== 'loaded' ? describeLoadFailure(clustersLoadState, 'cluster directory') : '',
    concurrencyLoadState !== 'loaded' ? describeLoadFailure(concurrencyLoadState, 'concurrency policy') : '',
    recoveryLoadState !== 'loaded' ? describeLoadFailure(recoveryLoadState, 'recovery governance policy') : '',
  ].filter(Boolean)

  const inspectedClusters = clusters.slice(0, POLICY_INSPECTION_CAP)
  const policyCapReached = clusters.length > POLICY_INSPECTION_CAP
  const catalogResults = await Promise.allSettled(
    inspectedClusters.map(async cluster => {
      const catalog = await api<PolicyCatalog>(session, `/clusters/${encodeURIComponent(cluster.id)}/maintenance-policies`)
      return {cluster, catalog}
    }),
  )

  const clusterPolicies = catalogResults
    .filter((r): r is PromiseFulfilledResult<{cluster: Cluster; catalog: PolicyCatalog}> => r.status === 'fulfilled')
    .map(r => r.value)
  const failedCatalogCount = catalogResults.length - clusterPolicies.length

  const totalPolicies = clusterPolicies.reduce((sum, entry) => sum + (entry.catalog.items?.length ?? 0), 0)
  const maintenanceCapable = clusterPolicies.filter(e => e.catalog.fresh && e.catalog.maintenanceDeliveryEnabled).length
  const policyInventoryPartial = Boolean(
    clustersLoadState === 'loaded' && (clustersCompleteness?.potentiallyIncomplete || policyCapReached || failedCatalogCount > 0),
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
        eyebrow="Fleet Control / Policies"
        title="Safety & governance policies"
        subtitle="Organization concurrency ceilings, recovery approval governance, and cluster-local MaintenancePolicy contracts."
        actions={
          <>
            <Link className="button" href="/readiness">
              <ShieldCheck size={14} />
              Readiness &amp; dry-run
            </Link>
            <Link className="button" href="/settings/concurrency">
              <SlidersHorizontal size={14} />
              {isAdmin ? 'Configure concurrency' : 'Inspect concurrency'}
            </Link>
            {isAdmin && (
              <Link className="button primary" href="/settings/admin?tab=policies">
                <Shield size={14} />
                Policy &amp; exclusion audit
              </Link>
            )}
          </>
        }
      />

      <SafetyGateNotice>
        Hub policies define upper bounds only. Every cluster-local Operator enforces its own <strong>MaintenancePolicy</strong>, PDBs, storage checks, and local veto independently.
      </SafetyGateNotice>

      {loadFailureMessages.length > 0 && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} />
          <span>{loadFailureMessages.join(' ')}</span>
        </div>
      )}

      {policyInventoryPartial && (
        <div className="banner warning" role="status">
          <AlertTriangle size={15} />
          <span>
            <strong>Partial policy inventory:</strong> Inspected {clusterPolicies.length} of {clusters.length} loaded cluster{clusters.length === 1 ? '' : 's'}
            {clustersCompleteness?.potentiallyIncomplete
              ? ` (cluster response reached ${CLUSTERS_LIMIT} without completeness confirmation${summary ? `; Hub summary reports ${summary.clusters} total clusters` : ''})`
              : ''}
            {policyCapReached ? ` (catalog inspection capped at ${POLICY_INSPECTION_CAP} clusters per load)` : ''}
            {failedCatalogCount > 0 ? ` (${failedCatalogCount} catalog request${failedCatalogCount === 1 ? '' : 's'} failed)` : ''}.
            Counts below are not authoritative fleet totals.
          </span>
        </div>
      )}

      <div className="metrics-grid">
        <StatTile
          label="Organization ceiling"
          value={concurrency ? concurrency.limits.organization : '—'}
          detail={concurrency ? `Fleet ${concurrency.limits.fleet} · Site ${concurrency.limits.site} · rev ${concurrency.revision}` : 'Concurrency policy unavailable'}
          icon={<SlidersHorizontal size={14} />}
          tone="accent"
          href="/settings/concurrency"
        />
        <StatTile
          label="Cluster / node ceiling"
          value="1 / 1"
          detail="Hard limit enforced per cluster and per node"
          icon={<ShieldCheck size={14} />}
          tone="healthy"
        />
        <StatTile
          label={clustersLoadState !== 'loaded' ? 'Discovered policies' : policyInventoryPartial ? 'Discovered policies (partial)' : 'Discovered policies'}
          value={clustersLoadState !== 'loaded' ? 'Unknown' : totalPolicies}
          detail={
            clustersLoadState !== 'loaded'
              ? `Cluster directory ${clustersLoadState} — policy counts unknown`
              : policyInventoryPartial
                ? `${maintenanceCapable} of ${clusterPolicies.length} inspected clusters maintenance-capable`
                : `${maintenanceCapable} of ${clusters.length} clusters maintenance-capable`
          }
          icon={<Shield size={14} />}
          tone={clustersLoadState !== 'loaded' || policyInventoryPartial ? 'warning' : 'neutral'}
        />
        <StatTile
          label="Recovery governance"
          value={recoveryPolicy ? (recoveryPolicy.mode === 'single_owner' ? 'Single-owner' : 'Two-person') : 'Unknown'}
          detail={recoveryPolicy?.enterpriseTwoPersonEnforced ? 'Enterprise two-person lock enforced' : 'Requires fresh strong MFA step-up'}
          icon={<KeyRound size={14} />}
          tone={recoveryPolicy ? 'healthy' : 'warning'}
        />
      </div>

      <div className="grid-equal">
        <section className="card">
          <div className="card-head">
            <div>
              <h2 className="card-title">Concurrency &amp; disruption ceilings</h2>
              <div className="card-description">Scheduler-enforced organization blast-radius boundaries</div>
            </div>
            <Link className="table-link" href="/settings/concurrency">
              {isAdmin ? 'Edit ceilings' : 'View details'} <ArrowRight size={12} />
            </Link>
          </div>
          <div className="card-body">
            {concurrency ? (
              <dl className="kv-list">
                <div className="kv-row"><dt>Max concurrent across organization</dt><dd className="monospace">{concurrency.limits.organization}</dd></div>
                <div className="kv-row"><dt>Max concurrent per fleet</dt><dd className="monospace">{concurrency.limits.fleet}</dd></div>
                <div className="kv-row"><dt>Max concurrent per site</dt><dd className="monospace">{concurrency.limits.site}</dd></div>
                <div className="kv-row"><dt>Max unavailable per site</dt><dd className="monospace">{concurrency.limits.maxUnavailablePerSite}</dd></div>
                <div className="kv-row"><dt>Max concurrent per cluster / node</dt><dd className="monospace">1 / 1 (fixed)</dd></div>
                <div className="kv-row"><dt>Policy revision</dt><dd className="monospace">rev {concurrency.revision}</dd></div>
              </dl>
            ) : (
              <EmptyState title="Concurrency policy unavailable" description="Check API connectivity to view organization ceilings." />
            )}
          </div>
        </section>

        <section className="card">
          <div className="card-head">
            <div>
              <h2 className="card-title">Built-in safety invariants</h2>
              <div className="card-description">Fail-closed protections enforced automatically on every managed cluster</div>
            </div>
            <Status value="Healthy" label="Enforced" />
          </div>
          <div className="card-body">
            <dl className="kv-list">
              <div className="kv-row"><dt>Default cluster posture</dt><dd>Observe-only (no mutations until explicitly enabled)</dd></div>
              <div className="kv-row"><dt>Control-plane nodes</dt><dd>Protected from worker drain campaigns</dd></div>
              <div className="kv-row"><dt>PodDisruptionBudgets</dt><dd>Zero-disruption budgets halt eviction</dd></div>
              <div className="kv-row"><dt>Local PersistentVolumes</dt><dd>Blocks drain unless replica safety is verified</dd></div>
              <div className="kv-row"><dt>Unknown / stale telemetry</dt><dd>Fail-closed — never treated as Ready or eligible</dd></div>
              <div className="kv-row"><dt>Identity recovery</dt><dd>Signed evidence + fresh MFA + monotonic fencing</dd></div>
            </dl>
          </div>
        </section>
      </div>

      <section className="card">
        <div className="card-head">
          <div>
            <h2 className="card-title">Cluster-local MaintenancePolicies</h2>
            <div className="card-description">Discovered CRD policies synchronized from connected cluster agents</div>
          </div>
          <span className="secondary-cell monospace">
            {clustersLoadState !== 'loaded'
              ? `Unavailable (${clustersLoadState})`
              : `${totalPolicies} policies across ${clusterPolicies.length} ${policyInventoryPartial ? 'inspected ' : ''}clusters`}
          </span>
        </div>
        <div className="table-wrap">
          {clustersLoadState !== 'loaded' ? (
            <EmptyState
              title={clustersLoadState === 'unauthorized' ? 'Cluster policies unauthorized' : clustersLoadState === 'malformed' ? 'Cluster directory malformed' : 'Cluster policies unavailable'}
              description={describeLoadFailure(clustersLoadState, 'cluster policy catalogs')}
              icon={<AlertTriangle size={16} />}
            />
          ) : totalPolicies > 0 ? (
            <table>
              <thead>
                <tr>
                  <th>Cluster</th>
                  <th>Policy</th>
                  <th>Delivery</th>
                  <th>Allowed actions</th>
                  <th>Node selector</th>
                  <th>Freshness</th>
                </tr>
              </thead>
              <tbody>
                {clusterPolicies.flatMap(({cluster, catalog}) =>
                  (catalog.items ?? []).map(item => (
                    <tr key={`${cluster.id}/${item.policy.uid}`}>
                      <td>
                        <Link className="primary-cell row-link" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}?tab=configuration`}>
                          {cluster.name}
                        </Link>
                      </td>
                      <td>
                        <span className="primary-cell monospace">{item.policy.name}</span>
                        <div className="secondary-cell monospace">gen {item.policy.generation}{item.suspended ? ' · suspended' : ''}</div>
                      </td>
                      <td>
                        <Status
                          value={catalog.maintenanceDeliveryEnabled && !item.suspended ? 'Healthy' : 'Disabled'}
                          label={item.suspended ? 'Suspended' : catalog.maintenanceDeliveryEnabled ? 'Enabled' : 'Observe-only'}
                        />
                      </td>
                      <td className="monospace">
                        {item.allowedActions?.length ? item.allowedActions.join(', ') : 'None (deny all)'}
                      </td>
                      <td className="monospace secondary-cell">{formatLabelSelector(item.nodeSelector)}</td>
                      <td className="secondary-cell table-nowrap">
                        <Status value={catalog.fresh ? 'Connected' : 'Stale'} label={catalog.fresh ? relative(catalog.observedAt) : 'Stale'} />
                      </td>
                    </tr>
                  )),
                )}
              </tbody>
            </table>
          ) : (
            <EmptyState
              title="No cluster-local MaintenancePolicies discovered"
              description="Connected clusters remain observe-only until a MaintenancePolicy CRD is installed and synced."
              icon={<ShieldCheck size={16} />}
            />
          )}
        </div>
      </section>
    </Shell>
  )
}
