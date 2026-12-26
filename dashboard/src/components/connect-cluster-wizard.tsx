'use client'

import Link from 'next/link'
import {useEffect, useState} from 'react'
import {Check, ChevronLeft, ChevronRight, Clipboard, LoaderCircle, LockKeyhole, ShieldCheck} from 'lucide-react'
import {date} from '../lib/format'
import {
  buildInstallCommand,
  pollClusterRegistrationStatus,
  validAgentImageDigest,
  validAgentImageRepository,
  validHTTPSOrigin,
  validKubernetesSecretName,
} from '../lib/connect-cluster'
import type {Cluster, Fleet, Role, Site} from '../lib/types'

type Method = 'helm' | 'kustomize'
type Enrollment = {token: string; expiresAt: string; clusterId: string}
type Props = {sites: Site[]; fleets: Fleet[]; organizationID: string; role: Role}

const steps = [
  ['1', 'Cluster'],
  ['2', 'Connectivity'],
  ['3', 'Install'],
  ['4', 'Run commands'],
  ['5', 'Verify'],
] as const

export function ConnectClusterWizard({sites, fleets, organizationID, role}: Props) {
  const canRegister = role === 'administrator' || role === 'operator'
  const [siteOptions, setSiteOptions] = useState(sites)
  const [fleetOptions, setFleetOptions] = useState(fleets)
  const [step, setStep] = useState(1)
  const [name, setName] = useState('')
  const [provider, setProvider] = useState<'self-managed' | 'gke' | 'eks' | 'aks'>('self-managed')
  const [gcpProjectId, setGcpProjectId] = useState('')
  const [gcpLocation, setGcpLocation] = useState('')
  const [siteId, setSiteId] = useState(sites.length === 1 ? sites[0].id : '')
  const [fleetId, setFleetId] = useState(fleets.length === 1 ? fleets[0].id : '')
  const [method, setMethod] = useState<Method>('helm')
  const [hubURL, setHubURL] = useState('')
  const [imageRepository, setImageRepository] = useState('')
  const [imageDigest, setImageDigest] = useState('')
  const [caSecretName, setCaSecretName] = useState('')
  const [imagePullSecretName, setImagePullSecretName] = useState('')
  const [logsEnabled, setLogsEnabled] = useState(false)
  const [cluster, setCluster] = useState<Cluster | null>(null)
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [scopeBusy, setScopeBusy] = useState(false)
  const [connected, setConnected] = useState(false)
  const [pollNotice, setPollNotice] = useState('')
  const [lastChecked, setLastChecked] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const digestValid = validAgentImageDigest(imageDigest)
  const repositoryValid = validAgentImageRepository(imageRepository)
  const caValid = validKubernetesSecretName(caSecretName)
  const pullValid = validKubernetesSecretName(imagePullSecretName)
  const command = cluster
    ? buildInstallCommand({
        target: cluster,
        method,
        hubURL,
        repository: imageRepository,
        digest: imageDigest,
        caSecretName,
        imagePullSecretName,
        logsEnabled,
      })
    : ''

  useEffect(() => {
    if (!cluster || connected) return
    let stopped = false
    const poll = async () => {
      const result = await pollClusterRegistrationStatus(cluster.id, async (limit, offset) => {
        const response = await fetch(`/api/kordex/dashboard/clusters?limit=${limit}&offset=${offset}`, {cache: 'no-store'})
        if (!response.ok) return {ok: false, status: response.status}
        const payload = await response.json() as unknown
        return {ok: true, status: response.status, payload}
      })
      if (stopped) return
      setLastChecked(new Date().toISOString())
      if (result.kind === 'connected') {
        setCluster(result.cluster)
        setConnected(true)
        setPollNotice('')
        setEnrollment(null)
        setStep(5)
      } else if (result.kind === 'pending_heartbeat') {
        setPollNotice('')
      } else if (result.kind === 'verification_incomplete') {
        setPollNotice(
          result.reason === 'malformed_response'
            ? `Cluster registration ${cluster.id} is preserved, but verification polling received malformed directory pagination metadata. Confirm connectivity in Clusters or via the Hub API once the directory response recovers.`
            : `Cluster registration ${cluster.id} succeeded, but it was not found within the first ${result.loadedCount} loaded clusters (${result.pagesChecked} bounded pages checked). This does not mean registration failed; direct cluster-ID lookup requires a Hub API endpoint. Verify heartbeat status from Clusters or the CLI.`,
        )
      } else if (result.kind === 'unavailable') {
        setPollNotice('Cluster status check could not reach the Hub API. Registration is preserved; polling will continue automatically.')
      }
    }
    void poll()
    const timer = window.setInterval(() => void poll(), 5000)
    return () => {
      stopped = true
      window.clearInterval(timer)
    }
  }, [cluster, connected])

  async function register() {
    if (!canRegister || !name.trim() || !siteId || !fleetId || !validHTTPSOrigin(hubURL)) return
    setBusy(true)
    setError('')
    try {
      const headers = {'content-type': 'application/json', 'x-kordex-expected-organization': organizationID}
      const payload: Record<string, unknown> = {name: name.trim(), siteId, fleetId, provider}
      if (provider === 'gke') {
        payload.providerMetadata = {gcpProjectId: gcpProjectId.trim(), location: gcpLocation.trim()}
      }
      const registration = await fetch('/api/kordex/clusters', {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        cache: 'no-store',
      })
      if (!registration.ok) {
        setError(`Cluster registration was rejected (${registration.status}). Check your role and selected site and fleet.`)
        return
      }
      const created = (await registration.json()) as Cluster
      setCluster(created)
      const tokenResponse = await fetch(`/api/kordex/clusters/${encodeURIComponent(created.id)}/enrollment-tokens`, {
        method: 'POST',
        headers,
        body: '{}',
        cache: 'no-store',
      })
      if (!tokenResponse.ok) {
        setError(
          tokenResponse.status === 409
            ? 'This cluster already has an active agent identity. Inspect the existing cluster in Clusters rather than re-enrolling.'
            : `Cluster registered, but a one-time token could not be issued (${tokenResponse.status}). Continue from Settings → Administration if retry is needed.`,
        )
        setStep(4)
        return
      }
      setEnrollment((await tokenResponse.json()) as Enrollment)
      setStep(4)
    } catch {
      setError('The management API could not complete registration. Retry once Hub connectivity is confirmed.')
    } finally {
      setBusy(false)
    }
  }

  async function createDefaultScope() {
    if (!canRegister || scopeBusy) return
    setScopeBusy(true)
    setError('')
    try {
      const headers = {'content-type': 'application/json', 'x-kordex-expected-organization': organizationID}
      let nextSites = siteOptions
      let nextFleets = fleetOptions
      if (!nextSites.length) {
        const response = await fetch('/api/kordex/sites', {
          method: 'POST',
          headers,
          body: JSON.stringify({name: 'Default site', region: 'Unspecified'}),
          cache: 'no-store',
        })
        if (!response.ok) throw new Error(`Site creation rejected (${response.status})`)
        nextSites = [(await response.json()) as Site]
        setSiteOptions(nextSites)
        setSiteId(nextSites[0].id)
      }
      if (!nextFleets.length) {
        const response = await fetch('/api/kordex/fleets', {
          method: 'POST',
          headers,
          body: JSON.stringify({name: 'Default fleet'}),
          cache: 'no-store',
        })
        if (!response.ok) throw new Error(`Fleet creation rejected (${response.status})`)
        nextFleets = [(await response.json()) as Fleet]
        setFleetOptions(nextFleets)
        setFleetId(nextFleets[0].id)
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Default site and fleet creation failed.')
    } finally {
      setScopeBusy(false)
    }
  }

  async function copyCommands() {
    if (!command) return
    try {
      await navigator.clipboard.writeText(command)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      setError('Clipboard access was denied. Select and copy the installation commands manually.')
    }
  }

  const scopeReady = Boolean(siteId && fleetId)
  const providerReady = provider !== 'gke' || Boolean(gcpProjectId.trim() && gcpLocation.trim())
  const step1Ready = Boolean(canRegister && name.trim() && scopeReady && providerReady && siteOptions.length && fleetOptions.length)
  const step2Ready = Boolean(validHTTPSOrigin(hubURL) && caValid && pullValid)
  const step3Ready = Boolean(step2Ready && repositoryValid && digestValid)

  return (
    <div className="card connect-wizard">
      <div className="card-body">
        <div className="wizard-stepper" aria-label="Cluster connection steps">
          {steps.map(([number, label], index) => (
            <div
              className={`wizard-step ${step === index + 1 ? 'active' : step > index + 1 ? 'complete' : ''}`}
              key={number}
            >
              <span>{step > index + 1 ? <Check size={13} /> : number}</span>
              <strong>{label}</strong>
            </div>
          ))}
        </div>

        {!canRegister && (
          <div className="banner warning" role="status">
            Cluster registration requires an organization operator or administrator. You can inspect existing clusters, or ask an operator or administrator to complete onboarding.
          </div>
        )}

        {step === 1 && (
          <section aria-labelledby="connect-step-1">
            <h2 id="connect-step-1" className="card-title">1. Identify your cluster</h2>
            <p className="page-subtitle">
              Architecturally compatible with standard Kubernetes APIs for read-only Observer registration. Tested connectivity is established on disposable Kind and self-managed lab clusters; qualified lifecycle operations are tracked separately under Compatibility. OpenShift restricted SCC compatibility and production support for GKE, EKS, AKS, Talos, Kairos, or air-gapped deployment profiles remain unqualified.
            </p>
            <div className="form-grid connect-form">
              <div className="form-field">
                <label className="form-label" htmlFor="connect-cluster-name">Cluster name</label>
                <input
                  id="connect-cluster-name"
                  className="text-input"
                  value={name}
                  onChange={e => setName(e.target.value)}
                  maxLength={128}
                  autoComplete="off"
                  placeholder="production-east-k8s"
                  required
                  disabled={!canRegister}
                />
                <div className="form-note">Human-readable identifier used in dashboards, policies, and audit logs.</div>
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="connect-cluster-site">Site</label>
                <select
                  id="connect-cluster-site"
                  className="form-select"
                  value={siteId}
                  onChange={e => setSiteId(e.target.value)}
                  disabled={!canRegister || siteOptions.length === 1}
                >
                  <option value="">Choose a site</option>
                  {siteOptions.map(site => (
                    <option value={site.id} key={site.id}>{site.name} · {site.region}</option>
                  ))}
                </select>
                <div className="form-note">
                  {siteOptions.length === 1 ? 'Automatically selected (single site configured).' : 'Groups clusters for site concurrency ceilings.'}
                </div>
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="connect-cluster-fleet">Fleet</label>
                <select
                  id="connect-cluster-fleet"
                  className="form-select"
                  value={fleetId}
                  onChange={e => setFleetId(e.target.value)}
                  disabled={!canRegister || fleetOptions.length === 1}
                >
                  <option value="">Choose a fleet</option>
                  {fleetOptions.map(fleet => (
                    <option value={fleet.id} key={fleet.id}>{fleet.name}</option>
                  ))}
                </select>
                <div className="form-note">
                  {fleetOptions.length === 1 ? 'Automatically selected (single fleet configured).' : 'Groups clusters for rollout targeting.'}
                </div>
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="connect-cluster-provider">Infrastructure provider</label>
                <select
                  id="connect-cluster-provider"
                  className="form-select"
                  value={provider}
                  onChange={e => setProvider(e.target.value as 'self-managed' | 'gke' | 'eks' | 'aks')}
                  disabled={!canRegister}
                >
                  <option value="self-managed">Self-managed Kubernetes (Observer registration; distribution verified only when reported)</option>
                  <option value="gke">Google Kubernetes Engine (GKE — Observer registration; lifecycle unqualified)</option>
                  <option value="eks">Amazon EKS (Observer registration; lifecycle unqualified)</option>
                  <option value="aks">Azure AKS (Observer registration; lifecycle unqualified)</option>
                </select>
                <div className="form-note">Select GKE to bind project/location metadata for optional node-pool workflows.</div>
              </div>
            </div>
            {provider === 'gke' && (
              <div className="form-grid connect-form">
                <div className="form-field">
                  <label className="form-label" htmlFor="connect-gcp-project">GCP project ID</label>
                  <input
                    id="connect-gcp-project"
                    className="text-input"
                    value={gcpProjectId}
                    onChange={e => setGcpProjectId(e.target.value)}
                    placeholder="my-gcp-project-123"
                    required
                    disabled={!canRegister}
                  />
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="connect-gcp-location">GKE location (zone or region)</label>
                  <input
                    id="connect-gcp-location"
                    className="text-input"
                    value={gcpLocation}
                    onChange={e => setGcpLocation(e.target.value)}
                    placeholder="us-east1-b"
                    required
                    disabled={!canRegister}
                  />
                </div>
              </div>
            )}

            {(!siteOptions.length || !fleetOptions.length) && (
              <div className="banner info">
                <div>
                  <strong>Organization scope is not configured yet.</strong> Create a default site and fleet now; you can rename them under Settings later.
                </div>
                <button className="button small" type="button" onClick={() => void createDefaultScope()} disabled={!canRegister || scopeBusy}>
                  {scopeBusy ? <LoaderCircle size={13} /> : null}
                  Create defaults
                </button>
              </div>
            )}

            <div className="banner info">
              <ShieldCheck size={16} />
              <span>Read-only observation is the default. This wizard installs only the outbound Agent; the local maintenance Operator remains off unless separately deployed.</span>
            </div>

            {error && <div className="banner error" role="alert">{error}</div>}
            <div className="wizard-actions">
              <span />
              <button className="button primary" type="button" disabled={!step1Ready} onClick={() => setStep(2)}>
                Configure connectivity <ChevronRight size={14} />
              </button>
            </div>
          </section>
        )}

        {step === 2 && (
          <section aria-labelledby="connect-step-2">
            <h2 id="connect-step-2" className="card-title">2. Hub connectivity &amp; trust</h2>
            <p className="page-subtitle">
              Specify the HTTPS Agent API origin reachable from this cluster, plus optional private CA or registry credentials for air-gapped networks.
            </p>
            <div className="form-field" style={{marginTop: 14}}>
              <label className="form-label" htmlFor="connect-hub-url">Kordex Agent HTTPS endpoint</label>
              <input
                id="connect-hub-url"
                className="text-input"
                value={hubURL}
                onChange={e => setHubURL(e.target.value.trim())}
                placeholder="https://agent-api.kordex.example.com"
                autoComplete="url"
                disabled={!canRegister}
              />
              <div className="form-note">HTTPS origin serving the outbound Agent mTLS/relay API. TLS certificate verification is always enforced.</div>
            </div>

            <div className="form-grid">
              <div className="form-field">
                <label className="form-label" htmlFor="connect-ca-secret">Custom CA Secret name <span className="secondary-cell">(optional)</span></label>
                <input
                  id="connect-ca-secret"
                  className="text-input"
                  value={caSecretName}
                  onChange={e => setCaSecretName(e.target.value.trim())}
                  placeholder="kordex-management-ca"
                  autoComplete="off"
                />
                <div className="form-note">Pre-created Secret in <code>kordex-system</code> containing <code>ca.crt</code>. Only the name is referenced.</div>
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="connect-pull-secret">Image pull Secret name <span className="secondary-cell">(optional)</span></label>
                <input
                  id="connect-pull-secret"
                  className="text-input"
                  value={imagePullSecretName}
                  onChange={e => setImagePullSecretName(e.target.value.trim())}
                  placeholder="registry-credentials"
                  autoComplete="off"
                />
                <div className="form-note">For private or air-gapped registries. Secret values never enter Kordex manifests.</div>
              </div>
            </div>

            <label style={{display: 'flex', gap: 10, alignItems: 'flex-start', margin: '8px 0 14px', cursor: 'pointer'}}>
              <input type="checkbox" checked={logsEnabled} onChange={e => setLogsEnabled(e.target.checked)} />
              <span>
                <strong>Allow on-demand operator pod logs</strong>
                <span className="form-note" style={{display: 'block'}}>
                  Grants bounded <code>get</code> access to <code>pods/log</code> only. No shell, exec, or continuous log shipping.
                </span>
              </span>
            </label>

            {!step2Ready && hubURL.length > 0 && (
              <div className="banner warning" role="status">
                Enter a valid HTTPS origin and valid Kubernetes Secret names (lowercase RFC 1123) if specified.
              </div>
            )}
            <div className="wizard-actions">
              <button className="button" type="button" onClick={() => setStep(1)}>
                <ChevronLeft size={14} />
                Back
              </button>
              <button className="button primary" type="button" disabled={!step2Ready} onClick={() => setStep(3)}>
                Choose install method <ChevronRight size={14} />
              </button>
            </div>
          </section>
        )}

        {step === 3 && (
          <section aria-labelledby="connect-step-3">
            <h2 id="connect-step-3" className="card-title">3. Install method &amp; verified image digest</h2>
            <p className="page-subtitle">
              Choose Helm or Kustomize and supply the digest-pinned Agent image from your verified release manifest or private mirror.
            </p>
            <div className="grid-two install-methods">
              {(['helm', 'kustomize'] as const).map(value => (
                <button
                  type="button"
                  key={value}
                  className={`install-method ${method === value ? 'selected' : ''}`}
                  aria-pressed={method === value}
                  onClick={() => setMethod(value)}
                >
                  <strong>{value === 'helm' ? 'Helm chart' : 'Kustomize overlay'}</strong>
                  <span>
                    {value === 'helm'
                      ? 'Versioned Community Helm release chart for clean repeatable upgrades.'
                      : 'Agent-only observation Kustomize overlay for GitOps repositories.'}
                  </span>
                  <small>{method === value ? 'Selected' : 'Select method'}</small>
                </button>
              ))}
            </div>

            <div className="form-grid">
              <div className="form-field">
                <label className="form-label" htmlFor="connect-image-repo">Agent image repository</label>
                <input
                  id="connect-image-repo"
                  className="text-input"
                  value={imageRepository}
                  onChange={e => setImageRepository(e.target.value.trim())}
                  placeholder="registry.example.com/kordex/agent"
                  autoComplete="off"
                />
                <div className="form-note">Must match the verified release manifest or mirrored image digest.</div>
              </div>
              <div className="form-field">
                <label className="form-label" htmlFor="connect-image-digest">Agent image SHA-256 digest</label>
                <input
                  id="connect-image-digest"
                  className="text-input monospace"
                  value={imageDigest}
                  onChange={e => setImageDigest(e.target.value.trim())}
                  placeholder="sha256:..."
                  autoComplete="off"
                />
                <div className="form-note">Immutable digest pin prevents supply-chain drift.</div>
              </div>
            </div>

            <div className="form-note" style={{marginBottom: 10}}>
              <LockKeyhole size={13} />
              <span>Secret values never enter install commands; the one-time enrollment token is piped securely from your terminal.</span>
            </div>

            {!step3Ready && (
              <div className="banner warning" role="status">
                Provide the verified Agent image repository and exact <code>sha256:</code> digest to generate safe installation commands.
              </div>
            )}
            {error && <div className="banner error" role="alert">{error}</div>}
            <div className="wizard-actions">
              <button className="button" type="button" onClick={() => setStep(2)}>
                <ChevronLeft size={14} />
                Back
              </button>
              <button className="button primary" type="button" disabled={!canRegister || !step3Ready || busy} onClick={() => void register()}>
                {busy ? <LoaderCircle size={14} /> : null}
                Register &amp; generate commands <ChevronRight size={14} />
              </button>
            </div>
          </section>
        )}

        {step === 4 && (
          <section aria-labelledby="connect-step-4">
            <h2 id="connect-step-4" className="card-title">4. Run installation commands</h2>
            <p className="page-subtitle">
              {cluster
                ? <>Registered <strong>{cluster.name}</strong>. Single-use enrollment token expires {enrollment ? date(enrollment.expiresAt) : 'shortly'}.</>
                : 'Cluster registration was preserved.'}
            </p>
            {enrollment && (
              <div className="form-field" style={{marginTop: 14}}>
                <label className="form-label" htmlFor="connect-token">One-time enrollment token (shown once)</label>
                <textarea
                  id="connect-token"
                  className="text-input monospace"
                  readOnly
                  rows={3}
                  value={enrollment.token}
                  aria-describedby="connect-token-warning"
                />
                <div id="connect-token-warning" className="form-note">
                  Store in a temporary <code>0600</code> file or paste interactively at the prompt. Never commit to Git, Helm values, or shell history.
                </div>
              </div>
            )}
            {enrollment && (
              <div className="form-field">
                <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6}}>
                  <div className="form-label" style={{marginBottom: 0}}>Commands · {method === 'helm' ? 'Helm' : 'Kustomize'}</div>
                  <button className="button small" type="button" onClick={() => void copyCommands()}>
                    {copied ? <Check size={13} /> : <Clipboard size={13} />}
                    {copied ? 'Copied' : 'Copy commands'}
                  </button>
                </div>
                <pre className="code-block connect-command"><code>{command}</code></pre>
              </div>
            )}
            <div className="banner info" role="status">
              <LoaderCircle size={15} className="search-spinner" />
              <span>Listening for the first authenticated Agent heartbeat (auto-checks every 5s). Last check: {lastChecked ? date(lastChecked) : 'starting…'}</span>
            </div>
            {pollNotice && (
              <div className="banner warning" role="status">
                <span><strong>Verification incomplete:</strong> {pollNotice}</span>
              </div>
            )}
            <div className="wizard-actions">
              <button className="button" type="button" onClick={() => setStep(3)}>
                <ChevronLeft size={14} />
                Review settings
              </button>
              <button className="button primary" type="button" onClick={() => setStep(5)}>
                Check verification status <ChevronRight size={14} />
              </button>
            </div>
          </section>
        )}

        {step === 5 && (
          <section aria-labelledby="connect-step-5">
            <h2 id="connect-step-5" className="card-title">5. Verify registration &amp; inventory</h2>
            <p className="page-subtitle">
              Confirm authenticated Agent connectivity and initial node observation before planning any operations.
            </p>
            <div className={`banner ${connected ? 'success' : 'info'}`} role="status" style={{marginTop: 14}}>
              {connected ? (
                <>
                  <Check size={15} />
                  <span>
                    <strong>{cluster?.name} is connected.</strong> The Hub has received a signed Agent heartbeat and bound the permanent cluster identity. Node and workload inventory will populate on the next report cycle.
                  </span>
                </>
              ) : (
                <>
                  <LoaderCircle size={15} className="search-spinner" />
                  <span>
                    Waiting for first authenticated Agent heartbeat from <strong>{cluster?.name ?? 'cluster'}</strong>. A missing heartbeat is never reported as healthy.
                  </span>
                </>
              )}
            </div>
            {!connected && pollNotice && (
              <div className="banner warning" role="status">
                <span><strong>Verification incomplete:</strong> {pollNotice}</span>
              </div>
            )}
            <div className="form-note">
              Last checked: {lastChecked ? date(lastChecked) : 'Waiting…'} · Registration ID: <span className="monospace">{cluster?.id ?? 'not issued'}</span>
            </div>
            {cluster && (
              <div className="wizard-actions">
                <button className="button" type="button" onClick={() => setStep(4)}>
                  <ChevronLeft size={14} />
                  Back to commands
                </button>
                <div style={{display: 'flex', gap: 8, flexWrap: 'wrap'}}>
                  <Link className="button" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>Open cluster details</Link>
                  <Link className="button primary" href="/clusters">View all clusters</Link>
                </div>
              </div>
            )}
          </section>
        )}
      </div>
    </div>
  )
}
