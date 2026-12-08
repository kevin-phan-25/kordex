'use client'

import Link from 'next/link'
import {useEffect,useState} from 'react'
import {Check,ChevronLeft,ChevronRight,Clipboard,LoaderCircle,LockKeyhole,ShieldCheck} from 'lucide-react'
import {date} from '../lib/format'
import {buildInstallCommand,validAgentImageDigest,validAgentImageRepository,validHTTPSOrigin,validKubernetesSecretName} from '../lib/connect-cluster'
import type {Cluster,Fleet,Page,Role,Site} from '../lib/types'

type Method='helm'|'kustomize'
type Enrollment={token:string;expiresAt:string;clusterId:string}
type Props={sites:Site[];fleets:Fleet[];organizationID:string;role:Role}

export function ConnectClusterWizard({sites,fleets,organizationID,role}:Props) {
  const canRegister=role==='administrator'
  const [siteOptions,setSiteOptions]=useState(sites)
  const [fleetOptions,setFleetOptions]=useState(fleets)
  const [step,setStep]=useState(1)
  const [name,setName]=useState('')
  const [siteId,setSiteId]=useState(sites.length===1?sites[0].id:'')
  const [fleetId,setFleetId]=useState(fleets.length===1?fleets[0].id:'')
  const [method,setMethod]=useState<Method>('helm')
  const [hubURL,setHubURL]=useState('')
  const [imageRepository,setImageRepository]=useState('')
  const [imageDigest,setImageDigest]=useState('')
  const [caSecretName,setCaSecretName]=useState('')
  const [imagePullSecretName,setImagePullSecretName]=useState('')
  const [logsEnabled,setLogsEnabled]=useState(false)
  const [cluster,setCluster]=useState<Cluster|null>(null)
  const [enrollment,setEnrollment]=useState<Enrollment|null>(null)
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const [scopeBusy,setScopeBusy]=useState(false)
  const [connected,setConnected]=useState(false)
  const [lastChecked,setLastChecked]=useState<string|null>(null)
  const [copied,setCopied]=useState(false)

  const digestValid=validAgentImageDigest(imageDigest)
  const repositoryValid=validAgentImageRepository(imageRepository)
  const command=cluster?buildInstallCommand({target:cluster,method,hubURL,repository:imageRepository,digest:imageDigest,caSecretName,imagePullSecretName,logsEnabled}):''

  useEffect(()=>{
    if(!cluster||connected)return
    let stopped=false
    const poll=async()=>{
      try {
        const response=await fetch('/api/kordex/dashboard/clusters?limit=500',{cache:'no-store'})
        if(!response.ok)return
        const page=await response.json() as Page<Cluster>
        const current=page.items.find(item=>item.id===cluster.id)
        if(stopped)return
        setLastChecked(new Date().toISOString())
        if(current?.connected&&current.lastHeartbeatAt){setCluster(current);setConnected(true);setEnrollment(null)}
      } catch {/* Polling remains active; the page never equates an API timeout with health. */}
    }
    void poll()
    const timer=window.setInterval(()=>void poll(),5000)
    return()=>{stopped=true;window.clearInterval(timer)}
  },[cluster,connected])

  async function register() {
    if(!canRegister||!name.trim()||!siteId||!fleetId||!validHTTPSOrigin(hubURL))return
    setBusy(true);setError('')
    try {
      const headers={'content-type':'application/json','x-kordex-expected-organization':organizationID}
      const registration=await fetch('/api/kordex/clusters',{method:'POST',headers,body:JSON.stringify({name:name.trim(),siteId,fleetId,provider:'self-managed'}),cache:'no-store'})
      if(!registration.ok){setError(`Cluster registration was rejected (${registration.status}). Check your role and the selected site and fleet.`);return}
      const created=await registration.json() as Cluster
      setCluster(created)
      const tokenResponse=await fetch(`/api/kordex/clusters/${encodeURIComponent(created.id)}/enrollment-tokens`,{method:'POST',headers,body:'{}',cache:'no-store'})
      if(!tokenResponse.ok){setError(tokenResponse.status===409?'This cluster already has an active agent identity. To preserve that identity, do not issue another token; inspect the existing cluster connection in Clusters.':`Cluster registered, but a one-time token could not be issued (${tokenResponse.status}). The registration is preserved; continue from Settings → Administration if an administrator needs to retry.`);setStep(3);return}
      setEnrollment(await tokenResponse.json() as Enrollment)
      setStep(3)
    } catch {setError('The management API could not complete registration. Check the connection and retry; no token is shown unless issuance succeeded.')}
    finally {setBusy(false)}
  }

  async function createDefaultScope() {
    if(!canRegister||scopeBusy)return
    setScopeBusy(true);setError('')
    try {
      const headers={'content-type':'application/json','x-kordex-expected-organization':organizationID}
      let nextSites=siteOptions
      let nextFleets=fleetOptions
      if(!nextSites.length){
        const response=await fetch('/api/kordex/sites',{method:'POST',headers,body:JSON.stringify({name:'Default site',region:'Unspecified'}),cache:'no-store'})
        if(!response.ok)throw new Error(`Site creation rejected (${response.status})`)
        nextSites=[await response.json() as Site];setSiteOptions(nextSites);setSiteId(nextSites[0].id)
      }
      if(!nextFleets.length){
        const response=await fetch('/api/kordex/fleets',{method:'POST',headers,body:JSON.stringify({name:'Default fleet'}),cache:'no-store'})
        if(!response.ok)throw new Error(`Fleet creation rejected (${response.status})`)
        nextFleets=[await response.json() as Fleet];setFleetOptions(nextFleets);setFleetId(nextFleets[0].id)
      }
    } catch(error) {setError(error instanceof Error?error.message:'Default site and fleet creation failed. Check administrator access and retry.')}
    finally {setScopeBusy(false)}
  }

  async function copyCommands(){
    if(!command)return
    try {await navigator.clipboard.writeText(command);setCopied(true);window.setTimeout(()=>setCopied(false),1800)}
    catch {setError('Clipboard access was denied. Select and copy the installation commands manually.')}
  }

  const scopeReady=Boolean(siteId&&fleetId)
  const installReady=validHTTPSOrigin(hubURL)&&repositoryValid&&digestValid&&validKubernetesSecretName(caSecretName)&&validKubernetesSecretName(imagePullSecretName)
  return <div className="card connect-wizard">
    <div className="card-body">
      <div className="wizard-stepper" aria-label="Cluster connection steps">
        {[['1','Cluster'],['2','Install'],['3','Verify']].map(([number,label],index)=><div className={`wizard-step ${step===index+1?'active':step>index+1?'complete':''}`} key={number}><span>{step>index+1?<Check size={14}/>:number}</span><strong>{label}</strong></div>)}
      </div>
      {!canRegister&&<div className="banner warning" role="status">Cluster registration requires an organization administrator. You can inspect existing clusters, or ask an administrator to complete these steps.</div>}
      {step===1&&<section aria-labelledby="connect-cluster-heading"><h2 id="connect-cluster-heading" className="card-title">Name this cluster</h2><p className="page-subtitle">Kordex will assign a stable cluster identity and keep site and fleet ownership for access and maintenance policy.</p>
        <div className="form-grid connect-form">
          <div className="form-field"><label className="form-label" htmlFor="connect-cluster-name">Cluster name</label><input id="connect-cluster-name" className="text-input" value={name} onChange={event=>setName(event.target.value)} maxLength={128} autoComplete="off" placeholder="production-east" required disabled={!canRegister}/></div>
          <div className="form-field"><label className="form-label" htmlFor="connect-cluster-site">Site</label><select id="connect-cluster-site" className="form-select" value={siteId} onChange={event=>setSiteId(event.target.value)} disabled={!canRegister||siteOptions.length===1}><option value="">Choose a site</option>{siteOptions.map(site=><option value={site.id} key={site.id}>{site.name} · {site.region}</option>)}</select><div className="form-note">{siteOptions.length===1?'Automatically selected because your organization has one site.':'Choose one site to set the cluster scope.'}</div></div>
          <div className="form-field"><label className="form-label" htmlFor="connect-cluster-fleet">Fleet</label><select id="connect-cluster-fleet" className="form-select" value={fleetId} onChange={event=>setFleetId(event.target.value)} disabled={!canRegister||fleetOptions.length===1}><option value="">Choose a fleet</option>{fleetOptions.map(fleet=><option value={fleet.id} key={fleet.id}>{fleet.name}</option>)}</select><div className="form-note">{fleetOptions.length===1?'Automatically selected because your organization has one fleet.':'Choose one fleet to set the cluster scope.'}</div></div>
        </div>
        {(!siteOptions.length||!fleetOptions.length)&&<div className="banner info"><div><strong>Organization scope is not configured yet.</strong> Use a default site and fleet, then rename or reorganize them in Administration later.</div><button className="button small" type="button" onClick={()=>void createDefaultScope()} disabled={!canRegister||scopeBusy}>{scopeBusy?<LoaderCircle size={13}/>:null}Create missing defaults</button></div>}
        <div className="form-field"><label className="form-label" htmlFor="connect-hub-url">Kordex HTTPS endpoint</label><input id="connect-hub-url" className="text-input" value={hubURL} onChange={event=>setHubURL(event.target.value.trim())} placeholder="https://kordex.example.com" autoComplete="url" disabled={!canRegister}/><div className="form-note">Enter the HTTPS origin that managed clusters can reach. Do not use the dashboard URL unless it is also configured to serve the agent API.</div></div>
        <div className="banner info"><ShieldCheck size={16}/>Read-only observation is the default. This connection does not install the maintenance operator or enable mutation.</div>
        {error&&<div className="banner error" role="alert">{error}</div>}
        {canRegister&&(!name.trim()||!scopeReady||!validHTTPSOrigin(hubURL))&&<div className="form-note" role="status">To continue, enter a cluster name, select its site and fleet, and provide the HTTPS management origin.</div>}
        <div className="wizard-actions"><span/><button className="button primary" type="button" disabled={!canRegister||!name.trim()||!scopeReady||!validHTTPSOrigin(hubURL)||!siteOptions.length||!fleetOptions.length} onClick={()=>setStep(2)}>Choose installation <ChevronRight size={14}/></button></div>
      </section>}
      {step===2&&<section aria-labelledby="connect-install-heading"><h2 id="connect-install-heading" className="card-title">Choose how to install</h2><p className="page-subtitle">Both methods install only the read-only agent. The separate operator remains off.</p>
        <div className="grid-two install-methods">{(['helm','kustomize'] as const).map(value=><button type="button" key={value} className={`install-method ${method===value?'selected':''}`} aria-pressed={method===value} onClick={()=>setMethod(value)}><strong>{value==='helm'?'Helm':'Kustomize'}</strong><span>{value==='helm'?'Use the versioned Helm chart release asset.':'Use the agent-only observation overlay in the Kustomize release asset.'}</span><small>{method===value?'Selected':'Select installation method'}</small></button>)}</div>
        <details className="advanced-details"><summary>Required image and optional private registry / CA Secrets</summary>
          <div className="form-grid" style={{marginTop:12}}>
            <div className="form-field"><label className="form-label" htmlFor="connect-image-repo">Agent image repository</label><input id="connect-image-repo" className="text-input" value={imageRepository} onChange={event=>setImageRepository(event.target.value.trim())} placeholder="registry.example.com/kordex/agent" autoComplete="off"/><div className="form-note">Use the repository shown in the verified Community release manifest. A private mirror must preserve the same manifest digest.</div></div>
            <div className="form-field"><label className="form-label" htmlFor="connect-image-digest">Agent image digest</label><input id="connect-image-digest" className="text-input monospace" value={imageDigest} onChange={event=>setImageDigest(event.target.value.trim())} placeholder="sha256:…" autoComplete="off"/><div className="form-note">Enter the exact SHA-256 digest shown for the agent in the verified Community release manifest.</div></div>
            <div className="form-field"><label className="form-label" htmlFor="connect-pull-secret">Private registry pull Secret name <span className="secondary-cell">(optional)</span></label><input id="connect-pull-secret" className="text-input" value={imagePullSecretName} onChange={event=>setImagePullSecretName(event.target.value.trim())} placeholder="registry-credentials" autoComplete="off"/><div className="form-note">Create this Secret in kordex-system first. Only its name appears in the install command.</div></div>
            <div className="form-field"><label className="form-label" htmlFor="connect-ca-secret">Private CA Secret name <span className="secondary-cell">(optional)</span></label><input id="connect-ca-secret" className="text-input" value={caSecretName} onChange={event=>setCaSecretName(event.target.value.trim())} placeholder="kordex-management-ca" autoComplete="off"/><div className="form-note">Create a Secret in kordex-system with key ca.crt. Only its name is included.</div></div>
          </div>
          <label style={{display:'flex',gap:10,alignItems:'flex-start',margin:'12px 0',cursor:'pointer'}}><input type="checkbox" checked={logsEnabled} onChange={event=>setLogsEnabled(event.target.checked)}/><span><strong>Allow operator-initiated pod logs</strong><span className="form-note" style={{display:'block'}}>Adds only Kubernetes get access to pods and pods/log. Logs remain on-demand and bounded; no shell, exec, or automatic log collection is enabled.</span></span></label>
          <div className="form-note"><LockKeyhole size={13}/> Secret contents never enter Kordex installation values; the token is read interactively from the terminal.</div>
        </details>
        {!installReady&&<div className="banner warning" role="status">Enter the reachable HTTPS hub origin and the agent repository and SHA-256 digest from the verified Community release manifest to continue.</div>}
        {error&&<div className="banner error" role="alert">{error}</div>}
        <div className="wizard-actions"><button className="button" type="button" onClick={()=>setStep(1)}><ChevronLeft size={14}/>Back</button><button className="button primary" type="button" disabled={!canRegister||!installReady||busy} onClick={()=>void register()}>{busy?<LoaderCircle size={14}/>:null}Register and create one-time token <ChevronRight size={14}/></button></div>
      </section>}
      {step===3&&<section aria-labelledby="connect-verify-heading"><h2 id="connect-verify-heading" className="card-title">Install and verify</h2><p className="page-subtitle">{cluster?<>Registered <strong>{cluster.name}</strong>. The enrollment credential is single-use and expires {enrollment?date(enrollment.expiresAt):'soon'}.</>: 'Cluster registration was preserved.'}</p>
        {enrollment&&<div className="form-field"><label className="form-label" htmlFor="connect-token">One-time enrollment token</label><textarea id="connect-token" className="text-input monospace" readOnly rows={3} value={enrollment.token} aria-describedby="connect-token-warning"/><div id="connect-token-warning" className="form-note">Shown only in this session. Store it in a protected file and do not put it in a command argument, Helm values, or a manifest.</div></div>}
        {enrollment&&<><div className="form-field"><div className="form-label">Installation commands · {method==='helm'?'Helm':'Kustomize'}</div><pre className="code-block connect-command"><code>{command}</code></pre><button className="button small" type="button" onClick={()=>void copyCommands()}>{copied?<Check size={13}/>:<Clipboard size={13}/>} {copied?'Copied':'Copy commands'}</button></div><div className="banner warning">Download the matching versioned chart or Kustomize installer from the Community release, verify it using the published checksum and signature instructions, and update the asset path in the command. Use the matching release manifest image digest and make sure the registry is reachable or create the optional image-pull Secret.</div></>}
        <div className={`banner ${connected?'success':'info'}`} role="status">{connected?<><Check size={15}/>{cluster?.name} connected. The hub has received a cluster heartbeat. Inventory may take another reporting cycle to appear.</>:<><LoaderCircle size={15}/>Waiting for the first authenticated agent heartbeat. This page checks the hub every five seconds; a missing heartbeat is not shown as healthy.</>}</div>
        <div className="form-note">Last checked: {lastChecked?date(lastChecked):'Waiting for first check'} · Registration ID: {cluster?.id??'not issued'}</div>
        {cluster&&<div className="wizard-actions"><Link className="button" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}>Open cluster details</Link><button className="button" type="button" onClick={()=>setStep(2)}>Review install settings</button><Link className="button primary" href="/fleet?tab=clusters">View clusters</Link></div>}
      </section>}
    </div>
  </div>
}
