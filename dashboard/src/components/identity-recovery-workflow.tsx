'use client'

import {useEffect,useState} from 'react'
import {useRouter} from 'next/navigation'
import {Check,Clipboard,LoaderCircle,ShieldAlert,ShieldCheck} from 'lucide-react'
import type {Cluster,Role} from '../lib/types'
import {date,shortID} from '../lib/format'

type Recovery={id:string;clusterId:string;state:string;mode:string;initiatedBy:string;approvedBy?:string;createdAt:string}
type Evidence={
  managedClusterId:string;clusterUid:string;newIdentityKeyId:string;fencingGeneration:number
  nodeMaintenanceCount:number;activeOperationCount:number;pendingAcknowledgementCount:number
  activeReservationCount:number;observedAt:string
}
type RecoveryPolicy={mode:'two_person'|'single_owner';singleOwnerRequires?:string[];enterpriseTwoPersonEnforced?:boolean}
export type IdentityRecoveryReview={recovery:Recovery;evidence:Evidence}

export function IdentityRecoveryWorkflow({cluster,organizationID,role,subject,initialReview,initialError,hasRecoveryReference=false}:{
  cluster:Cluster;organizationID:string;role:Role;subject:string;initialReview?:IdentityRecoveryReview;initialError?:string;hasRecoveryReference?:boolean
}) {
  const router=useRouter()
  const [review,setReview]=useState<IdentityRecoveryReview|undefined>(initialReview)
  const [error,setError]=useState(initialError??'')
  const [busy,setBusy]=useState(false)
  const [copied,setCopied]=useState(false)
  const [recoveryPolicy,setRecoveryPolicy]=useState<RecoveryPolicy|null>(null)
  const [policyUnavailable,setPolicyUnavailable]=useState(false)
  const [policyBusy,setPolicyBusy]=useState(false)
  const [policyReason,setPolicyReason]=useState('')
  const [policyConfirmed,setPolicyConfirmed]=useState(false)
  const [policyError,setPolicyError]=useState('')
  const [stepUpRequired,setStepUpRequired]=useState(false)
  const [mode,setMode]=useState<'old-identity'|'independent-evidence'>(cluster.agentIdentityStatus==='Expired'?'independent-evidence':'old-identity')
  const [referenceProvided,setReferenceProvided]=useState(hasRecoveryReference)
  const canInitiate=role==='operator'||role==='administrator'
  const canApprove=role==='approver'||role==='administrator'
  const recoveryPath=review?`/recovery/identity?clusterId=${encodeURIComponent(cluster.id)}&recoveryId=${encodeURIComponent(review.recovery.id)}`:''

  useEffect(()=>{
    let active=true
    void fetch('/api/kordex/recovery-policy',{cache:'no-store'}).then(async response=>{
      if(!response.ok)throw new Error('recovery policy unavailable')
      const value=await response.json() as RecoveryPolicy
      if(value.mode!=='two_person'&&value.mode!=='single_owner')throw new Error('invalid recovery policy')
      if(active){setRecoveryPolicy(value);setPolicyUnavailable(false)}
    }).catch(()=>{if(active){setRecoveryPolicy(null);setPolicyUnavailable(true)}})
    return()=>{active=false}
  },[organizationID])

  async function submit(path:string,body:Record<string,unknown>) {
    setBusy(true);setError('')
    try {
      const response=await fetch(path,{method:'POST',headers:{'content-type':'application/json','x-kordex-expected-organization':organizationID},body:JSON.stringify(body),cache:'no-store'})
      const payload=await response.json().catch(()=>null) as {error?:string;id?:string;recovery?:Recovery}|null
      if(!response.ok){
        if(payload?.error==='recent_strong_authentication_required'){setStepUpRequired(true);throw new Error('This recovery action needs a recent strong sign-in from your organization identity provider.')}
        throw new Error(payload?.error?`Request rejected (${payload.error}). Check current identity and recovery prerequisites.`:`Request rejected (HTTP ${response.status}).`)
      }
      setStepUpRequired(false)
      if(payload?.recovery){setReview(current=>current?{...current,recovery:payload.recovery!}:current);return}
      if(typeof payload?.id==='string'){
        setReferenceProvided(true)
        const url=new URL(window.location.href);url.searchParams.set('recoveryId',payload.id);window.history.replaceState({},'',url)
        router.refresh()
        const detail=await fetch(`/api/kordex/clusters/${encodeURIComponent(cluster.id)}/registration-recoveries/${encodeURIComponent(payload.id)}`,{cache:'no-store'})
        if(detail.ok){setReview(await detail.json() as IdentityRecoveryReview)}
        else setError('The request was created, but its evidence could not be reloaded. Keep the recovery reference and refresh this page; do not start a second request.')
        return
      }
      throw new Error('The API returned an incomplete recovery result. Refresh status before retrying.')
    } catch(value) {setError(value instanceof Error?value.message:'The recovery request could not be completed. Check connectivity and retry.')}
    finally {setBusy(false)}
  }

  async function copyReference(){
    if(!recoveryPath)return
    try{await navigator.clipboard.writeText(`${window.location.origin}${recoveryPath}`);setCopied(true);window.setTimeout(()=>setCopied(false),1600)}
    catch{setError('Clipboard access was denied. Copy the recovery reference from the address bar.')}
  }

  async function changeRecoveryPolicy(){
    if(!recoveryPolicy||policyUnavailable||role!=='administrator'||!policyConfirmed||!policyReason.trim())return
    const nextMode=recoveryPolicy.mode==='two_person'?'single_owner':'two_person'
    setPolicyBusy(true);setPolicyError('')
    try{
      const response=await fetch('/api/kordex/recovery-policy',{method:'PUT',headers:{'content-type':'application/json','x-kordex-expected-organization':organizationID},body:JSON.stringify({expectedMode:recoveryPolicy.mode,mode:nextMode,reason:policyReason.trim()}),cache:'no-store'})
      const payload=await response.json().catch(()=>null) as {error?:string;mode?:string;auditRecorded?:boolean}|null
      if(!response.ok){
        if(payload?.error==='recent_strong_authentication_required')setStepUpRequired(true)
        throw new Error(payload?.error==='recent_strong_authentication_required'?'A fresh recovery step-up is required. Sign in again with the recovery verification flow, then retry.':payload?.error?`Policy change rejected (${payload.error}). Check the current policy and pending recovery actions.`:`Policy change rejected (HTTP ${response.status}).`)
      }
      if(payload?.mode!==nextMode||payload.auditRecorded!==true)throw new Error('The Hub did not confirm the audited policy change. Refresh policy status before retrying.')
      setRecoveryPolicy({...recoveryPolicy,mode:nextMode})
      setPolicyReason('');setPolicyConfirmed(false);setStepUpRequired(false)
    }catch(value){setPolicyError(value instanceof Error?value.message:'The recovery policy could not be changed. Check Hub connectivity and retry.')}
    finally{setPolicyBusy(false)}
  }

  const sameInitiator=review?.recovery.initiatedBy===`oidc:${subject}`
  const selfApprovalAllowed=sameInitiator&&recoveryPolicy?.mode==='single_owner'&&!policyUnavailable
  const mayApprove=canApprove&&recoveryPolicy!==null&&!policyUnavailable&&(!sameInitiator||selfApprovalAllowed)
  return <section className="card" aria-labelledby="identity-recovery-title">
    <div className="card-head"><div><h2 className="card-title" id="identity-recovery-title">Agent identity recovery</h2><div className="card-description">A guided view of the configured {recoveryPolicy?.mode==='single_owner'?'single-owner':'two-person'} recovery process. The local Operator still decides whether Lease transfer is safe.</div></div><ShieldAlert size={16}/></div>
    <div className="card-body">
      <section aria-labelledby="recovery-policy-title" className="recovery-policy-panel">
        <h3 id="recovery-policy-title">Recovery governance</h3>
        {policyUnavailable||!recoveryPolicy?<p className="form-note" role="status">The current recovery policy cannot be verified. Policy changes and recovery approval remain unavailable.</p>:<>
          <p className="form-note">Configured policy: <strong>{recoveryPolicy.mode==='single_owner'?'single administrator (personal/development)':'two distinct administrators'}</strong>. Account count does not prove that two accounts represent independent people.</p>
          {recoveryPolicy.enterpriseTwoPersonEnforced?<div className="banner warning" role="status">This deployment enforces enterprise two-person recovery. The policy cannot be changed here.</div>:role!=='administrator'?<p className="form-note">Only an organization administrator can change recovery governance.</p>:<>
            <p className="form-note">Changing this setting never accepts an expired Agent identity or skips independent cluster evidence, local Operator checks, Lease fencing, replay protection, or audit logging.</p>
            <div className="form-field"><label className="form-label" htmlFor="recovery-policy-reason">Reason for the policy change</label><textarea id="recovery-policy-reason" className="form-textarea" maxLength={512} value={policyReason} onChange={event=>setPolicyReason(event.target.value)} placeholder="For example: owner-operated personal development environment" disabled={policyBusy}/></div>
            <fieldset className="recovery-mode"><legend>Confirm this organization-level change</legend><label><input type="checkbox" checked={policyConfirmed} onChange={event=>setPolicyConfirmed(event.target.checked)} disabled={policyBusy}/> {recoveryPolicy.mode==='two_person'?'I confirm this is a personal or development organization and accept single-administrator recovery with strong step-up.':'I confirm that this organization should require a different administrator for recovery approval again.'} The change is audited and does not alter credentials or transfer a cluster Lease.</label></fieldset>
            <button className="button" type="button" disabled={policyBusy||!policyConfirmed||!policyReason.trim()} onClick={()=>void changeRecoveryPolicy()}>{policyBusy?<LoaderCircle size={14}/>:null}{recoveryPolicy.mode==='two_person'?'Enable single-owner recovery':'Restore two-person recovery'}</button>
            {stepUpRequired&&<div className="banner warning" role="status"><span>Fresh strong authentication is required for this change.</span> <a href="/api/auth/login?step_up=1" target="_blank" rel="noreferrer">Sign in with recovery verification</a></div>}
            {policyError&&<div className="banner error" role="alert">{policyError}</div>}
          </>}
        </>}
      </section>
      <div className="banner warning"><ShieldCheck size={15}/><span><strong>Recovery does not recreate the cluster registration.</strong> It preserves the permanent cluster record, audit history, and monotonic fencing. Never reuse an expired or compromised key. Relay authorization stays disabled until the replacement identity is verified.</span></div>
      {!review?<>
        <ol className="recovery-steps">
          <li>Confirm the Hub and relay are available and the cluster-local Operator can submit fresh signed recovery evidence.</li>
          <li>For a compromised recovery key, complete its authorized replacement first. This request cannot rotate recovery keys.</li>
          <li>{recoveryPolicy?.mode==='single_owner'?'The authorized owner reviews the saved independent evidence after strong sign-in.':'An operator starts the request. A different authorized approver reviews the saved evidence and approves it.'}</li>
          <li>The Agent and local Operator complete identity and Lease transfer checks; this dashboard cannot force a transfer.</li>
        </ol>
        {!canInitiate&&<div className="form-note">Starting recovery requires an organization operator or administrator. You may review an existing recovery if you have its reference.</div>}
        {policyUnavailable&&<div className="banner warning" role="status">Recovery governance could not be verified. This workflow is paused until the Hub policy can be read.</div>}
        {referenceProvided&&<div className="banner warning" role="status">A recovery reference exists, but its details are not available yet. Refresh this page or reopen the shared link; do not create a second request.</div>}
        {canInitiate&&!referenceProvided&&<fieldset className="recovery-mode"><legend>How will the replacement be verified?</legend><label><input type="radio" name="recovery-mode" value="old-identity" checked={mode==='old-identity'} onChange={()=>setMode('old-identity')}/> The previous Agent can sign its recovery evidence and its key is trusted.</label><label><input type="radio" name="recovery-mode" value="independent-evidence" checked={mode==='independent-evidence'} onChange={()=>setMode('independent-evidence')}/> The previous identity is expired, unavailable, or suspected compromised.</label><p className="form-note">For expired or exposed keys, keep relay authorization disabled and use independent evidence. The local Operator still checks the live Lease and fencing.</p></fieldset>}
        {recoveryPolicy?.mode==='single_owner'&&canInitiate&&<a className="button small" href="/api/auth/login?step_up=1" target="_blank" rel="noreferrer">Sign in again with recovery verification</a>}
        {stepUpRequired&&<a className="button small" href="/api/auth/login?step_up=1" target="_blank" rel="noreferrer">Complete strong sign-in, then retry</a>}
        {!referenceProvided&&<button className="button primary" type="button" disabled={!canInitiate||busy||policyUnavailable||!recoveryPolicy} onClick={()=>void submit(`/api/kordex/clusters/${encodeURIComponent(cluster.id)}/registration-recoveries`,{mode})}>
          {busy?<LoaderCircle size={14}/>:null}Start recovery review
        </button>}
        <p className="form-note">The API will refuse this request if current signed evidence, operation reconciliation, key state, or fencing prerequisites are missing. Starting a request is not approval or execution authorization.</p>
      </>:<>
        <div className="recovery-reference"><div><span className="detail-stat-label">Recovery request</span><strong className="monospace">{shortID(review.recovery.id)}</strong><span className="secondary-cell">{review.recovery.state} · {review.recovery.mode} · started {date(review.recovery.createdAt)}</span></div><button className="button small" type="button" onClick={()=>void copyReference()}>{copied?<Check size={13}/>:<Clipboard size={13}/>}Share review link</button></div>
        <div className="detail-stats recovery-evidence">
          <div><div className="detail-stat-label">Managed cluster identity</div><div className="detail-stat-value monospace">{shortID(review.evidence.managedClusterId??cluster.id)}</div></div>
          <div><div className="detail-stat-label">Kubernetes cluster UID</div><div className="detail-stat-value monospace">{review.evidence.clusterUid}</div></div>
          <div><div className="detail-stat-label">Replacement Agent key</div><div className="detail-stat-value monospace">{shortID(review.evidence.newIdentityKeyId)}</div></div>
          <div><div className="detail-stat-label">Local fencing generation</div><div className="detail-stat-value">{review.evidence.fencingGeneration}</div></div>
          <div><div className="detail-stat-label">Observed evidence</div><div className="detail-stat-value">{date(review.evidence.observedAt)}</div><div className="secondary-cell">Evidence must remain fresh when approved.</div></div>
          <div><div className="detail-stat-label">Unresolved local work</div><div className="detail-stat-value">{review.evidence.activeOperationCount} active · {review.evidence.pendingAcknowledgementCount} unacknowledged</div><div className="secondary-cell">{review.evidence.activeReservationCount} reservations · {review.evidence.nodeMaintenanceCount} maintenance records</div></div>
        </div>
        <div className="banner info" role="status">Compare the cluster UID, replacement key fingerprint, fencing generation, and operation counts with your authorized recovery record. The server and local Operator revalidate these conditions. This page does not display signing keys or the signed recovery authorization.</div>
        {review.recovery.state==='PendingApproval'&&sameInitiator&&recoveryPolicy?.mode!=='single_owner'&&<div className="banner warning" role="status">This organization requires a different authorized approver. Recovery policy is not downgraded by this request.</div>}
        {review.recovery.state==='PendingApproval'&&sameInitiator&&(policyUnavailable||!recoveryPolicy)&&<div className="banner warning" role="status">The current approval policy could not be verified; approval remains unavailable.</div>}
        {recoveryPolicy?.mode==='single_owner'&&canApprove&&<p className="form-note">Single-owner recovery is authorized only by the configured personal-development policy, a recent strong OIDC sign-in, and fresh independent cluster evidence.</p>}
        {review.recovery.state==='PendingApproval'&&mayApprove&&<button className="button primary" type="button" disabled={busy} onClick={()=>void submit(`/api/kordex/clusters/${encodeURIComponent(cluster.id)}/registration-recoveries/${encodeURIComponent(review.recovery.id)}/approve`,{})}>{busy?<LoaderCircle size={14}/>:null}{sameInitiator?'Approve under single-owner recovery':'Approve reviewed recovery'}</button>}
        {stepUpRequired&&<a className="button small" href="/api/auth/login?step_up=1" target="_blank" rel="noreferrer">Complete strong sign-in, then retry</a>}
        {review.recovery.state==='Authorized'&&<div className="banner success" role="status">Approval was recorded. The Agent retrieves signed authorization through its authenticated channel; the local Operator must still validate and perform the transfer. Keep maintenance disabled until fresh inventory and identity checks pass.</div>}
        {review.recovery.state==='Applied'&&<div className="banner success" role="status">The control plane recorded local recovery completion. Verify fresh inventory, new Agent identity, fencing, and audit history before restoring any relay mapping.</div>}
        {!mayApprove&&review.recovery.state==='PendingApproval'&&<p className="form-note">Approval requires an authorized approver. The active policy may require a different administrator; this page cannot change recovery governance.</p>}
      </>}
      {error&&<div className="banner error" role="alert">{error}</div>}
      {stepUpRequired&&<p className="form-note" role="status">Complete the strong-authentication prompt from your identity provider in the new tab. Use a factor already enrolled there (for example, your existing OTP); KORDEX does not enroll or reset authentication factors here. When sign-in finishes, return to this tab and retry the action.</p>}
    </div>
  </section>
}
