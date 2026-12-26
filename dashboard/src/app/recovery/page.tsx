import Link from 'next/link'
import {ArrowLeft,ArrowRight,ShieldAlert} from 'lucide-react'
import {Shell} from '../../components/shell'
import {Status} from '../../components/status'
import {OperationCancelButton} from '../../components/operation-cancel-button'
import {api} from '../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../lib/auth'
import type {Cluster,Operation,Page} from '../../lib/types'
import {date,relative,shortID} from '../../lib/format'
import {explainBlockerCode} from '../../lib/safety-visibility'
import {extractOperationSignedEvidence} from '../../lib/operation-evidence'
import {assessPageCompleteness, assessPageNavigation, classifyLoadFailure, describeLoadFailure, type CollectionLoadState} from '../../lib/inventory-completeness'
import {summarizeFleetRecovery} from '../../lib/agent-recovery'

export const dynamic='force-dynamic'
export const metadata={title:'Recovery and failures'}

const pageSize=100
const phases=['RecoveryRequired','Blocked','Failed'] as const
type AttentionPhase=typeof phases[number]

export default async function RecoveryPage({searchParams}:{searchParams:Promise<{phase?:string;offset?:string}>}){
  const[session,query]=await Promise.all([requireSession(),searchParams])
  const phase=(phases as readonly string[]).includes(query.phase??'')?query.phase as AttentionPhase:'RecoveryRequired'
  const parsedOffset=Number.parseInt(query.offset??'0',10)
  const offset=Number.isInteger(parsedOffset)&&parsedOffset>=0&&parsedOffset<=100000?parsedOffset:0
  const[operationsRes,clustersRes]=await Promise.allSettled([
    api<Page<Operation>>(session,`/operations?phase=${phase}&limit=${pageSize}&offset=${offset}`),
    api<Page<Cluster>>(session,'/dashboard/clusters?limit=500'),
  ])
  const operationsNav=operationsRes.status==='fulfilled'?assessPageNavigation(operationsRes.value,pageSize,offset,{filtered:true}):null
  const clustersCompleteness=clustersRes.status==='fulfilled'?assessPageCompleteness(clustersRes.value,500):null
  const operationsState:CollectionLoadState=operationsRes.status==='rejected'
    ? classifyLoadFailure(operationsRes.reason)
    : operationsNav?.malformedOrContradictory
      ? 'malformed'
      : 'loaded'
  const clustersState:CollectionLoadState=clustersRes.status==='rejected'
    ? classifyLoadFailure(clustersRes.reason)
    : clustersCompleteness?.malformed||clustersCompleteness?.contradictory
      ? 'malformed'
      : 'loaded'
  const operations=operationsState==='loaded'&&operationsRes.status==='fulfilled'?operationsRes.value:{items:[] as Operation[],limit:pageSize,offset}
  const clusters=clustersState==='loaded'&&clustersRes.status==='fulfilled'?clustersRes.value:{items:[] as Cluster[],limit:500,offset:0}
  const clusterNames=new Map(clusters.items.map(cluster=>[cluster.id,cluster.name]))
  const clustersPartial=clustersState==='loaded'&&Boolean(clustersCompleteness?.potentiallyIncomplete)
  const fleetRecovery=summarizeFleetRecovery(clusters.items)
  const hasPrevious=operationsNav?operationsNav.hasPrevious:offset>0
  const hasNext=operationsState==='loaded'&&Boolean(operationsNav?.hasNext)
  const previousOffset=Math.max(0,offset-pageSize)
  const nextOffset=offset+pageSize
  return <Shell brand={publicBrand()} edition={publicEdition()} identity={{name:session.name,email:session.email,role:session.role,subject:session.sub}} organization={session.organizationID} organizationName={session.organizationName}>
    <div className="eyebrow">OPERATIONS / RECOVERY REVIEW</div>
    <div className="page-title-row">
      <div><h1 className="page-title">Recovery and failures</h1><p className="page-subtitle">Review blocked, failed, and recovery-required operations across this organization.</p></div>
      <span className="status red"><ShieldAlert size={13}/>{operationsState!=='loaded'?'Unavailable':`${operations.items.length} shown`}</span>
    </div>
    <div className="toolbar">
      {phases.map(value=><Link key={value} className={`button small ${phase===value?'primary':''}`} href={`/recovery?phase=${value}`}>{value}</Link>)}
    </div>
    <div className="banner warning">Point-in-time inventory and agent connectivity context do not authorize retrying host work, uncordoning a node, or releasing a reservation. Authorized operators may request cancellation of in-flight operations below; the cluster-local Operator remains authoritative for recovery verification.</div>
    <section className="card" style={{marginBottom:18}}>
      <div className="card-head">
        <div>
          <h2 className="card-title">Agent identity renewal and guided cluster recovery</h2>
          <div className="card-description">Expired, revoked, expiring, or disconnected clusters require guided recovery or connectivity triage. Never delete and re-enroll an existing cluster to bypass identity recovery.</div>
        </div>
        <div style={{display:'flex',gap:8,flexWrap:'wrap'}}>
          {clustersState!=='loaded'
            ? <span className="status amber">Cluster directory {clustersState}</span>
            : <>
                {fleetRecovery.expiredCount>0&&<span className="status red">{fleetRecovery.expiredCount} expired</span>}
                {fleetRecovery.revokedCount>0&&<span className="status red">{fleetRecovery.revokedCount} revoked</span>}
                {fleetRecovery.expiringSoonCount>0&&<span className="status amber">{fleetRecovery.expiringSoonCount} expiring soon</span>}
                {fleetRecovery.unknownIdentityCount>0&&<span className="status amber">{fleetRecovery.unknownIdentityCount} unknown identity</span>}
                {fleetRecovery.disconnectedCount>0&&<span className="status amber">{fleetRecovery.disconnectedCount} disconnected</span>}
                {clustersPartial
                  ? <span className="status amber">{fleetRecovery.healthyCount} / {fleetRecovery.totalClusters} loaded healthy (partial)</span>
                  : <span className="status green">{fleetRecovery.healthyCount} / {fleetRecovery.totalClusters} healthy</span>}
              </>}
        </div>
      </div>
      {clustersState!=='loaded'&&<div className="card-body" style={{paddingBottom:0}}><div className="banner warning" role="status">{describeLoadFailure(clustersState,'cluster identity directory')}</div></div>}
      {clustersPartial&&<div className="card-body" style={{paddingBottom:0}}><div className="banner warning" role="status"><strong>Partial cluster directory:</strong> Loaded 500 clusters without completeness confirmation. Additional clusters with expired, revoked, or disconnected identities may exist beyond this slice.</div></div>}
      <div className="table-wrap"><table><thead><tr><th>Cluster</th><th>Identity and expiry</th><th>Recovery guidance</th><th>Guided runbook</th></tr></thead><tbody>
        {fleetRecovery.attentionClusters.map(item=><tr key={item.clusterId}>
          <td>
            <Link className="table-link primary-cell" href={`/fleet/clusters/${encodeURIComponent(item.clusterId)}`}>{item.clusterName}</Link>
            <div className="secondary-cell monospace">{shortID(item.clusterId)}</div>
          </td>
          <td>
            <Status value={item.identityStatus}/>
            <div className="secondary-cell">{item.expiresAt?`Expires ${date(item.expiresAt)}`:'Expiry unavailable'}</div>
            {item.requiresIndependentApprover&&<div className="secondary-cell">Two-person approval required</div>}
          </td>
          <td>
            <div>{item.summary}</div>
            {item.prohibitReEnrollment&&<div className="secondary-cell">Preserves cluster UID, fencing, Lease continuity, and audit history.</div>}
            {(item.identityStatus==='Expired'||item.identityStatus==='Revoked')&&(
              <div style={{marginTop:6}}>
                <Link className="table-link" href={`/recovery/identity?clusterId=${encodeURIComponent(item.clusterId)}`}>
                  Open guided identity recovery <ArrowRight size={12}/>
                </Link>
              </div>
            )}
          </td>
          <td>
            <details>
              <summary>View guided steps ({item.steps.length})</summary>
              <ol style={{margin:'8px 0 8px 18px',padding:0}}>
                {item.steps.map((step,idx)=><li key={`${item.clusterId}-step-${idx}`} style={{marginBottom:6}}>
                  <strong>[{step.actor}] {step.title}:</strong> <span className="secondary-cell">{step.detail}</span>
                </li>)}
              </ol>
              {item.safeCliTemplate&&<pre className="code-block" style={{marginTop:8,whiteSpace:'pre-wrap'}}>{item.safeCliTemplate}</pre>}
            </details>
          </td>
        </tr>)}
      </tbody></table>{clustersState==='loaded'&&!fleetRecovery.attentionClusters.length&&<div className="empty"><strong>{clustersPartial?'No identity issues in first 500 loaded clusters (inventory may be incomplete)':'All enrolled clusters have healthy Agent identities'}</strong>Expired, revoked, expiring-soon, or disconnected clusters will appear here with guided recovery steps.</div>}</div>
    </section>
    <section className="card">
      {operationsState!=='loaded'&&<div className="card-body"><div className="banner warning" role="alert">{describeLoadFailure(operationsState,`${phase} operations`)}</div></div>}
      <div className="table-wrap"><table><thead><tr><th>Operation and node</th><th>Cluster</th><th>Phase and reason</th><th>Last evidence</th><th>Review</th></tr></thead><tbody>
        {operations.items.map(operation=>{
          const event=operation.status?.events.at(-1)
          const checkpoint=operation.status?.upgradeCheckpoint
          const provider=operation.status?.providerUpgradeCheckpoint
          const k3s=operation.status?.k3sUpgradeCheckpoint
          const signed=extractOperationSignedEvidence(operation)
          return <tr key={operation.id}>
            <td><div className="primary-cell">{operation.request.nodeName}</div><div className="secondary-cell monospace">{shortID(operation.request.nodeUid)} · {operation.request.action}</div><div className="secondary-cell monospace">Operation {shortID(operation.id)}</div></td>
            <td>{clusterNames.get(operation.clusterId)??shortID(operation.clusterId)}<div className="secondary-cell">{shortID(operation.clusterId)}</div></td>
            <td><Status value={operation.phase}/><div className="operation-block-reason"><div>{operation.status?.reason??'No phase reason reported'}</div>{operation.status?.reason&&<div style={{fontWeight:400,marginTop:2}}>{explainBlockerCode(operation.status.reason)}</div>}</div><div className="secondary-cell">Sequence {operation.sequence} · created {date(operation.createdAt)}</div></td>
            <td>
              <div>{event?`${event.phase} · ${event.reason}`:'No phase event reported'}</div>
              <div className="secondary-cell">{event?`${relative(event.time)} · ${date(event.time)}`:'Phase time unavailable'}</div>
              <div className="secondary-cell">Inventory {operation.evidence?.inventoryFresh?'fresh':'stale or unknown'} · agent {operation.evidence?.agentConnected?'connected':'stale or unknown'}</div>
              {checkpoint&&<details><summary>Host checkpoint · {checkpoint.phase}</summary><div className="secondary-cell">Sequence {checkpoint.sequence} · {checkpoint.reason??'No checkpoint detail'}</div>{checkpoint.receipts?.map(receipt=><div className="secondary-cell" key={receipt.reference}>{receipt.phase} · sha256:{receipt.digest} · machine {receipt.machineId} · boot {receipt.bootIdBefore} → {receipt.bootIdAfter}</div>)}</details>}
              {provider&&<details><summary>Provider checkpoint · {provider.phase}</summary><div className="secondary-cell">{provider.resource} · {provider.initialVersion??'unknown'} → {provider.targetVersion}</div>{provider.reason&&<div className="secondary-cell">{provider.reason}</div>}</details>}
              {k3s&&<details><summary>K3s SUC checkpoint · {k3s.phase}</summary><div className="secondary-cell">Plan {k3s.planName} · {k3s.runningVersion??'unknown'} → {k3s.targetVersion} · seq {k3s.sequence}</div>{k3s.mutationMayHaveStarted&&<div className="secondary-cell">Mutation may have started; automatic retry prohibited.</div>}</details>}
              {(signed.permit||signed.attestation)&&<details><summary>Signature metadata (unverified in browser) · {signed.permit?.hasHubSignature?'Permit signature present':'Permit metadata recorded'}{signed.attestation?.hasSignature?' · Agent signature present':''}</summary>
                {signed.permit&&<div className="secondary-cell">Hub key <span className="monospace" title={signed.permit.keyId}>{shortID(signed.permit.keyId)}</span>{signed.permit.fencingGeneration!==null?` · fencing gen ${signed.permit.fencingGeneration}`:''}{signed.permit.policyName?` · policy ${signed.permit.policyName}`:''}</div>}
                {signed.attestation&&<div className="secondary-cell">Agent key <span className="monospace" title={signed.attestation.keyId}>{shortID(signed.attestation.keyId)}</span> · permit <span className="monospace" title={signed.attestation.permitDigest}>{shortID(signed.attestation.permitDigest)}</span></div>}
              </details>}
            </td>
            <td>{operation.campaignId?<Link className="table-link" href={`/campaigns/${operation.campaignId}/operations`}>Campaign operations <ArrowRight size={12}/></Link>:<span className="secondary-cell">Manual operation · inspect cluster-local status</span>}
              <div className="secondary-cell">Authorization expires {date(operation.expiresAt)}</div>
              <div style={{marginTop:6}}>
                <OperationCancelButton
                  clusterId={operation.clusterId}
                  operationId={operation.id}
                  organizationId={session.organizationID}
                  phase={operation.phase}
                  cancelRequestedAt={operation.cancelRequestedAt}
                  role={session.role}
                />
              </div>
            </td>
          </tr>
        })}
      </tbody></table>{operationsState==='loaded'&&!operations.items.length&&<div className="empty"><strong>No {phase} operations</strong>Operations appear here when the control plane has a matching durable report.</div>}</div>
      <div className="card-body" style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}><span className="secondary-cell">Newest first · page size {pageSize}{operationsNav?.finalPageVerified&&!hasNext?' · end of list':operationsNav?.malformedOrContradictory?' · pagination metadata invalid':''}</span><div style={{display:'flex',gap:8}}>{hasPrevious&&<Link className="button" href={`/recovery?phase=${phase}&offset=${previousOffset}`}><ArrowLeft size={13}/>Previous</Link>}{hasNext&&<Link className="button" href={`/recovery?phase=${phase}&offset=${nextOffset}`}>Next<ArrowRight size={13}/></Link>}</div></div>
    </section>
  </Shell>
}
