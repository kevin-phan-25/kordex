import Link from 'next/link'
import {notFound,redirect} from 'next/navigation'
import {AlertTriangle,ArrowLeft,Server} from 'lucide-react'
import {Shell} from '../../../components/shell'
import {EmptyState} from '../../../components/ui'
import {IdentityRecoveryWorkflow,type IdentityRecoveryReview} from '../../../components/identity-recovery-workflow'
import {api,APIError} from '../../../lib/api'
import {publicBrand,publicEdition,requireSession} from '../../../lib/auth'
import {classifyLoadFailure, describeLoadFailure, resolveClusterLookup, type CollectionLoadState} from '../../../lib/inventory-completeness'
import type {Cluster,Page,Role} from '../../../lib/types'

export const dynamic='force-dynamic'
export const metadata={title:'Agent identity recovery'}
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const CLUSTERS_LIMIT=500

export default async function IdentityRecoveryPage({searchParams}:{searchParams:Promise<{clusterId?:string;recoveryId?:string}>}){
  const[session,query]=await Promise.all([requireSession(),searchParams])
  if(!query.clusterId||!uuid.test(query.clusterId))redirect('/clusters')
  if(query.recoveryId&&!uuid.test(query.recoveryId))notFound()
  let cluster:Cluster|undefined
  let lookupIncomplete=false
  let lookupError:Exclude<CollectionLoadState,'loaded'>|null=null
  try{
    const clusters=await api<Page<Cluster>>(session,`/dashboard/clusters?limit=${CLUSTERS_LIMIT}`)
    const lookup=resolveClusterLookup(clusters,query.clusterId,CLUSTERS_LIMIT)
    if(lookup.kind==='found')cluster=lookup.cluster
    else if(lookup.kind==='incomplete_lookup')lookupIncomplete=true
    else if(lookup.kind==='malformed_response')lookupError='malformed'
  }catch(error){lookupError=classifyLoadFailure(error)}
  if(!cluster&&!lookupIncomplete&&!lookupError)notFound()
  if(!cluster){
    return <Shell brand={publicBrand()} edition={publicEdition()} identity={{name:session.name,email:session.email,role:session.role,subject:session.sub}} organization={session.organizationID} organizationName={session.organizationName}>
      <div className="eyebrow">INFRASTRUCTURE / IDENTITY RECOVERY</div>
      <div className="page-title-row"><div><h1 className="page-title">Agent identity recovery</h1><p className="page-subtitle">Cluster lookup could not confirm registration state.</p></div><Link className="button" href="/clusters"><ArrowLeft size={14}/>Clusters</Link></div>
      <section className="card">
        <div className="card-body">
          <div className="banner warning" role="status" style={{marginBottom:14}}>
            <AlertTriangle size={15}/>
            <span>
              {lookupIncomplete
                ? <><strong>Cluster lookup incomplete:</strong> Cluster <code className="monospace">{query.clusterId}</code> was not present in the first {CLUSTERS_LIMIT} loaded records, and completeness could not be established. This does not confirm that the cluster does not exist; direct cluster-ID lookup requires a Core API endpoint.</>
                : describeLoadFailure(lookupError??'unavailable','cluster directory')}
            </span>
          </div>
          <EmptyState title={lookupIncomplete?'Cluster not in first 500 loaded records':lookupError==='malformed'?'Cluster directory response malformed':lookupError==='unauthorized'?'Cluster directory unauthorized':'Cluster inventory unavailable'} description="Return to Clusters or retry once direct cluster lookup or connectivity is available." icon={<Server size={16}/>} action={<Link className="button primary" href="/clusters">Back to clusters</Link>}/>
        </div>
      </section>
    </Shell>
  }
  let review:IdentityRecoveryReview|undefined
  let error=''
  if(query.recoveryId){
    try{
      const raw=await api<IdentityRecoveryReview>(session,`/clusters/${encodeURIComponent(cluster.id)}/registration-recoveries/${encodeURIComponent(query.recoveryId)}`)
      review={
        recovery:{id:raw.recovery.id,clusterId:raw.recovery.clusterId,state:raw.recovery.state,mode:raw.recovery.mode,initiatedBy:raw.recovery.initiatedBy,approvedBy:raw.recovery.approvedBy,createdAt:raw.recovery.createdAt},
        evidence:{managedClusterId:raw.evidence.managedClusterId??cluster.id,clusterUid:raw.evidence.clusterUid,newIdentityKeyId:raw.evidence.newIdentityKeyId,fencingGeneration:raw.evidence.fencingGeneration,nodeMaintenanceCount:raw.evidence.nodeMaintenanceCount,activeOperationCount:raw.evidence.activeOperationCount,pendingAcknowledgementCount:raw.evidence.pendingAcknowledgementCount,activeReservationCount:raw.evidence.activeReservationCount,observedAt:raw.evidence.observedAt},
      }
    }
    catch(value){error=value instanceof APIError?`Recovery review is unavailable (${value.code}). Verify the reference, organization access, and current recovery state.`:'Recovery review is temporarily unavailable. Retry after checking Hub connectivity.'}
  }
  return <Shell brand={publicBrand()} edition={publicEdition()} identity={{name:session.name,email:session.email,role:session.role,subject:session.sub}} organization={session.organizationID} organizationName={session.organizationName}>
    <div className="eyebrow">INFRASTRUCTURE / IDENTITY RECOVERY</div>
    <div className="page-title-row"><div><h1 className="page-title">Recover {cluster.name}</h1><p className="page-subtitle">Review the existing registration recovery process for this organization-owned cluster.</p></div><Link className="button" href={`/fleet/clusters/${encodeURIComponent(cluster.id)}`}><ArrowLeft size={14}/>Cluster details</Link></div>
    <IdentityRecoveryWorkflow key={`${cluster.id}:${query.recoveryId??''}:${review?.recovery.state??''}:${review?.evidence.observedAt??''}:${error}`} cluster={cluster} organizationID={session.organizationID} role={session.role as Role} subject={session.sub} initialReview={review} initialError={error||undefined} hasRecoveryReference={Boolean(query.recoveryId)}/>
  </Shell>
}
