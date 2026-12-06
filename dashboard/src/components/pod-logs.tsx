'use client'

import {useMemo,useState} from 'react'
import {Copy,Download,LoaderCircle,RefreshCw,Search} from 'lucide-react'

type LogContainer={name:string;restartCount:number}
type LogStatus={requestId:string;status:string;content?:string;truncated?:boolean}
const delay=(ms:number)=>new Promise(resolve=>setTimeout(resolve,ms))

export function PodLogs({organizationID,clusterID,namespace,podUID,containers,role}:{organizationID:string;clusterID:string;namespace:string;podUID:string;containers:LogContainer[];role:string}){
  const [container,setContainer]=useState(containers[0]?.name??'')
  const [previous,setPrevious]=useState(false)
  const [tailLines,setTailLines]=useState(500)
  const [busy,setBusy]=useState(false)
  const [content,setContent]=useState('')
  const [truncated,setTruncated]=useState(false)
  const [error,setError]=useState('')
  const [search,setSearch]=useState('')
  const allowed=role==='operator'||role==='administrator'
  const selected=containers.find(item=>item.name===container)
  const lines=useMemo(()=>{
    if(!search.trim())return content
    const term=search.toLocaleLowerCase()
    return content.split('\n').filter(line=>line.toLocaleLowerCase().includes(term)).join('\n')
  },[content,search])

  async function retrieve(){
    if(!allowed||!container)return
    setBusy(true);setError('');setContent('');setTruncated(false)
    try{
      const headers={'content-type':'application/json','x-kordex-expected-organization':organizationID}
      const created=await fetch('/api/kordex/workloads/log-requests',{method:'POST',headers,body:JSON.stringify({clusterId:clusterID,namespace,podUid:podUID,container,previous,tailLines,maxBytes:131072}),cache:'no-store'})
      const request=await created.json().catch(()=>({error:'request_failed'})) as LogStatus&{error?:string}
      if(!created.ok){
        if(created.status===403)throw new Error('Your organization role does not allow pod log access. Ask an administrator for the operator role.')
        if(created.status===409)throw new Error('Current pod inventory is stale or incomplete. Wait for a fresh agent report before requesting logs.')
        if(created.status===429)throw new Error('Log requests are rate limited. Wait a minute before trying again.')
        throw new Error(request.error==='pod_logs_unavailable'?'The control plane does not currently support on-demand logs.':request.error??'Could not request logs.')
      }
      const deadline=Date.now()+90000
      while(Date.now()<deadline){
        await delay(1200)
        const response=await fetch(`/api/kordex/workloads/log-requests/${encodeURIComponent(request.requestId)}`,{headers:{'x-kordex-expected-organization':organizationID},cache:'no-store',signal:AbortSignal.timeout(8000)})
        const result=await response.json().catch(()=>({error:'request_failed'})) as LogStatus&{error?:string}
        if(!response.ok){if(response.status===403)throw new Error('Your current role cannot retrieve this log response.');throw new Error(result.error??'The log request could not be checked.')}
        if(result.status==='Pending')continue
        if(result.status==='Succeeded'){setContent(result.content??'');setTruncated(Boolean(result.truncated));return}
        const messages:Record<string,string>={Denied:'The agent is not permitted to read pod logs. Enable the optional pods/log permission for this agent.',Unavailable:'The pod or cluster is unavailable. Confirm it is still connected and the pod UID is unchanged.',TimedOut:'The agent did not complete the bounded log request before it expired.',StalePod:'The pod was replaced during the request. Refresh pod inventory and try again.',InvalidContainer:'That container is no longer present in the pod.',Failed:'The agent could not retrieve logs. Check its Kubernetes API access and connectivity.',Expired:'The agent did not answer before this request expired.'}
        throw new Error(messages[result.status]??'The log request did not complete.')
      }
      throw new Error('The log request is still pending. Confirm the cluster is connected and retry after the agent reports.')
    }catch(cause){setError(cause instanceof Error?cause.message:'Log retrieval failed.')}finally{setBusy(false)}
  }
  async function copy(){try{await navigator.clipboard.writeText(lines)}catch{setError('Clipboard access is unavailable in this browser context.')}}
  function download(){const url=URL.createObjectURL(new Blob([lines],{type:'text/plain;charset=utf-8'}));const link=document.createElement('a');link.href=url;link.download=`${podUID}-${container}${previous?'-previous':''}.log`;link.click();window.setTimeout(()=>URL.revokeObjectURL(url),1000)}

  return <div className="pod-logs">
    {!allowed&&<div className="banner info">Pod log retrieval requires the operator role. Logs are not collected automatically.</div>}
    <div className="pod-log-controls">
      <label>Container<select value={container} onChange={event=>setContainer(event.target.value)} disabled={!allowed||busy||!containers.length}>{containers.map(item=><option key={item.name} value={item.name}>{item.name}</option>)}</select></label>
      <label>Log stream<select value={previous?'previous':'current'} onChange={event=>setPrevious(event.target.value==='previous')} disabled={!allowed||busy||!selected||selected.restartCount<1}><option value="current">Current container</option><option value="previous">Previous container</option></select></label>
      <label>Recent lines<select value={tailLines} onChange={event=>setTailLines(Number(event.target.value))} disabled={!allowed||busy}><option value={200}>200</option><option value={500}>500</option><option value={1000}>1,000</option><option value={2000}>2,000</option></select></label>
      <button className="button primary" type="button" onClick={retrieve} disabled={!allowed||busy||!container}>{busy?<LoaderCircle size={14} className="spin"/>:<RefreshCw size={14}/>} {content?'Refresh logs':'Retrieve logs'}</button>
    </div>
    <p className="form-note">On-demand only. Maximum 2,000 lines and 128 KiB per request. Retrieved output is held briefly for delivery, then cleared; it is not added to inventory or audit history.</p>
    {error&&<div className="banner warning" role="alert">{error}</div>}
    {busy&&<div className="banner info" role="status">Waiting for the connected agent to retrieve logs…</div>}
    {content&&<>
      <div className="pod-log-toolbar"><label className="pod-log-search"><Search size={14}/><input aria-label="Search retrieved logs" placeholder="Search retrieved output" value={search} onChange={event=>setSearch(event.target.value)}/></label><button type="button" className="button" onClick={copy}><Copy size={14}/>Copy</button><button type="button" className="button" onClick={download}><Download size={14}/>Download</button></div>
      {truncated&&<div className="banner warning">Output was truncated at the configured byte limit.</div>}
      <pre className="pod-log-output" aria-label="Retrieved container logs">{lines||'No lines matched the search.'}</pre>
    </>}
    {!content&&!busy&&!error&&<div className="empty"><strong>Logs are not collected automatically</strong>Choose a container and retrieve a bounded current or previous log stream when you are authorized.</div>}
  </div>
}
