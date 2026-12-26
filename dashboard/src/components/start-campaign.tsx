'use client'
import {useState} from 'react'
import {useRouter} from 'next/navigation'
import {LoaderCircle,Play} from 'lucide-react'
import {campaignStartRejection, type CampaignStartRejection} from '../lib/campaign-rejection'

export function StartCampaign({id,revision,organizationID}:{id:string;revision:number;organizationID:string}) {
  const router=useRouter()
  const [busy,setBusy]=useState(false)
  const [rejection,setRejection]=useState<CampaignStartRejection>()

  async function start() {
    setBusy(true)
    setRejection(undefined)
    try {
      const response=await fetch(`/api/kordex/campaigns/${id}/start`,{
        method:'POST',
        headers:{'content-type':'application/json','x-kordex-expected-organization':organizationID},
        body:JSON.stringify({revision}),
      })
      const body=await response.json().catch(()=>({error:'request_failed'}))
      if(!response.ok) {
        setRejection(campaignStartRejection(response.status,body))
        return
      }
      router.push(`/campaigns/${id}`)
      router.refresh()
    } catch {
      setRejection(campaignStartRejection(0,undefined))
    } finally {
      setBusy(false)
    }
  }

  return <div>
    <button className="button primary" onClick={start} disabled={busy}>
      {busy?<LoaderCircle size={14}/>:<Play size={14}/>}Resolve target snapshot
    </button>
    {rejection&&<section className="banner error" role="alert" aria-live="assertive" style={{marginTop:10}}>
      <strong>{rejection.summary}</strong>
      {rejection.findings.length>0&&<ul style={{margin:'10px 0 0',paddingLeft:22}}>
        {rejection.findings.map((finding,index)=><li key={`${finding.code}/${finding.clusterName??''}/${finding.nodeName??''}/${index}`} style={{marginTop:8}}>
          <strong>{finding.code}</strong>
          {(finding.clusterName||finding.nodeName)&&<span> · {[finding.clusterName,finding.nodeName].filter(Boolean).join(' / ')}</span>}
          <div>{finding.explanation}</div>
          <div><strong>Next step:</strong> {finding.remediation}</div>
        </li>)}
      </ul>}
      {rejection.omittedReasons>0&&<p>{rejection.omittedReasons} additional reason(s) were omitted from this response. Refresh the campaign evidence for the complete decision.</p>}
      {rejection.auditRecorded&&<p>The rejected decision was recorded in the audit history.</p>}
    </section>}
  </div>
}
