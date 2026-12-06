'use client'

import {useState,useSyncExternalStore} from 'react'
import {HelpTip} from './help-tip'
import {date,resourceQuantityValue} from '../lib/format'
import {isCurrentMetricsSample} from '../lib/metrics'
import type {Node} from '../lib/types'

const storageKey='kordex.communityPressureAlerts.v1'
type Thresholds={warning:number;critical:number}
const defaults:Thresholds={warning:70,critical:85}
function subscribe(callback:()=>void){
  window.addEventListener('storage',callback)
  window.addEventListener('kordex-pressure-thresholds',callback)
  return()=>{window.removeEventListener('storage',callback);window.removeEventListener('kordex-pressure-thresholds',callback)}
}
function snapshot(){try{return localStorage.getItem(storageKey)??''}catch{return ''}}
function parseThresholds(raw:string):Thresholds{
  try{
    const value=JSON.parse(raw) as Partial<Thresholds>
    if(Number.isInteger(value.warning)&&Number.isInteger(value.critical)&&value.warning!>=50&&value.critical!<=99&&value.warning!<value.critical!)return {warning:value.warning!,critical:value.critical!}
  }catch{}
  return defaults
}

function utilization(resource:'cpu'|'memory',usage?:string,allocatable?:string){
  const used=resourceQuantityValue(resource,usage),total=resourceQuantityValue(resource,allocatable)
  if(used===null||total===null||total<=0)return null
  return used/total*100
}

export function NodePressureAlert({node,fresh,present,metricsObservedAt}:{node:Node;fresh:boolean;present:boolean;metricsObservedAt?:string}){
  const stored=useSyncExternalStore(subscribe,snapshot,()=> '')
  const thresholds=parseThresholds(stored)
  const [message,setMessage]=useState('')
  const sampleFresh=Boolean(fresh&&present&&isCurrentMetricsSample(node.usageObservedAt,metricsObservedAt))
  const cpu=sampleFresh?utilization('cpu',node.usage?.cpu,node.allocatable?.cpu):null
  const memory=sampleFresh?utilization('memory',node.usage?.memory,node.allocatable?.memory):null
  const level=(value:number|null)=>value===null?'unknown':value>=thresholds.critical?'critical':value>=thresholds.warning?'warning':'normal'
  const cpuLevel=level(cpu),memoryLevel=level(memory)
  const severity=cpuLevel==='critical'||memoryLevel==='critical'?'critical':cpuLevel==='warning'||memoryLevel==='warning'?'warning':cpuLevel==='unknown'||memoryLevel==='unknown'?'unknown':'normal'
  const sample=(name:string,value:number|null,state:string)=>`${name} ${value===null?'Unavailable':`${value.toFixed(1)}% (${state})`}`
  function save(event:React.FormEvent<HTMLFormElement>){
    event.preventDefault()
    const form=new FormData(event.currentTarget)
    const nextWarning=Number(form.get('warning')),nextCritical=Number(form.get('critical'))
    if(!Number.isInteger(nextWarning)||!Number.isInteger(nextCritical)||nextWarning<50||nextCritical>99||nextWarning>=nextCritical){setMessage('Enter whole percentages from 50–98 for warning and 51–99 for critical; critical must be higher.');return}
    const next={warning:nextWarning,critical:nextCritical}
    try{localStorage.setItem(storageKey,JSON.stringify(next));window.dispatchEvent(new Event('kordex-pressure-thresholds'));setMessage('Thresholds saved in this browser.')}
    catch{setMessage('Browser storage is unavailable; thresholds were not saved.')}
  }
  return <section className="card" aria-labelledby="pressure-alert-title" style={{marginBottom:16}}>
    <div className="card-head"><div><h2 className="card-title" id="pressure-alert-title">Resource pressure alerts</h2><div className="card-description">A visual warning based on the latest node Metrics API sample.</div></div><HelpTip label="Resource alert help">These browser-local thresholds compare reported CPU and memory use with Kubernetes allocatable resources. They evaluate one recent sample only; they do not establish sustained pressure, create fleet-wide notifications, or authorize remediation.</HelpTip></div>
    <div className="card-body"><div className={`banner ${severity==='critical'?'error':severity==='warning'?'warning':severity==='unknown'?'warning':'info'}`} role="status"><strong>{severity==='critical'?'Critical threshold reached':severity==='warning'?'Warning threshold reached':severity==='unknown'?'Alert state unknown':'Below configured thresholds'}.</strong> {sample('CPU',cpu,cpuLevel)}; {sample('memory',memory,memoryLevel)}. {severity==='unknown'?'Incomplete telemetry is not treated as healthy. ':''}{node.usageObservedAt?`Sample ${date(node.usageObservedAt)}.`:''}</div></div>
    <details className="card-body"><summary className="button">Configure browser thresholds</summary><form key={stored} onSubmit={save} style={{display:'flex',gap:12,alignItems:'end',flexWrap:'wrap',marginTop:12}}>
      <label>Warning %<input name="warning" type="number" min={50} max={98} step={1} defaultValue={thresholds.warning}/></label>
      <label>Critical %<input name="critical" type="number" min={51} max={99} step={1} defaultValue={thresholds.critical}/></label>
      <button className="button primary" type="submit">Save thresholds</button>
    </form>{message&&<p role="status" className="secondary-cell" style={{marginTop:8}}>{message}</p>}<p className="secondary-cell">Defaults: 70% warning and 85% critical. Settings are local to this browser, not an organization policy.</p></details>
  </section>
}
