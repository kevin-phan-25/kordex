export const date=(value?:string|null)=>value?`${new Intl.DateTimeFormat('en-US',{dateStyle:'medium',timeStyle:'short',timeZone:'UTC'}).format(new Date(value))} UTC`:'—'
export const dateInTimeZone=(value:string,timeZone:string)=>new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short',timeZone}).format(new Date(value))
export const relative=(value?:string|null)=>{if(!value)return 'No report yet';const seconds=Math.max(0,(Date.now()-new Date(value).getTime())/1000);if(seconds<60)return `${Math.floor(seconds)} sec ago`;if(seconds<3600)return `${Math.floor(seconds/60)} min ago`;if(seconds<86400)return `${Math.floor(seconds/3600)} hr ago`;return `${Math.floor(seconds/86400)} days ago`}

const compact=(value:number,digits=1)=>Number(value.toFixed(digits)).toString()
function cpuQuantity(value:string){
  const match=/^(-?\d+(?:\.\d+)?)(n|u|m)?$/.exec(value)
  if(!match)return value
  const amount=Number(match[1]),unit=match[2]
  if(!Number.isFinite(amount))return value
  if(unit==='n')return `${compact(amount/1e6,2)} mCPU`
  if(unit==='u')return `${compact(amount/1e3,2)} mCPU`
  if(unit==='m')return `${compact(amount,2)} mCPU`
  return `${compact(amount,2)} ${Math.abs(amount)===1?'core':'cores'}`
}
function byteQuantity(value:string){
  const match=/^(-?\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|Pi|Ei|k|K|M|G|T|P|E)?$/.exec(value)
  if(!match)return value
  const amount=Number(match[1]),unit=match[2]??''
  if(!Number.isFinite(amount))return value
  const binary=['Ki','Mi','Gi','Ti','Pi','Ei'].indexOf(unit)
  const decimal=['k','K','M','G','T','P','E'].indexOf(unit)
  const bytes=amount*(binary>=0?1024**(binary+1):decimal>=0?1000**(decimal+1):1)
  if(bytes===0)return '0 bytes'
  const base=binary>=0?1024:1000
  const labels=binary>=0?['bytes','KiB','MiB','GiB','TiB','PiB','EiB']:['bytes','kB','MB','GB','TB','PB','EB']
  let index=0,scaled=Math.abs(bytes)
  while(scaled>=base&&index<labels.length-1){scaled/=base;index++}
  return `${bytes<0?'-':''}${compact(scaled,2)} ${labels[index]}`
}
// Keep Kubernetes quantities readable without converting missing observations to zero.
export function formatResourceQuantity(resource:string,value?:string|null){
  if(value==null||value.trim()==='')return 'Not reported'
  if(resource==='cpu')return cpuQuantity(value.trim())
  if(resource==='memory'||resource==='ephemeral-storage'||resource==='storage'||resource.startsWith('hugepages-'))return byteQuantity(value.trim())
  const numeric=Number(value)
  return Number.isFinite(numeric)&&Number.isInteger(numeric)?new Intl.NumberFormat('en-US').format(numeric):value
}
/** Convert the bounded Kubernetes quantity forms emitted by node Metrics API into a common unit. */
export function resourceQuantityValue(resource:string,value?:string|null):number|null{
  if(!value)return null
  const match=/^([+]?(?:\d+(?:\.\d*)?|\.\d+))(n|u|m|Ki|Mi|Gi|Ti|Pi|Ei|k|K|M|G|T|P|E)?$/.exec(value.trim())
  if(!match)return null
  const amount=Number(match[1]),unit=match[2]??''
  if(!Number.isFinite(amount)||amount<0)return null
  let multiplier=1
  if(resource==='cpu')multiplier=unit==='n'?1e-9:unit==='u'?1e-6:unit==='m'?1e-3:unit?Number.NaN:1
  else if(resource==='memory'){
    const binary=['Ki','Mi','Gi','Ti','Pi','Ei'].indexOf(unit)
    const decimal=['k','K','M','G','T','P','E'].indexOf(unit)
    multiplier=binary>=0?1024**(binary+1):decimal>=0?1000**(decimal+1):unit?Number.NaN:1
  }else return null
  const result=amount*multiplier
  return Number.isFinite(result)?result:null
}
export const shortID=(value:string)=>`${value.slice(0,8)}…${value.slice(-4)}`
export const human=(value:string)=>value.replaceAll('_',' ').replace(/([a-z])([A-Z])/g,'$1 $2').replace(/^./,x=>x.toUpperCase())
export function formatClusterDistribution(hint?:string|null,provider?:string|null):string{
  const trimmed=hint?.trim()
  if(trimmed&&trimmed.toLowerCase()!=='unknown')return trimmed
  if(provider?.trim().toLowerCase()==='self-managed')return 'Registered as self-managed; distribution unverified'
  return 'Distribution unverified'
}
export function queryString(values:Record<string,string|number|undefined>){const q=new URLSearchParams();for(const [k,v] of Object.entries(values))if(v!==undefined&&v!=='')q.set(k,String(v));return q.toString()}
