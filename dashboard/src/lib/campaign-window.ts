/** Convert a local datetime input into an RFC3339 timestamp whose offset
 * matches the selected IANA zone. The campaign API requires this binding so
 * that nonexistent and ambiguous wall-clock times cannot be interpreted
 * differently by the browser and scheduler.
 */
export function zonedInstant(value:string,zone:string):string {
  const match=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(value)
  if(!match)throw new Error('Choose a valid maintenance window.')
  const wanted=match.slice(1).map(Number)
  const target=Date.UTC(wanted[0],wanted[1]-1,wanted[2],wanted[3],wanted[4])
  const formatter=new Intl.DateTimeFormat('en-CA',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'})
  const candidates:number[]=[]
  // Modern IANA offsets are represented in 15-minute increments. Searching
  // the complete supported offset range also detects repeated wall times.
  for(let offset=-14*60;offset<=14*60;offset+=15){
    const candidate=target-offset*60_000
    const parts=formatter.formatToParts(new Date(candidate)),get=(key:string)=>Number(parts.find(part=>part.type===key)?.value)
    const shown=[get('year'),get('month'),get('day'),get('hour'),get('minute')]
    if(shown.every((part,index)=>part===wanted[index]))candidates.push(candidate)
  }
  if(candidates.length===0)throw new Error('The selected local time does not exist in this time zone. Choose another time.')
  if(candidates.length!==1)throw new Error('The selected local time is ambiguous because clocks change in this time zone. Choose another time.')
  const instant=candidates[0]
  const localParts=formatter.formatToParts(new Date(instant)),get=(key:string)=>Number(localParts.find(part=>part.type===key)?.value)
  const represented=Date.UTC(get('year'),get('month')-1,get('day'),get('hour'),get('minute'))
  const offsetMinutes=Math.round((represented-instant)/60_000)
  const sign=offsetMinutes<0?'-':'+'
  const absolute=Math.abs(offsetMinutes),offset=`${sign}${String(Math.floor(absolute/60)).padStart(2,'0')}:${String(absolute%60).padStart(2,'0')}`
  return `${value}:00${offset}`
}

export function campaignWindowStatus(campaignPhase:string,start:string,end:string,now=Date.now()):string {
  if(['Succeeded','Failed','Cancelled','CompletedWithFailures'].includes(campaignPhase))return campaignPhase
  if(now<new Date(start).getTime())return 'Scheduled'
  if(now<new Date(end).getTime())return 'InWindow'
  return 'Expired'
}
