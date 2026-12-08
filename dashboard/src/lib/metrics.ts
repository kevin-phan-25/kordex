export function metricsReasonMessage(reason?:string):string {
  switch(reason){
    case 'MetricsAPINotInstalled': return 'The cluster has no registered Kubernetes Metrics API.'
    case 'PermissionDenied': return 'The agent is not authorized to read node and pod metrics.'
    case 'QueryTimeout': return 'The Metrics API did not respond before the collection timeout.'
    case 'EvidenceLimitExceeded': return 'The Metrics API response exceeded the bounded collection limit.'
    case 'QueryFailed': return 'The Metrics API query failed. Check provider availability and agent connectivity.'
    default: return 'No Metrics API observation is available. Check provider availability and agent permissions.'
  }
}

/** Only compare a node sample when it belongs to the current Metrics API observation. */
export function isCurrentMetricsSample(nodeSampleAt?:string,metricsObservedAt?:string):boolean{
  if(!nodeSampleAt||!metricsObservedAt)return false
  const nodeTime=Date.parse(nodeSampleAt),metricsTime=Date.parse(metricsObservedAt)
  return Number.isFinite(nodeTime)&&Number.isFinite(metricsTime)&&Math.abs(nodeTime-metricsTime)<=90_000
}

export function workloadMetricState(value?:string,sampleAt?:string,metricsObservedAt?:string):'current'|'stale'|'unavailable'{
  if(!value)return 'unavailable'
  return isCurrentMetricsSample(sampleAt,metricsObservedAt)?'current':'stale'
}
