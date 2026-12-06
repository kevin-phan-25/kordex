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
