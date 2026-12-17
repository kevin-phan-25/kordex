import type {PolicyCatalog} from './types'

export type MaintenanceCatalogState='unavailable'|'disconnected'|'not-reported'|'stale'|'synchronized'

export function maintenanceCatalogState(input:{endpointUnavailable:boolean;connected:boolean;catalog?:PolicyCatalog}):MaintenanceCatalogState{
  if(input.endpointUnavailable)return 'unavailable'
  if(!input.connected)return 'disconnected'
  if(!input.catalog?.observedAt)return 'not-reported'
  if(!input.catalog.fresh)return 'stale'
  return 'synchronized'
}

export function maintenanceDeliveryLabel(catalog?:PolicyCatalog):'Enabled'|'Disabled'|'Not current'|'Not reported'{
  if(catalog?.observedAt&&!catalog.fresh)return 'Not current'
  if(catalog?.maintenanceDeliveryEnabled===true)return 'Enabled'
  if(catalog?.maintenanceDeliveryEnabled===false)return 'Disabled'
  return 'Not reported'
}

export function maintenanceCatalogMessage(state:MaintenanceCatalogState,catalog?:PolicyCatalog,drainPolicyCount=0):string|undefined{
  switch(state){
    case 'unavailable':return 'The Hub could not retrieve the policy catalog. This is separate from the agent connection state; check the catalog API request and organization access.'
    case 'disconnected':return 'The agent is disconnected. The last policy catalog, if shown, is historical and cannot establish current readiness.'
    case 'not-reported':return 'No policy catalog observation has been reported yet. This does not mean the cluster is disconnected; check agent policy-read permissions and synchronization.'
    case 'stale':return 'The last policy catalog observation is stale. Do not use its policies as current readiness evidence; restore agent synchronization and wait for a fresh report.'
    case 'synchronized':
      if(catalog?.items.length===0)return 'The policy catalog synchronized successfully and contains no MaintenancePolicy resources. This is a configuration state, not a connection failure.'
      if(drainPolicyCount===0)return 'The policy catalog synchronized successfully, but none of its policies allow DrainAndVerify.'
      return undefined
  }
}
