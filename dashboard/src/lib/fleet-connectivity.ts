import type {Summary} from './types'

export type FleetConnectivity = {
  registeredClusters:number
  connectedClusters:number
  disconnectedClusters:number
  allDisconnected:boolean
}

export function fleetConnectivity(summary:Pick<Summary,'clusters'|'connectedClusters'|'disconnectedClusters'>):FleetConnectivity{
  const registeredClusters=Math.max(0,summary.clusters)
  const reportedConnected=summary.connectedClusters??(registeredClusters-summary.disconnectedClusters)
  const connectedClusters=Math.max(0,Math.min(registeredClusters,reportedConnected))
  const disconnectedClusters=Math.max(0,registeredClusters-connectedClusters)
  return {registeredClusters,connectedClusters,disconnectedClusters,allDisconnected:registeredClusters>0&&connectedClusters===0}
}
