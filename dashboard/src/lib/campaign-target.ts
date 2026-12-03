import type {InventoryNode} from './types'

export type ExactNodeCampaignTarget={clusterId:string;selector:string;nodeName:string;nodeUid:string}

export function canPlanCampaign(role:string):boolean {
  return role==='operator'||role==='administrator'
}

export function exactNodeCampaignTarget(item:InventoryNode|undefined,clusterId:string,nodeUid:string):ExactNodeCampaignTarget|undefined {
  if(!item||item.clusterId!==clusterId||item.node.uid!==nodeUid||!item.present||!item.fresh||item.node.controlPlane)return undefined
  const hostname=item.node.labels?.['kubernetes.io/hostname']
  if(!hostname||!/^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$/.test(hostname))return undefined
  return {clusterId,selector:`kubernetes.io/hostname=${hostname}`,nodeName:item.node.name,nodeUid:item.node.uid}
}

export function isSelectableWorker(item:InventoryNode):boolean {
  return Boolean(item.present&&item.fresh&&item.node.ready&&!item.node.unschedulable&&!item.node.controlPlane&&item.node.labels?.['kubernetes.io/hostname'])
}

export function exactWorkerSelector(items:InventoryNode[]):string|undefined {
  if(items.length===0||items.some(item=>!isSelectableWorker(item)))return undefined
  const hostnames=items.map(item=>item.node.labels?.['kubernetes.io/hostname']??'')
  if(hostnames.some(hostname=>!/^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$/.test(hostname)))return undefined
  const unique=[...new Set(hostnames)].sort()
  return unique.length===1?`kubernetes.io/hostname=${unique[0]}`:`kubernetes.io/hostname in (${unique.join(',')})`
}

export function previewMatchesSelectedNodes(targets:Array<{clusterId:string;node:{uid:string}}>,selected:InventoryNode[]):boolean {
  const expected=selected.map(item=>`${item.clusterId}/${item.node.uid}`).sort()
  const actual=targets.map(item=>`${item.clusterId}/${item.node.uid}`).sort()
  return expected.length===actual.length&&expected.every((value,index)=>value===actual[index])
}
