import type {InventoryNode} from './types'

export const PRESSURE_CONDITION_TYPES=['MemoryPressure','DiskPressure','PIDPressure'] as const

export function nodeOperationalState(item:InventoryNode|undefined):'Unknown'|'Unhealthy'|'Degraded'|'Ready'{
  if(!item||!item.present||!item.fresh)return 'Unknown'
  if(!item.node.ready)return 'Unhealthy'
  const conditions=item.node.conditions??[]
  const pressure=PRESSURE_CONDITION_TYPES.map(type=>conditions.find(condition=>condition.type===type))
  if(pressure.some(condition=>condition?.status==='True'))return 'Degraded'
  if(pressure.some(condition=>condition?.status!=='False'))return 'Unknown'
  return 'Ready'
}

export function activePressureConditions(item:InventoryNode|undefined){
  if(!item||!item.present||!item.fresh)return []
  return (item.node.conditions??[]).filter(condition=>PRESSURE_CONDITION_TYPES.includes(condition.type as typeof PRESSURE_CONDITION_TYPES[number])&&condition.status==='True')
}
