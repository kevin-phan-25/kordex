import type {AgentIdentityStatus} from './types'

export type RegistrationRecoveryMode='old-identity'|'independent-evidence'

export function defaultRegistrationRecoveryMode(connected:boolean,status:AgentIdentityStatus|undefined):RegistrationRecoveryMode{
  return connected&&status==='Valid'?'old-identity':'independent-evidence'
}
