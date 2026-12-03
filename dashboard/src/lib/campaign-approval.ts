export type CampaignParticipationEvent={actor:string;kind:string}

const approvalParticipationKinds=new Set(['created','plan_updated','started'])

export function approvalBlockedByParticipation(createdBy:string,subject:string,events?:CampaignParticipationEvent[]):boolean {
  const actor=`oidc:${subject}`
  return createdBy===actor||events?.some(event=>event.actor===actor&&approvalParticipationKinds.has(event.kind))===true
}
