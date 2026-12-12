export function postLogoutRedirect(appURL:string,redirectURI:string){
  const base=new URL(appURL)
  const candidate=new URL(redirectURI)
  if(candidate.origin!==base.origin||candidate.pathname!=='/login'||candidate.hash||
    (candidate.search&&candidate.search!=='?error=session_revocation_failed')){
    throw new Error('Invalid post-logout redirect URI')
  }
  return candidate.toString()
}

export function logoutCompletionRedirect(appURL:string,hasSession:boolean,apiTokenRevoked:boolean){
  const path=hasSession&&!apiTokenRevoked?'/login?error=session_revocation_failed':'/login'
  return postLogoutRedirect(appURL,new URL(path,appURL).toString())
}

// The end-session endpoint is trusted only when it is advertised by the
// TLS-validated discovery document whose issuer exactly matches configuration.
// OIDC permits a provider to host this endpoint on a different HTTPS origin;
// callers must never accept an endpoint supplied by the browser.
export function validateEndSessionMetadata(issuer:string,metadata:unknown):string{
  if(!metadata||typeof metadata!=='object')throw new Error('Invalid OIDC discovery metadata')
  const value=metadata as Record<string,unknown>
  if(value.issuer!==issuer||typeof value.end_session_endpoint!=='string')throw new Error('Invalid OIDC end-session metadata')
  const issuerURL=new URL(issuer),endpoint=new URL(value.end_session_endpoint)
  if(issuerURL.protocol!=='https:'||endpoint.protocol!=='https:'||
    endpoint.username||endpoint.password||endpoint.hash){
    throw new Error('Invalid OIDC end-session endpoint')
  }
  return endpoint.toString()
}

export function buildOIDCLogoutURL(input:{
  appURL:string
  issuer:string
  endSessionEndpoint:string
  clientId:string
  postLogoutRedirectURI:string
}){
  const issuer=new URL(input.issuer),endpoint=new URL(input.endSessionEndpoint)
  if(issuer.protocol!=='https:'||endpoint.protocol!=='https:'||
    endpoint.username||endpoint.password||endpoint.hash){
    throw new Error('Invalid OIDC end-session endpoint')
  }
  if(!input.clientId)throw new Error('Incomplete OIDC logout request')
  const redirect=postLogoutRedirect(input.appURL,input.postLogoutRedirectURI)
  endpoint.searchParams.set('client_id',input.clientId)
  endpoint.searchParams.set('post_logout_redirect_uri',redirect)
  return endpoint.toString()
}
