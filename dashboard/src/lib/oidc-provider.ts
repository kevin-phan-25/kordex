import {customFetch, discovery, enableNonRepudiationChecks, type Configuration, type CustomFetch} from 'openid-client'
import {validateEndSessionMetadata} from './logout-contract.ts'
import {outboundFetch} from './outbound-http.ts'

const defaultOIDCFetch: CustomFetch = (url, options) => outboundFetch(url, options as RequestInit)

export async function discoverOIDC(issuer: string, clientId: string, fetcher: CustomFetch = defaultOIDCFetch): Promise<Configuration> {
  const options = {[customFetch]: fetcher}
  const config = await discovery(new URL(issuer), clientId, undefined, undefined, options)
  // openid-client validates ID-token claims by default but exposes signature
  // verification as an explicit opt-in. Always verify against the discovered JWKS.
  enableNonRepudiationChecks(config)
  return config
}

export async function discoverEndSessionEndpoint(issuer: string, fetcher: typeof fetch = outboundFetch): Promise<string> {
  const normalized = issuer.replace(/\/$/, '')
  const issuerURL = new URL(normalized)
  if (issuerURL.protocol !== 'https:') throw new Error('OIDC issuer must use HTTPS')
  const response = await fetcher(`${normalized}/.well-known/openid-configuration`, {
    cache: 'no-store',
    redirect: 'error',
    signal: AbortSignal.timeout(5000),
  })
  if (!response.ok) throw new Error('OIDC logout discovery failed')
  return validateEndSessionMetadata(normalized, await response.json())
}
