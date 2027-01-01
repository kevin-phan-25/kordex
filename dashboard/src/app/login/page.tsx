import {LockKeyhole} from 'lucide-react'
import {Mark} from '../../components/brand'
import {appURL, publicBrand} from '../../lib/auth'

export const metadata = {title: 'Sign in'}

export default async function Login({searchParams}: {searchParams: Promise<{error?: string}>}) {
  const q = await searchParams
  const value = q.error ?? ''
  const messages: Record<string, string> = {
    access_denied: 'Your account has no organization access. Ask an organization administrator to add your OIDC subject.',
    organization_access_denied: 'You authenticated successfully, but no Kordex organization membership is assigned to this account. Ask an organization administrator for access.',
    api_auth_rejected: 'Identity provider authenticated you, but the control plane rejected the identity token. Ask the Kordex administrator to verify the API issuer and audience configuration.',
    api_unavailable: 'Authentication completed, but the Kordex control plane could not be reached. Check that the OIDC API is running and try again.',
    identity_mismatch: 'The identity returned by the provider did not match the control-plane identity. Sign in again; if this repeats, contact the Kordex administrator.',
    oidc_response_rejected: 'The identity provider returned a response the dashboard could not validate. Start a new sign-in attempt.',
    transaction_cookie_missing: 'The sign-in transaction expired or the browser changed host names. Open the configured dashboard URL and start sign-in again.',
    token_response_invalid: 'The identity provider did not return the required identity token. Check the realm client and token configuration.',
    recovery_step_up_invalid: 'The signed recovery assurance did not match policy or was no longer fresh. No recovery action was authorized. Check the identity provider ACR-to-LoA mapping and OTP step-up flow, then start a new recovery sign-in.',
    provider_returned_error: 'The identity provider did not complete sign-in. Start a new attempt or check provider status.',
    session_creation_failed: 'Sign-in was validated, but the dashboard could not create a session. Check the dashboard session-secret configuration and logs.',
    session_expired: 'Your dashboard session is missing or expired. Sign in again.',
    configuration: 'Sign in is not configured. Check the dashboard OIDC environment values.',
    oidc_provider_unavailable: 'The dashboard could not reach the identity provider (connection refused, reset, or timed out). Confirm the identity provider is running and reachable from the dashboard, then try again.',
    oidc_dns_failed: 'The dashboard could not resolve the identity provider hostname via DNS. Check cluster DNS or host mappings for the configured issuer.',
    oidc_tls_failed: 'TLS certificate verification failed when contacting the identity provider or outbound proxy. Check CA trust (NODE_EXTRA_CA_CERTS) and certificate validity/SANs.',
    oidc_issuer_mismatch: 'The identity provider metadata or token issuer did not match the configured OIDC issuer URL. Ask an administrator to verify KORDEX_OIDC_ISSUER.',
    oidc_proxy_failed: 'The dashboard could not reach the identity provider through the configured outbound proxy. Ask an administrator to verify HTTP_PROXY, HTTPS_PROXY, NO_PROXY, and proxy connectivity.',
    proxy_auth_failed: 'The dashboard could not authenticate to the configured outbound proxy (HTTP 407). Ask an administrator to verify proxy credentials and NO_PROXY settings.',
    oidc_provider_rejected: 'The identity provider rejected the authentication or token request. Start a new sign-in attempt or ask an administrator to check client and realm configuration.',
    oidc_unavailable: 'Sign-in failed with an unclassified OIDC provider error. Check sanitized dashboard authentication logs and provider health, then try again.',
    session_revocation_failed: 'This dashboard session ended, but the management API could not confirm token revocation. Contact your administrator if the credential may be exposed.',
    provider_logout_unavailable: 'Your Kordex session was cleared, but identity provider logout could not be started. Sign in again only if you intended to continue.',
  }
  const message = messages[value] ?? (value ? 'Sign in could not be completed. Start a new attempt or check sanitized authentication logs.' : '')

  return (
    <main className="login-shell">
      <section className="login-card" aria-labelledby="login-heading">
        <div className="brand">
          <Mark />
          <span>{publicBrand()}</span>
        </div>
        <div className="eyebrow">Operations Console</div>
        <h1 id="login-heading">Sign in to your fleet</h1>
        <p>Authenticate with your organization identity provider to monitor cluster health, assess maintenance safety, and authorize operations.</p>
        {message && <div className="banner error" role="alert">{message}</div>}
        <a className="button primary" href={`${appURL()}/api/auth/login`} style={{width: '100%', padding: '10px 14px'}}>
          Continue with organization SSO
        </a>
        <div className="login-meta">
          <LockKeyhole size={12} aria-hidden="true" />
          <span>OIDC PKCE &amp; encrypted HTTP-only session cookies</span>
        </div>
      </section>
    </main>
  )
}
