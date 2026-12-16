# Local Keycloak OIDC

The versioned authentication contract is
[`deployments/authentication-contract.json`](../deployments/authentication-contract.json).
CI validates its bundled realm, Compose profile, Helm inputs, Kustomize inputs,
generic OIDC wiring, and explicit organization-membership policy. The bundled
`master` administrative realm and `kordex` application realm are defaults for
this local Keycloak profile only; customer-managed OIDC may use a provider's
own issuer and realm without changing KORDEX source.

This opt-in local stack uses Keycloak for dashboard authentication and a
separate OIDC-only API listener. The existing bootstrap API remains on port
8080 for local setup administration. The OIDC API is on port 8081. Setup never
creates an organization; it only creates/reuses the explicitly named Keycloak
user and grants the explicitly confirmed role in an existing organization.

`scripts/local-oidc-up.sh` also accepts a host-specific Compose overlay at
`$KORDEX_LOCAL_OIDC_DIR/compose.override.yaml` (or the explicit
`KORDEX_LOCAL_OIDC_COMPOSE_OVERLAY` path). This is for a local Kubernetes Hub
that must reach Podman-hosted Keycloak from cluster pods. The overlay is only
loaded when it is an owner-owned, non-symlink regular file with mode `0600`.
Bind the additional TLS port only to the host's cluster-facing address; retain
the loopback binding used by the owner's browser and the existing issuer URL.
Do not bind this local identity service to a public interface. Keep the Hub's
`keycloak.localhost` resolution pointed at that cluster-facing address and
verify the CA and DNS SAN from a pod before restarting the API.

Do not run `podman-compose down -v`. PostgreSQL and Keycloak use persistent
volumes.

## Prerequisites and endpoints

- Podman and `podman-compose`, Python 3, OpenSSL, curl, jq, and sudo for a
  system trust-store installation.
- Existing local `deployments/local/.env` with the bootstrap API configuration.
- Running Keycloak, PostgreSQL, OIDC API, and dashboard.
- Existing TLS materials under `${KORDEX_LOCAL_OIDC_DIR:-~/.local/share/kordex/local-oidc}`.

The fixed issuer is
`https://keycloak.localhost:8443/realms/kordex`. The same hostname resolves to
loopback for the browser and dashboard process and to Keycloak's Podman network
alias for the API container. Keycloak is published only on `127.0.0.1:8443`
and `[::1]:8443`. The dashboard callback is exactly
`http://127.0.0.1:3000/api/auth/callback`; the public client is
`kordex-dashboard`, authorization-code flow with S256 PKCE, and scopes
`openid profile email`. It has no client secret, password grant, or implicit
flow.

The OIDC API is configured with `KORDEX_OIDC_ISSUER`,
`KORDEX_OIDC_AUDIENCE=kordex-dashboard`, and PostgreSQL `sslmode=verify-full`
with the local CA. Its container does not enable
`KORDEX_LOCAL_DEVELOPMENT` or receive the bootstrap token. The dashboard uses
`KORDEX_API_URL=http://127.0.0.1:8081`, the same issuer and client ID,
`NODE_EXTRA_CA_CERTS` for server-side OIDC discovery, and
`KORDEX_SESSION_SECRET`. Keep ID-token mode. The dashboard encrypts its
HTTP-only session with A256GCM. On the local HTTP loopback URL the cookie is
`SameSite=Lax` and has `Secure=false` so the browser can return it to the HTTP
callback; production URLs must use HTTPS and get `Secure=true`.

## Local CA trust

The CA private key stays on the workstation. The public CA is
`certs/ca.crt`; the Keycloak leaf certificate includes `DNS:keycloak.localhost`
and is chained to that CA. The trust helper validates the CA, chain, hostname,
and validity before installing anything:

```sh
./scripts/local-oidc-trust-ca.sh
```

The helper supports Fedora/RHEL/Rocky/AlmaLinux through p11-kit and Debian/
Ubuntu through `update-ca-certificates`. A system-wide change requires typing
`INSTALL LOCAL OIDC CA SYSTEM-WIDE`; the helper then verifies the issuer over
the normal system TLS path without `--cacert` or verification bypasses.
Cancel at the prompt to make no trust-store change.

This helper does not modify browser settings. Chromium usually uses the system
trust store on Linux, but verify in the browser itself. Firefox may use its own
certificate database; if it rejects Keycloak after system trust succeeds,
manually import only `certs/ca.crt` as a website authority in Firefox's
certificate settings. Never ignore certificate errors. The dashboard Node
process separately needs `NODE_EXTRA_CA_CERTS` set before startup.

For system trust removal, remove only this CA using the distribution's matching
trust mechanism. On Debian/Ubuntu remove
`/usr/local/share/ca-certificates/kordex-local-oidc.crt` and run
`sudo update-ca-certificates`; on p11-kit systems remove the matching
`Kordex Local OIDC CA` anchor using `trust anchor --remove` with that CA file.

## Test-user and membership setup

The admin password is read from the external
`keycloak-admin-password` file created by `scripts/local-oidc-init.sh`; it is
never printed. If the file is absent, the provisioner prompts without echo.
The test user's password is also prompted without echo, only when creating a
new user. Existing usernames must have the requested email. If a matching
account is disabled or lacks profile names, the script requires the exact
`UPDATE USER <username>` confirmation to enable it or fill only missing names;
it never resets a password or overwrites existing profile names. A newly
created user gets the provided email, username-derived first name, and
`Kordex Local` family name.

The provisioner uses the Keycloak Admin REST API over validated HTTPS and
prints only the actual Keycloak user ID returned by the server. With this
realm's default public subject mapping, that ID is the OIDC `sub`; username and
email are never used as a substitute. Keycloak authenticates this identity but
does not grant Kordex permissions.

Run the guided setup after the services are already running:

```sh
./scripts/local-oidc-setup.sh
```

It checks discovery, JWKS, API/dashboard readiness, and PostgreSQL TLS; checks
or installs system CA trust; prompts for the explicit test username and email;
creates or reuses that Keycloak user; then prompts for the existing
organization UUID and role. The role defaults to `viewer`. Administrator
grants require the exact phrase `GRANT ADMIN <organization-uuid>`. The script
does not open a browser. It verifies the final membership through the local
read-only PostgreSQL path after the API write. It never creates an
organization.

The individual steps can also be run separately:

```sh
./scripts/local-oidc-trust-ca.sh
./scripts/local-oidc-provision-user.py --username test-user --email test-user@example.test
./scripts/local-oidc-grant-membership.py --organization <existing-org-uuid> --subject <printed-keycloak-user-id>
```

For automated browser and API tests against this loopback-only development
stack, create a disposable least-privilege identity without entering or printing
a password:

```sh
python3 scripts/local_oidc_test_principal.py \
  --organization <existing-org-uuid> \
  --role approver \
  --confirm-loopback-test-profile
```

The command creates a randomized `kordex-test-*` username with an
`example.test` address, grants only the selected non-administrator role through
the local API, and stores its random password under the owner-only
`test-principals/` directory with mode `0600`. It has no remote endpoint
overrides and cannot grant administrator. These test principals only exercise
the local development authorization workflow; they do not represent a human
approval or production identity. Remove a test principal through the local
Keycloak administration interface and delete its corresponding password file
when it is no longer needed.

The grant helper defaults to `viewer`; pass `--role administrator` only when
that privilege is intended. It verifies the organization using the bootstrap
API before writing, requires the exact role-specific confirmation, avoids a
write when the membership already has the requested role, and reads the role
back from PostgreSQL after a change. It reads `KORDEX_ADMIN_TOKEN` internally
from the ignored local `.env`; it never prints or stores the token elsewhere.

## Interactive dashboard login and logout

After setup completes, open `http://127.0.0.1:3000` and choose **Sign in**.
Complete Keycloak login in the browser. The callback checks state, nonce, and
the PKCE verifier through `openid-client`, exchanges the code, and explicitly
enables its JWKS-backed signature (non-repudiation) check plus issuer,
audience, expiry, and nonce validation. The API independently validates the token signature against
Keycloak JWKS, issuer, audience, expiry, and subject before returning
organization membership. The dashboard only creates its encrypted session
after it receives an authorized organization and confirms that the API subject
matches the ID token subject.

Dashboard logout checks the same-origin POST, requests API token revocation,
and expires the local encrypted session plus the state, nonce, and PKCE cookies
using the same path and security attributes used when setting them. It then
redirects the browser to Keycloak's discovered end-session endpoint with the
fixed `client_id` and `/login` post-logout URI. The ID token is deliberately not
put in the redirect URL or logs. If the local session is missing or expired,
logout still clears the cookies and uses the browser's Keycloak SSO cookie to
initiate provider logout. If API revocation fails, the local session is still
cleared and the login page reports that failure after the Keycloak redirect.
Keycloak may show its logout confirmation screen if that client/realm setting
is enabled; continue to the registered dashboard login URI to finish.

The dashboard canonicalizes the login start host to `KORDEX_DASHBOARD_URL`
before setting state, nonce, and PKCE cookies. The callback also constructs
the code-exchange URL from that configured origin, so Keycloak receives the
same redirect URI in the authorization request and token request. Use
`http://127.0.0.1:3000` consistently; do not begin sign-in on `localhost` and
then switch aliases during the flow. Callback failures return a safe stage
category on the login page and sanitized `[auth]` logs; codes, tokens, cookies,
nonces, and PKCE verifiers are never logged.

## Troubleshooting

- **Certificate authority invalid / issuer unavailable:** run the trust helper;
  verify `keycloak.crt` chains to `ca.crt` and includes the hostname SAN. Ensure
  dashboard Node was started with `NODE_EXTRA_CA_CERTS` set. Do not disable
  verification.
- **Browser fails but curl works:** the browser may have its own trust store.
  Import only the local CA as a website authority in that browser.
- **Callback failure is reported:** follow the message for the safe stage
  category. For `oidc_response_rejected`, check the sanitized dashboard
  `oidc_grant_rejected` status/type and Keycloak event for the rejection class;
  verify the authorization and token requests both use the configured
  `127.0.0.1` redirect URI. Start a fresh attempt because authorization codes
  are single-use. State, nonce, PKCE, token signature, issuer, audience, and
  expiration errors intentionally fail closed.
- **Invalid token:** confirm the Keycloak issuer exactly matches both API and
  dashboard configuration, audience is `kordex-dashboard`, discovery/JWKS are
  reachable with certificate verification, and the account's clock/token has
  not expired.
- **Login reports no organization:** authentication succeeded but the subject
  has no Kordex membership. Grant a role only through the explicit helper.
- **HTTP 401:** the request was unauthenticated, the dashboard session expired,
  or the API rejected the token. Sign in again and inspect sanitized service
  logs; never copy tokens into logs or support messages.
- **HTTP 403:** the authenticated role lacks permission for that operation.
  Authentication does not imply administrator authorization.

This local flow is a development integration, not production qualification.
It does not change the existing bootstrap API, GKE, cloud resources, or the
production host-upgrade status.
