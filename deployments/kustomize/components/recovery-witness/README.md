# Recovery witness component

This component deploys the PostgreSQL-backed recovery-witness binary included
in the pinned Kordex trust-state image. It is separate from the trust-state and
recovery-signer processes and has no Kubernetes API permissions. The trust
state component is allowed to connect to this service over HTTPS; client
certificates, the exact client subject, and the root-signed witness binding
remain explicit operator-managed inputs.

Before rendering or applying this component, replace the image reference and
all `REPLACE_WITH_...` arguments in `deployment.yaml`. Supply these resources
in the same namespace:

- Secret `kordex-recovery-witness-database`, containing `database-url`.
- Secret `kordex-recovery-witness-key`, containing `witness.key.pem`.
- Secret `kordex-recovery-witness-tls`, containing `tls.crt` and `tls.key`.
- ConfigMap `kordex-recovery-witness-authority-public`, containing
  `authority.pub.pem`.
- ConfigMap `kordex-recovery-witness-root-public`, containing
  `qualification-root.pub.pem`.
- ConfigMap `kordex-recovery-witness-binding`, containing `binding.json` and
  `binding.sig`.
- ConfigMap `kordex-recovery-witness-client-ca`, containing `ca.crt`.

The root-signed binding endpoint, TLS certificate SAN, Service DNS name, and
trust-state witness client endpoint must agree exactly. Set the trust-state
client certificate subject to the exact value allowed by the witness. The
NetworkPolicy only admits that labeled trust-state client and permits egress
to the selected PostgreSQL and cluster DNS pods; adapt the selectors to the
actual namespace and database deployment.

Running this component in the same Kubernetes cluster or under the same
administrative and backup authority as the recovery authority does not provide
independent rollback protection. Production use requires an independently
administered failure and backup domain, root-authorized binding, protected
signing-key custody, and tested restore/rollback controls. The local development
fixture is not production trust or qualification evidence.
