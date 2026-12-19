# Optional Kordex SUC adapter chart

This chart installs the pinned SUC Plan CRD from `crds/` using Helm's administrator-controlled CRD mechanism. The controller is disabled by default. Enabling it requires an immutable image digest for the Kordex-patched v0.20.2 image. Install only in the dedicated `system-upgrade` namespace.

The controller runs as one replica with leader election disabled; this removes the Lease permission but provides no controller failover. The pre-install namespace manifest sets Pod Security Admission to `privileged` because the native upgrade Job requires host access. Keep the namespace dedicated and free of credentials: SUC v0.20.2 starts a namespace-scoped Secret informer for Plan validation. Kordex creates each Plan only after signed campaign authorization, separate approval, local safety validation, and a durable operation checkpoint. Static/autonomous Plans are unsupported. Kordex owns cordon, drain, eviction decisions, recovery, and uncordon. SUC receives no Pod, eviction, CRD, or Plan-write permissions.

Node `update` permission is cluster-scoped because Kubernetes RBAC cannot scope Node writes by name dynamically. It must be paired with Kordex's fail-closed validating webhook, which permits only SUC's exact plan-hash label write for the authorized operation and fenced node. If the webhook is unavailable, SUC Node writes fail closed. This does not protect against a cluster administrator removing the admission boundary.

Example (replace the digest only with an approved patched image digest):

```sh
kubectl apply -f ./manifests/system-upgrade-namespace.yaml
helm upgrade --install kordex-suc ./chart \
  --namespace system-upgrade \
  --set enabled=true \
  --set image.repository=registry.example/kordex/system-upgrade-controller \
  --set image.digest=sha256:<approved-64-character-digest>
```

Helm installs the Plan CRD from `crds/` even when `enabled=false`; do not install this chart unless CRD installation has been approved. The controller image must be built from the pinned source and Kordex compatibility patches. The upstream unmodified image is incompatible with the reviewed admission profile. Upgrade Job images are separately bound by Kordex policy and signed operation authorization.

The namespace manifest is intentionally separate from the Helm release: deleting the release must not delete the namespace or its admission boundary. Review the privileged namespace before applying it. On uninstall, disable K3s upgrade policy first, confirm no operation is active, then remove only the SUC Deployment and RBAC; retain the namespace and CRD until the Kordex admission configuration and all Plans are safely retired.
