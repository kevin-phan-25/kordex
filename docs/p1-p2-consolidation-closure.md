# P1/P2 Consolidation — Finding-by-Finding Closure Matrix (`agy/p1-p2-consolidation`)

Every review finding across Deliverables **E (Dashboard)**, **F (Remote Multi-Site Onboarding)**,
**G (Portable Private Relay)**, and **H (KORDEX Doctor)** has been closed on the single
temporary integration branch `agy/p1-p2-consolidation` (rebased onto `origin/develop` `db7fa14`).

## Deliverable E — Dashboard

| Original Finding | Corrective Implementation | Exact Source Location | Regression Test | Remaining Limitation |
|---|---|---|---|---|
| Dashboard inferred `Revoked` when `connected=false && clusterUid!=null`, misclassifying temporarily disconnected active agents and ignoring `Recovering` | Added authoritative `registrationLifecycleState` (`NeverEnrolled \| Active \| Revoked \| Abandoned \| Retired \| Recovering`) computed in SQL in `ListClusters`, added to OpenAPI `Cluster` schema, and separated `classifyClusterLifecycle` from `classifyConnectionHealth` | `control-plane/internal/store/fleet.go`, `api/openapi/v1.json`, `dashboard/src/lib/types.ts`, `dashboard/src/lib/safety-visibility.ts`, `dashboard/src/components/admin-console.tsx` | `dashboard/tests/dashboard-e2e.test.mjs`, `scripts/check-openapi.py`, `control-plane/internal/store` PG17 tests | Live browser run against a running Hub + OIDC stack remains a staging/CI gate (headless proxy/session E2E passes locally) |
| Recovery key rotation route & payload mismatch (`recovery-operator-key-rotations` / `newPublicKey`) vs backend | Aligned proxy allowlist & `AdminConsole` to `GET .../registration-recovery-operator-keys`, `POST .../registration-recovery-operator-key-rotations` with `publicKeyPem`, `proofOfPossessionSignature`, `reason` | `dashboard/src/lib/proxy.ts`, `dashboard/src/components/admin-console.tsx` | `dashboard/tests/dashboard-e2e.test.mjs` | Dedicated approver queue UI for two-person retirement/rotation approvals is follow-up work (proxy routes allowlisted) |

## Deliverable F — Remote Multi-Site Onboarding

| Original Finding | Corrective Implementation | Exact Source Location | Regression Test | Remaining Limitation |
|---|---|---|---|---|
| Single non-schema `helm-values.yaml` did not match `kordex-agent` and `kordex-operator` charts or enable private mTLS | Generates separate schema-valid `agent-helm-values.yaml` (digest-pinned, `mtls.enabled: true`, `clientCertificateSecretName`, `serverCASecretName`, `serverName`) and `operator-helm-values.yaml` (digest-pinned, `hubPublicKeysConfigMap`) | `scripts/kordex_remote_onboard.py` | `scripts/test_kordex_remote_onboard.py` (actual `helm template` against both charts + `kubectl kustomize`) | None |
| Potential YAML/shell injection and overwriting existing/symlink output directories | JSON-safe YAML scalar serialization, `shlex.quote` for all shell variables, strict DNS-1123/path validation, fresh non-existing non-symlink `0700` output directory, and atomic `O_CREAT\|O_EXCL\|O_NOFOLLOW` writes | `scripts/kordex_remote_onboard.py` | `scripts/test_kordex_remote_onboard.py` (`test_enforces_fresh_output_dir_and_rejects_symlinks`, `test_rejects_shell_and_yaml_injection_payloads`) | None |

## Deliverable G — Portable Private Relay

| Original Finding | Corrective Implementation | Exact Source Location | Regression Test | Remaining Limitation |
|---|---|---|---|---|
| Wrong pod selector (`kordex-control-plane`), missing `app.kubernetes.io/instance`, wrong default Service port | Aligned Service & NetworkPolicy selectors to `app.kubernetes.io/name: kordex-agent-relay` + `app.kubernetes.io/instance: <release_name>`, default `service_port=443`, `target_port=8443` | `scripts/kordex_relay_profile.py` | `scripts/test_kordex_relay_profile.py` (`test_matches_actual_relay_helm_chart_selectors_and_ports` via `helm template`) | None |
| Unrestricted ingress NetworkPolicy, unsafe resource names, and implied LoadBalancer/NodePort privacy | Requires explicit `--allowed-cidr` (refuses empty, `0.0.0.0/0`, `::/0`), enforces RFC-1123 resource names, refuses intermediary TLS termination, and documents that LB/NodePort are not automatically private | `scripts/kordex_relay_profile.py` | `scripts/test_kordex_relay_profile.py` (`test_refuses_unrestricted_or_missing_ingress_cidrs`, `test_refuses_tls_termination_raw_ip_bad_nodeport_and_unsafe_names`) | Cloud/cluster-specific internal LB annotations remain environment-specific |

## Deliverable H — KORDEX Doctor & Customer Packaging

| Original Finding | Corrective Implementation | Exact Source Location | Regression Test | Remaining Limitation |
|---|---|---|---|---|
| Pre-existing/symlink `--bundle-dir` overwrite/chmod risk | Enforces brand-new non-symlink `0700` directory and atomic `O_CREAT\|O_EXCL\|O_NOFOLLOW` `0600` writes without modifying existing paths | `scripts/kordex_doctor.py` | `scripts/test_kordex_doctor.py` (`test_refuses_existing_or_symlink_bundle_dir_without_chmod_or_overwrite`) | None |
| False `PASS` when requested `--preflight` or `--cluster` checks could not execute | Missing required checks now emit `INCOMPLETE` and return exit code `3` (`EXIT_INCOMPLETE`) — never false `PASS` | `scripts/kordex_doctor.py` | `scripts/test_kordex_doctor.py` (`test_missing_required_checks_return_incomplete_nonzero_not_false_pass`) | None |
| Standalone customer package imports & bundle packaging | Supports both `scripts.*` and sibling `tools/` imports for `kordex_safe_diag` / `kordex_install_preflight`, and registers `kordex-remote-onboard`, `kordex-relay-profile`, `kordex-doctor` + docs in `scripts/community_rc_release.py` | `scripts/kordex_doctor.py`, `scripts/community_rc_release.py` | `scripts/test_kordex_doctor.py`, `scripts/test_community_rc_release.py` | None |
