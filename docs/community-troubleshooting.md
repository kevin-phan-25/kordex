# Community troubleshooting

Use the commands from the verified bundle and the same explicit Kubernetes
context used during installation. KORDEX Agents use their own stored cluster
identity and do not depend on the administrator's laptop kubeconfig remaining
available.

## First checks

```sh
./tools/kordex status
./tools/kordex doctor --offline --output text
```

`status` checks current Hub registration and inventory state. The offline
Doctor command checks local files and settings only; it makes no network or
Kubernetes API calls. For live cluster checks, use the documented
[Doctor options](kordex-doctor.md) with an explicit kubeconfig, context, and
expected Kubernetes UID. Do not infer Agent connectivity from laptop
`kubectl` access.

## Diagnose the boundary

| Observation | Next action |
| --- | --- |
| Context missing | Select the kubeconfig that actually contains the target context. On remote administration hosts, run `kubectl config get-contexts` there; do not copy cluster-admin credentials merely to make a laptop context appear. |
| Kubernetes API unreachable or TLS rejected | Check API endpoint routing, API CA trust, and the selected context. Keep TLS verification enabled. Stop if the observed `kube-system` UID differs from the target recorded for the cluster. |
| Agent Pod absent, image pull failed, or not Ready | Check the exact namespace, Pod events, registry reachability, image-pull Secret, and digest-pinned image reference. A Pod not Ready is distinct from a disconnected KORDEX registration. |
| Hub hostname does not resolve or TCP connect | Verify the chosen direct/private-route/relay endpoint from the managed Agent network. Laptop connectivity does not establish the Agent's route. Check the first failing boundary before attempting identity recovery. |
| TLS server name or CA failure | Compare the endpoint hostname, certificate SAN, and configured CA. Do not use insecure TLS flags or disable verification. |
| mTLS or relay authorization rejected | Verify the cluster-specific client certificate and enabled relay mapping through the supported workflow. Never reuse another cluster's identity. |
| Registration belongs to another Hub | Use the supported ownership transfer workflow. Do not delete the registration, reset fencing, or simply replace the Agent endpoint. |
| Renewal pending or rejected | Check the Agent identity status and Hub reachability. Expired or revoked renewal trust requires the documented authorized recovery path; do not mint or copy replacement keys manually. |
| Lease or fencing blocked | Leave the Operator's local veto in place. Reconcile the active operation and use the supported recovery or transfer action. Do not patch or delete the Lease. |
| Cluster shows stale or unknown inventory | Confirm the Agent heartbeat and wait only for the documented bounded sync interval. Old inventory is not proof of current health. If timestamps do not advance, report the first failing connection stage. |

## Collect a support report

Use `./tools/kordex doctor --offline --output json` for machine-readable local
checks. The offline command makes no network or Kubernetes API calls. If the
verified bundle includes the separate `kordex-doctor` support-bundle tool,
follow its `--help` and the [Doctor guide](kordex-doctor.md) for live
diagnostics. Add only the specific findings and timestamps needed to reproduce
the issue. Review every support archive before sharing it. Never include
kubeconfigs, bearer tokens, passwords, OTP codes, cookies, private keys, signing
seeds, or raw Kubernetes Secrets.

For an Agent with no fresh heartbeat, the administrator host cannot prove that
the remote DNS, route, TLS, or relay path works. Run the supported connectivity
check from the managed Agent environment or use the Dashboard's latest
boundary-specific diagnosis. Do not repeat identity recovery when the network
boundary has not been verified.

See [multi-cluster connectivity and troubleshooting](multi-cluster-connectivity-and-troubleshooting.md),
[Doctor](kordex-doctor.md), [installation preflight](installer-preflight.md),
[identity recovery](agent-registration-recovery.md), and [known limitations](community-known-limitations.md).
