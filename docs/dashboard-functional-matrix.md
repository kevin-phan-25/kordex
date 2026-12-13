# KORDEX Dashboard Functional Acceptance Matrix

Source-grounded audit of the Next.js dashboard (`dashboard/src/**`) against the
control-plane management API (`api/openapi/v1.json`) and local operator safety
gates.

## Classification Taxonomy

- **Fully functional**: Implemented end-to-end in UI, Next.js proxy, and backend API.
- **Safety blocked**: Intentionally prevented by KORDEX safety invariants (e.g., no self-approval, no Hub cluster-admin, no mutating retired registrations).
- **Capability disabled**: Local cluster operator reports the optional executor capability disabled (`hostUpgrades`, `gkeNodePoolUpgrade`, `k3sUpgrade`).
- **Qualification pending**: Executor/adapter exists in code but real-host M3 qualification evidence is not yet complete.
- **Authorization issue**: Restricted by organization RBAC role (`viewer`, `operator`, `approver`, `administrator`).
- **Configuration issue**: Missing cluster-side `MaintenancePolicy` CRD, opt-in label, or fresh agent heartbeat.
- **API contract mismatch**: Backend route exists or is pending integration of Deliverables B/C.
- **Missing implementation**: Workflow not yet exposed in the UI or backend.

## 1. Authentication & Session

| Page / Control | Route / Proxy | Classification | Actionable Behavior |
|---|---|---|---|
| OIDC Login (`/login`) | `/api/auth/login`, `/api/auth/callback` | Fully functional | PKCE + state + encrypted A256GCM JWE session cookie |
| Organization Switcher | `/api/organizations`, `/api/organization` | Fully functional | Switches active organization; cross-org mutations rejected (`409`) |
| Logout | `/api/auth/logout` | Fully functional | Calls `POST /v1/session/revoke` and clears session cookie |
| Unassigned OIDC user | `/login?error=organization_access_denied` | Authorization issue | Fails closed; explains administrator must grant org membership |

## 2. Fleet Management

| Page / Control | Route / Proxy | Classification | Notes |
|---|---|---|---|
| Overview (`/overview`) | `GET /summary`, `/dashboard/clusters` | Fully functional | Live cluster, node, and campaign counters |
| Fleet & Sites (`/fleet`) | `GET /dashboard/sites`, `/dashboard/fleets`, `/dashboard/clusters` | Fully functional | Multi-site/fleet hierarchy, health, connectivity |
| Cluster Detail (`/fleet/clusters/[id]`) | `GET /clusters/{id}/nodes`, `/workloads`, `/maintenance-policies` | Fully functional | CNI/CSI hints, compatibility, storage systems, pods |
| Node Inventory & Search (`/fleet/nodes`, global search) | `GET /nodes`, `/dashboard/search` | Fully functional | OS image, kernel, kubelet, runtime, capacity, labels, taints |
| Workloads & Pod Logs (`/workloads`, `/workloads/pods`) | `GET /workloads/pods`, `/events`, `/incidents`, `POST /workloads/log-requests` | Fully functional | PDBs, PVs/PVCs, local PV blockers, bounded pod log fetch |
| Cluster Registration (`/settings/admin`, `/connect-cluster`) | `POST /sites`, `/fleets`, `/clusters` | Fully functional | Administrator-only; supports `self-managed`, `gke`, `eks`, `aks` |
| Compatibility (`/compatibility`) | `GET /kubernetes-compatibility`, `/lifecycle-drivers` | Fully functional | Read-only distribution & compatibility assessment |

## 3. Maintenance Planning

| Page / Control | Route / Proxy | Classification | Notes |
|---|---|---|---|
| Campaign Wizard (`/campaigns/new`) | `POST /campaigns/preview`, `POST /campaigns` | Fully functional | Exact worker selection, maintenance windows, concurrency limits |
| Signed `ValidateOnly` & `DrainAndVerify` | `POST /campaigns` | Fully functional | Requires fresh policy catalog & `operations.kordex.local/maintenance=stateless` |
| `UpgradePackages` (Ansible EE) | `POST /campaigns` | Capability disabled / Qualification pending | Blocked with 4-part explanation when `hostUpgrades=false` or unsigned plan; M3 real-host qualification tracked separately |
| `UpgradeNodePool` (GKE) | `POST /campaigns` | Capability disabled | Blocked with 4-part explanation when `gkeNodePoolUpgrade=false` |
| `UpgradeK3s` (Native K3s SUC) | `POST /campaigns` | Capability disabled / Qualification pending | Blocked with 4-part explanation when `k3sUpgrade=false` or `nodeMaintenance=false` |
| Modify `MaintenancePolicy` CRD | N/A | Safety blocked | Hub holds zero cluster-admin credentials; policies are cluster-local only |

## 4. Execution, Governance & Audit

| Page / Control | Route / Proxy | Classification | Notes |
|---|---|---|---|
| Independent Approval (`/campaigns/[id]`) | `POST /campaigns/{id}/approve`, `/reject`, `/approvals/{aid}/revoke` | Fully functional | Creator/editor self-approval is **Safety blocked** |
| Start / Pause / Resume / Cancel | `POST /campaigns/{id}/start`, `/pause`, `/resume`, `/cancel` | Fully functional | Unavailable controls now render explicit 4-part status note (role or terminal phase) |
| Recovery & Failures (`/recovery`) | `GET /operations?phase=RecoveryRequired|Blocked|Failed` | Fully functional (read-only) | Shows blocker explanations, host/provider checkpoints, and receipts |
| Audit History & Signed Export (`/audit`) | `GET /audit`, `GET /audit/export` | Fully functional | Verifies signed high-water audit bundle before browser download |

## 5. Security Lifecycle (`/settings/admin`)

| Page / Control | Route / Proxy | Classification | Notes |
|---|---|---|---|
| Issue single-use enrollment token | `POST /clusters/{id}/enrollment-tokens` | Fully functional | Blocked for active/retired/abandoned registrations with actionable next step |
| Revoke agent identity | `POST /clusters/{id}/revoke` | Fully functional | Requires exact cluster-name confirmation; audited |
| Cancel unused enrollment tokens | `POST /clusters/{id}/enrollment-tokens/cancel` | Fully functional | Operator or administrator; preserves active agent identity |
| Abandon never-enrolled registration | `POST /clusters/{id}/abandon` | Fully functional | Administrator; disabled for enrolled clusters with redirect to Retirement |
| Initiate two-person retirement | `POST /clusters/{id}/registration-retirements` | Fully functional | Administrator initiates after revocation; requires independent approver |
| Initiate recovery receipt key rotation | `POST /clusters/{id}/registration-recovery-operator-key-rotations` | Fully functional | PKIX PEM public key + Proof of Possession only; private keys never enter dashboard |
| Approve/reject retirement or key rotation | `POST .../registration-retirements/{rid}/approve`, `POST .../registration-recovery-operator-key-rotations/{rid}/approve` | API contract ready *(proxy allowlisted)* | Independent approver role enforced; dedicated approver queue UI is follow-up work |
