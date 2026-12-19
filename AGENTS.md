# Kordex development guidance

Read [production upgrade requirements](docs/production-upgrade-requirements.md)
when planning or implementing Kordex features. This is the user's prioritized
product direction and acceptance checklist, alongside the historical roadmap in
`docs/mvp-plan.md`.

Address these requirements incrementally. Preserve signed authorization,
independent approvals, local fail-closed safety, durable checkpoints, and verified
recovery as new actions are added. Do not treat completed roadmap phases,
interfaces, mock evidence, or drain drills as proof of production upgrade support.

For relevant changes, identify the requirement IDs addressed and record actual
verification evidence and remaining limitations. Do not mark a requirement
complete without evidence for its acceptance criteria. Do not expand a small task
into implementation of the entire checklist.

## Repository and branch workflow

Kordex uses one reusable Community development branch, `develop`, and the public
integration branch, `main`. All ordinary Community engineering belongs on
`develop`; do not create task-specific branches or additional persistent
worktrees. Integrate verified changes into `main` through the established CI
workflow and keep `develop` synchronized with `main`.

The private `commercial/enterprise` source boundary must never be merged or
pushed to the public repository. Before destructive Git operations, preserve
uncommitted work and verify its recovery artifacts. Any exception requiring
another branch needs explicit owner authorization.

### Permanent integration policy

1. Do not create a new permanent branch for every task.
2. Reuse the established Community and genuinely private Enterprise integration tracks.
3. Assign one owner to each active implementation unit and avoid editing another agent's active worktree.
4. Commit coherent, tested work as it is completed.
5. Publish audited Community-safe checkpoints regularly through protected pull requests.
6. Do not accumulate large unpublished commit backlogs.
7. Resolve shared CI problems centrally and retain required security checks.
8. Remove temporary branches only after their work is safely integrated or recoverably archived.
9. Never publish private Enterprise source, secrets, or artifacts in the public repository.
10. Never weaken branch protection, required reviews, or security gates to accelerate integration.

## Permanent product principles

KORDEX must be safe yet powerful, simple yet sophisticated, and easy to use
without making customers operate its internal complexity. Prefer KISS, secure
defaults, mature integrations, and the smallest change that completes an
existing customer workflow. Do not start speculative feature programs while
installation, enrollment, identity recovery, inventory, or supported
maintenance workflows remain broken.

The normal management model is one authoritative Hub and Dashboard per trust
domain managing multiple geographically distributed clusters. Managed clusters
must not need their own Dashboard, management API, database, scheduler, or
identity provider. Independent Hubs remain valid for distinct customers,
security boundaries, disconnected environments, disaster recovery, and
qualification. Never represent copied inventory as a transferred authority.

Keep human OIDC identity separate from Agent machine identity. Agents must
operate without an interactive user session. Preserve TLS and issuer/audience
validation, signed authorization, required independent approvals, local
Operator veto, monotonic fencing, replay protection, durable audit, and verified
recovery. A Hub or cluster transfer must retire or fence the former authority
through a supported auditable contract before the destination can execute.

Keep the core vendor-neutral and adopt into existing Kubernetes, network,
identity, database, storage, and lifecycle infrastructure without unnecessary
replacement. Observation remains safe by default; unknown or stale data must
not be presented as current healthy state. Unsupported or unqualified actions
must remain unavailable and be reported honestly.

Record evidence at the level actually demonstrated: implemented, tested,
deployed, runtime verified, qualified, and released are distinct states. Do not
claim centralized fleet acceptance, production support, security certification,
or release readiness without the corresponding actual evidence.
