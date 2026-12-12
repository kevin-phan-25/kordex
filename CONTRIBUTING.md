# Contributing to Kordex

Thanks for helping improve Kordex. Community changes belong on the reusable
`develop` branch and are integrated into `main` through reviewed pull requests.
Do not include private Enterprise code, credentials, customer data, signing
keys, or generated acceptance evidence.

## Before opening a pull request

1. Search existing issues and pull requests for the same problem.
2. For a bug, include the Kordex revision, installation method, Kubernetes and
   Linux versions, relevant sanitized logs, and steps to reproduce.
3. For a feature, explain the operator problem and how the change preserves
   authorization, signed approval, local fail-closed safety, and recovery.
4. Keep changes focused. Do not claim support for an environment or operation
   without running its documented acceptance procedure.

## Local development

Use Go 1.26.12, Node.js as pinned by `dashboard/package.json`, GNU Make, Python
3, and Podman or Docker with Compose. Follow the development setup in
[`README.md`](README.md). Run the focused tests for changed components; at an
integration boundary, run the applicable checks from CI (`make test`, `make
contract`, dashboard tests, Helm and Kustomize validation). Database-backed
tests require a disposable PostgreSQL database.

Never point tests at a persistent Community or Enterprise deployment. Do not
weaken authentication, authorization, signature verification, TLS, disruption
budgets, or recovery checks to make a test pass.

## Pull requests

- Describe the user-visible change and the reason for it.
- List exact verification commands and their results.
- Identify release, migration, compatibility, and operational limitations.
- Update user documentation when installation or behavior changes.
- Do not include unrelated formatting or generated files.

Maintainers may ask for a smaller change or additional evidence before merging.
