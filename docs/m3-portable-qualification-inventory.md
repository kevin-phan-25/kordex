# Kordex M3 Provider-Neutral Host Qualification Inventory

## Design Principle

Infrastructure provisioning is strictly separated from host qualification execution.

- `schemas/m3-host-inventory-v1.json` and `scripts/m3_host_inventory.py` describe existing hosts without requiring GCP, AWS, Azure, cloud instance metadata (`169.254.169.254` / `metadata.google.internal`), cloud IAM, cloud DNS, or cloud object storage.
- Supported environments: `bare-metal`, `on-premises-vm`, `proxmox`, `vmware`, `gcp`, `aws`, `azure`, and `air-gapped`.
- GCP Terraform (`infra/terraform/gcp-self-managed-lab/`) is an isolated disposable-lab provider adapter, never a core runtime dependency.

## Usage

Validate an existing-host or disposable-lab inventory (zero cloud CLIs or network access required):

```bash
python3 scripts/m3_host_inventory.py validate \
  --inventory tests/fixtures/inventory/bare-metal-debian138.json \
  --require-disposable

python3 scripts/m3_host_inventory.py render-ansible \
  --inventory tests/fixtures/inventory/proxmox-airgapped-rhel98.json
```

## Enforced Safety Invariants

1. **Authentic OS enforcement:** Debian hosts must be genuine Debian `13.8` (`debian-free`); Ubuntu and Debian `13.7` fail closed. RHEL hosts must be genuine Red Hat Enterprise Linux `9.8` or later; AlmaLinux, Rocky Linux, CentOS, Oracle Linux, and RHEL `< 9.8` fail closed.
2. **Three-node maintenance safety:** Every inventory requires at least one `control-plane` host (`maintenanceRole="control-plane-pinned"`), at least one `maintenance-target` worker, and at least one `maintenance-peer` worker with unique `hostId`, `hostname`, `managementAddress`, and `machineId`.
3. **Air-gap and private-network enforcement:** `connectivity.requiresPublicInternet` must be `false`; air-gapped inventories reject public registry/mirror/cloud domains and reject `hasPublicIp=true` or public management IPs. Cloud metadata endpoints are unconditionally rejected.
4. **Core-vs-provider architectural boundary:** Verified deterministically by `tests/infrastructure/test_m3_portable_boundary.py`.
