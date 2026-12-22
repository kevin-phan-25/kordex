# Community backup and restore

This guide covers PostgreSQL data protection for a self-hosted KORDEX Hub.
It is not a disaster-recovery service or an RPO/RTO guarantee. The Hub database
is only one part of a recoverable installation.

## Before relying on a backup

- Set and test a customer-owned backup schedule, encryption, off-site retention,
  access control, and restore ownership.
- Back up the customer-managed OIDC configuration, TLS certificates and CA
  trust, Hub and audit verification keys, secret-manager references, chart
  values without secret values, and any persistent volumes separately.
- Keep private signing keys in the approved secret-management system. Do not
  put them in the database archive or this repository.
- Keep a separate, mode-0600 PostgreSQL service file. Put passwords in the
  platform's secret mechanism or a protected `.pgpass` file, not in shell
  history or the service file.

## PostgreSQL logical backup

The release bundle's `tools/backup-postgres.sh` creates a mode-restricted custom
archive, checks that it is readable, and writes a SHA-256 sidecar and completion
manifest without replacing an earlier backup. Run it only from a trusted
KORDEX source checkout or an approved packaged copy after reviewing the exact
source:

```sh
export PGSERVICEFILE=/secure/path/kordex-pg-service.conf
export PGSERVICE=kordex_hub
export KORDEX_BACKUP_DIR=/secure/backups/kordex
bash tools/backup-postgres.sh
```

The service file must be owned and readable only by the backup operator and
must use TLS verification appropriate to the database service. The resulting
archive and its `.sha256` and `.manifest` files are sensitive operational data;
encrypt and copy them to the site's approved off-host retention location.

## Restore drill

Restore only to a newly provisioned, isolated, empty PostgreSQL target. The
restore helper verifies the archive checksum, verifies source and target are
different known server endpoints, refuses a target containing user relations,
restores transactionally, and checks the complete migration history and
checksums against its source checkout.

```sh
export PGSERVICEFILE=/secure/path/kordex-pg-service.conf
export KORDEX_SOURCE_SERVICE=kordex_hub
export KORDEX_RESTORE_SERVICE=kordex_restore
bash tools/restore-drill.sh /secure/backups/kordex/<archive>.dump
```

The service file must define both the source and restore services. Verify the
reported migration, organization, and audit row counts and confirm application
login and inventory with the exact source version before accepting the drill.
Never point the restore service at the source endpoint or a production database
that contains data.

## Limits

Logical backup is not continuous archiving or point-in-time recovery. Script
tests and an isolated local restore do not establish customer RPO/RTO,
PostgreSQL HA, key-custody recovery, identity-provider recovery, or full Hub
disaster recovery. No general Community Preview upgrade/rollback procedure is
qualified; see [Upgrade status](community-upgrades.md). Configure and test
PostgreSQL PITR separately if the deployment requires a defined recovery point.

The release bundle includes both scripts and the matching Community migration
files under `control-plane/migrations/`; verify their package hashes using the
bundle's `SHA256SUMS` before use. This packages the recovery utility, but does
not qualify restoring an arbitrary customer backup or establish production
RPO/RTO.
