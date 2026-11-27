# Custody of the master keys (E5)

Design sections 4.7 and 8.4. Status: **proposal**, 16 November 2026. The choice of the custody tool and of the people who can read it is for the operations lead and the security owner.

Each instance has its own master key (decision 42). Its only copies are the Docker secret on the instance host and one entry in separate custody. The database and its backups never hold it. Losing both copies means every user of that instance must reconnect; a copy that leaks together with a database exposes that instance only (section 4.7).

## Entries

One entry per instance and per key version. Nothing else is stored with it.

| Field | Example | Note |
| --- | --- | --- |
| Name | `arcanum/acme/master-v1` | Instance name as in the realm, then the version |
| Secret | 64 hexadecimal characters | The content of the Docker secret file, unchanged |
| Fingerprint | `45349ff26ee0fd87` | First 16 hex digits of the SHA-256 of the key file; printed by the scripts and compared on every hand-over, so a key is never shown to check it |
| Created | `2026-11-16T06:23Z`, by, host | Written by `onboard.sh` |
| State | `active`, `retired since <date>`, `destroy after <date>` | Updated at each rotation (`retired=` in the prototype's entry) |

Key versions are per instance (decision 42, chosen by the owners on 17 November 2026): `ACTIVE_MASTER_KEY` and `MASTER_KEY_VERSIONS` are in each instance's values file, not in the template. A rotation on one instance adds one entry for that instance only and costs one re-wrap there (section 4.7); the other instances are untouched.

## Who can read it

| Role | Access |
| --- | --- |
| Operations lead, and one named deputy | Read and write; each read is logged by the tool and announced in the operations channel |
| Operator running `onboard.sh` | Write only, for a new entry (the script hands the key over and compares the fingerprint) |
| Operator running a restore | Read, for the entries of that instance, during the restore ticket; through the operations lead or the deputy |
| Developers, the instance hosts' automation, the backup system | None |

Two people at least can read every entry, so that one absence does not block a restore. Nobody reads an entry outside a restore, a drill or a rotation.

## Where

Requirements: separate from the instance hosts and from the backup storage of the databases (a key stored next to the backups defeats it); access logged per entry; at least two people with access; survives the loss of any one site.

Candidates, for the owners to choose: a vault of the company password manager reserved to these entries, or an offline set of age-encrypted files on two removable media in two places. The scripts call five functions (`custody_put`, `custody_get`, `custody_has`, `custody_retire`, `custody_destroy_all` in `lib/common.sh`); replacing their body with the chosen tool's command line is the only code change. On the prototype they write to a directory outside the repository, mode 700, which stands for the custody.

## Life of an entry

| Event | What happens | Script |
| --- | --- | --- |
| Onboarding | Key generated on the host, entry created, fingerprints compared before Arcanum starts | `onboard.sh` |
| Restore and drill | Entry read into the host's secret file; a key still on the host must match the entry | `restore.sh` |
| Backup check | Every key version the rows of a backup use must have an entry | `backup-check.sh` |
| Rotation | New entry *n+1* for the instance; *n* marked retired when no row uses it (`keys status`, WP 2.10b) | `rotate-key.sh` (`prepare`, `retire`); runbook E8 in `README.md` |
| Retired version | Kept until the oldest backup that references it has expired (section 4.7), then destroyed by the custody tool | By hand, from the `retired=` date of the entry and the backup retention (OP2) |
| Decommissioning | Every entry of the instance destroyed, after its database and backups | `decommission.sh` |
| Monitoring | Alert when the instance's values file names a version that custody lacks | `status.sh` |

## Decommissioning and off-host copies

`decommission.sh` destroys the backups it can see (`BACKUP_DIR`). Copies of the instance's backups held elsewhere (off-site, provider snapshots) are destroyed by their retention or by hand; `decommission.sh` destroys the custody entries as its last step. If backup copies remain elsewhere, run it with `--keep-custody`: the entries then stay, marked `destroy after <date>`, and are destroyed when the last copy has gone.
