# Keycloak operations (WP 1.11)

Runbook and scripts for the **one central Keycloak** (decision 22: a single node with tested backups). It is the central point of failure: if it stops, logins stop on every instance, so its backup, its restore and its upgrade are drilled here. The per-instance Arcanum scripts are in `../`; these run once, on the Keycloak host.

Everything ran against the prototype (`../../prototype/scripts/t-kc-ops.sh`, results in `../../prototype/FINDINGS.md`, "WP 1.11"). The prototype's Keycloak shares one Postgres with the Arcanum databases; production gives Keycloak its own (WP 1.1), and the instance file says where.

| File | Does | Changes anything |
| --- | --- | --- |
| `backup.sh` | One backup set: dump, state record, metadata; then `backup-check.sh` | Writes a set |
| `backup-check.sh` | The set is readable, complete, private (mode 600) and recent | No |
| `restore.sh` | **Drill** (default): the set on a scratch database and a scratch Keycloak, timed, live untouched. `--replace`: the real restore | Drill: no. `--replace`: yes |
| `status.sh` | The signals of section 9.10 for Keycloak; exit 1 on an alert | No |
| `upgrade.sh` | One release: backup, drill with the new image, switch, checks, rollback by restore | Yes |
| `alerts.rules.yml` | The same thresholds as Prometheus rules | – |
| `lib.sh`, `instances/` | Shared code; the instance files (`prototype.env`, `example-production.env`) | – |

## Instance file

A bash file, sourced; no secret. Fields: `KC_NAME` (journal name), `COMPOSE_DIR` (the Keycloak Compose project, relative to the file or absolute; the other paths are relative to it), `KEYCLOAK_SERVICE`, `POSTGRES_SERVICE`, `DB_NAME`, `DB_ROLE`, `DB_PASSWORD_FILE` (read by the scratch Keycloak through `--env-file`, never on a command line), `BACKUP_DIR`, `OPS_LOG`, `IMAGE_ENV_FILE` and `IMAGE_VAR` (the Compose image is `${IMAGE_VAR}`), `KC_START_COMMAND` (what the drill runs: `start-dev` in the prototype, `start --optimized` in production), `KC_PUBLIC_URL`, `PUBLIC_RESOLVE` and `PUBLIC_CACERT` (prototype only), `PROBE_REALM`, `PROBE_CLIENT`, `PROBE_SECRET_FILE` (a service-account client whose token the drill requests), `POST_UPGRADE_CHECK` (run in `COMPOSE_DIR` after an upgrade). Thresholds, with their defaults: `BACKUP_MAX_AGE_HOURS=26`, `DRILL_MAX_AGE_DAYS=365`, `RTO_MINUTES=120`, `CERT_MIN_DAYS=21`, `DISK_MAX_PCT=85`. Optional `BACKUP_METRIC_FILE` and `DRILL_METRIC_FILE` make the scripts write the two metrics that `alerts.rules.yml` reads.

The Keycloak Compose service must read its image from `${IMAGE_VAR}`, enable health and metrics (`KC_HEALTH_ENABLED`, `KC_METRICS_ENABLED`, `KC_EVENT_METRICS_USER_ENABLED`, all on the management port 9000, which no one publishes), and publish no port: Caddy is the only way in.

## Backup

Keycloak's state is one Postgres database. It holds the users, the credentials (password hashes, passkeys), the clients and **their secrets**, the identity-provider secrets, and the **realm signing keys**. The backup is as sensitive as the master keys of Arcanum. It follows from that:

- a set is mode 600 in a directory of mode 700, and `backup-check.sh` fails on a readable dump;
- the copy that leaves the host is encrypted before it leaves, with a key that is not on the Keycloak host (the custody tool of `../key-custody.md`, once chosen);
- the signing keys are in the dump, so a restore brings back **the same keys**: tokens already issued stay valid, no client re-reads a JWKS that changed, and no `kid` rotates because of a restore. The drill checks it.

**Schedule.** OP2 asks for RPO 5 minutes: continuous WAL archiving with 35 days of point-in-time recovery, on the Postgres host (the method is the operations lead's choice; `pgBackRest` or `wal-g` do it). That is a Postgres setting, outside these scripts. `backup.sh` is the daily logical dump on top of it: it is the unit the drill restores, it survives a corrupt base backup, and without WAL archiving it is the whole backup, with an RPO of 24 hours. Run it daily from cron or a systemd timer, as the user that owns `BACKUP_DIR`, and keep at least 7 sets.

```sh
ops/keycloak/backup.sh /srv/keycloak/keycloak-ops.env      # daily
ops/keycloak/backup-check.sh /srv/keycloak/keycloak-ops.env [<set>]
```

## Restore drill (once a year, before go-live, and before each major upgrade)

```sh
ops/keycloak/restore.sh <instance file> <set>
```

It creates a scratch database from the set, starts a scratch Keycloak (the image the live one runs, on the same Compose network, not published) on it, and checks:

1. the restored database holds what `state.txt` of the set says: every realm with its users, clients, identity providers and credentials, and the hash of the realm signing keys;
2. each realm of the restored Keycloak publishes the same signing keys (`kid`) as the live one;
3. the probe client gets a token from the restored Keycloak with its own client secret, signed with a `kid` the live one publishes: client secrets survived.

It prints the time of each phase and compares the total with the RTO of OP2 (2 hours). It removes the scratch container and database and records the drill in the journal (`status.sh` raises an alert after a year without one). The live Keycloak is not touched, so the drill can run in business hours. **The drill never runs against the real identity providers or the real mail server:** the scratch Keycloak sits on the Compose network without a published port and without the realm's outgoing configuration being exercised; do not log in on it.

What the drill does not measure in production: getting the set from off-host storage and decrypting it, and building the host if it is lost. Time them with the first drill there and add them to the RTO; they are most of it.

## Restore

When Keycloak must come back from a backup (a lost database, a bad change of the realm data):

```sh
ops/keycloak/restore.sh <instance file> <set> --replace --actor <name> --reason <ticket> --confirm <KC_NAME>
```

It checks the set, stops Keycloak, keeps the live database aside as `<db>_pre_restore_<time>` (drop it once the restore is checked), restores the set, starts Keycloak, runs the checks above, and times it. Then, **before anyone works**, the part that is not a script (OP2): Keycloak is back at the state of the backup.

1. **Users disabled since the backup are enabled again.** The script lists the offboardings of this host's journal since the backup time; disable those users again with `../offboard.sh` (section 5.6). Offboardings done from another host or in the console are not in the journal: ask the people who offboard. Users created since the backup are gone; users deleted since are back.
2. **On every instance**, keep token release stopped until the Arcanum sync has run on the restored Keycloak, then check and resume: `arcanum admin release pause` (until WP 2.10b: keep the callers stopped, as `../restore.sh` does). The sync suspends connections of users that are disabled in the restored Keycloak and revokes those of users that no longer exist. Each backend runs its orphan check (OP7) to re-apply the removals of the lost window.
3. Sessions of the lost window are gone; users sign in again. `../offboard.sh --flush-sessions` on each instance empties the oauth2-proxy session store, if sessions that Keycloak no longer knows must end at once.
4. If the host itself is lost: provision it, restore the Compose project and secrets from custody and the repository, then this script.

## Monitoring and alerts

`status.sh <instance file>` is the check an operator runs; `alerts.rules.yml` is what runs all the time in production. Thresholds are the same. The signals (section 9.10 "Keycloak login failures and latency", plus the ones an outage of a central node needs):

| Signal | From | Alert |
| --- | --- | --- |
| Health, ready and live | management port 9000 `/health/ready`, `/health/live`; blackbox probe of the issuer | not UP for 2 minutes: **page** |
| Restart | container restart count, `process_uptime_seconds` | restarted in the last 5 minutes |
| HTTP 5xx | `http_server_requests_seconds_count{status=~"5.."}` | any for 5 minutes: **page** |
| Token endpoint latency | `http_server_requests_seconds_sum / _count` for the token URI | mean above 1 second for 10 minutes. First symptom of an identity outage |
| Login failures | `keycloak_user_events_total{event="login",error!=""}` | above 5 times the weekly average and 0.2 per second |
| Database pool | `agroal_available_count` | 0 for 2 minutes: **page** |
| Heap | `jvm_memory_used_bytes` against the old generation's maximum | above 90 % for 10 minutes |
| Database connections | `pg_stat_activity` | above 80 % of `max_connections` (`status.sh`; postgres_exporter in production) |
| Public surface | `status.sh` | the admin console, the master realm, `/metrics` and `/health` must not answer on the public host (WP 1.1); a published port of the container |
| TLS certificate | blackbox probe | under 21 days |
| Backup age | `keycloak_backup_last_success_timestamp_seconds` | over 26 hours: **page** |
| Backup file system | `df` | above 85 % |
| Restore drill age | `keycloak_restore_drill_last_success_timestamp_seconds` | over a year |
| WAL archiving | `pg_stat_archiver` | last archive over 5 minutes ago, or failures: **page** (the RPO of 5 minutes) |

Counters since the Keycloak start are what `status.sh` shows; rates and baselines need a time series store. Keycloak's own event log (`event_entity`) stays off: the counters carry the signal without storing user names and addresses in the database that is backed up. Who is paged, and the run of each alert, belong to the operations lead's rota (design section 8.2).

## Upgrade

Keycloak migrates its database when the new release starts for the first time, and **there is no downgrade of the schema**. So the rollback is a restore, not an image swap.

Before: read the migration guide of every release between the running one and the target; upgrade **one minor release at a time**; run the whole procedure on the staging Keycloak first (section 9.9); do it outside the hours of use, and tell the instances' owners.

```sh
ops/keycloak/upgrade.sh <instance file> <registry>/keycloak:<release> --actor <name> --reason <ticket>
```

The script refuses `latest`, records the state, takes a backup set and checks it, **starts the new image on a copy of the data** (the drill with `--image`: a failing migration shows here, while the live Keycloak still serves), then switches (`IMAGE_VAR`, recreate, wait for ready), and checks that realms, users, clients, credentials and the signing-key hash are unchanged, that every realm publishes the same keys, and that `POST_UPGRADE_CHECK` passes. If the switch or a check fails, it restores the backup under the old image and says so; the journal has the entry.

`POST_UPGRADE_CHECK` is at least **`scripts/t-refresh-nonce.sh`**: since Keycloak 25 the ID token of a refresh carries no nonce, and the "Nonce backwards compatible" mapper on the browser clients puts it back for oauth2-proxy. A release that drops the mapper breaks every browser session at its first refresh (`../../prototype/FINDINGS.md`, "Session refresh"). In production the check is the same test against the staging realm, and the first login and refresh through a real application. The theme and the realm's authenticator flows (decisions 45 and 46) are the other things a release can change: look at the login page and run `t-login.sh`.

Keep the set of the upgrade for a week. After it, update the Keycloak version in `../../docs/` where it is stated, and the release the realm files were tested on.

## Procedures that are not scripts

- **Admin console access** is LAN-only on its own port (WP 1.1, `../../prototype/caddy/Caddyfile`); administrators have MFA. `status.sh` fails if it answers on the public host.
- **Rotating a client secret** (OP3, V10) is its own drill before M2.
- **Disk full on the database host** stops Keycloak. The `DISK_MAX_PCT` alert is on the backup file system; add the same alert on the Postgres data volume.
