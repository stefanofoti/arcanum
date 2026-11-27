# Arcanum operations, per instance

Scripts and runbooks for one Arcanum per instance: one Arcanum runs in each instance (R23–R27), so onboarding, backup, upgrade, decommissioning and monitoring are the same steps on every instance host. Each script works on **one** instance and runs on that instance's host. No script acts on several instances (OP12: no fleet view, no fleet-wide command).

Every script runs against the prototype (`../prototype/scripts/t-ops.sh`, `../prototype/FINDINGS.md`, "Operations per instance"). They are the starting point of the onboarding script of WP 2.16 and the runbooks of WP 2.17. They use the admin socket (WP 2.10b) where Arcanum acts; the metrics (WP 2.10) feed Prometheus. Not yet production tools: production needs the custody tool (`key-custody.md`) and the backup method of OP2. The open decisions are in `../docs/next-steps.md`, section 4.

| Script | Section | Does | Changes anything |
| --- | --- | --- | --- |
| `onboard.sh` | E1 | Database and role, values file, secrets, master key and its custody copy, `-check-config`, Arcanum started, callback route | Yes |
| `backup.sh` | E2 | Prototype stand-in for the instance's Postgres backup: roles plus one dump per database | Writes a backup set |
| `backup-check.sh` | E2 | The backup holds the Arcanum database and no master key; custody holds every key version the rows use | No |
| `restore.sh` | E2 | Restore drill and restore: database from the backup, keys from custody, callers held stopped until checked | Yes |
| `upgrade.sh` | E3 | One instance to one release tag; check, start, roll back if not ready | Yes |
| `decommission.sh` | E4 | Revoke every connection, then destroy database, backups, secrets and keys | Yes, dry run by default |
| `offboard.sh` | E7 | Disable one person in the instance's realm and end their Keycloak sessions; `--enable` undoes it, `--flush-sessions` empties the proxy session store | Yes |
| `status.sh` | E6 | The signals of design section 9.10 on this instance | No |
| `rotate-key.sh` | E8 | Master-key rotation in three steps: `prepare` (new version, custody), `activate` (values file, restart), `retire` (old version off the host, custody entry marked retired) | Yes |
| `keycloak/` | WP 1.11 | The central Keycloak, which is not per instance: backup, restore drill, status, upgrade, alert rules; runbook in `keycloak/README.md` | See there |

Documents: `key-custody.md` (E5), `providers.md` (D1–D3, the console steps).

## Instance file

Every script takes an instance file as its first argument. It is a bash file, sourced by the scripts, that says where the instance's pieces are on its host. It holds no secret. Examples: `instances/example-production.env` (to copy for a real host), `instances/prototype-customer-acme.env` and `instances/prototype-shared-instance.env` (the prototype).

| Field | Meaning |
| --- | --- |
| `INSTANCE` | Name of the instance, the same as its realm |
| `COMPOSE_DIR` | The instance's Compose project, relative to the instance file or absolute. The other paths are relative to it |
| `ARCANUM_SERVICE`, `POSTGRES_SERVICE` | Service names in that project |
| `EDGE` | `caddy` (default) or `nginx`: the instance's TLS and routing service |
| `DB_NAME`, `DB_ROLE` | Arcanum's database and role on the instance's Postgres |
| `TEMPLATE` | The configuration template (design section 4.5), identical on every instance |
| `VALUES_FILE` | The instance's values file, passed to the service with `env_file` |
| `SECRETS_DIR` | Directory of the secret files; every secret file the service mounts must be under it |
| `CADDY_SERVICE`, `CADDY_ROUTE_DIR`, `CADDY_ROUTE_SNIPPET` | `EDGE=caddy`: the Caddy service, the directory imported by the Caddyfile, and the snippet that routes only `GET /v1/oauth/callback` |
| `NGINX_SERVICE`, `NGINX_ROUTE_DIR`, `NGINX_TLS_INCLUDE` | `EDGE=nginx`: the nginx service, the directory its `http` context includes, and the TLS file the route includes (path inside the container). The route is rendered from `proxy/templates/arcanum-callback.nginx.conf.tmpl`; `nginx -t` runs before each reload |
| `IMAGE_ENV_FILE`, `IMAGE_VAR` | The env file of the Compose project and the variable naming Arcanum's image, e.g. `ARCANUM_IMAGE=<registry>/arcanum:<release>` |
| `BACKUP_DIR` | Where the instance's backup sets are |
| `CUSTODY_DIR` | Prototype custody backend (`key-custody.md`) |
| `OPS_LOG` | Journal of operator actions on this host (who, what, why). What goes through the admin socket is also in Arcanum's audit log; host steps (database, secrets, keys, images) are only here |
| `CALLER_SERVICES` | Services that call this Arcanum; held stopped after a restore |
| `VALUE_<NAME>` | Value of `${NAME}` in the template: host names, issuer, OAuth client ids. `ARCANUM_DB_NAME` and `ARCANUM_DB_ROLE` default to `DB_NAME` and `DB_ROLE` |
| `SECRET_<name>` | Hand-over file of `/run/secrets/<name>`, for the secrets the operator brings: OAuth client secrets, the realm's `arcanum-sync` secret |
| `PUBLIC_RESOLVE`, `PUBLIC_CACERT`, `PUBLIC_PORT` | Prototype only: where public host names resolve, the development CA, and the edge's port when it is not 443 |

The scripts read the rest from the template and the Compose file, so they follow both when they change: the names to fill are the `${NAME}` of the template, the secrets are its `/run/secrets/<name>`, the master-key versions are `MASTER_KEY_VERSIONS` in the instance's values file (secret `arcanum_master_v<n>` each), and the host file of each secret is the one Compose mounts into the Arcanum service (`docker compose config`).

## Conventions on the instance host

What the scripts expect of the instance's Compose project (the prototype follows them; `../prototype/compose.yaml`):

- the Arcanum service mounts each secret under the name the template uses (`target:`), from a file under `SECRETS_DIR`. Files of different instances never share a name on one host;
- its `env_file` is the values file, declared with `required: false`, so that the project loads before onboarding and after decommissioning;
- its image is `${IMAGE_VAR}`, and it publishes no port (R24);
- with Caddy, the Caddyfile defines the callback snippet and imports `CADDY_ROUTE_DIR/*.caddy`; with nginx, the `http` context includes `NGINX_ROUTE_DIR/*.conf` and has a `default_server` answering `404` (`proxy/README.md`);
- operators reach the host over SSH with personal accounts (design section 4.8); the scripts need Docker, `jq`, `openssl`, `curl` and `shred`.

## E1. Onboarding an instance

Before: the realm exists (WP 1.2, from the realm template, with its `arcanum-sync` client); the instance's OAuth clients exist at each provider and their secrets are in files on the host (`providers.md`); the callback host resolves to the instance host (D1); the instance's Postgres and edge (Caddy or nginx) run.

```sh
ops/onboard.sh /srv/acme/arcanum-ops.env \
  --value GOOGLE_APP1_CLIENT_ID=<client id from the console> \
  --secret google_app1=<file with the client secret> \
  --secret kc_arcanum_sync=<file with the realm's arcanum-sync secret>
```

Values and secrets may also be in the instance file (`VALUE_*`, `SECRET_*`); the flags win. The script refuses to run if anything of the instance already exists (database, role, values file, secret files, custody entries, route, container), checks each step, and on failure removes what it created. It never prints a key: it prints a fingerprint (first 16 hex digits of the SHA-256 of the key file) to compare with the custody entry. The manual steps left are the console steps of `providers.md`; the realm is made with `realm/create.sh` (`realm/README.md`).

## E2. Backup and restore

**Backup.** The Arcanum database is backed up with the instance's Postgres; Arcanum adds no backup of its own (R27). The method is OP2's choice. `backup-check.sh` checks a set: the Arcanum database is there with every table, the role is in the roles dump, no master key and no Google refresh token appear in it, and custody holds every key version the rows use. With a physical backup (base backup and WAL) every database of the cluster is in it by construction; the restore drill is then the check. `backup.sh` makes a set of the expected layout on the prototype, which has no backup of its own.

**Restore**, and the restore drill of WP 2.17 (once a year, and before go-live on one instance):

```sh
ops/restore.sh <instance file> <backup set> --actor <name> --reason <ticket> --confirm <instance> [--replace-existing]
```

It checks the set, stops the callers and Arcanum, takes the keys from custody (a key still on the host must match custody), recreates the database from the dump, starts Arcanum, and checks that every row's key version is loaded and that the connection count matches the dump. Then the release pause:

- `restore.sh` runs `arcanum admin release pause` for the whole instance (OP2, section 4.8): no token is released until an operator resumes. The instance's callers (`CALLER_SERVICES`) also stay stopped, so that each backend can move its event cursor back before it runs;
- the operator checks what changed since the backup point: connections revoked after it are revoked again (`arcanum admin connections revoke`); users disabled since are suspended by `arcanum admin sync run`, or by the sync within a minute; each backend moves its event cursor back before the backup;
- then the callers are started again (`docker compose start ...`) and the operator runs `arcanum admin release resume --actor <name> --reason <ticket>`.

A drill on a copy must never run an Arcanum against the real providers or the real Keycloak: it would refresh tokens and suspend users from stale data. On the prototype the drill runs on `customer-acme` itself, on the mock.

## E3. Upgrade

One image tag per release, the same tag on every instance. The tag is the release: `arcanum -version` and the image label `org.opencontainers.image.version` print it (the Dockerfile sets both from the build argument `VERSION`). Procedure:

1. take a backup of the instance (a release may migrate the database; there is no schema downgrade);
2. `ops/upgrade.sh <instance file> <registry>/arcanum:<release> --actor <name> --reason <ticket>` on the **shared instance**: it refuses `latest` and an image whose release is not its tag, runs `-check-config` with the new image on the instance's configuration, sets `IMAGE_VAR`, recreates Arcanum and waits for it to be ready on the new release; if it is not, it puts the previous image back;
3. after a day without trouble on the shared instance, the same command on each dedicated instance, one at a time;
4. `ops/status.sh` on each instance shows the release it runs. An instance left behind shows an older release.

## E4. Decommissioning an instance

```sh
ops/decommission.sh <instance file>
# dry run: lists connections, database, backups, secrets and custody entries, prints the --confirm value
ops/decommission.sh <instance file> --actor <name> --reason <ticket> --confirm <instance>/<connections>
```

Order: remove the callback route (no consent can complete any more); revoke every connection at the provider; remove the container; drop database and role; destroy the backups of the database; destroy secret files and values file; destroy the custody entries last. If any connection is left after the revocation round, the script stops and destroys nothing; once the cause is fixed, run it again.

Each connection is revoked with `arcanum admin connections revoke` on the instance's admin socket, whatever its OAuth client: no caller credential is needed, and each revocation is in Arcanum's audit log as `admin:<actor>` with the reason. Arcanum must be running for this step; the script refuses otherwise.

If the provider was unreachable for a revocation, Arcanum still deletes the connection and records the outcome in its audit log; the script reports the count. Deleting the instance's OAuth clients at the provider, the console step that follows, ends those grants in any case.

Console steps left (printed by the script): delete the instance's OAuth clients at each provider; delete or disable the realm; remove the DNS record of the callback host (`providers.md`). Off-host copies of the backups are destroyed by their retention or by hand (`key-custody.md`).

## E6. Monitoring

`ops/status.sh <instance file>` prints the signals of design section 9.10 for this instance and exits with 1 when an alert is raised: Arcanum not healthy, a published port, the callback not reaching Arcanum, no completed Keycloak check for more than 5 minutes, a key version missing from custody. It is the operator's check on the host; continuous monitoring is Prometheus reading `GET /metrics` (WP 2.10, design section 9.10) with the rules of `arcanum.alerts.rules.yml`. `status.sh` reads the signals from the container and with read-only queries on the Arcanum database as the Postgres superuser, which has no access to the keys:

| Signal (section 9.10) | Read from |
| --- | --- |
| Arcanum version and health | `arcanum -version`, image, container health, restarts |
| Token releases per caller and per minute | `audit_log`, action `token.release` |
| Refresh failures by provider code | `connections.last_error`, last 24 hours |
| Connections in `needs_reauth`, and their age | `connections` |
| Connections in `suspended`, time since the last Keycloak check | `connections`, `keycloak_sync` (alert after 5 minutes) |
| Rows per master-key version | `connections.master_key_version`, and the custody entries |
| Completions failed with `owner_mismatch` | `audit_log` |
| Refresh lease waits and expiries; age of each caller's cursor | Not recorded yet |
| Active release pauses | Table `release_pauses`; `status.sh` and the metric `arcanum_release_paused` |
| Keycloak login failures and latency | Central Keycloak, not per instance |

Each instance is read on its own host; an alert is handled on that instance (OP12).

## E8. Master-key rotation and key compromise

**Routine rotation** (design section 4.7): yearly, and when someone who could read the key leaves. Arcanum keeps working throughout; no user reconnects.

```sh
ops/rotate-key.sh <instance file> prepare  --actor <name> --reason <ticket>
# add the two printed lines to the instance's Compose file: the secret and its mount in the Arcanum service
ops/rotate-key.sh <instance file> activate --actor <name> --reason <ticket>
# wait until `arcanum admin keys status` shows no row on the old version (re-wrap rounds of a minute)
# remove the two lines of the old version from the Compose file
ops/rotate-key.sh <instance file> retire   --actor <name> --reason <ticket>
```

- `prepare` generates version *n+1* next to the active one's secret file and hands a copy to custody (fingerprints compared). Nothing Arcanum reads changes, so the new mount can be added at leisure.
- `activate` refuses until the Compose file mounts *n+1* with the key custody holds. It sets `ACTIVE_MASTER_KEY` and adds the version to `MASTER_KEY_VERSIONS` in the values file, runs `-check-config`, recreates Arcanum, and puts the values file back if Arcanum is not ready. New data keys are wrapped with *n+1*; the re-wrap job moves the old rows (only the 32-byte data keys change).
- `retire` refuses while any row is on an older version and while the Compose file still mounts one. It drops the old versions from the values file, recreates Arcanum, destroys their host copies and marks their custody entries `retired`.
- The custody entry of a retired version stays until the oldest backup that uses it has expired (`key-custody.md`). `backup-check.sh` fails on a backup whose versions custody lacks.

**Restoring a backup older than a retirement.** Its rows are wrapped with the retired version, which the instance no longer loads, and `restore.sh` stops at the version check. Add the retired version back (its Compose mount and `MASTER_KEY_VERSIONS`; `restore.sh` takes the key from custody), restore, let the re-wrap job move the rows to the active version, then run `retire` again.

**Key compromise** (a database copy and the master key of one instance may have leaked together; section 4.7). Other instances have their own keys and client secrets: they need no action.

1. `arcanum admin release pause --actor <name> --reason <ticket>` on the affected instance: no token is released from here on.
2. Rotate that instance's OAuth client secrets, one client at a time (decision 50): add a second secret in the provider console; replace the host file the Compose file mounts for that client (`SECRET_<name>` of the instance file); recreate Arcanum (`docker compose up -d --no-deps --force-recreate <service>`) and check that it is ready (`ops/status.sh`); disable the old secret in the console, then delete it. While the release is paused no token proves the new secret: a rejected secret shows after step 4 as `502 provider_error` and in the metric of rejected provider clients, which has an alert. Refresh tokens keep working with the new secret (V14 on Google), and a stolen refresh token is useless without it.
3. Rotate the master key: `prepare`, `activate`, wait for the re-wrap, `retire`, as above. This protects data written from now on; the leaked copy stays readable with the old key, which is why step 2 comes first.
4. `arcanum admin release resume --actor <name> --reason <ticket>`.
5. Record what leaked, when, and the fingerprints of the old and new versions (`journal`, the ticket). The custody entry of the compromised version is destroyed when no backup needs it, and earlier if the backups that use it are destroyed too.

On Microsoft (WP 4.1) step 2 holds only if V14 holds there; otherwise step 2 is revoking every connection at that provider (`arcanum admin connections revoke`) and asking the users to reconnect.

## On the prototype

The prototype's two Arcanum services stand for two instances on one host, sharing one Postgres and one Caddy. `../prototype/scripts/t-ops.sh` runs the whole cycle on `customer-acme`: decommission, onboard, backup, restore with the key from custody, upgrade and back, and the master-key rotation drill (v1 to v2, on a copy of `compose.yaml`, then back to v1 by decommission and onboarding). `scripts/init.sh` still sets up both instances on a fresh stack; after a decommission, bring `customer-acme` back with `onboard.sh`, not with `init.sh`. The custody of the prototype is a directory outside the repository, `~/.local/share/arcanum-proto/custody` (`ARCANUM_CUSTODY_DIR` overrides it). The master key that `init.sh` creates for `shared-instance` is not in custody, so `status.sh` raises an alert for it; the one `onboard.sh` creates for `customer-acme` is.
