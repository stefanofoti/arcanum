# Arcanum

The connections service of `../docs/arcanum-design.md`. Go (decision 34). It grew from the Phase 0 spike (WP 0.5 and 0.6) and implements API version 1: WP 2.1–2.11 are done (`../prototype/FINDINGS.md`). Its contract is `../api/openapi.yaml`.

One Arcanum per instance: it trusts one issuer, the realm of its instance; the caller API is plain HTTP on the instance's internal network; no table, key or associated data carries a realm. The prototype in `../prototype` runs it as two services, one per instance, from one configuration template and one values file each (`../prototype/README.md`, "One Arcanum per instance").

## Layout

| Path | Contents |
| --- | --- |
| `cmd/arcanum` | The service. `-config <file>`; `-check-config` validates the file and every key and secret file it names, then exits (section 4.5). The file is a template: `${NAME}` comes from the environment, which the instance's values file sets (R27). `-version` prints the release, set at build time with the Docker build argument `VERSION` (also the image label `org.opencontainers.image.version`; `../ops/upgrade.sh`) |
| `cmd/provider-mock` | Google-compatible provider mock for the prototype and the tests |
| `cmd/provider-probe` | V9 and V14 checks against a provider's token endpoint, the mock or Google (`../prototype/scripts/t-provider.sh`) |
| `internal/config` | Strict YAML loading and the start-up validation of section 4.5. `Load` first replaces each `${NAME}` with the environment variable `NAME` (an unset one is an error), so one file serves several hosts; secrets are never passed this way, only as `*_file` paths |
| `internal/admin` | Admin socket and the client of `arcanum admin` (section 4.8) |
| `internal/crypto` | Envelope encryption of section 4.7: versioned master keys (one set per instance), per-row data keys wrapped by the active master key, associated data naming the column and the row |
| `internal/secret` | `RefreshToken` and `AccessToken`, which print, log and marshal as `[redacted]` |
| `internal/keycloak` | Admin-API client of the user-state sync: disabled users with paging, one user (section 4.3a) |
| `internal/auth` | Service token and user JWT against the one trusted issuer (R25), JWKS cache |
| `internal/store` | All SQL, embedded migrations; a database belongs to one instance |
| `internal/provider` | Adapter interface and the Google adapter, with the error mapping of section 6.7 |
| `internal/providermock` | The mock: OpenID Connect discovery and JWKS, RS256 ID tokens with nonce, userinfo; sign-in, account chooser and consent pages with a browser session; code exchange with PKCE, refresh, revoke; client-secret rotation; control endpoints for tests |
| `internal/service` | The flows: authorize, callback, complete, tokens with lease and single-flight; events; revocation; Keycloak user-state sync; keep-alive; master-key re-wrap; admin commands; retention purge |
| `internal/ratelimit` | Token buckets and the concurrency limit of OP4 |
| `internal/metrics` | The Prometheus page on `server.metrics_listen` (design section 9.10) |
| `internal/api` | HTTP: public listener (callback, health) and caller listener (internal network, R24) |
| `test/acceptance` | T7–T18, the contract tests of each WP and the example of section 6.9, against real Postgres, the provider mock and a fake Keycloak admin API; they also record the exchanges that `../api/check.py` validates against the OpenAPI file |

## Endpoints

| Endpoint | Listener | Status |
| --- | --- | --- |
| `POST /v1/connections/authorize` | callers | Done, with delegations (R3), exact return URL (R9), `prompt=consent` (R7) |
| `GET /v1/oauth/callback` | public | Done: never creates the connection (R1) |
| `POST /v1/connections/complete` | callers | Done: bound to the initiating user, single use, idempotent repeat |
| `POST /v1/tokens` | callers | Done: delegations, cache, lease and single-flight refresh (R5), `needs_reauth` (R11), state reuse (R12) |
| `GET /v1/connections/{id}` | callers | Done, with visibility (R8); needed by T13 |
| `GET /healthz`, `GET /readyz` | both | Done |
| `DELETE /v1/connections/{id}` | callers | Done: owner JWT, or `may_revoke`; revokes at the provider |
| `GET /v1/events` | callers | Done: visibility, cursor, 5-second settle rule, `410 cursor_expired`, 7-day retention |
| `GET /v1/connections`, `PUT` and `DELETE /v1/connections/{id}/delegations/{caller}`, `GET /v1/integrations` | callers | Done (WP 2.7): listing with filters and paging, visibility (R8), owner-only delegations |

Background work (`Service.Run`): the Keycloak checks of section 4.3a every `keycloak_sync.disabled_interval` (default 1 minute) with the full check every `full_interval` (default 1 hour), and an hourly purge of events (7 days), expired `oauth_states` (R15) and audit rows (`audit_retention_days`).

Admin socket (`/run/arcanum/admin.sock`, mode 0600, `server.admin_socket`) and the `arcanum admin` commands of design section 4.8 (WP 2.1, 2.10b).

Keep-alive (WP 2.9): `Service.KeepAliveRound`, run by `Service.Run` each minute, refreshes active connections not refreshed for 24 hours. Master-key re-wrap (WP 2.3): `Service.RewrapKeys`, same loop.

Rate limits and metrics (WP 2.10, OP4): `internal/ratelimit`, `internal/service/limits.go`, `internal/metrics`; the metrics page is on `server.metrics_listen`. Alert rules: `../ops/arcanum.alerts.rules.yml`.

API contract (WP 2.11): `../api/openapi.yaml`, checked in CI against every call of the acceptance tests (`../api/README.md`).

Admin commands (WP 2.10b): `internal/admin` (handler, client, `arcanum admin` command line), `internal/service/admin.go` (what they do), migration `0003` (`release_pauses`). Container-level checks: `../prototype/scripts/t-admin.sh`.

`keycloak_sync` holds one row, created by migration `0002`; the sync times are written with an upsert, so a missing row is recreated.

## Test

```sh
docker run -d --name arcanum-testdb -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:17-alpine
export ARCANUM_TEST_DATABASE_URL='postgres://postgres:test@127.0.0.1:55432/postgres?sslmode=disable'
go vet ./... && go test -race ./...
go run honnef.co/go/tools/cmd/staticcheck@latest ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

The load test of WP 2.18 is built only with `-tags load` (`test/acceptance/load_test.go`; `../ci/run.sh load` runs it with a throwaway Postgres): about 2 minutes at the production limits, its parameters in `LOAD_*` variables.

Without `ARCANUM_TEST_DATABASE_URL` the acceptance tests are skipped. Each test runs in its own schema, with `transaction_timeout = 2s` as in production.

To run Arcanum in the prototype stack, see `../prototype/README.md`. `../prototype/scripts/e2e-arcanum.sh` runs the flow end to end on both Arcanum services with real Keycloak tokens, and `../prototype/scripts/t-perimeter.sh` checks T13 across the two instances and T19.

Without Go on the machine, the same commands run in the `golang:1.26` image (it has the C toolchain that `-race` needs), with `--network host` so the tests reach the database:

```sh
docker run --rm --network host -v "$PWD":/src -w /src -e ARCANUM_TEST_DATABASE_URL golang:1.26 \
  sh -c 'go vet ./... && go test -race ./...'
```

## Choices made in the code

The choices the spike made where the design was silent are now part of the design (R30, R31, sections 4–6).
