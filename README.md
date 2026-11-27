# Arcanum

**A self-hosted token vault for the apps you build.**
One place that holds your users' Google and Microsoft credentials, so your backends never have to.

> Your backend needs to upload a file to a user's Google Drive at 3 a.m. Where does the refresh token live, who can read it, and what happens when the user revokes access? Arcanum is the answer, once, for every application.

## Why Arcanum

Most B2B apps start by storing OAuth refresh tokens in their own database. Then a second app does the same. Then a third. Each copy is a long-lived credential, with its own encryption (or none), its own refresh logic and its own bugs.

Arcanum moves that job into one small service:

- **One vault, not N copies.** Refresh tokens exist only in Arcanum, encrypted at rest with envelope encryption (a data key per row, wrapped by a versioned master key, bound to its row so a copied ciphertext does not decrypt).
- **Backends only see short-lived access tokens** (about one hour). A leaked backend leaks an hour of access, not a standing credential.
- **Consent, handled.** Arcanum runs the OAuth consent flow (PKCE, `state`, exact return URLs, `prompt=consent`) and binds the result to the user who started it.
- **Renewal and revocation, handled.** Tokens are refreshed once even under concurrency (single-flight with a lease). When the provider says the grant is gone, the connection moves to `needs_reauth` and your app is told through an event feed.
- **Jobs without a user.** A night job gets a token through a delegation the user granted at consent time, limited to a named integration (for example `drive-file`), not a blank cheque.
- **Offboarding that cannot be forgotten.** Disable a user in Keycloak and Arcanum suspends their connections; delete them and the grants are revoked at the provider.
- **Everything is configuration.** Applications, callers, scopes and integrations are declared in YAML. Arcanum itself knows nothing about your product.
- **Audited and observable.** Every token release and denial is recorded; Prometheus metrics, alert rules and rate limits are included.

## How it works

```mermaid
flowchart LR
  U([User]) -->|sign in| P[oauth2-proxy<br/>per application]
  P -->|JWT from Keycloak| B[Your backend]
  B -->|POST /v1/tokens| A[(Arcanum<br/>token vault)]
  J[Background job] -->|service token + delegation| A
  A -->|refresh / revoke| G[Google · Microsoft]
  A -.->|access token, ~1 h| B
  A -.->|events: needs_reauth, revoked, suspended| B
  K[Keycloak] -->|issues JWTs, user state| A
```

Arcanum is half of a pair:

| Concern | Component | What it does |
| --- | --- | --- |
| **Who is the user?** | Keycloak + oauth2-proxy | Sign-in with Google, Microsoft or a passkey. The browser holds a session cookie; the backend gets a signed JWT and only verifies it. |
| **Act for the user on an external service** | **Arcanum** | Stores the connection, renews it, hands out short-lived access tokens, reports revocation. |

A typical call, from your backend:

```http
POST /v1/tokens
{ "integration": "drive-file", "owner": { "type": "user" }, "return_url": "https://app1.example.com/settings" }
```

- Connection exists: `200` with an access token and its expiry.
- No connection yet: `409 connection_required` with an `authorize_url`. Redirect the user, Arcanum runs the consent and sends them back.

The full contract is in [api/openapi.yaml](api/openapi.yaml), and CI checks it against every call the acceptance tests make.

## What is in the box

| Directory | What it holds |
| --- | --- |
| [`arcanum/`](arcanum/README.md) | The service (Go, PostgreSQL), plus a Google-compatible provider mock for tests |
| [`api/`](api/README.md) | OpenAPI 3.1 contract of API version 1 |
| [`modules/jwt/`](modules/jwt/README.md) | JWT verification middleware for backends (npm package and Rust crate), one shared 52-case contract |
| [`ops/`](ops/README.md) | Onboarding, backup and restore, key rotation, upgrade and offboarding scripts; Keycloak realm, oauth2-proxy, Caddy and nginx templates; runbooks |
| [`prototype/`](prototype/README.md) | A complete Docker Compose stack and the acceptance checks that prove the design |
| [`docs/`](docs/) | Design specification, integration guide, verification evidence |

Deployment model: one Arcanum and one Keycloak realm per instance (shared or customer-dedicated), run with Docker Compose behind Caddy or nginx. One instance never trusts another's tokens.

## Try it

The prototype runs the whole stack on one machine with a provider mock, so no Google account is needed.

Prerequisites: Docker with Compose v2, `openssl`, `curl`, `jq`, and ports `443` and `8444` free on the host (check with `ss -ltn | grep -E ':(443|8444)\b'`; no output means free). No DNS, Google account or Go toolchain is needed for the steps below.

```sh
cd prototype
./scripts/init.sh                       # once: dev CA, TLS certificate, secrets, realms, proxy config, .env
docker compose up -d --build --wait     # first run builds 4 images: a few minutes; --wait returns when all services are healthy
./scripts/check.sh                      # smoke test, ends with "WP 0.1 checks: all passed"
./scripts/e2e-arcanum.sh                # consent, token, revocation end to end, about 80 s, ends with "WP 0.5 end to end: all passed"
```

Instead of building Arcanum locally, run it from the image CI publishes to the GitHub Container Registry (`ghcr.io/stefanofoti/arcanum`, tags `main`, `sha-<short>`, and `X.Y.Z` / `latest` for releases). The other three images (stub backend, stub MCP, test helper) are still built:

```sh
docker compose -f compose.yaml -f compose.registry.yaml up -d --build --wait
ARCANUM_REGISTRY_IMAGE=ghcr.io/stefanofoti/arcanum:1.0.0 docker compose -f compose.yaml -f compose.registry.yaml up -d --wait   # a pinned release
```

If the package is private, run `docker login ghcr.io` first. The image is built and pushed by [.github/workflows/image.yml](.github/workflows/image.yml) on each push to `main` and each `vX.Y.Z` tag.

Then open <https://app1.proto.localhost/debug/headers> (trust `prototype/certs/ca.crt` or accept the warning) and sign in as `alice`, password in `prototype/secrets/test_user_password`. To stop: `docker compose down` (add `-v` to also delete the databases).

See [prototype/README.md](prototype/README.md) for host names, prerequisites and the full list of checks (T1–T23).

Run the service tests (need a throwaway PostgreSQL):

```sh
cd arcanum
docker run -d --name arcanum-testdb -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:17-alpine
export ARCANUM_TEST_DATABASE_URL='postgres://postgres:test@127.0.0.1:55432/postgres?sslmode=disable'
go vet ./... && go test -race ./...
```

## Documentation

- [docs/arcanum-design.md](docs/arcanum-design.md): requirements, architecture, flows, API contract, security model and decisions.
- [docs/integration-guide.md](docs/integration-guide.md): what an application team does to integrate (configuration, client rules, jobs, events, user removal, operations).
- [docs/phase0-verification.md](docs/phase0-verification.md): the risks tested before building, with evidence.
- [docs/next-steps.md](docs/next-steps.md): status and open work.
- [ops/providers.md](ops/providers.md) and [ops/key-custody.md](ops/key-custody.md): provider client set-up and master-key custody.

## Status

The service, its API, the operations scripts and drills, and CI (T1–T19 plus a load test) are built and verified on the prototype. Provider support: Google (Drive and other scopes); Microsoft is configured on the login side and its connection adapter is open work. See [docs/next-steps.md](docs/next-steps.md). It has not had an external security review: read the [security section of the design](docs/arcanum-design.md) before running it with real users.

## Secrets

Secrets live in files on the machine that uses them, never in chat or in the repository. Arcanum configuration only names secret files (`*_file`), never holds values. `secrets.txt` at the root is git-ignored.

## License

[Apache License 2.0](LICENSE).
