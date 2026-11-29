# Arcanum and Centralized Authentication

**Design specification and development plan**

| | |
| --- | --- |
| Status | Version 1.8, 18 November 2026. Approved. R37 (29 November 2026) proposed |
| Product to build | **Arcanum**, the connections service |
| Companion documents | `phase0-verification.md`: Phase 0 evidence and go/no-go. `next-steps.md`: open work and owner decisions |

Revision numbers (R1–R37), decision numbers (section 8.1), open points (OP) and verifications (V) are stable identifiers, also used in the code and in `../prototype` and `../ops`. Appendix 10.4 gives each revision and its reason. Earlier versions of this document are in the git history.

---

## Table of contents

1. [Introduction](#1-introduction)
2. [Requirements](#2-requirements)
3. [Architecture](#3-architecture)
4. [Arcanum design](#4-arcanum-design)
5. [Flows](#5-flows)
6. [Arcanum API contract](#6-arcanum-api-contract)
7. [Security](#7-security)
8. [Decisions, deferred items and open points](#8-decisions-deferred-items-and-open-points)
9. [Development plan](#9-development-plan)
10. [Appendices](#10-appendices)

---

## 1. Introduction

### 1.1 Context

The product is a set of B2B, multi-tenant web applications. Each application has a single-page frontend (SPA), an HTTP backend, background jobs, and may expose an MCP server used by AI agents. The applications are self-hosted with Docker Compose on several instances: one shared instance and some instances dedicated to single customers. Caddy is the reverse proxy; Postgres and Redis are already available. The team is small, so operating cost matters.

Users are heterogeneous: employees of customer companies, fiduciary firms that invite their own clients (different e-mail domains), Google Workspace users, Microsoft 365 users, and users with no corporate account.

Today each backend talks directly to Google and Microsoft, both to sign users in and to act on their external services, and each backend stores the related tokens itself.

### 1.2 The problem

The applications have two needs that look like one:

- **Knowing who the user is.** This is login: with Google, Microsoft or a passkey. It lasts as long as a session.
- **Acting on the user's behalf on an external service.** For example uploading a file to the user's own Google Drive, possibly at night, from a job, when the user is not present. This requires storing a sensitive long-lived credential for months, renewing it, and noticing when the user revokes it.

Handling both inside every backend multiplies code and risk with each new application.

### 1.3 The solution adopted

The two responsibilities move out of the backends into three new components. Two are deployed as they are; the third, **Arcanum**, is the product to be developed.

| Component | What it does | Build or deploy |
| --- | --- | --- |
| **Keycloak** (central, one realm per instance) | Signs users in for all applications and issues a signed token (JWT) stating who the user is. Backends only verify it. | Deploy |
| **oauth2-proxy** (one per application) | Keeps the browser session in a cookie and forwards the Keycloak JWT to the backend. No reusable credential ever reaches the browser. | Deploy |
| **Arcanum** (the connections service: one per instance, custom) | The only place in an instance where credentials towards Google and Microsoft live. It asks the user for consent, renews tokens, and hands applications only short-lived access tokens (about one hour). It is generic: applications, scopes and callers are configuration. | Build |

### 1.4 What changes, and for whom

| For | Before | After |
| --- | --- | --- |
| End user | Consents requested at login, even for unused features | Simple login; consent to an external service only when needed; one-click reconnect if it expires |
| Application developer | Integrates Google and Microsoft, encrypts and refreshes tokens | Verifies a JWT and calls one API: "give me a token for this user" |
| Security owner | Long-lived credentials spread across backends | Long-lived credentials in one service, with a log of every use |
| Whoever adds an application | Rebuilds everything | Adds a few lines of configuration |

**What does not change.** Tenants, permissions and business logic stay in the backends. Postgres, Redis and Caddy are the ones already in use.

**The price.** Keycloak becomes a central point: if it stops, all instances are affected. It starts as a single node with tested backups (decision 22). Arcanum runs inside each instance (decision 38): it stops with its instance and affects no other, at the cost of one more container, one database and one master key to operate per instance.

---

## 2. Requirements

### 2.1 Functional requirements

| ID | Requirement |
| --- | --- |
| FR1 | Backends do not integrate any identity provider directly |
| FR2 | Login with Google, Microsoft and passkeys. Login by e-mail code was desirable but not binding: Keycloak 26.4 and 26.8 offer none natively (V5), so the project starts without it (decision 21) |
| FR3 | The browser session is handled by a dedicated component; no token in the browser |
| FR4 | Access for non-browser clients: MCP server, CLI, API tokens, service-to-service calls |
| FR5 | Calls to external services on behalf of the user (Google Drive first; later Microsoft Graph, IMAP) use access tokens obtained from a dedicated service |
| FR6 | The service is generic: applications, OAuth clients, scopes and callers are added by configuration. Two applications today, three or more later |
| FR7 | Consent is separate from login: scopes of an external service are requested only from users who connect it |
| FR8 | Per-application policy: connection mandatory right after login, or on demand at the first feature that needs it |
| FR9 | Automatic token refresh, with no concurrent refreshes on the same connection |
| FR10 | When refresh is no longer possible the user is notified and can re-authorize; waiting jobs resume by themselves |
| FR11 | User-owned connections (main case: each user works on their own Drive) and tenant-owned connections |
| FR12 | The same APIs serve backends, jobs and MCP servers |

### 2.2 Non-functional requirements

| ID | Requirement |
| --- | --- |
| NFR1 | Self-hosting; data in Switzerland or the EU; self-hostable components |
| NFR2 | Operating cost suited to a small team: few components, existing Postgres and Redis |
| NFR3 | Multiple instances: one Keycloak deployment for all, with one realm per instance; one Arcanum in each instance, which trusts only the realm of that instance (decision 38) |
| NFR4 | A backend trusts only a signed JWT, never an identity header or the network topology |
| NFR5 | A refresh token never leaves Arcanum; compromising one backend does not yield everyone's tokens |
| NFR6 | OAuth providers expected in the first years: Google and Microsoft only |
| NFR7 | Every token release is logged: who, for which connection, with which scopes |
| NFR8 | Scopes are never hard-coded: they live in configuration only |

### 2.3 Out of scope for now

- Operator impersonation: a later phase. Arcanum nevertheless rejects tokens carrying the `act` claim from day one.
- Proxy mode towards external APIs: only access tokens are released.
- Token exchange between backend and Arcanum: in Phase 1–2 the backend forwards the JWT it received.
- Providers other than Google and Microsoft.
- Nango, Zitadel, OpenBao: evaluated and not adopted (section 10.5, decisions 5, 12, 16).
- Requesting external scopes during Keycloak login and importing tokens from Keycloak: evaluated and rejected (decision 17).

---

## 3. Architecture

One central service, Keycloak, serves all instances. Each instance adds one oauth2-proxy per application and its own Arcanum (decision 38).

```mermaid
flowchart TB
  subgraph Clients
    SPA["SPA in browser"]
    CLI["CLI / API tokens"]
    MCPC["MCP client"]
  end

  subgraph Instance["Each instance (shared or dedicated)"]
    CADDY["Caddy: TLS and routing"]
    O2P["oauth2-proxy, one per application (sessions in Redis)"]
    BE["Application backend"]
    MCPS["MCP server"]
    JOB["Background jobs"]
    CS["Arcanum"]
    CSDB[("Arcanum database, on the instance's Postgres")]
  end

  subgraph Central["Central service (all instances)"]
    KC["Keycloak, one realm per instance"]
  end

  EXT["Google / Microsoft"]

  SPA -->|cookie| CADDY
  CLI -->|Bearer JWT| CADDY
  MCPC -->|Bearer JWT| CADDY
  CADDY -->|"forward_auth, /oauth2/*"| O2P
  O2P -->|"202 + Authorization: Keycloak JWT"| CADDY
  CADDY -->|"cookie requests with the Keycloak JWT; bearer requests as they are"| BE
  CADDY --> MCPS
  CADDY -->|OAuth callback only| CS
  MCPS -->|token exchange, Phase 3| BE
  O2P -->|OIDC login and refresh| KC
  KC -->|OIDC login only| EXT
  BE -->|POST /v1/tokens| CS
  JOB -->|POST /v1/tokens| CS
  MCPS -->|POST /v1/tokens| CS
  CS --> CSDB
  CS -->|consent, refresh, revoke| EXT
  BE -->|API calls with access token| EXT
  JOB -->|API calls with access token| EXT
  BE -.->|GET /v1/events, polled| CS
  CS -->|user state, polled| KC
```

### 3.1 Components

| Component | Where it runs | Status | Role | Data it stores |
| --- | --- | --- | --- | --- |
| **Keycloak** | Central, one realm per instance | New, deploy | OIDC broker towards Google and Microsoft, passkeys, authorization server for MCP and CLI | Users, linked identities, signing keys, in a central Postgres database |
| **Arcanum** | In each instance | New, build | Delegated OAuth flows, refresh, encryption, delegations, events read by callers; operator actions through a local admin socket | Encrypted refresh tokens, delegations, events, audit, of that instance only, in its own database on the instance's Postgres |
| **oauth2-proxy** | In each instance, one per application | New, deploy | Cookie-based browser session. Answers Caddy's `forward_auth` check with the Keycloak access token in `Authorization`, refreshes it, serves `/oauth2/*` (sign-in, callback, sign-out). It is not in the request path to the backend (flow 5.1) | Sessions and Keycloak tokens, in Redis |
| Caddy | In each instance | Existing | TLS and routing; asks oauth2-proxy about each cookie request (`forward_auth`) and copies only its `Authorization` answer to the backend; routes bearer requests directly to the backend; makes no identity decision of its own | None |
| SPA | One per application | Adapt | Calls with session cookie; handles the "connection required" error | None |
| Backend | One per application, per instance | Adapt | Resource server: verifies JWT, tenants, authorization; asks Arcanum for tokens | Application data; no external token |
| MCP server | In each instance | Adapt | Resource server with its own audience; a caller of Arcanum | None |
| Background jobs | In each instance | Adapt | Callers with a service credential and a delegation | Queue, with a "waiting for reconnection" state |
| Postgres, Redis | In each instance | Existing | Backend databases; the Arcanum database, with its own role; oauth2-proxy sessions | Application data; Arcanum data; sessions |

External parties: Google and Microsoft (OIDC login through Keycloak; APIs through tokens from Arcanum) and an SMTP server for notifications.

### 3.2 Trust boundaries

1. **A backend accepts only JWTs from the realm of its own instance**, with its own audience. It verifies signature (JWKS), `iss`, `aud` and `exp` on every request, whatever the network path. One exception: a backend with a native client that keeps a platform sign-in also accepts the native sessions it issued itself, after Keycloak allowed the sign-in (section 5.8). Arcanum never accepts them.
2. **Each application has its own Keycloak client and audience.** A token for application 1 is rejected by the backend of application 2.
3. **oauth2-proxy is not a security boundary.** It translates the cookie into a JWT. CLI and MCP clients bypass it with a bearer token and meet the same verification in the backend.
4. **The instance is the data boundary of Arcanum.** Each Arcanum trusts one issuer, the realm of its own instance, and holds only that instance's connections. A token of any other realm is refused (R25).
5. **The refresh token never leaves Arcanum.** No API returns it. Only provider access tokens leave, and they last about one hour.
6. **The MCP server never forwards the tokens it receives.** To call the backend it obtains from Keycloak a token with the backend's audience (token exchange, Phase 3).
7. **The Arcanum caller API never leaves the instance.** It listens only on the instance's internal Docker network, which is trusted only inside an instance; Caddy routes nothing to Arcanum but the OAuth callback. Every call still carries a service token (section 6.2): the network limits who can try, it is not the proof of who calls (R24). Instances reach Keycloak over TLS.
8. **A consent is bound to the user who started it.** The provider callback alone never creates a connection; the caller completes it with the JWT of the same user (R1).

---

## 4. Arcanum design

The service knows neither Drive nor the individual applications. It works with six concepts: four defined in configuration or code, two created by users.

### 4.1 Concepts

| Concept | What it is | Defined by | Example |
| --- | --- | --- | --- |
| Provider | An OAuth 2.0 authorization server: endpoints, refresh rules, error map | Code (one adapter per provider) | `google`, `microsoft` |
| OAuth client | A client registered with a provider. One per application in each instance (decision 41); never shared between two applications (decision 53); the integrations of one application may share it | Configuration | `google-app1` |
| Integration | A named set of scopes on an OAuth client, with the allowed owner types | Configuration | `drive-file` |
| Caller | A service with its own credential: backend, job, MCP server. Lists the integrations it may use, the callers it may delegate to and, if it sends browsers back, its return URLs | Configuration | `app1-backend`, `app1-ingest` |
| Connection | The consent on an OAuth client, with an owner. Holds the encrypted refresh token, granted scopes, external account, state | The user, by connecting | One per (owner, OAuth client) |
| Delegation | The permission for a caller to use a connection for an integration with no user present | The owner, while connecting or later | `app1-ingest` on `drive-file` |

A connection is bound to the OAuth client, not to the integration. Several integrations on the same client share the connection and extend its scopes through incremental consent. Since an OAuth client is never shared between two applications (decision 53), each application has its own consent, and a connection belongs to one application.

**Caller identity (R25).** A caller is identified by the `azp` of its service-account client in the realm of the instance. The realm template creates these clients with the same client ids in every realm, so the caller definitions are the same in every instance. A service token issued by any other realm is refused with `invalid_service_token`, whatever its `azp`. Return URLs are the only instance-specific value of a caller; they are filled from the instance's values file (section 4.5).

### 4.2 Connection owner

| | User-owned connection (main case) | Tenant-owned connection |
| --- | --- | --- |
| Example | Each user uploads files to their own Drive from the SPA | Ingest mailbox or shared folder used by jobs |
| Who connects it | The user | A tenant administrator, with a shared, non-personal account |
| Who gets a token | Requests carrying the owner's JWT; jobs with a delegation | Tenant members with the usage permission; jobs with a delegation |
| Check in the service | JWT `sub` equals the owner | JWT user belongs to the tenant and has the required role |
| Offboarding of a person | The connection is revoked | The connection stays |
| Phase | 2 | 4; the data model supports it from the start |

The allowed owner type is a property of the integration, in configuration.

### 4.3 Connection states

| State | Meaning | Entered when | Left when |
| --- | --- | --- | --- |
| `active` | Refresh works | Connection or re-authorization completed | Refresh rejected; owner disabled; revocation |
| `needs_reauth` | The provider rejected the refresh: new consent needed | `invalid_grant` or similar (R11: no second attempt) | Re-authorization with the same external account; owner disabled; revocation |
| `suspended` | The user who owns the connection is disabled in Keycloak, or the connection's OAuth client is no longer in the configuration (R37). No token is released, to the user or to delegated callers. Tokens are kept, so re-enabling the user, or putting the client id back, needs no new consent | User disabled in Keycloak (R4); a refresh of a connection whose OAuth client is not configured (`last_error` `oauth_client_not_configured`) | User re-enabled, or the client configured again: back to the state held before suspension, at the next Keycloak check; user deleted, or suspended longer than `suspension_max_days`: revoked |
| `revoked` | Closed by the owner, by a caller with `may_revoke`, by offboarding, by user deletion in Keycloak, by a suspension longer than `suspension_max_days`, or by an operator (`connections revoke`, section 4.8) | Revocation | Final. Not stored: the connection row is deleted with its encrypted data and delegations, in the transaction that records `connection.revoked` (R31). Only the event (7 days) and the audit rows remain |

```mermaid
stateDiagram-v2
  [*] --> active: consent completed
  active --> needs_reauth: refresh rejected
  needs_reauth --> active: re-authorized, same external account
  active --> suspended: owner disabled in Keycloak, or OAuth client not configured
  needs_reauth --> suspended: owner disabled in Keycloak
  suspended --> active: owner re-enabled, or OAuth client configured again
  suspended --> needs_reauth: owner re-enabled, was needs_reauth
  active --> revoked: revoke
  needs_reauth --> revoked: revoke
  suspended --> revoked: owner deleted, or suspension too long
  revoked --> [*]
```

The stored states are `active`, `needs_reauth` and `suspended`; the API never returns `revoked` as a status, except in the payload of the `connection.revoked` event. A new consent after a revocation creates a new connection with a new id.

`suspended` applies to user-owned connections only. Tenant-owned connections do not depend on the person who created them (section 4.2). The keep-alive refresh (section 5.4) skips suspended connections; Google invalidates refresh tokens unused for six months, so `suspension_max_days` (default 30) must stay well below that.

**OAuth client not configured (R37).** A connection row names its OAuth client id, and its data key is bound to that id (section 4.7), so a row cannot be moved to another id. When the configuration no longer defines the id (the integrating application renamed or removed its client), Arcanum has no adapter for the row: no refresh, no code exchange, no revocation at the provider. Then:

- At start-up Arcanum logs one warning per such client id with the number of its connections, and the gauge `arcanum_connections_unknown_client{oauth_client}` counts them while they exist.
- The first refresh of such a connection (keep-alive or request) suspends it under its lease, with `last_error` `oauth_client_not_configured`, and records `connection.suspended` with that reason and an audit row (actor `arcanum:config`). The keep-alive then skips it. Requests that reach it answer `503 oauth_client_not_configured`, not `owner_suspended`.
- The Keycloak check does not restore it while the client is missing. Once the client id is configured again, the next check restores it to its previous state, with `connection.restored` and reason `oauth_client_configured`.
- A revocation deletes it without a provider call; the audit outcome is `provider_revoke_skipped`.

No caller sees these events while the client is missing, since visibility follows the callers' integrations (R8): the operator learns of it from the warning and the gauge, and the integrating application from `connection_required` on its new client id.

### 4.3a Following user state in Keycloak (R4, R22)

Offboarding must not depend on every backend remembering to call `DELETE`. Arcanum therefore follows the state of the owners of user-owned connections directly in Keycloak, by polling its admin API. It does not read admin events (decision 37).

- **Source.** Arcanum has a service-account client in the realm of its instance, with only the `view-users` role. From Keycloak 26.8.2 on, the admin API also requires the client scope `kc-admin-api` in the token, so the client has it as a default scope (`../prototype/FINDINGS.md`, "Keycloak 26.8.2").
- **Every minute.** Arcanum lists the disabled users of the realm with `GET /admin/realms/{realm}/users?enabled=false&briefRepresentation=true`, paged by 100 (V13: holds on Keycloak 26.4 and 26.8.2). An owner who appears in the list has their user-owned connections moved to `suspended`; one who has been suspended longer than `suspension_max_days` has them revoked. An owner who is suspended and no longer appears is read individually: if the user exists and is enabled, the connections go back to the state held before suspension; if the user no longer exists, they are revoked; if the user is disabled again, they stay suspended. The sequence diagram is in flow 5.6.
- **Every hour.** For each owner with at least one connection, Arcanum reads the user with `GET /admin/realms/{realm}/users/{id}`, at most 10 requests per second. A `404` revokes the connections, as in flow 5.6. Any other difference from the state Arcanum holds is corrected.
- **Effect.** Each change records the matching event (section 6.8) and an audit row with actor `arcanum:keycloak-sync`, in the same transaction. Reasons: `owner_disabled` (suspended), `owner_enabled` (restored), `user_deleted` and `suspension_expired` (revoked).
- **Timing.** Disable: suspension within about one minute. Re-enable: restore within about one minute. Delete without a previous disable: revocation within one hour. The offboarding runbook therefore says: always disable first, delete later.
- **Restart.** The checks read current state, not a stream of changes, so nothing is lost while Arcanum or Keycloak is down: the first run after a restart applies every change. `arcanum admin sync run` starts a run at once (section 4.8).
- **Alert.** The one-minute check has not completed for 5 minutes.
- **Scale.** The one-minute call grows with the number of disabled users in the realm, not with the number of owners: a handful of pages per minute up to a few thousand disabled users. Above 10,000 disabled users, the instance switches to a Keycloak event-listener provider that posts user changes to Arcanum.

### 4.4 Instance isolation (R23, R25)

- Each instance runs its own Arcanum, with its own database on the instance's Postgres (a separate database and role, which the applications' roles cannot read) and its own master key.
- An Arcanum trusts one issuer: the realm of its instance. A token of any other realm fails the issuer check and answers `401`.
- Nothing is shared between two Arcanum: not the database, not the master key, not the OAuth clients or their secrets, not the sync client. A database or a backup of one instance does not decrypt on another.
- No request, row or key carries a realm: inside an Arcanum there is nothing to filter by.
- From outside the instance only `GET /v1/oauth/callback` is routed to Arcanum. The caller API and the admin socket are not reachable (section 3.2).
- Onboarding an instance is the script of WP 2.16: realm from the template, database and role, master key, OAuth clients with the instance's redirect URI, values file.

### 4.5 Configuration example

Scopes, clients and callers exist only here (NFR8). The file is one template, identical in every instance and kept under version control. Each `${NAME}` is replaced at start-up from the instance's values file, a short env file (R27). Secrets are never values: they are files named by a `*_file` entry.

```yaml
server:
  public_url: https://arcanum.${INSTANCE_HOST}  # host of the OAuth callback (R26)
  public_listen: ":8080"                        # behind Caddy: callback only
  callers_listen: ":8443"                       # internal network only, never published (R24)
  metrics_listen: ":9090"                       # optional: counts and states for Prometheus (section 9.10); no token, user or e-mail in them

issuer: ${KEYCLOAK_ISSUER}                      # the realm of this instance: the only issuer trusted (R25)
keycloak_sync_client_secret_file: /run/secrets/kc_arcanum_sync   # R4

oauth_clients:
  - id: google-app1
    provider: google
    client_id: ${GOOGLE_APP1_CLIENT_ID}         # one client per application and per instance (decision 41)
    client_secret_file: /run/secrets/google_app1

integrations:
  - id: drive-file
    oauth_client: google-app1
    scopes: [https://www.googleapis.com/auth/drive.file]
    owner_types: [user]

callers:
  - id: app1-backend            # Keycloak client with a service account, same id in every realm
    integrations: [drive-file]
    user_token_audiences: [app1-api]
    may_delegate_to: [app1-ingest]   # R3: delegations it may request on behalf of the user
    may_revoke: true
    return_urls: [https://app1.${INSTANCE_HOST}/connections/result]
  - id: app1-ingest             # job: no user present, so no return URL
    integrations: [drive-file]
    requires_delegation: true

keys:                           # R6; the versions are set per instance in its values file (decision 42)
  active_master_key: ${ACTIVE_MASTER_KEY}        # e.g. 2
  master_key_versions: [${MASTER_KEY_VERSIONS}]  # e.g. 1,2: every version still read; only the active one writes
  master_key_file: /run/secrets/arcanum_master_v{version}

rate_limits:                    # OP4; every line optional, these are the defaults
  requests_per_second: 500      # per process, on the caller listener, before authentication; health checks are free
  tokens_per_second: 50         # POST /tokens per caller, with a burst of tokens_burst: 100
  authorize_per_minute: 10      # per (caller, user); at most 10 pending states besides
  refresh_burst: 3              # provider refreshes per connection: 3, refilled one every refresh_refill: 5m
  provider_concurrency: 32      # concurrent calls per provider; the others wait for a place
# A caller may carry its own `rate_limits: {tokens_per_second: 100, tokens_burst: 200}`.

suspension_max_days: 30         # R4
audit_retention_days: 400       # R15
```

The values file of an instance:

```sh
INSTANCE_HOST=example.ch                                          # shared instance; a dedicated one: acme.example.ch
KEYCLOAK_ISSUER=https://auth.example.ch/realms/shared-instance
GOOGLE_APP1_CLIENT_ID=1234.apps.googleusercontent.com
ACTIVE_MASTER_KEY=2                                               # a rotation changes these two lines of one instance only
MASTER_KEY_VERSIONS=1,2
```

**Validation at start-up.** The service refuses to start, with a message naming the entry, when:

- a `${NAME}` has no value in the environment;
- a caller with `requires_delegation` has return URLs;
- a return URL is not `https`, or has a query or fragment (R9);
- a `may_delegate_to` entry names a caller that is undefined or does not have `requires_delegation`;
- an integration of a caller references an OAuth client that does not exist;
- the active master key, or any key version still referenced by a row, cannot be read (R6; checked by `readyz` as well).

`arcanum --check-config <file>` runs the same validation without starting the service, so a configuration change can be checked before it is deployed.

### 4.6 Data model

| Table | Content | Key and constraints |
| --- | --- | --- |
| `connections` | id (immutable), owner type and id, OAuth client, external account `sub` and e-mail, granted scopes, state (`active`, `needs_reauth`, `suspended`), state before suspension and time of suspension, encrypted refresh token, encrypted data key and its master-key version, encrypted access token and its expiry, refresh lease expiry and lease id, last refresh, last error | Unique on (owner type, owner id, OAuth client). A revoked connection is deleted (R31) |
| `delegations` | connection, caller, integrations, granted by, granted at | Unique on (connection, caller); deleted with the connection |
| `oauth_states` | SHA-256 of `state`, caller, initiating user, owner, integration, OAuth client, requested delegations, PKCE verifier, return URL, consent URL, reusable flag (created by `POST /tokens`, R12), phase (`pending`, `awaiting_completion`, `used`), SHA-256 of the completion code, encrypted provider code with its data key and key version, resulting connection, expiry | Single use. `pending` expires in 10 minutes; `awaiting_completion` in 5 minutes. Rows are purged one day after expiry (R15). The consent URL holds no secret |
| `events` | id (increasing), event type, connection, OAuth client, content, commit-time clock | Written in the same transaction as the change it records; read by callers with `GET /events` (section 6.8); kept 7 days |
| `events_retention` | highest event id removed by the retention purge | One row. A cursor below it answers `410 cursor_expired` (R31) |
| `audit_log` | caller or operator, user, connection, action, scopes, outcome, reason, timestamp | Insert only. Kept `audit_retention_days` (default 400), then deleted by a scheduled job (R15) |
| `keycloak_sync` | time of the last completed disabled-users check, time of the last completed hourly check | A single row (R4, R22) |
| `release_pauses` | scope (the whole instance, or one caller), actor, reason, time | Set and cleared only by `release pause` and `resume` (section 4.8) |

Encryption is described in section 4.7. Eight tables in all. No table carries a realm: a database belongs to one instance (R25). `release_pauses` came with the admin commands (WP 2.10b).

### 4.7 Encryption and key management (R6)

**Key hierarchy.**

| Key | How it is obtained | Where it lives |
| --- | --- | --- |
| Master key, version *n* | 32 random bytes, generated once per version and per instance; never shared between instances (decision 42) | Docker secret only; a copy in separate custody (section 8.4). Never in the database or in its backups |
| Data key | 32 random bytes, new each time the refresh token of a connection is written | In the row, wrapped by the active master key |

**Encryption of a field.** The refresh token and the cached access token are encrypted with the row's data key, AES-256-GCM, a random 96-bit nonce per encryption. The associated data are the canonical encoding (length-prefixed fields) of:

```
format version | connection id | owner type | owner id | OAuth client | field name
```

The field name is `refresh_token` or `access_token`. The connection id is immutable and never reused. Consequences:

- a ciphertext copied to another column does not decrypt, so the encrypted refresh token can never be released as an access token by `POST /tokens`;
- a ciphertext copied to another row, owner or OAuth client does not decrypt;
- the data key is wrapped with associated data `format version | connection id | "data_key"`, so a data key copied to another row does not unwrap either;
- a database copied to another instance does not decrypt there, because the master key is different (R23).

The provider code held for at most 5 minutes in `oauth_states` (R1) is encrypted in the same way with field name `provider_code`, using a data key generated for the state row.

**Stored format.** Each encrypted value is stored as `format version`, `nonce`, `ciphertext with tag`. The row keeps the master-key version that wrapped its data key.

**Rotation of the master key.**

1. Generate version *n+1*, add it as the Docker secret `arcanum_master_v<n+1>` and to `MASTER_KEY_VERSIONS` in the instance's values file; set `ACTIVE_MASTER_KEY` to *n+1*; restart. The template does not change, so no other instance is affected.
2. New data keys are wrapped with version *n+1*. A background job re-wraps the data keys of existing rows: it unwraps with *n*, wraps with *n+1*, in small batches. Tokens are not re-encrypted; only the 32-byte data keys change.
3. A metric shows the number of rows per key version. When it reaches zero for version *n*, version *n* is retired: removed from the configuration and from the host.
4. The copy of version *n* in separate custody is destroyed only when the oldest database backup that still references it has expired. Until then a restore drill must load both versions.

Rotation is routine: yearly, and when someone with access to the secret leaves. It protects future data, not a database that has already been stolen together with the key. In that case the runbook of WP 2.17 is:

1. `release pause` on the affected instance (section 4.8);
2. rotate that instance's OAuth client secrets at Google and Microsoft. Refresh tokens are useless without the client secret, and Arcanum keeps working with the new one, so users do not have to reconnect (V14: holds on Google, 14 November 2026; Microsoft is checked with WP 4.1);
3. rotate the master key as above, then `release resume`.

A stolen database and key expose one instance; the other instances have different keys and different client secrets, and need no action.

On Google, both secrets work while both are enabled; once the old one is disabled it gets `401 invalid_client`, and the same refresh token works with the new one. A client holds at most two secrets. Rotation is: add the secret at the provider, deploy it, restart Arcanum, disable the old secret, delete it (decision 50). If V14 did not hold for Microsoft, step 2 would become revoking every connection at that provider and asking users to reconnect.

**Data that is not encrypted.** External account e-mail and `sub`, granted scopes and states stay in clear: they are needed for queries and contain no credential.

### 4.8 Operator interface (R20)

Operator actions go through the running service, never through a manual SQL session: encryption, the refresh lease, events and audit then apply exactly as for API calls, and only one process writes (decision 35).

- **Admin socket.** The Arcanum process listens on a Unix socket inside its container, `/run/arcanum/admin.sock`, mode `0600`. It never listens on a network port for admin actions.
- **CLI.** `arcanum admin <command>` is a client of that socket, in the same binary. An operator runs it with `docker compose exec arcanum arcanum admin ...` on the instance's host, so admin access equals SSH access to that host: personal accounts, MFA and host login logs.
- **No web console** in version 1. Read-only monitoring uses the metrics of section 9.10.
- **No command ever shows a token**, refresh or access. No such code path exists.

| Command | Purpose |
| --- | --- |
| `connections revoke <id>` | Revoke at the provider, delete the encrypted data, record `connection.revoked` with `reason: admin` |
| `release pause` / `release resume` `[--caller C]` | Stop token release for the whole instance or for one caller; `POST /tokens` answers `503 release_paused`, other endpoints keep working. Used after a restore (OP2), for a compromised caller, and as the first step of a key-compromise response |
| `sync run` | Run the Keycloak user-state check of section 4.3a now, and show when it last completed |
| `keys status` | Rows per master-key version and progress of the re-wrap of section 4.7 |

The restore script (`../ops/restore.sh`) runs `release pause` for the whole instance as its step 6, and the operator runs `release resume` when the checks of the runbook are done. `release status` lists the active pauses, with who set them and why; `status.sh` and the metric `arcanum_release_paused` show them too (an alert fires after two hours).

The re-wrap of section 4.7 starts by itself whenever rows use a version other than the active one. With pulled events, a backend that lost events moves its own cursor back; no replay command is needed.

**Safety rules.** Every command that changes something requires `--actor` and `--reason` (for example a ticket number); both are written to the audit log with action `admin.<command>`. An actor and a reason are required, at most 200 printable characters each, and a refused command writes no row. The audit row of a command has the caller `admin:<actor>`, the action `admin.<command>` (for example `admin.release.pause`, `admin.connections.revoke`), the outcome (`success`, `unchanged` for a pause that was already set, `denied`, `failed`) and the reason followed by the scope in brackets. `connections revoke` also writes the revocation's own row, with the actor and `reason: admin`, as for any revocation.

**Commands in version 1.** `status`; `keys status` (rows per master-key version, the versions loaded and the rows still to re-wrap); `release status`; `release pause` and `release resume`, each with an optional `--caller`: a resume with no caller lifts the pause of the whole instance only, and the pauses of single callers stay until they are lifted one by one (the answer lists what is still paused); `connections revoke <id>`; `sync run`, which runs both Keycloak checks now and prints when they completed. A pause is read from the database at most one second old, so a pause set through one process is seen by another, and it survives a restart. While it is set, `POST /tokens` answers `503 release_paused` and writes an audit row; every other endpoint keeps working. `release pause` without `--caller` stops token release for the whole instance. An operator who must act on several instances runs the command on each host: there is no fleet-wide command, by decision (OP12). Future commands that touch more than one connection run as a dry run by default and require `--confirm <number of connections affected>`.

**Deferred commands**, with the interim procedure until the first real need:

| Command | Until it exists |
| --- | --- |
| `connections list` / `show` | Read-only query with a database role that has no access to the keys |
| `users revoke` | `connections revoke` for each connection; a Keycloak disable already suspends them all within a minute |
| `audit export` (OP5 access requests) | Documented read-only query |
| Instance decommissioning | The decommissioning script (R27, WP 2.17; `../ops/decommission.sh`) runs `connections revoke` for each connection, then the instance's database, backups and master key are destroyed. It stops before destroying anything if a connection is left |
| `revoke-all` | Key-compromise runbook of section 4.7 |

---

## 5. Flows

Eight flows cover the whole life cycle. Drive appears only as the example integration. The diagrams follow the Phase 0 implementation (`arcanum/`, `prototype/`) branch by branch (R28).

**Conventions of the diagrams.**

- **Browser.** The SPA and the pages of the application, in the user's browser.
- **Edge.** Caddy and the oauth2-proxy of the application, which work together through Caddy's `forward_auth` as drawn in full in flow 5.1. In the other diagrams an arrow from Edge to Backend means: oauth2-proxy accepted the session cookie and Caddy forwarded the request with `Authorization: Bearer <user JWT>`. Without a valid session, Edge answers with the login of flow 5.1 instead.
- **Caller authentication.** Every arrow from Backend or Job to Arcanum runs on the instance's internal network and is authenticated as in section 6.2 (caller from the service token of the instance's realm, user from `X-User-Token`). A failure there answers `401` or `403` before any flow-specific step; the diagram of section 6.2 shows it once.
- **Audit.** "audit" names a row of `audit_log` (section 4.6). Every token release and every refusal decided by Arcanum writes one (NFR7).
- **Transactions.** "one transaction" means a database transaction shorter than 2 seconds (section 6.8). No transaction is open during a call to a provider or to Keycloak (R5).

### 5.1 Login and API call

The browser receives only a cookie. Caddy asks oauth2-proxy whether each request has a session (`forward_auth`); oauth2-proxy answers with the Keycloak access token, which Caddy forwards to the backend. oauth2-proxy refreshes that token by itself. At login Keycloak asks Google or Microsoft only for `openid email profile`: no external-service scope and no `access_type=offline`.

Settings that the diagram depends on, all verified in Phase 0:

- Keycloak access tokens last 5 minutes; oauth2-proxy refreshes them after `cookie_refresh` = 4 minutes; the cookie lasts 10 hours, or 90 days for an application with offline sessions (`OFFLINE_ACCESS=true`, `ops/proxy/README.md`). The JWT middleware accepts `exp` with 30 seconds of leeway.
- Each browser client of Keycloak (one per application) has an audience mapper, so the forwarded JWT carries the backend's audience (V1), and the mapper "Nonce backwards compatible" (decision 44). Without it the refreshed ID token has no `nonce`, oauth2-proxy rejects it and the user is sent to the login every 4 minutes.
- The first-broker-login flow has only "Create User If Unique": a Google account whose e-mail belongs to an existing Keycloak user is refused, never linked (decision 45, section 7.2).
- Passkeys are an alternative on the Keycloak login page (decision 46).
- Bearer clients (CLI, API tokens) are routed by Caddy directly to the backend and meet the same JWT verification there (section 3.2, point 3).

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser
  participant C as Caddy
  participant O2P as oauth2-proxy
  participant R as Redis
  participant KC as Keycloak
  participant G as Google
  participant BE as Backend

  B->>C: GET /app/ (no cookie)
  C->>O2P: forward_auth GET /oauth2/auth (request headers)
  O2P-->>C: 401 (no session)
  C-->>B: 302 /oauth2/sign_in?rd=original URL
  B->>C: GET /oauth2/sign_in
  C->>O2P: proxied (/oauth2/* goes to oauth2-proxy)
  O2P-->>B: 302 Keycloak authorize (client app1, scope openid email profile, state, nonce, PKCE S256)
  B->>KC: GET authorize
  KC-->>B: login page (Google, Microsoft, passkey)
  alt user picks a passkey
    B->>KC: WebAuthn assertion (RP name of the realm)
  else user picks Google
    KC-->>B: 302 Google authorize (login client, openid email profile, PKCE, nonce)
    B->>G: sign-in, account chooser
    G-->>B: 302 KC broker endpoint with code
    B->>KC: GET /realms/R/broker/google/endpoint?code
    KC->>G: exchange code (login client secret)
    G-->>KC: ID token (iss, sub, email)
    alt federated identity (Google sub) already linked
      KC->>KC: sign in the linked user
    else first login, e-mail not used by another user
      KC->>KC: create user and link (Create User If Unique)
    else e-mail belongs to an existing user
      KC-->>B: error page, user exists, no linking
    end
  end
  KC-->>B: 302 /oauth2/callback?code&state
  B->>C: GET /oauth2/callback
  C->>O2P: proxied
  O2P->>KC: exchange code (client secret, PKCE verifier)
  KC-->>O2P: access token (5 min, aud app1-api), refresh token, ID token with nonce
  O2P->>O2P: check ID token nonce and signature
  O2P->>R: store session (tokens)
  O2P-->>B: 302 rd, Set-Cookie __Host-app1 (Secure, HttpOnly, SameSite=Lax, host-only)
  B->>C: GET /app/ with cookie
  C->>O2P: forward_auth GET /oauth2/auth
  O2P->>R: load session
  O2P-->>C: 202, Authorization: Bearer user JWT
  C->>C: copy_headers Authorization (replaces any client header of that name, V2)
  C->>BE: request + Authorization: Bearer user JWT
  BE->>BE: verify signature (JWKS), iss of its realm, aud, exp, no trust in other headers
  BE-->>C: response
  C-->>B: response
  Note over O2P,KC: Refresh, at the first request after cookie_refresh (4 min)
  B->>C: next request with cookie
  C->>O2P: forward_auth
  O2P->>KC: grant_type=refresh_token
  alt Keycloak session alive
    KC-->>O2P: new tokens, refreshed ID token keeps the original nonce (mapper)
    O2P->>R: update session
    O2P-->>C: 202 with the new JWT
  else Keycloak session ended or user disabled
    KC-->>O2P: invalid_grant
    O2P-->>C: 401, session dropped
    C-->>B: 302 sign-in
  end
```

**Session end.** oauth2-proxy has no back-channel logout receiver (V6). When Keycloak ends a session (logout elsewhere, user disabled), the browser session ends at oauth2-proxy's next refresh: measured 180–210 seconds, at most about 4 minutes. Deleting the user's sessions in Redis (WP 1.10) ends it at once. The other direction works: `/oauth2/sign_out` deletes the Redis session and, through `backendLogoutURL`, ends the Keycloak session.

### 5.2 Connecting an integration

1. The authenticated user chooses "Connect" in the SPA, or is redirected right after login if the application policy is "mandatory" (flow 5.7).
2. The backend calls `POST /v1/connections/authorize` with the integration, the return URL and, if its jobs need them, the delegations to grant (R3), presenting its service token and the user's JWT.
3. The service checks the request, creates `state` and PKCE, records the initiating user, and returns the provider consent URL. The URL always carries `prompt=consent` (R7), PKCE S256, `access_type=offline`, `include_granted_scopes=true`, the scopes of the integration plus `openid email` (needed to learn the external account), and a `login_hint`: the external e-mail of the existing connection when there is one, otherwise the user JWT's e-mail if `email_verified` is true (R30).
4. The SPA shows the user which delegations the application will hold (for example "background import may use your Drive"), then sends the browser to the consent URL. The user gives consent.
5. The provider sends the browser to `GET /v1/oauth/callback`. The service checks `state`, encrypts and keeps the provider code, and **does not exchange it yet** (R1).
6. The service redirects the browser to the return URL with a single-use completion code.
7. The return URL is served by the backend behind oauth2-proxy, so the request carries the JWT of whoever is signed in in that browser. The backend calls `POST /v1/connections/complete` with the completion code, its service token and that JWT.
8. The service checks that the JWT user is the user who started the flow. Only then does it exchange the code, read the granted scopes and the external account from the token response, encrypt the refresh token, store the connection, apply the requested delegations, and record the event.
9. The backend redirects the browser to the SPA page that shows the outcome.

If the consent link reaches another person (for example sent by an attacker who started the flow with their own JWT), that person's browser returns to the application with their own session: the completion fails with `owner_mismatch`, the provider code is discarded without being exchanged, and no connection is created (T14). The same applies if that person is not signed in: oauth2-proxy sends them to the login first, and the identity they sign in with is not the initiator's.

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser
  participant E as Edge
  participant BE as Backend
  participant CS as Arcanum
  participant DB as Arcanum database
  participant G as Google

  B->>E: Connect drive-file (cookie)
  E->>BE: request + user JWT
  BE->>CS: POST /v1/connections/authorize (integration, owner type user, return_url, delegations)
  CS->>CS: integration among the caller's, else 403 caller_not_allowed
  CS->>CS: owner type user allowed by the integration, else 422 invalid_request
  CS->>CS: owner.id absent or equal to the JWT sub, else 403 owner_mismatch
  CS->>CS: return_url equal to one of the caller's return_urls, else 403 return_url_not_allowed
  CS->>CS: each delegation target in may_delegate_to, defined as a caller, same OAuth client, else 403 delegation_not_allowed
  CS->>DB: connection of (user, OAuth client)?
  alt connection exists and is suspended
    CS-->>BE: 403 owner_suspended
  end
  CS->>DB: count pending states of (caller, user)
  alt 10 or more
    CS-->>BE: 429 rate_limited
  end
  CS->>CS: random state and PKCE verifier, login_hint (connection e-mail, else verified JWT e-mail)
  CS->>DB: insert oauth_states (hash of state, initiating user, delegations, verifier, return_url, phase pending, expires in 10 min)
  CS-->>BE: 200 authorize_url, expires_at
  BE-->>B: authorize_url
  B->>B: SPA shows the delegations, then navigates
  B->>G: authorize (client, redirect_uri, openid email + drive.file, state, S256 challenge, access_type=offline, prompt=consent, include_granted_scopes, login_hint)
  G-->>B: sign-in or account chooser if needed (V3), consent screen
  B->>G: user allows or denies
  G-->>B: 302 Arcanum callback
  B->>CS: GET /v1/oauth/callback?state&code (public listener, through Caddy)
  CS->>DB: state by hash
  alt state unknown or not pending
    CS-->>B: 400 HTML page, start again from the application
  else state expired
    CS->>DB: phase used
    CS-->>B: 302 return_url?status=error&code=state_expired
  else error parameter or no code
    CS->>DB: phase used
    CS-->>B: 302 return_url?status=error&code=consent_denied
  else consent given
    CS->>CS: new data key, encrypt code (field provider_code)
    CS->>DB: phase awaiting_completion, hash of completion code, encrypted code, expires in 5 min
    CS-->>B: 302 return_url?completion=cmp_... (Referrer-Policy no-referrer)
  end
  B->>E: GET return_url with cookie (SameSite=Lax is sent on this cross-site return)
  E->>BE: request + JWT of the user signed in in this browser
  BE->>CS: POST /v1/connections/complete (completion)
  CS->>DB: state by hash of completion code
  alt unknown, issued to another caller, expired or not awaiting completion
    CS-->>BE: 422 invalid_completion
  else already used
    CS-->>BE: same user and connection stored, 200 same connection, else 422 invalid_completion
  else JWT user is not the initiating user
    CS->>DB: phase used, code never exchanged
    CS->>DB: audit denied owner_mismatch
    CS-->>BE: 403 owner_mismatch
  end
  CS->>DB: claim the state (phase used, single statement)
  alt claimed meanwhile by a concurrent call
    CS-->>BE: 422 invalid_completion
  end
  CS->>CS: decrypt provider code
  CS->>G: POST token, grant_type=authorization_code, code, code_verifier, client secret (no transaction open)
  alt invalid_grant (code expired or used)
    CS->>DB: audit failed
    CS-->>BE: 422 invalid_completion, the user restarts
  else invalid_client or other configuration error
    CS-->>BE: 502 provider_error
  else 5xx, timeout, 429
    CS-->>BE: 503 provider_unavailable
  end
  G-->>CS: access token, refresh token, expires_in, granted scope, ID token
  CS->>CS: no refresh token or no ID token sub, 502 provider_error
  CS->>CS: external account from ID token (sub, email), aud and exp checked
  CS->>DB: connection of (user, OAuth client)?
  alt exists with another external sub
    CS->>DB: audit denied external_account_mismatch
    CS-->>BE: 409 external_account_mismatch, new tokens discarded
  else exists and is suspended
    CS-->>BE: 403 owner_suspended
  end
  CS->>CS: new data key, encrypt refresh token and access token (associated data with column and connection id)
  CS->>DB: one transaction: insert, or replace consent (old refresh token discarded, never revoked, R7), delegations, state to connection, event, audit success
  Note over CS,DB: event connection.created (new), connection.restored (was needs_reauth), connection.scopes_changed (scopes differ), none otherwise
  CS-->>BE: 200 connection (section 6.6), integrations[].satisfied per integration
  BE-->>B: 302 outcome page in the SPA
```

The return page answers with `Referrer-Policy: no-referrer` and loads no third-party resources, so the completion code does not leak; the code is in any case useless to anyone other than the initiating user.

**Provider code lifetime (V9: holds).** The provider code is exchanged only at completion, normally a few seconds after the callback. On Google, codes exchanged 30 seconds, 2, 5 and 6 minutes after consent were all accepted (14 November 2026), so the 5-minute completion window stays. Microsoft is checked with WP 4.1. A code rejected at completion answers `invalid_completion` and the user restarts the flow.

### 5.3 Synchronous call from the SPA

The backend obtains the token by presenting two proofs: its own service credential and the JWT of the user who is present. If the connection is missing, needs re-authorization or lacks scopes, the backend does not redirect: it answers `409` with the `authorize_url` Arcanum returned, the SPA starts flow 5.2 from the consent step, then repeats the call. Before an expensive operation such as an upload, the SPA asks for the connection status first.

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser
  participant E as Edge
  participant BE as Backend
  participant CS as Arcanum
  participant DB as Arcanum database
  participant G as Google

  B->>E: POST /files (cookie)
  E->>BE: request + user JWT
  BE->>BE: tenant and permission checks
  BE->>CS: POST /v1/tokens (integration, owner type user, return_url)
  CS->>DB: release paused for the instance or for the caller? (section 4.8)
  alt paused
    CS-->>BE: 503 release_paused
  end
  CS->>CS: integration among the caller's, owner.id absent or equal to JWT sub, min_ttl_seconds at most 1800, return_url among the caller's
  CS->>DB: connection of (JWT user, OAuth client), no lock
  alt no connection
    CS-->>CS: connection_required
  else status needs_reauth
    CS-->>CS: reauth_required
  else status suspended
    CS->>DB: audit denied
    CS-->>BE: 403 owner_suspended, no URL
  else granted scopes do not cover the integration
    CS-->>CS: insufficient_scope
  else active and covered
    CS->>CS: access token as in flow 5.4 (cache, or refresh under lease)
    CS->>DB: audit success
    CS-->>BE: 200 access_token, expires_at, scopes, connection_id, external_account
    BE->>G: Drive API call with the access token
    G-->>BE: 2xx
    BE-->>B: 201
  end
  opt connection_required, reauth_required or insufficient_scope
    CS->>DB: audit denied
    CS->>DB: pending state of (caller, user, integration, return_url) with at least 5 min left? (R12)
    alt found
      CS->>CS: reuse its authorize_url
    else none, and fewer than 10 pending states
      CS->>DB: new state (reusable), as in flow 5.2
    else 10 pending states
      CS->>CS: answer without authorize_url
    end
    CS-->>BE: 409 code, integration, authorize_url
    BE-->>B: 409 same code and authorize_url
    B->>G: flow 5.2 from the consent step, then callback and complete
    B->>E: repeat POST /files
  end
```

### 5.4 Background job and refresh

A job has no user JWT: it presents its own credential and the owner id, and must hold a delegation on the connection; the connection must not be `suspended`. A daily keep-alive refresh (WP 2.9) avoids expiry by inactivity and discovers revocations before a job fails. Each minute Arcanum refreshes up to 50 active connections whose last refresh is more than 24 hours old, oldest first, through the same single-flight and lease as a request (so a request that arrives meanwhile waits for it). Suspended and `needs_reauth` connections are skipped. A refresh the provider rejects as the user's matter moves the connection to `needs_reauth` and records the event, with no request made; any other failure leaves the connection `active`, is audited (`connection.keepalive`, actor `arcanum:keepalive`) and is tried again after one hour. A success writes no audit row and releases no token.

**Refresh without holding a lock during the provider call (R5).** No database transaction or row lock stays open while the service waits for the provider:

1. **Read without lock.** If the cached access token has at least the requested remaining life (5 minutes, or `min_ttl_seconds`), it is returned. This is the common path and takes no lock.
2. **Single-flight in the process.** Concurrent requests for the same connection in the same Arcanum process wait on one shared in-memory refresh, without using a database connection while they wait. The shared refresh keeps running if the first waiter goes away, for at most 60 seconds.
3. **Lease in the database.** The one request that refreshes takes a lease with a single statement in its own short transaction:
   `UPDATE connections SET refresh_lease_until = now() + interval '30 seconds', refresh_lease_id = $2 WHERE id = $1 AND status = 'active' AND (refresh_lease_until IS NULL OR refresh_lease_until < now()) RETURNING ...`
   If no row is returned, another process holds the lease, or the connection is no longer active: the request re-reads the row every 200 ms for at most the lease duration. It returns the new token as soon as it appears, the error of the new state if the state changed, and tries the lease again once it has expired. The lease covers more than one process (several workers, or a second node later).
4. **Provider call outside any transaction**, with a 10-second timeout, shorter than the lease.
5. **Write.** A second short transaction stores the encrypted tokens, clears the lease and updates `last_refresh_at`, but only if the lease is still the one this request took (`refresh_lease_id`). If the provider returned a new refresh token (always for Microsoft, sometimes for Google), it is stored in the same transaction, encrypted with a new data key. If the lease was lost meanwhile (expired during a slow call and taken by another request), the row is not overwritten, a warning is logged, and the token just obtained is still returned: it is valid.
6. **Crash in between.** The lease expires by itself after 30 seconds. For Microsoft the old refresh token stays valid when a new one is issued (section 10.1), so a lost write does not lose the connection.

```mermaid
sequenceDiagram
  autonumber
  participant JOB as Job
  participant CS as Arcanum
  participant SF as Single-flight (in process)
  participant DB as Arcanum database
  participant G as Google

  JOB->>CS: POST /v1/tokens (service token only, integration, owner type user, owner.id)
  CS->>CS: release pause, integration among the caller's, owner.id present (else 422 invalid_request)
  CS->>DB: connection of (owner.id, OAuth client), no lock
  alt no connection
    CS->>DB: audit denied
    CS-->>JOB: 403 delegation_required (no user to connect it)
  end
  CS->>DB: delegations of the connection
  alt no delegation for this caller and integration
    CS->>DB: audit denied
    CS-->>JOB: 403 delegation_required
  else suspended
    CS->>DB: audit denied
    CS-->>JOB: 403 owner_suspended
  else needs_reauth
    CS->>DB: audit denied
    CS-->>JOB: 409 reauth_required (no URL without a user)
  else scopes do not cover the integration
    CS->>DB: audit denied
    CS-->>JOB: 409 insufficient_scope
  end
  CS->>CS: unwrap data key, decrypt cached access token
  alt cached token has at least min TTL left
    CS->>DB: audit success
    CS-->>JOB: 200 access token
  else expired or too short
    CS->>SF: join the refresh of the connection
    Note over SF: concurrent requests in this process wait here, holding no database connection
    SF->>DB: take lease (single UPDATE ... RETURNING)
    loop no row returned: lease held elsewhere
      SF->>DB: re-read row every 200 ms, up to 30 s
      alt token written by the other holder
        SF-->>CS: that token
      else state no longer active
        SF-->>CS: error of the new state
      else lease expired
        SF->>DB: take lease again
      end
    end
    SF->>SF: unwrap data key, decrypt refresh token
    SF->>G: grant_type=refresh_token, client secret (no transaction open, 10 s timeout)
    alt 200
      G-->>SF: access token, expires_in, sometimes a new refresh token and scope
      opt new refresh token
        SF->>SF: new data key, encrypt the new refresh token
      end
      SF->>SF: encrypt access token
      SF->>DB: store tokens, clear lease, last_refresh_at, WHERE lease id is ours (short transaction)
      opt 0 rows: lease lost meanwhile
        SF->>SF: log warning, keep the token, row not overwritten
      end
      SF-->>CS: access token
      CS->>DB: audit success
      CS-->>JOB: 200 access token
    else invalid_grant, interaction_required, admin_policy_enforced
      G-->>SF: 400 error
      SF->>DB: one transaction: status needs_reauth, last_error, clear lease (if lease ours and active), event connection.needs_reauth
      CS->>DB: audit denied reauth_required
      CS-->>JOB: 409 reauth_required
    else invalid_client, unauthorized_client
      G-->>SF: 401 or 400 error
      SF->>DB: clear lease, last_error, state unchanged
      CS->>DB: audit denied provider_error
      CS-->>JOB: 502 provider_error (alert, configuration)
    else 5xx, timeout, 429
      SF->>DB: clear lease
      CS->>DB: audit denied provider_unavailable
      CS-->>JOB: 503 provider_unavailable (retry with backoff)
    end
  end
  JOB->>G: external API call with the access token
```

### 5.5 Failed refresh and re-authorization

1. The provider rejects the refresh (`invalid_grant`, `interaction_required`, `admin_policy_enforced`). The service moves the connection to `needs_reauth` at the first rejection (R11): the lease guarantees that no other refresh ran concurrently, so a second attempt would only receive the same answer.
2. The service records `connection.needs_reauth`, with `reason` equal to the provider code (`admin_policy` for `admin_policy_enforced`). The callers that can see the connection read it at their next poll of `GET /v1/events` (section 6.8); a job that asks for a token meanwhile receives `409 reauth_required` directly.
3. The backend pauses the jobs bound to the connection, without losing them, and notifies the user: banner in the SPA, e-mail with a direct link, reminders after 1, 3 and 7 days.
4. The user opens the link, signs in and repeats flow 5.2 on the same connection, with forced consent. The consent URL carries the connection's external e-mail as `login_hint`.
5. At completion the service checks that the external account (`sub`) is the same. If it differs it replaces nothing, discards the new tokens and answers `external_account_mismatch`; the connection stays `needs_reauth`.
6. The connection returns to `active` with the new refresh token; the service records `connection.restored` and the backend re-queues the paused jobs. Jobs must be idempotent.

```mermaid
sequenceDiagram
  autonumber
  participant U as User (browser, e-mail)
  participant E as Edge
  participant BE as Backend and jobs
  participant CS as Arcanum
  participant DB as Arcanum database
  participant G as Google

  Note over CS,G: flow 5.4 ends with invalid_grant
  CS->>DB: needs_reauth, event connection.needs_reauth (reason invalid_grant)
  loop every 30 s (section 6.8)
    BE->>CS: GET /v1/events?after=cursor
    CS-->>BE: events committed more than 5 s ago
  end
  BE->>BE: pause the jobs of the connection, store cursor in the same transaction
  BE->>U: banner in the SPA, e-mail with a direct link, reminders after 1, 3, 7 days
  U->>E: open the link (login of flow 5.1 if no session)
  E->>BE: request + user JWT
  BE->>CS: POST /v1/connections/authorize (or the authorize_url of a 409 reauth_required)
  CS->>CS: login_hint = external e-mail of the connection
  CS-->>BE: authorize_url
  BE-->>U: redirect to authorize_url
  U->>G: forced consent (prompt=consent)
  G-->>U: 302 callback
  U->>CS: GET /v1/oauth/callback
  CS-->>U: 302 return_url?completion=cmp_...
  U->>E: GET return_url
  E->>BE: request + user JWT
  BE->>CS: POST /v1/connections/complete
  CS->>G: exchange code (PKCE)
  G-->>CS: tokens, ID token
  alt same external sub
    CS->>DB: one transaction: replace consent, status active, last_error cleared, event connection.restored, audit
    CS-->>BE: 200 connection, status active
    BE-->>U: outcome page
    BE->>CS: GET /v1/events (next poll)
    CS-->>BE: connection.restored
    BE->>BE: re-queue paused jobs (idempotent)
  else other external account
    CS->>DB: audit denied external_account_mismatch
    CS-->>BE: 409 external_account_mismatch, nothing replaced
    BE-->>U: ask to choose the original account, jobs stay paused
  end
```

### 5.6 Revocation and offboarding

1. **Revocation by the user:** `DELETE /v1/connections/{id}` with the user's JWT. The service revokes the grant at the provider, deletes the connection with its encrypted data and delegations, and records `connection.revoked` with `reason: revoked_by_owner`.
2. **Revocation by a caller:** the same call without user JWT, by a caller with `may_revoke`; `reason: revoked_by_caller`. A user JWT of another user answers `owner_mismatch`.
3. **Offboarding:** the backend disables the user in Keycloak. Arcanum sees the change (section 4.3a) and suspends all their user-owned connections within about one minute, in every application: from that moment no token is released, not even to delegated jobs, and `connection.suspended` is recorded with `reason: owner_disabled`. When the user is deleted in Keycloak (seen within one minute if they were disabled first, within one hour otherwise), Arcanum revokes the connections with `reason: user_deleted`; after `suspension_max_days` of suspension, with `reason: suspension_expired`. The runbook therefore disables first and deletes later. The backend may still call `DELETE /v1/connections/{id}` with `may_revoke` to revoke at once. Tenant-owned connections stay.
4. **Revocation on the provider side:** the user removes access from their Google account page. The service finds out at the next refresh and follows flow 5.5.
5. **Revocation by an operator:** `arcanum admin connections revoke <id>` (section 4.8), with the same effect as point 1 and `reason: admin` in the event.

**If the provider cannot be reached** during a revocation, the connection is deleted all the same, because Arcanum can no longer use it, and the audit row says `provider_revoke_failed` so the grant can be removed at the provider later. If the connection's OAuth client is not configured (R37), no provider call is possible: the connection is deleted and the audit row says `provider_revoke_skipped`. A provider answer meaning "already revoked" (`invalid_token` at Google) counts as success. No retry queue is built in version 1.

```mermaid
sequenceDiagram
  autonumber
  participant BE as Backend
  participant CS as Arcanum
  participant DB as Arcanum database
  participant G as Google

  BE->>CS: DELETE /v1/connections/{id} (with the owner's JWT, or without, with may_revoke)
  CS->>DB: connection by id
  alt not found, or OAuth client outside the caller's integrations (R8)
    CS-->>BE: 404 connection_not_found (also on a repeated DELETE)
  else user JWT of another user
    CS->>DB: audit denied owner_mismatch
    CS-->>BE: 403 owner_mismatch
  else no user JWT and caller without may_revoke
    CS-->>BE: 401 invalid_user_token
  end
  CS->>CS: unwrap data key, decrypt refresh token
  CS->>G: POST revoke token (no transaction open)
  alt 200, or invalid_token (already revoked)
    G-->>CS: ok
  else unreachable, 5xx, other error
    G-->>CS: failure
    CS->>CS: log warning, outcome provider_revoke_failed
  end
  CS->>DB: one transaction: delete connection (delegations cascade), event connection.revoked (reason), audit with outcome
  CS-->>BE: 204
```

The Keycloak user-state sync of section 4.3a, which drives point 3, runs in the background of each Arcanum process:

```mermaid
sequenceDiagram
  autonumber
  participant CS as Arcanum (background)
  participant KC as Keycloak admin API
  participant DB as Arcanum database
  participant G as Google

  loop every disabled_interval (1 min), first run at start-up
    CS->>KC: client credentials of the sync client (view-users, scope kc-admin-api), cached until expiry
    loop pages of 100 until a short page
      CS->>KC: GET /admin/realms/R/users?enabled=false&briefRepresentation=true&first&max=100
      KC-->>CS: disabled users
    end
    CS->>DB: owners with connections among the disabled ids
    loop each such owner
      CS->>DB: one transaction: status_before_suspension = status, status suspended, suspended_at, lease cleared, event connection.suspended (owner_disabled), audit
    end
    CS->>DB: owners with suspended connections
    loop each suspended owner
      alt still disabled, suspended longer than suspension_max_days
        CS->>G: revoke, then delete as in the DELETE diagram (reason suspension_expired)
      else still disabled
        CS->>CS: nothing to do
      else no longer in the list
        CS->>KC: GET /admin/realms/R/users/{id}
        alt 404
          CS->>G: revoke, then delete (reason user_deleted)
        else enabled
          CS->>DB: one transaction: status = status_before_suspension, event connection.restored (owner_enabled, status in payload), audit
        else still disabled (changed meanwhile)
          CS->>DB: suspend as above
        end
      end
    end
    CS->>DB: keycloak_sync.last_disabled_check = now
    opt last full check older than full_interval (1 h), or sync run
      loop each owner with a connection, at most 10 per second
        CS->>KC: GET /admin/realms/R/users/{id}
        CS->>DB: revoke (404), restore (enabled) or suspend (disabled), as above
      end
      CS->>DB: keycloak_sync.last_full_check = now
    end
  end
  Note over CS,DB: an error stops the run, is logged, and the next tick retries. The last completed times feed the alert of section 4.3a
```

The same loop runs the hourly retention purge: events older than 7 days (raising the `purged_through` id of `events_retention`), `oauth_states` one day after expiry, audit rows older than `audit_retention_days`.

### 5.7 Per-application policy

| | Mandatory connection | On-demand connection |
| --- | --- | --- |
| When consent starts | Right after login, by automatic redirect | At the first feature that uses the integration |
| Without an active connection | The application shows only "Connect" | Everything works except the features that need it |
| With `needs_reauth` | Blocking reconnection screen, plus e-mail | Banner and e-mail; features disabled |
| With `suspended` | Not reachable: a disabled user cannot sign in | Same |
| Background jobs | Paused until reconnection | Only those using the integration are paused |

The policy lives in the application backend: Arcanum exposes the state, the backend decides what to block.

**Chained flow for the mandatory policy (decision 17).** Login and consent remain two flows, chained automatically: the page that needs the connection asks Arcanum for a token and, on `409`, redirects the browser straight to the `authorize_url`. The double step happens once per user: at first access the user picks the account and immediately sees the external-service consent, with no intermediate application screen. From the next login the connection already exists and no consent is shown (WP 0.7, shown on the provider mock). The consent URL of a first connection carries the user's verified e-mail as `login_hint`. On Google, with one account signed in, the hint makes Google skip the account chooser (V3, 14 November 2026); with two accounts signed in the case is still to run. If Google shows the chooser anyway, the cost is one extra click on first connection; the flow works either way. The Keycloak login page is a step of the chain because it offers Google and passkeys; with Google as the only method of an application, oauth2-proxy can send `kc_idp_hint=google` and skip it.

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser
  participant E as Edge
  participant KC as Keycloak
  participant G as Google
  participant BE as Backend
  participant CS as Arcanum

  B->>E: GET /app/ (no session)
  E-->>B: login of flow 5.1
  B->>KC: login page, user picks Google
  KC-->>B: 302 Google (login client, openid email profile)
  B->>G: account chooser, sign-in, login consent (first time)
  G-->>B: 302 Keycloak broker, then oauth2-proxy callback, cookie set
  B->>E: GET /app/ with cookie
  E->>BE: request + user JWT (email, email_verified)
  BE->>CS: POST /v1/tokens (drive-file, return_url)
  alt connection active
    CS-->>BE: 200 access token
    BE-->>B: application page
  else no connection (first access)
    CS->>CS: new state, login_hint = verified e-mail of the JWT
    CS-->>BE: 409 connection_required with authorize_url
    BE-->>B: 302 authorize_url (no application screen)
    B->>G: consent URL with login_hint
    alt one matching account signed in (V3)
      G-->>B: consent for drive.file directly
    else Google shows the account chooser
      G-->>B: chooser, then consent (one extra click)
    end
    G-->>B: 302 Arcanum callback
    B->>CS: GET /v1/oauth/callback
    CS-->>B: 302 return_url?completion=cmp_...
    B->>E: GET /connections/result
    E->>BE: request + user JWT
    BE->>CS: POST /v1/connections/complete
    CS-->>BE: 200 connection
    BE-->>B: 302 /app/
    B->>E: GET /app/
    E->>BE: request + user JWT
    BE->>CS: POST /v1/tokens
    CS-->>BE: 200 access token
    BE-->>B: application page
  end
```

### 5.8 Native apps with a platform sign-in

A native app may keep the sign-in of its platform, for example Android Credential Manager, which returns a Google ID token, instead of a browser login against Keycloak (decision 54). Keycloak still decides who may sign in. The session after that is the backend's own, because Keycloak issues no refresh token on this path (V16).

```mermaid
sequenceDiagram
  autonumber
  participant A as Native app
  participant P as Platform (Credential Manager)
  participant BE as Backend
  participant KC as Keycloak
  A->>BE: POST sign-in challenge (public)
  BE-->>A: nonce (single use, 5 minutes)
  A->>P: ID token for the login client, with the nonce
  P-->>A: Google ID token
  A->>BE: POST sign-in with the ID token
  BE->>BE: nonce unused? consume it (one transaction)
  BE->>KC: token endpoint, client <app>-login, grant jwt-bearer, assertion = ID token
  alt linked, enabled, no required action; signature, iss, aud, iat checked
    KC-->>BE: 200 access token (5 minutes), no refresh token, no session
    BE->>BE: read sub, discard the token, issue the native session
    BE-->>A: native access token (4 min 30 s) and refresh token
  else any check fails
    KC-->>BE: 400 invalid_grant
    BE-->>A: 401 (unlinked user: "sign in once on the web")
  end
  Note over A,BE: Later, at every refresh
  A->>BE: refresh token
  BE->>KC: GET /admin/realms/{realm}/users/{sub} as <app>-user-state (enabled answer cached 30 s at most)
  alt enabled
    BE-->>A: new tokens; the old refresh token is spent
  else disabled or 404
    BE->>BE: revoke the whole refresh family
    BE-->>A: 401
  end
```

- **Sign-in.** The app gets a single-use nonce from its backend. The endpoint is public, rate-limited, and the nonce lives at most 5 minutes. The app asks the platform for an ID token carrying the nonce and sends the ID token to the backend. The backend checks that the `nonce` claim names an unused nonce and consumes it in one transaction. It then sends the same string as the assertion of the JWT Authorization Grant (RFC 7523) of its confidential client `<app>-login`.
- **What Keycloak checks.** The signature with the provider's JWKS, the issuer, the audience, an `iat` at most 300 seconds old, and a user who exists, is linked to the identity provider, is enabled and has no required action. It answers with a 5-minute access token and no refresh token; the user gets no Keycloak session. The backend reads `sub` from that answer and discards the token.
- **Audience.** The app requests the ID token for the identity provider's own login client (on Android, `serverClientId`), in the same provider project as the native client. The identity provider accepts it with `allowClientIdAsAudience`. A custom audience (client attribute `oauth2.jwt.authorization.grant.audience`) replaces the default list and is not used.
- **Replay.** Google ID tokens have no `jti`, and Keycloak's `google` provider always allows an assertion to be reused. The backend's nonce is therefore the only replay control. Only the backend holds the secret of `<app>-login`.
- **Session.** The backend issues its own session bound to the Keycloak `sub`: an access token of at most 4 minutes 30 seconds and a refresh token that rotates at every use, stored hashed. Reuse of a spent refresh token revokes its whole family. Before each rotation the backend reads the user as `<app>-user-state` (`view-users` only, client scope `kc-admin-api`) and may cache an "enabled" answer for 30 seconds. A disabled or deleted user loses the family. A disabled user is so refused within 5 minutes 30 seconds, as in T5 (T21).
- **Allowlist** (decision 55). In a realm with an allowlist the grant still answers `200` for a linked, enabled user without the role, since it runs no flow (T23). The backend refuses such a sign-in: the role must be in `realm_access.roles` of the grant's token, which carries it through the scope mapping of `<app>-login`. Before each rotation it also reads the user's realm roles (`GET /admin/realms/{realm}/users/{sub}/role-mappings/realm/composite`, allowed by `view-users`) and treats a missing role as a disabled user. Without an allowlist neither check applies.
- **First sign-in.** The grant never creates or links a user. A new user signs in once on the web, where the first-broker-login flow creates the user (decision 45); until then the app shows that step. The migration of WP 1.7 links existing users.
- **Verification in the backend.** Realm JWTs go through the JWT middleware unchanged, with one issuer. The backend verifies its native sessions with its own code. It never adds itself as a second issuer of the middleware, and it never tries one verifier after the other has failed. An opaque session token, like the API tokens of WP 3.6, avoids the question.
- **Arcanum.** A native session is not a realm JWT, so it is never sent to Arcanum as `X-User-Token`; Arcanum would refuse it (R25). Connecting, completing a consent and changing delegations happen on the web. Work for a native request uses a delegation: a job, or a caller `<app>-native` with `requires_delegation: true` that the user delegates on the web like a job. A backend never uses a job's credential.
- **Offboarding.** Disabling the user (`../ops/offboard.sh`) ends the native sessions within 5 minutes 30 seconds. Ending the user's Keycloak sessions without disabling the user does not reach them.

---

## 6. Arcanum API contract

Version 1. Thirteen endpoints: ten for callers, one public for the OAuth callback, two operational.

### 6.1 Conventions

- **Base URL:** for callers, `http://arcanum:8443/v1` on the instance's internal Docker network (R24). The only public URL is the callback, `https://arcanum.<instance host>/v1/oauth/callback` (R26). Host names are placeholders. The version is in the path; backward-compatible additions do not change it.
- **Format:** JSON, UTF-8. Timestamps in RFC 3339, UTC. Opaque identifiers with a prefix (`conn_`, `evt_`, `cmp_`).
- **Realm:** never a parameter. An Arcanum accepts only tokens whose `iss` is the realm of its own instance (R25).
- **Tokens in responses:** always with `Cache-Control: no-store`. A caller may keep them in memory until 60 seconds before `expires_at`; it never writes them to disk or database.
- **Idempotency:** `PUT` and `DELETE` are idempotent in effect. A repeated `DELETE /connections/{id}` answers `404 connection_not_found`, because the revoked connection no longer exists (R30); the caller treats it as done. `POST /tokens` can be repeated without side effects. `POST /connections/complete` is single use: a repeated call with the same completion code returns the same connection if it was completed by the same user, and `invalid_completion` otherwise.
- **Limits:** per caller and per connection. Above the limit: `429` with `Retry-After`.

### 6.2 Authenticating calls

Each call carries up to two proofs. The caller API is reachable only from the instance's internal Docker network (R24): that limits who can try, it is not a proof.

| Proof | Header | How it is obtained | What the service verifies |
| --- | --- | --- | --- |
| Who is calling | `Authorization: Bearer <service token>` | Client-credentials grant of the caller on the realm of its own instance | Signature, issuer equal to the instance's realm, `aud` = `arcanum`, `azp` = id of a configured caller (R25) |
| For which user | `X-User-Token: <user JWT>` | The JWT the backend received with the request | Same issuer, signature, expiry, `aud` among the caller's `user_token_audiences`, no `act` claim |

| Endpoint | Service token | User JWT |
| --- | --- | --- |
| `GET /integrations` | Yes | No |
| `POST /connections/authorize` | Yes | Yes |
| `GET /oauth/callback` | No: protected by `state`; the only path routed from outside the instance | No |
| `POST /connections/complete` | Yes, the same caller that called `authorize` | Yes, of the user who called `authorize` |
| `POST /tokens` | Yes | Yes; or no, if the caller holds a delegation |
| `GET /connections`, `GET /connections/{id}` | Yes | No |
| `DELETE /connections/{id}` | Yes | Yes; or no, if the caller has `may_revoke` |
| `PUT`, `DELETE /connections/{id}/delegations/{caller}` | Yes | Yes, of the owner |
| `GET /events` | Yes | No |
| `GET /healthz`, `GET /readyz` | No | No |

Arcanum listens on two ports for callers and the outside, and on a third for metrics (section 9.10). The **public listener** serves `GET /oauth/callback`, `/healthz` and `/readyz`; Caddy routes only the callback to it (R24, T19). The **caller listener** is plain HTTP on the instance's internal Docker network, never published, and serves the caller API (and the health checks). The checks run in this order, before any endpoint logic:

```mermaid
sequenceDiagram
  autonumber
  participant BE as Backend or job
  participant KC as Keycloak (realm of the instance)
  participant CS as Arcanum caller listener
  participant JW as JWKS cache in Arcanum

  BE->>KC: client credentials grant (client id = caller id, secret), cached until near expiry
  KC-->>BE: service token (iss = realm, aud arcanum, azp = caller id)
  BE->>CS: request over the internal network, Authorization: Bearer service token, X-User-Token: user JWT (optional)
  CS->>JW: keys of the instance's realm (fetched from its JWKS URL, cached)
  CS->>CS: service token: signature (RS256, PS256, ES256), iss = the instance's realm, exp, aud contains arcanum, else 401 invalid_service_token
  CS->>CS: azp defined as a caller, else 401 invalid_service_token
  opt X-User-Token present
    CS->>CS: user JWT: signature with the same realm's keys, iss, exp, else 401 invalid_user_token
    alt act claim present
      CS->>CS: audit denied impersonation_not_allowed
      CS-->>BE: 403 impersonation_not_allowed
    end
    CS->>CS: aud among the caller's user_token_audiences, sub present, else 401 invalid_user_token
    CS->>CS: user = sub, e-mail kept only if email_verified (used as login_hint, never as identity)
  end
  CS->>CS: endpoint logic (flows 5.2 to 5.6)
```

The realm is never read from the request: a token of any other realm fails at the key or issuer check (T13; on the prototype it is refused as `unknown key id`).

### 6.3 Start a connection

`POST /v1/connections/authorize` returns the consent URL for an integration. It is also used to re-authorize and to add scopes.

```http
POST /v1/connections/authorize
Authorization: Bearer <service token>
X-User-Token: <user JWT>
Content-Type: application/json

{
  "integration": "drive-file",
  "owner": { "type": "user" },
  "return_url": "https://app1.example.ch/connections/result",
  "delegations": [
    { "caller": "app1-ingest", "integrations": ["drive-file"] }
  ]
}
```

```json
{
  "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?client_id=...&state=...&prompt=consent",
  "expires_at": "2026-11-13T10:25:00Z"
}
```

- `owner.type` is `user` (the JWT user) or `tenant`, with `owner.id`.
- `return_url` must be equal to one of the `return_urls` of the caller: same scheme, host, port and path, with no query or fragment (R9). Arcanum adds its own query parameters.
- `delegations` is optional (R3). Each `caller` must be in the calling caller's `may_delegate_to`; each integration must be among that caller's integrations and use the same OAuth client as the requested integration. Otherwise the whole request fails with `delegation_not_allowed`. The delegations are applied only when the connection is completed.
- The consent URL always carries `prompt=consent` (R7), so the provider always returns a refresh token, also when a grant already exists at the provider (for example after a connection was deleted only on the Arcanum side).
- The consent URL requests the integration's scopes plus `openid email`, so the token response carries an ID token naming the external account (`sub`, `email`). These identity scopes are fixed in the provider adapter, not configuration (R30). It also carries PKCE S256 and, for Google, `access_type=offline` and `include_granted_scopes=true`.
- `login_hint` is the external e-mail of the existing connection for that owner and OAuth client; for a first connection, the e-mail of the user JWT when `email_verified` is true; otherwise it is absent. It is a hint for the provider's account chooser (V3), never an identity check: `complete` checks the user (R1) and the external account.
- If a connection already exists for that owner and OAuth client, the consent updates it: it reactivates a `needs_reauth` connection or extends its scopes. A `suspended` connection cannot be re-authorized: the request fails with `owner_suspended`.
- `state` is single use and expires in 10 minutes. `authorize` always creates a new state; at most 10 pending states exist per (caller, user), above which it answers `429 rate_limited`.
- `owner.type: tenant` answers `422 invalid_request` until Phase 4.

### 6.4 OAuth callback

`GET /v1/oauth/callback?state=...&code=...` is the redirect URI of the instance. Each instance registers its own, `https://arcanum.<instance host>/v1/oauth/callback`, on its own OAuth clients (R26). It does not create the connection (R1). It checks `state`, keeps the provider code encrypted, and redirects the browser to the return URL with a completion code valid for 5 minutes:

```http
HTTP/1.1 302 Found
Location: https://app1.example.ch/connections/result?completion=cmp_7Qk2...
Referrer-Policy: no-referrer
```

If the consent did not succeed, there is nothing to complete and the callback marks the state used and redirects with `status=error&code=...`, where `code` is `consent_denied` (the provider returned `error`, or no code) or `state_expired`. If `state` is missing, unknown or already used, there is no return URL to trust: the callback answers `400` with a short HTML page asking the user to go back to the application and start again (R30). Every callback answer carries `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.

The parameters of the return URL are not proof of anything (R9): anyone can open the return URL with `status=error` or with an invented completion code. The backend shows the outcome only after `POST /connections/complete` has answered.

### 6.4a Complete a connection

`POST /v1/connections/complete` creates or updates the connection. It is called by the backend that serves the return URL, with the JWT of the user signed in in that browser (R1).

```http
POST /v1/connections/complete
Authorization: Bearer <service token>
X-User-Token: <user JWT>
Content-Type: application/json

{ "completion": "cmp_7Qk2..." }
```

The service checks, in this order:

1. the completion code exists, belongs to the calling caller, is not expired and has not been used; otherwise `invalid_completion`. A repeat of a completed code by the same user returns the same connection;
2. the JWT user is the user who called `authorize`; otherwise `owner_mismatch`. The provider code is discarded without being exchanged, the state is marked used, and an audit row is written;
3. the state is claimed with a single statement, so two concurrent calls cannot both exchange the code; the loser gets `invalid_completion`;
4. the code exchange with the provider succeeds, with the PKCE verifier. A code the provider rejects (`invalid_grant`: expired or already used) answers `invalid_completion`, and the user restarts the flow; a configuration error answers `provider_error`, an unreachable provider `provider_unavailable` (R30). The response must carry a refresh token and an ID token with `sub`; the ID token is read from the token-endpoint response over TLS, with audience and expiry checked and no signature check, as OpenID Connect Core 3.1.3.7 allows;
5. for an existing connection, the external account (`sub`) is the same; otherwise `external_account_mismatch` and the new tokens are discarded;
6. the existing connection is not `suspended`; otherwise `owner_suspended` (the owner was disabled after `authorize`) (R30).

On success it stores the connection, applies the requested delegations, and in the same transaction records `connection.created` (new connection), `connection.restored` (it was `needs_reauth`) or `connection.scopes_changed` (granted scopes differ); a repeated consent that changes nothing records no event. It answers `200` with the connection in the format of section 6.6. If the user granted only some scopes, the answer is still `200`: `integrations[].satisfied` is `false` for the integrations not covered, and the backend decides what to show.

When a refresh token is replaced by a new consent, the previous one is discarded, never revoked: at Google revoking it would revoke the whole grant, new token included (R7).

### 6.5 Get an access token

`POST /v1/tokens` returns a valid provider access token, refreshing it when needed.

```http
POST /v1/tokens
Authorization: Bearer <service token>
X-User-Token: <user JWT>
Content-Type: application/json

{
  "integration": "drive-file",
  "owner": { "type": "user" },
  "return_url": "https://app1.example.ch/connections/result"
}
```

```json
{
  "access_token": "ya29.a0Af...",
  "token_type": "Bearer",
  "expires_at": "2026-11-13T11:02:41Z",
  "scopes": ["https://www.googleapis.com/auth/drive.file"],
  "connection_id": "conn_01JCX5",
  "external_account": { "sub": "112233445566", "email": "anna@example.com" }
}
```

- **With a user JWT:** `owner.id` is omitted; the owner is the JWT user.
- **Without a user JWT (job):** `owner.id` is required (`invalid_request` otherwise) and the caller must hold a delegation on that connection for that integration. If no connection exists for that owner, the answer is `403 delegation_required`, not `409 connection_required`: with no user present there is nothing to connect (R30).
- A `suspended` connection releases no token, with or without a user JWT: `owner_suspended`. For a caller without delegation the delegation check comes first, so it learns nothing about the connection's state.
- The returned token has at least 5 minutes of remaining life; `min_ttl_seconds` asks for more, up to 1800 until OP4 sets the limits.
- The order of the checks, and the refresh behind them, are drawn in flows 5.3 and 5.4. Every answer, release or refusal, writes an audit row.
- `return_url` is optional. If present, and a user JWT is present, the errors `connection_required`, `reauth_required` and `insufficient_scope` already contain an `authorize_url`. While a `pending` state exists for the same caller, user, integration and return URL with at least 5 minutes left, its URL is returned again instead of creating a new state (R12); at most 10 pending states exist per (caller, user).

### 6.6 State, revocation, delegations

`GET /v1/connections?owner_type=user&owner_id=...&integration=drive-file` lists the connections visible to the caller, without tokens. The three filters are optional. The list is in id order and is paged: `limit` (default 200, at most 1000) and `after` (the `next_after` of the previous page); `next_after` is present only when more connections follow. A user JWT, if sent, plays no part: a backend that reconciles its state lists by owner or by integration. `integration` must be one of the caller's (`caller_not_allowed`).

**Visibility (R8).** A caller sees only the connections whose OAuth client is used by at least one of its integrations. The same rule applies to `GET /connections/{id}`, to `DELETE /connections/{id}` with `may_revoke`, and to the delegation endpoints. A connection outside it answers `404 connection_not_found`. Since an OAuth client is never shared between two applications (decision 53), a caller sees the connections of its own application only.

```json
{
  "connections": [
    {
      "id": "conn_01JCX5",
      "owner": { "type": "user", "id": "8f1c2a8e-..." },
      "oauth_client": "google-app1",
      "provider": "google",
      "status": "active",
      "granted_scopes": ["https://www.googleapis.com/auth/drive.file"],
      "external_account": { "sub": "112233445566", "email": "anna@example.com" },
      "integrations": [{ "id": "drive-file", "satisfied": true }],
      "delegations": [{ "caller": "app1-ingest", "integrations": ["drive-file"] }],
      "created_at": "2026-11-13T10:16:09Z",
      "last_refresh_at": "2026-11-13T10:16:09Z",
      "last_error": null
    }
  ]
}
```

`status` is one of `active`, `needs_reauth`, `suspended`; revoked connections are not listed.

| Call | Effect | Response |
| --- | --- | --- |
| `GET /v1/connections/{id}` | One connection, same format | `200` |
| `DELETE /v1/connections/{id}` | Revokes at the provider, deletes the connection with its encrypted data and delegations, records `connection.revoked` (flow 5.6). With a user JWT it must be the owner's; without one the caller needs `may_revoke` | `204`; `404` once deleted |
| `PUT /v1/connections/{id}/delegations/{caller}` with `{"integrations": ["drive-file"]}` | Creates or replaces a caller's delegation, with the owner present; same rules as `delegations` in `authorize` | `200` with the delegation |
| `DELETE /v1/connections/{id}/delegations/{caller}` | Removes the delegation, with the owner's JWT. Repeating it is not an error | `204` |
| `GET /v1/integrations` | Integrations the caller may use: `id`, `provider`, `scopes`, `owner_types`, in `{"integrations": [...]}` | `200` |

Delegations are normally granted at connection time (R3). `PUT` is for changes later, for example when the application adds a new job, and always requires the owner's JWT.

### 6.7 Errors

Every error is an `application/problem+json` document with a stable `code` field on which the caller decides.

```json
{
  "type": "https://arcanum.example.ch/errors/connection_required",
  "title": "Connection required",
  "status": 409,
  "code": "connection_required",
  "integration": "drive-file",
  "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?client_id=...&state=..."
}
```

| HTTP | `code` | Meaning | What the caller does |
| --- | --- | --- | --- |
| 401 | `invalid_service_token` | Service token missing, expired, from an issuer other than the instance's realm, or of a caller that is not configured | Renews the service token; if it persists, configuration error |
| 401 | `invalid_user_token` | User JWT missing where required, expired or with a non-allowed audience; also `DELETE` without user JWT by a caller without `may_revoke` | Has the user repeat the request |
| 403 | `caller_not_allowed` | The integration is not among the caller's | Configuration error: alert |
| 403 | `owner_mismatch` | The JWT user is neither the owner nor an authorized member, or is not the user who started the consent | Denies the operation |
| 403 | `owner_suspended` | The owner of the connection is disabled in Keycloak | Treats as offboarded; no retry, no user notification |
| 403 | `delegation_required` | Call with no user JWT and no delegation, or with no connection for that owner (R30) | Asks the owner for the delegation, or for the connection |
| 403 | `delegation_not_allowed` | Requested delegation to a caller outside `may_delegate_to`, or for an integration that caller does not have | Configuration error |
| 403 | `impersonation_not_allowed` | The user JWT carries the `act` claim | Denies the operation |
| 403 | `return_url_not_allowed` | Return URL not exactly equal to one of the caller's `return_urls` | Configuration error |
| 404 | `connection_not_found` | Connection does not exist or is outside the caller's visibility | No retry |
| 409 | `connection_required` | No connection for that owner and integration, with a user JWT | Starts the connection flow |
| 409 | `reauth_required` | Connection is in `needs_reauth` | Starts re-authorization; pauses jobs |
| 409 | `insufficient_scope` | The connection exists but does not cover the integration's scopes | Starts incremental consent |
| 409 | `external_account_mismatch` | Re-authorization with an external account different from the connection's | Asks the user to choose the original account |
| 422 | `invalid_completion` | Completion code unknown, expired, already used, or issued to another caller; or the provider rejected the code at the exchange (R30) | Shows "please try again" and restarts the flow |
| 410 | `cursor_expired` | `GET /events` with a cursor older than the 7-day retention | Reconciles with `GET /connections`, then restarts reading without a cursor |
| 422 | `invalid_request` | Invalid body or parameters | Fixes the request |
| 429 | `rate_limited` | Limit exceeded (OP4): `requests`, `tokens`, `authorize`, `pending_states` (10 per caller and user in `authorize`) or `refresh` (the connection used its provider refreshes and the cached token has under a minute left); the document names it in `limit`. A request that is limited is not a decision on a token, so it writes no audit row; it is counted | Retries after `Retry-After`, which is the time until the bucket has a place (600 s for `pending_states`) |
| 502 | `provider_error` | The provider answered with an error not related to the user, for example `invalid_client`, or a code exchange returned no refresh token or no ID token | Alert to the team; no user notification |
| 503 | `provider_unavailable` | Provider unreachable, timeout, 5xx | Retries with backoff; the connection stays `active` |
| 503 | `release_paused` | An operator has paused token release, for the whole instance or for the caller (section 4.8) | As `provider_unavailable`: retries with backoff; no user notification |
| 503 | `oauth_client_not_configured` | The connection, or the consent being completed, names an OAuth client that is not in Arcanum's configuration (R37); the connection is `suspended` | Alert to the team: an operator puts the client id back or revokes the connection; no user notification |

How the service maps provider responses at refresh time:

| Provider response | Outcome |
| --- | --- |
| `invalid_grant`, `interaction_required` | `needs_reauth` at once, with `reason` equal to the provider code (R11) |
| `admin_policy_enforced` (Google Workspace) | `needs_reauth` with `reason: admin_policy` |
| `invalid_client`, `unauthorized_client`, any other 4xx | `provider_error`; the connection does not change state; `last_error` keeps the code. After a client-secret rotation, `invalid_client` means Arcanum still uses the disabled secret: a configuration error, never `needs_reauth` (V14) |
| 5xx, timeout, 429 | `provider_unavailable`; retry with backoff |

At revocation (flow 5.6), Google's `invalid_token` means the grant is already gone and counts as success; any other failure is recorded as `provider_revoke_failed` and the connection is deleted all the same.

### 6.8 Events

Arcanum records an event in the `events` table, in the same transaction as the change it describes. Callers read events with `GET /v1/events`; Arcanum never sends them (R21, decision 36).

```http
GET /v1/events?after=evt_000000000001A4&limit=100
Authorization: Bearer <service token>
```

```json
{
  "events": [
    {
      "id": "evt_000000000001A5",
      "type": "connection.needs_reauth",
      "occurred_at": "2026-11-13T10:50:00Z",
      "connection": {
        "id": "conn_01JCX5",
        "owner": { "type": "user", "id": "8f1c2a8e-..." },
        "oauth_client": "google-app1",
        "status": "needs_reauth",
        "integrations": ["drive-file"]
      },
      "reason": "invalid_grant"
    }
  ],
  "next_cursor": "evt_000000000001A5",
  "has_more": false
}
```

| Type | When | Expected backend reaction |
| --- | --- | --- |
| `connection.created` | First successful consent | Unlocks features. Delegations requested in `authorize` are already in place (R3) |
| `connection.scopes_changed` | Incremental consent, or scopes granted only in part | Updates available features |
| `connection.needs_reauth` | Refresh rejected | Pauses jobs; notifies the user |
| `connection.suspended` | Owner disabled in Keycloak (R4) | Pauses jobs; no user notification |
| `connection.restored` | Re-authorization succeeded, or owner re-enabled | Re-queues paused jobs |
| `connection.revoked` | Revocation, including user deletion in Keycloak, a suspension longer than `suspension_max_days`, or an operator (`reason: admin`, section 4.8) | Cancels jobs; updates the UI |

- **Visibility.** A caller reads only the events of connections it can see (R8, section 6.6). Events never leave the instance: each Arcanum holds only its own (R23).
- **Polling.** Every 30 seconds by default; any interval between 10 and 60 seconds is allowed. `limit` is at most 100; while `has_more` is `true` the caller reads again at once.
- **Cursor.** The cursor is the id of the last event read, and ids increase. `after` omitted starts from the oldest retained event. `next_cursor` is the id of the last event returned, or the `after` value when none is returned (`null` when neither exists). A cursor lower than the highest id removed by the retention answers `410 cursor_expired`; a cursor equal to it is valid, since nothing was missed (R30).
- **Reasons.** `reason` is present on `needs_reauth` (the provider code: `invalid_grant`, `interaction_required`, `admin_policy`), `suspended` (`owner_disabled`), `restored` after a re-enable (`owner_enabled`) and `revoked` (`revoked_by_owner`, `revoked_by_caller`, `user_deleted`, `suspension_expired`, `admin`). A `connection.restored` after a re-enable carries the state the connection returned to in `connection.status`: `active`, or still `needs_reauth` (R30).
- **No skipped events.** An id taken from a sequence can commit after a higher one. Two rules prevent a reader from passing it: every Arcanum transaction is limited to 2 seconds (`transaction_timeout` on the database role), and `GET /events` returns only events committed more than 5 seconds ago.
- **On the caller side.** The backend stores the cursor in its own database, in the same transaction as the job changes the event causes, so a crash neither loses nor repeats an event. A backend that lost events moves its cursor back.
- **Retention.** 7 days (OP5).
- **Order and state.** Events are returned in id order. `occurred_at` is authoritative; the current state is read with `GET /v1/connections/{id}`.
- **Latency.** At most about 35 seconds. Nothing depends on it: jobs learn the state directly from `POST /tokens` (`409` or `403`) whenever they ask for a token, and `needs_reauth` notifications are e-mails over days.

```mermaid
sequenceDiagram
  autonumber
  participant BE as Backend (event poller)
  participant BDB as Backend database
  participant CS as Arcanum
  participant DB as Arcanum database

  loop every 30 s (10 to 60 allowed)
    BE->>BDB: read stored cursor
    BE->>CS: GET /v1/events?after=cursor&limit=100 (service token)
    alt after not an event id, or limit outside 1 to 100
      CS-->>BE: 422 invalid_request
    end
    CS->>DB: highest purged id (events_retention)
    alt cursor lower than it
      CS-->>BE: 410 cursor_expired
      BE->>CS: GET /v1/connections, reconcile jobs, then read again without cursor
    end
    CS->>DB: events on the OAuth clients of the caller's integrations (R8), id after cursor, committed more than 5 s ago, by id, limit + 1
    CS-->>BE: 200 events, next_cursor, has_more
    loop each event
      BE->>BDB: one transaction: job changes (pause, re-queue, cancel) and new cursor
    end
    opt has_more
      BE->>CS: read again at once
    end
  end
```

### 6.9 End-to-end example: synchronous upload

1. The SPA calls `POST /files` on the backend with the cookie; oauth2-proxy adds the JWT.
2. The backend calls `POST /v1/tokens` with the service token, the user JWT and `{"integration": "drive-file", "owner": {"type": "user"}, "return_url": "..."}`.
3. **Case A:** it receives `200` with `access_token`. It uploads the file to Drive with that token and answers `201` to the SPA.
4. **Case B:** it receives `409 connection_required` with `authorize_url`. It answers the SPA with `409`, the same `code` and the same URL.
5. The SPA sends the browser to the URL. After consent the browser returns to `return_url` with a completion code; the backend calls `POST /v1/connections/complete` with the user JWT, receives `200`, and redirects to the SPA.
6. The SPA repeats `POST /files`. Case A now applies.

---

## 7. Security

Keycloak is the most critical component: it holds everyone's identities, and a token it signs is accepted by the Arcanum of that realm. Each Arcanum holds the external credentials of one instance only (R23). A compromised backend remains serious but does not yield refresh tokens.

### 7.1 Threat model

| Compromised component | What the attacker gets | What the attacker does not get | Mitigations |
| --- | --- | --- | --- |
| Keycloak | Tokens for any user of any realm | External refresh tokens in clear | Admin console not exposed; MFA for administrators; fast updates; separate audit in Arcanum |
| One Arcanum | Refresh tokens of its instance; read access to the users of its realm (sync client, R4); the client secrets of its instance's OAuth clients | Tokens, keys or client secrets of any other instance; user sessions and identities; ability to change users | Minimal surface; one master key and one set of OAuth clients per instance; master key outside the database; minimal scopes; revocation at the providers; sync client limited to `view-users`; admin socket not reachable from the network |
| One backend | Its instance's data; short-lived access tokens for present users and for its jobs' delegations; the events of connections it can see | Refresh tokens; connections and events of other instances or outside its visibility | User-JWT check; consent completion bound to the initiating user; delegations; single trusted issuer; caller API not reachable from outside the instance; rate limits; alert on anomalous requests |
| oauth2-proxy or Redis | Active sessions of one application and their JWTs | Tokens of other applications; external tokens | Short sessions; one proxy per application; the backend does not trust its headers |
| A backend with native sessions (section 5.8) | Its session-signing key or session store: sessions for any user of that application until the key is rotated; read access to the users of its realm (`<app>-user-state`) | Realm JWTs; anything at Arcanum beyond its delegations, since Arcanum refuses its sessions | Signing key sealed outside the database; native access tokens of at most 4 minutes 30 seconds; refresh rotation with family revocation; user-state check at every refresh; `view-users` only |
| MCP server or a job | Actions within its own delegations | Non-delegated connections | One credential per caller; no token forwarding |
| Arcanum database or its backup | Encrypted refresh tokens | Clear text, without the master key; with write access, a way to make Arcanum release a refresh token | Envelope encryption with associated data bound to the column and the connection; key never in the backup; versioned keys with rotation |
| A user's browser, through a forwarded consent link | Nothing: the consent cannot be completed in another user's session | A connection on the victim's external account | Two-step completion bound to the initiating user (R1) |

### 7.2 Rules the code must respect

- Arcanum rejects a user JWT carrying the `act` claim.
- No automatic account linking on e-mail alone, neither in Keycloak nor in the service. Identity is (`iss`, `sub`); e-mail is an attribute. In Keycloak this is the first-broker-login flow with only "Create User If Unique" (decision 45). In Arcanum the verified e-mail is used only as `login_hint`.
- oauth2-proxy checks the `nonce` of every ID token, including refreshed ones; the "Nonce backwards compatible" mapper on each browser client keeps it there (decision 44). `insecureSkipNonce` is the fallback only if the mapper is removed from Keycloak.
- The oauth2-proxy cookie secret is passed through the environment, not `--cookie-secret-file` (defect of v7.12.0, decision 48).
- Single-use `state` and PKCE on every consent flow; the return URL is always equal to an entry of the caller's list (exact match, no prefix, no query).
- The provider code is exchanged only after `POST /connections/complete` has proved that the signed-in user is the one who started the flow (R1).
- Parameters received on the return URL are never shown to the user as an outcome before completion has answered (R9).
- No database transaction or lock is held during a call to a provider (R5).
- Every encrypted value carries associated data naming its column and connection (R6).
- No admin command, log line or metric ever contains a token; the admin socket is never exposed on a network port (R20).
- Every Arcanum database transaction is shorter than 2 seconds, enforced by the database role (R21).
- A Google refresh token replaced by a new consent is discarded, never revoked (R7).
- On re-authorization the external account must be the same.
- Login never requests `access_type=offline`: Google allows 100 refresh tokens per account per client and silently invalidates the oldest.
- Google apps must be published to production: in "Testing" status refresh tokens expire after 7 days.
- Microsoft clients are registered as confidential "web" clients: refresh tokens for SPA-type redirects last 24 hours instead of 90 days.
- In a realm with an allowlist (decision 55), the backend of a native app refuses a sign-in whose grant token lacks the role, and a refresh for a user who no longer holds it. Keycloak's grant does not check the role.
- A native sign-in (section 5.8) uses the JWT Authorization Grant with the identity provider's own client id as audience, never a custom audience, and assertions at most 300 seconds old. The backend's nonce is single-use and consumed before the grant.
- Session cookies are host-only with the `__Host-` prefix and `SameSite=Lax`; one hostname per application; no shared cookie domain. `Strict` is not used: the return from the provider's consent page is a cross-site navigation and would arrive without the session cookie (R9).

### 7.3 Accepted risks

- **Same JWT forwarded.** The service accepts the backends' audience, so the audience check is weaker. The caller credential and the single trusted issuer compensate. Token exchange is to be re-evaluated later (decision 13).
- **External access tokens cannot be shortened.** A Google token that left the service is valid for about an hour. Proxy mode for sensitive scopes is to be re-evaluated later (decision 15).
- **One single point.** A stop of Keycloak affects all instances; it starts as a single node with tested backups (decision 22). A stop of an Arcanum affects its own instance only.
- **Secrets on every instance host.** Each host holds its Arcanum master key, its provider client secrets and its sync-client secret. Whoever controls a host controls that instance's connections, and only those (decision 42). We operate every host (OP11).
- **No TLS on the caller API.** Callers reach Arcanum over the instance's internal Docker network without TLS (R24). A process inside that network could read access tokens in transit; refresh tokens never travel.
- **No fleet view.** Audit, connection states, metrics and operator commands are per instance. This is accepted (OP12, closed).
- **One-hour window for a deletion without disable.** A user deleted in Keycloak without being disabled first keeps their connections usable for up to one hour (section 4.3a). The offboarding runbook always disables first; a disable takes effect within about one minute.
- **Events arrive up to about 35 seconds late** (section 6.8). Token requests always see the current state, so no token is released because of the delay.
- **The provider code waits up to 5 minutes encrypted in Arcanum** before the exchange (R1). It is useless without the PKCE verifier, which never leaves Arcanum.
- **Backend-issued native sessions** (section 5.8, decision 54). For a native app that keeps a platform sign-in, the backend issues and verifies its own session after Keycloak allowed the sign-in. A leak of its signing key lets an attacker forge sessions for that application only; Arcanum still refuses them.
- **Replay of platform ID tokens** (section 5.8). Keycloak cannot enforce single use of Google ID tokens, which have no `jti`. The backend's single-use nonce is the only replay control; the assertion age is limited to 300 seconds.
- **Native sessions ignore the end of Keycloak sessions** (section 5.8). Only disabling the user ends them, within 5 minutes 30 seconds, as for browser sessions.
- **Users outside the allowlist exist in the realm** (decision 55). The first federated login of anyone creates a user, who is denied and gets no session. The realm therefore holds those who tried; the native grant accepts them, so the backend's role check is the control for native apps.
- **Native clients never act at Arcanum as a present user** (section 5.8). Consent, completion and delegation changes need the web.

---

## 8. Decisions, deferred items and open points

### 8.1 Decisions

Numbers are stable; withdrawn decisions (6, 20, 24, 32) are left out. All decisions are approved (version 1.4).

| # | Decision |
| --- | --- |
| 1 | Keycloak as OIDC broker; backends are resource servers that always verify a JWT |
| 2 | A single Keycloak for all instances |
| 3 | One realm per instance |
| 4 | oauth2-proxy for browser sessions, one per application, sessions in Redis |
| 5 | Arcanum is a custom-built connections service; Nango is not used (reasons in 10.5) |
| 7 | Generic product: applications, integrations and callers by configuration |
| 8 | Providers in the first years: Google and Microsoft only |
| 9 | Separate OAuth clients per application, one set per instance (decision 41); never shared between applications (decision 53) |
| 10 | Connections have an owner: the user as the main case, the tenant where needed |
| 11 | MCP servers and jobs are generic callers of the same APIs |
| 12 | Master key in a Docker secret; OpenBao excluded |
| 13 | In Phases 1–2 the backend forwards the same JWT; token exchange towards the service to be re-evaluated |
| 14 | Token exchange between MCP server and backend in Phase 3 |
| 15 | No proxy mode in Phases 1–2; to be re-evaluated |
| 16 | Impersonation in a later phase; Zitadel not evaluated for now |
| 17 | Where the connection is mandatory, login and consent stay two flows chained automatically. No external scopes in Keycloak login and no token import from Keycloak |
| 18 | No existing connection to migrate: every user gives consent at first connection |
| 19 | First integration: Drive with the `drive.file` scope only. Scopes live in configuration, never in code |
| 21 | Login by e-mail code is desirable, not binding: Keycloak offers none natively (V5), so the project starts without it |
| 22 | Keycloak runs on a single node with tested backups; redundancy to be evaluated later |
| 23 | The OAuth callback does not create the connection; the caller completes it with the initiating user's JWT (R1) |
| 25 | Delegations are requested in `authorize` and applied at completion; `may_delegate_to` limits which callers a caller may delegate to (R3) |
| 26 | Arcanum follows user state in Keycloak: disabled users' connections are suspended, deleted users' revoked (R4), by polling (decision 37) |
| 27 | Refresh uses a lease column and in-process single-flight; no lock during provider calls (R5) |
| 28 | Associated data include column and connection id; master keys are versioned and rotated by re-wrapping data keys (R6) |
| 29 | Consent always uses `prompt=consent`; replaced Google refresh tokens are not revoked (R7) |
| 30 | A caller sees only connections on the OAuth clients of its integrations (R8) |
| 31 | In version 1, one external account per (owner, OAuth client). Two Google accounts on the same application are not supported; supporting them later adds an account selector to the contract (R13) |
| 33 | No retry on `invalid_grant` (R11) |
| 34 | Arcanum is written in Go: one process, standard library first, few third-party dependencies. The JWT middleware is a Rust crate and an npm package, tested against one black-box contract suite (R19). Arcanum has no client library: backends call the REST API, described by an OpenAPI file (decision 52) |
| 35 | Operator actions go through an admin API on a Unix socket, driven by `arcanum admin`; no web console; no command shows a token; four commands in version 1 (R20) |
| 36 | Events are pulled by callers with `GET /v1/events`; no push, no signature, no events secrets (R21) |
| 37 | Arcanum follows user state by polling the Keycloak admin API (disabled users every minute, each owner every hour); no admin events; sync client with `view-users` only (R22) |
| 38 | One Arcanum per instance, in the instance's Compose file, with its database on the instance's Postgres. Keycloak stays central (R23) |
| 39 | The caller API listens on the instance's internal Docker network only; no mutual TLS (R24) |
| 40 | One trusted issuer per Arcanum; no realm in data or configuration; return URLs on the caller; data keys wrapped by the instance's master key (R25) |
| 41 | One redirect URI and one set of OAuth clients per instance, in the same provider project, with callback hosts under a domain we own (R26). The provider side is checked by V15 |
| 42 | One master key per instance, generated at onboarding and held in separate custody per instance; a key is never copied to another instance (R23) |
| 43 | One configuration template plus a values file per instance; operations are per instance, with scripted onboarding, upgrade and decommissioning (R27) |
| 44 | Every browser client in the realm template has the Keycloak mapper "Nonce backwards compatible", so a refreshed ID token keeps the nonce oauth2-proxy requires. `t-refresh-nonce.sh` runs on every Keycloak or oauth2-proxy upgrade; if the mapper disappears, oauth2-proxy falls back to `insecureSkipNonce` |
| 45 | The realm template uses a first-broker-login flow with only "Create User If Unique": no linking by e-mail. The migration of WP 1.7 pre-creates the links of existing users |
| 46 | Passkeys are enabled through the whole passwordless WebAuthn policy (the admin API ignores the switch alone), with a per-realm RP entity name, because all realms on one Keycloak host share the RP ID |
| 47 | No back-channel logout (V6): session end relies on 5-minute access tokens, `cookie_refresh` of 4 minutes and deletion of the Redis sessions (WP 1.10). With the 30-second leeway of the JWT middleware, a disabled user is refused everywhere within 5 minutes 30 seconds (T5) |
| 48 | The oauth2-proxy cookie secret is passed through the environment (v7.12.0 defect with `--cookie-secret-file`) |
| 49 | MCP in Phase 3 follows the fallback of V4: pre-registered MCP clients, and an optional client scope with an audience mapper per MCP server; no Client ID Metadata Documents, no `resource` parameter |
| 50 | OAuth client secrets are read by Arcanum at start-up and rotated by overlap: add at the provider, deploy, restart, disable the old one, delete it. Refresh tokens survive (V14). `revoke-all` is not needed in version 1 |
| 51 | Arcanum, its realm template and its shared modules are built and verified as a product in this repository, on the prototype with the provider mock and Google test clients. The consuming project receives them at handover (milestone MH); its backends, SPA, production Google project and instances are integration work done with its team (section 9.2) |
| 52 | Arcanum has no client library. The contract is an OpenAPI 3.1 file, checked against the service in CI (WP 2.11); backends add no dependency for it and write their own HTTP calls, by hand or generated. Behaviour that a library would have held (token cache, `409` mapping, completion, event cursor, retry on `invalid_client`) is a rule in the integration guide (R33) |
| 53 | An OAuth client is never shared between two applications (OP7). A connection therefore belongs to one application, and removing a user from one application is the revocation of that application's connections: the backend calls `DELETE /v1/connections/{id}` with a caller that has `may_revoke`, and the delegations go with the connection. Removal from one tenant does not touch Arcanum: the connection is the user's, and the backend stops using it for that tenant. Each backend runs a daily orphan check over `GET /v1/connections` (paged with `after`), also after a restore (OP2) |
| 54 | A native app that keeps its platform sign-in signs in through the JWT Authorization Grant of a confidential `<app>-login` client, then holds a session issued by its backend, which checks the user's state in Keycloak at every refresh (section 5.8). Keycloak never holds that session: the grant's session is transient and Standard Token Exchange cannot turn it into one with a refresh token (V16). Arcanum keeps one trusted issuer; native clients use it through delegations only |
| 55 | A realm may have an allowlist: only users holding one realm role sign in (`allowlist` in the values of the realm template). Every identity provider runs the post-login flow "allowlist gate": a conditional sub-flow with "Condition - user role" (negated) and "Deny access", then "Allow access", which a flow needs when the sub-flow is skipped. A user without the role is still created by the first-broker-login flow (decision 45) but gets no session; an operator gives the role after that first attempt. The JWT Authorization Grant runs no flow and accepts that user (T23), so the backend of a native app checks the role: in `realm_access.roles` of the grant's token, through a scope mapping of `<app>-login` on the role, and in the user's realm roles at every refresh (section 5.8). Taking the role away stops federated and native sign-ins, but a passkey login runs the browser flow, which has no gate: removing a user from the allowlist is therefore disabling them (`../ops/offboard.sh`). Rejected: a gate in the browser flow (a copy of the built-in flow to follow at every upgrade, for a user who can only reach it after holding the role); pre-created users linked on e-mail (decision 45); the allowlist in oauth2-proxy (native apps do not pass through it) |

Decision 38 rests on two assumptions: the instances are few, and we operate every host (OP11).

### 8.2 Open points

Owners are roles, to be assigned to people. Each point has a recommended resolution for the owner to confirm. OP8–OP10 became decisions 34–37, OP7 decision 53.

| # | Point | Recommended resolution | Owner | Gate |
| --- | --- | --- | --- | --- |
| OP1 | **Tenant membership** for tenant-owned connections: a signed claim in the JWT, or a statement by the backend. A full tenant list in every JWT does not scale for fiduciary users (R17) | Backend statement, with five controls: a user JWT is still required; tenant owner ids namespaced by the caller's application (`<application>:<tenant id>`, prefix set by Arcanum); explicit opt-in per caller (`may_assert_tenant_membership`); audit of acting user and tenant, with an alert above 20 tenants per user per hour; the integration guide requires the backend to call Arcanum with a tenant owner only after its own permission check, and each backend covers this with a test. Fallback if the security owner requires a claim: Keycloak Organizations with one organization per token (V12) | Security owner | Before WP 4.3 |
| OP2 | **Recovery objectives** of Keycloak (central) and of each Arcanum database (on the instance's Postgres) | RPO 5 minutes (continuous WAL archiving, 35 days of point-in-time recovery); RTO 2 hours for Keycloak, 4 hours for Arcanum, the slowest step being the retrieval of the master key from custody. After a restore, token release stays paused until a Keycloak sync has run and the backends have re-applied the removals of the lost window (OP7 orphan check) | Operations lead | Before WP 1.11 and 2.16; gate for M1 and M2 |
| OP3 | **Rotation of the other secrets**: provider client secrets (per instance), Microsoft credentials (24 months at most), Keycloak caller and sync-client secrets | Overlap rotation for each type. Google: decision 50. Microsoft: prefer a certificate credential, with an expiry alert 30 days ahead. Keycloak client secrets: rotation policy with a 24-hour grace period (V10). One drill per secret type before M2 | Operations lead | M2 |
| OP4 | **Rate-limit values** | In-process token buckets, overridable per caller: `POST /tokens` 50 per second per caller (burst 100); provider refreshes per connection 3, refilled 1 every 5 minutes, cached token returned above it; `min_ttl_seconds` at most 1800 (as in the spike); 32 concurrent provider calls per provider; `authorize` 10 per minute per (caller, user), at most 10 pending states; 500 requests per second per process. Alerts against a weekly baseline, and on any `429` in production. Validated by the load test of WP 2.18 at 5 × the expected peak | Tech lead | WP 2.10 |
| OP5 | **Data protection and contracts.** (a) audit rows after a user is deleted; (c) Google brand verification needs a public privacy policy and home page; (d) records of processing. (b) is withdrawn by decision 38: tokens stay in the customer's instance; the data processing agreement lists Arcanum among the instance's components | (a) legitimate interest for 400 days; on user deletion the user id in audit rows is replaced by a keyed hash. (c) privacy policy on a domain verified in the Google project, stating which Drive data is used (`drive.file`), why, that it is not stored, how to revoke, and compliance with the Google API Services User Data Policy. (d) two entries, Keycloak authentication and Arcanum delegated access, and a short impact screening for Arcanum | Security owner, with the data protection officer | (c) at the start of integration, before WP 2.15; (a), (d) before M2 |
| OP6 | **Consent started from MCP or CLI.** Completing a consent needs a browser session on the application (R1) | Agents and the CLI receive a stable connect link on the application (`/connect/<integration>?ref=…`, valid 24 hours), never the provider URL. The page shows the signed-in user and a "Connect" button (`POST` with CSRF token), then runs flow 5.2; the outcome page tells the user to go back to the agent. MCP tool error with `isError` and the link; URL-mode elicitation where the client supports it (V11). The CLI polls the connection state through the backend. No change to Arcanum | Product owner, with the tech lead | WP 3.4 |
| OP7 | **Removal from one application only.** Disabling in Keycloak suspends connections in every application; removal from one application or tenant does not involve Keycloak | **Closed** 18 November 2026: decision 53. No change to the service; the procedure and the orphan check are rules of the integration guide; T12 has a removed-user case | Tech lead | — |
| OP11 | **Who operates the instance hosts** | **Closed** 15 November 2026: we operate every host. If a customer ever operates one, the point reopens for that instance: its own provider project, or no Arcanum | Operations lead | — |
| OP12 | **Fleet view** | **Closed** 15 November 2026: not needed; audit, metrics and operator commands stay per instance | Operations lead | — |

### 8.3 Behaviours verified in the prototype

Outcomes as of 16 November 2026; evidence in `phase0-verification.md`. V10–V12 come with the recommendations of OP3, OP6 and OP1.

| # | Behaviour | Outcome | Consequence or fallback |
| --- | --- | --- | --- |
| V1 | The JWT that oauth2-proxy forwards carries the backend's audience (Keycloak audience mapper) | **Holds** (`t-browser.sh`) | Audience mapper per browser client in the realm template |
| V2 | Caddy `forward_auth` with `copy_headers` does not let a client-supplied header of the same name through | **Holds** (`t-browser.sh`). Also with nginx `auth_request` and the template of `../ops/proxy` (`t-nginx.sh`, 18 November 2026), where two `Authorization` headers are refused with `400` | No explicit stripping; backends still ignore identity headers |
| V3 | With `login_hint`, Google skips the account chooser and shows only the consent | **Holds** on Google with one signed-in account (14 November) and with two in one browser (16 November); without `login_hint` the chooser is shown | If it does not hold: one extra click on first connection; the flow works either way (flow 5.7) |
| V4 | Keycloak supports the `resource` parameter (RFC 8707) and Client ID Metadata Documents as needed by MCP clients | **Partly**: authorization-server metadata and PKCE yes; CIMD and `resource` no | Decision 49: pre-registered clients and audience mappers; reassess in Phase 3 |
| V5 | Keycloak offers native login by e-mail code or magic link | **Does not hold** (26.4.7, 26.8.2) | Start without it (decision 21, FR2); reassess on upgrades |
| V6 | Keycloak back-channel logout and its reception by oauth2-proxy | **Does not hold**: oauth2-proxy has no receiver | Decision 47; measured: browser session ends 180–210 s after the Keycloak session, at most about 4 minutes |
| V8 | Which identifier the Keycloak Microsoft identity provider stores as federated user id (`sub`, which is pairwise per app registration, or `oid`), and which identifier the backends stored so far (R10) | **Open**: needs a Microsoft test app (WP 0.8a) | If they differ, migrate through `oid` plus Microsoft tenant id, or through one-time explicit linking by the signed-in user (section 9.11); never by e-mail. Blocks WP 1.7 only |
| V9 | Google and Microsoft authorization codes stay valid for the 5-minute completion window (R1) | **Holds on Google** (codes exchanged after 30 s, 2, 5 and 6 min accepted); Microsoft with WP 4.1 | None: the completion window stays 5 minutes |
| V13 | The Keycloak admin API lists users filtered by `enabled=false`, with paging, to a client with only `view-users` (R22) | **Holds** (26.4, 26.8.2); from 26.8.2 the client also needs the client scope `kc-admin-api` | Polling as designed |
| V14 | After a Google or Microsoft client secret is disabled, refresh tokens issued to that client are refused with the old secret and still accepted with the new one (R20, section 4.7) | **Holds on Google**: old secret `401 invalid_client`, same refresh token works with the new one; Microsoft with WP 4.1 | Decision 50; `revoke-all` not needed in version 1 |
| V15 | A provider project accepts one OAuth client per application and per instance, each with its own redirect URI on a subdomain of one verified domain, under a single brand verification (R26). Checked in WP 2.15, not in Phase 0 | **Open**: checked in WP 2.15, not in Phase 0 | One client per application for all instances, carrying one redirect URI per instance; a leaked client secret is then rotated on every instance |
| V10 | Keycloak keeps the previous client secret valid for a grace period after rotation (OP3) | **Open**: WP 1.2 | Rotate in a short maintenance window; the caller re-reads its secret file on `invalid_client` and retries once |
| V11 | The MCP clients in use support URL-mode elicitation (OP6) | **Open**: WP 3.4 | Text tool error with the connect link |
| V12 | Keycloak Organizations put a single organization in the token when `organization:<alias>` is requested (OP1) | **Open**: only if OP1 falls back to the claim | — |
| V16 | Keycloak's JWT Authorization Grant accepts a provider ID token without `jti` for a linked, enabled user and refuses the other cases of section 5.8; Standard Token Exchange gives no refresh token after it (decision 54) | **Holds** on the mock (26.8.2, `t-native-grant.sh`, 18 November 2026). The `google` provider type with a real Android ID token is checked at integration | Section 5.8. If the grant fails on Google: a browser login in a Custom Tab (RFC 8252) |

### 8.4 Things to keep in mind

- **Future scopes.** An integration with restricted scopes (for example full `drive`, or mail) is added in configuration, but first requires Google verification with a security assessment for the OAuth client that uses it. Lead time is weeks, not days.
- **Backups and keys.** In each instance, the backup of the Arcanum database and the separate custody of that instance's master key are the only protection. Losing a key means every user of that instance must reconnect. A retired master-key version stays in custody until the oldest backup that references it has expired (section 4.7).
- **Build threshold.** The custom service is the simplest choice with two providers. Re-evaluate if providers exceed four or five (section 10.5).

---

## 9. Development plan

### 9.1 Principles

- **De-risk first.** Phase 0 verifies the unconfirmed behaviours (section 8.3) before production code is written.
- **Two parallel tracks after Phase 0.** Track A (authentication, Phase 1) and Track B (Arcanum, Phase 2) share only the Keycloak realm setup; a small team can run them in parallel with one or two people each.
- **Contract first.** The API contract in section 6 is frozen at API version 1; backend integration (WP 2.12 onward) can start from the OpenAPI file (WP 2.11) and a mock while the service is built.
- **Everything as configuration.** Realms, clients, integrations and callers are declarative files under version control. The Arcanum configuration is one template for all instances plus a values file per instance (R27).
- **One instance first.** Each phase goes live on the shared instance, then rolls out to dedicated instances.
- **Product, then integration (decision 51).** This repository holds Arcanum and what every application reuses, not the consuming project. Work that needs the consuming project's backends, SPA, domains, production Google project or instances is done after the handover, with its team. Fixes found during integration come back here.

**Sizing.** Sizes are planning assumptions to be validated by the team, not commitments: **S** up to 2 working days, **M** 3 to 5, **L** 6 to 10, for one developer. Arcanum is written in Go (decision 34). The JWT-validation middleware (WP 0.4, 1.5) exists twice, as a Rust crate and an npm package, and both pass the same black-box contract test suite. Arcanum has no client library: its contract is the OpenAPI file of WP 2.11. The Arcanum mock that backends use before the service exists is the Go service itself, started with the provider mock.

**Code rules for Arcanum (decision 34).** No query is written outside the repository package. `RefreshToken` and `AccessToken` print, log and marshal as `[redacted]`; their value is read only through an explicit method used by the provider adapter and the `POST /tokens` response. Key material is held in `[]byte` and overwritten after use where the code controls its lifetime. CI runs `go vet`, `staticcheck`, `govulncheck` and `go test -race` on every change.

### 9.2 Phases and milestones

| Phase | Goal | Milestone and exit gate |
| --- | --- | --- |
| 0. Prototype | Verify V1–V6, V8, V9, V13, V14; prove the end-to-end path on a laptop | **M0:** tests T1–T14 pass on the prototype; written verification report |
| 1. Authentication | Backends free of identity-provider code, in production | **M1:** no IdP code in the backends; T1–T6 in CI; first instance live |
| 2. Connections | Arcanum in production with user-owned Google connections | **M2:** T7–T19 in CI; Google app published; Drive upload live for application 1 |
| 3. Non-browser clients | MCP, CLI and API tokens on the same model | **M3:** a real MCP client completes the flow; its token is rejected by the backend |
| 4. Extensions | Microsoft, tenant-owned connections, impersonation | **M4:** same tests green for the second provider |

**Where each work package is done.** *Here* means in this repository, verified on the prototype, with the provider mock and the Google test clients; *integration* means in the consuming project, with its team, after the handover.

| Phase | Here | Integration |
| --- | --- | --- |
| 1 | 1.2 realm template and onboarding script; 1.4 oauth2-proxy and Caddy templates; 1.5 the JWT middleware as Rust crate and npm package with one contract suite; 1.10 session settings and offboarding procedure (T5); 1.11 Keycloak runbooks, drilled on the prototype; 1.12 CI for T1–T6 against the stub backends | 1.1 central Keycloak; 1.3 production login registrations; 1.5 the middleware in each backend; 1.6, 1.8, 1.9; 1.7 user migration, with V8 (its Keycloak half can be answered here with a Microsoft test app); 1.11 and 1.12 in production |
| 2 | 2.1–2.10b the service; 2.11 the OpenAPI 3.1 file of API version 1, checked against the service with the provider mock in CI; 2.15 development project and test clients (exist); 2.16 deployment template and onboarding script on the prototype; 2.17 runbooks and drills on the prototype; 2.18 CI for T7–T19 and the load test | 2.11 the client code in each backend, written against the OpenAPI file; 2.12, 2.13, 2.14; 2.15 production project, brand verification, OP5 (c), V15; 2.16, 2.17 on the real instances; 2.18 rollout |

**MH, handover.** Every *here* part of Phases 1 and 2 is done; T1–T19 run in this repository's CI against the prototype; the integration guide (configuration, client rules, runbooks) is written. The consuming team then receives Arcanum, and M1 and M2 are reached in its project. Phases 3 and 4 are split the same way when they start; the Microsoft adapter (4.1) is built here.

```mermaid
flowchart LR
  P0["Phase 0: Prototype"] --> P1["Phase 1: Authentication"]
  P0 --> P2["Phase 2: Arcanum"]
  P1 --> P2int["WP 2.11-2.13: application integration"]
  P2 --> P2int
  P2int --> P3["Phase 3: Non-browser clients"]
  P3 --> P4["Phase 4: Extensions"]
```

### 9.3 Phase 0: prototype and verification

| WP | Work package | Deliverable | Acceptance | Depends on | Size |
| --- | --- | --- | --- | --- | --- |
| 0.1 | Compose skeleton: Caddy, Keycloak with two realms, Postgres, Redis, one oauth2-proxy, stub backend, stub MCP server | `docker compose up` brings up the stack | All containers healthy; realms imported from files | — | M |
| 0.2 | Keycloak login: Google identity provider with basic scopes, passkeys; check e-mail code (V5) | Working login in both realms | User signs in with Google and with a passkey; V5 answered | 0.1 | M |
| 0.3 | oauth2-proxy with Caddy `forward_auth`: cookie to JWT; audience mapper (V1); header handling (V2) | Proxy configuration | Stub backend receives a JWT with its own audience; V1, V2 answered | 0.2 | M |
| 0.4 | Reference JWT-validation middleware in the stub backend | Reusable middleware | T1, T2, T3, T6 pass | 0.3 | S |
| 0.5 | Arcanum spike in Go, the scaffold of WP 2.1: `authorize`, `callback`, `complete`, `tokens`, lease-based refresh, Google adapter; two realms with their caller bindings, two OAuth clients, two integrations; check code lifetime (V9) and client-secret rotation (V14) | Minimal service | T7, T8, T9, T13, T14 pass; V9, V14 answered | 0.1 | L |
| 0.6 | Failure path: `needs_reauth`, event recorded and read with `GET /events`, re-authorization, account mismatch; Keycloak user-state polling for disable, enable and delete (V13) | Spike extended | T10, T11, T12 pass; V13 answered | 0.5 | M |
| 0.7 | Chained login-then-consent flow for the mandatory policy (V3) | Demo flow | First access shows account chooser then consent; V3 answered | 0.3, 0.5 | S |
| 0.8 | MCP checks, time-boxed: Keycloak as authorization server, client registration, `resource` (V4); back-channel logout (V6) | Notes | V4, V6 answered | 0.2 | M |
| 0.8a | Microsoft identifier check (V8): register a test Microsoft app in Keycloak, sign in, compare the stored federated id with what the backends hold today | Notes | V8 answered; migration path for Microsoft users chosen | 0.2 | S |
| 0.9 | Verification report and go/no-go | Short written report | Each of V1–V6, V8, V9, V13, V14 has an outcome and a chosen fallback | 0.2–0.8a | S |

### 9.4 Phase 1: authentication in production

| WP | Work package | Deliverable | Acceptance | Depends on | Size |
| --- | --- | --- | --- | --- | --- |
| 1.1 | Central Keycloak deployment: single node, own Postgres database, TLS hostname, admin console not publicly exposed, MFA for administrators | Running Keycloak | Health check green; admin reachable only from the management network | M0 | M |
| 1.2 | Realm template and instance-onboarding procedure: realm, Google and Microsoft identity providers, one client per application with its audience, one service-account client per caller with the same client id in every realm, the Arcanum sync client (`view-users` only, client scope `kc-admin-api`) | Declarative realm files and a script | A new realm is created from the template without manual console steps | 1.1 | L |
| 1.3 | Google and Microsoft app registrations for login (basic scopes only), consent-screen branding | Registered apps, secrets in Docker secrets | Login works in staging and production | 1.2 | S |
| 1.4 | oauth2-proxy per application in each instance Compose file; Caddy routes; `__Host-` cookies with `SameSite=Lax`; Redis session store | Compose and Caddy changes | Browser session works, including on return from a cross-site redirect; bearer clients bypass the proxy and are still verified | 1.2 | M |
| 1.5 | Backend: JWT-validation middleware (JWKS cache, `iss`, `aud`, `exp`); internal user resolution from (`iss`, `sub`) | Middleware in each backend | T1, T2, T3 in CI | 0.4 | M |
| 1.6 | Backend: remove direct Google and Microsoft login code and session handling | Deleted code | No identity-provider SDK or secret left in the backends | 1.5 | M |
| 1.7 | User migration: map existing users to Keycloak identities. Pre-provision Keycloak users with their federated-identity links from the provider identifiers already known to the backends, using for Microsoft the identifier chosen after V8; store the Keycloak `sub` on the internal user | Migration script and runbook | Existing Google and Microsoft users sign in and land on their existing account; no linking by e-mail alone | 1.2, 1.5, 0.8a | L |
| 1.8 | SPA: remove token handling; cookie-based calls; CSRF token on writes; login and logout redirects; `401` handling | SPA release | T4 passes; no token in browser storage | 1.4 | M |
| 1.9 | Invitations: an invite carries a single-use token bound to the tenant; membership is created when the authenticated user redeems it | Adapted invitation flow | A fiduciary firm invites a client on another domain; the client joins with any login method | 1.5 | M |
| 1.10 | Sessions and offboarding: 5-minute access tokens; logout; disabling a user in Keycloak; deleting sessions in Redis | Configuration and admin action | T5 passes | 1.4 | S |
| 1.11 | Operations: Keycloak database backup, restore drill, monitoring and alerts, upgrade procedure | Runbook | Restore drill executed once and timed | 1.1 | M |
| 1.12 | CI tests T1–T6 and rollout to the shared instance, then to dedicated instances | Green pipeline; production release | M1 gate | 1.3–1.11 | M |

### 9.5 Phase 2: Arcanum

**Service (Track B, can start right after M0).**

| WP | Work package | Deliverable | Acceptance | Depends on | Size |
| --- | --- | --- | --- | --- | --- |
| 2.1 | Service scaffold from the WP 0.5 spike: configuration loader for the issuer, OAuth clients, integrations, callers with their return URLs and key versions, filled from the instance's values file, with the validation of section 4.5 at start-up and `--check-config`; `healthz`, `readyz`; admin socket and `arcanum admin` client (section 4.8) | Runnable service | Each invalid case of section 4.5 fails start-up and `--check-config` with a message naming the entry; the admin socket is not reachable from another container | M0 | M |
| 2.2 | Authentication middleware: service-token validation against the instance's issuer, caller resolution by `azp`, user-JWT validation, `act` rejection | Middleware | Unit tests for every `401` and `403` code of section 6.7; a service token or a user JWT of another realm is refused | 2.1 | S |
| 2.3 | Data layer: migrations for the eight tables; database role with a 2-second `transaction_timeout`; envelope encryption with versioned master keys, per-row data keys wrapped by the instance's master key, associated data with column and connection id; re-wrap job | Schema and crypto module | T16 passes; a dump shows no clear token | 2.1 | L |
| 2.4 | Provider adapter interface and Google adapter: authorize URL, code exchange, refresh, revoke, error mapping | Adapter with a provider mock | Mapping table of section 6.7 covered by tests | 2.1 | M |
| 2.5 | `POST /connections/authorize`, `GET /oauth/callback` and `POST /connections/complete`: `state`, PKCE, `prompt=consent`, exact return-URL match, completion bound to the initiating user, external-account check, incremental scopes, requested delegations | Endpoints | T7 and T14 pass; `external_account_mismatch`, `state_expired`, `invalid_completion` and `delegation_not_allowed` covered | 2.2–2.4 | L |
| 2.6 | `POST /tokens`: ownership, delegation and suspension checks, lease-based refresh with in-process single-flight, `min_ttl_seconds`, encrypted access-token cache, reuse of pending states | Endpoint | T8, T9, T12 pass | 2.5 | L |
| 2.7 | `GET /connections`, `GET` and `DELETE /connections/{id}`, delegation endpoints, `GET /integrations`, with the visibility rule | Endpoints | Contract tests against section 6.6; T17 (visibility part) passes | 2.5 | M |
| 2.8 | Events: `events` table written in the change's transaction, `GET /events` with visibility, cursor and 5-second settle rule, 7-day retention | Endpoint | T17 (events part) passes | 2.5 | S |
| 2.9 | State machine (including `suspended`) and daily keep-alive refresh | Scheduler | T10 passes without any job running | 2.6 | S |
| 2.10 | Audit log with retention, rate limiting per caller and connection, alert on anomalous request volume | Middleware and metrics | Every token release has an audit row; `429` returned above the limit; rows older than `audit_retention_days` are deleted | 2.6 | M |
| 2.10a | Keycloak user-state sync: disabled-users check every minute and per-owner check every hour, suspension, restore and revocation, alert after 5 minutes without a completed check (section 4.3a) | Scheduler | T15 passes | 2.9 | M |
| 2.10b | Admin commands of version 1: `connections revoke`, `release pause` and `resume`, `sync run`, `keys status`; actor and reason in the audit log (section 4.8) | CLI commands | T18 passes | 2.1, 2.7, 2.10a | S |

**Application integration (needs M1 and the service endpoints).**

| WP | Work package | Deliverable | Acceptance | Depends on | Size |
| --- | --- | --- | --- | --- | --- |
| 2.11 | OpenAPI 3.1 file of API version 1 (`api/openapi.yaml`): the thirteen endpoints of section 6, schemas, error codes, security schemes. No client library: each backend writes its own calls, by hand or from the file. The integration guide states the rules a backend client follows: service-token acquisition and renewal, in-memory token cache, mapping of `409` errors for the SPA, return-URL handler that calls `complete`, event poller with the cursor stored in the backend's database, retry on `invalid_client` | OpenAPI file and CI check | In CI every response of the contract tests validates against the file, and every endpoint of section 6 is in it; the example of section 6.9 runs end to end against the service | 2.6, 2.8 | M |
| 2.12 | Jobs: "waiting for reconnection" state; pause on `needs_reauth` and `suspended`; re-queue on `restored`; cancel on `revoked`; idempotency review | Job framework change | T11 passes: the paused job completes exactly once | 2.11 | M |
| 2.13 | SPA: connections page, connect button with the list of delegations the application will hold, chained redirect for the mandatory policy, handling of `409`, outcome page shown only after completion, reconnection banner, pre-check before upload | SPA release | Both policies of section 5.7 demonstrated | 2.11 | L |
| 2.14 | Notifications: e-mail with direct link and reminders after 1, 3 and 7 days | Templates and scheduler | T10 passes, e-mail included | 2.12 | S |
| 2.15 | Google OAuth app for connections: consent screen, `drive.file`, one OAuth client per application and per instance, each with its instance's redirect URI on a subdomain of our verified domain (R26, V15), publication to production; a separate development project | Published Google app | Refresh tokens survive beyond 7 days; brand verified | 2.5 | M |
| 2.16 | Deployment per instance: Arcanum service in the instance's Compose file; its own database and role on the instance's Postgres; master key and client secrets in Docker secrets; caller API on the internal network only; a Caddy route for the callback and nothing else; the configuration template and the values file of section 4.5; an onboarding script that creates the database, generates the master key and hands a copy to custody, writes the values file and runs `--check-config`. Starting point: `../ops/onboard.sh`, tried on the prototype | Running service on the shared instance; onboarding script | T19 passes; a second instance is brought up with the script, with no manual step other than the provider console | 2.1 | M |
| 2.17 | Operations: database backup, separate custody of each instance's master key, restore drill, master-key rotation drill, key-compromise runbook of section 4.7, all runbooks written in terms of the admin commands of section 4.8, upgrade procedure with one image tag per release on every instance, instance decommissioning (revoke the instance's connections at the providers, delete its OAuth clients, destroy its database, backups and master key), dashboards, runbooks. Starting point: the scripts and runbooks of `../ops`, with the custody proposal `../ops/key-custody.md` | Runbooks | Restore drill and rotation drill executed once; runbooks reviewed | 2.16 | M |
| 2.18 | CI tests T7–T19, concurrency load test, rollout to the shared instance, then to each dedicated instance with the onboarding script of WP 2.16 | Green pipeline; production release | M2 gate | 2.11–2.17 | M |

### 9.6 Phase 3: non-browser clients

| WP | Work package | Deliverable | Acceptance | Depends on | Size |
| --- | --- | --- | --- | --- | --- |
| 3.1 | Keycloak as authorization server for MCP: client registration and audience handling per the outcome of V4 | Realm configuration | A real MCP client obtains a token for the MCP server | M2 | M |
| 3.2 | MCP server as resource server: protected-resource metadata, audience validation, no pass-through | MCP server release | A token for another audience is rejected | 3.1 | M |
| 3.3 | Token exchange between MCP server and backend, with reduced scopes | Keycloak and MCP configuration | The MCP token sent directly to the backend returns `401`; the exchanged one works | 3.2 | M |
| 3.4 | MCP server as a caller of Arcanum; structured tool error carrying the reconnection URL | MCP server release | An agent receives a usable "connection required" error | 3.2, 2.11 | M |
| 3.5 | CLI login: authorization code with PKCE and loopback redirect | CLI release | CLI calls the API with a Keycloak JWT | M1 | S |
| 3.6 | API tokens: opaque, stored hashed, with scopes and expiry, issued by the backend | Backend feature | A revoked API token is refused immediately | M1 | M |
| 3.7 | Native apps with a platform sign-in (section 5.8): `<app>-login` and `<app>-user-state` in the realm template (here); nonce, grant, native session and refresh check in the backend, caller `<app>-native` where needed (integration) | Realm template; backend release | T20 here; T21 and T22 in the backend | M1 | M |

### 9.7 Phase 4: extensions (backlog, ordered by need)

| WP | Work package | Notes | Size |
| --- | --- | --- | --- |
| 4.1 | Microsoft adapter and first Graph integration | Confidential "web" client; error mapping with AADSTS codes | M |
| 4.2 | IMAP through XOAUTH2 | Mail scopes are restricted on Google: plan the verification first | M |
| 4.3 | Tenant-owned connections | Requires OP1; roles for who connects and who uses; audit of the acting user | L |
| 4.4 | Impersonation | Decide between Keycloak (`act` claim) and a "view as" feature in the backend | M |
| 4.5 | Re-evaluate token exchange towards the service and proxy mode | Closes accepted risks of section 7.3 | M |
| 4.6 | Redundancy for Keycloak | Only if availability data justifies it | L |

### 9.8 Test catalogue

**Authentication and perimeter**

| ID | Test | Expected |
| --- | --- | --- |
| T1 | Forged identity headers, no JWT | `401` |
| T2 | Fake bearer: unknown key, `alg: none`, wrong issuer or audience, expired | `401` in every case |
| T3 | Direct port: backend port from outside; from inside without JWT | No answer; `401` |
| T4 | Duplicate headers through Caddy; cross-site write with cookie | Client header never reaches the backend as trusted; write refused |
| T5 | User disabled in Keycloak | Within 5 minutes 30 seconds every call fails, including token requests of delegated jobs (T15). The bound is a JWT issued just before the disable: 5 minutes of life plus 30 seconds of leeway on `exp` |
| T6 | Token of application 1 sent to backend of application 2 | `401` |
| T20 | Native sign-in (section 5.8): assertion of a linked user; of an unlinked, disabled or not fully set-up user; issued to another client of the provider; older than the maximum age | The first accepted, with no refresh token and no session; the others `400 invalid_grant` (`t-native-grant.sh`) |
| T21 | User disabled during a native session | Within 5 minutes 30 seconds every call of the native client fails and its refresh family is revoked (contract test of the backend) |
| T22 | The same ID token or nonce sent twice to the backend's sign-in; an ID token without a nonce of the backend | Refused before any call to Keycloak (contract test of the backend) |
| T23 | Allowlist (decision 55): federated web login of a user without the role, first and later; with the role; after the role is taken away; JWT Authorization Grant without and with the role | Web: "Deny access" with no session (the first login creates the user), then a code, then denied again. Grant: `200` in both cases, with the role in `realm_access.roles` only when held; `<app>-user-state` reads the user's realm roles (`t-allowlist.sh`) |
| T24 | Native sign-in and refresh of a user without the allowlist role | The backend refuses the sign-in, and revokes the refresh family at the next rotation after the role is taken away (contract test of the backend) |

**Arcanum**

| ID | Test | Expected |
| --- | --- | --- |
| T7 | Separate consent | Login shows no external scope; connection does; response reports granted scopes |
| T8 | Expired access token | `POST /tokens` returns a new one |
| T9 | Fifty parallel requests on one expired connection, with a provider mock that answers in 5 seconds | One call to the provider; at most two database connections in use for the connection; no transaction open during the provider call |
| T10 | Access removed from the Google account | `needs_reauth`, event, job paused, e-mail sent |
| T11 | Re-authorization | Paused job completes exactly once; with a different account: `external_account_mismatch` |
| T12 | Job without delegation; JWT of another user; JWT with `act`. A user removed from application 1 only (decision 53): its backend revokes her connection with `may_revoke` and no user JWT | `403` in every case, with an audit row. After the removal: revocation at the provider, `connection.revoked` with `revoked_by_caller`, the delegated job refused with `403 delegation_required`, her connection on application 2 untouched |
| T13 | Service token or user JWT issued by another realm; database dump without master key; database restored on an instance with a different master key | `401`; no readable token; nothing decrypts and no token is released |
| T14 | User A starts a consent and sends the link to user B, who completes it signed in as B; the same with B not signed in | `owner_mismatch`; the provider code is never exchanged; no connection; audit row |
| T15 | Owner disabled in Keycloak while a delegated job runs; then re-enabled; then deleted. Separately, an owner deleted without being disabled first | Within about one minute `owner_suspended`, and `connection.suspended` readable within about two minutes; after re-enable `connection.restored` and the job completes; after delete `connection.revoked` and revocation at the provider. Deletion without disable: revoked within one hour |
| T16 | Encrypted refresh token copied into the access-token column; data key copied to another row; master-key rotation | Decryption fails in the first two cases, nothing is released; after rotation every row is on the new version, the old version is retired and the service works |
| T17 | Caller of application 2 reads or deletes a connection on application 1's OAuth client, or reads its events; an event committed late, after the cursor has passed a higher id (delayed transaction) | `404`; no foreign event is returned; the late event is still returned |
| T18 | Admin socket from the network or from another container; `connections revoke`; `release pause --caller C`, then `resume`; search of every command's output for the test tokens | Not reachable; provider revocation, `connection.revoked` with `reason: admin` and an audit row with the actor; `503 release_paused` for caller C only, then tokens again; no token found |
| T19 | From outside the instance: the caller API port, any path other than `/v1/oauth/callback` on the public host name, the admin socket | Only the callback answers; nothing else is reachable (R24) |

### 9.9 Environments and definition of done

| Environment | Keycloak | Arcanum | Google project |
| --- | --- | --- | --- |
| Local | In Compose, realms from files | In Compose, provider mock or development project | Development project, "Testing" status |
| Staging | Central staging node | In the staging instance's Compose | Development project |
| Production | Central node | In each instance's Compose | Production project, published; one client per application and instance |

Before the handover only the local environment exists; staging and production are set up during integration.

A work package is done when: code is merged with review; its acceptance criterion is automated where possible; configuration is declarative and versioned; secrets are in Docker secrets, never in the repository; metrics and logs exist for the new path; the runbook is updated when operations change.

### 9.10 Observability

| Signal | Why it matters |
| --- | --- |
| Token releases per caller and per minute | Detects a compromised or misbehaving caller |
| Refresh failures by provider code | Distinguishes user revocations from configuration errors |
| Connections in `needs_reauth`, and their age | Measures how well re-authorization works |
| Connections in `suspended`, and time since the last completed Keycloak check | Detects a stalled user-state sync (R4); alert after 5 minutes |
| Rows per master-key version | Shows the progress of a key rotation (R6) |
| Completions failed with `owner_mismatch` | A rise signals consent links being forwarded or phished (R1) |
| Refresh lease waits and lease expiries | Detects slow providers and crashed refreshes (R5) |
| Age of each caller's cursor, from its last `GET /events` | Detects backends that stopped reading events |
| Active release pauses | Shows that tokens are not being released, and where |
| Arcanum version and health of each instance | Shows an instance left behind by an upgrade, or stopped (R27); read on each instance, since no fleet view is planned (OP12). The release is the image tag, printed by `arcanum -version` (`../ops/status.sh`) |
| Requests answered `429`, per limit and caller | OP4: any `429` in production is looked at |
| Keycloak login failures and latency | First symptom of an identity outage |

**Where the metrics are.** Arcanum writes them in the Prometheus text format at `GET /metrics` on `server.metrics_listen` (for example `:9090`), a third listener on the instance's internal network, apart from the caller API, so that no caller credential is involved. The page carries counts and states only: labels name callers, outcomes, provider codes from a fixed set and master-key versions, never a token, a user id or an e-mail address. Anything on the instance's network can read it, as it can read `/healthz`; the port is never published. The rules that read it are in `../ops/arcanum.alerts.rules.yml`: Arcanum down, any `429`, token releases above four times a caller's weekly baseline, a stalled Keycloak check, a rejected provider client, a slow or unreachable provider, calls queued at the concurrency limit, and a re-wrap that does not finish.

### 9.11 Delivery risks

| Risk | Mitigation |
| --- | --- |
| A Phase 0 verification still open fails (V8; V9 and V14 on Microsoft) | Each has a fallback in section 8.3; none blocks the design. V5, V6 and V4 did not hold and their fallbacks are decisions 21, 47 and 49 |
| Google brand verification takes longer than planned | Start the production part of WP 2.15 at the start of integration; `drive.file` needs no security assessment |
| User migration (WP 1.7) hits accounts with no known provider subject id | One-time, explicit linking by the signed-in user; never automatic linking by e-mail |
| Backend integration starts late | Contract is frozen at API version 1: the OpenAPI file of WP 2.11 is checked here against the Go service with its provider mock, and backends build their calls from it |
| Loss of the master key | Separate custody and a restore drill in WP 2.17 before go-live |
| Keycloak outage | Single node accepted (decision 22); tested backups; recovery objectives set by OP2 |
| First rotation of a secret causes an outage | Procedures and drills of OP3 before M2 |
| Instances drift apart in version or configuration | One template, one image tag per release, the version of each instance on the dashboard (R27) |
| The number of instances grows, or a customer operates a host | Decision 38 is compared again with a central deployment; today we operate every host (OP11) |

---

## 10. Appendices

### 10.1 Provider rules that shape the design

**Google**

- A refresh token stops working when: the user revokes access; it is unused for six months; the user changes password and the token includes Gmail scopes; a time-limited grant expires; a Workspace administrator restricts the service (`admin_policy_enforced`); a Cloud session-control policy expires.
- Limit of 100 refresh tokens per Google account per OAuth client id; above it the oldest is invalidated without warning.
- An external app in "Testing" status gets refresh tokens that expire after 7 days, unless only name, e-mail and profile scopes are requested.
- The refresh token is returned only on the first authorization; forcing consent (`prompt=consent`) returns a new one. Arcanum therefore always forces consent (R7).
- Revoking a refresh token or an access token at Google revokes the whole grant, including the other tokens issued for it. A refresh token replaced by a new consent must be discarded, not revoked.
- `include_granted_scopes=true` makes the new token cover previously granted scopes; the user may grant only some scopes, so the granted list must be read from the response.
- `drive.file` is non-sensitive and gives access only to files created or opened with the app or picked by the user. `drive` and `drive.readonly` are restricted and require app verification and a security assessment.

**Microsoft**

- Default refresh-token lifetime is 90 days; 24 hours for single-page-app redirect URIs.
- A refresh token is replaced on every use; the new one must be stored, the old one is not revoked.
- Revocation may follow a credential change or a user or administrator action.
- Refresh errors arrive as `invalid_grant` with an AADSTS code in the description (for example 700082 for inactivity, 50173 after a password change) or as `interaction_required`.

### 10.2 Glossary

| Term | Meaning |
| --- | --- |
| Arcanum | The product to be developed: the connections service, one per instance, that stores external credentials and releases short-lived access tokens |
| Realm | A Keycloak tenant; here, one per instance. An Arcanum trusts only the realm of its instance |
| Instance | One Docker Compose deployment of the applications: shared, or dedicated to a customer |
| Tenant | A customer organization inside an application; managed by the backend |
| Caller | A service authorized to call Arcanum |
| Integration | A named set of scopes on an OAuth client |
| Connection | A user's or tenant's stored consent towards a provider |
| Delegation | Permission for a caller to use a connection with no user present |
| Values file | The few instance-specific settings (host name, issuer, client ids) that fill the shared configuration template |
| Edge | In the flow diagrams: Caddy and the oauth2-proxy of an application, working together through `forward_auth` (flow 5.1) |
| Event cursor | The id of the last event a caller has read with `GET /events`, stored in the caller's own database |
| Admin socket | Unix socket inside the Arcanum container through which `arcanum admin` performs operator actions |
| Completion code | Single-use code returned to the application after consent; exchanged with `POST /connections/complete` by the initiating user only |
| Refresh lease | Short time-limited claim, stored on the connection row, that lets one request refresh a connection while others wait |
| Service token | Keycloak client-credentials token that identifies a caller |
| User JWT | Keycloak access token that identifies the signed-in user |

### 10.3 References

- Google, OAuth 2.0 and refresh-token expiration: https://developers.google.com/identity/protocols/oauth2
- Google, OAuth 2.0 for web server applications: https://developers.google.com/identity/protocols/oauth2/web-server
- Google, Drive API scopes: https://developers.google.com/workspace/drive/api/guides/api-specific-auth
- Microsoft, refresh tokens: https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens
- Microsoft, error codes: https://learn.microsoft.com/entra/identity-platform/reference-error-codes
- Keycloak, token exchange: https://www.keycloak.org/securing-apps/token-exchange
- oauth2-proxy, configuration: https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview
- Caddy, `forward_auth`: https://caddyserver.com/docs/caddyfile/directives/forward_auth
- Model Context Protocol, authorization (revision 2026-07-28): https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization

### 10.4 Revisions and their reasons

Each revision is identified by its number in the text, the code and the other documents. Status: R1–R36 approved (version 1.8); R37 proposed, awaiting approval. Withdrawn revisions are listed so that old references resolve.

**Review of version 1.0 (version 1.1, 13 November 2026)**

- **R1. Consent bound to the initiating user** (5.2, 6.4, 6.4a, 7.2). The callback no longer creates the connection: the caller completes it with the user JWT. Otherwise an attacker could start a consent with their own JWT and send the URL to a victim, whose consent would create a connection owned by the attacker on the victim's account. `login_hint` cannot help, since the attacker chooses it. In the attack case no grant is used at all.
- **R2. Caller bindings per realm.** Withdrawn: events part by R21, bindings by R25.
- **R3. Delegations requested in `authorize`** (5.2, 6.3, 6.4a). The owner's consent stays explicit and visible before consent, with no extra call; `may_delegate_to` stops a caller from granting another application's job access to its users' connections.
- **R4. Arcanum follows user state in Keycloak** (4.3, 4.3a). Offboarding must not depend on every backend calling `DELETE`. Suspension instead of revocation keeps a temporary disable reversible without a new consent.
- **R5. Lease instead of row lock** (4.6, 5.4). A lock held during the provider call keeps one transaction and one database connection per waiting request; with a slow provider fifty requests exhaust the pool. The lease keeps transactions to milliseconds.
- **R6. Associated data and key versions** (4.6, 4.7). Without the column and connection id in the associated data, an attacker with write access to the database could move the encrypted refresh token into the access-token column and receive it in clear from `POST /tokens`. Versioned master keys with re-wrapping of data keys make rotation cheap.
- **R7. Always `prompt=consent`** (5.2, 10.1). If a grant already exists at Google (after a deletion in Arcanum only, or a restore), a consent without it can return no refresh token.
- **R8. Visibility per caller** (6.6). Without it, any caller could list and revoke every connection of the instance.
- **R9. Browser details** (6.3, 6.4, 7.2). `SameSite=Strict` drops the cookie on the return from the provider; prefix matching of return URLs opens redirects; outcome parameters in the URL can be forged.
- **R10. Microsoft identifier for migration** (8.3, 9.4). Microsoft's `sub` is pairwise per app registration, so the new Keycloak app sees a different value from the backends' current app (V8).
- **R11. No retry on `invalid_grant`.** Once concurrent refreshes are excluded, a retry only delays the outcome.
- **R12. Reuse of pending states** by `POST /tokens` (6.5). A new `state` on every `409` would let a client fill `oauth_states`.
- **R13. One external account per (owner, OAuth client)**, made explicit (decision 31).
- **R14. Mutual TLS between instances and Arcanum.** Withdrawn by R24.
- **R15. Retention and purge** of audit rows and `oauth_states`, and instance decommissioning, specified (4.6, 9.5).
- **R16. Events endpoint reachable only from Arcanum.** Withdrawn by R21.
- **R17. Size of a tenant-membership claim** noted in OP1: fiduciary users may belong to hundreds of tenants.
- **R18. Open points OP2–OP8 added.**

**Open points OP8–OP10 (version 1.2, 13 November 2026)**

- **R19. Go** (9.1). The shared components exist in Rust and Node.js anyway, so a third language adds no shared code. The standard library covers the cryptography and HTTP; few dependencies is a security property for the service that holds every refresh token. The code rules of 9.1 replace compile-time guarantees.
- **R20. Admin socket** (4.8). Without an interface, each operator action becomes a manual SQL session that bypasses encryption, events and audit. A socket inside the container adds no exposed surface.
- **R21. Pulled events** (6.8). Push needed a secret per caller, its rotation, an exposed endpoint on every backend and a retry dispatcher. Pulling removes them; the two cursor rules (2-second transactions, 5-second settle) close the gap of ids committing out of order.
- **R22. Polling Keycloak** (4.3a). Admin events were unverified (V7), needed `view-events` and kept a copy of personal data in every realm. Polling reads state, so nothing is lost across restarts; only a deletion without a prior disable takes up to an hour.

**One Arcanum per instance (version 1.3, 15 November 2026)**

- **R23. One Arcanum per instance** (3, 4.4). The applications already run as one Compose deployment per instance, each with its own Postgres. A central Arcanum added a second central point of failure, one store with every customer's refresh tokens, and machinery whose only purpose was to keep instances apart (per-realm keys and bindings, a certificate per instance). Putting the service where the data lives removes that machinery; a compromise or an outage touches one instance. The cost, one more thing to operate per instance, is answered by R27. The choice suits a handful of instances that we operate; with tens of instances, or customer-operated hosts, it is compared again (9.11).
- **R24. No mutual TLS** (3.2, 6.2). Inside an instance the caller API cannot be reached from elsewhere, and the service token says who calls. The certificate authority and its procedures disappear.
- **R25. One issuer** (4.1, 4.4–4.8). With one realm per database, a realm column, a realm in the associated data and a per-realm key separate nothing. Keeping them for a possible return to a central service was rejected: unused isolation code still has to be tested and can still be wrong.
- **R26. Redirect URIs and clients per instance** (4.1, 6.4). The callback must reach the Arcanum that created the `state`; a shared callback host forwarding by `state` would rebuild a central component. A leaked client secret is then rotated on one instance only. Callback hosts stay under one domain we own, so one brand verification covers them (V15).
- **R27. Operations per instance** (4.5, 4.8, 9.5). The database is backed up with the instance's Postgres; the master key is the only item with its own custody. The repetition is scripted (`../ops`).

**Phase 0 outcomes (version 1.4)**

- **R28. Flows at the level of the implementation** (3, 5, 6.2, 6.8). The browser path goes through Caddy `forward_auth`, not through oauth2-proxy as a reverse proxy, which matters for V2. Every error branch is drawn, since the security properties (R1, R5, R8, R11) live there.
- **R29. Phase 0 outcomes recorded** (2.1, 8.1, 8.3). FR2 drops login by e-mail code (V5); decisions 44–50 carry the Phase 0 choices.
- **R30. Choices made in the spike adopted in the contract** (5, 6). Identity scopes `openid email` on every consent, for the external-account check; `login_hint` from trusted sources only; a code rejected at completion answers `invalid_completion`; a job asking for a missing connection gets `delegation_required`, since it cannot connect; `owner_suspended` also at completion; a revocation that cannot reach the provider still deletes the connection; event reasons, cursor rule, lease lost before the write, repeated `DELETE` answers `404`. The only changed code is `delegation_required`; no caller implements the contract yet, so the API stays at version 1.
- **R31. Data model as built** (4.3, 4.6). A revoked connection is deleted: keeping it would keep encrypted tokens or empty rows with no reader, since callers learn of the revocation from the event and the audit log keeps the history. `events_retention` tells a cursor that missed purged events from one that missed nothing.

**Delivery (version 1.4)**

- **R32. Product, then integration** (9.1, 9.2, 9.9, 9.11, decision 51). This repository will not hold the consuming project, and its team takes Arcanum over once it is stable. The plan therefore separates what is built and verified here from what needs the consuming project, and adds the handover milestone MH.
- **R33. OpenAPI instead of client libraries** (9.1, 9.2, 9.5, decisions 34 and 52, OP1). Two libraries would add a dependency to every backend and a release cycle to keep in step with the service. The contract in section 6 is already frozen, so one OpenAPI file carries it, and the CI check keeps it true. The `AuthorizedTenant` type of OP1 goes: the backend's permission check before a tenant call is a rule of the integration guide and a test in each backend. The JWT middleware (WP 1.5) is unchanged: it verifies tokens, which the OpenAPI file cannot do.

**Integration rules (version 1.6, 18 November 2026)**

- **R34. One application per OAuth client** (4.1, 8.1, decisions 9 and 53, OP7). The recommended resolution of OP7 needed a new path in the service: a caller removing its own delegations without the owner's JWT, then the connection only if its OAuth client was not shared. Sharing a client between applications was only a configurable option, and the production plan already has one client per application and per instance (`../ops/providers.md`, D2). Forbidding it makes a connection belong to one application, so removal from it is the existing `DELETE` with `may_revoke`, and the service and the OpenAPI file do not change. The cost: two applications cannot share one consent; if that is ever needed, the delegation path of the old OP7 resolution can be added without breaking API version 1.

**Native apps (version 1.7, 18 November 2026)**

- **R35. Native apps with a platform sign-in** (3.2, 5.8, 7, 9.6, 9.8, decision 54, V16). The first consumer's Android app keeps Google's native sign-in; its owner rejected a browser login. The JWT Authorization Grant keeps Keycloak as the judge of who signs in (linked, enabled, no required action) without a browser, but it issues no refresh token and holds no session, and a background sync cannot obtain a fresh Google ID token without an Activity. The backend therefore keeps its own session, as it does for API tokens (WP 3.6), and asks Keycloak about the user at every refresh. Rejected: Keycloak tokens straight from the app (the grant needs a confidential client); the grant at every refresh (no Activity in the background); the legacy token exchange V1 (preview and deprecated); Standard Token Exchange V2 after the grant (refused, V16); creating or linking users from the backend (`manage-users`); a custom audience (it accepts the tokens of another client); a second trusted issuer in the JWT middleware (it would widen boundary 1 for every backend).
- **R36. Allowlist** (5.8, 7, 9.8, decision 55, T23, T24). The first consumer's owner wants only chosen users to sign in. The realm already refuses self-registration, but the first federated login of any Google account creates a user. A realm role checked by the post-login flow of every identity provider is the smallest gate that the realm template can declare, and the role is given in Keycloak like any other. The prototype showed two things the template had to handle: a post-login flow whose only step is a skipped conditional sub-flow fails the login, so "Allow access" follows it; and the JWT Authorization Grant runs no flow, so it accepts a user without the role, and the native backend must check it. Rejected: see decision 55.

**Unknown OAuth client (29 November 2026)**

- **R37. A connection whose OAuth client is not configured is suspended** (4.3, 6.7). An integrating application renamed its client id; the rows of the old id stayed, the adapter lookup returned nothing, and the keep-alive stopped the process at every start. `suspended` was chosen over `needs_reauth`: the user cannot fix it, a new consent would create a second connection on the new id, and the tokens must be kept so that putting the client id back restores the connection with no consent. `suspended` already means "kept, not used, an outside change brings it back"; the reason is in `last_error` and the event, and the answer is its own code, so an integrator does not mistake it for a disabled owner. The rows cannot be renamed to the new id: their data keys are bound to the old one. Every adapter lookup returns this error instead of a nil adapter, and a panic in a refresh, in the keep-alive or in a step of the service loop is logged with the connection and does not stop the instance. Rejected: leaving such connections `active` and skipping them in the keep-alive (the state would not say why nothing works); deleting them at start-up (a typo in the configuration would revoke every connection of a client).

### 10.5 Build or buy

Keycloak, oauth2-proxy and Caddy are deployed as they are. Only Arcanum is built. The products that store delegated OAuth tokens were compared with it (study of 12–13 November 2026, checked again on 16 November 2026):

| Option | Why not |
| --- | --- |
| Auth0 Token Vault | SaaS only, outside NFR1; it also assumes Auth0 as the login service instead of Keycloak |
| Nango, free self-hosted edition | Covers OAuth and a proxy only; webhooks, audit trail and observability need the Enterprise or cloud edition. Elastic License 2.0. A backend holding Nango's secret key reaches every connection of the environment, against NFR5 |
| Keycloak token storage and exchange | Puts external scopes into login, against FR7; rejected by decision 17 |
| Composio, Pipedream Connect and similar | SaaS, aimed at many APIs; outside NFR1 |

What Arcanum adds is not token storage, which is small, but the rules around it: release bound to the user JWT or an explicit delegation (R1, R3), suspension that follows Keycloak (R4), visibility per caller (R8), isolation per instance (R23). Rebuilding them as a wrapper around another product would cost about half of Arcanum and keep the product's dependencies.

**Revisit the choice** when providers exceed four or five (section 8.4), or when integrations with many SaaS APIs are needed: a connector catalogue then outweighs the rules above.
