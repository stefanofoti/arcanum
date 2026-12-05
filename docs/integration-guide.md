# Arcanum: integration guide

**For the team that integrates Arcanum into its applications.** Version 1.2, 18 November 2026. It goes with API version 1 (`../api/openapi.yaml`) and the design specification (`arcanum-design.md`, version 1.8).

This guide says what a backend, a job, the SPA and the operators must do so that login and connections work as designed. The design gives the reasons; this guide gives the rules. Where they differ, the design wins and this guide has a defect: report it to the Arcanum repository.

## Contents

1. What you receive
2. Before the first call: instance set-up and configuration
3. Login: what each backend and the SPA do
4. Calling Arcanum
5. Getting a provider access token
6. Mapping Arcanum errors
7. Connecting an account
8. Background jobs and delegations
9. Reading events
10. Removing a user
11. Tenants
12. Notifications to users
13. Operations
14. Checklist per application

---

## 1. What you receive

| Component | Where | What you do with it |
| --- | --- | --- |
| Arcanum, the connections service (Go) | `../arcanum/`, image built by its `Dockerfile` | Run one per instance, in the instance's Compose file (section 13) |
| API contract | `../api/openapi.yaml` (OpenAPI 3.1) | Write your calls from it, by hand or generated. There is no client library (decision 52) |
| JWT middleware | `../modules/jwt/` (npm package `@arcanum/jwt`, Rust crate `arcanum-jwt`) | Put it in front of every backend endpoint (section 3) |
| Realm template | `../ops/realm/` | Create one Keycloak realm per instance |
| oauth2-proxy, Caddy and nginx templates | `../ops/proxy/` | Put one oauth2-proxy per application in each instance; render the edge for Caddy or, with `EDGE=nginx`, for nginx |
| Operations scripts and runbooks | `../ops/` (`README.md`, E1–E8), `../ops/keycloak/` | Onboard, back up, restore, upgrade, rotate keys, decommission |
| Prototype | `../prototype/` | A full stack on a laptop, with a Google mock: develop and test your integration against it (section 4.5) |

Arcanum moves two jobs out of every backend. **Login**: Keycloak signs the user in and issues a JWT; your backend only verifies it. **Acting for the user at Google or Microsoft**: Arcanum holds the refresh tokens and gives your backend a provider access token of about one hour when it asks. Your backend never sees a refresh token and never talks to the provider's OAuth endpoints.

## 2. Before the first call: instance set-up and configuration

### 2.1 One OAuth client per application, never shared (decision 53)

Each application has its own OAuth client at each provider, in each instance (`../ops/providers.md`, D2). **Never let two applications use the same OAuth client.** A connection belongs to the OAuth client, so with one client per application a connection belongs to one application: removing a user from that application is one call (section 10), and an application never sees another's connections. The configuration has no notion of application, so Arcanum cannot refuse a shared client: keeping them separate is your rule.

Several integrations of **one** application may use the same client: they share the connection, and a new scope is added by incremental consent.

### 2.2 The configuration

One template for every instance, plus one values file per instance (design section 4.5; the prototype's is `../prototype/arcanum/template.yaml`). The template holds:

- `oauth_clients`: one per application and provider, with the client id from the values file and the secret from a file.
- `integrations`: what an application can do at a provider. An integration names its OAuth client, its scopes (only there, never in code: NFR8) and its owner types (`user` today).
- `callers`: who may call Arcanum. A caller is a Keycloak service-account client of the instance's realm with the same id in every realm (the realm template creates them).

How to cut callers:

| You have | Caller | Settings |
| --- | --- | --- |
| A backend that serves users | `<app>-backend` | `integrations`; `user_token_audiences`: the audience of the application's browser client (e.g. `app1-api`); `return_urls`: the exact URL of its return-URL handler; `may_delegate_to`: the jobs it asks delegations for; `may_revoke: true` if it removes users (section 10) |
| A job or worker that acts with no user present | `<app>-<job>` | `integrations`; `requires_delegation: true`; no return URL |
| An MCP server (Phase 3) | Later | — |

Give each process its own caller when it has a different job: limits, audit rows and release pauses are per caller. Check every change with `arcanum -check-config` before deploying it (`../ops/upgrade.sh` does it for a release).

**Renaming or removing an OAuth client id.** The id in `oauth_clients` is stored in every connection, and each connection's encryption is bound to it: rows cannot be moved to a new id, and `-check-config` cannot see the rows. If you rename the id (or remove the client) while connections use it:

- Your backend, asking on the new id, gets `409 connection_required` for every user: to Arcanum they have no connection there. Each user must connect again.
- The old connections stay in the database. Arcanum logs a warning per unknown id at start-up with the number of its connections, exposes `arcanum_connections_unknown_client{oauth_client}` (alert `ArcanumConnectionsUnknownClient`), and suspends each one at its next refresh (`last_error` `oauth_client_not_configured`; design R37). Your backend sees none of their events: they belong to a client none of its integrations uses.
- They cannot be revoked at the provider any more: a revocation deletes them with audit outcome `provider_revoke_skipped`, and the grant stays at the provider until the user removes it or it expires unused.

To migrate without that, either keep the old id and change only the values behind it (the provider's client id and secret can change under the same Arcanum id), or:

1. Add the new id as a second entry of `oauth_clients` and move your integrations to it; keep the old entry.
2. Let users reconnect on the new id (your `409` handling does it), while the old connections keep working where something still asks for them.
3. When the old id has no connection left that you need, revoke the rest: `DELETE /v1/connections/{id}` (while a caller still has an integration on the old id) or `arcanum admin connections revoke <id>`, which also revokes at the provider while the old client is configured.
4. Remove the old entry. If connections still use it, the start-up warning and the gauge say how many.

A suspended connection on an id you put back is restored at the next Keycloak check (within a minute), with `connection.restored` and reason `oauth_client_configured`.

### 2.3 Per instance

The onboarding of an instance is scripted (`../ops/README.md`, E1): realm from the template (`../ops/realm/create.sh`), OAuth clients and callback host in the provider console (`../ops/providers.md`), then `../ops/onboard.sh`. The callback is `https://arcanum.<instance host>/v1/oauth/callback`; it is the only Arcanum path reachable from outside the instance.

## 3. Login: what each backend and the SPA do

### 3.1 Backends

- Put the JWT middleware of `../modules/jwt/` in front of every endpoint. Configure it with the instance's issuer (`https://<keycloak>/realms/<instance>`) and the application's audience. It verifies the JWT that oauth2-proxy forwards in `Authorization`.
- **The user is (`iss`, `sub`).** Store the Keycloak `sub` on your internal user. Never identify a user by e-mail, and never trust an identity header: there is none.
- A refusal of the middleware is `401` (or `503 jwks_unavailable` when Keycloak's keys cannot be fetched). Log its code; never send it to the client.
- Remove every Google and Microsoft login SDK, secret and session store from the backend (WP 1.6).
- Bearer clients (CLI, API tokens, native apps, Phase 3) bypass the proxy and are verified by the same middleware.
- With nginx as the edge, render it with `EDGE=nginx` (`../ops/proxy/README.md`), give the instance file `EDGE=nginx` (`../ops/README.md`), and run T1–T4 and T19 against it: `../prototype/scripts/t-nginx.sh` shows them.

### 3.2 SPA

- The SPA holds no token. It calls its backend with the session cookie (`__Host-<app>`, `SameSite=Lax`), and sends a CSRF token on every write.
- On `401` from its backend, the SPA sends the browser to the login of oauth2-proxy and comes back to the same page.
- Logout goes through oauth2-proxy's sign-out, which also ends the Keycloak session.
- From the browser, only `/oauth2/start`, `/oauth2/callback`, `/oauth2/sign_in` and `/oauth2/sign_out` reach oauth2-proxy; every other `/oauth2/` path, `/oauth2/auth` and `/oauth2/userinfo` included, answers `404` (`../ops/proxy/README.md`, "oauth2-proxy's own routes"). To learn who the user is, or whether the session is still valid, the SPA asks its backend, which reads the JWT.

### 3.3 Sessions

Access tokens live 5 minutes and oauth2-proxy refreshes them every 4. A user disabled in Keycloak is refused everywhere within 5 minutes 30 seconds (T5). There is no back-channel logout (decision 47): do not build on one.

A browser session lasts at most 10 hours and ends after 30 minutes without requests. For an application whose users stay signed in for weeks (a PWA, a clock-in page), set `"offlineSessions": true` on it in the realm values and `OFFLINE_ACCESS=true` in its proxy values: the session then ends after 30 days without requests or 90 days after the sign-in (`../ops/proxy/README.md`, "Long sessions"). The 5-minute access tokens and the 5 minutes 30 seconds of T5 do not change. Keep the instance's Redis persistent.

### 3.4 Native apps that keep a platform sign-in

Only if a native app keeps the sign-in of its platform (for example Android Credential Manager with a Google ID token) instead of a browser login. Design section 5.8 and decision 54 give the reasons; `../prototype/scripts/t-native-grant.sh` shows the Keycloak side.

**Realm.** In the values file of the realm template, give the application `"native": {"identityProviders": ["google"], "userState": true}`. The template then adds `<app>-login` (confidential, JWT Authorization Grant only) and `<app>-user-state` (`view-users` only), and turns the grant on at the identity provider with assertions at most 300 seconds old and the provider's own client id as audience. Do not set a custom audience on `<app>-login`.

**App.** Request the ID token for the identity provider's login client (on Android, `serverClientId` is the client id of the Keycloak identity provider `google`), from a native client registered in the same provider project. Put the backend's nonce in the request.

**Sign-in endpoint of the backend.**

1. A public endpoint issues a nonce: random, single use, valid at most 5 minutes, stored server side. Rate-limit it.
2. The sign-in endpoint receives the ID token. It reads the `nonce` claim and consumes that nonce in one transaction; an unknown, spent or expired nonce is a refusal, with no call to Keycloak.
3. It calls the realm's token endpoint as `<app>-login` with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and the **same string** as `assertion`. Keycloak verifies the signature, issuer, audience, age and user state.
4. On `200`, it reads `sub` from the access token of the answer and discards that token: it is never forwarded or stored. On `400 invalid_grant`, it answers `401`. "User not found" means the user has never signed in on the web: the app says to sign in once on the web. Never create or link users from the backend. In a realm with an allowlist (3.5), also answer `401` when `realm_access.roles` of that token lacks the allowlist role: Keycloak's grant does not check it.

**Native session.** Issue your own session bound to the Keycloak `sub`:

- access token of at most 4 minutes 30 seconds (with 30 seconds of leeway this keeps T5);
- refresh token rotated at every use and stored only as a hash; reuse of a spent one revokes its whole family;
- before each rotation, read the user with `GET /admin/realms/<instance>/users/<sub>` as `<app>-user-state` (client credentials, secret from a file). Cache only an "enabled" answer, for at most 30 seconds. Disabled, or `404`: revoke the family and answer `401`. In a realm with an allowlist (3.5), also read `GET /admin/realms/<instance>/users/<sub>/role-mappings/realm/composite` and treat a missing role as disabled.

Verify realm JWTs with the JWT middleware as in 3.1. Verify the native session with your own code: never add your backend as a second issuer of the middleware, and never try one verifier after the other has failed. An opaque session token, looked up in your database, avoids the question.

**Arcanum.** Never send a native session to Arcanum as `X-User-Token`: Arcanum refuses it. Connecting, completing and changing delegations happen on the web. Work for a native request goes through a delegation: a job, or a caller `<app>-native` with `requires_delegation: true` that the user delegates on the web, as for a job (section 8). Never use a job's credential in the backend.

**Offboarding.** `../ops/offboard.sh` disables the user, which ends native sessions within 5 minutes 30 seconds. Ending the user's Keycloak sessions without disabling the user does not reach them.

**Tests in the backend.** T21: a user disabled during a native session is refused within 5 minutes 30 seconds and loses the refresh family. T22: the same ID token or nonce sent twice, and an ID token without one of your nonces, are refused before any call to Keycloak. T24, in a realm with an allowlist: a user without the role is refused at sign-in, and loses the refresh family at the next rotation after the role is taken away.

### 3.5 Allowlist: only chosen users sign in

Only if the instance lets in chosen users rather than every account of its identity providers (design decision 55).

**Realm.** In the values file of the realm template, add `"allowlist": {"role": "<app>-allowed"}` (lower case, digits, hyphens). The template creates the role, and every identity provider then runs the post-login flow "allowlist gate", which denies a user without the role. The role is never a default role; `create.sh` checks it.

**Letting a user in.** The user signs in once with the identity provider and is denied: that first login creates the user. An operator then gives the role, in the admin console (Users, the user, Role mapping) or with `kcadm.sh add-roles -r <instance> --uusername <user> --rolename <app>-allowed`. There is no way to let in an account before its first login.

**Taking a user out.** Disable the user (`../ops/offboard.sh`, section 10). Taking the role away alone stops logins through the identity provider and, with the checks of 3.4, native sign-ins and refreshes; a passkey login does not pass through the gate.

**Backends.** Nothing changes for web requests: a user without the role never gets a realm JWT. A native backend checks the role at sign-in and at every refresh (3.4).

## 4. Calling Arcanum

### 4.1 Where

`http://arcanum:8443/v1` on the instance's internal Docker network (the service name is the instance's). Plain HTTP, no mutual TLS: the network is the instance's and the service token says who calls (R24). Arcanum is never reachable from another instance, and your backend never calls another instance's Arcanum.

### 4.2 The service token

Every call carries `Authorization: Bearer <service token>`.

- Get it with the client-credentials grant of your caller at the instance's realm: `POST https://<keycloak>/realms/<instance>/protocol/openid-connect/token` with `grant_type=client_credentials`, your caller's client id and its secret, read from a file.
- Keep it in memory and reuse it until about 30 seconds before its `exp`; then get a new one. One token per process, not per request.
- On `401 invalid_service_token` from Arcanum, get a new token once and retry once. If it fails again, it is a configuration error: alert, do not loop.
- If Keycloak answers `invalid_client`, the caller's secret was rotated: read the secret file again and retry once (OP3, overlap rotation). A second `invalid_client` is a configuration error.

### 4.3 The user JWT

When a user is behind the request, forward the JWT your backend received, unchanged, in `X-User-Token`. Arcanum checks the same issuer, the audience among your caller's `user_token_audiences`, and refuses a JWT with an `act` claim (impersonation is not supported yet). Never forward a JWT to a call made for another user, and never make one up.

### 4.4 General rules

- Send `Content-Type: application/json` with a body; read errors as `application/problem+json` and decide on the `code` field only (section 6).
- **Never log, store or print** an access token, a service token or a user JWT. Arcanum's answers that carry a token have `Cache-Control: no-store`.
- Limits (OP4 defaults): 50 `POST /tokens` per second per caller (burst 100), 500 requests per second in all, 10 `authorize` per minute per caller and user. Above them: `429` with `Retry-After`. Any `429` in production raises an alert: it means a client misbehaves or the limits need changing.
- Timeouts: give `POST /tokens` up to 30 seconds. It is usually a few milliseconds, but when many tokens expire together and the provider is slow, calls queue for a provider slot (`../prototype/FINDINGS.md`, "WP 2.18: load test").

### 4.5 Developing against Arcanum

Use the prototype (`../prototype/README.md`) with `PROTO_PROVIDER=mock`: the real Arcanum, Keycloak with two realms, and a Google mock whose consent pages can be answered by a script (`mock_account`, `mock_auto=1`). `../prototype/scripts/e2e-arcanum.sh` shows every call of a backend with curl.

## 5. Getting a provider access token

`POST /v1/tokens` (design 6.5) gives a provider access token for one integration and one owner.

```http
POST /v1/tokens
Authorization: Bearer <service token>
X-User-Token: <user JWT>
Content-Type: application/json

{ "integration": "drive-file", "owner": { "type": "user" }, "return_url": "https://app1.example.ch/connections/result" }
```

- **Ask Arcanum each time you need a token.** You may keep the answer in memory until 60 seconds before its `expires_at`, never on disk or in a database, never in the SPA.
- The token has at least 5 minutes of life. A job that needs longer asks with `min_ttl_seconds` (up to 1800).
- With a user present, send `return_url`: then `409` answers already carry the `authorize_url` to send the user to (section 6).
- Without a user (a job), send `owner.id` and no JWT (section 8).
- Use the token only for the integration's scopes, at the provider's API, and drop it when done.

The end-to-end example of a synchronous upload is design section 6.9; `TestSection69SynchronousUpload` in `../arcanum/test/acceptance/` runs it.

## 6. Mapping Arcanum errors

The complete table is design section 6.7. What a backend serving a user does:

| Arcanum answers | Backend answers its SPA | SPA does |
| --- | --- | --- |
| `200` | Does the work | — |
| `409 connection_required`, `reauth_required`, `insufficient_scope` (with `authorize_url`) | `409` with the same `code` and `authorize_url` | Sends the browser to `authorize_url` (mandatory policy, or the user clicked "Connect"); otherwise shows "Connect" or the reconnection banner |
| `409 external_account_mismatch` | `409` with the code | Asks the user to choose the account connected before |
| `401 invalid_user_token` | `401` | Login again (section 3.2) |
| `403 owner_suspended` | `403` | Nothing to offer: the user is disabled |
| `403 owner_mismatch`, `impersonation_not_allowed` | `403` | Shows an error |
| `403 caller_not_allowed`, `delegation_not_allowed`, `return_url_not_allowed`; `422 invalid_request` | `500`, and an alert | A configuration or code defect |
| `429 rate_limited` | `503` with `Retry-After` | Retries later |
| `503 provider_unavailable`, `release_paused` | `503` | "Service temporarily unavailable"; no retry loop in the browser |
| `503 oauth_client_not_configured` | `503`, and an alert | The connection's OAuth client id is not in Arcanum's configuration (section 2.2): an operator must act |
| `502 provider_error` | `502`, and an alert | A provider configuration error (for example a rotated client secret not deployed) |

The `409` is the one answer the SPA must handle specially: it carries the URL that fixes the problem. Pass the `code` through unchanged, so the SPA can tell a first connection from a reconnection.

## 7. Connecting an account

### 7.1 Starting

The consent starts in one of two ways:

- from a `409` of `POST /tokens` with `return_url`: the `authorize_url` is already in the answer (and repeated requests return the same pending URL instead of new ones);
- from a "Connect" button: the backend calls `POST /v1/connections/authorize` (design 6.3) with the user JWT, the integration, its `return_url` and the delegations its jobs need (section 8), and sends the browser to `authorize_url`.

The URL is valid for 10 minutes and once. At most 10 consents may be pending per caller and user.

### 7.2 The return-URL handler

After the consent, the provider sends the browser to Arcanum's callback, which redirects it to your `return_url` with `?completion=cmp_...`, or with `?status=error&code=consent_denied` or `state_expired`.

The handler, behind the JWT middleware like any endpoint:

1. With `completion`: call `POST /v1/connections/complete` with `{"completion": "..."}`, the same caller that called `authorize`, and the user's JWT. **Only its answer counts**: the parameters of the return URL prove nothing (anyone can open it with invented values).
2. `200`: the connection exists. Check `integrations[].satisfied`: `false` means the user unticked a scope; show what does not work and offer to connect again. Then redirect to the page the user came from.
3. `422 invalid_completion`: show "please try again" and restart from 7.1. `403 owner_mismatch`: someone opened another user's link; show an error, nothing was connected. `409 external_account_mismatch`: ask for the account connected before.
4. With `status=error`: show that nothing was connected, with a way to try again.

A repeated call with the same completion by the same user returns the same connection, so a reload of the handler page is harmless.

### 7.3 Mandatory and on-demand policies

The application decides (design 5.7). **Mandatory**: the first page asks for a token and, on `409`, redirects straight to `authorize_url`, so the user sees login then consent with no screen in between (decision 17; `../prototype/scripts/t-chained.sh` shows it). **On demand**: everything works without the connection except the features that need it, which show "Connect". In both, `reauth_required` shows a reconnection screen or banner.

## 8. Background jobs and delegations

A job acts for a user who is not there. It needs a **delegation**: the owner's permission for that caller and integration (R3).

- Ask for the delegations when the user connects: `delegations` in `authorize`, for the job callers listed in your backend caller's `may_delegate_to`. They take effect when the connection is completed.
- To add a job later, `PUT /v1/connections/{id}/delegations/{caller}` with the owner's JWT (the user must be present). `DELETE` of the same path removes it, also with the owner's JWT.
- The job calls `POST /v1/tokens` with its own service token, no user JWT, and `"owner": {"type": "user", "id": "<Keycloak sub>"}`.

What a job does with each answer (WP 2.12):

| Answer | Job |
| --- | --- |
| `200` | Works; keeps the token in memory only |
| `409 reauth_required` | Pauses in "waiting for reconnection"; the user is told (section 12) |
| `403 owner_suspended` | Pauses; no notification |
| `403 delegation_required` | Stops: no delegation, or no connection. Ask the owner the next time they are present |
| `503 provider_unavailable`, `release_paused`, `429` | Retries with backoff (honour `Retry-After`) |
| `502 provider_error` | Retries later and alerts |
| `503 oauth_client_not_configured` | Pauses and alerts: an operator must put the client id back or revoke the connection (section 2.2) |

A paused job is re-queued on `connection.restored` and cancelled on `connection.revoked` (section 9). It must complete exactly once after a pause (T11): make each job step idempotent, keyed on your own job id.

## 9. Reading events

Arcanum does not call you. Each backend polls `GET /v1/events` (design 6.8) and reacts.

- Poll every 30 seconds (10 to 60 allowed), `limit` up to 100; while `has_more` is `true`, read again at once.
- **Store the cursor in your database, in the same transaction as the changes an event causes** (pause, re-queue, cancel). A crash then neither loses nor repeats an event. Start with no cursor.
- One poller per application, not per process: several readers of one cursor repeat work.
- On `410 cursor_expired` (you stopped reading for more than 7 days): reconcile with `GET /v1/connections` (paged with `limit` and `after`), then read again with no cursor.
- Events can arrive up to about 35 seconds after the change. Nothing should wait for them: `POST /tokens` always tells the current state.

| Event | Reaction |
| --- | --- |
| `connection.created` | Unlock the features; the delegations are in place |
| `connection.scopes_changed` | Update what is available |
| `connection.needs_reauth` | Pause the jobs of that connection; notify the user (section 12) |
| `connection.suspended` | Pause the jobs; no notification |
| `connection.restored` | Re-queue the paused jobs; if `connection.status` is still `needs_reauth`, keep waiting for reconnection |
| `connection.revoked` | Cancel the jobs; update what the UI shows |

Read the current state of a connection with `GET /v1/connections/{id}`, never from an old event.

## 10. Removing a user

| What happens | Who acts | What you do |
| --- | --- | --- |
| A user leaves the allowlist (3.5) | Operator: `../ops/offboard.sh`, as for a person who leaves | Nothing more |
| The person leaves the organisation | Operator: `../ops/offboard.sh` disables the user in the realm and ends their sessions | Nothing: Arcanum suspends the connections within a minute, revokes them if the user is deleted or stays disabled more than 30 days; you receive the events |
| The user is removed from **one application** | That application's backend | List the user's connections (`GET /v1/connections?owner_type=user&owner_id=<sub>`) and `DELETE /v1/connections/{id}` each, with a caller that has `may_revoke` and no user JWT. Delegations go with the connection. Other applications are not affected (section 2.1) |
| The user is removed from **one tenant** but stays in the application | The backend | Nothing at Arcanum: the connection is the user's. Stop using it for that tenant (section 11) |

**Orphan check.** Once a day, and after any restore of your database or of Arcanum's, each backend lists the connections it sees (`GET /v1/connections`, paged) and revokes those whose owner is no longer a user of the application. A repeated `DELETE` answers `404`: treat it as done. Write a contract test for this in each backend.

## 11. Tenants

Connections belong to users in version 1; `owner.type: tenant` answers `422` until Phase 4 (OP1). When a user acts inside a tenant, **your backend checks that the user may act there before it asks Arcanum for a token**: Arcanum knows users, not tenant memberships. Write a test of this check in each backend (R33).

## 12. Notifications to users

Arcanum sends no e-mail. On `connection.needs_reauth` the backend e-mails the user a direct link to reconnect, with reminders after 1, 3 and 7 days while the state lasts (WP 2.14), and shows a banner in the application. No notification for `suspended` (the user is disabled) or `revoked` by the user themselves.

## 13. Operations

Everything is per instance (OP12: no fleet view). The runbooks are `../ops/README.md`:

| Task | Runbook |
| --- | --- |
| Onboard an instance | E1 (`onboard.sh`) |
| Back up and restore | E2 (`backup.sh` stands for your Postgres backup; `backup-check.sh`, `restore.sh`). After a restore token release stays paused until the checks are done; then each backend moves its event cursor back and runs its orphan check |
| Upgrade | E3 (`upgrade.sh`): one image tag per release, shared instance first |
| Decommission | E4 (`decommission.sh`) |
| Monitor | E6 (`status.sh`); Prometheus reads `GET /metrics` on the metrics listener, with the rules of `../ops/arcanum.alerts.rules.yml` |
| Master-key rotation, key compromise | E8 (`rotate-key.sh`) |
| Operator actions | `arcanum admin` on the instance host (design 4.8): `release pause`/`resume`, `connections revoke`, `sync run`, `keys status` |
| Keycloak | `../ops/keycloak/README.md` |
| Master-key custody | `../ops/key-custody.md` |

Before production, these are yours (`next-steps.md`, section 4, and section 3 for the owners' decisions): the production Google Cloud project and its brand verification (start first: it takes weeks), the OAuth clients per application and instance, DNS of each callback host, the custody tool for the master keys, the Postgres backup method (OP2), the rate-limit values and the expected peak (OP4), and data protection (OP5).

## 14. Checklist per application

- [ ] Its own OAuth client at each provider, in each instance; never shared with another application.
- [ ] Callers in the template: one for the backend, one per job; `return_urls` exact; `may_revoke` on the backend.
- [ ] JWT middleware on every endpoint; users stored by (`iss`, `sub`); no login SDK left.
- [ ] Native app with a platform sign-in (3.4): `native` in the realm values; single-use nonce; grant as `<app>-login`; native access token of at most 4 minutes 30 seconds; user-state check at every refresh; T21 and T22 in the backend; nothing native sent to Arcanum.
- [ ] Long sessions (3.3), if the application needs them: `offlineSessions` in the realm values, `OFFLINE_ACCESS=true` in the proxy values, persistent Redis.
- [ ] Allowlist (3.5), if the instance has one: `allowlist` in the realm values; a native backend checks the role at sign-in and refresh; T24 in the backend.
- [ ] Service token cached and renewed; secret read from a file; retry once on `invalid_service_token` and on Keycloak `invalid_client`.
- [ ] `POST /tokens` on each use; tokens in memory only; never logged.
- [ ] `409` passed to the SPA with `code` and `authorize_url`; the SPA handles it.
- [ ] Return-URL handler that calls `complete` and trusts only its answer.
- [ ] Delegations requested at connection time for every job.
- [ ] Jobs pause, resume, cancel and complete exactly once (T11).
- [ ] Event poller with the cursor in the database, in the same transaction as the job changes; handles `cursor_expired`.
- [ ] Removal from the application revokes the user's connections; daily orphan check, also after a restore; contract test.
- [ ] Tenant permission checked before every token request; test.
- [ ] Reconnection e-mail with reminders, and the banner.
- [ ] Alerts on `502`, on configuration errors, and on any `429`.
