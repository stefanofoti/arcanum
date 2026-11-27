# Phase 0 findings

Running log of what the prototype showed. WP 0.9 turns it into the verification report. Each entry gives what was run and what was seen, so it can be repeated.

## V1: the JWT forwarded by oauth2-proxy carries the backend's audience

**Answered, 13 November 2026: holds.** The formal check is `scripts/t-browser.sh`: the backend now verifies the forwarded JWT with the reference middleware and sees `aud = app1-api`, `iss` of `shared-instance` and `azp = app1`. The cookie is `__Host-app1`, Secure, HttpOnly, SameSite=Lax, host-only, path `/`. The early evidence follows.

Sign-in as `alice` at `https://app1.proto.localhost/debug/headers` (Playwright, headless Chromium) through Caddy `forward_auth` and oauth2-proxy v7.12.0. oauth2-proxy uses the alpha option `injectResponseHeaders` to put `Authorization: Bearer <access token>` into the `/oauth2/auth` answer, and Caddy copies it with `copy_headers Authorization`.

The backend received `Authorization: Bearer ...` with claims `iss = https://auth.proto.localhost/realms/shared-instance`, `aud = app1-api`, `azp = app1`. The audience comes from the `oidc-audience-mapper` on the `app1` client. The session cookie was `__Host-app1`, `Secure`, `HttpOnly`, `SameSite=Lax`, host-only.

The refresh after the 5-minute access-token lifetime is covered under "Session refresh" below.

## V13: the Keycloak admin API lists disabled users with paging

**Answered, 13 November 2026, Keycloak 26.4: holds.** Early probe below; the formal answer is the WP 0.6 section.

Called with the `arcanum-sync` service-account token, which holds only `view-users`:

- `GET /admin/realms/shared-instance/users?enabled=false&briefRepresentation=true` returned exactly the disabled users (`alice`, `bob` after disabling both), and `[]` after they were re-enabled;
- `first=0&max=1` and `first=1&max=1` returned one user each, in a stable order;
- `GET /admin/realms/shared-instance/users/<unknown id>` returned `404`, which is what the hourly check of section 4.3a relies on to detect deletion.

`enabled=true` also lists the service-account users of the caller clients. Arcanum never sees them as owners, but the hourly check must not treat them as anything special either.

The same token gets `403` on `GET /admin/realms/<realm>/clients`, so the role is as narrow as intended.

## V2: Caddy forward_auth does not let a client header of the same name through

**Answered, 13 November 2026, Caddy 2.11.9: holds.** `scripts/t-browser.sh`, probe route `v2probe.proto.localhost`. Caddy answers its own forward_auth there, and the upstream echoes the headers it receives:

| Auth answer | Client sends | Upstream receives |
| --- | --- | --- |
| 200 without `Authorization` | `Authorization: Bearer forged`, `X-Auth-Request-User: mallory` | neither header |
| 200 with `Authorization: Bearer from-auth-service` | the same forged headers | only the auth service's values |
| 200 with the header | two `Authorization` values plus a lowercase `authorization` | one value, the auth service's |

So `copy_headers` removes a client header when the auth answer does not have it, and replaces it when it does. No explicit stripping is needed in Caddy. The backend ignores identity headers anyway (NFR4).

## T4: duplicate headers and cross-site write

**13 November 2026: passes.** `scripts/t-browser.sh`:

- Session cookie plus `Authorization: Basic ...`, plus a lowercase `authorization: bearer forged` (it does not match the Caddy bearer matcher, so it takes the cookie path), plus `X-Forwarded-User: mallory`: the backend received alice's verified JWT each time.
- A page on `http://evil.localhost` submits a form POST to `/api/write`. The browser does not send the `SameSite=Lax` cookie, oauth2-proxy answers with the sign-in redirect, and the backend counted no write. The same POST from the application's own page: `201`.
- `/oauth2/sign_out` deletes the session in Redis. With `backendLogoutURL`, it also ends the user's Keycloak session: one fewer session in the admin API.

The CSRF token of WP 1.8 is still needed: `SameSite=Lax` is the first defence, not the only one.

## WP 0.4: reference JWT middleware (T1, T2, T3, T6)

**13 November 2026: passes.** `stub-backend/jwt.js`, with no dependencies (node:crypto); since WP 1.5 it is the package `modules/jwt/npm` (below). It verifies the signature with RS256, PS256 or ES256 only, `iss`, `aud`, `exp` and `nbf` with 30 s leeway, and a subject. It caches the JWKS and fetches it again on an unknown `kid` at most every 10 s. Only `Authorization: Bearer` is read.

- Unit tests (`node --test` in `stub-backend`): alg `none`, HS256 signed with the RSA public key (algorithm confusion), a token signed by another key under a known kid, ES256 claiming an RSA key, payload changed, wrong issuer, wrong audience, missing audience, expired beyond leeway, missing `exp`, `nbf` in the future, missing subject, malformed input, key rotation and the 10 s refetch limit.
- On the stack (`scripts/t-perimeter.sh`), each refusal confirmed by the reason in the backend log:
  - T1: forged identity headers without a JWT. The browser path redirects to sign-in, the bearer path answers `401`, and inside the network the backend answers `401`.
  - T2: alg `none`, re-signed, unknown kid, tampered, other audience, other realm: `401` each.
  - T3: backend ports are not published on the host; from inside the network without a JWT, `401`.
  - T6: an application 1 token on the application 2 backend, `401 wrong audience`, while an application 2 token works there.

## V4: Keycloak as authorization server for MCP clients

**Answered, 13 November 2026, Keycloak 26.4: partly holds. Fallback chosen.** `scripts/t-mcp-as.sh`, which restores what it changes:

| Need of an MCP client | Keycloak 26.4 |
| --- | --- |
| Authorization-server metadata at `/.well-known/oauth-authorization-server/realms/<realm>` (RFC 8414, path insertion) | Yes, `200`, also OIDC discovery under the realm |
| PKCE S256 advertised | Yes (`plain` and `S256`; the realm should refuse `plain` through a client policy) |
| Client ID Metadata Documents (`client_id` is an https URL) | **No**: not advertised, no feature flag; a URL as `client_id` answers `400` |
| Anonymous dynamic client registration | Endpoint exists. Refused by the default **Trusted Hosts** policy. With that policy removed it creates a public client (`none`) that requires consent; requesting a `scope` in the registration is then refused by the **Allowed Client Scopes** policy |
| `resource` parameter (RFC 8707) setting the token audience | **No**: accepted and ignored, the audience is unchanged |
| Fallback: an optional client scope with an audience mapper | **Works**: requesting the scope adds the MCP server's audience to the token |

**Consequence for Phase 3 (WP 3.1, 3.2).** Use the fallback of section 8.3:

- clients are pre-registered per MCP client in use, or registered dynamically under explicit policies (no anonymous registration open to the internet);
- each MCP server has an optional client scope with an audience mapper for its own audience, and lists that scope in `scopes_supported` of its protected-resource metadata, so clients request it;
- the MCP server validates that audience and ignores `resource`.

Reassess when Keycloak supports Client ID Metadata Documents and RFC 8707. In the probe, the token carried two audiences only because the test client also has the `app1-api` mapper; a dedicated MCP client gets only the MCP audience.

## Session refresh: Keycloak omits the nonce on refresh, oauth2-proxy requires it

**Resolved, 13 November 2026, Keycloak 26.4.7 and oauth2-proxy v7.12.0: option 2, a Keycloak mapper. No oauth2-proxy check is weakened.**

**What was seen.** `scripts/t-session.sh` signed in, then called the backend every 30 s. It got `200` until 270 s, then the sign-in redirect, before the first token's 300 s lifetime was over. oauth2-proxy refreshed at its `cookie_refresh` of 4 minutes, then logged `error refreshing access token ... session is invalid, removing session`. Every browser user would have been signed out about every 4.5 minutes, which blocked the 5-minute access tokens of decision 13 and WP 1.10.

**Cause**, reproduced by `scripts/t-refresh-nonce.sh`: the ID token Keycloak returns on refresh has **no `nonce`**, while the first one carries the nonce of the authorization request (same `sid`, same `aud`). oauth2-proxy compares the nonce of the refreshed ID token with the session's ("nonce claim does not match the session nonce") and drops the session.

- **Keycloak follows the specification.** Since Keycloak 25 the nonce is added only to the ID token issued at authentication (upgrading guide, "Nonce claim is only added to the ID token"). OpenID Connect Core 1.0 with errata set 2, section 12.2: a refreshed ID token "SHOULD NOT have a nonce Claim, even when the ID Token issued at the time of the original authentication contained nonce; however, if it is present, its value MUST be the same".
- **oauth2-proxy does not.** It requires the nonce on every ID token, also after refresh. Unchanged in its changelog up to v7.15.6 and in its current source, so upgrading oauth2-proxy does not help. pac4j had the same defect and now checks the nonce on refresh only when present.

**Options considered:**

1. Skip the nonce check in oauth2-proxy (`insecureSkipNonce: true`). Works, but turns the check off at sign-in too. **Kept as the fallback** if option 2 disappears.
2. **Keycloak mapper "Nonce backwards compatible"** (`oidc-nonce-backwards-compatible-mapper`, no configuration) on the browser client. It puts the original nonce back into the refreshed ID token, which the specification allows ("if it is present, its value MUST be the same"). **Chosen.**
3. No refresh in oauth2-proxy with long access tokens: rejected, because it defeats the 5-minute tokens that make offboarding fast.

**Applied:** the mapper is on client `app1` in both realm files (`keycloak/realms/`). Results:

| Check | Without the mapper | With the mapper |
| --- | --- | --- |
| `scripts/t-refresh-nonce.sh` | nonce `null` after refresh | nonce `n-probe-1` after refresh, same as at authentication |
| `scripts/t-session.sh`, part 1 | sign-in redirect at 270 s | token refreshed after 270 s, `200` throughout, past the first token's expiry |

Also verified after `docker compose down -v` (realm re-imported from the files): `t-refresh-nonce.sh`, `t-session.sh` (same timings), `check.sh`, `t-perimeter.sh` and `t-browser.sh` pass.

**Consequences:**

- **Realm template (WP 1.2):** every browser client used by oauth2-proxy gets this mapper. Bearer-only and service-account clients do not need it.
- **Side effect:** the mapper also puts the nonce into access and refresh tokens, so backends see a `nonce` claim. It is not a secret after authentication and backends ignore it.
- **Upgrades:** the mapper is a backwards-compatibility feature and could be removed in a later Keycloak version. Re-run `scripts/t-refresh-nonce.sh` on every Keycloak or oauth2-proxy upgrade; if it fails, apply option 1. Drop the mapper if oauth2-proxy learns to accept a refreshed ID token without a nonce.

## V6: Keycloak back-channel logout received by oauth2-proxy

**Answered, 13 November 2026: does not hold. Fallback measured: the browser session ends 210 s after the Keycloak session, worst case about 4 minutes.**

- oauth2-proxy v7.12.0 has **no OIDC back-channel logout receiver**: no endpoint, and no handling of `logout_token` in the binary. Keycloak can send back-channel logout, but nothing would receive it.
- The other direction works: with `backendLogoutURL`, `/oauth2/sign_out` also ends the user's Keycloak session (`scripts/t-browser.sh`).
- The fallback of section 8.3 is 5-minute access tokens plus deletion of server-side sessions. `scripts/t-session.sh`, part 2, with the refresh fix above: an administrator ended bob's Keycloak session (admin API `logout`); the browser session kept working until oauth2-proxy's next refresh failed, then the backend call got the sign-in redirect (`302`) **after 210 s**. The worst case is `cookie_refresh` (4 minutes) plus one request. Deleting the user's sessions in Redis (WP 1.10) ends them at once.
- Disabling a user also stops Arcanum releasing tokens within about one minute (V13), independently of the browser session.

## WP 0.5: Arcanum spike against the provider mock

**13 November 2026.** All acceptance tests of WP 0.5 pass against real Postgres 17 with `transaction_timeout = 2s` (`../arcanum/test/acceptance`, run with `-race`):

| Test | Result |
| --- | --- |
| T7 | Consent URL carries the integration scope, `prompt=consent`, `access_type=offline`, PKCE S256 and `include_granted_scopes`; completion reports the granted scopes. Partial consent answers `200` with `satisfied: false`, then `insufficient_scope` on `POST /tokens`. The login half of T7 is configuration: oauth2-proxy requests `openid email profile` only |
| T8 | An expired access token is refreshed; a valid one is served from the encrypted cache with no provider call; `min_ttl_seconds` forces a refresh; a rotated refresh token is stored and used |
| T9 | 50 parallel requests on one expired connection, provider answering in 5 s: **1 provider call**, all 50 receive the same token in 5.09 s. During the provider call: **0** pool connections in use by Arcanum, **0** open transactions in `pg_stat_activity` |
| T13 | Same caller id bound in another realm: `404`. Caller of another application (other OAuth client): `404` (R8). User JWT of realm A on realm B's binding: `401`. Service token of realm A over the certificate of realm B: `401` (R14). A dump of `connections` and `oauth_states` contains no token or provider code; the data key does not unwrap with another master key |
| T14 | Completion by another signed-in user: `403 owner_mismatch`; the provider code is never exchanged (mock counter 0), no connection, audit row; the code is discarded, so the initiating user cannot complete it afterwards. Without a user JWT: `401`, and the code stays usable |

Also covered: single-use completion with an idempotent repeat, pending-state reuse (R12), delegations applied at completion (R3), refusals with audit rows (part of T12), `needs_reauth` at the first `invalid_grant` with exactly one provider call (R11), `external_account_mismatch`, and restore with `login_hint`.

`scripts/e2e-arcanum.sh` repeats the main path on the running stack with real Keycloak tokens and real mutual TLS. It also shows that the caller API refuses a TLS handshake without a client certificate and is not reachable through Caddy.

V9 and V14 were answered on Google on 14 November 2026: both hold (section "V9 and V14 on Google").

## WP 0.6: failure path, events and Keycloak user state

**13 November 2026.** Acceptance tests (`../arcanum/test/acceptance`, `-race`):

| Test | Result |
| --- | --- |
| T10 | Access removed at the provider: the job's token request gets `409 reauth_required` at the first `invalid_grant`, with one provider call and none on later attempts (R11); `connection.needs_reauth` with `reason: invalid_grant` is read with `GET /events`. The e-mail is backend work (WP 2.14) |
| T11 | Re-authorization with another account: `external_account_mismatch`, job stays paused. With the same account (link carries `login_hint`): same connection id, `connection.restored`, the paused job completes exactly once |
| T12 | Job without delegation, JWT of another user, JWT with `act`: `403` each time, each with an audit row |
| T15 | With a fake Keycloak admin API: disable → `owner_suspended` for user and delegated job, `connection.suspended`; re-enable → previous state, including `needs_reauth`; disable then delete → revoked at the provider; delete without disable → missed by the one-minute check, revoked by the hourly one; suspension longer than `suspension_max_days` → revoked |
| T17, events part | A caller reads only events of its realm and of its OAuth clients; paging with `limit` and `next_cursor`; `410 cursor_expired` below the purged id |
| Cursor rule | An event whose transaction commits 1.3 s after a later event: **lost** with no settle time, **delivered in id order** with the settle rule. This confirms section 6.8 needs both the 2-second transaction limit and the settle time |

### V13 on real Keycloak

`scripts/e2e-arcanum.sh` against Keycloak 26.4, with the sync at 5 s and the full check at 30 s (`arcanum/arcanum.yaml`; production values are 1 minute and 1 hour):

- alice disabled in the admin API: the delegated job got `owner_suspended` after 2 s; `connection.suspended` readable;
- re-enabled: token released again after 5 s; `connection.restored` readable;
- carol disabled, then deleted: revoked after 5 s, also at the provider;
- dave deleted without disable: still active after the short check, revoked by the full check; events `created, revoked`.

**Outcome: V13 holds.** The fallback (list all users) is not needed. Keycloak user ids are the `sub` of user tokens, so owners map directly.

## WP 0.2: Google login, passkeys, V5

**13 November 2026, Keycloak 26.4.7: passes with the provider mock.** `scripts/t-login.sh`, in both realms. **16 November 2026: passes on Google** with the identity provider of type `google` (section "Stack on Google with the real clients").

**Google, through the mock.** Keycloak's identity provider of type `google` has Google's endpoints built in, so the prototype uses type `oidc` under the alias `google`, pointing at the mock. For it the mock became an OpenID Connect provider: discovery, JWKS, RS256 ID tokens with the `nonce` of the request, userinfo. Keycloak checks the signature with the JWKS, uses PKCE S256 and requests `openid email profile` (T7, login half). Keycloak calls the mock through Caddy and trusts the prototype CA with `KC_TRUSTSTORE_PATHS`.

- First login creates the user, linked to `google` with the mock subject as federated user id; the e-mail is trusted (`email_verified` in the token). Second login: same user, and the mock shows no consent, as Google does once a grant exists.
- **No linking on e-mail (section 7.2).** The default first-broker-login flow offers to link a new federated account to an existing user with the same e-mail, after re-authentication or an e-mail check. The realms use a flow with only "Create User If Unique": a Google account with alice's e-mail is refused ("User with email ... already exists"), and alice keeps no federated identity. **Realm template (WP 1.2):** keep this flow. The migration of WP 1.7 pre-creates the links, so existing users never reach it.
- To repeat with Google: switch the provider to type `google` under the same alias (same broker redirect URI). Google's own claims (`hd`, picture) are not mapped and are not needed.

**Passkeys.** The `PASSKEYS` feature is on by default in 26.4. Enabling passkeys in a realm sets `webAuthnPolicyPasswordlessPasskeysEnabled` in the passwordless WebAuthn policy. The login page then offers "Sign in with Passkey" and the browser's passkey autofill (conditional UI), with no flow change. The test, with a Chromium virtual authenticator: pat signs in with a password, registers a passkey through the required action `webauthn-register-passwordless` (discoverable credential, user verification), then a fresh browser holding only the passkey signs in without username or password.

- **Admin API quirk:** a realm update that sets only `webAuthnPolicyPasswordlessPasskeysEnabled` answers `204` and changes nothing; the switch is stored only together with the rest of the passwordless policy. The realm files spell out the whole policy. The onboarding script of WP 1.2 must do the same.
- **One RP ID for all realms.** The RP ID is the host, `auth.proto.localhost`, for every realm on that Keycloak. A user with accounts in two realms has two passkeys for the same RP ID, and the browser's passkey picker can offer both on either realm's login page. Harmless (the other realm does not know the credential and refuses it), but confusing; the realm files give each realm its own `webAuthnPolicyPasswordlessRpEntityName`, which authenticators store with the passkey. Separate hostnames per realm would separate the passkeys, at the cost of a certificate and a hostname per realm.

**V5: does not hold.** Keycloak 26.4.7 has no authenticator that signs a user in with a code or a link sent by e-mail. The e-mail authenticators are only "Send Reset Email" (password reset) and the identity-provider account checks. Fallback, decision 21: the project starts without e-mail login. Reassess on Keycloak upgrades (`t-login.sh` lists the authenticators), or with an extension if FR2's "desirable" becomes binding. Still none in Keycloak 26.8.2 (15 November 2026).

## WP 0.7: chained login-then-consent

**13 November 2026: passes with the provider mock.** V3 on Google: holds with one signed-in account, two-account case still to run (section "V3 on Google"). **16 November 2026: passes on Google's real pages** (section "Stack on Google with the real clients"). `scripts/t-chained.sh`.

`backend-app1` is an Arcanum caller (`app1-backend`, mutual TLS with the instance certificate, a Keycloak service token, and the user JWT that oauth2-proxy forwards). `/app/` needs an active `drive-file` connection: it asks Arcanum for a token, and on `409 connection_required` redirects to the `authorize_url` of the answer. The return URL `/connections/result` completes the connection and goes back to `/app/`.

- **First access** of a new Google user: Keycloak login page, Google sign-in, login consent (`openid email profile`), then **directly** the consent of `google-app1` for Drive, then the application. No application screen in between (decision 17).
- **Next login**, in a new browser: Keycloak login page and Google sign-in only; the connection exists, so no consent.
- **`login_hint`.** For the hint to help, the consent URL of a *first* connection must carry it. Arcanum now takes it from the user token's e-mail when `email_verified` is true (the e-mail of the Keycloak user, trusted from Google at first login); for an existing connection it keeps the connection's account. Acceptance test `TestFirstConnectionLoginHint`. It stays a hint: who completes the consent is still checked by `complete` (R1).
- **V3 both ways.** The mock plays Google's possible answers: `account_chooser=hint_skips`, the chain above, and `always`, where its account chooser appears once more before the Drive consent. Both end connected; the fallback of V3, one extra click on first connection, works.
- The Keycloak login page is a step of the chain because it offers Google and passkeys. With Google as the only method of an application, oauth2-proxy could send `kc_idp_hint=google` and skip it.

## V9 and V14 on Google: both hold

**14 November 2026, on Google** with a test client of type "Web application" and `provider-probe` in paste mode (`begin`/`finish`, below), scopes `openid email`, `access_type=offline`, `prompt=consent`, PKCE S256. Raw results: `evidence/2026-11-14-google/`.

**V9: holds.** Four consents, each code exchanged after its delay: **30 s, 2 min, 5 min and 6 min all answered `200`** with a refresh token, revoked at once. In paste mode a delay counts from the moment the redirected URLs reach the probe, so each code was older than its delay by the time taken to paste it: the 5-minute completion window of R1 is inside Google's code lifetime with margin. The design keeps 5 minutes.

**V14: holds.** One consent, refresh token kept, then on the same refresh token:

| Step | Old secret | New secret |
| --- | --- | --- |
| Before the rotation | `200` | — |
| New secret added in the console ("Add secret"), both enabled | `200` | `200` |
| Old secret disabled | `401 invalid_client`, "The provided client secret is invalid.", effective within a minute | `200` |

So a client-secret rotation does not invalidate refresh tokens: users do not reconnect, and the key-compromise response for a leaked client secret is rotation, not revoking every connection. `revoke-all` is not needed in version 1 (fallback of V14 not taken). Google answers a disabled secret with `invalid_client`, not `invalid_grant`: Arcanum classifies it as a configuration error (`internal/provider/provider.go`, `KindClient`), so a wrong secret never moves connections to `needs_reauth`. The mock answers the same.

Console notes for the rotation procedure (OP3): a client holds at most two secrets; the secrets panel is on the right of the client page (on a phone it opens from the ⓘ icon); a new secret is shown in full only once. Rotation in production stays: add the new secret at Google, deploy it, restart Arcanum, then disable the old one, then delete it.

**Paste mode of `provider-probe`.** When the probe cannot run on the machine of the browser (here, a remote session), `begin -n N -pending f` prints N consent URLs and keeps their state and PKCE verifiers in `f`; the user allows each consent and copies the URL of the failed loopback redirect from the address bar; `finish -pending f -urls u -delays ...` (V9) or `-out rt` (V14) goes on as `code-lifetime` and `refresh-token` do.

## V3 on Google: holds with one signed-in account

**14 November 2026**, same client, a browser with **one** Google account signed in. Without `login_hint` Google showed "Choose an account" before the consent; with `login_hint` set to that account it went **directly to the consent**. The case V3 is really about, two accounts signed in to the same browser, was run on 16 November ("Stack on Google with the real clients") and holds too; at the time it was still to be run, and until then the fallback (one extra click on first connection) stays possible, and the flow works either way (WP 0.7 on the mock).

## Host names and the stack on Google

**14 November 2026.** The prototype now takes its host names as `<host><HOST_SUFFIX>` and its provider as `PROTO_PROVIDER=mock|google`, both set by `scripts/init.sh` and kept in `.env` (README, "Host names" and "Running the stack on Google"). The DNS zone for `example.test` takes no wildcard, so the names sit one level below the domain, `auth-arcanum-test.example.test` and so on. Each name needs its own record, and the certificate has one name per host.

How each component takes the suffix, with no generated files:

| Component | Mechanism |
| --- | --- |
| Compose | `${HOST_SUFFIX}` from `.env` (aliases, issuer URLs, mock clients) |
| Caddy | `{$HOST_SUFFIX}` in the site addresses, from the container environment |
| Keycloak realm files | realm-import placeholders `${HOST_SUFFIX}`, `${GOOGLE_IDP_*}`: they work inside strings, and for `providerId` too |
| oauth2-proxy | alpha config: `${HOST_SUFFIX}` (v7.12.0 runs envsubst on it); legacy options: `OAUTH2_PROXY_REDIRECT_URL`, `OAUTH2_PROXY_WHITELIST_DOMAINS` |
| Arcanum | new: `config.Load` replaces `${NAME}` from the environment, and an unset name is an error (`internal/config`). Secrets stay `*_file` paths |
| Scripts | `scripts/lib/hosts.sh` and `lib/hosts.js`: names, `curl --resolve` and Chromium `--host-resolver-rules` for each name, and `NO_PROXY` |

**Mock mode on `-arcanum-test.example.test`, before any DNS record exists:** `check.sh`, `t-perimeter.sh`, `t-browser.sh`, `t-login.sh`, `t-chained.sh`, `e2e-arcanum.sh`, `t-mcp-as.sh`, `t-refresh-nonce.sh`, `t-provider.sh` and `t-session.sh` all pass. `t-session.sh` gives the same timings as before: token refreshed after 270 s, browser session refused 210 s after the Keycloak session ends. With the default `.proto.localhost`, `check.sh`, `t-perimeter.sh`, `t-browser.sh`, `t-login.sh`, `t-chained.sh`, `e2e-arcanum.sh` and `t-refresh-nonce.sh` pass again.

**Google mode, checked with fake client ids** (no Google client exists for these names yet):

- Both realms import the identity provider `google` with type `google` and Google's endpoints.
- A login with `kc_idp_hint=google` redirects to `accounts.google.com/o/oauth2/v2/auth` with the login client, `scope=openid email profile`, PKCE S256, and redirect URI `https://auth-arcanum-test.example.test/realms/<realm>/broker/google/endpoint`.
- Arcanum loads `arcanum.google.yaml`, with the secret from the file given to `init.sh`. Its `409 connection_required` carries an `authorize_url` on `accounts.google.com` with the Arcanum client, `prompt=consent`, `access_type=offline`, `login_hint`, scopes `openid email drive.file`, and redirect URI `https://arcanum-arcanum-test.example.test/v1/oauth/callback`.
- In a window (Xvfb), `login.js` follows app1 → oauth2-proxy → Keycloak → Google and records `google /o/oauth2/v2/auth google-login > google /signin/oauth/error google-login`. The error page is Google refusing the fake client.

What is not checked: Google's pages with real clients, and whether Google lets Playwright's Chromium sign in. `PROTO_BROWSER_CHANNEL=chrome` is there in case it does not. Both were checked later, in "Stack on Google with the real clients".

The Google trace records each navigation *request*, redirects included. The authorization request carries `client_id` and `login_hint`; the page Google settles on may not. Only the path and the client's role are kept, never the query.

## Stack on Google with the real clients

**15 November 2026**, on a developer machine. `init.sh` with `HOST_SUFFIX=-arcanum-test.example.test`, `PROTO_PROVIDER=google` and the two Google clients: a login client and an Arcanum client. Both are in the shared Cloud project for now (next-steps 1.4). `check.sh` passes.

What Google answers, checked with curl (no sign-in):

| Request | First Google page |
| --- | --- |
| Keycloak login with `kc_idp_hint=google`, realm `shared-instance` | `/v3/signin/identifier`: the login client and its broker redirect URI are accepted |
| The same, realm `customer-acme` (client `app1`, redirect on `app1-acme<HOST_SUFFIX>`) | `/v3/signin/identifier` |
| Arcanum's `authorize_url` from a `409 connection_required` for alice, `google-app1` | First `/signin/oauth/error` with `redirect_uri_mismatch`: the client lacked `https://arcanum-arcanum-test.example.test/v1/oauth/callback`. After the URI was added: `/v3/signin/identifier` |

The `authorize_url` carries the Arcanum client, `prompt=consent`, `access_type=offline`, PKCE S256, `login_hint`, and scopes `openid email https://www.googleapis.com/auth/drive.file`.

Scripts that need no Google sign-in, on the stack in Google mode:

| Script | Result |
| --- | --- |
| `t-perimeter.sh` | All passed (T1, T2, T3, T6) |
| `t-browser.sh` | All passed (V1, V2, T4) |
| `t-mcp-as.sh` | Same answers as on the mock: V4 partly holds, the fallback scope works, the Trusted Hosts policy is restored |
| `t-refresh-nonce.sh` | Nonce kept after refresh |
| `t-session.sh` | Token refreshed after 241 s; browser session refused 180 s after the Keycloak session ends (210 s on 14 November; the difference is where the refresh falls) |
| `stub-backend`, `node --test` | 5 of 5 pass |

`t-login.sh`, partial run, stopped by the tester: passkey registration and passkey-only login pass in both realms. Each Google step reached `/v3/signin/identifier` and then timed out because the pages were not completed, so the Google rows of that run say nothing yet.

**16 November 2026: `t-login.sh` and `t-chained.sh` pass on Google's real pages**, with a test account (a test user of the consent screen, which is in Testing). The scripts filled Google's pages themselves (`PROTO_GOOGLE_CREDENTIALS_FILE`, below); the second run of each had no click by the tester.

| Script | Result |
| --- | --- |
| `t-login.sh` (WP 0.2) | All 22 checks pass. In both realms: passkey registration and passkey-only login; first Google login creates the user, linked to `google` with the Google subject, `email_verified` in the token; second login, same user; a Google account with the e-mail of an existing user is refused and that user keeps no federated identity. `backend-app1` receives the JWT of the federated user through oauth2-proxy. V5: still no e-mail login in Keycloak 26.8.2 |
| `t-chained.sh` (WP 0.7) | All passed. First access ends on the application, connected; Arcanum holds an active connection with the test account as external account; next login goes straight to the application, with no consent for the connection |

Google requests of the Arcanum consent (`google-app1`, with `login_hint`), one account signed in: `/o/oauth2/v2/auth` > `/signin/oauth/v3/consent` > `/ServiceLogin` > `/InteractiveLogin` > `/signin/oauth/v3/consent` > `/signin/oauth/warning` > `/signin/oauth/v3/consent` > `/signin/oauth/id` > `/signin/oauth/v3/consent`. Only three of them are pages; the others are redirect hops (below). The pages the user sees: **"Google hasn't verified this app"** (`/signin/oauth/warning`), **"You're signing back in to …"** (`/signin/oauth/id`), then the **Drive consent** ("… wants additional access to your Google Account"). No account chooser, so V3 holds again with one account. The unverified-app warning is the one page the mock does not play: it appears because the client asks a sensitive scope and the consent screen is not verified, and goes with Google verification (OP5 (c), next-steps 1.4).

**No second password prompt (corrects a first reading of the same day).** `/ServiceLogin` and `/InteractiveLogin` in the trace looked like Google asking for the password again before the Drive consent. They are not: logging the responses showed `/CheckCookie` `302` to `/accounts/SetSID`, `/ServiceLogin` `302` to `/InteractiveLogin`, and `/InteractiveLogin` `302` back to the consent, with no page in between, and the password was typed once per run. A probe (fresh profile, sign-in, then the exact authorization request of Arcanum) varied the conditions: sign-in on Google's own page or inside the login client's authorization request, with and without an earlier grant of the account to `google-app1` (the grant revoked between runs). No case showed a password page. `login.js` now marks each request Google answers with a redirect as `(redirect)` in the trace, so the pages are told from the hops; this matters for V3, which is about pages.

**Granular consent.** When the Arcanum client's consent is the account's first consent in the project (no login consent before it, as in the probe), Google shows one checkbox per scope, and `drive.file` is not selected by default: continuing without it gave a grant of `openid email` only. In the chained flow this did not happen, because the login consent comes first and the Drive consent then asks only for the additional scope. A user can still leave `drive.file` out; Arcanum then answers `insufficient_scope` with a new consent URL (`service.go`, `withConsentURL`), which the mock covers with `mock_grant_only`. The application should say why it asks again.

In `customer-acme`, `t-login.sh` saw `/v3/signin/accountchooser` on the Keycloak login: that step has no `login_hint`, so it is not a V3 page.

**Autofill.** With `PROTO_GOOGLE_CREDENTIALS_FILE` (a file outside the repository: e-mail on the first line, password on the second) `login.js` fills the identifier, password, account chooser and consent pages, and leaves any other page to the tester. After sign-in Google shows its pages in the account's language, not the browser locale, so the button names are matched in English and Italian; on a page it does not know, the log lists the visible controls. The password is never logged. With the change, every script passes again on the mock (`check.sh`, `t-login.sh`, `t-chained.sh`, `t-browser.sh`, `t-perimeter.sh`, `e2e-arcanum.sh`, `t-mcp-as.sh`, `t-refresh-nonce.sh`), and the stack is back on Google.

**16 November 2026: V3 holds with two accounts signed in**. `V3_SECOND_ACCOUNT=1 t-chained.sh` with a second test account (also a test user of the consent screen): all checks pass, with no click by the tester. With `PROTO_GOOGLE_SECOND_CREDENTIALS_FILE` the script first signs the window's profile in to both accounts through Google's `/AddSession`, then runs the chained flow as the first account.

- **With `login_hint`** (the Arcanum consent, `google-app1`): the same requests as with one account, `/o/oauth2/v2/auth` > `/signin/oauth/v3/consent` > `/ServiceLogin` > `/InteractiveLogin` > `/signin/oauth/v3/consent` > `/signin/oauth/warning` > `/signin/oauth/v3/consent` > `/signin/oauth/id` > `/signin/oauth/v3/consent`. The pages shown are again the unverified-app warning, "You're signing back in to …" and the Drive consent. No account chooser: Google picks the hinted account among the two.
- **Without `login_hint`** (the Keycloak login, `google-login`): `/v3/signin/accountchooser` is shown, on the first access and on the next login. So with two sessions it is the hint that skips the chooser.

On the first access, the autofill once found no control on `/signin/oauth/id` (the page was still loading) and continued it on its next look; the result does not depend on it.

Set-up issues on this machine, fixed:

- **Caddy health check.** `wget http://localhost:2019` in the container resolved `localhost` to `::1`, where Caddy's admin endpoint does not listen (`127.0.0.1:2019`), so Compose marked Caddy unhealthy. The health check now uses `127.0.0.1`.
- **Secret file mode.** Arcanum runs as uid 10001. A Google secret file of mode 600 owned by the tester gives `open /run/secrets/google_app1: permission denied`. Give the file mode 644 and keep it in a directory of mode 700. After changing the mode, recreate the container (`--force-recreate arcanum`).
- **Playwright.** The scripts `require('playwright')` and the machine had none. Install it outside the repository and pass `NODE_PATH`. Use a version whose browsers are already in `~/.cache/ms-playwright` (1.64.0 for Chromium 1248): the passkey steps use Playwright's headless shell even with `PROTO_BROWSER_CHANNEL=chrome`.
- **Local DNS.** The machine's resolver answers `10.8.1.23` for the host names, not `127.0.0.1`. The scripts are not affected (`--resolve`, `--host-resolver-rules`); a browser opened by hand does not reach the stack.

## Keycloak 26.8.2

**15 November 2026.** The image moves from `quay.io/keycloak/keycloak:26.4` (26.4.7) to `26.8`, which is 26.8.2, the latest release. The first start on the existing database migrated it through 26.5 to 26.8 with no error. Two changes were needed in the prototype; everything else passes as before.

**The admin API requires the client scope `kc-admin-api`.** From 26.8.2 on, the Admin REST API accepts a bearer token only if its audience is the realm's admin URL (`https://auth<HOST_SUFFIX>/admin/realms/<realm>`) and it carries the scope `kc-admin-api`. Keycloak creates the scope in every realm and assigns it to `admin-cli` and `security-admin-console` only; other clients get `401 Unauthorized`, with no event in the log. The check can be turned off (`--spi-admin-audience-check-enabled=false`); Keycloak advises against it, and the prototype keeps it on.

- Symptom: `check.sh` failed on `arcanum-sync: can read users` (`401` instead of `200`) in both realms, on the migrated database and after a fresh import.
- Fix: `arcanum-sync` has `defaultClientScopes: ["basic", "kc-admin-api"]` in both realm files. Its token now has `aud` = the realm's admin URL and `scope` = `kc-admin-api`; it no longer carries `resource_access`, yet Keycloak still applies the roles on its side: users `200`, clients `403`. `e2e-arcanum.sh` (V13, the user-state polling) passes.
- For WP 1.2: the realm template gives the sync client this scope. Any other client that calls the admin API needs it too.

**The passkey sign-in can finish without the button.** In the second browser of `t-login.sh`, the login page keeps a passkey-autofill request pending. Adding the credential to the virtual authenticator sometimes completes that request by itself, and the page leaves before the script clicks "Sign in with Passkey" (in the first run the click timed out in both realms). `lib/login.js` now clicks the button only if no code has arrived within 2 s. Both paths sign in with the passkey alone; the test still checks that no password is typed.

**Deprecation.** The realm option `webAuthnPolicyPasswordlessRequireResidentKey: "Yes"` logs a deprecation warning; the realm files now use `webAuthnPolicyPasswordlessResidentKey: "required"`, and the warning is gone.

**Results.** Mock mode, on `-arcanum-test.example.test`: `check.sh`, `e2e-arcanum.sh`, `t-perimeter.sh`, `t-browser.sh`, `t-mcp-as.sh`, `t-refresh-nonce.sh`, `t-login.sh` (twice), `t-chained.sh`, `t-provider.sh` and `t-session.sh` pass. `t-session.sh`: token refreshed after 270 s, browser session refused 210 s after the Keycloak session ends, as on 26.4. Google mode, no Google sign-in: `check.sh`, `t-perimeter.sh`, `t-browser.sh`, `t-mcp-as.sh` and `t-refresh-nonce.sh` pass. `stub-backend` `node --test`: 5 of 5. Arcanum `go vet` and `go test ./...`, acceptance tests on Postgres 17 included: pass (without `-race`, which needs cgo, not available on this machine).

Unchanged answers on 26.8.2:

- **V4:** same as on 26.4: no Client ID Metadata Documents (`400`), anonymous registration refused by Trusted Hosts, `resource` ignored, the fallback scope works.
- **V5:** still no authenticator that signs in with an e-mail code or link.
- **Session refresh:** the refreshed ID token keeps its nonce with the backwards-compatibility mapper, so oauth2-proxy refreshes.

Not run: the interactive Google sign-ins of `t-login.sh` and `t-chained.sh`, which need the tester.

## One Arcanum per instance (design 1.3)

**15 November 2026**, on a developer machine, provider mock, `HOST_SUFFIX=-arcanum-test.example.test`, Keycloak 26.8.2. The prototype now runs the version 1.3 code of `../arcanum` as two services: `arcanum` for `shared-instance` and `arcanum-acme` for `customer-acme` (README, "One Arcanum per instance"). One template, `arcanum/template.yaml`, with one values file per instance written by `init.sh`; databases `arcanum` and `arcanum_acme` with their own roles; one master key, one set of mock OAuth clients and one sync client per instance. The instance certificate authority and the client certificates are gone; the stub backend calls `http://arcanum:8443/v1`. Caddy routes only `GET /v1/oauth/callback` of `arcanum<HOST_SUFFIX>` and `arcanum-acme<HOST_SUFFIX>`. The scripts reach the caller APIs through a `toolbox` container on the Compose network. Stack started with `docker compose down -v` and `up -d --build --wait`.

| Script or test | Result |
| --- | --- |
| `go vet`, `go test -race ./...` | Pass; 14 acceptance tests on Postgres 17, `TestT13OtherRealmAndDump` included |
| `staticcheck`, `govulncheck` (latest) | Nothing reported |
| `check.sh` | All passed. New: both Arcanum healthy; each caller API answers `401` without a token on the Compose network; each values file sets its own issuer; each Arcanum role has `transaction_timeout = 2s` and cannot connect to the other's database |
| `e2e-arcanum.sh` | All passed, twice in a row, about 80 s. New: alice connects on the Arcanum of `customer-acme` with its own client `google-app1-acme` and its own return URL; T13 below |
| `t-perimeter.sh` | All passed: T1, T2, T3, T6 as before; T19 and T13 below |
| `t-browser.sh` | All passed (V1, V2, T4) |
| `t-chained.sh` | All passed, both answers of the mock to V3: the backend's calls to Arcanum go in plain HTTP |
| `t-login.sh` (mock) | All passed, both realms; V5 does not hold, as before |
| `t-mcp-as.sh` | Same answers as before: V4 partly holds, the fallback scope works |
| `t-refresh-nonce.sh` | Nonce kept after refresh |
| `t-session.sh` | Passed: token refreshed after 240 s, `200` throughout; browser session refused 181 s after the Keycloak session ends |
| `t-provider.sh` (mock) | All passed: V9 and V14 procedure |
| `stub-backend`, `node --test` | 5 of 5 pass |

**T13 in its new meaning** (a token of one realm on the Arcanum of the other):

- service token of `customer-acme` on the Arcanum of `shared-instance`: `401 invalid_service_token`, logged as `unknown key id`: the realm's signing key is not in the one JWKS this Arcanum trusts. The same with the user JWT of `customer-acme` sent as service token, and with a service token of `shared-instance` on the Arcanum of `customer-acme`; each Arcanum accepts its own realm's token (`200`) (`t-perimeter.sh`);
- a user JWT of `customer-acme` with a valid service token of `shared-instance`: `401 invalid_user_token` (`e2e-arcanum.sh`);
- the connection id of `shared-instance` on the Arcanum of `customer-acme`: `404 connection_not_found`; each database holds only its own instance's connections, and neither holds a token in clear (`e2e-arcanum.sh`);
- the provider callback of a `customer-acme` consent sent to the callback host of `shared-instance`: `400`, the `state` is unknown there; the same callback on its own host then completes normally (`e2e-arcanum.sh`). So the callback must reach the Arcanum that created the `state` (R26);
- a database read with a different master key releases nothing: acceptance test only, `TestT13OtherRealmAndDump`.

**T19** (`t-perimeter.sh`): no Arcanum port is published on the host; inside each container only 8080 and 8443 listen (plus Docker's embedded DNS on `127.0.0.11`); `GET /v1/oauth/callback` on each callback host is answered by Arcanum (`400` without `state`); `/healthz`, `/readyz`, `/`, every caller endpoint and `POST /v1/oauth/callback` answer `404` from Caddy. The admin socket of section 4.8 is not built yet (WP 2.1, 2.10b), so that part of T19 waits for it. On Linux the host itself can reach container addresses on the Docker bridge, so "from outside the instance" means another machine; what the prototype can show is that nothing is published and Caddy routes nothing else.

**On Google, without a sign-in.** Then `PROTO_PROVIDER=google ./scripts/init.sh`, `down -v`, `up -d --wait`: the Arcanum of `shared-instance` loads `template.google.yaml` with the real Arcanum client, `customer-acme` stays on the mock. `check.sh` and `t-perimeter.sh` pass. A token request for alice answers `409 connection_required` with an `authorize_url` on `accounts.google.com` for the Arcanum client `…-n4pi…`, whose first page is `/v3/signin/identifier`: the redirect URI on `arcanum<HOST_SUFFIX>` is unchanged and accepted. The Google sign-in runs are left to the tester; the stack is left in this mode for them.

Found and fixed while re-running:

- **`keycloak_sync` without its row.** `e2e-arcanum.sh` starts with `TRUNCATE` of the Arcanum tables. With version 1.3 `keycloak_sync` is one row created by the migration and written with `UPDATE`, so after the truncate the sync times were never recorded and the per-owner check ran every 5 s. `dave deleted without disable: still active after the one-minute check` then failed. Writing the times is now an upsert (`internal/store`), and `TestT15UserStateSync` deletes the row and checks that the next round records the times.
- **A race in the same check.** The per-owner check runs every 30 s, and the script looked 8 s after deleting dave: whenever a full check fell in those 8 s, the check failed. The script now deletes dave right after a full check completes (`last_full_check` changes), and fetches a new master-realm admin token first, since that token lasts 60 s.

Set-up notes for this machine: Go is not installed, so the Go tests, `staticcheck`, `govulncheck` and the `provider-probe` build of `t-provider.sh` ran in the `golang:1.26` image; port `55432` belongs to another project's Postgres, so the test database listens on `55433`; Playwright 1.64.0 comes from another project's `node_modules` through `NODE_PATH`.

## Operations per instance

**16 November 2026**, on a developer machine, provider mock, `HOST_SUFFIX=-arcanum-test.example.test`. The scripts of `../ops` (`../ops/README.md`) were run against the Arcanum of `customer-acme`, first step by step, then all together with `scripts/t-ops.sh` (57 s, all passed; twice, the second run in `evidence/2026-11-16-ops/t-ops.log`). The stack had been left on Google for the Google sign-in runs; it was switched to the mock with `PROTO_PROVIDER=mock ./scripts/init.sh`, `down -v`, `up -d --build --wait`.

| Step | Script | Result |
| --- | --- | --- |
| E4, dry run | `decommission.sh` without `--confirm` | Lists 1 connection, database, role, route, secrets, custody; changes nothing; asks for `--confirm customer-acme/1` |
| E4, caller without `may_revoke` | `decommission.sh --revoke-caller app1-ingest=...` | `DELETE` answers `401`; the script stops with the connection still there and nothing destroyed (the route stays removed) |
| E4 | `decommission.sh --revoke-caller app1-backend=...` | Route removed; connection revoked at the mock (audit outcome `success`); container, database `arcanum_acme`, role, the instance's backup dumps, its five secret files, its values file and its custody entry destroyed. The Arcanum of `shared-instance` untouched |
| E1 | `onboard.sh` | From nothing: values file from the template's `${NAME}`s, client secrets and sync secret copied from the hand-over files, database password and master key generated, key in custody with matching fingerprint, `-check-config` passes, realm and `arcanum-sync` client answer, database with `transaction_timeout = 2s` and no `CONNECT` for `PUBLIC`, Arcanum ready with no published port, callback `400` through Caddy and `/readyz` `404`. A second run is refused |
| After E1 | `check.sh`, `e2e-arcanum.sh`, `t-perimeter.sh` | All passed on the re-created instance (T13 across the instances and T19 included) |
| E2 | `backup.sh`, `backup-check.sh` | The set holds `arcanum_acme.dump` with the data of all eight tables, role in `globals.sql`, no master key (host file and custody entry compared; a negative test with the key in the text is detected), no Google refresh token in clear; 1 connection, key version 1, held in custody |
| E2, restore drill | `restore.sh` | After `DROP DATABASE arcanum_acme` and the host key file shredded: key v1 back from custody (fingerprint checked), database restored with its 1 connection, Arcanum ready, every row's key version loaded. Then `POST /tokens` for alice: `200`, `token.release` `success` in the audit log, no error in the log: the key from custody decrypts the restored data |
| E3 | `upgrade.sh` | Image built with `VERSION=0.1.0-proto.1`; `shared-instance` first, then `customer-acme`: `-check-config` with the new image, recreated, `arcanum -version` prints `0.1.0-proto.1` on both (`status.sh`). Refused: `latest`, and an image tagged `0.1.0-bad` whose release inside is `dev`. A release that passes `-version` and `-check-config` but never becomes ready is rolled back to the previous image, `.env` line restored (mode 600 kept). Both instances were put back on `dev` afterwards |
| E6 | `status.sh` | Health, release, image, published ports, callback, connections by state, Keycloak check age, rows per key version, custody entries, token releases per caller. Raises an alert for `shared-instance`: its key was made by `init.sh` and is not in custody, which is true |
| Whole prototype after the operations scripts | `check.sh`, `e2e-arcanum.sh`, `t-perimeter.sh`, `t-browser.sh`, `t-chained.sh`, `t-login.sh` (mock), `t-mcp-as.sh`, `t-refresh-nonce.sh`, `t-provider.sh` (mock), `node --test` | All passed. `t-session.sh` (10 minutes) not re-run: nothing it uses changed |
| Go | `go vet`, `go test -race ./...`, `staticcheck` | Pass, acceptance tests included; the only code change is `arcanum -version` |

Changes to the prototype for this:

- **Callback routes in files.** The Caddyfile imports `caddy/arcanum.d/*.caddy`, one file per instance, written by `init.sh` on a fresh set-up and by `onboard.sh`, removed by `decommission.sh`. Caddy reloads without a restart.
- **The Arcanum of `customer-acme` reads its own copies** of its client secrets and of its realm's sync secret (`secrets/arcanum_customer-acme_*`); the originals stand for the provider console and the realm, and stay with the mock and Keycloak.
- **Values file not required by Compose** (`env_file` with `required: false`), so the project still loads with an instance decommissioned.
- **Image per instance.** `arcanum` and `arcanum-acme` run `${ARCANUM_IMAGE_SHARED}` and `${ARCANUM_IMAGE_ACME}`, default `arcanum-proto/arcanum:dev`, which `provider-mock` builds; `init.sh` keeps the two variables in `.env`.
- **`arcanum -version`** prints the release, set at build time (`VERSION`), which is also the image label `org.opencontainers.image.version` and part of the start-up log.

Found on the way:

- **Revocation through the caller API has the caller's visibility.** `DELETE /v1/connections/{id}` revokes only connections on the OAuth clients of the caller's own integrations (R8). In the prototype template only `app1-backend` has `may_revoke`, so a connection on `google-app2` could not be revoked by the decommissioning script; it would stop before destroying anything. The admin command `connections revoke` (WP 2.10b) removes the limit; until then each OAuth client in use needs a caller with `may_revoke`.
- **A failed provider revocation still deletes the connection** (the audit outcome says `provider_revoke_failed`), so it cannot be retried from Arcanum. The decommissioning script counts these; deleting the instance's OAuth client at the provider ends the grants anyway. Under the fallback of V15 (one client for all instances) that no longer holds.
- **Key versions are fleet-wide.** The key block is in the one template, so a new master-key version is introduced on every instance at once, each with its own key. A compromise on one instance then means a rotation on all; keeping versions per instance would need the key list in the values file (`../docs/next-steps.md`, section 3).
- **Compose and missing secret files.** A secret file that does not exist is only a warning when the project loads, and an error when the container is created. The onboarding script places every file before it starts the service.
- **Compose `env_file` long syntax** must be a list (`env_file: [{ path: ..., required: false }]`); a single mapping is refused by this Compose version (v5.5.1).
- **Caddy, unknown host.** After its route file is removed, the callback host is answered by Caddy with an empty `200`, not a TLS error: the checks look for "not `400`", the answer of Arcanum without `state`.
- **The prototype's Postgres mounts the Arcanum role passwords** to create the roles at first start. A production Postgres needs no such mount: `onboard.sh` creates the role over `docker compose exec`. The decommissioning script destroys the password file anyway.
- **A restore drill on a copy** must not run against the real providers or Keycloak: the copy would refresh tokens and suspend users from stale data. The prototype drill ran on the instance itself, on the mock.

## T5: user disabled in Keycloak

**16 November 2026, Keycloak 26.8.2, oauth2-proxy v7.12.0, provider mock: passes with the limit of 5 minutes 30 s.** The test is `scripts/t-disable.sh`, run on `-arcanum-test.example.test` after `docker compose down -v` and `up -d --build --wait`. The log of the passing run is in `evidence/2026-11-16-t5/t-disable.log`.

A temporary user `erin` of `shared-instance` had a browser session on `app1`, a Drive connection (mock) delegated to `app1-ingest`, and a bearer JWT. The JWT was issued last, 1 s before the disable, which is the worst case. The user was then disabled through the admin API, and each call was repeated every 2 s. Two runs gave the same times within 1 s:

| Call | Refused after | Answer |
| --- | --- | --- |
| New Keycloak token, password grant | 0 s | `invalid_grant` |
| New Keycloak token from the user's refresh token | 0 s | `invalid_grant` |
| `POST /v1/tokens` for the user (backend with the user's JWT) | 3 s | `owner_suspended` |
| `POST /v1/tokens` of the delegated job | 3–4 s | `owner_suspended` |
| Browser session through `forward_auth` | 300 s | `302` to sign-in |
| Bearer JWT issued before the disable, at the backend | 330 s | `401` |

After the user was enabled again, the job got a token after 4–5 s and the user could sign in. The script then removed the connection and the user.

- **Arcanum.** The prototype's disabled-users check runs every 5 s (`arcanum/template.yaml`, `keycloak_sync.disabled_interval`). In production it runs every minute, so the bound is about one minute (T15).
- **Bearer JWT.** The reference middleware (`stub-backend/jwt.js`) accepts `exp` with 30 s of leeway. A JWT issued just before the disable is therefore accepted for up to 300 + 30 s. The first run, against a limit of 5 minutes, failed on this path. The tech lead then set T5 to 5 minutes 30 s (design section 9.8, decision 47).
- **Browser session.** This differs from V6. After a disable, the refresh fails with `invalid_grant` "User disabled". oauth2-proxy logs "Unable to refresh session" and **keeps serving the session** until the access token it holds expires, here at session age 5 min 0.6 s. After an admin logout (V6), the session ended at the first failed refresh. So for a disabled user the bound is the access-token lifetime counted from the last refresh, not `cookie_refresh`. Deleting the user's Redis sessions (WP 1.10) ends the browser session at once.

## WP 1.2: realm template

**16 November 2026, Keycloak 26.8.2: done.** `../ops/realm/` holds the template (`template.jq`), `render.sh` and `create.sh`. Rendered from the prototype's values, the two realms are identical to the hand-written files they replace (`jq -S` diff empty), and `init.sh` now renders them. `ops/realm/test.sh` creates the realm `tpl-test` through the admin API with no console step, with Google and Microsoft identity providers (`providerId` `microsoft` exists in 26.8.2; config key `tenantId`), and checks: issuer, `arcanum-sync` token with scope `kc-admin-api`, audience `arcanum` in every caller token, audience and nonce mappers on the application client, the flow without linking, passkeys, 5-minute access tokens. A second creation is refused; the test deletes the realm. The Microsoft provider was created disabled; its sign-in is not tried (V8).

## WP 1.5: JWT middleware as npm package and Rust crate

**16 November 2026: done.** `modules/jwt/` holds `@arcanum/jwt` (npm), `arcanum-jwt` (Rust) and `contract/cases.json`, 52 cases with their expected outcome (every code, leeway edges at 30 s, JWKS cache, refresh limit, outage). Both pass all of them (`modules/jwt/test.sh`; Rust 1.100 with clippy `-D warnings`). Both also accept a real Keycloak token and refuse it for another audience. The stub backends now run the npm package, and `t-perimeter.sh` passes with its refusals checked by the stable codes (T1, T2, T3, T6).

Two behaviours are new against the WP 0.4 code, and both are in the contract: a failed JWKS fetch also waits 10 s before the next attempt (an outage no longer means one fetch per request), and while the keys are unreachable a token with an unknown `kid` is refused as `jwks_unavailable` (HTTP 503), not as a forged token. The Rust crate's `reqwest` feature uses the system root certificates (`SSL_CERT_FILE` for a private CA); the bundled web roots did not trust the prototype's CA.

## WP 1.4: oauth2-proxy and Caddy templates

**16 November 2026: done.** `ops/proxy/` renders the oauth2-proxy configuration, its Compose service and the Caddy site block of one application from a values file. The prototype's application 1 is rendered from them (`init.sh`), replacing the hand-written files: `t-browser.sh` passes (sign-in through Caddy, oauth2-proxy and Keycloak; cookie `__Host-app1` with `Secure`, `HttpOnly`, `SameSite=Lax`; V2 header handling; T4), as do `check.sh` and `t-perimeter.sh`. `ops/proxy/test.sh` renders two applications of two instances and has Compose and Caddy validate the result.

- **Compose `extends:`** resolves the paths of the extended file relative to that file, not to the main Compose file: the first run mounted `./oauth2-proxy` under `oauth2-proxy.d/` and the proxy failed with "no such file". The template's default is `../oauth2-proxy`.

## WP 1.10: sessions and offboarding

**16 November 2026: done, with one run still to repeat.** The session settings are in the templates: 5-minute access tokens in the realm template, `cookie_refresh` 4 m and `cookie_expire` 10 h in the oauth2-proxy template (which refuses a refresh of 5 minutes or more). `ops/offboard.sh` (E7) is the admin action: it disables the user and ends their Keycloak sessions (`POST /users/{id}/logout`, which also kills refresh tokens); `--enable` undoes it; `--flush-sessions` empties the instance's Redis, because oauth2-proxy session keys carry no user name and one user's browser session cannot be picked out. `scripts/t-offboard.sh` passes (new token and refresh refused at once, no session left, found by e-mail, unknown user refused, enable, flush).

`t-disable.sh` (T5 timing) needs the stack on the provider mock; the stack here is on Google, so it was not run again after the templates. The settings it measures did not change; `t-session.sh` on the rendered proxy gave a refresh after 240 s and a session end 181 s after an administrator ended it. **Repeat `t-disable.sh` on a stack on the mock before the handover.**

## WP 1.11: Keycloak operations

**16 November 2026, Keycloak 26.8, Postgres 17: passes.** `scripts/t-kc-ops.sh` (about 6 minutes) runs `../ops/keycloak` on the prototype; runbook in `../ops/keycloak/README.md`.

| Measured | Result |
| --- | --- |
| Backup of the Keycloak database (3 realms, 34 users, 15 MB) | 1 s; 280 KB dump |
| Restore drill: scratch database plus scratch Keycloak | 35 s in all (restore 2 s, Keycloak ready 27 s, checks 4 s). The RTO of OP2 is 2 hours; production adds fetching and decrypting the off-host backup and rebuilding the host, to time in the first drill there |
| Real restore (`--replace`) | 25 s |
| Upgrade to a new image tag, with the new image first started on a copy | 77 s |
| After a restore | Same signing keys in every realm (`kid` equal), same user, client and credential counts, the probe client's secret still works: tokens issued before stay valid |
| Rollback | A failing post-check restores the set under the old image (41 s). Putting the old image back is not enough, because the new release migrates the schema at first start |
| A user created after the backup is gone, a user disabled after it is enabled again | As expected; the script lists the offboardings in the host journal since the backup, which the operator must disable again (README, "Restore") |

- **`t-refresh-nonce.sh` passed when its probe failed.** With no Playwright (`NODE_PATH` unset) both ID tokens were empty, and empty equals empty, so it printed "nonce kept". It now exits 2 when the first ID token has no nonce.
- **Metrics:** `KC_METRICS_ENABLED` and `KC_EVENT_METRICS_USER_ENABLED` give request latency by URI, HTTP status, the login counter `keycloak_user_events_total{event,error,realm}` and the database pool on the management port 9000, which Caddy does not route. Counters restart with Keycloak. Keycloak's event log stays off.
- **The dump holds everything:** realm signing keys, client secrets and password hashes. The set is mode 600 and checked for it; the off-host copy must be encrypted.
- **The awk of this host (mawk 1.3.4) reads `1.39E7` as 1.39.** Prometheus text uses that notation; `status.sh` sums with `jq`.
- **Not done here:** WAL archiving (RPO 5 minutes) and Prometheus itself. `alerts.rules.yml` is checked for syntax and for the metric names the prototype exposes, not run.

## WP 1.12: CI

**16 November 2026.** `ci/run.sh` is the one entry point; `.github/workflows/ci.yml` calls it: `static` (JWT contract of both middlewares, proxy templates, shell syntax, alert rules) and `stack` (the prototype on the mock from nothing, then T1–T4, T6, T19, T5, login, refresh nonce, realm template, offboarding, Keycloak backup, drill and status) on every push and pull request; `slow` (10-minute session test, Keycloak and per-instance ops cycles) nightly. Run locally on a clean stack in a separate Compose project: `static` 33 s; `stack` 13 steps, about 10 minutes, T5 340 s.

- **`t-login.sh` depended on the machine's language.** It matches Keycloak's English message ("already exists"); on this machine Chromium asked for Italian, so the no-linking check failed with an empty message. The test browsers now ask for `en-US`.
- **First runs on GitHub: three failures, none of them in the design.** Run 4 is green (stack job about 13 minutes, of which T5 340 s). The failures: `node --test test/` means a file on Node 22 (the runner's); `create.sh` decoded the token payload with `base64 -d`, which exits 1 on unpadded base64url with GNU coreutils depending on the token's length (the realm check passed here and failed there; jq decodes it now); the T5 bearer check wanted a last success strictly before 330 s, and the success at exactly 330 s is inside the bound.
- **Nightly `slow` set:** green on GitHub after one fix (run of 16 November 2026, about 35 minutes). Its first run failed because the Keycloak backup sets sat in `backups/keycloak`, which the Arcanum scripts took as their newest set; they are now in `backups-keycloak`.
- The runner needs no secret: the stack runs on the provider mock, with certificates and secrets generated by `init.sh`.

## WP 2.1: service scaffold

- **Keys per instance.** The template holds no key version: `ACTIVE_MASTER_KEY` and `MASTER_KEY_VERSIONS` are in each instance's values file, and `master_key_file` names the file by `{version}`. A rotation on one instance changes only its values file (decision 42; the owners chose this over a fleet-wide key block on 17 November 2026). The `ops` scripts read the versions from the values file.
- **Admin socket.** `/run/arcanum/admin.sock`, mode 0600, inside the container; `arcanum admin status` works there. The service listens on 8080 and 8443 only; a second container has no path to the socket. Commands that change state: WP 2.10b.
- **`readyz`** reads every key file at each call.
- **Upgrade lesson.** An image built before this change refuses the new template at `-check-config` (`field master_key_versions not found`). `upgrade.sh` caught it before any restart. A release that changes the template format needs its template deployed with it.
- **Run:** `go vet`, `go test -race ./...` with Postgres; `t-ops.sh` all passed (decommission, onboard, backup, restore from custody, upgrade and back); `check.sh`, `e2e-arcanum.sh`, `t-perimeter.sh` passed, all on the mock, 17 November 2026. Not run for WP 2.1: the invalid-case list of section 4.5 beyond the unit tests of `internal/config`.

## WP 2.2: authentication middleware

The middleware came with the spike; WP 2.2 adds the proof. `internal/auth/auth_test.go` has 15 service-token cases and 8 user-token cases, each refused with `invalid_service_token` or `invalid_user_token`: expired, no `exp`, issuer of another realm, wrong or missing audience, unconfigured `azp`, another key, unknown `kid`, HS256, ES256 with an unknown key, `alg: none`. An `act` claim gives `impersonation_not_allowed` with the subject for the audit. The JWKS is fetched once, and an unknown `kid` refetches at most every 10 seconds. `TestCallerNotAllowedAndBearerRefusals` covers `caller_not_allowed` and the bearer forms over HTTP. Every 401 and 403 code of section 6.7 now has a test; `staticcheck` is clean (17 November 2026).

## WP 2.3: data layer

The eight-table schema (all but `release_pauses`, WP 2.10b), the 2-second `transaction_timeout` and the envelope encryption came with the spike. WP 2.3 adds the re-wrap job: `RewrapKeys` moves the data keys of rows that are not on the active master key, 100 rows per transaction, `FOR UPDATE SKIP LOCKED` so a refresh in progress is not blocked; it runs at each round of `Service.Run`. Only the 32-byte data keys are written: a test checks that the encrypted refresh token is byte-identical afterwards, and that a service holding only the new version releases tokens and completes a pending consent. `Service.KeyStatus` gives the rows per version for `keys status` (WP 2.10b). Rows that cannot be moved (a version that is not loaded) are logged and left, and the others are still moved.

- **Finding, fixed:** a used `oauth_states` row cleared its provider code and data key but kept `code_key_version`, so a retired master-key version looked in use, and `ops/restore.sh` asked for it. Both statements now clear it.
- **T16 in the database:** the refresh token copied into the access-token column, and a data key copied to another row, release nothing (`TestT16CopiesInTheDatabase`, `TestT16MasterKeyRotation`). `go test -race ./...` with Postgres and `staticcheck` pass (17 November 2026).

## WP 2.4: provider adapter

The adapter and the mock came with the spike; WP 2.4 adds the proof of the mapping table of section 6.7, at three levels. `internal/provider/google_test.go`: the consent URL (forced consent, S256, offline, incremental scopes, no secret), code exchange and refresh requests, 14 provider answers (`invalid_grant`, `interaction_required`, `admin_policy_enforced`, `invalid_client`, `unauthorized_client`, other 4xx, 429, 5xx, HTML bodies, an error in a 200) each checked for kind, reason and code on both exchange and refresh, nine unusable 200 answers (no refresh token, no ID token, wrong audience, expired ID token, malformed), timeout and refused connection, revocation (`invalid_token` counts as success), and no secret in any error text. `TestProviderErrorMapping`: what each answer does to the connection and the caller at refresh time (`409 reauth_required` with the event reason, `502 provider_error` with the state unchanged and `last_error` kept, `503 provider_unavailable`, lease released in every case). `TestProviderErrorMappingAtCompletion`: the same table at `POST /connections/complete`, with no connection created. No defect found. `staticcheck` clean (17 November 2026).

## WP 2.5: authorize, callback, complete

The three endpoints came with the spike (T7, T14 and the completion tests passed already). WP 2.5 adds `consent_flow_test.go`, for the cases of section 6.3 and 6.4 that no test reached: 18 refusals of `authorize` (no user JWT, integration, owner type, owner id, five forms of near-miss return URL, six forms of refused delegation including one across OAuth clients, unknown body field), with no state left behind, and a suspended owner; the state is random, stored only as its hash, and lives 10 minutes; the callback with no, unknown, used, denied, errored and expired state (a page with `400` where there is no return URL to trust, `consent_denied` and `state_expired` redirects otherwise, `Cache-Control: no-store` and `Referrer-Policy: no-referrer` always); the success redirect carries the completion code only, the provider code is stored encrypted, and no connection exists before `complete` (R1); an expired completion gives `invalid_completion` and creates nothing; an incremental consent adds a scope to the existing connection (one row, `include_granted_scopes`, `login_hint` of the connected account) and both integrations are satisfied. No defect found. `go test -race ./...` with Postgres and `staticcheck` pass (17 November 2026).

## WP 2.6: POST /tokens

The endpoint came with the spike (T8, T9, T12 and the pending-state test passed already). WP 2.6 adds `token_flow_test.go`: `min_ttl_seconds` (default five minutes, a smaller value does not lower it, 1800 accepted, 1801, 86400 and -1 refused); the answer (fields, no refresh token or data key, `Cache-Control: no-store`); the decisions before any provider call (`connection_required`, `reauth_required`, `owner_suspended`, `insufficient_scope`, `delegation_required`, foreign return URL), with `authorize_url` only when a user JWT and an allowed return URL are present; the audit rows of every refusal and of the success; the lease across two processes on one database (20 concurrent requests, 800 ms provider, one provider call, one token for all); a dead holder (an expired lease is taken over) and a live one (the waiter returns without calling the provider); and no access or refresh token in the log, on the paths that log (rejected client, decryption failure, refused requests). The lease tests were repeated four times with `-race` without a failure. No defect found. `staticcheck` clean (17 November 2026).

## WP 2.7: connections, delegations, integrations

New code: `GET /v1/connections` (filters `owner_type`, `owner_id`, `integration`; id order; paged with `limit` and `after`, `next_after` when more follow), `GET /v1/integrations`, and `PUT` and `DELETE /v1/connections/{id}/delegations/{caller}`. The paging is an addition to section 6.6, which had none: a backend that reconciles after `cursor_expired` must be able to walk a large instance. The delegation endpoints take the owner's JWT always (`invalid_user_token` without, `owner_mismatch` for another user), apply the `authorize` rules through the one `checkDelegations`, refuse a suspended connection, and audit every change and refusal; `DELETE` is idempotent. Contract tests (`connections_api_test.go`): the 12 fields and their types, no secret in any connection document, the filters, the refused queries, paging over five connections in pages of two, an empty list is `[]`, visibility (a caller on another OAuth client sees nothing and gets `404` by id, the same as for an unknown id; two applications on one client share the connection and each sees only its own integrations), and the delegation cases above, including that a delegation takes effect and ends at once for a job's `POST /tokens`. `go test -race ./...` with Postgres and `staticcheck` pass (17 November 2026).

## WP 2.8: events

The events table, `GET /events`, the cursor and the retention came with the spike; T17 and the late-commit test passed already. WP 2.8 adds `events_contract_test.go`: the exact document of section 6.8 for `created`, `scopes_changed`, `needs_reauth` and `revoked` (field count, id format `evt_` and 14 hex digits, `occurred_at`, `reason` only where the table gives one, increasing ids) in the order the changes were made; the settle rule with its real 5 seconds (a fresh event and one of 4 seconds are not returned, one of 6 is); the parameters (eight forms of a bad `after`, `limit` 0, -1, 101, `abc` and 1.5, `next_cursor` null when there is nothing, a cursor beyond the last event comes back unchanged, the default page of 100 with `has_more`, the second page of 50); and the retention (events of 6 days stay, the purge mark never moves down, a reader with no cursor is never refused).

- **Defect, fixed:** `GET /events?limit=0` returned the default page, where section 6.8 allows 1 to 100 and answers `422 invalid_request` outside it. An explicit `limit` below 1 is now refused; an omitted one still gives 100.
- `connection.suspended`, `restored` and `revoked` with `user_deleted` and `suspension_expired` are covered by T15 and the revoke test; `revoked` with `reason: admin` waits for WP 2.10b.

`go test -race ./...` with Postgres and `staticcheck` pass (17 November 2026).

## WP 2.9: state machine and keep-alive

New code: `KeepAliveRound` (`internal/service/keepalive.go`), run by `Service.Run` each minute. It refreshes active connections not refreshed for 24 hours, 50 per round, oldest first, through the same single-flight and lease as a request. Tests (`keepalive_test.go`): T10 without any job (the user withdraws access, the connection is `needs_reauth` with its event and no request made, and no second attempt, R11); a connection of 23 hours is left alone; a healthy refresh is stored with no audit row, and a rotated refresh token works at the next keep-alive; suspended and `needs_reauth` connections are skipped however old; a provider failure leaves the connection `active`, is audited and is not retried at the next round; the batch bound and the order; a request that arrives during a keep-alive shares its one provider call; and the service loop runs it with no call from the test. `TestStateMachine` walks every arrow of the diagram of section 4.3 (a repeated suspension or restore writes one event and keeps `suspended_at`; `needs_reauth` survives a suspension; a consent with the same account returns `needs_reauth` to `active`; a suspended owner can neither authorize nor get a token; revocation from each of the three states deletes the row), and that no stored status is outside the three. No defect found. `go test -race ./...` with Postgres and `staticcheck` pass (17 November 2026); the new tests passed three times in a row.

## WP 2.10: audit, rate limits, metrics

New code. **Limits** (OP4, in process, with the values of the design as defaults and a `rate_limits` block to change them): 500 requests per second per process before authentication (health checks free); `POST /tokens` 50 per second per caller with a burst of 100, overridable per caller; `authorize` 10 per minute per (caller, user) besides the 10 pending states; provider refreshes per connection 3, one more every 5 minutes, with the cached token returned above the limit while it has a minute left and `429` otherwise; 32 concurrent calls per provider, the others wait. A `429` carries `Retry-After` (the time until the bucket has a place) and names the limit. The refresh bucket is taken once per shared refresh, not per waiter: fifty waiters on one refresh use one token. **Metrics**: a Prometheus page on a third listener (`metrics_listen`) with token decisions per caller and outcome, `429` per limit, provider refreshes by outcome and a fixed set of codes, connections by status, rows per master-key version, the age of the Keycloak check and calls in flight; verified live in the prototype container (reachable from another container on the network, not on the caller port, and no user, token or e-mail in it). **Alerts**: `ops/arcanum.alerts.rules.yml` (nine rules, including any `429` and releases above four times a caller's weekly baseline), checked for syntax in CI, not run: the prototype has no Prometheus. **Audit**: a token decision writes one row, and rows older than `audit_retention_days` are deleted (both tested; a `429` is a limit, not a decision, and writes none).

Tests (`rate_limits_test.go`, `internal/ratelimit`, `internal/config`): each limit reached and the `Retry-After` it gives; another caller or user or connection untouched; the per-caller override; the limiter's burst, slow refill, sweep and concurrency; the page and what it never contains. The harness runs with limits no other test reaches. No defect found. `go test -race ./...` with Postgres and `staticcheck` pass (17 November 2026); the new tests passed three times in a row. The values are validated against the real load only by the test of WP 2.18 at five times the expected peak.

## WP 2.10b: admin commands (T18)

New code over the socket of WP 2.1: `arcanum admin status`, `keys status`, `release status`, `release pause` and `resume` (`--caller`), `connections revoke <id>`, `sync run`; the table `release_pauses` (migration `0003`); the check in `POST /tokens` (`503 release_paused`, audited, nothing else decided); an `arcanum_release_paused` metric and an alert after two hours. Every command that changes something takes `--actor` and `--reason`, checked by the service (present, at most 200 printable characters), and writes `admin:<actor>` rows with action `admin.<command>`; a refused command writes none. A resume with no caller lifts only the instance-wide pause, and says what is still paused. A pause is read from the database at most one second old: a second process sees it, and it survives a restart.

T18 in two parts. **In process** (`TestT18AdminCommands`, over a real Unix socket and the real command line): the refusals (no actor, blank, too long, a newline, unknown command, unknown caller), pause of one caller (it gets `503`, `GET /connections` and `authorize` keep working, another caller is not paused), a second pause changes nothing, resume, a pause of the whole instance for three callers, a restarted process still refusing, `connections revoke` (provider revocation, event with `reason: admin`, the connection gone), `sync run` (a disabled user is suspended), every audit row by its exact text, and the search of every output (about 2 KB) for the released access token, `mock-rt-`, `mock-code-`, `access_token`, `refresh_token` and `1//`: none. **On the prototype** (`scripts/t-admin.sh`, live service of customer-acme on the mock): the socket is mode 600 and owned by the service user, on no volume or bind mount, absent from the toolbox container; the container listens on 8080, 8443 and 9090 only, and neither answers an admin path; the same commands against the live service with the same search for the two tokens it released. `ops/restore.sh` now runs `release pause` as its step 6 (`t-ops.sh` checks that the restored instance answers `503`, that `status.sh` and `release status` show the pause, and that `release resume` lifts it); `status.sh` shows active pauses.

- **T19 changed:** the perimeter check expected two listening ports; there are three since WP 2.10 (9090, metrics). `t-perimeter.sh` now expects `8080 8443 9090` and that `/metrics` is not served through Caddy. This was caught by running the whole set, not by the metrics change itself.

`go test -race ./...` with Postgres and `staticcheck` pass; `t-admin.sh`, `t-ops.sh`, `check.sh`, `e2e-arcanum.sh` and `t-perimeter.sh` pass on the mock (17 November 2026).

## WP 2.11: OpenAPI file

New: `api/openapi.yaml` (OpenAPI 3.1, 13 operations, two security schemes, 22 error codes, closed schemas) and `api/check.py`. Three checks, in CI as `ci/run.sh api` (a new `api` job in the workflow): the file is valid OpenAPI 3.1; `TestOpenAPIListsEveryRoute` (the file lists exactly the routes the two listeners serve, which `api.Routes()` now reports); and every exchange of the acceptance suite, 971 of them, recorded by a wrapper on the handlers (`ARCANUM_EXCHANGE_LOG`) and validated by `check.py` with Python's `jsonschema`, a different implementation than the service's. It fails on an undocumented operation, status, content type or header, on a body that does not validate (schemas are closed, so an extra field fails), and on a success answer sent without the proof the operation needs. The checker was tried on a log with five invented faults (an extra field, a missing required one, status 418, a missing `Cache-Control`, an unknown path): it reported all five. `TestSection69SynchronousUpload` runs the example of section 6.9 end to end: case B (`409` with the consent URL), consent, `complete`, case A (a token the provider accepts), and a second upload from the cache.

- **Spec fixes the checks forced:** the file lacked `internal_error` (`500`) on every caller operation (a stored value that does not decrypt answers it), the `Content-Type` of requests, a body on the callback's `302` (Go's `http.Redirect` writes a short HTML link) and a `description` that the validator refuses inside a media type. No defect in the service.
- **Gaps, listed by the checker and left:** 18 of the 70 documented answers are never produced by a test (mostly `429` and `500` on operations other than `POST /tokens` and `authorize`, and the callback's `500`); they are documented from the design and from the code, not exercised.
- **Added:** every endpoint answers a call with no service token with `401 invalid_service_token` as `problem+json`, and the health checks answer on both listeners, `503 not_ready` included (`TestEveryEndpointNeedsAServiceToken`).

`go test -race ./...`, `staticcheck`, the spec validation and the exchange check pass (17 November 2026). CI runs the Go tests for the first time here: until now they ran on this machine only; WP 2.18 extends this to T1–T19 and the load test.

## Decommissioning through the admin socket

**18 November 2026.** `ops/decommission.sh` now revokes each connection with `arcanum admin connections revoke` instead of `DELETE /v1/connections/{id}` with the token of a caller that has `may_revoke`. The limit of one such caller per OAuth client is gone, and each revocation is in Arcanum's audit log as `admin:<actor>` with the reason. The flag `--revoke-caller` is refused. The helpers `service_token` and `internal_curl` of `ops/lib/common.sh` had no other user and are removed. `t-ops.sh` checks that the old flag is refused, that a decommission with Arcanum stopped destroys nothing, and that every connection is revoked through the socket. `t-ops.sh`, `check.sh`, `e2e-arcanum.sh`, `t-perimeter.sh`, `t-admin.sh` and `ci/run.sh static` pass on the mock. The run had connections on `google-app1` only; a connection on `google-app2`, which the old path could not revoke, is not in the test.

## OP7: removal from one application (decision 53)

**18 November 2026.** OP7 is closed by decision 53: an OAuth client is never shared between two applications, so a connection belongs to one application and removing a user from it is the existing `DELETE /v1/connections/{id}` with `may_revoke`. No change to the service or to the OpenAPI file. `TestT12RemovedFromOneApplication`: anna is connected on application 1 (with a delegation to `app1-ingest`) and on application 2; the orphan check of application 1 sees only its own connection; `app1-ingest` cannot revoke it; `app1-backend` revokes it with no user JWT (`204`, one provider revocation, `connection.revoked` with `revoked_by_caller`, one audit row); the job then gets `403 delegation_required`, the same refusal as a job never delegated, and application 2 still gets tokens. `ci/run.sh api` passes (Go tests, exchanges against the OpenAPI file); the spec check passed in a `python:3.12` container.

## WP 2.18: the stack scripts of Arcanum in CI

**18 November 2026.** The `stack` job of `ci/run.sh` now also runs `e2e-arcanum.sh` (T7 and T13 on the two instances, 82 s), `t-chained.sh` (WP 0.7, 5 s) and `t-admin.sh` (T18 on the container, 6 s), after the login checks and before T5. With the in-process tests of the `api` job, T1–T19 all run in CI. Left out: `t-provider.sh` (needs Go on the runner; V9 and V14 are answered), `t-mcp-as.sh` (Phase 3) and `t-theme.sh` (screenshots). `t-ops.sh` stays in the nightly `slow` set. Run here on the running stack on the mock: 16 steps, none failed. Not yet run on GitHub.

## WP 2.17: master-key rotation drill and key-compromise runbook

**18 November 2026.** New `ops/rotate-key.sh` in three steps, `prepare`, `activate` and `retire` (runbook E8 in `ops/README.md`, with the key-compromise procedure of design section 4.7). The Compose file is the instance project's, so the mount of each key version is added and removed by the operator; each step checks it and prints the lines. Docker refuses to recreate a service whose secret file is missing (tried: "bind source path does not exist"), which sets the order: the new key's file exists before its mount is added (`prepare`), and the old key's mount is removed before its file is destroyed (`retire`).

The drill is step 5 of `t-ops.sh`, on `customer-acme` with a copy of `compose.yaml`: a second `prepare` is refused; `activate` without the mount is refused and prints it; after `activate` the values file has v2 active and v1 still read, and a token is released during the re-wrap; the re-wrap job moved the row to v2 within a minute; `retire` is refused while v1 is mounted; after `retire` v1 is off the values file and the host, its custody entry is kept and marked `retired`, a token is released with v2 only, `status.sh` raises no alert and `keys status` shows v2 alone. The instance is then brought back to the layout of `compose.yaml` by decommission and onboarding. `t-ops.sh` passes (all five steps).

Not drilled: the restore of a backup older than a retirement (documented in E8), and the client-secret step of the compromise runbook, which needs the provider console (V14 showed the mechanism on Google).

## WP 2.18: load test

**18 November 2026.** `arcanum/test/acceptance/load_test.go` (build tag `load`; `ci/run.sh load`, run by hand: kept out of the GitHub workflow on 18 November 2026 for its cost). It runs the service in process, as the acceptance tests do, but with the OP4 defaults (`ApplyDefaults`, now exported), a pool of 10 database connections, the 2-second `transaction_timeout`, real HTTP, the background loop running, and the provider mock answering each refresh after a delay; callers send at a fixed rate (open loop). The provider mock now counts the most refreshes in flight (`max_refresh_in_flight`). The expected peak is not known: the test assumes 10 tokens per second per caller and runs at 5 times that, 50 per second for each of `app1-backend` (user JWT) and `app1-ingest` (delegated job), which is the default limit itself.

Default run (200 connections, provider 300 ms), all passed:

| Phase | Caller | Rate | Answers | p50 | p95 | p99 | max |
| --- | --- | --- | --- | --- | --- | --- | --- |
| steady, 60 s, cached tokens | app1-backend | 50/s | 3000 × 200 | 3.0 ms | 4.5 ms | 6.1 ms | 23.7 ms |
| | app1-ingest | 50/s | 3000 × 200 | 3.8 ms | 5.4 ms | 7.3 ms | 23.4 ms |
| storm, 20 s, every token expired | app1-backend | 50/s | 1000 × 200 | 3.0 ms | 309 ms | 314 ms | 337 ms |
| | app1-ingest | 50/s | 1000 × 200 | 3.8 ms | 310 ms | 314 ms | 354 ms |
| above, 10 s | app1-backend | 50/s | 500 × 200 | 2.9 ms | 4.6 ms | 6.6 ms | 9.4 ms |
| | app1-ingest | 100/s | 599 × 200, 401 × 429 | 3.2 ms | 4.9 ms | 6.1 ms | 9.5 ms |

Storm: 200 provider refreshes for 200 connections (one each, both callers sharing it), at most 32 in flight (the limit), no audit row with an error. Above the limit: about burst plus 10 s of rate passed (599 for 600 expected), every `429` had `Retry-After`, and the other caller was untouched. Database pool: 25 710 acquisitions, 5 of them waited, mean wait 4 µs.

Harder run, by hand (`LOAD_USERS=1000 LOAD_PROVIDER_DELAY_MS=1000 LOAD_SECONDS=20`): passed, one refresh per connection, at most 32 in flight, no error; but the storm's p50 was 6.5 s, p95 20 s and max 22 s, the time to work through 1000 refreshes 32 at a time at 1 s each. The refresh lease (30 s) is taken before the wait for a provider slot: in one process single-flight prevents a second refresh, so no duplicate happened, but a queue longer than 30 s across two processes (an upgrade overlap) could refresh twice. The point for the owners is in `docs/next-steps.md` (OP4).

Limits of the test: it measures the service and Postgres, not the container, the network or Keycloak; the load at 5 × the real peak on a real instance is the integration part of WP 2.18.

## Native apps with a platform sign-in: JWT Authorization Grant (first consumer's review)

**18 November 2026, Keycloak 26.8.2, provider mock.** The first consumer keeps the native Google sign-in of its Android app (Credential Manager, a Google ID token) and proposes that its backend send that ID token to Keycloak with the JWT Authorization Grant (RFC 7523) as a confidential client, read the Keycloak `sub`, and then issue its own native session. `scripts/t-native-grant.sh` checks the Keycloak side in realm `shared-instance` with a client `app1-login` and the identity provider `google` (type `oidc` on the mock, client `google-login`), and restores the realm afterwards. Output: `evidence/2026-11-18-native-grant/t-native-grant.txt`; 16 checks, all passed.

Settings, read from the 26.8.2 classes and confirmed on the stack:

- Identity provider: `jwtAuthorizationGrantEnabled`, `jwtAuthorizationGrantAssertionReuseAllowed`, `jwtAuthorizationGrantMaxAllowedAssertionExpiration` (seconds after `iat`; default 300 for type `oidc`, **3600 for type `google`**), `jwtAuthorizationGrantAllowedClockSkew`, and `allowClientIdAsAudience`.
- Client: `oauth2.jwt.authorization.grant.enabled`, `oauth2.jwt.authorization.grant.idp` (the allowed identity providers), and `oauth2.jwt.authorization.grant.audience`, a per-client map from identity provider to accepted audiences (`[{"key":"google","value":"<audience>"}]`). That map is the "custom accepted audience". Without it the accepted audiences are the realm issuer and its token endpoint, plus the identity provider's own client id when `allowClientIdAsAudience` is on.
- On type `google`, `isAssertionReuseAllowed()` always returns `true`: reuse cannot be turned off for Google.

Results:

| Case | Result |
| --- | --- |
| Linked user, `aud` = the identity provider's client (`allowClientIdAsAudience`) | `200`; access token only, no refresh token; `azp` = `app1-login`, `aud` = `account`, 300 s, `sub` = the Keycloak user id; no `sid`, and the user has no session afterwards (transient) |
| Same assertion twice, reuse allowed | `200` both times |
| Account with no linked user | `400 invalid_grant` "User not found": the grant never creates or links a user |
| Linked user, disabled | `400` "User is not enabled" |
| Linked user with a required action | `400` "Account is not fully set up" |
| ID token issued to another client of the provider (`aud` = `google-app1`) | `400` "Invalid token audience" |
| Assertion older than the maximum age (set to 5 s, used after 8 s) | `400` "Token was issued too far in the past to be used now". The mock's `exp` is always `iat` + 3600, so an expired `exp` was not tried; the age limit is the stricter bound |
| Reuse not allowed, assertion with no `jti` | `400` "Token jti claim is required" on the first use: without reuse a Google ID token can never be used |
| `allowClientIdAsAudience` off, no client audience | `400` "Invalid token audience" |
| Client audience `{google: google-app1}` | The token of `google-app1` is accepted; the token of the identity provider's own client is then refused |
| Standard Token Exchange V2 on the grant's access token, `standard.token.exchange.enableRefreshRequestedTokenType=SAME_SESSION` | Access token: issued. Refresh token, with or without `offline_access`: `400 invalid_request` "Refresh token not valid as requested_token_type because creating a new session is needed". The grant's session is transient, so Keycloak cannot own a native session on this path |

Consequences for the review: Keycloak verifies the Google signature, issuer, audience, assertion age and the user's state, and never creates or links users; it does not prevent replay of a Google ID token (no `jti`, reuse forced on), so the single-use nonce of the consumer's backend is the only replay control; the native session can only be the backend's own. With the type `google`, set the maximum assertion age to 300 s explicitly (default 3600). Not tried here: the type `google` itself (needs a real Google ID token for an Android client), and Credential Manager's nonce.

## nginx as the edge (first consumer)

**18 November 2026, nginx 1.28.3.** The first consumer runs nginx, not Caddy. `ops/proxy/render.sh` now renders, with `EDGE=nginx`, an nginx server block per application (`auth_request` to oauth2-proxy) and the Arcanum callback route; `ops/onboard.sh` and `ops/decommission.sh` write and remove that route when the instance file has `EDGE=nginx`. `scripts/t-nginx.sh` runs the prototype's `nginx` service (profile `nginx`, port 9443) beside Caddy. Output: `evidence/2026-11-18-nginx/t-nginx.txt` (with `NGINX_OPS=1`); `NGINX_REFRESH=1` was run separately and passed.

- Sign-in through nginx, oauth2-proxy and Keycloak with curl: the callback comes back to nginx, `__Host-app1` is set, the backend verifies a JWT with `aud` `app1-api` and `azp` `app1` (V1).
- No session, forged identity headers: `302` to sign-in, nothing reaches the backend (T1). A fake bearer, also in lower case: straight to the backend, `401` (T2). `/oauth2/auth` from outside: `404` (it is `internal`).
- Session cookie with a client `Authorization: Basic …`, `X-Forwarded-User` or `X-Auth-Request-Access-Token`: the backend sees alice's verified JWT, and exactly one `Authorization`, the Keycloak one (V2, T4). Cookie with a fake bearer: the bearer path, `401`.
- **Difference from Caddy:** two `Authorization` headers are refused by nginx with `400` (it treats the header as unique since 1.23); Caddy forwards one value. Both are safe.
- Session refresh: after 330 s, past the 5-minute access token, the backend gets a newer JWT through nginx. The template passes the `Set-Cookie` of the check's answer on (`auth_request_set`), which nginx does not do by itself.
- Sign-out through nginx ends the session (`302` afterwards).
- Callback hosts (T19): `GET /v1/oauth/callback` reaches Arcanum (`400` without state); `POST` on it, `/healthz`, `/readyz`, `/v1/tokens`, `/v1/events`, `/metrics`: `404`.
- E4 and E1 with nginx: `customer-acme` decommissioned (Caddy), onboarded with `prototype-customer-acme-nginx.env` (route file in `nginx/arcanum.d`, callback `400` through nginx and not through Caddy, `/readyz` `404`), a second onboarding refused, decommissioned with nginx (route gone, the `default_server` answers `404`), onboarded back on Caddy. `check.sh` and `t-perimeter.sh` pass afterwards.
- Without a `default_server`, a host with no route falls to the first server block, an application (`302` to its sign-in). The prototype's `nginx/nginx.conf` has one answering `404`; the README of `ops/proxy` requires it.

Not checked with nginx: the cross-site write of T4 (it depends on `SameSite`, set by oauth2-proxy whatever the edge) and T3 (port exposure, a property of the Compose file).

## Allowlist (decision 55)

**18 November 2026, Keycloak 26.8.2, provider mock.** The first consumer wants only chosen users to sign in. `scripts/t-allowlist.sh` creates a temporary realm `allow-test` with the realm template, `"allowlist": {"role": "app1-allowed"}` and a native application, then deletes it. Output: `evidence/2026-11-18-allowlist/t-allowlist.txt`; `create.sh`'s checks and 12 behaviour checks, all passed.

- A post-login flow with only the conditional sub-flow ("Condition - user role" negated, "Deny access") denies a user without the role, but **also fails a user with the role**: the skipped sub-flow leaves the flow without a successful step, and the page says "Nome utente o password non validi" (`400`). A REQUIRED "Allow access" after the sub-flow fixes it; the template has it.
- Web, no role: the first federated login creates the user (enabled, linked to `google`) and stops on "Accesso negato" (`401`), with no user session. Later logins: the same.
- JWT Authorization Grant, no role: **`200`**, as the grant runs no flow. Its access token lacks the role in `realm_access.roles`; with the role, the scope mapping of `app1-login` puts it there.
- `app1-user-state` (`view-users`) reads `GET /users/{id}/role-mappings/realm/composite`: `200`, with or without the role.
- Role given: the web login reaches the application with a code. Role taken away: denied again. User disabled: the grant answers `400 User is not enabled`.

Not checked: a passkey login of a user who lost the role. The browser flow has no gate, so decision 55 removes users by disabling them.

## Long browser sessions with offline_access

**26 November 2026, Keycloak 26.8.2, oauth2-proxy v7.12.0.** Sessions of weeks for one application: `offline_access` in oauth2-proxy's scope (`OFFLINE_ACCESS=true` in `../ops/proxy`), the optional client scope `offline_access` on that application's client only (`"offlineSessions": true` in the realm values), offline sessions of 30 days idle and 90 days at most. `scripts/t-offline.sh` shortens the SSO session of `shared-instance` to 60 s idle and 120 s maximum, renders `oauth2-proxy-app1` with `OFFLINE_ACCESS=true` and `COOKIE_REFRESH=1m`, and restores everything afterwards. Output: `evidence/2026-11-26-offline/t-offline.txt`.

- The browser session outlives the SSO session: 150 s after the sign-in no SSO session is left, and the next request is `200` with a token refreshed by the offline token.
- Without the scope on the client, or for a user without the role `offline_access`, the code exchange fails ("Offline tokens not allowed for the user or client") and oauth2-proxy answers `500` at the callback: the realm values and the proxy values must agree. Users made by an identity provider hold `default-roles-<realm>`, which includes `offline_access`. The prototype's imported users (`alice`, `bob`) hold no role; the script gives `bob` the default role for the test.
- Sign-out ends the browser session and the SSO session, but **Keycloak keeps the offline session**, until its idle timeout. Its refresh token was only in oauth2-proxy's Redis session, which sign-out deletes, so nothing can use it.
- `POST /users/{id}/logout` (what `ops/offboard.sh` calls) **does not remove the offline session from the list**, but the refresh after it is refused, and the browser session ends **301 s** after the logout. As with a disabled user, oauth2-proxy keeps serving until the access token it holds expires.
- Disabling the user: the browser session ends after 301 s.

So the bound of T5 and of `ops/offboard.sh` holds with offline sessions: at most the 5-minute lifetime of the last access token. To clear the listed offline sessions of a person as well, revoke the client's consent (`DELETE /users/{id}/consents/<app>`), which revokes their offline tokens.

## Other findings

- **Go 1.26.** Current versions of pgx, staticcheck and govulncheck require Go 1.26. The module targets `go 1.26.0` with `toolchain go1.26.11`, and the image builds with `golang:1.26-alpine`. The design's minimum of Go 1.24 (for `crypto/hkdf`) is met.

- **oauth2-proxy v7.12.0: `--cookie-secret-file` breaks sessions.** With the secret given as a file, sign-in succeeds ("AuthSuccess"), but the next `/oauth2/auth` logs "session ticket cookie failed validation" and the browser loops back to sign-in. With the same value in `OAUTH2_PROXY_COOKIE_SECRET` it works. For WP 1.4: pass the cookie secret through the environment, or re-test the file option on the version deployed.
- **oauth2-proxy alpha config field names are mixed case.** `code_challenge_method` is snake case while `clientSecretFile` and `issuerURL` are camel case. A header value from a claim is written `claim:` and `prefix:` directly under `values`, with no `claimSource:` level. Unknown fields stop the process at start-up, which is good.
- **Keycloak: a service account with `fullScopeAllowed: false` does not receive client roles in its token** unless there is a scope mapping. The `arcanum-sync` client needs `clientScopeMappings` for `realm-management/view-users`, otherwise every admin call returns `403`. From Keycloak 26.8.2 on it also needs the client scope `kc-admin-api`, otherwise every admin call returns `401` ("Keycloak 26.8.2" above). Keep both in the realm template of WP 1.2.
- **Postgres 17 `transaction_timeout`** can be set on the `arcanum` role (`ALTER ROLE ... SET`), as section 6.8 requires.
- **Docker Compose builds through Bake** and refuses to read the `extra_ca` build secret outside the project without an entitlement: set `BUILDX_BAKE_ENTITLEMENTS_FS=0` when building behind a TLS-intercepting proxy.
