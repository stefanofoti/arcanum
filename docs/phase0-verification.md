# Phase 0 verification report (WP 0.9)

**Final, 16 November 2026. Milestone M0: go.** V8 is open; it gates WP 1.7, not M0.

The evidence is in `../prototype/FINDINGS.md`; every script named here can be run again on the prototype (`../prototype/README.md`). The consequences of each outcome are in section 8.3 of the design, and the choices carried into Phase 1 are decisions 44–50.

**What ran.** Keycloak 26.4.7, then 26.8.2 from 15 November 2026; oauth2-proxy v7.12.0; Caddy 2.11.9; Postgres 17; the Arcanum spike in Go 1.26. Google is played by the provider mock (`../arcanum/internal/providermock`), except where a row says Google: V3, V9 and V14 were run on Google with test clients, and the login and chained flows on Google's real pages with the real clients. Since 15 November the spike and the prototype implement design 1.3 (one Arcanum per instance, two Arcanum services standing for two instances); every result below was obtained again on that base.

## Verifications (design section 8.3)

| # | Outcome | Evidence |
| --- | --- | --- |
| V1 | **Holds** | `t-browser.sh` |
| V2 | **Holds** | `t-browser.sh` |
| V3 | **Holds** on Google, with one signed-in account (14 Nov, `provider-probe`; 16 Nov, `t-chained.sh`) and with two (16 Nov, `V3_SECOND_ACCOUNT=1 t-chained.sh`): no chooser with `login_hint`, the chooser without it | `FINDINGS.md`, "Stack on Google with the real clients" |
| V4 | **Partly**: metadata and PKCE yes; CIMD and `resource` no | `t-mcp-as.sh` |
| V5 | **Does not hold** (26.4.7, 26.8.2) | `t-login.sh` |
| V6 | **Does not hold**: oauth2-proxy has no receiver. Browser session ends 180–210 s after the Keycloak session | `t-session.sh` |
| V8 | **Open**: needs a Microsoft test app and the identifiers the backends store today; the mock cannot answer it | — |
| V9 | **Holds** on Google: codes exchanged after 30 s, 2, 5 and 6 min all accepted | `provider-probe`, `../prototype/evidence/2026-11-14-google/` |
| V13 | **Holds** | `e2e-arcanum.sh` (T15) |
| V14 | **Holds** on Google: both secrets work during the overlap; the disabled one gets `401 invalid_client`, the same refresh token works with the new one | `provider-probe`, `../prototype/evidence/2026-11-14-google/` |

## Tests of the catalogue (design section 9.8)

| Test | Result | Where |
| --- | --- | --- |
| T1, T2, T3, T6 | Pass | `t-perimeter.sh`, `stub-backend` unit tests |
| T4 | Pass | `t-browser.sh` |
| T5 | Pass, limit 5 minutes 30 s. New Keycloak tokens are refused at once; `owner_suspended` for the user and the delegated job after 3–4 s with the prototype's 5 s sync (production: 1 minute); browser session refused after 300 s; a bearer JWT issued just before the disable after 330 s (5 minutes plus the middleware's 30 s leeway). WP 1.10 runs it again on the production settings | `t-disable.sh` |
| T7 | Pass. Login half: Keycloak requests only `openid email profile` from Google | acceptance tests, `t-login.sh` |
| T8–T12, T14, T15 | Pass, with the provider mock | `../arcanum/test/acceptance`, `e2e-arcanum.sh` |
| T13 | Pass. Tokens of one instance's realm answer `401` on the other Arcanum, also when they claim its issuer; a connection id of one instance is `404` on the other; a callback sent to the other instance's host is refused; a database read with another master key releases nothing | `TestT13OtherRealmAndDump`, `e2e-arcanum.sh`, `t-perimeter.sh` |
| T17 | Events part passes | acceptance tests |
| T19 | Pass for what exists: no Arcanum port published; through Caddy only `GET /v1/oauth/callback` reaches an Arcanum. The admin socket part waits for WP 2.10b | `t-perimeter.sh` |
| T16, T18 | Not in Phase 0 | WP 2.x |

Also shown, outside the catalogue:

- Google and passkey login in both realms (WP 0.2), on the mock and on Google.
- A Google account whose e-mail belongs to an existing user is refused, not linked (decision 45).
- Chained login-then-consent with no application screen in between; at the next login no consent is shown (WP 0.7), on the mock and on Google. On Google the first connection shows one page more: the "unverified app" warning, until the consent screen is verified (OP5 (c)).

## Go / no-go

**Go for M0**, decided by the tech lead on 16 November 2026.

- Every verification of design section 8.3 that Phase 0 had to answer is answered. Where the expected behaviour did not hold (V4 in part, V5, V6), the fallback is chosen (decisions 49, 21, 47) and measured. V9 and V14, the Google gates of Phase 2, hold on Google.
- Every test of the catalogue that Phase 0 covers passes. T5 is set to 5 minutes 30 s: 5-minute access tokens plus the 30 s leeway of the JWT middleware.
- The one-Arcanum-per-instance model (design 1.3) and its operations scripts run on the prototype, including backup, restore and upgrade.

These open points do not block M0:

- V8 must be answered before user migration (WP 1.7).
- V10, V11, V12 and V15 are checked in their work packages (design section 8.3).
- T16, T18, the admin-socket part of T19 and Microsoft for V9 and V14 come in Phase 2 and WP 4.1.
