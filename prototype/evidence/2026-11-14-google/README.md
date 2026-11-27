# Evidence: V3, V9 and V14 on Google, 14 November 2026

Run from a remote session with `../../../arcanum/cmd/provider-probe` in paste mode (`begin`/`finish`, see `../../README.md`): the consents were allowed in the tester's browser and the URLs of the failed `http://127.0.0.1:8765/callback` redirects were pasted back to the probe.

| | |
| --- | --- |
| Provider | Google (`accounts.google.com`, `oauth2.googleapis.com`) |
| Client | Test OAuth client of type "Web application", created 14 November 2026 for these checks only. Not a production client |
| Redirect URI | `http://127.0.0.1:8765/callback` |
| Request | `scope=openid email`, `access_type=offline`, `prompt=consent`, PKCE S256 |
| Test account | One Google account of the tester (not recorded here) |

The files hold the probe's own output lines, which by design never contain a token, a code or a secret. `secret: old|new` names which of the client's two secrets was used. Times are UTC.

## V9: authorization code lifetime (`v9-code-lifetime.jsonl`)

Four consents in a row, the four redirected URLs pasted together at 06:18:54 UTC, each code exchanged `delay` after the paste. Every code was therefore older than its delay by the time between its consent and the paste.

| Delay | Result |
| --- | --- |
| 30 s | `200`, refresh token (revoked at once, `revoke` `200`) |
| 2 min | `200`, idem |
| 5 min | `200`, idem |
| 6 min | `200`, idem |

**V9 holds**: the 5-minute completion window (R1) is within Google's code lifetime.

## V14: client-secret rotation (`v14-secret-rotation.jsonl`)

One consent, refresh token kept (not in this repository), then the same refresh token refreshed in each phase:

| Phase | Old secret | New secret |
| --- | --- | --- |
| Before rotation | `200` | — |
| Second secret added in the console, both enabled (07:23 UTC) | `200` | `200` |
| Old secret disabled in the console, about a minute before 07:26 UTC | `401 invalid_client` "The provided client secret is invalid." | `200` |

| Clean-up (07:36 UTC): refresh, then revoke, then refresh again | — | `200`, revoke `200`, then `400 invalid_grant` "Token has been expired or revoked." |

**V14 holds**: a rotation keeps refresh tokens valid; the disabled secret is refused with `invalid_client` (not `invalid_grant`).

## V3: `login_hint` and the account chooser (observed, no output file)

Browser with **one** Google account signed in.

| Consent URL | First Google page |
| --- | --- |
| without `login_hint` | "Choose an account" |
| with `login_hint` = that account | the consent, directly |

**V3 holds with one signed-in account.** The two-account case passed on 16 November 2026 (`../../FINDINGS.md`, "Stack on Google with the real clients").
