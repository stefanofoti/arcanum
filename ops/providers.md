# Providers and DNS, per instance

Design R26, decision 41, V15, WP 2.15. Status: **proposal to approve**, 16 November 2026. Everything here is done by the owner in a console; no script creates a DNS record, a Cloud project or an OAuth client. The shared Google Cloud project of the test clients (`next-steps.md` 1.4) is not touched: what follows happens in the dedicated project.

## D1. Callback host names and DNS records

**Rule.** The callback host of an instance is `arcanum.<instance host>`, where `<instance host>` is the host name of the instance under a domain we own: the value `INSTANCE_HOST` of its values file (design section 4.5). With `example.ch` standing for that domain:

| Instance | `INSTANCE_HOST` | Callback host | Redirect URI |
| --- | --- | --- | --- |
| Shared | `example.ch` | `arcanum.example.ch` | `https://arcanum.example.ch/v1/oauth/callback` |
| Dedicated, `acme` | `acme.example.ch` | `arcanum.acme.example.ch` | `https://arcanum.acme.example.ch/v1/oauth/callback` |
| Staging | `staging.example.ch` | `arcanum.staging.example.ch` | `https://arcanum.staging.example.ch/v1/oauth/callback` |

Why this rule: every callback host is a subdomain of the one domain that the brand verification covers (V15); the name says which instance it belongs to; it sits next to the instance's application hosts (`app1.acme.example.ch`), so the same TLS set-up serves it.

**Records per instance.** One record per instance, created before onboarding (E1 checks that the callback answers through Caddy):

| Record | Type | Value | Note |
| --- | --- | --- | --- |
| `arcanum.<instance host>` | `A` (and `AAAA` if the host has IPv6) | Public address of the instance host | Or a `CNAME` to the instance host's own name. Not needed if the instance already has a wildcard `*.<instance host>` to the same host |

Nothing else changes in DNS: `auth.example.ch` stays the central Keycloak. Caddy obtains the certificate for the callback host itself (ACME HTTP-01 or TLS-ALPN-01), so the record must exist before the route is added. At decommissioning the record is removed (E4 prints the step).

The prototype cannot follow the rule on its test domain: one record per name, one level below the domain, so its callback hosts are `arcanum-arcanum-test.example.test` and `arcanum-acme-arcanum-test.example.test`. The rule applies from WP 2.15.

## D2. Checklist for the owner: project and clients

In order. Items 1 to 4 are once; items 5 to 7 are per instance.

1. **Dedicated Cloud project** (`next-steps.md`, section 4), e.g. "Arcanum", in your organisation. Not the project of the test clients: other applications use it and its consent screen must not change.
2. **Consent screen** (Google Auth Platform, "Branding" and "Audience"): user type External; application name and logo of the product; home page and privacy policy on `example.ch` that describe the use of Drive data (OP5 (c)); authorised domain `example.ch` only; support and developer contact addresses.
3. **Data access**: scopes `openid`, `email`, `https://www.googleapis.com/auth/drive.file`. `drive.file` is not a restricted scope, so no security assessment is needed (section 8.4).
4. **Publish and verify the brand** (WP 2.15): status "In production", then brand verification. Until it is verified, refresh tokens of a project in "Testing" expire after 7 days.
5. **One OAuth client per application and per instance** ("Clients", type Web application):
   - name `arcanum-<instance>-<application>`, e.g. `arcanum-acme-app1`;
   - **one** authorised redirect URI, the instance's: `https://arcanum.<instance host>/v1/oauth/callback`;
   - no authorised JavaScript origin.
6. **Hand the client to onboarding.** Copy the client id into the values (`VALUE_GOOGLE_APP1_CLIENT_ID` in the instance file, or `--value GOOGLE_APP1_CLIENT_ID=...`). Save the secret, at creation, into a file on the instance host only (mode 600, never in chat, mail or a repository), and give its path to `onboard.sh` (`--secret google_app1=<file>`). The script copies it into place; then delete the hand-over file.
7. **Run `ops/onboard.sh`**. It checks that the configuration loads with the secret file (`-check-config`) and that the callback answers through Caddy. It cannot check the client at Google: the first consent through the new client is that check (a test account, as in the prototype's Google runs); a wrong id or redirect URI shows there as `invalid_client` or `redirect_uri_mismatch`.

The Keycloak login client is separate from these: one per project, its redirect URIs on `auth.example.ch`, one per realm.

D4: the realm template does not change. Caller clients have the same ids in every realm, and each realm has its own `arcanum-sync` client, whose secret goes to `onboard.sh` as `kc_arcanum_sync` (WP 1.2).

Microsoft (WP 4.1) follows the same shape: one app registration per application and per instance with one redirect URI, under one verified publisher domain. Its check is the Microsoft half of V15, at WP 4.1.

## D3. Checking V15

V15: one project accepts one client per application and per instance, each with its own redirect URI on a subdomain of the verified domain, under a single brand verification. Check it in WP 2.15, before onboarding the second instance, with two instances (the shared one and staging):

| # | Step | Holds if |
| --- | --- | --- |
| 1 | Create the client of the shared instance, then the one of staging, as in D2 item 5 | The console accepts both redirect URIs with only `example.ch` among the authorised domains, and asks for no new domain |
| 2 | After the brand verification, open the Verification Center | No new item is pending after the second client was added |
| 3 | Run a consent through each client, with an account that is not a test user | Both consent screens show the verified name and logo, with no "unverified app" warning |
| 4 | Keep one connection of the staging client for 8 days, then refresh it (`t-provider.sh` with `PROVIDER=google`, or `status.sh` on staging) | The refresh token still works: the project is in production for that client too |
| 5 | Record the outcome in design section 8.3 (V15) and in `../prototype/FINDINGS.md` | — |

If any step fails, the **fallback** of section 8.3: one client per application for all instances, carrying one redirect URI per instance. Consequences for operations:

- the client id is the same in every values file, and the same secret file is handed to `onboard.sh` on every host;
- onboarding an instance adds its redirect URI to the existing client in the console, instead of creating a client;
- decommissioning removes its redirect URI instead of deleting a client, and revocations that failed at the provider are no longer ended by deleting the client: they must be retried;
- a leaked client secret is rotated on every instance (section 4.7, V14), not only on one.

The scripts need no change for the fallback: they read whatever client id and secret file the operator gives.

## Hand-over between D and E1

| `onboard.sh` input | Where it comes from |
| --- | --- |
| `VALUE_INSTANCE_HOST` | D1: the instance's host name |
| `VALUE_KEYCLOAK_ISSUER` | `https://auth.example.ch/realms/<instance>` (WP 1.2) |
| `VALUE_KEYCLOAK_ADMIN_URL` | `https://auth.example.ch:8444/admin/realms/<instance>`: the admin API on the admin listener, which the public host does not serve |
| `VALUE_GOOGLE_APP<n>_CLIENT_ID` | D2 item 5: the instance's client of application *n* |
| `SECRET_google_app<n>` | D2 item 6: file with that client's secret |
| `SECRET_kc_arcanum_sync` | The realm's `arcanum-sync` client secret (WP 1.2) |
| DNS record of the callback host | D1, before onboarding |

The script never creates a client, a realm or a record. A missing realm, a wrong sync secret or a missing record stops it at the check of that step, and it removes what it created; a wrong Google client shows only at the first consent (D2 item 7).
