# Arcanum Phase 0 prototype

Local stack for Phase 0 of the design (`../docs/arcanum-design.md`, section 9.3). It runs on one machine with Docker Compose and is never deployed. Two Arcanum services stand for two instances, `arcanum` for `shared-instance` and `arcanum-acme` for `customer-acme` (decision 38); the operations scripts of `../ops` run against `customer-acme`.

Phase 0 is complete: milestone M0 is a go (16 November 2026). The results are in `FINDINGS.md`, the outcomes in `../docs/phase0-verification.md`. Every script below can be run again.

## What runs

| Service | Image | Role in the prototype |
| --- | --- | --- |
| `caddy` | `caddy:2-alpine` | TLS and routing for the prototype host names (below); `forward_auth` to oauth2-proxy |
| `keycloak` | `quay.io/keycloak/keycloak:26.8` | Realms `shared-instance` and `customer-acme`, imported from `keycloak/realms/` |
| `postgres` | `postgres:17-alpine` | Databases `keycloak`, `arcanum` (Arcanum of `shared-instance`) and `arcanum_acme` (Arcanum of `customer-acme`), each with its own role; no role can connect to another's database. Both Arcanum roles have `transaction_timeout = 2s` (section 6.8). In production each instance's Arcanum database is on that instance's Postgres |
| `redis` | `redis:7-alpine` | oauth2-proxy session store |
| `oauth2-proxy-app1` | `quay.io/oauth2-proxy/oauth2-proxy:v7.12.0-alpine`; files rendered by `scripts/init.sh` from `../ops/proxy` | Browser session for application 1 on the shared instance; answers `/oauth2/auth` with the access token in `Authorization` |
| `backend-app1` | `stub-backend/` (Node.js, with the npm package `../modules/jwt/npm`) | Stub backend of application 1 (audience `app1-api`); every route but `/healthz` goes through the reference JWT middleware; `/debug/headers` shows what arrived, never a token value. Also an Arcanum caller (`app1-backend`, plain HTTP to `http://arcanum:8443/v1`): `/app/` has the mandatory policy of section 5.7, `/connections/result` is its return URL (WP 0.7) |
| `backend-app2` | `stub-backend/` | Same image, application 2 (audience `app2-api`), bearer clients only at `https://app2<HOST_SUFFIX>`; for T6 |
| `mcp-app1` | `stub-mcp/` (Node.js) | Stub MCP server, for WP 0.8 |
| `arcanum` | `../arcanum` | Arcanum of `shared-instance` (applications 1 and 2): `arcanum/template.yaml` (`arcanum/template.google.yaml` when the stack is on Google) with `arcanum/values/shared-instance.env`. Callback on `https://arcanum<HOST_SUFFIX>` through Caddy; caller API in plain HTTP on `arcanum:8443`, Compose network only |
| `arcanum-acme` | `../arcanum` | Arcanum of `customer-acme`: `arcanum/template.yaml` with `arcanum/values/customer-acme.env`, always on the provider mock. Callback on `https://arcanum-acme<HOST_SUFFIX>`; caller API on `arcanum-acme:8443`. Taken down and brought up by `../ops/decommission.sh` and `../ops/onboard.sh` |
| `provider-mock` | `../arcanum` | Builds the image `arcanum-proto/arcanum:dev` (Arcanum and the mock are one binary), which both Arcanum services run unless `../ops/upgrade.sh` set a release (`ARCANUM_IMAGE_SHARED`, `ARCANUM_IMAGE_ACME` in `.env`). Google-compatible OAuth and OpenID Connect mock at `https://google-mock<HOST_SUFFIX>`; Arcanum clients `google-app1`, `google-app2` (`shared-instance`) and `google-app1-acme`, `google-app2-acme` (`customer-acme`), `google-login` (Keycloak login), `google-probe` (`scripts/t-provider.sh`) |
| `nginx` | `nginx:1.28-alpine`, profile `nginx` | Prototype only, started by `scripts/t-nginx.sh`: nginx as the edge, as the first consumer runs it, on `127.0.0.1:9443`. Routes rendered from `../ops/proxy` with `EDGE=nginx` into `nginx/apps.d` and `nginx/arcanum.d` |
| `toolbox` | `curlimages/curl` | Prototype only: a shell on the Compose network. The scripts call the caller APIs through it (`docker compose exec toolbox curl ...`), as a backend of the instance would, since those ports are not published |

### Host names

Every host name is `<host><HOST_SUFFIX>`. The suffix is set once with `scripts/init.sh` and kept in `.env`; the list of hosts is in `scripts/lib/hosts.sh`.

| Host | Serves | Needed for |
| --- | --- | --- |
| `auth` | Keycloak, both realms; Google's login redirect URI `https://auth<HOST_SUFFIX>/realms/<realm>/broker/google/endpoint` | everything |
| `app1` | Application 1, realm `shared-instance`, behind oauth2-proxy | everything |
| `arcanum` | OAuth callback of the Arcanum of `shared-instance`, `https://arcanum<HOST_SUFFIX>/v1/oauth/callback`; nothing else | everything |
| `arcanum-acme` | OAuth callback of the Arcanum of `customer-acme`; nothing else | `e2e-arcanum.sh`, `t-perimeter.sh` (mock only) |
| `app2` | Application 2, bearer clients only | `t-perimeter.sh` (T6) |
| `mcp` | Stub MCP server | `check.sh`, `t-mcp-as.sh` |
| `google-mock` | Provider mock | the mock runs; application 2 always uses it |
| `v2probe` | Probe route for V2 | `t-browser.sh` |
| `app1-acme` | Application 1 in realm `customer-acme`: the return URL of its `app1-backend` and the redirect URI of its oauth2-proxy client; not routed yet | — |

- **Default, `.proto.localhost`:** `auth.proto.localhost` and so on. Browsers resolve `*.localhost` to `127.0.0.1` with no DNS. Google asks for redirect URIs on a public domain or `localhost`, so these names are for the mock only (not tried with Google).
- **Real domain:** `HOST_SUFFIX=-arcanum-test.example.test` gives `auth-arcanum-test.example.test` and so on, one level below the domain. Each name needs its own DNS `A` record to `127.0.0.1`; no wildcard is used. For `-arcanum-test.example.test` the records exist; `arcanum-acme` needs none, because only scripts use it. For the stack on Google, `auth`, `app1` and `arcanum` are enough; the other scripts need the rest.

The scripts do not wait for DNS: curl (`--resolve`) and the test browser (`--host-resolver-rules`) reach `127.0.0.1` under every name. The scripts also add the names to `NO_PROXY`. Inside the Compose network the same names are aliases of the Caddy container, so the issuer URL is identical for browsers and services. The TLS certificate has one name per host, and `init.sh` renews it when the suffix changes.

Each realm contains:

- `app1`: browser client used by oauth2-proxy, PKCE S256, audience mapper adding `app1-api`, and the "Nonce backwards compatible" mapper so the ID token keeps its nonce on refresh (oauth2-proxy requires it, see `FINDINGS.md`);
- `app1-backend`, `app1-ingest`, `app2-backend`: Arcanum callers, service accounts with audience `arcanum`;
- `arcanum-sync`: service account with only `realm-management/view-users` (section 4.3a), and the client scope `kc-admin-api` as its only default scope besides `basic`: from Keycloak 26.8.2 on, the admin API refuses a token without it (`FINDINGS.md`, "Keycloak 26.8.2");
- `alice`, `bob`: test users with a password. These exist only in the prototype, for scripted tests;
- identity provider `google`: on the mock, type `oidc` with client `google-login`; on Google (`PROTO_PROVIDER=google`), type `google` with the login client given to `init.sh`. Both with scopes `openid email profile`, PKCE, signature checked with the provider's JWKS, e-mail trusted. The alias stays `google`, so the broker redirect URI is `https://auth<HOST_SUFFIX>/realms/<realm>/broker/google/endpoint` in both cases. The type, client and endpoints are realm-import placeholders filled from `.env`;
- first-broker-login flow `first broker login, no e-mail linking`: only "Create User If Unique", so a Google account whose e-mail belongs to an existing user is refused instead of linked (section 7.2);
- passkeys: the passwordless WebAuthn policy with passkeys on. The login page offers "Sign in with Passkey" and the browser's passkey autofill; users register one with the required action `webauthn-register-passwordless` or in the account console;
- `proto-tester`, `proto-tester-app2`: prototype-only public clients with the password grant and audience `app1-api` or `app2-api`, so scripts can obtain a user JWT without a browser.

The realm files in `keycloak/realms/` are generated by `scripts/init.sh` from the realm template (`../ops/realm/template.jq`) and the values in `keycloak/realm-values/`; do not edit them. Host names in the values are written as `${HOST_SUFFIX}` placeholders.

## One Arcanum per instance

The two Arcanum services are what two instances would run (design section 4.4); one Compose file holds both, so they share the Compose network and the Postgres server, nothing else.

| | `arcanum` | `arcanum-acme` |
| --- | --- | --- |
| Instance, trusted issuer | `shared-instance`: `https://auth<HOST_SUFFIX>/realms/shared-instance` | `customer-acme`: `https://auth<HOST_SUFFIX>/realms/customer-acme` |
| Values file | `arcanum/values/shared-instance.env` | `arcanum/values/customer-acme.env` |
| Host names | `<host><HOST_SUFFIX>`: `arcanum`, `app1`, `app2` | `<host>-acme<HOST_SUFFIX>`: `arcanum-acme`, `app1-acme`, `app2-acme` |
| Database and role | `arcanum` | `arcanum_acme` |
| Master key | `secrets/arcanum_shared-instance_master_v1`, made by `init.sh`, not in custody | `secrets/arcanum_customer-acme_master_v1`; after `../ops/onboard.sh`, a copy in custody (`../ops/key-custody.md`) |
| Client and sync secrets | The mock's files, or the Google client's file | Copies, `secrets/arcanum_customer-acme_*`, placed by `init.sh` or `../ops/onboard.sh` |
| Callback route | `caddy/arcanum.d/shared-instance.caddy` | `caddy/arcanum.d/customer-acme.caddy` |
| Release | `${ARCANUM_IMAGE_SHARED}` | `${ARCANUM_IMAGE_ACME}` |
| Instance file for `../ops` | `../ops/instances/prototype-shared-instance.env` | `../ops/instances/prototype-customer-acme.env` |
| OAuth clients at the mock | `google-app1` (on Google: the Arcanum client), `google-app2` | `google-app1-acme`, `google-app2-acme` |
| Sync client | `arcanum-sync` of `shared-instance` | `arcanum-sync` of `customer-acme` |

- **Configuration.** `arcanum/template.yaml` is the one template (design section 4.5, R27). Each `${NAME}` in it is filled from the instance's values file, which Compose passes with `env_file` (not required by Compose, so the project loads while an instance is decommissioned); an unset name stops the service. `scripts/init.sh` writes the values files on a fresh set-up, and `../ops/onboard.sh` writes the one of `customer-acme` when it onboards it; they hold host names, issuer, database name and client ids, never a secret. `arcanum/template.google.yaml` differs only in `google-app1`, which then uses Google's endpoints; only the Arcanum of `shared-instance` loads it, with `PROTO_PROVIDER=google`.
- **Secrets.** Compose mounts each instance's own files under the same names (`/run/secrets/arcanum_master_v1`, `arcanum_db_password`, `google_app1`, `google_app2`, `kc_arcanum_sync`), so the template names one path for each.
- **Callback routes.** The Caddyfile imports `caddy/arcanum.d/*.caddy`, one file per instance, each routing its callback host through the snippet `arcanum_callback`. `init.sh` writes both on a fresh set-up; `../ops/onboard.sh` and `../ops/decommission.sh` add and remove one and reload Caddy.
- **Network.** Neither service publishes a port. Callers use `http://arcanum:8443/v1` or `http://arcanum-acme:8443/v1` on the Compose network, with a service token of their realm (R24). Caddy routes only `GET /v1/oauth/callback` of each callback host; every other path answers `404` there, health checks included (T19).

## Run it

To run Arcanum and the provider mock from the registry image instead of building `../arcanum`, add the overlay [compose.registry.yaml](compose.registry.yaml): `docker compose -f compose.yaml -f compose.registry.yaml up -d --wait`. `ARCANUM_REGISTRY_IMAGE` (default `ghcr.io/stefanofoti/arcanum:main`) picks the image and overrides `ARCANUM_IMAGE_SHARED` and `ARCANUM_IMAGE_ACME` of `.env`. The image is published by `.github/workflows/image.yml`.

Requirements: Docker with Compose v2, `openssl`, `curl`, `jq`, and ports 443 (Caddy) and 8444 (Keycloak admin console) free on the host: `ss -ltn | grep -E ':(443|8444)\b'` prints nothing when they are. If another service holds them, stop it first, or `compose up` fails with "port is already allocated". To keep a second checkout's containers and volumes apart from an existing one, set another Compose project name (`export COMPOSE_PROJECT_NAME=<name>` in every shell that runs the scripts); the two copies cannot run at the same time, since both publish those ports. `t-provider.sh` also needs Go on the `PATH`. The browser scripts need the `playwright` npm package: if it is installed outside the repository, pass its `node_modules` with `NODE_PATH`. With the stack on Google, give each Google secret file mode 644 (Arcanum runs as uid 10001) inside a directory of mode 700.

```sh
./scripts/init.sh                 # once: dev CA, TLS certificate, secrets, values files, .env (HOST_SUFFIX=... to choose the names)
docker compose up -d --build --wait
./scripts/check.sh                # WP 0.1 acceptance, and the two Arcanum services
./scripts/e2e-arcanum.sh          # WP 0.5 and 0.6 end to end on both Arcanum, T13; about 80 s (empties both Arcanum databases first)
./scripts/t-perimeter.sh          # WP 0.4: T1, T2, T3, T6; T19 and T13 on the two Arcanum
./scripts/t-browser.sh            # WP 0.3: V1, V2, T4 (needs Node with Playwright)
./scripts/t-mcp-as.sh             # WP 0.8: V4 probes (restores what it changes)
./scripts/t-session.sh            # WP 0.3 and V6: token refresh and session end, about 10 minutes
./scripts/t-offline.sh            # long sessions (offline_access) past the SSO session, sign-out, logout, disable; about 15 minutes
./scripts/t-disable.sh            # T5: a disabled user's calls, each must be refused within 5 minutes 30 s; about 6 minutes
./scripts/t-refresh-nonce.sh      # does the refreshed ID token keep the nonce? (oauth2-proxy needs it; re-run on upgrades)
./scripts/t-theme.sh            # login theme "arcanum": structure checks and screenshots (it/en, dark/light, phone) in evidence/<date>-theme
./scripts/t-login.sh              # WP 0.2: Google and passkey login in both realms, no e-mail linking, V5
./scripts/t-chained.sh            # WP 0.7: chained login-then-consent; on the mock both answers to V3
./scripts/t-provider.sh           # V9 and V14 checks against the mock (PROVIDER=google: against Google, see below)
./scripts/t-nginx.sh              # nginx as the edge instead of Caddy: T1, T2, T4, V1, V2, T19 (NGINX_REFRESH=1, NGINX_OPS=1: refresh, onboarding)
./scripts/t-native-grant.sh       # JWT Authorization Grant for native apps with a platform sign-in (mock only; restores the realm)
./scripts/t-allowlist.sh          # the allowlist of decision 55 on a temporary realm allow-test: web gate, native grant, role reads (mock only)
./scripts/t-ops.sh                # ../ops: decommission, onboard, backup, restore and upgrade customer-acme with ../ops; about 1 minute
../modules/jwt/test.sh  # the JWT middleware (npm and Rust) against its contract
```

The scripts read `HOST_SUFFIX` and `PROTO_PROVIDER` from `.env`, so they follow how the stack was initialised. `e2e-arcanum.sh` and `t-disable.sh` need the stack on the mock. `v2probe<HOST_SUFFIX>` is a probe route for V2 only. Caddy answers its forward_auth itself.

To change the host names or the provider, run `init.sh` again with the new settings, then `docker compose down -v` and `docker compose up -d --build --wait`. The realms are imported again, so users made by earlier runs are gone.

Behind a TLS-intercepting proxy, the Arcanum image build needs that proxy's CA: `EXTRA_CA_FILE=/path/to/ca-bundle.crt docker compose up -d --build --wait`. Recent Compose versions build through Bake and then refuse to read that file without an entitlement; add `BUILDX_BAKE_ENTITLEMENTS_FS=0` to the command.

In a browser, the mock behaves like Google's pages: a sign-in page where you type any account name (for example `alice@gmail.test`), then the consent. It keeps the accounts signed in in a cookie, so a later authorization shows its account chooser, unless a `login_hint` names a signed-in account (setting `account_chooser`, see `../arcanum/internal/providermock`). Scripts skip the pages by adding `mock_account=<email>&mock_auto=1` to the authorize URL.

To see the chained flow, open `https://app1<HOST_SUFFIX>/app/` (<https://app1.proto.localhost/app/> with the default names), choose "Google (mock)" and sign in with a new account name: after the login consent the mock shows the consent of `google-app1` for Drive, then the application page.

To sign in from a browser, trust `certs/ca.crt` (or accept the warning), then open `https://app1<HOST_SUFFIX>/debug/headers` and sign in as `alice` with the password in `secrets/test_user_password`. The Keycloak admin console is **not** on the public host (`/admin` and `/realms/master` answer 404 there). It is at `https://auth<HOST_SUFFIX>:8444/admin/`, user `admin`, password in `secrets/keycloak_admin_password`; Caddy answers that port only to the sources in `ADMIN_ALLOW` (default `10.8.1.0/24 127.0.0.1/8 172.16.0.0/12`, set in `.env` or the shell before `docker compose up`), anything else gets 403. `ADMIN_BIND` (default `0.0.0.0`) narrows the bind to one host address. From another machine of the LAN the name must resolve to the host's LAN address (hosts file or DNS). With the default names those are <https://app1.proto.localhost/debug/headers> and <https://auth.proto.localhost:8444/admin/>. Arcanum reads the admin API there too (`keycloak_admin_url`, value `KEYCLOAK_ADMIN_URL`); `../ops/offboard.sh` and `../ops/realm/create.sh` take `--admin-url`.

Realm files are imported only when a realm does not exist yet. After changing them, run `docker compose down -v` and start again.

## Login theme

`keycloak/themes/arcanum/login` is the login theme of both realms (`loginTheme` in the realm files; Compose mounts the folder read-only). It extends `keycloak.v2`: `css/arcanum.css` holds the design tokens (dark by default, light with the browser's setting), `template.ftl` the brand header (logo, "Accedi a <realm display name>"), `login.ftl` the page order (provider, credentials, passkey), `messages/` the Italian and English texts. Every other page (password, reset, OTP, passkey, errors) is the `keycloak.v2` page, styled by the same CSS. Edits to the theme show after a Keycloak restart (`start-dev` does not cache themes). The realm settings are imported only on a fresh database; on a running stack set them with `kcadm.sh update realms/<realm> -s loginTheme=arcanum ...`.

The e-mail code block of the design reference is in `login.ftl` but hidden (`emailCodeEnabled=false` in `theme.properties`): Keycloak has no authenticator for it (design decision 21). A production deployment bakes the theme into the Keycloak image instead of mounting it.

## Secrets

`scripts/init.sh` writes `certs/`, `secrets/` and `.env`, all ignored by git. `certs/` holds one CA, `ca.crt`, for the TLS server certificate of the prototype host names. `arcanum/values/` holds the values files, which contain no secret but follow the settings of `init.sh`, so they are generated too; so are the callback routes in `caddy/arcanum.d/`. The scripts of `../ops` write `backups/` (prototype backup sets, which hold password hashes of the database roles) and `ops.log` (journal of operator actions), both ignored by git, and keep the custody of the master keys outside the repository, in `~/.local/share/arcanum-proto/custody`. Services read secrets as Docker secrets where the software supports files. There are two exceptions, both prototype-only:

- **Keycloak client secrets**, and the secret of the `google` identity provider, are passed as environment variables, because realm import resolves `${VAR}` placeholders from the environment. With the stack on Google, `init.sh` copies the login client's secret from its file into `.env` (mode 600, ignored by git). WP 1.2 replaces this with the onboarding script.
- **The oauth2-proxy cookie secret** is an environment variable. `--cookie-secret-file` breaks sessions in v7.12.0 (see `FINDINGS.md`).

## Answering V3, V9 and V14 with Google

The mock shows that the flows and the checks work; it cannot tell how Google behaves. That needs a **test client**, not a registered production one: a throwaway Google Cloud project, OAuth consent screen in "Testing" with your own accounts as test users (no Google verification is needed in that mode), and one OAuth client of type "Web application" with the redirect URI `http://127.0.0.1:8765/callback`. Save its secret in a file outside the repository. Use the Drive scope of the integration if you want the consent to look like production; `openid email` is enough for the answers.

- **V9 and V14**: `PROVIDER=google GOOGLE_CLIENT_ID=<id> GOOGLE_CLIENT_SECRET_FILE=<file> ./scripts/t-provider.sh`. V9 asks for one consent per delay (default 30 s, 2 min, 5 min, 6 min; `V9_DELAYS` changes them) and exchanges each code after its delay. V14 asks you to add a second secret in the console, then to disable the first, and refreshes the same refresh token with each secret. Disabling can take a minute to apply; if the old secret still works, wait and run the last two checks again by hand with `provider-probe refresh`. Delete the secrets you no longer need afterwards.
- **Without a browser on the probe's machine** (for example from a remote session): `provider-probe ... begin -n 4 -pending p.json` prints the consent URLs; allow each one and copy the URL of the failed `127.0.0.1:8765` redirect from the address bar; then `provider-probe ... finish -pending p.json -urls urls.txt -delays 30s,2m,5m,6m` (V9) or `-out rt.txt` with one URL (V14). Delays count from `finish`, so they are lower bounds.
- **V3**: sign in to two Google accounts in the same browser. Run the probe twice and look at the first Google page each time:

  ```sh
  cd ../arcanum
  go run ./cmd/provider-probe -client-id <id> -client-secret-file <file> code-lifetime -delays 0s
  go run ./cmd/provider-probe -client-id <id> -client-secret-file <file> -login-hint <one of the accounts> code-lifetime -delays 0s
  ```

  V3 holds if the second run goes straight to the consent of the hinted account. Record what Google showed in `FINDINGS.md`.

## Running the stack on Google

The login of both realms and Arcanum's `google-app1` (Drive, application 1) then use Google's real pages. Application 2 stays on the mock. Google accepts only redirect URIs on a public domain or `localhost`, so the stack needs a real domain whose names resolve to `127.0.0.1`.

1. **DNS:** an `A` record to `127.0.0.1` for each host name you need (see "Host names"). For this run: `auth`, `app1` and `arcanum` followed by the suffix.
2. **Google Cloud:** a test project, consent screen in "Testing" with the test accounts as test users. Two OAuth clients of type "Web application". Save each secret in a file outside the repository.

   | Client | Authorised redirect URIs | Scopes on the consent screen |
   | --- | --- | --- |
   | Login, for Keycloak | `https://auth<HOST_SUFFIX>/realms/shared-instance/broker/google/endpoint` and `https://auth<HOST_SUFFIX>/realms/customer-acme/broker/google/endpoint` | `openid email profile` |
   | Arcanum | `https://arcanum<HOST_SUFFIX>/v1/oauth/callback` | `openid email`, `https://www.googleapis.com/auth/drive.file` |

3. **Initialise and start:**

   ```sh
   HOST_SUFFIX=-arcanum-test.example.test PROTO_PROVIDER=google \
   GOOGLE_LOGIN_CLIENT_ID=<login client id> GOOGLE_LOGIN_SECRET_FILE=<file> \
   GOOGLE_APP1_CLIENT_ID=<Arcanum client id> GOOGLE_APP1_SECRET_FILE=<file> \
     ./scripts/init.sh
   docker compose down -v && docker compose up -d --build --wait
   ./scripts/check.sh
   ```

   Keycloak's identity provider `google` becomes type `google` with the login client. The Arcanum of `shared-instance` loads `arcanum/template.google.yaml`: `google-app1` has no `endpoints`, so it uses Google's own, with the Arcanum client. The Arcanum of `customer-acme` stays on the mock. Arcanum reads its secret from the given file, mounted as a Docker secret. `PROTO_PROVIDER=mock ./scripts/init.sh` goes back to the mock and keeps the host names and the Google settings, so `PROTO_PROVIDER=google ./scripts/init.sh` returns to Google.

4. **Run the checks.** A browser window opens and you complete Google's pages; the scripts check the rest:

   ```sh
   GOOGLE_TEST_EMAIL=<test account> ./scripts/t-login.sh     # seven Google sign-ins, quick after the first
   GOOGLE_TEST_EMAIL=<test account> ./scripts/t-chained.sh   # first access and next login; prints the Google pages for V3
   V3_SECOND_ACCOUNT=1 GOOGLE_TEST_EMAIL=<test account> ./scripts/t-chained.sh   # V3, two accounts in one browser
   ```

   Each step waits up to 5 minutes for you (`PROTO_GOOGLE_WAIT_S` changes it). The window uses one browser profile per script run, so Google stays signed in between the steps of a run. The cookies of the prototype hosts are cleared at each step. If Google refuses to sign in to Playwright's Chromium ("this browser may not be secure"), add `PROTO_BROWSER_CHANNEL=chrome` to use the installed Chrome. The scripts record only page paths and client names, never a URL query, a code or a token. To let the scripts fill Google's pages, put the e-mail and password of a test account on two lines of a file outside the repository and add `PROTO_GOOGLE_CREDENTIALS_FILE=<file>`: they then fill sign-in, account chooser and consent pages, and leave any other page (a verification challenge) to you. For the two-account case, put the second test account in a file of the same format and add `PROTO_GOOGLE_SECOND_CREDENTIALS_FILE=<file>`: the script then signs the window in to both accounts before the run; without it, you sign in to the second account yourself.

The other scripts work as on the mock, except `e2e-arcanum.sh` and `t-disable.sh`, which need the mock.
