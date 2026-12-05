# oauth2-proxy and Caddy templates (WP 1.4)

Browser sessions of one application: `render.sh` turns a small values file into the four files an instance needs. The instance's Compose file and Caddyfile only reference them.

```
ops/proxy/render.sh app.env <instance's Compose project>
```

| Output | What |
| --- | --- |
| `oauth2-proxy/<app>.cfg`, `.yaml` | oauth2-proxy: `__Host-<app>` cookie, `Secure`, `HttpOnly`, `SameSite=Lax`, refresh after 4 minutes, a 10-hour cookie (90 days with `OFFLINE_ACCESS=true`, below), Redis session store, PKCE S256, forward-auth mode, the Keycloak access token returned in `Authorization`, sign-out that ends the Keycloak session |
| `oauth2-proxy.d/<app>.compose.yaml` | The Compose service. The cookie secret comes from the Compose environment (`OAUTH2_PROXY_COOKIE_SECRET_<APP>` in `.env`), never from a file (decision 48); Compose refuses to start without it |
| `caddy/apps.d/<app>.caddy` | The Caddy site block: `/oauth2/start`, `/callback`, `/sign_in` and `/sign_out` to the proxy, every other `/oauth2/` path `404` (below, "oauth2-proxy's own routes"); requests with a bearer token straight to the backend, where the JWT middleware verifies them (WP 1.5), or through oauth2-proxy with `BEARER=proxy`; the `PUBLIC_PATHS` routes, if any, to the backend without a check; everything else through `forward_auth`, with a redirect to sign-in on `401` |

In the instance's `compose.yaml`:

```yaml
  oauth2-proxy-app1:
    extends: { file: oauth2-proxy.d/app1.compose.yaml, service: oauth2-proxy-app1 }
    depends_on: { redis: { condition: service_healthy } }
```

In its Caddyfile: `import apps.d/*.caddy`, and mount `caddy/apps.d` into the Caddy container. Paths in an `extends:` file are relative to `oauth2-proxy.d/`, hence the default `CONFIG_DIR=../oauth2-proxy`.

`app.example.env` lists the values. Required: `INSTANCE` (the realm), `APP` (the client id that `../realm/create.sh` made), `APP_HOST` (one host name per application, because of the `__Host-` cookie), `ISSUER`, `BACKEND` (`service:port`). The script refuses a `COOKIE_REFRESH` of 5 minutes or more (the access token lasts 5 minutes, decision 47), an issuer that is not of the instance's realm, and a Redis URL that is not `redis://` or `rediss://`.

## Values read at start (`--runtime`)

```
ops/proxy/render.sh --runtime app.env <instance's Compose project>
```

With `--runtime` (Caddy edge only), the rendered files name no host: the containers read the host names from their environment when they start. A change of host name needs a recreate of the edge and oauth2-proxy, not a new render, and the rendered files can go in the instance's repository as they are.

In the values file, give the names of the variables instead of the values: `APP_HOST_VAR` (default `<APP>_HOST`, upper case, `-` as `_`) and `AUTH_HOST_VAR` (default `AUTH_HOST`, the host of `ISSUER`). `APP_HOST` and `ISSUER` must not be set. `PUBLIC_PATHS` stays in the values file and is written into the Caddy block: the edge never takes a public route from its environment.

| File | Reads at start |
| --- | --- |
| `caddy/apps.d/<app>.caddy` | `{$<APP_HOST_VAR>}` as the site address, from the edge's environment |
| `oauth2-proxy.d/<app>.compose.yaml` | `OAUTH2_PROXY_REDIRECT_URL`, `OAUTH2_PROXY_WHITELIST_DOMAINS`, `ARCANUM_ISSUER` and, with `BEARER=proxy`, `OAUTH2_PROXY_EXTRA_JWT_ISSUERS`, built from `${<APP_HOST_VAR>}` and `${<AUTH_HOST_VAR>}` in the Compose environment (`.env`); Compose refuses to start without them |
| `oauth2-proxy/<app>.yaml` | `${ARCANUM_ISSUER}`, replaced by oauth2-proxy when it loads its alpha configuration |

Give the edge the host names the same way, so that Compose refuses to start it without them:

```yaml
    environment:
      APP1_HOST: ${APP1_HOST:?set APP1_HOST in .env}
```

## Long sessions

By default a browser session lasts at most 10 hours, and ends after 30 minutes without requests: the cookie lasts `COOKIE_EXPIRE` (10 h), and each refresh needs the realm's SSO session (idle 30 minutes, maximum 10 hours).

For an application whose users stay signed in for weeks, set `OFFLINE_ACCESS=true` here and `"offlineSessions": true` on the application in the realm values (`../realm/README.md`). oauth2-proxy then asks for `offline_access`, and refreshes with an offline token, which outlives the SSO session: the session ends after 30 days without requests (`offlineSessionIdleTimeout`) or 90 days after the sign-in (`offlineSessionMaxLifespan`), and the cookie lasts 90 days (`COOKIE_EXPIRE=2160h`). Access tokens still last 5 minutes and are refreshed every 4, so disabling a user still ends the session within about 5 minutes. The other applications of the realm and Keycloak's own SSO cookie keep their 10 hours. Redis must keep its data across restarts (append-only file or snapshots), or a restart signs every user out. `../../prototype/scripts/t-offline.sh` shows the behaviour.

## Bearer clients and public routes

By default (`BEARER=backend`) a request with `Authorization: Bearer …` goes straight to the backend, which verifies the JWT: oauth2-proxy only turns the browser cookie into a JWT and is not a security boundary (design section 3.2, point 3).

With `BEARER=proxy` and `BEARER_AUDIENCE` (the audience of the API's JWTs, e.g. `my-app-api`), bearer requests go through oauth2-proxy as well, for an application whose backend must not be reachable without a check at the edge:

- oauth2-proxy gets `skip_jwt_bearer_tokens = true` and `extra_jwt_issuers = ["<ISSUER>=<BEARER_AUDIENCE>"]`: a JWT of the instance's realm with that audience is let in; any other bearer token (an opaque API token, a JWT of another realm or audience, an expired one) gets `401`.
- The edge returns that `401` to the client, never a redirect to the sign-in page.
- The backend still verifies every JWT. It must have no published port, so that the edge is the only way in.
- Opaque API tokens no longer work from outside: callers move to JWTs (a CLI client of the realm), and internal services reach the backend on the Compose network.

`PUBLIC_PATHS` lists the routes that reach the backend with no session and no token check at the edge, space-separated: `/prefix/*` is a prefix, anything else an exact path (`"/api/v1/public/* /files/upload/* /health"`). The edge removes any `Authorization` on them, so a public route never carries a credential to the backend; the backend checks the route's own token. `render.sh` refuses `/`, `/*`, anything under `/oauth2` and entries that are not paths. Empty by default.

The client secret is the file `kc_<instance>_<app>` that `../realm/create.sh` writes; mount it as the Compose secret of the same name.

## oauth2-proxy's own routes

oauth2-proxy's session check (`/oauth2/auth`) and user info (`/oauth2/userinfo`) answer a valid cookie with the user's access token, which a script in the page could then use as a Bearer token (finding F-01). Only the edge's `forward_auth` or `auth_request` asks them. From outside, the edge passes only `/oauth2/start`, `/oauth2/callback`, `/oauth2/sign_in` and `/oauth2/sign_out`, and removes `Authorization` and `X-Auth-Request-*` from their answers; every other `/oauth2/` path is `404`, in any spelling (trailing slash, case, encoding, dot segments). Caddy matches the four routes with `path_regexp`: its `path` matcher ignores case.

## nginx instead of Caddy

With `EDGE=nginx` and `NGINX_TLS_INCLUDE` (the file holding `ssl_certificate` and `ssl_certificate_key`), `render.sh` writes `nginx/apps.d/<app>.conf` instead of the Caddy block, and with `ARCANUM_HOST` also `nginx/arcanum.d/<instance>.conf`, the Arcanum callback route. Include both directories in the `http` context, and add a `default_server` that answers `404`, so that an unknown host does not fall to the first application (`../../prototype/nginx/nginx.conf`). `../onboard.sh` and `../decommission.sh` write and remove the callback route themselves when the instance file has `EDGE=nginx` (`../README.md`).

The server block does what the Caddy block does: only the four public `/oauth2/` routes to the proxy, the others `404`; a request with `Authorization: Bearer …` (any case) straight to the backend, or with `BEARER=proxy` through `auth_request` with its `Authorization` and a `401` instead of the sign-in redirect; the `PUBLIC_PATHS` routes as `location` blocks without `auth_request`; everything else through `auth_request` to `/oauth2/auth`, which is `internal` and receives no client `Authorization`; the backend gets only the `Authorization` of oauth2-proxy's answer (`proxy_set_header` replaces every client value; none when the answer has none); `401` redirects to sign-in; the session cookie refreshed by the check is passed on (`auth_request_set` of `Set-Cookie`). One difference: nginx (1.23 on) refuses a request with two `Authorization` headers with `400`, where Caddy keeps one. The callback route answers only `GET /v1/oauth/callback`; any other method or path is `404`.

`../../prototype/scripts/t-nginx.sh` checks this on the prototype: sign-in through nginx, T1, T2, T4 headers, V1, V2, T19, a session refresh (`NGINX_REFRESH=1`), and onboarding and decommissioning with nginx (`NGINX_OPS=1`).

`test.sh` renders three applications of two instances (one with `BEARER=proxy` and `PUBLIC_PATHS`) and one with `--runtime`, and checks cookies, secrets, bearer handling, public routes, refusals, `docker compose config`, `caddy validate` and, for `EDGE=nginx`, `nginx -t`. It then runs Caddy and nginx with the rendered files in front of a stand-in oauth2-proxy and checks 19 spellings of the `/oauth2/` routes. The prototype renders its application 1 from these templates (`prototype/scripts/init.sh`), so `t-browser.sh` (V1, V2, T4) and `t-session.sh` exercise them.
