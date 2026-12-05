#!/usr/bin/env bash
# WP 1.4 checks without a running stack: two applications of two instances render to
# distinct, valid files; bad values are refused; Compose and Caddy accept the result.
#   ops/proxy/test.sh        (needs docker, for `compose config` and `caddy validate`)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
n=0; ok() { printf '  ok   %s\n' "$1"; }
fails() { echo "FAIL: $1"; exit 1; }

mk() { # file instance app host backend [extra line]
  cat > "$1" <<V
INSTANCE=$2
APP=$3
APP_HOST=$4
ISSUER=https://auth.example.ch/realms/$2
BACKEND=$5
${6:-}
V
}
mk "$w/a.env" acme app1 app1.acme.example.ch backend-app1:8080
mk "$w/b.env" beta app1 app1.beta.example.ch backend-app1:8080
mk "$w/c.env" acme app2-web app2.acme.example.ch backend-app2:3000 'TLS_IMPORT=tls_dev'
mkdir "$w/acme" "$w/beta"
"$here/render.sh" "$w/a.env" "$w/acme" >/dev/null
"$here/render.sh" "$w/c.env" "$w/acme" >/dev/null
"$here/render.sh" "$w/b.env" "$w/beta" >/dev/null

grep -q 'cookie_name = "__Host-app1"' "$w/acme/oauth2-proxy/app1.cfg" && grep -q 'cookie_name = "__Host-app2-web"' "$w/acme/oauth2-proxy/app2-web.cfg" || fails "cookie names"
ok "one __Host- cookie per application"
grep -q 'cookie_samesite = "lax"' "$w/acme/oauth2-proxy/app1.cfg" && grep -q 'cookie_secure = true' "$w/acme/oauth2-proxy/app1.cfg" && grep -q 'session_store_type = "redis"' "$w/acme/oauth2-proxy/app1.cfg" || fails "cookie attributes or Redis store"
ok "SameSite=Lax, Secure, Redis session store"
grep -q 'issuerURL: https://auth.example.ch/realms/acme' "$w/acme/oauth2-proxy/app1.yaml" && grep -q 'issuerURL: https://auth.example.ch/realms/beta' "$w/beta/oauth2-proxy/app1.yaml" || fails "issuer per instance"
grep -q 'clientSecretFile: /run/secrets/kc_beta_app1' "$w/beta/oauth2-proxy/app1.yaml" || fails "client secret name"
ok "issuer and client secret follow the instance"
grep -q 'OAUTH2_PROXY_COOKIE_SECRET_APP2_WEB' "$w/acme/oauth2-proxy.d/app2-web.compose.yaml" || fails "cookie secret variable"
! grep -q -- '--cookie-secret-file\|cookie_secret_file' "$w"/acme/oauth2-proxy/* "$w"/acme/oauth2-proxy.d/* || fails "cookie secret by file (decision 48)"
ok "cookie secret through the environment, never a file (decision 48)"
# BEARER=proxy: bearer requests go through oauth2-proxy too; public routes skip it.
mk "$w/d.env" acme app3 app3.acme.example.ch backend-app3:8080 $'BEARER=proxy\nBEARER_AUDIENCE=app3-api\nPUBLIC_PATHS="/api/public/* /files/upload/* /health"'
"$here/render.sh" "$w/d.env" "$w/acme" >/dev/null || fails "render with BEARER=proxy"
grep -q '^skip_jwt_bearer_tokens = true$' "$w/acme/oauth2-proxy/app3.cfg" \
  && grep -qF 'extra_jwt_issuers = ["https://auth.example.ch/realms/acme=app3-api"]' "$w/acme/oauth2-proxy/app3.cfg" || fails "bearer JWT check in oauth2-proxy"
! grep -q 'skip_jwt_bearer_tokens' "$w/acme/oauth2-proxy/app1.cfg" || fails "bearer JWT check without BEARER=proxy"
bearer_block() { awk '/handle @bearer \{/{f=1} f{print} f&&/^\t\}/{exit}' "$1"; }
bearer_block "$w/acme/caddy/apps.d/app3.caddy" | grep -q 'forward_auth oauth2-proxy-app3:4180' || fails "Caddy bearer requests through oauth2-proxy"
! bearer_block "$w/acme/caddy/apps.d/app3.caddy" | grep -q 'redir' || fails "Caddy redirects a bearer client to the sign-in"
bearer_block "$w/acme/caddy/apps.d/app1.caddy" | grep -q forward_auth && fails "default mode no longer sends bearer requests to the backend"
grep -q '@public path /api/public/\* /files/upload/\* /health' "$w/acme/caddy/apps.d/app3.caddy" \
  && grep -q 'request_header -Authorization' "$w/acme/caddy/apps.d/app3.caddy" || fails "Caddy public routes"
! grep -q '@public' "$w/acme/caddy/apps.d/app1.caddy" || fails "public routes without PUBLIC_PATHS"
ok "BEARER=proxy: oauth2-proxy checks bearer JWTs (issuer and audience), 401 without a redirect"
ok "PUBLIC_PATHS: listed routes only, Authorization removed; none by default"
# OFFLINE_ACCESS=true: offline_access in the scope, a 90-day cookie by default.
mk "$w/o.env" acme app4 app4.acme.example.ch backend-app4:8080 'OFFLINE_ACCESS=true'
"$here/render.sh" "$w/o.env" "$w/acme" >/dev/null || fails "render with OFFLINE_ACCESS=true"
grep -q 'scope: "openid email profile offline_access"' "$w/acme/oauth2-proxy/app4.yaml" && grep -q 'cookie_expire = "2160h"' "$w/acme/oauth2-proxy/app4.cfg" \
  && grep -q 'scope: "openid email profile"$' "$w/acme/oauth2-proxy/app1.yaml" && grep -q 'cookie_expire = "10h"' "$w/acme/oauth2-proxy/app1.cfg" || fails "offline access scope or cookie lifetime"
ok "OFFLINE_ACCESS=true: offline_access and a 90-day cookie; otherwise neither, and 10 hours"
! grep -rE '@[A-Z_]+@' "$w/acme" "$w/beta" || fails "unreplaced placeholder"
ok "no placeholder left"

bad() { # label env-line
  mk "$w/x.env" acme app1 app1.acme.example.ch backend-app1:8080 "$2"
  if "$here/render.sh" "$w/x.env" "$w/x" >/dev/null 2>&1; then fails "accepted: $1"; fi
}
bad "refresh of 5 minutes" 'COOKIE_REFRESH=5m'
bad "refresh of 10 hours" 'COOKIE_REFRESH=10h'
bad "plain Redis URL scheme" 'REDIS_URL=http://redis:6379'
bad "unknown OFFLINE_ACCESS" 'OFFLINE_ACCESS=yes'
bad "cookie lifetime in days" 'COOKIE_EXPIRE=30d'
mk "$w/x.env" acme app1 app1.acme.example.ch backend-app1:8080; sed -i 's#realms/acme#realms/other#' "$w/x.env"
if "$here/render.sh" "$w/x.env" "$w/x" >/dev/null 2>&1; then fails "issuer of another realm accepted"; fi
ok "refused: refresh of 5 minutes or more, bad Redis URL, unknown OFFLINE_ACCESS, cookie lifetime in days, issuer of another realm"
bad "BEARER=proxy without an audience" 'BEARER=proxy'
bad "unknown BEARER" 'BEARER=both'
bad "public route /" 'PUBLIC_PATHS=/'
bad "public route /*" 'PUBLIC_PATHS="/*"'
bad "public route over /oauth2" 'PUBLIC_PATHS="/oauth2/*"'
bad "public route that is not a path" 'PUBLIC_PATHS="api/*"'
bad "public route with a wildcard inside" 'PUBLIC_PATHS="/api/*/x"'
ok "refused: BEARER=proxy without an audience, unknown BEARER, public routes over / or /oauth2 or not a path"

# --runtime: host names are read at start, not written into the files; public routes stay in them.
mkr() { # file app [extra lines]
  printf 'INSTANCE=acme\nAPP=%s\nBACKEND=backend-%s:8080\nBEARER=proxy\nBEARER_AUDIENCE=%s-api\n%s\n' "$2" "$2" "$2" "${3:-}" > "$1"
}
mkr "$w/r.env" app5 $'TLS_IMPORT=tls_dev\nPUBLIC_PATHS="/api/public/* /health"'
mkdir "$w/rt"
"$here/render.sh" --runtime "$w/r.env" "$w/rt" >/dev/null || fails "render --runtime"
! grep -rqi 'example\|/realms/acme"' "$w/rt/oauth2-proxy" "$w/rt/caddy" || fails "--runtime wrote a host name"
head -5 "$w/rt/caddy/apps.d/app5.caddy" | grep -q '^{\$APP5_HOST} {$' || fails "--runtime Caddy host placeholder"
grep -qF '@public path /api/public/* /health' "$w/rt/caddy/apps.d/app5.caddy" && ! grep -q '{\$[A-Z0-9_]*PUBLIC' "$w/rt/caddy/apps.d/app5.caddy" || fails "--runtime public routes not written into the Caddy block"
grep -q 'issuerURL: \${ARCANUM_ISSUER}' "$w/rt/oauth2-proxy/app5.yaml" && ! grep -qE '^(redirect_url|extra_jwt_issuers|whitelist_domains) ' "$w/rt/oauth2-proxy/app5.cfg" || fails "--runtime oauth2-proxy files"
grep -qF 'ARCANUM_ISSUER: https://${AUTH_HOST:?set AUTH_HOST in .env}/realms/acme' "$w/rt/oauth2-proxy.d/app5.compose.yaml" \
  && grep -qF 'OAUTH2_PROXY_EXTRA_JWT_ISSUERS: https://${AUTH_HOST:?set AUTH_HOST in .env}/realms/acme=app5-api' "$w/rt/oauth2-proxy.d/app5.compose.yaml" \
  && grep -qF 'OAUTH2_PROXY_REDIRECT_URL: https://${APP5_HOST:?set APP5_HOST in .env}/oauth2/callback' "$w/rt/oauth2-proxy.d/app5.compose.yaml" || fails "--runtime Compose environment"
! grep -rE '@[A-Z_]+@' "$w/rt" || fails "unreplaced placeholder with --runtime"
ok "--runtime: no host name in the files, Caddy and oauth2-proxy read them at start; public routes written into the Caddy block"
mkr "$w/x.env" app5 'APP_HOST=app5.acme.example.ch'
if "$here/render.sh" --runtime "$w/x.env" "$w/x" >/dev/null 2>&1; then fails "--runtime accepted APP_HOST"; fi
mkr "$w/x.env" app5 $'EDGE=nginx\nNGINX_TLS_INCLUDE=/etc/nginx/tls.conf'
if "$here/render.sh" --runtime "$w/x.env" "$w/x" >/dev/null 2>&1; then fails "--runtime accepted EDGE=nginx"; fi
mkr "$w/x.env" app5 'APP_HOST_VAR=app5-host'
if "$here/render.sh" --runtime "$w/x.env" "$w/x" >/dev/null 2>&1; then fails "--runtime accepted a bad variable name"; fi
for v in '/' '/*' '/health /*' '/oauth2/auth' 'api/*' '/api/*/x'; do
  mkr "$w/x.env" app5 "PUBLIC_PATHS=\"$v\""
  if "$here/render.sh" --runtime "$w/x.env" "$w/x" >/dev/null 2>&1; then fails "--runtime accepted public routes: $v"; fi
done
mkr "$w/x.env" app5
mkdir "$w/x0"
"$here/render.sh" --runtime "$w/x.env" "$w/x0" >/dev/null && ! grep -q '@public' "$w/x0/caddy/apps.d/app5.caddy" || fails "--runtime without public routes"
ok "refused with --runtime: values instead of variable names, EDGE=nginx, a bad variable name, public routes over / or /oauth2 or not a path; none needed"
cat > "$w/rt/compose.yaml" <<'Y'
services:
  oauth2-proxy-app5:
    extends: { file: oauth2-proxy.d/app5.compose.yaml, service: oauth2-proxy-app5 }
secrets:
  kc_acme_app5: { file: ./s5 }
Y
touch "$w/rt/s5"
OAUTH2_PROXY_COOKIE_SECRET_APP5=x APP5_HOST=app5.acme.example.ch AUTH_HOST=auth.example.ch docker compose -f "$w/rt/compose.yaml" config -q || fails "--runtime compose config"
if OAUTH2_PROXY_COOKIE_SECRET_APP5=x AUTH_HOST=auth.example.ch docker compose -f "$w/rt/compose.yaml" config -q 2>/dev/null; then fails "--runtime compose accepted a missing host"; fi
printf '{\n\tauto_https off\n}\n(tls_dev) {\n}\nimport caddy/apps.d/*.caddy\n' > "$w/rt/Caddyfile"
docker run --rm -e APP5_HOST=app5.acme.example.ch -v "$w/rt":/etc/caddy:ro "${CADDY_IMAGE:-caddy:2.11-alpine}" \
  caddy adapt --config /etc/caddy/Caddyfile --adapter caddyfile 2>/dev/null > "$w/rt/caddy.json" || fails "--runtime caddy adapt"
jq -e '[.. | .host? | select(. == ["app5.acme.example.ch"])] | length > 0' "$w/rt/caddy.json" >/dev/null \
  && jq -e '[.. | .path? | select(. == ["/api/public/*", "/health"])] | length > 0' "$w/rt/caddy.json" >/dev/null || fails "--runtime Caddy host from the environment, public routes from the block"
ok "--runtime: Compose needs the host names; Caddy takes the host from its environment"

# Compose: the instance's file extends the rendered services.
cat > "$w/acme/compose.yaml" <<'Y'
services:
  oauth2-proxy-app1:
    extends: { file: oauth2-proxy.d/app1.compose.yaml, service: oauth2-proxy-app1 }
  oauth2-proxy-app2-web:
    extends: { file: oauth2-proxy.d/app2-web.compose.yaml, service: oauth2-proxy-app2-web }
  oauth2-proxy-app3:
    extends: { file: oauth2-proxy.d/app3.compose.yaml, service: oauth2-proxy-app3 }
secrets:
  kc_acme_app1: { file: ./s1 }
  kc_acme_app2-web: { file: ./s2 }
  kc_acme_app3: { file: ./s3 }
Y
touch "$w/acme/s1" "$w/acme/s2" "$w/acme/s3"
OAUTH2_PROXY_COOKIE_SECRET_APP1=x OAUTH2_PROXY_COOKIE_SECRET_APP2_WEB=y OAUTH2_PROXY_COOKIE_SECRET_APP3=z docker compose -f "$w/acme/compose.yaml" config -q || fails "compose config"
if docker compose -f "$w/acme/compose.yaml" config -q 2>/dev/null; then fails "compose accepted a missing cookie secret"; fi
ok "Compose accepts the services; a missing cookie secret stops the start"
# Caddy: the site blocks validate (tls_dev is a snippet the instance defines).
cat > "$w/acme/Caddyfile" <<'C'
{
	auto_https off
}
(tls_dev) {
}
import caddy/apps.d/*.caddy
C
docker run --rm -v "$w/acme":/etc/caddy:ro caddy:2-alpine caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 || fails "caddy validate"
ok "Caddy validates the site blocks, BEARER=proxy and public routes included"
# nginx as the edge (EDGE=nginx): the server blocks of two applications and the
# Arcanum callback validate with `nginx -t`; the session check is internal.
mkdir "$w/ng"
mk "$w/n1.env" acme app1 app1.acme.example.ch backend-app1:8080 $'EDGE=nginx\nNGINX_TLS_INCLUDE=/etc/nginx/tls.conf\nARCANUM_HOST=arcanum.acme.example.ch'
mk "$w/n2.env" acme app2-web app2.acme.example.ch backend-app2:3000 $'EDGE=nginx\nNGINX_TLS_INCLUDE=/etc/nginx/tls.conf'
mk "$w/n3.env" acme app3 app3.acme.example.ch backend-app3:8080 $'EDGE=nginx\nNGINX_TLS_INCLUDE=/etc/nginx/tls.conf\nBEARER=proxy\nBEARER_AUDIENCE=app3-api\nPUBLIC_PATHS="/api/public/* /health"'
"$here/render.sh" "$w/n1.env" "$w/ng" >/dev/null && "$here/render.sh" "$w/n2.env" "$w/ng" >/dev/null && "$here/render.sh" "$w/n3.env" "$w/ng" >/dev/null || fails "nginx render"
[[ -f $w/ng/nginx/apps.d/app1.conf && -f $w/ng/nginx/apps.d/app2-web.conf && -f $w/ng/nginx/apps.d/app3.conf && -f $w/ng/nginx/arcanum.d/acme.conf && ! -e $w/ng/caddy ]] || fails "nginx files"
grep -q 'internal;' "$w/ng/nginx/apps.d/app1.conf" && grep -q 'proxy_set_header Authorization "";' "$w/ng/nginx/apps.d/app1.conf" \
  && grep -q 'proxy_set_header Authorization $kc_authorization;' "$w/ng/nginx/apps.d/app1.conf" || fails "nginx session check or Authorization handling"
ok "nginx: internal session check, client Authorization never trusted on the session path"
n3=$w/ng/nginx/apps.d/app3.conf
grep -q 'proxy_set_header Authorization $http_authorization;' "$n3" && ! grep -q 'location @bearer' "$n3" \
  && grep -q 'if ($bearer_app3) { return 401; }' "$n3" && grep -q 'proxy_set_header Authorization $kc_authorization;' "$n3" || fails "nginx BEARER=proxy"
grep -q 'location ^~ /api/public/ {' "$n3" && grep -q 'location = /health {' "$n3" || fails "nginx public routes"
ok "nginx BEARER=proxy: bearer tokens checked by oauth2-proxy, 401 without a redirect, no bypass; public routes listed"
mk "$w/x.env" acme app1 app1.acme.example.ch backend-app1:8080 'EDGE=nginx'
if "$here/render.sh" "$w/x.env" "$w/x" >/dev/null 2>&1; then fails "nginx without NGINX_TLS_INCLUDE accepted"; fi
mk "$w/x.env" acme app1 app1.acme.example.ch backend-app1:8080 'EDGE=apache'
if "$here/render.sh" "$w/x.env" "$w/x" >/dev/null 2>&1; then fails "unknown EDGE accepted"; fi
ok "refused: nginx without a TLS include, an unknown edge"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=test -days 1 -keyout "$w/ng/k.pem" -out "$w/ng/c.pem" >/dev/null 2>&1
printf 'ssl_certificate /etc/nginx/c.pem;\nssl_certificate_key /etc/nginx/k.pem;\n' > "$w/ng/tls.conf"
printf 'events {}\nhttp {\n\tinclude apps.d/*.conf;\n\tinclude arcanum.d/*.conf;\n}\n' > "$w/ng/nginx.conf"
docker run --rm --add-host backend-app1:127.0.0.1 --add-host backend-app2:127.0.0.1 --add-host backend-app3:127.0.0.1 --add-host oauth2-proxy-app1:127.0.0.1 \
  --add-host oauth2-proxy-app2-web:127.0.0.1 --add-host oauth2-proxy-app3:127.0.0.1 --add-host arcanum:127.0.0.1 \
  -v "$w/ng/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$w/ng/tls.conf:/etc/nginx/tls.conf:ro" -v "$w/ng/c.pem:/etc/nginx/c.pem:ro" \
  -v "$w/ng/k.pem:/etc/nginx/k.pem:ro" -v "$w/ng/nginx/apps.d:/etc/nginx/apps.d:ro" -v "$w/ng/nginx/arcanum.d:/etc/nginx/arcanum.d:ro" \
  "${NGINX_IMAGE:-nginx:1.28-alpine}" nginx -t >/dev/null 2>&1 || fails "nginx -t"
ok "nginx validates the server blocks of two applications and the Arcanum callback"

# oauth2-proxy's own routes: from outside, only sign-in, callback and sign-out reach it.
# A stub answers every path like its session check, with a token in Authorization and
# X-Auth-Request-*; no other /oauth2/ spelling may reach it or return a token.
net=arcanum-proxy-test-$$
docker network create "$net" >/dev/null
stop() { docker rm -f "$net-stub" "$net-backend" "$net-caddy" "$net-nginx" >/dev/null 2>&1; docker network rm "$net" >/dev/null 2>&1; rm -rf "$w"; }
trap stop EXIT
printf 'events {}\nhttp { server { listen 4180; location / { add_header Authorization "Bearer leaked" always; add_header X-Auth-Request-Access-Token leaked always; add_header X-Auth-Request-Email leaked@x always; return 202 "stub-proxy $request_uri\\n"; } } }\n' > "$w/stub.conf"
printf 'events {}\nhttp { server { listen 8080; location / { return 200 "backend\\n"; } } }\n' > "$w/backend.conf"
docker run -d --name "$net-stub" --network "$net" --network-alias oauth2-proxy-app1 -v "$w/stub.conf:/etc/nginx/nginx.conf:ro" "${NGINX_IMAGE:-nginx:1.28-alpine}" >/dev/null
docker run -d --name "$net-backend" --network "$net" --network-alias backend-app1 -v "$w/backend.conf:/etc/nginx/nginx.conf:ro" "${NGINX_IMAGE:-nginx:1.28-alpine}" >/dev/null
mkdir "$w/edge"
mk "$w/e.env" acme app1 app1.acme.example.ch backend-app1:8080 'TLS_IMPORT=tls_dev'
"$here/render.sh" "$w/e.env" "$w/edge" >/dev/null
printf '{\n\tauto_https disable_redirects\n}\n(tls_dev) {\n\ttls internal\n}\nimport caddy/apps.d/*.caddy\n' > "$w/edge/Caddyfile"
docker run -d --name "$net-caddy" --network "$net" -p 127.0.0.1::443 -v "$w/edge":/etc/caddy:ro "${CADDY_IMAGE:-caddy:2.11-alpine}" >/dev/null
docker run -d --name "$net-nginx" --network "$net" -p 127.0.0.1::443 \
  -v "$w/ng/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$w/ng/tls.conf:/etc/nginx/tls.conf:ro" -v "$w/ng/c.pem:/etc/nginx/c.pem:ro" \
  -v "$w/ng/k.pem:/etc/nginx/k.pem:ro" -v "$w/ng/nginx/apps.d/app1.conf:/etc/nginx/apps.d/app1.conf:ro" \
  "${NGINX_IMAGE:-nginx:1.28-alpine}" >/dev/null
edge_check() { # edge-container host
  local port path out
  port=$(docker port "$1" 443/tcp | head -1); port=${port##*:}
  for _ in $(seq 40); do curl --noproxy "*" -sk -o /dev/null --connect-to "$2:443:127.0.0.1:$port" "https://$2/oauth2/start" && break; sleep 0.5; done
  for path in /oauth2/auth /oauth2/auth/ /oauth2/Auth /oauth2/AUTH/ /oauth2/userinfo /oauth2/userinfo/ /oauth2/UserInfo \
    /oauth2/%61uth /oauth2/auth%2f /oauth2//auth /oauth2/./auth /oauth2/x/../auth '/oauth2/auth;x' '/oauth2/auth?rd=/' \
    /oauth2/start/../auth /oauth2/static/x /oauth2/ /oauth2/START /oauth2/Sign_In; do
    out=$(curl --noproxy "*" -sk -i --path-as-is --connect-to "$2:443:127.0.0.1:$port" -H 'Cookie: __Host-app1=x' "https://$2$path")
    if grep -qi 'leaked\|stub-proxy' <<<"$out"; then fails "$1: $path reaches oauth2-proxy's check or returns its token"; fi
  done
  for path in /oauth2/start /oauth2/callback /oauth2/sign_in /oauth2/sign_out; do
    out=$(curl --noproxy "*" -sk -i --connect-to "$2:443:127.0.0.1:$port" "https://$2$path")
    grep -q "stub-proxy $path" <<<"$out" || fails "$1: $path does not reach oauth2-proxy"
    ! grep -qi 'leaked' <<<"$out" || fails "$1: $path returns a token or identity header"
  done
}
edge_check "$net-caddy" app1.acme.example.ch
ok "Caddy: only sign-in, callback and sign-out reach oauth2-proxy; 19 spellings refused: the check, the user info, other cases of the four routes"
edge_check "$net-nginx" app1.acme.example.ch
ok "nginx: the same"
echo "WP 1.4 template test passed"
