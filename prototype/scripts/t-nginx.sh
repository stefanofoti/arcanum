#!/usr/bin/env bash
# nginx as the edge of an instance, instead of Caddy (first consumer, WP 1.4).
#   1. renders application 1 and the Arcanum callback of shared-instance with
#      ../ops/proxy/render.sh EDGE=nginx into nginx/, starts the prototype's
#      nginx service (profile nginx, 127.0.0.1:9443), signs alice in through it
#      with curl, and repeats on it the edge checks of T1, T2, T4, V1, V2, T19;
#      NGINX_REFRESH=1 adds a session refresh (waits 330 s);
#   2. E1 and E4 with nginx (NGINX_OPS=1, about 1 minute): customer-acme is
#      decommissioned, onboarded with nginx as its edge
#      (../ops/instances/prototype-customer-acme-nginx.env), checked,
#      decommissioned again and onboarded back on Caddy.
# The cross-site write of T4 depends on the cookie's SameSite, which oauth2-proxy
# sets whatever the edge; t-browser.sh checks it through Caddy.
# Needs the stack up (on the mock for step 2). Stops nginx at the end.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl), KC
PORT=9443
W=$(mktemp -d); JAR=$W/jar
trap '[[ -n ${KEEP:-} ]] || docker compose --profile nginx stop nginx >/dev/null 2>&1; rm -rf "$W"' EXIT
fail=0
ok()   { printf '  ok   %s\n' "$1"; }
bad()  { printf '  FAIL %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
run()  { local log; log=$(mktemp); if "$@" > "$log" 2>&1; then rm -f "$log"; return 0; else sed 's/^/      | /' "$log" | tail -n 15; rm -f "$log"; return 1; fi; }
# Requests to the application and Arcanum hosts go to nginx on 9443.
n() { c --connect-to "$H_APP1:443:127.0.0.1:$PORT" --connect-to "$H_ARCANUM:443:127.0.0.1:$PORT" --connect-to "$H_ARCANUM_ACME:443:127.0.0.1:$PORT" "$@"; }

echo "Render and start nginx"
cat > "$W/app1.env" <<E
INSTANCE=shared-instance
APP=app1
APP_HOST=$H_APP1
ISSUER=$KC/realms/shared-instance
BACKEND=backend-app1:8080
EDGE=nginx
NGINX_TLS_INCLUDE=/etc/nginx/tls.conf
ARCANUM_HOST=$H_ARCANUM
ARCANUM_SERVICE=arcanum
E
../ops/proxy/render.sh "$W/app1.env" "$W/out" >/dev/null || { echo "render failed"; exit 1; }
mkdir -p nginx/apps.d nginx/arcanum.d
cp "$W/out/nginx/apps.d/app1.conf" nginx/apps.d/; cp "$W/out/nginx/arcanum.d/shared-instance.conf" nginx/arcanum.d/
docker compose --profile nginx up -d --force-recreate nginx >/dev/null 2>&1 || { echo "nginx did not start"; docker compose --profile nginx logs --tail 20 nginx; exit 1; }
for _ in $(seq 20); do n -o /dev/null "https://$H_APP1/oauth2/sign_in" 2>/dev/null && break; sleep 0.5; done
check "nginx accepts the rendered files ($(docker compose exec -T nginx nginx -t 2>&1 | tail -1))" "docker compose exec -T nginx nginx -t >/dev/null 2>&1"

echo "T1, T2: no session"
code=$(n -o /dev/null -w '%{http_code} %{redirect_url}' -H 'X-Forwarded-User: mallory' -H 'X-Auth-Request-User: mallory' -H 'X-Forwarded-Email: m@x' "https://$H_APP1/api/whoami")
check "forged identity headers, no cookie, no JWT: sign-in redirect ($code)" '[[ $code == "302 https://$H_APP1/oauth2/sign_in?rd=https://$H_APP1/api/whoami" ]]'
code=$(n -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer forged' -H 'X-Auth-Request-User: mallory' "https://$H_APP1/api/whoami")
check "fake bearer: straight to the backend, which refuses it ($code)" '[[ $code == 401 ]]'
code=$(n -o /dev/null -w '%{http_code}' -H 'authorization: bearer forged' "https://$H_APP1/api/whoami")
check "fake bearer in lower case: the same ($code)" '[[ $code == 401 ]]'
code=$(n -o /dev/null -w '%{http_code}' "https://$H_APP1/oauth2/auth")
check "the session check is not reachable from outside ($code)" '[[ $code == 404 ]]'

echo "V1: sign-in through nginx, oauth2-proxy and Keycloak"
u=$(n -c "$JAR" -b "$JAR" -o /dev/null -w '%{redirect_url}' "https://$H_APP1/oauth2/start?rd=/api/whoami")
form=$(n -c "$JAR" -b "$JAR" "$u" | grep -o 'id="kc-form-login"[^>]*action="[^"]*"' | sed 's/.*action="//; s/"$//; s/&amp;/\&/g')
back=$(n -c "$JAR" -b "$JAR" -o /dev/null -w '%{redirect_url}' -d username=alice --data-urlencode password="$(cat secrets/test_user_password)" "$form")
check "Keycloak sends the browser back to the callback on nginx" '[[ $back == https://$H_APP1/oauth2/callback\?* ]]'
n -c "$JAR" -b "$JAR" -o /dev/null "$back"
check "session cookie __Host-app1 set through nginx" 'grep -q "__Host-app1" "$JAR"'
who=$(n -b "$JAR" "https://$H_APP1/api/whoami")
check "backend verified the forwarded JWT: aud app1-api, azp app1 ($(jq -c '{aud, azp}' <<<"$who" 2>/dev/null))" \
  '[[ $(jq -r .aud <<<"$who") == app1-api && $(jq -r .azp <<<"$who") == app1 ]]'

echo "V2, T4: client headers on the session path"
for h in 'Authorization: Basic Zm9yZ2Vk' 'X-Forwarded-User: mallory' 'X-Auth-Request-Access-Token: forged'; do
  r=$(n -b "$JAR" -H "$h" "https://$H_APP1/api/whoami")
  check "cookie + '$h': backend sees alice's verified JWT" '[[ $(jq -r .aud <<<"$r") == app1-api && $(jq -r .azp <<<"$r") == app1 ]]'
done
# nginx (1.23 on) treats Authorization as a unique header: Caddy keeps one value, nginx refuses.
for pair in 'Basic Zm9yZ2Vk|Basic second' 'Bearer forged|Basic second' 'Basic second|Bearer forged'; do
  code=$(n -b "$JAR" -o /dev/null -w '%{http_code}' -H "Authorization: ${pair%|*}" -H "Authorization: ${pair#*|}" "https://$H_APP1/api/whoami")
  check "cookie + two Authorization headers ($pair): refused by nginx ($code)" '[[ $code == 400 ]]'
done
r=$(n -b "$JAR" -H 'Authorization: Basic Zm9yZ2Vk' "https://$H_APP1/debug/headers")
check "one Authorization reaches the backend, the Keycloak one ($(jq -c .authorization <<<"$r"))" '[[ $(jq -r .authorization.scheme <<<"$r") == Bearer && $(jq -r .aud <<<"$r") == app1-api ]]'
code=$(n -b "$JAR" -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer forged' "https://$H_APP1/api/whoami")
check "cookie + a fake bearer: the bearer path, refused by the backend ($code)" '[[ $code == 401 ]]'

if [[ -n ${NGINX_REFRESH:-} ]]; then
  echo "Session refresh through nginx (NGINX_REFRESH=1: waits 330 s, past the 5-minute access token)"
  exp1=$(jq -r .exp <<<"$who"); sleep 330
  r=$(n -b "$JAR" -c "$JAR" "https://$H_APP1/api/whoami")
  check "after 330 s the backend still gets a valid JWT, a newer one (exp $exp1 -> $(jq -r .exp <<<"$r" 2>/dev/null))" \
    '[[ $(jq -r .aud <<<"$r") == app1-api && $(jq -r .exp <<<"$r") -gt $exp1 ]]'
fi

echo "Sign-out"
n -b "$JAR" -c "$JAR" -o /dev/null "https://$H_APP1/oauth2/sign_out"
code=$(n -b "$JAR" -o /dev/null -w '%{http_code}' "https://$H_APP1/api/whoami")
check "after /oauth2/sign_out the cookie no longer works ($code)" '[[ $code == 302 ]]'

echo "T19: the Arcanum callback host"
code=$(n -o /dev/null -w '%{http_code}' "https://$H_ARCANUM/v1/oauth/callback?state=x&code=y")
check "GET /v1/oauth/callback reaches Arcanum ($code, not 404 or 502)" '[[ $code != 404 && $code != 502 && $code != 000 ]]'
for req in "POST /v1/oauth/callback" "GET /healthz" "GET /readyz" "POST /v1/tokens" "GET /v1/events" "GET /metrics"; do
  code=$(n -o /dev/null -w '%{http_code}' -X "${req% *}" "https://$H_ARCANUM${req#* }")
  check "$req: 404 ($code)" '[[ $code == 404 ]]'
done

if [[ -n ${NGINX_OPS:-} ]]; then
  echo "E4, E1 with nginx as the edge: customer-acme"
  CADDY_I=../ops/instances/prototype-customer-acme.env; NGINX_I=../ops/instances/prototype-customer-acme-nginx.env
  conns() { docker compose exec -T postgres psql -U postgres -d arcanum_acme -tAc "SELECT count(*) FROM connections" 2>/dev/null | tr -d '[:space:]'; }
  decom() { run ../ops/decommission.sh "$1" --actor t-nginx --reason "t-nginx.sh" --confirm "customer-acme/$(conns)"; }
  check "decommission (Caddy)" 'decom $CADDY_I'
  check "onboard with nginx as the edge" 'run ../ops/onboard.sh $NGINX_I'
  check "the nginx route file exists" '[[ -f nginx/arcanum.d/customer-acme.conf && ! -e caddy/arcanum.d/customer-acme.caddy ]]'
  code=$(n -o /dev/null -w '%{http_code}' "https://$H_ARCANUM_ACME/v1/oauth/callback")
  check "callback of customer-acme through nginx: 400 from Arcanum ($code)" '[[ $code == 400 ]]'
  code=$(c -o /dev/null -w '%{http_code}' "https://$H_ARCANUM_ACME/v1/oauth/callback")
  check "and not through Caddy ($code)" '[[ $code != 400 ]]'
  code=$(n -o /dev/null -w '%{http_code}' "https://$H_ARCANUM_ACME/readyz")
  check "/readyz through nginx: 404 ($code)" '[[ $code == 404 ]]'
  check "onboarding again is refused" '! run ../ops/onboard.sh $NGINX_I'
  check "decommission (nginx)" 'decom $NGINX_I'
  code=$(n -o /dev/null -w '%{http_code}' "https://$H_ARCANUM_ACME/v1/oauth/callback")
  check "route removed from nginx: the default server answers ($code)" '[[ ! -e nginx/arcanum.d/customer-acme.conf && $code == 404 ]]'
  check "back on Caddy: onboard" 'run ../ops/onboard.sh $CADDY_I'
  code=$(c -o /dev/null -w '%{http_code}' "https://$H_ARCANUM_ACME/v1/oauth/callback")
  check "callback of customer-acme through Caddy again ($code)" '[[ $code == 400 ]]'
fi

echo
if (( fail )); then echo "nginx edge checks: FAILED"; exit 1; fi
echo "nginx edge checks: all passed"
