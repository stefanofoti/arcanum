#!/usr/bin/env bash
# WP 0.3 acceptance: V1 (the JWT forwarded by oauth2-proxy has the backend's
# audience), V2 (Caddy forward_auth header handling) and T4 (duplicate
# headers; cross-site write with the session cookie).
# Needs Node with Playwright on the host (NODE_PATH is set to the global modules).
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl to Caddy), KC, MOCK

fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

export NODE_PATH=${NODE_PATH:-$(npm root -g)}
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT; JAR=$TMP/jar
browser() { node scripts/lib/browser.js "$@"; }

echo "V1: browser sign-in through Caddy, oauth2-proxy and Keycloak"
out=$(browser login alice secrets/test_user_password "$JAR")
who=$(jq -c .who <<<"$out"); ck=$(jq -c '.cookies[0]' <<<"$out")
check "backend verified the forwarded JWT: aud app1-api, iss shared-instance, azp app1 ($who)" \
  '[[ $(jq -r .aud <<<"$who") == app1-api && $(jq -r .iss <<<"$who") == */realms/shared-instance && $(jq -r .azp <<<"$who") == app1 ]]'
check "session cookie __Host-app1: Secure, HttpOnly, SameSite=Lax, host-only, path / ($ck)" \
  '[[ $(jq -r .name <<<"$ck") == __Host-app1 && $(jq -r .secure <<<"$ck") == true && $(jq -r .httpOnly <<<"$ck") == true && $(jq -r .sameSite <<<"$ck") == Lax && $(jq -r .domain <<<"$ck") == ${H_APP1} && $(jq -r .path <<<"$ck") == / ]]'
check "the cookie alone reaches the backend with curl" '[[ $(c -b "$JAR" https://${H_APP1}/api/whoami | jq -r .aud) == app1-api ]]'

echo "V2: Caddy forward_auth copy_headers (probe route, Caddy answers forward_auth itself)"
r=$(c -H 'Authorization: Bearer forged' -H 'X-Auth-Request-User: mallory' https://${H_V2PROBE}/without)
check "auth answer without the header: the client's header is removed ($r)" '[[ $r == "{\"authorization\":\"\",\"user\":\"\"}" ]]'
r=$(c -H 'Authorization: Bearer forged' -H 'X-Auth-Request-User: mallory' https://${H_V2PROBE}/with)
check "auth answer with the header: the client's value is replaced ($r)" '[[ $(jq -r .authorization <<<"$r") == "Bearer from-auth-service" && $(jq -r .user <<<"$r") == from-auth-service ]]'
r=$(c -H 'Authorization: Basic a' -H 'Authorization: Basic b' -H 'authorization: Bearer c' https://${H_V2PROBE}/with)
check "duplicate and lowercase client headers: one value, the auth service's ($r)" '[[ $(jq -r .authorization <<<"$r") == "Bearer from-auth-service" ]]'

echo "T4: duplicate headers on the real session path"
for h in 'Authorization: Basic Zm9yZ2Vk' 'authorization: bearer forged' 'X-Forwarded-User: mallory'; do
  r=$(c -b "$JAR" -H "$h" -H 'Authorization: Basic second' https://${H_APP1}/api/whoami)
  check "cookie + '$h': backend sees alice's verified JWT" '[[ $(jq -r .aud <<<"$r") == app1-api && $(jq -r .azp <<<"$r") == app1 ]]'
done

echo "T4: cross-site write with the session cookie"
before=$(c -b "$JAR" https://${H_APP1}/api/writes | jq .writes)
r=$(browser cross-site-write "$JAR")
after=$(c -b "$JAR" https://${H_APP1}/api/writes | jq .writes)
check "form POST from http://evil.localhost: no write reached the backend ($before -> $after; $(jq -c .responses <<<"$r"))" '[[ -n $before && $before == "$after" && $(jq -r ".responses[0]" <<<"$r") == "POST /api/write 302" ]]'
r=$(browser same-site-write "$JAR")
after2=$(c -b "$JAR" https://${H_APP1}/api/writes | jq .writes)
check "positive control, same-site fetch POST: $(jq .status <<<"$r"), writes $after -> $after2" '[[ $(jq .status <<<"$r") == 201 && $after2 -gt $after ]]'

echo "Sign-out"
kc() { c "$@"; }
ADMIN=$(kc -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode password="$(cat secrets/keycloak_admin_password)" \
          $KCA/realms/master/protocol/openid-connect/token | jq -r .access_token)
ALICE=$(jq -r .who.sub <<<"$out")
sessions() { kc -H "Authorization: Bearer $ADMIN" "$KCA/admin/realms/shared-instance/users/$ALICE/sessions" | jq length; }
n_before=$(sessions)
c -b "$JAR" -c "$JAR" -o /dev/null https://${H_APP1}/oauth2/sign_out
n_after=$(sessions)
check "sign-out ends this Keycloak session too (backendLogoutURL): alice's sessions $n_before -> $n_after" '[[ $n_before -ge 1 && $n_after == $((n_before-1)) ]]'
code=$(c -b "$JAR" -o /dev/null -w '%{http_code}' https://${H_APP1}/api/whoami)
check "after /oauth2/sign_out the cookie no longer works ($code)" '[[ $code == 302 ]]'

echo
if (( fail )); then echo "WP 0.3 browser checks: FAILED"; exit 1; else echo "WP 0.3 browser checks: all passed"; fi
