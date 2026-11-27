#!/usr/bin/env bash
# Long browser sessions with offline_access (OFFLINE_ACCESS=true in ../ops/proxy,
# "offlineSessions": true in the realm values), about 15 minutes.
#  1. The session outlives the realm's SSO session: oauth2-proxy refreshes with
#     the offline token after the SSO session has ended.
#  2. What sign-out leaves in Keycloak.
#  3. An administrator logout (POST /users/{id}/logout, as ops/offboard.sh does)
#     ends the browser session, although Keycloak still lists the offline session.
#  4. Disabling the user ends the browser session.
#
# It changes, and restores at the end: the SSO and offline timeouts of realm
# shared-instance (SSO idle 60 s, maximum 120 s), the optional scope
# offline_access of client app1, bob's default role and offline tokens of app1, and oauth2-proxy-app1 (rendered with
# OFFLINE_ACCESS=true and COOKIE_REFRESH=1m, then as scripts/init.sh renders it).
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh     # host names, c (curl to Caddy), KC, KCA
source scripts/lib/arcanum.sh   # admin_token, kc_admin
export NODE_PATH=${NODE_PATH:-$(npm root -g)}
R=shared-instance
TMP=$(mktemp -d); JAR=$TMP/jar
fails=0
row() { printf '  %-66s %s\n' "$1" "$2"; }
check() { # label expected actual
  if [[ $3 == "$2"* ]]; then row "$1" "ok: $3"; else row "$1" "FAIL: expected $2, got $3"; fails=$((fails+1)); fi; }
adm() { ADMIN=$(admin_token); kc_admin "$@"; }
who() { c -b "$JAR" -c "$JAR" -o "$TMP/who" -w '%{http_code}' "https://$H_APP1/api/whoami"; }
iat() { jq -r '.iat // empty' "$TMP/who" 2>/dev/null; }

render_proxy() { # extra env lines
  { printf 'INSTANCE=%s\nAPP=app1\nAPP_HOST=%s\nISSUER=%s/realms/%s\nBACKEND=backend-app1:8080\nTLS_IMPORT=tls_dev\n' \
      "$R" "$H_APP1" "$KC" "$R"; printf '%s\n' "$@"; } > "$TMP/app1.env"
  ../ops/proxy/render.sh "$TMP/app1.env" . >/dev/null
  docker compose up -d --force-recreate --wait oauth2-proxy-app1 >/dev/null 2>&1; }

APP1=$(adm GET "/clients?clientId=app1" | jq -r '.[0].id')
OFF=$(adm GET /client-scopes | jq -r '.[] | select(.name=="offline_access") | .id')
HAD_SCOPE=$(adm GET "/clients/$APP1/optional-client-scopes" | jq -r --arg s "$OFF" 'map(.id) | index($s) != null')
REALM_ORIG=$(adm GET "" | jq -c '{ssoSessionIdleTimeout, ssoSessionMaxLifespan, offlineSessionIdleTimeout,
  offlineSessionMaxLifespanEnabled, offlineSessionMaxLifespan}')
BOB=$(adm GET "/users?username=bob&exact=true" | jq -r '.[0].id')
# Users made by an identity provider hold default-roles-<realm>, which grants the role offline_access; the
# prototype's imported users hold no role. bob gets it for the test.
DEF=$(adm GET "/roles/default-roles-$R")
HAD_DEF=$(adm GET "/users/$BOB/role-mappings/realm" | jq -r --arg r "default-roles-$R" 'map(.name) | index($r) != null')
cleanup() {
  adm PUT "" -d "$REALM_ORIG"
  [[ $HAD_SCOPE == true ]] || adm DELETE "/clients/$APP1/optional-client-scopes/$OFF"
  adm PUT "/users/$BOB" -d '{"enabled":true}'
  adm DELETE "/users/$BOB/consents/app1"   # revokes bob's offline tokens of app1
  [[ $HAD_DEF == true ]] || adm DELETE "/users/$BOB/role-mappings/realm" -d "[$DEF]"
  render_proxy
  rm -rf "$TMP"
  echo "restored: realm timeouts, client app1, user bob, oauth2-proxy-app1"
}
trap cleanup EXIT

adm PUT "" -d '{"ssoSessionIdleTimeout":60,"ssoSessionMaxLifespan":120,"offlineSessionIdleTimeout":2592000,
  "offlineSessionMaxLifespanEnabled":true,"offlineSessionMaxLifespan":7776000}'
adm PUT "/clients/$APP1/optional-client-scopes/$OFF"
[[ $HAD_DEF == true ]] || adm POST "/users/$BOB/role-mappings/realm" -d "[$DEF]"
render_proxy OFFLINE_ACCESS=true COOKIE_REFRESH=1m
grep -q 'scope: "openid email profile offline_access"' oauth2-proxy/app1.yaml || { echo "oauth2-proxy-app1 not rendered with offline_access"; exit 1; }
offline_count() { adm GET "/users/$BOB/offline-sessions/$APP1" | jq length; }
online_count() { adm GET "/users/$BOB/sessions" | jq length; }
login() { node scripts/lib/browser.js login bob secrets/test_user_password "$JAR" >/dev/null || { echo "sign-in failed"; exit 1; }; }
# Calls every 15 s until a refusal or the limit: prints "refused after N s (HTTP x)" or "200 for N s".
until_refused() { # seconds
  local start=$(date +%s) code
  while (( $(date +%s) - start < $1 )); do
    code=$(who); [[ $code == 200 ]] || { echo "refused after $(( $(date +%s) - start )) s (HTTP $code)"; return; }
    sleep 15
  done; echo "200 for $1 s"; }

echo "1. The session outlives the SSO session (idle 60 s, maximum 120 s)"
login; check "signed in" 200 "$(who)"; iat0=$(iat)
check "offline session of bob for app1" 1 "$(offline_count)"
sleep 150
check "no SSO session left after 150 s" 0 "$(online_count)"
code=$(who); i=$(iat)
check "browser request after the SSO session ended" 200 "$code"
[[ -n $i && $i != "$iat0" ]] && check "token refreshed with the offline token" refreshed "refreshed (iat $iat0 -> $i)" \
  || check "token refreshed with the offline token" refreshed "not refreshed (iat $i)"

echo "2. Sign-out"
c -b "$JAR" -c "$JAR" -o /dev/null "https://$H_APP1/oauth2/sign_out"
code=$(who); [[ $code != 200 ]] && check "browser request after sign-out" refused "refused (HTTP $code)" || check "browser request after sign-out" refused "200"
row "offline sessions of bob for app1 left in Keycloak" "$(offline_count) (finding, not a check)"

echo "3. Administrator logout, as ops/offboard.sh"
adm DELETE "/users/$BOB/consents/app1"   # what sign-out left, so that the count below starts clean
login; check "signed in again" 200 "$(who)"
adm POST "/users/$BOB/logout"
row "offline sessions of bob for app1 listed after the logout" "$(offline_count) (finding, not a check)"
check "browser session after the administrator logout" refused "$(until_refused 420)"

echo "4. User disabled"
login; check "signed in again" 200 "$(who)"
adm PUT "/users/$BOB" -d '{"enabled":false}'
check "browser session after disabling" refused "$(until_refused 420)"

(( fails == 0 )) && echo "t-offline passed" || echo "t-offline: $fails failed"
exit $(( fails > 0 ))
