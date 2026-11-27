#!/usr/bin/env bash
# Long session test, about 10 minutes (WP 0.3 and V6).
#  1. oauth2-proxy refreshes the Keycloak token before the 5-minute lifetime
#     ends (cookie_refresh 4m): the backend keeps receiving a valid JWT.
#  2. V6 fallback: oauth2-proxy has no back-channel logout receiver. When the
#     Keycloak session is ended (admin logout, as at offboarding), how long
#     does the browser session keep working?
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl to Caddy), KC, MOCK
export NODE_PATH=${NODE_PATH:-$(npm root -g)}
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT; JAR=$TMP/jar
who(){ c -b "$JAR" -c "$JAR" -w '\n%{http_code}' https://${H_APP1}/api/whoami; }
fail=0

out=$(node scripts/lib/browser.js login bob secrets/test_user_password "$JAR")
BOB=$(jq -r .who.sub <<<"$out"); iat0=$(jq -r .who.iat <<<"$out"); exp0=$(jq -r .who.exp <<<"$out")
echo "signed in as bob: token iat $iat0, exp $exp0 ($((exp0-iat0)) s lifetime)"

echo "1. Refresh: calling every 30 s for 6 minutes"
start=$(date +%s); refreshed=""
while (( $(date +%s) - start < 360 )); do
  r=$(who); code=${r##*$'\n'}; body=${r%$'\n'*}
  iat=$(jq -r '.iat // empty' <<<"$body" 2>/dev/null)
  [[ $code != 200 ]] && { echo "  FAIL at $(( $(date +%s)-start )) s: HTTP $code"; fail=1; break; }
  [[ -z $refreshed && -n $iat && $iat != "$iat0" ]] && refreshed=$(( $(date +%s)-start )) && echo "  token refreshed after $refreshed s (iat $iat)"
  sleep 30
done
[[ -n $refreshed && $fail == 0 ]] && echo "  ok: 200 throughout, past the first token's expiry" || { echo "  FAIL: no refresh seen"; fail=1; }

echo "2. Keycloak session ended by an administrator"
ADMIN=$(c -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode password="$(cat secrets/keycloak_admin_password)" \
          $KCA/realms/master/protocol/openid-connect/token | jq -r .access_token)
c -X POST -H "Authorization: Bearer $ADMIN" "$KCA/admin/realms/shared-instance/users/$BOB/logout"
start=$(date +%s); ended=""
while (( $(date +%s) - start < 420 )); do
  r=$(who); code=${r##*$'\n'}
  if [[ $code != 200 ]]; then ended=$(( $(date +%s)-start )); echo "  browser session refused after $ended s (HTTP $code)"; break; fi
  sleep 15
done
[[ -n $ended ]] && echo "  ok: the session ends within $ended s, without back-channel logout" || { echo "  FAIL: still working after 7 minutes"; fail=1; }
exit $fail
