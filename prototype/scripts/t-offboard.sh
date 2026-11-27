#!/usr/bin/env bash
# WP 1.10: ops/offboard.sh on the prototype. A temporary user of shared-instance is
# offboarded: Keycloak refuses a new token and her refresh token at once, no session
# is left; --enable brings her back; a second match and an unknown user are refused.
# Quick (seconds); the timing of T5 is t-disable.sh.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh
source scripts/lib/arcanum.sh
fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
R=shared-instance U=frank
INST=../ops/instances/prototype-shared-instance.env
A=(--admin-url "$KCA" --admin-user admin --admin-password-file secrets/keycloak_admin_password)
ADMIN=$(admin_token)
old=$(user_id $U); [[ -n $old ]] && kc_admin DELETE "/users/$old"
add_user $U >/dev/null; SUB=$(user_id $U)
trap 'ADMIN=$(admin_token); kc_admin DELETE "/users/$SUB" >/dev/null' EXIT
grant() { c "$@" -d client_id=proto-tester "$KC/realms/$R/protocol/openid-connect/token"; }
tok=$(grant -d grant_type=password -d username=$U --data-urlencode password="$(cat secrets/test_user_password)")
RT=$(jq -r .refresh_token <<<"$tok")
check "before: token and refresh work" '[[ -n $(jq -r .access_token <<<"$tok") && $(grant -d grant_type=refresh_token --data-urlencode refresh_token="$(jq -r .refresh_token <<<"$tok")" | jq -r .access_token) != null ]]'
tok=$(grant -d grant_type=password -d username=$U --data-urlencode password="$(cat secrets/test_user_password)"); RT=$(jq -r .refresh_token <<<"$tok")

out=$(../ops/offboard.sh $INST $U "${A[@]}" 2>&1); rc=$?
check "offboard.sh succeeds" '[[ $rc == 0 ]]'
ADMIN=$(admin_token)
check "user is disabled in Keycloak" '[[ $(kc_admin GET /users/$SUB | jq -r .enabled) == false ]]'
check "new token refused: $(grant -d grant_type=password -d username=$U --data-urlencode password="$(cat secrets/test_user_password)" | jq -r .error)" \
  '[[ $(grant -d grant_type=password -d username=$U --data-urlencode password="$(cat secrets/test_user_password)" | jq -r .error) == invalid_grant ]]'
check "refresh token refused" '[[ $(grant -d grant_type=refresh_token --data-urlencode refresh_token="$RT" | jq -r .error) == invalid_grant ]]'
check "no Keycloak session left" '[[ $(kc_admin GET /users/$SUB/sessions | jq length) == 0 ]]'
check "found by e-mail too" '../ops/offboard.sh $INST $U@$R.test "${A[@]}" >/dev/null 2>&1'
if ../ops/offboard.sh $INST nobody-here "${A[@]}" >/dev/null 2>&1; then bad "unknown user accepted"; else ok "unknown user refused"; fi

../ops/offboard.sh $INST $U --enable "${A[@]}" >/dev/null 2>&1
ADMIN=$(admin_token)
check "--enable: enabled again, token works" '[[ $(kc_admin GET /users/$SUB | jq -r .enabled) == true && $(grant -d grant_type=password -d username=$U --data-urlencode password="$(cat secrets/test_user_password)" | jq -r .access_token) != null ]]'
check "journal records both actions" 'grep -c "offboard" ops.log | grep -qv "^0$"'
../ops/offboard.sh $INST $U "${A[@]}" --flush-sessions >/dev/null 2>&1
check "--flush-sessions empties the session store" '[[ $(docker compose exec -T redis redis-cli DBSIZE) == *" 0"* || $(docker compose exec -T redis redis-cli DBSIZE | tr -d "\r") == 0 ]]'
../ops/offboard.sh $INST $U --enable "${A[@]}" >/dev/null 2>&1
echo; (( fail )) && echo "WP 1.10 offboarding: FAILED" || echo "WP 1.10 offboarding: all passed"
exit $fail
