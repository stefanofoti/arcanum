#!/usr/bin/env bash
# T5 (design section 9.8): a user disabled in Keycloak; within 5 minutes 30 s
# every call fails, including the token requests of delegated jobs (T15).
# About 6 minutes, on the stack on the provider mock.
#
# A temporary user, erin, of realm shared-instance gets a browser session on
# app1 (oauth2-proxy), a bearer JWT and a Drive connection (mock) delegated to
# the job app1-ingest. The bearer JWT is issued last, right before erin is
# disabled through the admin API: the worst case for a token already issued.
# From that instant the script measures, every 2 s and for up to 7 minutes,
# when each of these is refused:
#   cookie   the browser session through Caddy forward_auth
#   login    a new Keycloak token (password grant)
#   refresh  a new Keycloak token from erin's refresh token
#   bearer   the JWT issued before the disable, at the backend
#   user     POST /v1/tokens for erin with her JWT: owner_suspended
#   job      POST /v1/tokens of the delegated job: owner_suspended
# It fails if any still works after 330 s. Then it enables erin again, checks
# that the job is served again, and removes the connection and the user.
# Arcanum's Keycloak sync runs at the interval of arcanum/template.yaml.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl to Caddy), KC, MOCK
source scripts/lib/arcanum.sh # api, API, tokens, Keycloak admin, mock consent
if [[ $PROTO_PROVIDER != mock ]]; then
  echo "t-disable.sh connects through the provider mock: it needs the stack on the mock (PROTO_PROVIDER=mock)." >&2
  exit 2
fi
export NODE_PATH=${NODE_PATH:-$(npm root -g)}
LIMIT=330
fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

R=shared-instance U=erin
RET=https://${H_APP1}/connections/result
TMP=$(mktemp -d); JAR=$TMP/jar
SUB="" CONN=""
cleanup() {
  ADMIN=$(admin_token)
  [[ -n $SUB ]] && set_enabled "$SUB" true
  [[ -n $CONN ]] && api -o /dev/null -X DELETE -H "Authorization: Bearer $(svc_token $R app1-backend)" "$API/connections/$CONN"
  [[ -n $SUB ]] && kc_admin DELETE "/users/$SUB"
  rm -rf "$TMP"
}
trap cleanup EXIT

kc_grant() { # form fields...: the error, or "ok"
  c "$@" -d client_id=proto-tester "$KC/realms/$R/protocol/openid-connect/token" | jq -r '.error // "ok"'; }
probe() { # name: prints "ok" while the call still succeeds, else what refused it
  case $1 in
    cookie)  c -o /dev/null -b "$JAR" -c "$JAR" -w '%{http_code}' https://${H_APP1}/api/whoami | sed 's/^200$/ok/' ;;
    login)   kc_grant -d grant_type=password -d username=$U --data-urlencode password="$(cat secrets/test_user_password)" ;;
    refresh) kc_grant -d grant_type=refresh_token --data-urlencode refresh_token="$RT" ;;
    bearer)  c -o /dev/null -H "Authorization: Bearer $JWT" -w '%{http_code}' https://${H_APP1}/api/whoami | sed 's/^200$/ok/' ;;
    user)    api -H "Authorization: Bearer $(svc_token $R app1-backend)" -H "X-User-Token: $JWT" -H 'content-type: application/json' \
               -d '{"integration":"drive-file","owner":{"type":"user"}}' $API/tokens | jq -r '.code // "ok"' ;;
    job)     job_code "$SUB" ;;
  esac; }
# The refusal each call must end with.
declare -A WANT=([cookie]=302 [login]=invalid_grant [refresh]=invalid_grant [bearer]=401 [user]=owner_suspended [job]=owner_suspended)
NAMES=(cookie login refresh bearer user job)

echo "Set-up: $U with a browser session, a bearer JWT and a connection delegated to app1-ingest"
ADMIN=$(admin_token)
old=$(user_id $U); [[ -n $old ]] && kc_admin DELETE "/users/$old"   # left by an interrupted run
add_user $U >/dev/null
SUB=$(user_id $U)
SVC=$(svc_token $R app1-backend)
CONN=$(connect_user $U '[{"caller":"app1-ingest","integrations":["drive-file"]}]')
check "connection $CONN of $U, delegated to app1-ingest" '[[ $CONN == conn_* ]]'
node scripts/lib/browser.js login $U secrets/test_user_password "$JAR" >/dev/null
tok=$(c -d grant_type=password -d client_id=proto-tester -d username=$U --data-urlencode password="$(cat secrets/test_user_password)" \
        "$KC/realms/$R/protocol/openid-connect/token")
RT=$(jq -r .refresh_token <<<"$tok")
tok=$(c -d grant_type=refresh_token -d client_id=proto-tester --data-urlencode refresh_token="$RT" "$KC/realms/$R/protocol/openid-connect/token")
JWT=$(jq -r .access_token <<<"$tok"); RT=$(jq -r .refresh_token <<<"$tok")
exp=$(jq -R 'split(".")[1] | @base64d | fromjson | .exp' <<<"$JWT")
for n in "${NAMES[@]}"; do got=$(probe $n); check "before: $n works" '[[ $got == ok ]]'; done
(( fail )) && { echo "set-up failed"; exit 1; }

sync=$(sed -n 's/^ *disabled_interval: *//p' arcanum/template.yaml)
ADMIN=$(admin_token)
set_enabled "$SUB" false
t0=$(date +%s)
echo "$U disabled at $(date -u -d @$t0 +%FT%TZ); bearer JWT expires $((exp-t0)) s later; Arcanum's disabled-users check every $sync"
declare -A AT=() GOT=() OK=(); refused=0
while (( refused < ${#NAMES[@]} && $(date +%s) - t0 < 420 )); do
  for n in "${NAMES[@]}"; do
    [[ -n ${AT[$n]:-} ]] && continue
    got=$(probe $n)
    [[ $got == ok ]] && OK[$n]=$(( $(date +%s) - t0 ))
    [[ $got != ok ]] && { AT[$n]=$(( $(date +%s) - t0 )); GOT[$n]=$got; refused=$((refused+1)); echo "  $n refused after ${AT[$n]} s ($got)"; }
  done
  sleep 2
done
echo "Results (limit $LIMIT s)"
for n in "${NAMES[@]}"; do
  if [[ -z ${AT[$n]:-} ]]; then bad "$n: still works after 420 s"; continue; fi
  # Refused between the last success and the first refusal (2 s polling). Times are whole
  # seconds taken after each probe: a success recorded at exactly the limit is inside it
  # (the bearer's last success was at 330 s on a CI runner, JWT issued in the second of the disable).
  check "$n: last success at ${OK[$n]:-none} s, refused at ${AT[$n]} s with ${GOT[$n]}" '[[ ${OK[$n]:-0} -le $LIMIT && ${GOT[$n]} == "${WANT[$n]}" ]]'
done
for n in "${NAMES[@]}"; do got=$(probe $n); check "still refused at the end: $n ($got)" '[[ $got != ok ]]'; done

echo "Restore"
ADMIN=$(admin_token)
set_enabled "$SUB" true
start=$SECONDS
got=$(wait_for 30 "job_code $SUB" ok)
check "$U enabled again: the job gets a token after $((SECONDS-start)) s" '[[ $got == ok ]]'
check "$U can sign in again" '[[ $(probe login) == ok ]]'
# cleanup (trap) removes the connection and the user.

echo
if (( fail )); then echo "T5: FAILED"; exit 1; else echo "T5: passed"; fi
