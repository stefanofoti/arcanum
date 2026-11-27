#!/usr/bin/env bash
# WP 0.5 and 0.6 end to end on the running stack, with one Arcanum per
# instance (design 1.3): real Keycloak tokens, the provider mock in place of
# Google, and the browser hops through Caddy played by curl. The caller API
# is not published, so calls to it go from the toolbox container on the
# Compose network, as a backend of the instance would make them (R24).
#
#   alice (realm shared-instance) asks for a token -> 409 with authorize_url
#   -> consent at the mock -> Arcanum callback -> completion -> complete
#   -> token; the same on the Arcanum of customer-acme; then the instance
#   checks of T13 and the caller checks of R8; then the Keycloak user state.
# It empties the tables of both Arcanum databases first: prototype data only.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl to Caddy), KC, MOCK
source scripts/lib/arcanum.sh # api, API, ACME_API, tokens, Keycloak admin, mock consent
if [[ $PROTO_PROVIDER != mock ]]; then
  echo "e2e-arcanum.sh drives the provider mock without a browser: it needs the stack on the mock (PROTO_PROVIDER=mock)." >&2
  exit 2
fi

fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# Start from empty Arcanum databases so the script can be repeated.
for db in arcanum arcanum_acme; do
  docker compose exec -T postgres psql -q -U postgres -d $db -c \
    'TRUNCATE connections, delegations, oauth_states, events, audit_log, keycloak_sync' >/dev/null
done
# Remove the temporary users of an earlier run.
R=shared-instance
ADMIN=$(admin_token)
for u in carol dave; do
  id=$(user_id $u); [[ -n $id ]] && kc_admin DELETE "/users/$id"
done

RET=https://${H_APP1}/connections/result
SVC=$(svc_token $R app1-backend)
ALICE=$(user_token $R alice)
BOB=$(user_token $R bob)
check "tokens from Keycloak" '[[ ${#SVC} -gt 100 && ${#ALICE} -gt 100 && ${#BOB} -gt 100 ]]'

echo "Connect alice's Drive (mock) through the 409 path"
body='{"integration":"drive-file","owner":{"type":"user"},"return_url":"'$RET'"}'
r=$(api -H "Authorization: Bearer $SVC" -H "X-User-Token: $ALICE" -H 'content-type: application/json' -d "$body" $API/tokens)
check "POST /tokens without connection: 409 connection_required with authorize_url" \
  '[[ $(jq -r .code <<<"$r") == connection_required && $(jq -r .authorize_url <<<"$r") == $MOCK/* ]]'
authz=$(jq -r .authorize_url <<<"$r")
cb=$(c -o /dev/null -w '%{redirect_url}' "$authz&mock_account=alice@gmail.test&mock_auto=1")
check "mock consent redirects to the Arcanum callback" '[[ $cb == https://${H_ARCANUM}/v1/oauth/callback?* ]]'
back=$(c -o /dev/null -w '%{redirect_url}' "$cb")
check "callback redirects to the return URL with a completion code" '[[ $back == "$RET?completion=cmp_"* ]]'
completion=${back#*completion=}

r=$(api -H "Authorization: Bearer $SVC" -H "X-User-Token: $BOB" -H 'content-type: application/json' \
      -d '{"completion":"'$completion'"}' $API/connections/complete)
check "complete as bob: 403 owner_mismatch (T14)" '[[ $(jq -r .code <<<"$r") == owner_mismatch ]]'
r=$(api -H "Authorization: Bearer $SVC" -H "X-User-Token: $ALICE" -H 'content-type: application/json' \
      -d '{"completion":"'$completion'"}' $API/connections/complete)
check "complete as alice after bob's attempt: 422 invalid_completion (code discarded)" '[[ $(jq -r .code <<<"$r") == invalid_completion ]]'

# Again, this time without interference.
r=$(api -H "Authorization: Bearer $SVC" -H "X-User-Token: $ALICE" -H 'content-type: application/json' \
      -d '{"integration":"drive-file","return_url":"'$RET'","delegations":[{"caller":"app1-ingest","integrations":["drive-file"]}]}' $API/connections/authorize)
authz=$(jq -r .authorize_url <<<"$r")
completion=$(mock_consent "$authz" alice@gmail.test)
conn=$(api -H "Authorization: Bearer $SVC" -H "X-User-Token: $ALICE" -H 'content-type: application/json' \
      -d '{"completion":"'$completion'"}' $API/connections/complete)
CONN_ID=$(jq -r .id <<<"$conn")
check "complete as alice: 200 active connection $CONN_ID with drive.file and a delegation" \
  '[[ $(jq -r .status <<<"$conn") == active && $(jq -r ".granted_scopes|index(\"https://www.googleapis.com/auth/drive.file\")" <<<"$conn") != null && $(jq -r ".delegations[0].caller" <<<"$conn") == app1-ingest ]]'

r=$(api -H "Authorization: Bearer $SVC" -H "X-User-Token: $ALICE" -H 'content-type: application/json' -d "$body" $API/tokens)
check "POST /tokens: 200 with an access token" '[[ $(jq -r .access_token <<<"$r") == mock-at-* && $(jq -r .token_type <<<"$r") == Bearer ]]'
ALICE_SUB=$(jq -r .owner.id <<<"$conn")
JOB=$(svc_token $R app1-ingest)
r=$(api -H "Authorization: Bearer $JOB" -H 'content-type: application/json' \
      -d '{"integration":"drive-file","owner":{"type":"user","id":"'$ALICE_SUB'"}}' $API/tokens)
check "delegated job app1-ingest gets a token without a user" '[[ $(jq -r .access_token <<<"$r") == mock-at-* ]]'

echo "Connect alice's Drive on the Arcanum of customer-acme (second instance)"
A=customer-acme
RET_ACME=https://${H_APP1_ACME}/connections/result
SVC_ACME=$(svc_token $A app1-backend)
ALICE_ACME=$(user_token $A alice)
r=$(api -H "Authorization: Bearer $SVC_ACME" -H "X-User-Token: $ALICE_ACME" -H 'content-type: application/json' \
      -d '{"integration":"drive-file","return_url":"'$RET_ACME'"}' $ACME_API/connections/authorize)
authz=$(jq -r .authorize_url <<<"$r")
check "authorize on customer-acme: consent URL of its own client google-app1-acme" '[[ $authz == $MOCK/*client_id=google-app1-acme* ]]'
cb=$(c -o /dev/null -w '%{redirect_url}' "$authz&mock_account=alice-acme@gmail.test&mock_auto=1")
check "mock consent redirects to the callback of customer-acme" '[[ $cb == https://${H_ARCANUM_ACME}/v1/oauth/callback?* ]]'
code=$(c -o /dev/null -w '%{http_code}' "https://${H_ARCANUM}/v1/oauth/callback?${cb#*\?}")
check "the same callback sent to the Arcanum of shared-instance: refused ($code), state unknown there" '[[ $code == 400 ]]'
back=$(c -o /dev/null -w '%{redirect_url}' "$cb")
check "callback redirects to the return URL of customer-acme" '[[ $back == "$RET_ACME?completion=cmp_"* ]]'
conn=$(api -H "Authorization: Bearer $SVC_ACME" -H "X-User-Token: $ALICE_ACME" -H 'content-type: application/json' \
      -d '{"completion":"'${back#*completion=}'"}' $ACME_API/connections/complete)
ACME_CONN_ID=$(jq -r .id <<<"$conn")
check "complete on customer-acme: active connection $ACME_CONN_ID" '[[ $(jq -r .status <<<"$conn") == active ]]'
r=$(api -H "Authorization: Bearer $SVC_ACME" -H "X-User-Token: $ALICE_ACME" -H 'content-type: application/json' \
      -d '{"integration":"drive-file","owner":{"type":"user"}}' $ACME_API/tokens)
check "POST /tokens on customer-acme: 200 with an access token" '[[ $(jq -r .access_token <<<"$r") == mock-at-* ]]'

echo "Instance boundaries (T13, R25) and caller boundaries (R8)"
r=$(api -H "Authorization: Bearer $SVC_ACME" $API/connections/$CONN_ID)
check "service token of customer-acme on the Arcanum of shared-instance: 401 ($(jq -r .code <<<"$r"))" '[[ $(jq -r .code <<<"$r") == invalid_service_token ]]'
r=$(api -H "Authorization: Bearer $SVC_ACME" -H "X-User-Token: $ALICE_ACME" -H 'content-type: application/json' -d "$body" $API/tokens)
check "token request of customer-acme on shared-instance: 401 ($(jq -r .code <<<"$r"))" '[[ $(jq -r .code <<<"$r") == invalid_service_token ]]'
r=$(api -H "Authorization: Bearer $SVC" -H "X-User-Token: $ALICE_ACME" -H 'content-type: application/json' -d "$body" $API/tokens)
check "user JWT of customer-acme with a shared-instance service token: 401 ($(jq -r .code <<<"$r"))" '[[ $(jq -r .code <<<"$r") == invalid_user_token ]]'
r=$(api -H "Authorization: Bearer $SVC" $ACME_API/connections/$ACME_CONN_ID)
check "service token of shared-instance on the Arcanum of customer-acme: 401 ($(jq -r .code <<<"$r"))" '[[ $(jq -r .code <<<"$r") == invalid_service_token ]]'
r=$(api -H "Authorization: Bearer $SVC_ACME" $ACME_API/connections/$CONN_ID)
check "shared-instance connection id on the Arcanum of customer-acme: 404, not there" '[[ $(jq -r .code <<<"$r") == connection_not_found ]]'
code=$(c -o /dev/null -w '%{http_code}' https://${H_ARCANUM}/v1/tokens -X POST)
check "caller API not reachable through Caddy" '[[ $code == 404 ]]'
SVC2=$(svc_token $R app2-backend)
r=$(api -H "Authorization: Bearer $SVC2" $API/connections/$CONN_ID)
check "caller of application 2 reads application 1's connection: 404 (R8)" '[[ $(jq -r .code <<<"$r") == connection_not_found ]]'

echo "Keycloak user state (section 4.3a, V13, T15): real Keycloak, sync every 5 s, full check every 30 s"
ADMIN=$(admin_token)
CURSOR=""
events_of() { # connection id -> event types since the last call
  local r; r=$(api -H "Authorization: Bearer $SVC" "$API/events?limit=100${CURSOR:+&after=$CURSOR}")
  CURSOR=$(jq -r '.next_cursor // empty' <<<"$r"); jq -r --arg id "$1" '[.events[] | select(.connection.id==$id) | .type] | join(",")' <<<"$r"; }
events_of "$CONN_ID" >/dev/null

start=$SECONDS
set_enabled "$ALICE_SUB" false
got=$(wait_for 20 "job_code $ALICE_SUB" owner_suspended)
check "alice disabled in Keycloak: delegated job gets owner_suspended after $((SECONDS-start)) s" '[[ $got == owner_suspended ]]'
sleep 6
check "event connection.suspended readable with GET /events" '[[ $(events_of "$CONN_ID") == *connection.suspended* ]]'
start=$SECONDS
set_enabled "$ALICE_SUB" true
got=$(wait_for 20 "job_code $ALICE_SUB" ok)
check "alice re-enabled: token released again after $((SECONDS-start)) s" '[[ $got == ok ]]'
sleep 6
check "event connection.restored readable" '[[ $(events_of "$CONN_ID") == *connection.restored* ]]'

# Temporary users for deletion: carol (disable, then delete) and dave (delete only).
for u in carol dave; do add_user $u >/dev/null; done
CAROL_CONN=$(connect_user carol); DAVE_CONN=$(connect_user dave)
CAROL=$(user_id carol); DAVE=$(user_id dave)
check "carol and dave connected" '[[ $CAROL_CONN == conn_* && $DAVE_CONN == conn_* ]]'
conn_code() { api -H "Authorization: Bearer $SVC" "$API/connections/$1" | jq -r '.code // .status'; }

set_enabled "$CAROL" false
wait_for 20 "conn_code $CAROL_CONN" suspended >/dev/null
start=$SECONDS
kc_admin DELETE "/users/$CAROL"
got=$(wait_for 20 "conn_code $CAROL_CONN" connection_not_found)
check "carol disabled then deleted: connection revoked after $((SECONDS-start)) s" '[[ $got == connection_not_found ]]'

# The full check runs every 30 s: delete dave right after one completes, so
# the next one is about 30 s away and the 8-second window below cannot meet it.
last_full() { docker compose exec -T postgres psql -U postgres -d arcanum -tAc 'SELECT last_full_check FROM keycloak_sync'; }
before=$(last_full); end=$((SECONDS+40))
while (( SECONDS < end )) && [[ $(last_full) == "$before" ]]; do sleep 0.5; done
ADMIN=$(admin_token)   # the master-realm token lasts 60 s
start=$SECONDS
kc_admin DELETE "/users/$DAVE"
sleep 8
check "dave deleted without disable: still active after the one-minute check" '[[ $(conn_code $DAVE_CONN) == active ]]'
got=$(wait_for 45 "conn_code $DAVE_CONN" connection_not_found)
check "dave revoked by the full check after $((SECONDS-start)) s" '[[ $got == connection_not_found ]]'
sleep 6
evs=$(events_of "$CAROL_CONN"); CURSOR=""; evd=$(events_of "$DAVE_CONN")
check "events: carol created,suspended,revoked ($evs); dave ...revoked ($evd)" '[[ $evs == *connection.suspended*connection.revoked* && $evd == *connection.revoked ]]'
stats=$(docker compose exec -T provider-mock wget -qO- http://127.0.0.1:8090/mock/stats)
check "both grants revoked at the provider ($(jq -c . <<<"$stats"))" '[[ $(jq .revocations <<<"$stats") -ge 2 ]]'

echo "Databases"
for db in arcanum arcanum_acme; do
  leak=$(docker compose exec -T postgres psql -U postgres -d $db -tAc \
    "SELECT count(*) FROM connections c WHERE row_to_json(c)::text LIKE '%mock-%' OR position('mock-'::bytea in refresh_token) > 0 OR position('mock-'::bytea in coalesce(access_token, ''::bytea)) > 0")
  check "no clear token in the connections table of $db" '[[ $leak == 0 ]]'
done
n_shared=$(docker compose exec -T postgres psql -U postgres -d arcanum -tAc "SELECT count(*) FROM connections WHERE id = '$ACME_CONN_ID'")
n_acme=$(docker compose exec -T postgres psql -U postgres -d arcanum_acme -tAc "SELECT count(*) FROM connections WHERE id <> '$ACME_CONN_ID'")
check "each database holds only its instance's connections" '[[ $n_shared == 0 && $n_acme == 0 ]]'

echo
if (( fail )); then echo "WP 0.5 end to end: FAILED"; exit 1; else echo "WP 0.5 end to end: all passed"; fi
