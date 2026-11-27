#!/usr/bin/env bash
# T18 on the prototype, container level (design section 4.8, WP 2.10b): the
# admin socket is not reachable from the network or from another container;
# `arcanum admin` works inside the Arcanum container; revoke, pause and resume
# run against the live service of customer-acme on the provider mock; the
# audit log has the actor; no output holds the token the test released.
# (The same commands are tested in process by the acceptance test TestT18AdminCommands.)
# Needs the stack on the mock (PROTO_PROVIDER=mock) and the image of this tree.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh
[[ $PROTO_PROVIDER == mock ]] || { echo "t-admin.sh needs the stack on the mock (PROTO_PROVIDER=mock)" >&2; exit 2; }

fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
api()  { docker compose exec -T toolbox curl -sS "$@"; }
admin() { docker compose exec -T arcanum-acme arcanum admin "$@" 2>&1; }
psql_acme() { docker compose exec -T postgres psql -U postgres -d arcanum_acme -tAc "$1" 2>/dev/null; }
token() { c -d grant_type=client_credentials -d client_id=app1-backend --data-urlencode client_secret="$(cat secrets/kc_customer-acme_app1-backend)" \
            "$KC/realms/customer-acme/protocol/openid-connect/token" | jq -r .access_token; }
alice() { c -d grant_type=password -d client_id=proto-tester -d username=alice --data-urlencode password="$(cat secrets/test_user_password)" \
            "$KC/realms/customer-acme/protocol/openid-connect/token" | jq -r .access_token; }
ACME_API=http://arcanum-acme:8443/v1
RET=https://${H_APP1_ACME}/connections/result
release_token() { # prints "<status> <access token>"
  local out; out=$(api -w '\n%{http_code}' -H "Authorization: Bearer $(token)" -H "X-User-Token: $(alice)" -H 'content-type: application/json' \
      -d '{"integration":"drive-file","owner":{"type":"user"}}' $ACME_API/tokens)
  printf '%s %s' "$(tail -n 1 <<<"$out")" "$(head -n -1 <<<"$out" | jq -r '.access_token // empty')"
}
connect_alice() {
  local svc u r authz cb back
  svc=$(token); u=$(alice)
  r=$(api -H "Authorization: Bearer $svc" -H "X-User-Token: $u" -H 'content-type: application/json' \
        -d '{"integration":"drive-file","return_url":"'$RET'"}' $ACME_API/connections/authorize)
  authz=$(jq -r .authorize_url <<<"$r")
  cb=$(c -o /dev/null -w '%{redirect_url}' "$authz&mock_account=alice-acme@gmail.test&mock_auto=1")
  back=$(c -o /dev/null -w '%{redirect_url}' "$cb")
  api -H "Authorization: Bearer $svc" -H "X-User-Token: $u" -H 'content-type: application/json' \
      -d '{"completion":"'${back#*completion=}'"}' $ACME_API/connections/complete | jq -r '.id // empty'
}

echo "1. The socket is inside the container and nowhere else"
check "arcanum admin status answers in the container" 'admin status | grep -q "active master key v1"'
mode=$(docker compose exec -T arcanum-acme stat -c '%a %U %F' /run/arcanum/admin.sock 2>/dev/null)
check "the socket is a socket, mode 600, owned by the service user ($mode)" '[[ $mode == "600 arcanum socket" ]]'
ports=$(docker compose exec -T arcanum-acme netstat -ltn 2>/dev/null | awk 'NR>2 && $4 !~ /127\.0\.0\.11/ {n=split($4,a,":"); print a[n]}' | sort -n | tr '\n' ' ')
check "the container listens on 8080 8443 9090 only ($ports)" '[[ $ports == "8080 8443 9090 " ]]'
check "no admin command on any of those ports" '! api -s -o /dev/null -w "%{http_code}" http://arcanum-acme:8443/v1/release | grep -qE "^200$" && ! api -s -o /dev/null -w "%{http_code}" http://arcanum-acme:9090/v1/status | grep -qE "^200$"'
check "no path to the socket from the toolbox container" '! docker compose exec -T toolbox sh -c "ls /run/arcanum" >/dev/null 2>&1'
check "the socket is on no volume or bind mount" '[[ $(docker inspect -f "{{range .Mounts}}{{.Destination}} {{end}}" "$(docker compose ps -q arcanum-acme)") != *run/arcanum* ]]'

echo "2. Commands against the live service"
id=$(connect_alice)   # alice's own connection, whatever an earlier run left
check "alice has a connection ($id)" '[[ $id == conn_* ]]'
read -r code tok < <(release_token)
check "a token is released ($code)" '[[ $code == 200 && -n $tok ]]'
outputs=""
run() { local o; o=$(admin "$@"); outputs+="$o"$'\n'; printf '%s' "$o"; }

out=$(run release pause --caller app1-backend --actor t-admin --reason "T18 pause")
check "release pause --caller app1-backend" 'grep -q "paused for caller app1-backend" <<<"$out"'
read -r code _ < <(release_token)
check "POST /tokens answers 503 for that caller ($code)" '[[ $code == 503 ]]'
check "GET /connections still works for it" '[[ $(api -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $(token)" $ACME_API/connections) == 200 ]]'
out=$(run release status)
check "release status says who and why" 'grep -q "caller:app1-backend" <<<"$out" && grep -q "t-admin" <<<"$out"'
out=$(run release resume --caller app1-backend --actor t-admin --reason "T18 resume")
read -r code tok2 < <(release_token)
check "after resume tokens are released again ($code)" '[[ $code == 200 && -n $tok2 ]]'
check "refusing a command with no actor" '! admin release pause 2>&1 | grep -q "paused for"'

out=$(run keys status)
check "keys status shows the rows" 'grep -q "v1: 1 row" <<<"$out"'

before=$(psql_acme "SELECT count(*) FROM connections")   # other connections stay
out=$(run connections revoke "$id" --actor t-admin --reason "T18 revoke")
check "connections revoke" 'grep -q "revoked at the provider and deleted" <<<"$out"'
check "the connection is gone ($before -> $(psql_acme "SELECT count(*) FROM connections"))" '[[ $(psql_acme "SELECT count(*) FROM connections") == $((before - 1)) ]]'
check "audit: the actor and the reason of every change" '[[ $(psql_acme "SELECT count(*) FROM audit_log WHERE caller = '"'admin:t-admin'"' AND action LIKE '"'admin.%'"'") -ge 3 ]]'
check "audit: the revocation with reason admin" '[[ $(psql_acme "SELECT count(*) FROM audit_log WHERE action = '"'connection.revoke'"' AND caller = '"'admin:t-admin'"' AND reason = '"'admin'"' AND connection_id = '"'$id'"'") == 1 ]]'
check "event connection.revoked with reason admin" '[[ $(psql_acme "SELECT count(*) FROM events WHERE type = '"'connection.revoked'"' AND payload->>'"'reason'"' = '"'admin'"'") -ge 1 ]]'

echo "3. No output holds a token"
check "the token the test released is in no output" '[[ -n $tok && $outputs != *"$tok"* && -n $tok2 && $outputs != *"$tok2"* ]]'
check "no refresh token or provider code in any output" '[[ $outputs != *mock-rt-* && $outputs != *mock-code-* && $outputs != *refresh_token* ]]'

echo
if (( fail )); then echo "admin commands on the prototype: FAILED"; exit 1; else echo "admin commands on the prototype: all passed"; fi
