# Keycloak and Arcanum helpers of e2e-arcanum.sh and t-disable.sh.
# Source after lib/hosts.sh, from the prototype directory. Needs the stack on
# the provider mock (mock_consent skips its pages).
#
# The caller API is not published: calls go from the toolbox container on the
# Compose network, as a backend of the instance would make them (R24).
api() { docker compose exec -T toolbox curl -sS "$@"; }
API=http://arcanum:8443/v1             # Arcanum of shared-instance
ACME_API=http://arcanum-acme:8443/v1   # Arcanum of customer-acme

svc_token() { # realm client
  c -d grant_type=client_credentials -d client_id="$2" --data-urlencode client_secret="$(cat "secrets/kc_$1_$2")" \
    "$KC/realms/$1/protocol/openid-connect/token" | jq -r .access_token; }
user_token() { # realm user: user JWT (audience app1-api) from the prototype-only password grant
  c -d grant_type=password -d client_id=proto-tester -d username="$2" --data-urlencode password="$(cat secrets/test_user_password)" \
    "$KC/realms/$1/protocol/openid-connect/token" | jq -r .access_token; }
admin_token() { # master-realm admin; the token lasts 60 s
  c -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode password="$(cat secrets/keycloak_admin_password)" \
    "$KCA/realms/master/protocol/openid-connect/token" | jq -r .access_token; }

# Admin API of realm $R with the token in $ADMIN.
kc_admin() { local m=$1 p=$2; shift 2; c -X "$m" -H "Authorization: Bearer $ADMIN" -H 'content-type: application/json' "$@" "$KCA/admin/realms/$R$p"; }
set_enabled() { kc_admin PUT "/users/$1" -d "{\"enabled\":$2}"; }
add_user() { # username: enabled user with the test password, no required action
  kc_admin POST /users -d '{"username":"'$1'","email":"'$1'@'$R'.test","emailVerified":true,"enabled":true,"firstName":"T","lastName":"T","credentials":[{"type":"password","value":"'"$(cat secrets/test_user_password)"'","temporary":false}]}'; }
user_id() { kc_admin GET "/users?username=$1&exact=true" | jq -r '.[0].id // empty'; }

# Consent at the mock for an authorize_url, then the Arcanum callback: prints
# the completion code the return URL receives.
mock_consent() { # authorize_url account
  local back; back=$(c -o /dev/null -w '%{redirect_url}' "$(c -o /dev/null -w '%{redirect_url}' "$1&mock_account=$2&mock_auto=1")")
  echo "${back#*completion=}"; }

# Connects the user's Drive (mock) on $API as caller $SVC with return URL $RET,
# in realm $R; prints the connection id.
connect_user() { # username [delegations JSON array]
  local ut au; ut=$(user_token $R "$1")
  au=$(api -H "Authorization: Bearer $SVC" -H "X-User-Token: $ut" -H 'content-type: application/json' \
         -d '{"integration":"drive-file","return_url":"'$RET'"'"${2:+,\"delegations\":$2}"'}' $API/connections/authorize | jq -r .authorize_url)
  api -H "Authorization: Bearer $SVC" -H "X-User-Token: $ut" -H 'content-type: application/json' \
    -d '{"completion":"'"$(mock_consent "$au" "$1@gmail.test")"'"}' $API/connections/complete | jq -r .id; }

# What the token endpoint answers the delegated job app1-ingest of realm $R:
# the error code, or "ok".
job_code() { # owner sub
  api -H "Authorization: Bearer $(svc_token $R app1-ingest)" -H 'content-type: application/json' \
    -d '{"integration":"drive-file","owner":{"type":"user","id":"'$1'"}}' $API/tokens | jq -r '.code // "ok"'; }

wait_for() { # seconds, command, expected: prints the last answer
  local end=$((SECONDS+$1)) got; while (( SECONDS < end )); do got=$(eval "$2"); [[ $got == "$3" ]] && { echo "$got"; return; }; sleep 1; done; echo "$got"; }
