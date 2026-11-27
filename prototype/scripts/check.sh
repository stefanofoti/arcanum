#!/usr/bin/env bash
# WP 0.1 acceptance: every container healthy, realms imported from files, and
# the routes of the Caddyfile answering as expected. Read-only: changes nothing.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl to Caddy), KC, MOCK

fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }


echo "Containers"
for s in postgres redis keycloak caddy oauth2-proxy-app1 backend-app1 backend-app2 mcp-app1 arcanum arcanum-acme provider-mock; do
  h=$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q "$s")" 2>/dev/null)
  check "$s is healthy" '[[ "$h" == healthy ]]'
done

st=$(docker inspect -f '{{.State.Status}}' "$(docker compose ps -q toolbox)" 2>/dev/null)
check "toolbox is running (scripts reach the caller API through it)" '[[ "$st" == running ]]'

echo "Keycloak realms imported from files"
for r in shared-instance customer-acme; do
  iss=$(c "$KC/realms/$r/.well-known/openid-configuration" | jq -r .issuer)
  check "realm $r: issuer $iss" '[[ "$iss" == "$KC/realms/$r" ]]'
done

# Client-credentials grant: proves the client secrets from secrets/ were applied
# through the realm-import placeholders, and that the audience mapper works.
token() { # realm client
  c -d grant_type=client_credentials -d client_id="$2" \
    --data-urlencode client_secret="$(cat "secrets/kc_$1_$2")" \
    "$KC/realms/$1/protocol/openid-connect/token" | jq -r '.access_token // empty'
}
claims() { cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null; }
for r in shared-instance customer-acme; do
  for cl in app1-backend app1-ingest; do
    t=$(token "$r" "$cl")
    aud=$(printf '%s' "$t" | claims | jq -c '.aud // empty' 2>/dev/null)
    azp=$(printf '%s' "$t" | claims | jq -r '.azp // empty' 2>/dev/null)
    check "$r/$cl: service token with aud arcanum, azp $azp" \
      '[[ -n "$t" && "$aud" == *arcanum* && "$azp" == "$cl" ]]'
  done
  t=$(token "$r" arcanum-sync)
  code=$(c -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $t" "$KCA/admin/realms/$r/users?max=1&briefRepresentation=true")
  check "$r/arcanum-sync: can read users (view-users)" '[[ "$code" == 200 ]]'
  code=$(c -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $t" "$KCA/admin/realms/$r/clients")
  check "$r/arcanum-sync: cannot read clients (403)" '[[ "$code" == 403 ]]'
done

echo "Admin console: LAN listener only"
for path in /admin/ /admin/realms /realms/master/.well-known/openid-configuration; do
  code=$(c -o /dev/null -w '%{http_code}' "$KC$path")
  check "public host: $path answers 404 ($code)" '[[ "$code" == 404 ]]'
done
code=$(c -o /dev/null -w '%{http_code}' "$KCA/admin/master/console/")
check "admin listener: console answers ($code)" '[[ "$code" == 200 || "$code" == 302 ]]'
code=$(c -o /dev/null -w '%{http_code}' "$KC/realms/shared-instance/.well-known/openid-configuration")
check "public host: realm discovery still answers ($code)" '[[ "$code" == 200 ]]'

echo "Routes through Caddy"
loc=$(c -o /dev/null -w '%{http_code} %{redirect_url}' https://${H_APP1}/debug/headers)
check "app1 without session redirects to sign-in ($loc)" '[[ "$loc" == "302 https://${H_APP1}/oauth2/sign_in?rd="* ]]'
loc=$(c -o /dev/null -w '%{http_code} %{redirect_url}' "https://${H_APP1}/oauth2/start?rd=/")
check "oauth2-proxy start redirects to Keycloak" '[[ "$loc" == "302 $KC/realms/shared-instance/protocol/openid-connect/auth?"* ]]'
got=$(c -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer not-a-jwt' https://${H_APP1}/debug/headers)
check "bearer client bypasses oauth2-proxy; the backend itself answers 401" '[[ "$got" == 401 ]]'
code=$(c -o /dev/null -w '%{http_code}' https://${H_MCP}/healthz)
check "mcp server reachable" '[[ "$code" == 200 ]]'

echo "Arcanum, one per instance"
for pair in arcanum:shared-instance arcanum-acme:customer-acme; do
  svc=${pair%%:*} realm=${pair#*:}
  r=$(docker compose exec -T toolbox curl -sS -o /dev/null -w '%{http_code}' http://$svc:8443/v1/events)
  check "$svc: caller API answers on the Compose network, 401 without a service token ($r)" '[[ "$r" == 401 ]]'
  iss=$(docker compose exec -T $svc sh -c 'echo "$KEYCLOAK_ISSUER"')
  check "$svc: values file sets issuer $iss" '[[ "$iss" == "$KC/realms/$realm" ]]'
done
for pair in arcanum:arcanum_acme arcanum_acme:arcanum; do
  role=${pair%%:*} other=${pair#*:}
  to=$(docker compose exec -T postgres psql -U $role -d $role -tAc 'SHOW transaction_timeout' 2>/dev/null)
  check "role $role has transaction_timeout 2s ($to)" '[[ "$to" == 2s ]]'
  err=$(docker compose exec -T postgres psql -U $role -d $other -tAc 'SELECT 1' 2>&1)
  check "role $role cannot connect to database $other" '[[ "$err" == *"permission denied for database"* ]]'
done

echo
if (( fail )); then echo "WP 0.1 checks: FAILED"; exit 1; else echo "WP 0.1 checks: all passed"; fi
