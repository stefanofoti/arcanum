#!/usr/bin/env bash
# The allowlist (decision 55): a realm created from the template with
# "allowlist", then what each path of sign-in does for a user without and with
# the role. Mock only: the identity provider "google" of the temporary realm
# allow-test is type oidc with client google-login, whose redirect URIs list
# that realm's broker endpoint (compose.yaml).
#
#   - Web: the post-login flow "allowlist gate" denies a user without the role,
#     the first login included, and opens no session; with the role the login
#     ends at the application with a code.
#   - Native (design section 5.8): the JWT Authorization Grant runs no flow, so
#     Keycloak answers 200 for an enabled, linked user without the role; the
#     role is in realm_access.roles of the grant's token only when the user holds
#     it, and <app>-user-state can read the user's realm roles at a refresh.
#     The backend refuses on those two (integration guide, section 3.4).
#   - Removal: taking the role away denies the next web login; disabling the user
#     refuses the grant.
#
# The realm is deleted at the end (and before, if an earlier run left it).
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh     # host names, c (curl to Caddy), KC, KCA, MOCK
[[ $PROTO_PROVIDER == mock ]] || { echo "needs the stack on the provider mock (PROTO_PROVIDER=mock)"; exit 2; }

R=allow-test; ROLE=app1-allowed; ACCOUNT=gina@gmail.test
CALLBACK=https://$H_APP1/oauth2/callback
BROKER=https://$H_AUTH/realms/$R/broker/google/endpoint
GRANT=urn:ietf:params:oauth:grant-type:jwt-bearer
fails=0
row() { printf '  %-66s %s\n' "$1" "$2"; }
check() { # label expected actual
  if [[ $3 == "$2"* ]]; then row "$1" "ok: $3"; else row "$1" "FAIL: expected $2, got $3"; fails=$((fails+1)); fi; }
claims() { cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null; }
pkce() { local v; v=$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '='); printf '%s %s' "$v" \
  "$(printf %s "$v" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')"; }
admin_token() { c -d grant_type=password -d client_id=admin-cli -d username=admin \
  --data-urlencode password="$(cat secrets/keycloak_admin_password)" "$KCA/realms/master/protocol/openid-connect/token" | jq -r .access_token; }
adm() { local m=$1 p=$2; shift 2
  c -X "$m" -H "Authorization: Bearer $(admin_token)" -H 'content-type: application/json' "$@" "$KCA/admin/realms$p"; }

work=$(mktemp -d); chmod 700 "$work"; mkdir "$work/sec"
del_realm() { adm DELETE "/$R" -o /dev/null; }
del_realm; trap 'del_realm; rm -rf "$work"' EXIT

# --- the realm, from the template ----------------------------------------------
jq -n --arg r "$R" --arg role "$ROLE" --arg cb "$CALLBACK" --arg app "https://$H_APP1/*" \
  --arg iss "$(env_get GOOGLE_IDP_ISSUER)" --arg authz "$(env_get GOOGLE_IDP_AUTHORIZATION_URL)" \
  --arg tok "$(env_get GOOGLE_IDP_TOKEN_URL)" --arg ui "$(env_get GOOGLE_IDP_USERINFO_URL)" --arg jwks "$(env_get GOOGLE_IDP_JWKS_URL)" \
  --rawfile secret secrets/google_login '{
  realm: $r, displayName: "Allowlist test", rpEntityName: "Allowlist test",
  allowlist: { role: $role },
  applications: [ { id: "app1", audience: "app1-api", redirectUris: [$cb], postLogoutRedirectUris: [$app],
                    native: { identityProviders: ["google"], userState: true } } ],
  callers: [],
  identityProviders: [ { alias: "google", displayName: "Google (mock)", providerId: "oidc",
    config: { issuer: $iss, authorizationUrl: $authz, tokenUrl: $tok, userInfoUrl: $ui, jwksUrl: $jwks,
              useJwksUrl: "true", validateSignature: "true", clientId: "google-login",
              clientSecret: ($secret | rtrimstr("\n")), clientAuthMethod: "client_secret_post" } } ] }' > "$work/v.json"
echo "Realm $R from the template, allowlist role $ROLE"
../ops/realm/create.sh "$work/v.json" --keycloak "$KC" --admin-url "$KCA" --secrets-dir "$work/sec" \
  --admin-user admin --admin-password-file secrets/keycloak_admin_password --generate-secrets \
  --curl-arg --cacert --curl-arg certs/ca.crt --curl-arg --resolve --curl-arg "$H_AUTH:443:127.0.0.1" \
  --curl-arg --resolve --curl-arg "$H_AUTH:$KC_ADMIN_PORT:127.0.0.1" | grep -v 'generated secret' || { echo "create.sh failed"; exit 1; }
secret() { cat "$work/sec/kc_${R}_$1"; }

# --- helpers ----------------------------------------------------------------
# A web login through the broker, as a browser makes it: application app1 asks
# with kc_idp_hint=google, the mock signs the account in with no page, Keycloak
# runs its flows. Prints "code" when the login reaches the application, else
# the HTTP status and the message of the page it stopped on (the realm is in Italian).
web_login() { # account
  local jar=$work/jar.$RANDOM p v ch url out next i
  # Each denial counts as a failed login for brute-force protection; on a fast runner two
  # of them inside quickLoginCheckMilliSeconds lock the user ("utente disabilitato") and mask
  # what the test checks. Clear that state; the lockout itself is not under test here.
  [[ -n ${U:-} ]] && adm DELETE "/$R/attack-detection/brute-force/users/$U" -o /dev/null
  p=$(pkce); v=${p% *}; ch=${p#* }
  url="$KC/realms/$R/protocol/openid-connect/auth?client_id=app1&response_type=code&scope=openid&kc_idp_hint=google"
  url+="&redirect_uri=$(jq -rn --arg u "$CALLBACK" '$u|@uri')&code_challenge=$ch&code_challenge_method=S256&state=s1&nonce=n1"
  for i in 1 2 3 4 5 6 7 8; do
    out=$(c -b "$jar" -c "$jar" -o "$work/page" -w '%{http_code} %{redirect_url}' "$url")
    next=${out#* }
    if [[ $next == "$CALLBACK"* ]]; then [[ $next == *[?\&]code=* ]] && echo code || echo "redirect without code"; return; fi
    [[ -z $next ]] && { printf 'HTTP %s: %s' "${out%% *}" \
      "$(grep -A1 'id="kc-error-message"' "$work/page" | sed -n 's/.*<p class="instruction">\(.*\)<\/p>.*/\1/p')"; return; }
    [[ $next == "$MOCK"/o/oauth2/v2/auth* ]] && next+="&mock_account=$(jq -rn --arg a "$1" '$a|@uri')&mock_auto=1"
    url=$next
  done
  echo "too many redirects"; }
# A Google ID token of the mock for the login client, as Credential Manager returns one.
id_token() { # account
  local p v ch loc code
  p=$(pkce); v=${p% *}; ch=${p#* }
  loc=$(c -o /dev/null -w '%{redirect_url}' -G "$MOCK/o/oauth2/v2/auth" -d client_id=google-login --data-urlencode redirect_uri="$BROKER" \
    -d response_type=code --data-urlencode 'scope=openid email' -d code_challenge="$ch" -d code_challenge_method=S256 \
    -d nonce="n-$RANDOM$RANDOM" --data-urlencode mock_account="$1" -d mock_auto=1)
  code=$(sed -n 's/.*[?&]code=\([^&]*\).*/\1/p' <<<"$loc")
  c -d grant_type=authorization_code -d client_id=google-login --data-urlencode client_secret="$(cat secrets/google_login)" -d code="$code" \
    --data-urlencode redirect_uri="$BROKER" -d code_verifier="$v" "$MOCK/token" | jq -r .id_token; }
# The JWT Authorization Grant of app1-login, as the backend calls it: the status,
# then whether the access token names the role, or the error.
grant() { # account
  local out code body
  out=$(c -w '\n%{http_code}' -u "app1-login:$(secret app1-login)" -d grant_type=$GRANT --data-urlencode assertion="$(id_token "$1")" \
    "$KC/realms/$R/protocol/openid-connect/token")
  code=${out##*$'\n'} body=${out%$'\n'*}
  if [[ $code == 200 ]]; then
    printf '200, role in token: %s' "$(jq -r .access_token <<<"$body" | claims | jq --arg r "$ROLE" '(.realm_access.roles // []) | index($r) != null')"
  else printf '%s %s' "$code" "$(jq -r .error_description <<<"$body")"; fi; }
# What app1-user-state reads before a native refresh: the user's realm roles.
user_state_roles() { # user id
  local t out code
  t=$(c -d grant_type=client_credentials -d client_id=app1-user-state --data-urlencode client_secret="$(secret app1-user-state)" \
    "$KC/realms/$R/protocol/openid-connect/token" | jq -r .access_token)
  out=$(c -w '\n%{http_code}' -H "Authorization: Bearer $t" "$KCA/admin/realms/$R/users/$1/role-mappings/realm/composite")
  code=${out##*$'\n'}
  [[ $code == 200 ]] && printf '200, holds role: %s' "$(jq --arg r "$ROLE" 'map(.name) | index($r) != null' <<<"${out%$'\n'*}")" || printf '%s' "$code"; }
role_rep() { adm GET "/$R/roles/$ROLE" | jq -c '[{id, name}]'; }

# --- web ----------------------------------------------------------------------
c -X POST "$MOCK/mock/remove-access?email=$ACCOUNT" -o /dev/null
echo "Web login through the broker"
check "first login, no role: denied" "HTTP 401: Accesso negato" "$(web_login $ACCOUNT)"
U=$(adm GET "/$R/users?email=$ACCOUNT&exact=true" | jq -r '.[0].id // empty')
check "  the first-broker-login flow created the user, enabled and linked" "true true" \
  "$(adm GET "/$R/users/$U" | jq -r .enabled) $(adm GET "/$R/users/$U/federated-identity" | jq 'map(.identityProvider) == ["google"]')"
check "  no Keycloak session for the user" "0" "$(adm GET "/$R/users/$U/sessions" | jq length)"
check "second login, no role: denied" "HTTP 401: Accesso negato" "$(web_login $ACCOUNT)"

echo "Native sign-in (JWT Authorization Grant) and refresh, no role"
check "grant: Keycloak runs no flow, 200; the token lacks the role" "200, role in token: false" "$(grant $ACCOUNT)"
check "app1-user-state reads the user's realm roles" "200, holds role: false" "$(user_state_roles "$U")"

adm POST "/$R/users/$U/role-mappings/realm" -d "$(role_rep)"
echo "Role $ROLE given"
check "web login: reaches the application" "code" "$(web_login $ACCOUNT)"
check "grant: the token carries the role" "200, role in token: true" "$(grant $ACCOUNT)"
check "app1-user-state reads the role" "200, holds role: true" "$(user_state_roles "$U")"

adm DELETE "/$R/users/$U/role-mappings/realm" -d "$(role_rep)"
echo "Role taken away, then the user disabled"
check "web login: denied again" "HTTP 401: Accesso negato" "$(web_login $ACCOUNT)"
adm PUT "/$R/users/$U" -d '{"enabled":false}'
check "grant, disabled user: refused" "400 User is not enabled" "$(grant $ACCOUNT)"

echo
if (( fails )); then echo "$fails check(s) failed"; exit 1; fi
echo "all checks passed"
