#!/usr/bin/env bash
# Native-app sign-in through Keycloak's JWT Authorization Grant (RFC 7523):
# a backend sends a provider ID token, obtained by a native app, as the
# assertion of a confidential client, and receives a realm access token.
# Review of the first consumer's proposal (FINDINGS.md, "Native apps with a
# platform sign-in"). Needs the stack on the provider mock: the identity
# provider "google" is then type oidc with client google-login, and the mock's
# ID tokens, like Google's, carry no jti.
#
# Everything it changes in realm shared-instance is restored at the end: the
# configuration of the identity provider "google", the client app1-login and
# the users native-*.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh     # host names, c (curl to Caddy), KC, KCA, MOCK
source scripts/lib/arcanum.sh   # admin_token, kc_admin
[[ $PROTO_PROVIDER == mock ]] || { echo "needs the stack on the provider mock (PROTO_PROVIDER=mock)"; exit 2; }

R=shared-instance; LOGIN=app1-login
TOKEN_URL=$KC/realms/$R/protocol/openid-connect/token
GRANT=urn:ietf:params:oauth:grant-type:jwt-bearer
BROKER=https://$H_AUTH/realms/$R/broker/google/endpoint
CALLBACK=https://$H_ARCANUM/v1/oauth/callback
fails=0
row() { printf '  %-62s %s\n' "$1" "$2"; }
claims() { cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null; }
check() { # label expected actual
  if [[ $3 == "$2"* ]]; then row "$1" "ok: $3"; else row "$1" "FAIL: expected $2, got $3"; fails=$((fails+1)); fi; }
adm() { ADMIN=$(admin_token); kc_admin "$@"; }

# An ID token of the mock for a client, as Credential Manager returns one of
# Google: authorization code with PKCE, nonce, scripted consent.
id_token() { # client secret-file redirect account nonce
  local v ch loc code
  v=$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')
  ch=$(printf %s "$v" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')
  loc=$(c -o /dev/null -w '%{redirect_url}' -G "$MOCK/o/oauth2/v2/auth" -d client_id="$1" --data-urlencode redirect_uri="$3" \
    -d response_type=code --data-urlencode 'scope=openid email' -d code_challenge="$ch" -d code_challenge_method=S256 \
    -d nonce="$5" --data-urlencode mock_account="$4" -d mock_auto=1)
  code=$(sed -n 's/.*[?&]code=\([^&]*\).*/\1/p' <<<"$loc")
  c -d grant_type=authorization_code -d client_id="$1" --data-urlencode client_secret="$(cat "$2")" -d code="$code" \
    --data-urlencode redirect_uri="$3" -d code_verifier="$v" "$MOCK/token" | jq -r .id_token
}
login_token() { id_token google-login secrets/google_login "$BROKER" "$1" "${2:-n-$RANDOM$RANDOM}"; }

# The grant, as the backend calls it: status, then error or what came back.
# The access token of the last success is kept in $AT_FILE (grant runs in a
# command substitution).
AT_FILE=$(mktemp); last_at() { cat "$AT_FILE"; }
grant() { # assertion
  local out; out=$(c -w '\n%{http_code}' -u "$LOGIN:$SECRET" -d grant_type=$GRANT --data-urlencode assertion="$1" "$TOKEN_URL")
  local code=${out##*$'\n'} body=${out%$'\n'*}
  if [[ $code == 200 ]]; then
    printf '200 refresh_token=%s' "$(jq -r 'if .refresh_token then "yes" else "no" end' <<<"$body")"
    jq -r .access_token <<<"$body" >"$AT_FILE"
  else
    printf '%s %s' "$code" "$(jq -r '"\(.error): \(.error_description // "")"' <<<"$body")"
  fi
}
idp_set() { # jq filter on the identity provider
  local rep; rep=$(adm GET /identity-provider/instances/google | jq "$1")
  adm PUT /identity-provider/instances/google -d "$rep"; }
client_set() { # jq filter on client app1-login
  local rep; rep=$(adm GET "/clients/$LOGIN_ID" | jq "$1")
  adm PUT "/clients/$LOGIN_ID" -d "$rep"; }
linked_user() { # username account: enabled user linked to the account's subject at the IdP
  local sub; sub=$(login_token "$2" | claims | jq -r .sub)
  adm POST /users -d '{"username":"'$1'","email":"'$2'","emailVerified":true,"enabled":true,"firstName":"N","lastName":"N"}'
  local id; ADMIN=$(admin_token); id=$(user_id "$1")
  adm POST "/users/$id/federated-identity/google" -d '{"identityProvider":"google","userId":"'$sub'","userName":"'$2'"}'
  echo "$id"; }

# --- set-up -----------------------------------------------------------------
IDP_ORIG=$(adm GET /identity-provider/instances/google)
cleanup() {
  ADMIN=$(admin_token)
  kc_admin PUT /identity-provider/instances/google -d "$IDP_ORIG"
  rm -f "$AT_FILE"
  [[ -n ${LOGIN_ID:-} ]] && kc_admin DELETE "/clients/$LOGIN_ID"
  for u in native-alice native-carol; do id=$(user_id $u); [[ -n $id ]] && kc_admin DELETE "/users/$id"; done
}
trap cleanup EXIT

# The identity provider as a Google one would be: JWT Authorization Grant on,
# signature by the JWKS URL, assertions accepted up to 3600 s after iat (the
# default of the "google" type; "oidc" defaults to 300), reuse allowed (the
# "google" type forces it: its isAssertionReuseAllowed() returns true).
idp_set '.config += {"jwtAuthorizationGrantEnabled":"true","jwtAuthorizationGrantAssertionReuseAllowed":"true",
  "jwtAuthorizationGrantMaxAllowedAssertionExpiration":"3600","allowClientIdAsAudience":"true"}'
adm POST /clients -d '{"clientId":"'$LOGIN'","publicClient":false,"standardFlowEnabled":false,"directAccessGrantsEnabled":false,
  "serviceAccountsEnabled":false,"attributes":{"oauth2.jwt.authorization.grant.enabled":"true","oauth2.jwt.authorization.grant.idp":"google"}}'
LOGIN_ID=$(adm GET "/clients?clientId=$LOGIN" | jq -r '.[0].id')
SECRET=$(adm GET "/clients/$LOGIN_ID/client-secret" | jq -r .value)
ALICE=$(linked_user native-alice native-alice@gmail.test)

echo "JWT Authorization Grant, identity provider 'google' (oidc, mock), client $LOGIN"
a=$(login_token native-alice@gmail.test)
row "assertion: jti" "$(claims <<<"$a" | jq -r '.jti // "absent"'); aud $(claims <<<"$a" | jq -r .aud); lifetime $(claims <<<"$a" | jq '.exp-.iat') s"
check "linked user, aud = login client (allowClientIdAsAudience)" "200" "$(grant "$a")"
row "  access token" "$(claims <<<"$(last_at)" | jq -c '{azp, aud, typ, life: (.exp-.iat), sid: (.sid != null), session_state: (.session_state != null)}')"
check "  its sub is the Keycloak id of the linked user" "$ALICE" "$(claims <<<"$(last_at)" | jq -r .sub)"
row "  realm user sessions of native-alice after the grant" "$(adm GET "/users/$ALICE/sessions" | jq length)"
check "same assertion again, reuse allowed" "200" "$(grant "$a")"

check "account with no linked user" "400 invalid_grant: User not found" "$(grant "$(login_token native-bob@gmail.test)")"

adm PUT "/users/$ALICE" -d '{"enabled":false}'
check "linked user, disabled" "400 invalid_grant: User is not enabled" "$(grant "$(login_token native-alice@gmail.test)")"
adm PUT "/users/$ALICE" -d '{"enabled":true}'

adm PUT "/users/$ALICE" -d '{"requiredActions":["UPDATE_PROFILE"]}'
check "linked user with a required action" "400 invalid_grant: Account is not fully set up" "$(grant "$(login_token native-alice@gmail.test)")"
adm PUT "/users/$ALICE" -d '{"requiredActions":[]}'

w=$(id_token google-app1 secrets/google_app1 "$CALLBACK" native-alice@gmail.test n-1)
check "ID token of another client of the provider (aud google-app1)" "400 invalid_grant: Invalid token audience" "$(grant "$w")"

echo "Assertion age (maxAllowedAssertionExpiration = 5 s; the mock's exp is always iat + 3600)"
idp_set '.config.jwtAuthorizationGrantMaxAllowedAssertionExpiration = "5"'
a=$(login_token native-alice@gmail.test)
check "fresh assertion" "200" "$(grant "$a")"
sleep 8
check "same assertion 8 s after iat" "400 invalid_grant: Token was issued too far in the past" "$(grant "$a")"
idp_set '.config.jwtAuthorizationGrantMaxAllowedAssertionExpiration = "3600"'

echo "Reuse not allowed (possible on type oidc only)"
idp_set '.config.jwtAuthorizationGrantAssertionReuseAllowed = "false"'
check "first use of an assertion with no jti" "400 invalid_grant: Token jti claim is required" "$(grant "$(login_token native-alice@gmail.test)")"
idp_set '.config.jwtAuthorizationGrantAssertionReuseAllowed = "true"'

echo "Audience"
idp_set '.config.allowClientIdAsAudience = "false"'
check "aud = login client, allowClientIdAsAudience off" "400 invalid_grant: Invalid token audience" "$(grant "$(login_token native-alice@gmail.test)")"
client_set '.attributes["oauth2.jwt.authorization.grant.audience"] = "[{\"key\":\"google\",\"value\":\"google-app1\"}]"'
check "client audience {google: google-app1}: token of google-app1" "200" "$(grant "$w")"
check "client audience {google: google-app1}: token of google-login" "400 invalid_grant: Invalid token audience" "$(grant "$(login_token native-alice@gmail.test)")"
client_set 'del(.attributes["oauth2.jwt.authorization.grant.audience"])'
idp_set '.config.allowClientIdAsAudience = "true"'

echo "Standard Token Exchange V2 after the grant (question 6)"
client_set '.attributes += {"standard.token.exchange.enabled":"true","standard.token.exchange.enableRefreshRequestedTokenType":"SAME_SESSION"}'
grant "$(login_token native-alice@gmail.test)" >/dev/null
exchange() { # requested token type, extra curl arguments
  local t=$1; shift
  c -u "$LOGIN:$SECRET" -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange --data-urlencode subject_token="$(last_at)" \
    -d subject_token_type=urn:ietf:params:oauth:token-type:access_token -d requested_token_type=urn:ietf:params:oauth:token-type:$t "$@" "$TOKEN_URL" |
    jq -r 'if .error then "\(.error): \(.error_description)" else "\(.issued_token_type | sub(".*:"; "")) refresh_token=\(if .refresh_token then "yes" else "no" end)" end'; }
NEW_SESSION="invalid_request: Refresh token not valid as requested_token_type because creating a new session is needed"
check "requested access_token" "access_token refresh_token=no" "$(exchange access_token)"
check "requested refresh_token" "$NEW_SESSION" "$(exchange refresh_token)"
check "requested refresh_token, scope offline_access" "$NEW_SESSION" "$(exchange refresh_token -d scope=offline_access)"

echo
if (( fails )); then echo "$fails check(s) failed"; exit 1; fi
echo "all checks passed"
