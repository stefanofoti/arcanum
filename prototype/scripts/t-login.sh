#!/usr/bin/env bash
# WP 0.2 acceptance: login in both realms with Google and with a passkey; no
# account linking on e-mail (section 7.2); V5 (native login by e-mail code or
# magic link). Needs Node with Playwright on the host.
#
# With the stack on the provider mock (PROTO_PROVIDER=mock in .env): fully
# scripted, about a minute. The mock is behind a Keycloak OIDC identity provider.
# With the stack on Google (PROTO_PROVIDER=google): the identity
# provider is of type google; a browser window opens and the tester completes
# Google's pages seven times (Google stays signed in after the first). Give the
# Google account used:  GOOGLE_TEST_EMAIL=<account> ./scripts/t-login.sh
# Its Keycloak users are deleted before and after; nothing changes at Google.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl to Caddy), KC, MOCK

fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

export NODE_PATH=${NODE_PATH:-$(npm root -g)}
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
login() { node scripts/lib/login.js "$@"; }
admin_token() { c -d grant_type=password -d client_id=admin-cli -d username=admin \
  --data-urlencode password="$(cat secrets/keycloak_admin_password)" "$KCA/realms/master/protocol/openid-connect/token" | jq -r .access_token; }
admin() { # method path-under-/admin/realms [curl args]
  local m=$1 p=$2; shift 2
  c -X "$m" -H "Authorization: Bearer $(admin_token)" -H 'content-type: application/json' "$KCA/admin/realms$p" "$@"; }
user_id() { admin GET "/$1/users?$2&exact=true" | jq -r '.[0].id // empty'; }
delete_user() { local id; id=$(user_id "$1" "$2"); [[ -n $id ]] && admin DELETE "/$1/users/$id"; }
claims() { cut -d. -f2 <<<"$1" | tr '_-' '/+' | base64 -d 2>/dev/null; }
if [[ $PROTO_PROVIDER == google ]]; then
  : "${GOOGLE_TEST_EMAIL:?PROTO_PROVIDER=google: set GOOGLE_TEST_EMAIL to the Google account you will sign in with}"
  export PROTO_BROWSER_PROFILE=$TMP/profile   # one browser profile for the whole run
  G=$GOOGLE_TEST_EMAIL; GQ=$(jq -rn --arg e "$G" '$e | @uri')   # GQ: in query strings
  echo "Stack on Google: sign in as $G when the browser window asks."
fi
# Exchanges a code of the app1 client of a realm; prints the access token claims.
exchange() { # realm json-with-code-and-verifier
  local redirect; redirect=$([[ $1 == shared-instance ]] && echo https://${H_APP1}/oauth2/callback \
                                                         || echo https://${H_APP1_ACME}/oauth2/callback)
  local at; at=$(c -d grant_type=authorization_code -d client_id=app1 --data-urlencode client_secret="$(cat "secrets/kc_$1_app1")" \
    -d code="$(jq -r .code <<<"$2")" -d code_verifier="$(jq -r .verifier <<<"$2")" --data-urlencode redirect_uri="$redirect" \
    "$KC/realms/$1/protocol/openid-connect/token" | jq -r .access_token)
  claims "$at"; }

for realm in shared-instance customer-acme; do
  echo "Realm $realm"
  # Temporary users of an earlier run.
  delete_user $realm username=pat
  delete_user $realm username=local-google-test
  delete_user $realm email=gina@gmail.test
  c -X POST "$MOCK/mock/remove-access?email=gina@gmail.test"   # forget earlier consents at the mock

  check "passkeys enabled in the realm's passwordless policy" \
    '[[ $(admin GET /$realm | jq -r .webAuthnPolicyPasswordlessPasskeysEnabled) == true ]]'

  # Passkey: pat signs in once with a password and registers a passkey (required
  # action), then signs in from a fresh browser with the passkey alone.
  admin POST /$realm/users -d '{"username":"pat","email":"pat@'$realm'.test","firstName":"Pat","lastName":"Test",
    "enabled":true,"emailVerified":true,"requiredActions":["webauthn-register-passwordless"],
    "credentials":[{"type":"password","value":"'"$(cat secrets/test_user_password)"'","temporary":false}]}'
  pat=$(user_id $realm username=pat)
  out=$(login passkey $realm pat secrets/test_user_password)
  check "passkey registered: one discoverable credential for RP ID ${H_AUTH}" \
    '[[ $(jq -r .credentials <<<"$out") == 1 && $(jq -r .resident <<<"$out") == true && $(jq -r .rpId <<<"$out") == ${H_AUTH} ]]'
  cl=$(exchange $realm "$out")
  check "fresh browser, passkey only: token for pat in $realm" \
    '[[ $(jq -r .sub <<<"$cl") == "$pat" && $(jq -r .iss <<<"$cl") == "$KC/realms/$realm" ]]'
  check "the passkey is stored as a webauthn-passwordless credential" \
    '[[ $(admin GET /$realm/users/$pat/credentials | jq -r "[.[].type] | index(\"webauthn-passwordless\") != null") == true ]]'

  if [[ $PROTO_PROVIDER == mock ]]; then
    # Google (mock): first login creates the user with the federated identity.
    out=$(login google $realm gina@gmail.test)
    check "Google first login: sign-in and consent at the mock, code back ($(jq -c .pages <<<"$out"))" \
      '[[ $(jq -r ".code // empty" <<<"$out") != "" && $(jq -r ".pages | join(\",\")" <<<"$out") == mock-signin,mock-consent ]]'
    cl=$(exchange $realm "$out")
    gina=$(user_id $realm email=gina@gmail.test)
    fed=$(admin GET /$realm/users/$gina/federated-identity)
    check "user created on first login, linked to google with the mock subject ($(jq -c '.[0]' <<<"$fed"))" \
      '[[ -n $gina && $(jq -r .sub <<<"$cl") == "$gina" && $(jq -r ".[0].identityProvider" <<<"$fed") == google && $(jq -r ".[0].userId" <<<"$fed") =~ ^1[0-9]{10}$ ]]'
    check "e-mail trusted from the provider (email_verified in the token)" '[[ $(jq -r .email_verified <<<"$cl") == true ]]'
    out=$(login google $realm gina@gmail.test)
    cl=$(exchange $realm "$out")
    check "second login: same user, no consent page this time ($(jq -c .pages <<<"$out"))" \
      '[[ $(jq -r .sub <<<"$cl") == "$gina" && $(jq -r ".pages | index(\"mock-consent\")" <<<"$out") == null ]]'

    # No linking on e-mail: a Google account with the e-mail of an existing user.
    existing=$([[ $realm == shared-instance ]] && echo alice@shared-instance.test || echo alice@customer-acme.test)
    out=$(login google $realm "$existing")
    alice=$(user_id $realm username=alice)
    check "Google account with alice's e-mail: refused ($(jq -r .error <<<"$out" | grep -o 'User with email[^.]*'))" \
      '[[ $(jq -r ".code // empty" <<<"$out") == "" && $(jq -r .error <<<"$out") == *"already exists"* ]]'
    check "alice stays without a federated identity" '[[ $(admin GET /$realm/users/$alice/federated-identity | jq length) == 0 ]]'

  else
    # Google: the identity provider is Google itself, of type google.
    delete_user $realm email=$GQ
    check "identity provider google is of type google" \
      '[[ $(admin GET /$realm/identity-provider/instances/google | jq -r .providerId) == google ]]'
    out=$(login google $realm)
    cl=$(exchange $realm "$out")
    gid=$(user_id $realm email=$GQ)
    fed=$(admin GET /$realm/users/$gid/federated-identity)
    check "Google first login: user created for $G, linked to google with a Google subject" \
      '[[ -n $gid && $(jq -r .sub <<<"$cl") == "$gid" && $(jq -r .email <<<"$cl") == "$G" && $(jq -r ".[0].identityProvider" <<<"$fed") == google && $(jq -r ".[0].userId" <<<"$fed") =~ ^[0-9]{10,}$ ]]'
    check "e-mail trusted from the provider (email_verified in the token)" '[[ $(jq -r .email_verified <<<"$cl") == true ]]'
    echo "  Google pages: $(jq -r '(.pages // []) | join(" > ")' <<<"${out:-{}}" 2>/dev/null)"
    out=$(login google $realm)
    cl=$(exchange $realm "$out")
    check "second login: same user" '[[ -n $gid && $(jq -r .sub <<<"$cl") == "$gid" ]]'

    # No linking on e-mail: a local user already has the Google account's e-mail.
    delete_user $realm email=$GQ
    admin POST /$realm/users -d '{"username":"local-google-test","email":"'"$G"'","firstName":"Local","lastName":"Test","enabled":true,"emailVerified":true}'
    out=$(login google $realm)
    local_id=$(user_id $realm username=local-google-test)
    check "Google account with the e-mail of an existing user: refused ($(jq -r '.error // "no error"' <<<"$out" | grep -o 'User with email[^.]*'))" \
      '[[ $(jq -r ".code // empty" <<<"$out") == "" && $(jq -r .error <<<"$out") == *"already exists"* ]]'
    check "the existing user stays without a federated identity" '[[ $(admin GET /$realm/users/$local_id/federated-identity | jq length) == 0 ]]'
    delete_user $realm username=local-google-test
  fi

  delete_user $realm username=pat
done

echo "Application 1 through oauth2-proxy, Google ($PROTO_PROVIDER) login"
E=$([[ $PROTO_PROVIDER == google ]] && echo "$GQ" || echo gina@gmail.test)
delete_user shared-instance email=$E
out=$(login app-google $E)
who=$(jq -c .who <<<"$out")
check "backend receives the JWT of the federated user ($who)" \
  '[[ $(jq -r .aud <<<"$who") == *app1-api* && $(jq -r .iss <<<"$who") == */realms/shared-instance && $(jq -r .sub <<<"$who") == "$(user_id shared-instance email=$E)" ]]'
[[ $PROTO_PROVIDER == google ]] && for realm in shared-instance customer-acme; do delete_user $realm email=$GQ; done

echo "V5: native login by e-mail code or magic link"
providers=$(admin GET /shared-instance/authentication/authenticator-providers)
version=$(c -H "Authorization: Bearer $(admin_token)" "$KCA/admin/serverinfo" | jq -r .systemInfo.version)
mail=$(jq -r '[.[] | select((.id + " " + .displayName + " " + (.description // "")) | test("mail|magic"; "i")) | .id] | join(", ")' <<<"$providers")
check "Keycloak $version: no authenticator sends a login code or link by e-mail (e-mail related: $mail)" \
  '[[ $(jq -r "[.[] | select(.id | test(\"email-otp|email-code|magic\"; \"i\"))] | length" <<<"$providers") == 0 ]]'
echo "  V5 does not hold: the fallback of decision 21 applies (start without e-mail login)."

echo
if [[ $fail == 0 ]]; then echo "WP 0.2 checks ($PROTO_PROVIDER): all passed"; else echo "WP 0.2 checks ($PROTO_PROVIDER): FAILED"; exit 1; fi
