#!/usr/bin/env bash
# WP 1.2 acceptance on the prototype: a new realm is created from the template with no
# console step, passes create.sh's checks, refuses a second creation, and is deleted.
#   ops/realm/test.sh        (from anywhere; the prototype stack must be up)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); P=$here/../../prototype
HS=$(sed -n 's/^HOST_SUFFIX=//p' "$P/.env"); KC=https://auth$HS; KCA=$KC:8444
work=$(mktemp -d); chmod 700 "$work"; trap 'rm -rf "$work"' EXIT
mkdir "$work/sec"; printf x > "$work/sec/kc_tpl-test_idp_google"; printf x > "$work/sec/kc_tpl-test_idp_microsoft"
# app1 also has a native client (design section 5.8) and the realm an allowlist (decision 55),
# so their clients and settings are checked too. Their behaviour: prototype/scripts/t-allowlist.sh.
# app1 keeps sessions for weeks (offlineSessions), app2 does not: create.sh checks offline_access on each.
jq '.realm="tpl-test" | .applications[0].native = {"identityProviders": ["google"], "userState": true}
    | .applications[0].offlineSessions = true
    | .applications += [{"id": "app2", "audience": "app2-api", "redirectUris": ["https://app2.example.ch/oauth2/callback"],
                         "postLogoutRedirectUris": ["https://app2.example.ch/*"]}]
    | .allowlist = {"role": "app1-allowed"}' "$here/values.example.json" > "$work/v.json"
A=(--keycloak "$KC" --admin-url "$KCA" --secrets-dir "$work/sec" --admin-user admin --admin-password-file "$P/secrets/keycloak_admin_password"
   --curl-arg --cacert --curl-arg "$P/certs/ca.crt" --curl-arg --resolve --curl-arg "auth$HS:443:127.0.0.1" --curl-arg --resolve --curl-arg "auth$HS:8444:127.0.0.1")
del() { local t; t=$(curl -sS --cacert "$P/certs/ca.crt" --resolve "auth$HS:8444:127.0.0.1" -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode "password=$(cat "$P/secrets/keycloak_admin_password")" "$KCA/realms/master/protocol/openid-connect/token" | jq -r .access_token)
  curl -sS -o /dev/null --cacert "$P/certs/ca.crt" --resolve "auth$HS:8444:127.0.0.1" -X DELETE -H "Authorization: Bearer $t" "$KCA/admin/realms/tpl-test"; }
del; trap 'del; rm -rf "$work"' EXIT
"$here/create.sh" "$work/v.json" "${A[@]}" --generate-secrets
if "$here/create.sh" "$work/v.json" "${A[@]}" >/dev/null 2>&1; then echo "FAIL: second creation succeeded"; exit 1; fi
echo "  ok   second creation refused"
echo "WP 1.2 test passed"
