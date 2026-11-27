#!/usr/bin/env bash
# V9 (authorization codes stay valid for the 5-minute completion window) and
# V14 (after a client-secret rotation, refresh tokens work with the new secret
# and not with the disabled one), with ../arcanum/cmd/provider-probe.
#
#   ./scripts/t-provider.sh                 against the provider mock: proves the checks, answers nothing
#   PROVIDER=google GOOGLE_CLIENT_ID=... GOOGLE_CLIENT_SECRET_FILE=... ./scripts/t-provider.sh
#                                           against Google: answers V9 and V14 (interactive)
#
# For Google use a test client of a throwaway Google Cloud project (consent
# screen in Testing, you as test user), with the redirect URI
# http://127.0.0.1:8765/callback. Never a production client. Needs Go.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl to Caddy), KC, MOCK

fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

PROVIDER=${PROVIDER:-mock}
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT; chmod 700 "$TMP"
echo "building provider-probe"
(cd ../arcanum && go build -o "$TMP/provider-probe" ./cmd/provider-probe) || exit 1
mockctl() { c -X POST "$MOCK$1" "${@:2}"; }

if [[ $PROVIDER == mock ]]; then
  SECRET=$TMP/secret-1; cp secrets/google_probe "$SECRET"
  P=("$TMP/provider-probe" -provider mock -issuer "$MOCK" -ca certs/ca.crt -resolve "$H_MOCK:443:127.0.0.1"
     -client-id google-probe -mock-account probe@gmail.test)
  mockctl "/mock/secrets/reset?client=google-probe"   # undo the rotation of an earlier run
  mockctl /mock/config -d '{"code_ttl_s":3}'   # short lifetime, so the check sees both outcomes
  DELAYS=${V9_DELAYS:-1s,6s}
else
  : "${GOOGLE_CLIENT_ID:?set GOOGLE_CLIENT_ID}" "${GOOGLE_CLIENT_SECRET_FILE:?set GOOGLE_CLIENT_SECRET_FILE}"
  SECRET=$GOOGLE_CLIENT_SECRET_FILE
  P=("$TMP/provider-probe" -provider google -client-id "$GOOGLE_CLIENT_ID")
  DELAYS=${V9_DELAYS:-30s,2m,5m,6m}
fi
probe() { local s=$1; shift; "${P[@]}" -client-secret-file "$s" "$@"; }
field() { jq -r "select(.check == \"$1\") | .$2" <<<"$3"; }

echo "V9: code exchanged after ${DELAYS//,/, } (one consent each)"
out=$(probe "$SECRET" code-lifetime -delays "$DELAYS") || fail=1
jq -c 'select(.check == "code-lifetime") | {delay, waited_s, ok, error}' <<<"$out" | sed 's/^/  /'
if [[ $PROVIDER == mock ]]; then
  mockctl /mock/config -d '{}'
  check "mock (code lifetime 3 s): exchange after 1 s works, after 6 s invalid_grant" \
    '[[ $(jq -sc "[.[] | select(.check == \"code-lifetime\") | .ok]" <<<"$out") == "[true,false]" && $(jq -sr "[.[] | select(.check == \"code-lifetime\")][1].error" <<<"$out") == invalid_grant ]]'
else
  five=$(jq -r 'select(.check == "code-lifetime" and (.waited_s >= 300)) | .ok' <<<"$out" | head -1)
  if [[ $five == true ]]; then ok "V9 holds: a code exchanged after 5 minutes still works"
  elif [[ $five == false ]]; then bad "V9 does not hold: shorten the completion window below the last delay that worked"
  else echo "  no delay of 5 minutes or more was run"; fi
fi

echo "V14: client-secret rotation"
out=$(probe "$SECRET" refresh-token -out "$TMP/rt") || { echo "  no refresh token"; exit 1; }
check "consent once, refresh token kept" '[[ -s $TMP/rt ]]'
check "refresh with the current secret works" '[[ $(probe "$SECRET" refresh -rt "$TMP/rt" | jq -r .ok) == true ]]'
if [[ $PROVIDER == mock ]]; then
  mockctl "/mock/secrets/rotate?client=google-probe" | jq -r .secret > "$TMP/secret-2"
  NEW=$TMP/secret-2
else
  echo
  echo "  In the Google Cloud console, open the client $GOOGLE_CLIENT_ID and add a secret (keep the old one enabled)."
  read -r -p "  Path of a file with the NEW secret: " NEW
fi
check "after adding a secret: refresh works with the new secret" '[[ $(probe "$NEW" refresh -rt "$TMP/rt" | jq -r .ok) == true ]]'
check "after adding a secret: refresh still works with the old secret" '[[ $(probe "$SECRET" refresh -rt "$TMP/rt" | jq -r .ok) == true ]]'
if [[ $PROVIDER == mock ]]; then
  mockctl "/mock/secrets/disable-old?client=google-probe"
else
  echo
  read -r -p "  Now disable the OLD secret in the console, wait a minute, then press Enter. " _
fi
r=$(probe "$SECRET" refresh -rt "$TMP/rt")
check "old secret disabled: refresh refused ($(jq -c '{status, error}' <<<"$r"))" '[[ $(jq -r .ok <<<"$r") == false ]]'
r=$(probe "$NEW" refresh -rt "$TMP/rt")
check "new secret, same refresh token: refresh works, the user does not reconnect" '[[ $(jq -r .ok <<<"$r") == true ]]'
probe "$NEW" revoke -rt "$TMP/rt" >/dev/null
[[ $PROVIDER == mock ]] && mockctl "/mock/secrets/reset?client=google-probe"   # leave the first secret in place

echo
if [[ $PROVIDER == mock ]]; then
  echo "Against the mock these checks prove the procedure only. V9 and V14 stay open until"
  echo "PROVIDER=google runs (README.md, \"Answering V3, V9 and V14 with Google\")."
fi
if [[ $fail == 0 ]]; then echo "provider checks ($PROVIDER): all passed"; else echo "provider checks ($PROVIDER): FAILED"; exit 1; fi
