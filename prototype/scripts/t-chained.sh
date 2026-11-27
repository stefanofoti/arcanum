#!/usr/bin/env bash
# WP 0.7: the chained login-then-consent flow of the mandatory policy
# (section 5.7, decision 17), on application 1 at https://app1<HOST_SUFFIX>/app/.
# The backend asks Arcanum for a token; without a connection it redirects to
# the consent URL, which carries the login e-mail as login_hint. V3 (does
# Google skip its account chooser with login_hint?) needs real Google: the
# mock plays both answers, account_chooser=hint_skips and =always, so the
# flow is shown to work either way. Needs Node with Playwright. About 30 s.
#
# With the stack on Google (PROTO_PROVIDER=google in .env) the
# same flow runs on Google's real pages: a browser window opens and the tester
# completes them twice (first access, then the next login). It records which
# Google pages came before the Arcanum consent, for V3:
#   GOOGLE_TEST_EMAIL=<account> ./scripts/t-chained.sh
# For the two-account case of V3 (V3_SECOND_ACCOUNT=1), sign in to a second
# Google account in the window when asked, then let the script continue; with
# PROTO_GOOGLE_CREDENTIALS_FILE and PROTO_GOOGLE_SECOND_CREDENTIALS_FILE the
# script signs in to both accounts itself.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl to Caddy), KC, MOCK

fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

export NODE_PATH=${NODE_PATH:-$(npm root -g)}
admin_token() { c -d grant_type=password -d client_id=admin-cli -d username=admin \
  --data-urlencode password="$(cat secrets/keycloak_admin_password)" "$KCA/realms/master/protocol/openid-connect/token" | jq -r .access_token; }
user_id() { c -H "Authorization: Bearer $(admin_token)" "$KCA/admin/realms/shared-instance/users?email=$1&exact=true" | jq -r '.[0].id // empty'; }
connection() { docker compose exec -T postgres psql -qAt -U postgres -d arcanum -c \
  "SELECT status || ' ' || external_email FROM connections WHERE owner_type = 'user' AND owner_id = '$1'"; }
trace() { jq -r ".$1.trace | join(\" > \")" <<<"$2"; }

run() { # mode email
  local mode=$1 email=$2
  local id; id=$(user_id "$email")
  [[ -n $id ]] && c -X DELETE -H "Authorization: Bearer $(admin_token)" "$KCA/admin/realms/shared-instance/users/$id"
  c -X POST "$MOCK/mock/remove-access?email=$email"
  c -X POST "$MOCK/mock/config" -d '{"account_chooser":"'"$mode"'"}'
  node scripts/lib/login.js chained "$email"
}

if [[ $PROTO_PROVIDER == google ]]; then
  : "${GOOGLE_TEST_EMAIL:?PROTO_PROVIDER=google: set GOOGLE_TEST_EMAIL to the Google account you will sign in with}"
  G=$GOOGLE_TEST_EMAIL; GQ=$(jq -rn --arg e "$G" '$e | @uri')
  TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
  export PROTO_BROWSER_PROFILE=$TMP/profile
  id=$(user_id "$GQ")
  [[ -n $id ]] && c -X DELETE -H "Authorization: Bearer $(admin_token)" "$KCA/admin/realms/shared-instance/users/$id"
  if [[ -n ${V3_SECOND_ACCOUNT:-} && -n ${PROTO_GOOGLE_CREDENTIALS_FILE:-} && -n ${PROTO_GOOGLE_SECOND_CREDENTIALS_FILE:-} ]]; then
    # Two accounts in one browser, filled by the script: the profile is signed
    # in to the first account, then to the second.
    echo "  V3, two accounts: autofill signs the window in to $G and to the second account."
    node scripts/lib/login.js google-sessions "$PROTO_GOOGLE_CREDENTIALS_FILE" "$PROTO_GOOGLE_SECOND_CREDENTIALS_FILE" >/dev/null \
      || { echo "FAIL: two Google sessions not signed in"; exit 1; }
  elif [[ -n ${V3_SECOND_ACCOUNT:-} ]]; then
    # Two accounts in one browser: the window opens on Google's sign-in; the
    # tester signs in to both accounts, then closes the window.
    echo "  V3, two accounts: sign in to $G and to a second account in the window, then close it."
    node -e "
      const { chromium } = require('playwright'); const h = require('./scripts/lib/hosts');
      (async () => {
        const ctx = await chromium.launchPersistentContext(process.env.PROTO_BROWSER_PROFILE,
          { headless: false, channel: process.env.PROTO_BROWSER_CHANNEL || undefined,
            args: [h.resolverArg, '--disable-blink-features=AutomationControlled'] });
        const p = await ctx.newPage();
        await p.goto('https://accounts.google.com/AddSession');
        await new Promise((r) => { p.on('close', r); ctx.on('close', r); });
        await ctx.close().catch(() => {});
      })();"
  fi
  echo "Stack on Google: sign in as $G when the browser window asks."
  out=$(node scripts/lib/login.js chained "$G")
  echo "  first access: $(trace first "$out")"
  echo "  next login:   $(trace next "$out")"
  check "first access ends on the application page, connected" '[[ $(jq -r .first.ready <<<"$out") == true ]]'
  check "chained: Keycloak login, Google pages of the login client, then of the Arcanum client with login_hint" \
    '[[ $(trace first "$out") == "keycloak-login > google "*" google-login"*" > google "*" google-app1 hint"* ]]'
  check "Arcanum holds an active connection for the Keycloak user, external account $G" \
    '[[ $(connection "$(user_id "$GQ")") == "active $G" ]]'
  check "next login (Google still signed in): no consent for the connection, straight to the application" \
    '[[ $(jq -r .next.ready <<<"$out") == true && $(trace next "$out") != *google-app1* ]]'
  echo "  V3: Google pages of the Arcanum consent (google-app1), in order:"
  jq -r '.first.trace[] | select(test("google-app1"))' <<<"$out" | sed 's/^/    /'
  echo "  V3 holds if no account chooser page is among them (e.g. a path with \"chooser\" or \"selectaccount\"),"
  echo "  counting only the pages: an entry marked (redirect) is a hop Google answers with 302, not shown;"
  echo "  record the paths in FINDINGS.md, with the number of accounts signed in (V3_SECOND_ACCOUNT=1 for two)."
  echo
  if [[ $fail == 0 ]]; then echo "WP 0.7 checks (google): all passed"; else echo "WP 0.7 checks (google): FAILED"; exit 1; fi
  exit 0
fi

echo "account_chooser=hint_skips (what the design hopes Google does)"
out=$(run hint_skips quinn@gmail.test)
echo "  first access: $(trace first "$out")"
echo "  next login:   $(trace next "$out")"
check "first access ends on the application page, connected" '[[ $(jq -r .first.ready <<<"$out") == true ]]'
check "chained without an application screen: login consent, then the Arcanum consent with login_hint" \
  '[[ $(trace first "$out") == "keycloak-login > mock-signin google-login > mock-consent google-login > mock-consent google-app1 hint=quinn@gmail.test" ]]'
check "Arcanum holds an active connection for the Keycloak user, external account quinn@gmail.test" \
  '[[ $(connection "$(user_id quinn@gmail.test)") == "active quinn@gmail.test" ]]'
check "next login (new browser): no consent for the connection, straight to the application" \
  '[[ $(jq -r .next.ready <<<"$out") == true && $(trace next "$out") != *google-app1* ]]'

echo "account_chooser=always (the fallback of V3: one extra click)"
out=$(run always rhea@gmail.test)
echo "  first access: $(trace first "$out")"
check "first access ends on the application page, connected" '[[ $(jq -r .first.ready <<<"$out") == true ]]'
check "one extra step: the account chooser before the Arcanum consent" \
  '[[ $(trace first "$out") == "keycloak-login > mock-signin google-login > mock-consent google-login > mock-chooser google-app1 hint=rhea@gmail.test > mock-consent google-app1 hint=rhea@gmail.test" ]]'

c -X POST "$MOCK/mock/config" -d '{}'   # back to the defaults
echo "  V3 itself is open until the same run against Google (see FINDINGS.md)."
echo
if [[ $fail == 0 ]]; then echo "WP 0.7 checks: all passed"; else echo "WP 0.7 checks: FAILED"; exit 1; fi
