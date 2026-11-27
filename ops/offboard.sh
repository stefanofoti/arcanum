#!/usr/bin/env bash
# E7: offboard one person on one instance (design section 5.6, WP 1.10).
#
#   ops/offboard.sh <instance file> <username or e-mail> [--enable] [--flush-sessions]
#       ( --admin-client ID --admin-secret-file F | --admin-user U --admin-password-file F )
#       [--admin-url URL]   (admin console URL, when Keycloak serves it apart from the public host)
#
# Disables the user in the instance's realm and ends their Keycloak sessions, which
# also invalidates their refresh tokens. From there, with no other action:
#   - Arcanum suspends the user's connections within about 1 minute, in every
#     application (owner_suspended, no token released, not even to delegated jobs);
#   - new Keycloak tokens and refreshes are refused at once;
#   - the browser session ends at its next refresh, within 5 minutes (cookie_refresh 4 m);
#   - a bearer JWT issued just before is refused within 5 minutes 30 s (T5, decision 47).
# It does NOT delete the user: delete later, after the person's data is handled, because a
# deletion without a previous disable is seen by Arcanum only after up to 1 hour
# (section 4.3a). A suspension longer than suspension_max_days revokes the connections.
#
# --enable undoes it: the user is enabled again, Arcanum restores within about 1 minute.
# --flush-sessions empties the oauth2-proxy session store (Redis) of the instance: EVERY
#   user must sign in again. Redis keys carry no user name, so one user's browser session
#   cannot be picked out; use it only when the 5 minutes above are too long.
# Administrator sign-in: a client of the master realm with client credentials (production),
# or the admin-cli password grant (prototype). Secrets are read from files.
source "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $# -ge 2 ]] || usage
load_instance "$1"; shift
who=$1; shift
enable=0 flush=0 aclient= asecret= auser= apass= akc=
while [[ $# -gt 0 ]]; do
  case $1 in
    --enable) enable=1; shift ;;
    --flush-sessions) flush=1; shift ;;
    --admin-url) akc=${2%/}; shift 2 ;;
    --admin-client) aclient=$2; shift 2 ;;
    --admin-secret-file) asecret=$2; shift 2 ;;
    --admin-user) auser=$2; shift 2 ;;
    --admin-password-file) apass=$2; shift 2 ;;
    -h|--help) usage ;;
    *) die "unknown argument: $1" ;;
  esac
done
if [[ -n $aclient ]]; then [[ -r $asecret ]] || die "--admin-secret-file unreadable"
elif [[ -n $auser ]]; then [[ -r $apass ]] || die "--admin-password-file unreadable"
else die "give --admin-client or --admin-user"; fi
(( enable && flush )) && die "--flush-sessions does not go with --enable"

iss=$(issuer_url); kc=${iss%/realms/*}
akc=${akc:-${ADMIN_URL:-$kc}}   # master realm and /admin API
[[ $iss == "$kc/realms/$INSTANCE" ]] || die "the template's issuer $iss is not a realm $INSTANCE"
work=$(mktemp -d); chmod 700 "$work"; trap 'rm -rf "$work"' EXIT

step "Sign in as administrator"
{ if [[ -n $aclient ]]; then printf 'grant_type=client_credentials&client_id=%s&client_secret=' "$aclient"; tr -d '\n' < "$asecret" | jq -sRr @uri
  else printf 'grant_type=password&client_id=admin-cli&username=%s&password=' "$auser"; tr -d '\n' < "$apass" | jq -sRr @uri; fi; } | tr -d '\n' > "$work/b"
tok=$(pcurl -d @"$work/b" "$akc/realms/master/protocol/openid-connect/token" | jq -r '.access_token // empty')
[[ -n $tok ]] || die "administrator sign-in failed"
printf 'header = "Authorization: Bearer %s"\n' "$tok" > "$work/h"; chmod 600 "$work/h"
adm() { pcurl -K "$work/h" "$@"; }
ok "signed in"

step "Find the user in realm $INSTANCE"
q=$(jq -rn --arg v "$who" '$v|@uri')
users=$(adm "$akc/admin/realms/$INSTANCE/users?exact=true&username=$q"; )
[[ $(jq 'length' <<<"$users") == 1 ]] || users=$(adm "$akc/admin/realms/$INSTANCE/users?exact=true&email=$q")
n=$(jq 'length' <<<"$users")
(( n == 1 )) || die "$n users match '$who' in realm $INSTANCE (want exactly 1)"
id=$(jq -r '.[0].id' <<<"$users"); name=$(jq -r '.[0].username' <<<"$users")
ok "user $name ($id), enabled: $(jq -r '.[0].enabled' <<<"$users")"

if (( enable )); then
  step "Enable"
  code=$(adm -o /dev/null -w '%{http_code}' -X PUT -H 'content-type: application/json' -d '{"enabled":true}' "$akc/admin/realms/$INSTANCE/users/$id")
  [[ $code == 204 ]] || die "enabling failed ($code)"
  [[ $(adm "$akc/admin/realms/$INSTANCE/users/$id" | jq -r .enabled) == true ]] || die "user is not enabled"
  ok "enabled; Arcanum restores the connections within about 1 minute"
  journal offboard-undo "user=$id"
  exit 0
fi

step "Disable and end the sessions"
code=$(adm -o /dev/null -w '%{http_code}' -X PUT -H 'content-type: application/json' -d '{"enabled":false}' "$akc/admin/realms/$INSTANCE/users/$id")
[[ $code == 204 ]] || die "disabling failed ($code)"
code=$(adm -o /dev/null -w '%{http_code}' -X POST "$akc/admin/realms/$INSTANCE/users/$id/logout")
[[ $code == 204 ]] || die "ending the sessions failed ($code)"
[[ $(adm "$akc/admin/realms/$INSTANCE/users/$id" | jq -r .enabled) == false ]] || die "user is still enabled"
sess=$(adm "$akc/admin/realms/$INSTANCE/users/$id/sessions" | jq 'length')
[[ $sess == 0 ]] || die "$sess Keycloak sessions remain"
ok "disabled, no Keycloak session left"

if (( flush )); then
  step "Empty the session store"
  svc=${REDIS_SERVICE:-redis}
  dc exec -T "$svc" redis-cli FLUSHDB >/dev/null || die "could not empty Redis ($svc)"
  warn "every user of the instance's applications must sign in again"
fi
journal offboard "user=$id flush=$flush"
step "Done"
say "$name is disabled in realm $INSTANCE. Limits: connections suspended about 1 min; browser session 5 min;"
say "bearer JWT already issued 5 min 30 s. Delete the user later, not now (section 5.6). Undo: --enable."
