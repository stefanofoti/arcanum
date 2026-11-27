#!/usr/bin/env bash
# Create a realm from the realm template in a running Keycloak (design WP 1.2).
#
#   ops/realm/create.sh <values.json> --keycloak URL --secrets-dir DIR
#       ( --admin-client ID --admin-secret-file F | --admin-user U --admin-password-file F )
#       [--admin-url URL] [--generate-secrets] [--curl-arg ARG]...
#   --admin-url: where the master realm and /admin are served, if apart from --keycloak.
#
# Renders the realm (render.sh), creates it through the admin API, then checks it:
# the realm answers as its own issuer, the sync client gets a token with the
# kc-admin-api scope, every caller token carries the audience arcanum, every
# application client carries its audience mapper, the first-broker-login flow
# has no linking step; with an allowlist, the gate after every federated login and
# the role in the native grant's tokens. Fails, creating nothing, if the realm exists already.
#
# Secrets are read from files and sent in the request body from a temporary file
# in a mode-700 directory, never on a command line. With --generate-secrets the
# missing client secrets (not the identity providers') are generated into DIR.
# Administrator sign-in: a client of the master realm with client credentials
# (production: the administrators have MFA, so scripts use a client), or the
# admin-cli password grant (prototype).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
die() { echo "create.sh: $*" >&2; exit 1; }
ok()  { printf '  ok   %s\n' "$*"; }
[[ $# -ge 1 ]] || die "usage: see the header of $0"
values=$1; shift
kc= akc= dir= aclient= asecret= auser= apass= gen=0; curlargs=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --keycloak) kc=${2%/}; shift 2 ;;
    --admin-url) akc=${2%/}; shift 2 ;;
    --secrets-dir) dir=$2; shift 2 ;;
    --admin-client) aclient=$2; shift 2 ;;
    --admin-secret-file) asecret=$2; shift 2 ;;
    --admin-user) auser=$2; shift 2 ;;
    --admin-password-file) apass=$2; shift 2 ;;
    --generate-secrets) gen=1; shift ;;
    --curl-arg) curlargs+=("$2"); shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[[ -n $kc && -n $dir ]] || die "--keycloak and --secrets-dir are required"
akc=${akc:-$kc}
if [[ -n $aclient ]]; then [[ -r $asecret ]] || die "--admin-secret-file unreadable"
elif [[ -n $auser ]]; then [[ -r $apass ]] || die "--admin-password-file unreadable"
else die "give --admin-client or --admin-user"; fi
realm=$(jq -er .realm "$values")

work=$(mktemp -d); chmod 700 "$work"; trap 'rm -rf "$work"' EXIT
curl_() { curl -sS "${curlargs[@]}" "$@"; }
form() { # fields in a file, sent as a curl --data @file body; prints the access token. Tries 3 times, 2 s apart (a new realm on a slow host), and says why when it fails
  local i r t
  for i in 1 2 3; do
    r=$(curl_ -d @"$1" "$2" || true); t=$(jq -r '.access_token // empty' <<<"$r" 2>/dev/null || true)
    [[ -n $t ]] && { printf '%s\n' "$t"; return 0; }
    sleep 2
  done
  printf '  token request failed: %s\n' "$(head -c 300 <<<"$r")" >&2; return 0; }

# Client secrets that do not exist yet.
mkdir -p "$dir"; chmod 700 "$dir"
if (( gen )); then
  for id in $(jq -r '[(.applications[].id), (.applications[] | select(.native) | .id + "-login"), (.applications[] | select(.native.userState) | .id + "-user-state"), (.callers[].id), "arcanum-sync"] | .[]' "$values"); do
    f=$dir/kc_${realm}_$id
    [[ -s $f ]] || { (umask 077; openssl rand -hex 24 | tr -d '\n' > "$f"); echo "  generated secret file $f"; }
  done
fi
"$here/render.sh" "$values" --secrets-dir "$dir" > "$work/realm.json" || die "render failed"

# Administrator token.
if [[ -n $aclient ]]; then
  { printf 'grant_type=client_credentials&client_id=%s&client_secret=' "$aclient"; jq -sRr @uri "$asecret" | tr -d '\n'; } > "$work/b"
else
  { printf 'grant_type=password&client_id=admin-cli&username=%s&password=' "$auser"; jq -sRr @uri "$apass" | tr -d '\n'; } > "$work/b"
fi
tok=$(form "$work/b" "$akc/realms/master/protocol/openid-connect/token")
[[ -n $tok ]] || die "administrator sign-in failed"
printf 'header = "Authorization: Bearer %s"\n' "$tok" > "$work/h"; chmod 600 "$work/h"
adm() { curl_ -K "$work/h" "$@"; }

code=$(adm -o /dev/null -w '%{http_code}' "$akc/admin/realms/$realm")
[[ $code == 404 ]] || die "realm $realm exists already or the admin API answered $code"
code=$(adm -o "$work/out" -w '%{http_code}' -X POST -H 'content-type: application/json' --data @"$work/realm.json" "$akc/admin/realms")
[[ $code == 201 ]] || die "creating the realm failed ($code): $(head -c 300 "$work/out")"
ok "realm $realm created"

# Checks. On failure the realm is left for inspection; delete it by hand.
iss=$(curl_ "$kc/realms/$realm/.well-known/openid-configuration" | jq -r .issuer)
[[ $iss == "$kc/realms/$realm" ]] || die "realm answers as $iss"
ok "realm answers as its own issuer"
svc() { # client id: access token payload as JSON
  { printf 'grant_type=client_credentials&client_id=%s&client_secret=' "$1"; jq -sRr @uri "$dir/kc_${realm}_$1" | tr -d '\n'; } > "$work/c"
  local t; t=$(form "$work/c" "$kc/realms/$realm/protocol/openid-connect/token"); [[ -n $t ]] || return 1
  # jq decodes base64url without padding; `base64 -d` exits 1 on it, depending on the token's length
  jq -rR 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | @base64d' <<<"$t"; }
p=$(svc arcanum-sync) || die "arcanum-sync got no token"
jq -e '.scope | contains("kc-admin-api")' <<<"$p" >/dev/null || die "arcanum-sync token lacks scope kc-admin-api"
ok "arcanum-sync token, scope kc-admin-api"
for c in $(jq -r '.callers[].id' "$values"); do
  p=$(svc "$c") || die "caller $c got no token"
  jq -e '(.aud | if type=="array" then . else [.] end) | index("arcanum")' <<<"$p" >/dev/null || die "caller $c: audience arcanum missing"
done
ok "every caller token carries audience arcanum"
adm "$akc/admin/realms/$realm/clients" > "$work/clients.json"
while IFS=$'\t' read -r id aud; do
  jq -e --arg id "$id" --arg aud "$aud" '.[] | select(.clientId==$id) | .protocolMappers | (map(.config["included.custom.audience"]) | index($aud)) != null and (map(.protocolMapper) | index("oidc-nonce-backwards-compatible-mapper")) != null' "$work/clients.json" >/dev/null \
    || die "client $id lacks its audience or nonce mapper"
done < <(jq -r '.applications[] | [.id, .audience] | @tsv' "$values")
ok "application clients carry audience and nonce mappers"
adm "$akc/admin/realms/$realm/authentication/flows" | jq -e '.[] | select(.alias=="first broker login, no e-mail linking")' >/dev/null || die "first-broker-login flow missing"
adm "$akc/admin/realms/$realm" | jq -e '.firstBrokerLoginFlow=="first broker login, no e-mail linking" and .webAuthnPolicyPasswordlessPasskeysEnabled==true and .accessTokenLifespan==300' >/dev/null || die "realm settings wrong"
ok "first-broker-login flow without linking, passkeys, 5-minute access tokens"
adm "$akc/admin/realms/$realm" | jq -e '.bruteForceProtected==true and .eventsEnabled==true and .revokeRefreshToken==true' >/dev/null || die "realm lacks brute-force protection, events or refresh-token revocation"
adm "$akc/admin/realms/$realm/clients" | jq -e '(map(select(.clientId=="admin-cli")) | all(.directAccessGrantsEnabled==false)) and (map(select(.clientId=="account" or .clientId=="account-console")) | all(.enabled==false))' >/dev/null \
  || die "admin-cli still accepts password grants, or the account console is enabled"
ok "brute-force protection, events, refresh tokens used once, no password grant on admin-cli, no account console"
adm "$akc/admin/realms/$realm" | jq -e '.offlineSessionMaxLifespanEnabled==true and .offlineSessionMaxLifespan > 0' >/dev/null || die "offline sessions have no maximum lifespan"
while IFS=$'\t' read -r id off; do
  adm "$akc/admin/realms/$realm/clients" | jq -e --arg id "$id" --argjson off "$off" '.[] | select(.clientId==$id)
      | (.defaultClientScopes | index("basic") and index("email") and index("profile"))
        and ((.optionalClientScopes | index("offline_access")) != null) == $off' >/dev/null \
    || die "client $id: default scopes missing, or offline_access not as offlineSessions says"
done < <(jq -r '.applications[] | [.id, (.offlineSessions == true)] | @tsv' "$values")
ok "offline sessions bounded; offline_access only for the applications with offlineSessions"

# The allowlist (decision 55).
role=$(jq -r '.allowlist.role // empty' "$values")
if [[ -n $role ]]; then
  adm "$akc/admin/realms/$realm/roles/$role" | jq -e --arg r "$role" '.name==$r' >/dev/null || die "allowlist role $role missing"
  adm "$akc/admin/realms/$realm/roles/default-roles-$realm/composites/realm" | jq -e --arg r "$role" 'map(.name) | index($r) == null' >/dev/null \
    || die "allowlist role $role is a default role: every new user would hold it"
  adm "$akc/admin/realms/$realm/authentication/flows/allowlist%20gate/executions" > "$work/gate.json"
  jq -e '[.[] | {level, requirement, p: (.providerId // "flow")}] == [
      {level: 0, requirement: "CONDITIONAL", p: "flow"},
      {level: 1, requirement: "REQUIRED", p: "conditional-user-role"},
      {level: 1, requirement: "REQUIRED", p: "deny-access-authenticator"},
      {level: 0, requirement: "REQUIRED", p: "allow-access-authenticator"}]' "$work/gate.json" >/dev/null \
    || die "flow \"allowlist gate\" is not: a conditional sub-flow (role condition, Deny access), then Allow access"
  cfg=$(jq -r '.[] | select(.providerId=="conditional-user-role") | .authenticationConfig // empty' "$work/gate.json")
  [[ -n $cfg ]] || die "the role condition of \"allowlist gate\" has no configuration"
  adm "$akc/admin/realms/$realm/authentication/config/$cfg" | jq -e --arg r "$role" '.config.condUserRole==$r and .config.negate=="true"' >/dev/null \
    || die "the role condition of \"allowlist gate\" does not test for a missing $role"
  ok "flow \"allowlist gate\": Deny access when the user lacks $role, which is no default role"
  for a in $(jq -r '.identityProviders[].alias' "$values"); do
    adm "$akc/admin/realms/$realm/identity-provider/instances/$a" | jq -e '.postBrokerLoginFlowAlias=="allowlist gate"' >/dev/null \
      || die "identity provider $a: post-login flow is not \"allowlist gate\""
  done
  ok "every identity provider runs \"allowlist gate\" after each login"
  for app in $(jq -r '.applications[] | select(.native) | .id' "$values"); do
    cid=$(jq -r --arg id "$app-login" '.[] | select(.clientId==$id) | .id' "$work/clients.json")
    adm "$akc/admin/realms/$realm/clients/$cid/scope-mappings/realm" | jq -e --arg r "$role" 'map(.name) == [$r]' >/dev/null \
      || die "client $app-login: its realm scope mappings are not exactly $role"
    ok "client $app-login: grant tokens carry $role when the user holds it"
  done
fi

# Native apps with a platform sign-in (design section 5.8).
for app in $(jq -r '.applications[] | select(.native) | .id' "$values"); do
  jq -e --arg id "$app-login" '.[] | select(.clientId==$id) | .publicClient==false and .standardFlowEnabled==false
    and .attributes["oauth2.jwt.authorization.grant.enabled"]=="true" and (.attributes["oauth2.jwt.authorization.grant.audience"] // "")==""' \
    "$work/clients.json" >/dev/null || die "client $app-login: not a confidential grant-only client, or has a custom audience"
  ok "client $app-login: JWT Authorization Grant only, no custom audience"
done
for a in $(jq -r '[.applications[] | select(.native) | (.native.identityProviders // ["google"])[]] | unique | .[]' "$values"); do
  adm "$akc/admin/realms/$realm/identity-provider/instances/$a" | jq -e '.config | .jwtAuthorizationGrantEnabled=="true"
    and .jwtAuthorizationGrantMaxAllowedAssertionExpiration=="300" and .allowClientIdAsAudience=="true"' >/dev/null \
    || die "identity provider $a: JWT Authorization Grant settings wrong"
  ok "identity provider $a: JWT Authorization Grant, assertions at most 300 s old, its own client id as audience"
done
for app in $(jq -r '.applications[] | select(.native.userState) | .id' "$values"); do
  c=$app-user-state
  { printf 'grant_type=client_credentials&client_id=%s&client_secret=' "$c"; jq -sRr @uri "$dir/kc_${realm}_$c" | tr -d '\n'; } > "$work/c"
  t=$(form "$work/c" "$kc/realms/$realm/protocol/openid-connect/token")
  [[ -n $t ]] || die "$c got no token"
  code=$(curl_ -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $t" "$akc/admin/realms/$realm/users?max=1")
  [[ $code == 200 ]] || die "$c cannot read users (HTTP $code)"
  code=$(curl_ -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $t" -H 'content-type: application/json' \
    -d '{"username":"must-not-exist"}' "$akc/admin/realms/$realm/users")
  [[ $code == 403 ]] || die "$c can create users (HTTP $code)"
  ok "client $c reads users and cannot create them"
done
echo "realm $realm ready"
