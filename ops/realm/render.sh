#!/usr/bin/env bash
# Render a realm file from the realm template (design WP 1.2).
#
#   ops/realm/render.sh <values.json> [--secrets-dir DIR] [--placeholders]
#
# Prints the realm representation on stdout. Client secrets are read from
# DIR/kc_<realm>_<client id> and identity-provider secrets from
# DIR/kc_<realm>_idp_<alias> (never from a command line). With --placeholders a
# missing secret becomes ${KC_<REALM>_<CLIENT>_SECRET}, for Keycloak's own
# start-up import (the prototype); without it a missing secret is an error.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
die() { echo "render.sh: $*" >&2; exit 1; }
[[ $# -ge 1 ]] || die "usage: render.sh <values.json> [--secrets-dir DIR] [--placeholders]"
values=$1; shift
dir= ph=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --secrets-dir) dir=$2; shift 2 ;;
    --placeholders) ph=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done
[[ -f $values ]] || die "no such file: $values"
realm=$(jq -er '.realm' "$values") || die "$values: no realm"
[[ $realm =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "realm name not allowed: $realm"
jq -e '(.applications|type=="array") and (.callers|type=="array") and (.identityProviders|type=="array")' "$values" >/dev/null \
  || die "$values: applications, callers and identityProviders must be arrays"
jq -e '.allowlist == null or (.allowlist.role | type == "string" and test("^[a-z0-9][a-z0-9-]*$"))' "$values" >/dev/null \
  || die "$values: allowlist.role must be a role name (lower case, digits, hyphens)"

up() { echo "$1" | tr 'a-z-' 'A-Z_'; }
ids=$(jq -r '[(.applications[].id), (.applications[] | select(.native) | .id + "-login"), (.applications[] | select(.native.userState) | .id + "-user-state"), (.callers[].id), "arcanum-sync"] | .[]' "$values")
idps=$(jq -r '.identityProviders[].alias' "$values")
args=(); expr='{}'; i=0
add() { # key, file-or-placeholder
  local key=$1 file=$2 ph_name=$3
  if [[ -n $dir && -s $dir/$file ]]; then
    args+=(--rawfile "s$i" "$dir/$file"); expr="$expr + {(\$k$i): (\$s$i | rtrimstr(\"\\n\"))}"
    args+=(--arg "k$i" "$key")
  elif (( ph )); then
    args+=(--arg "k$i" "$key" --arg "s$i" "\${$ph_name}"); expr="$expr + {(\$k$i): \$s$i}"
  else
    die "no secret file $dir/$file (or use --placeholders)"
  fi
  i=$((i+1))
}
for id in $ids; do add "$id" "kc_${realm}_${id}" "KC_$(up "$realm")_$(up "$id")_SECRET"; done
for a in $idps; do
  # An identity provider whose values already carry a clientSecret needs no file.
  jq -e --arg a "$a" '.identityProviders[] | select(.alias==$a) | .config.clientSecret' "$values" >/dev/null 2>&1 && continue
  add "idp:$a" "kc_${realm}_idp_${a}" "KC_$(up "$realm")_IDP_$(up "$a")_SECRET"
done
jq -S -n "${args[@]}" --slurpfile v "$values" "($expr) as \$secrets | \$v[0] | $(cat "$here/template.jq")"
