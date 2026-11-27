#!/usr/bin/env bash
# Rotation of the master key of one instance (design section 4.7, WP 2.17).
#
#   ops/rotate-key.sh <instance file> prepare  --actor NAME --reason TEXT
#   ops/rotate-key.sh <instance file> activate --actor NAME --reason TEXT
#   ops/rotate-key.sh <instance file> retire   --actor NAME --reason TEXT
#
# The Compose file belongs to the instance's project, so the operator adds and
# removes the mount of a key version by hand; each step checks the mount and
# prints the lines to change.
#
# prepare   generates version n+1 next to the active version's secret file,
#           hands a copy to custody and compares fingerprints. Changes nothing
#           Arcanum reads. Then add the printed lines to the Compose file:
#           a mount of a file that exists is harmless while no value names it.
# activate  checks the mount, adds n+1 to MASTER_KEY_VERSIONS, makes it
#           ACTIVE_MASTER_KEY in the values file, runs -check-config and
#           recreates Arcanum; if it is not ready, the values file is put back.
#           New data keys are wrapped with n+1; the re-wrap job moves the old
#           rows within minutes (`arcanum admin keys status`).
# retire    once no row uses an older version: remove its mount from the
#           Compose file first (the step prints the lines and refuses until it
#           is gone), then this step drops it from MASTER_KEY_VERSIONS,
#           recreates Arcanum, destroys its host file and marks its custody
#           entry retired. The custody copy stays until the oldest backup that
#           uses it has expired (section 4.7, key-custody.md); backup-check.sh
#           checks that custody still holds every version a backup uses.
#
# After a key compromise, follow the runbook in ops/README.md (E8): release
# pause and the client secrets come first.
source "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $# -ge 2 ]] || usage
load_instance "$1"; cmd=$2; shift 2
actor="" reason=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --actor)  actor=$2; shift 2 ;;
    --reason) reason=$2; shift 2 ;;
    -h|--help) usage ;;
    *) die "unknown argument: $1" ;;
  esac
done
[[ $cmd == prepare || $cmd == activate || $cmd == retire ]] || usage
[[ -n $actor && -n $reason ]] || die "--actor and --reason are required"
[[ -f $VALUES_FILE ]] || die "no values file: $VALUES_FILE (is the instance onboarded?)"

value_of() { sed -n "s/^$1=//p" "$VALUES_FILE" | tail -n 1 | tr -d ' '; }
set_value() { # name, value: replaces the line, or appends it
  if grep -q "^$1=" "$VALUES_FILE"; then sed -i "s/^$1=.*/$1=$2/" "$VALUES_FILE"; else echo "$1=$2" >> "$VALUES_FILE"; fi
}
active=$(value_of ACTIVE_MASTER_KEY)
versions=$(value_of MASTER_KEY_VERSIONS | tr ',' '\n' | sort -n | tr '\n' ' ')
[[ $active =~ ^[0-9]+$ ]] || die "ACTIVE_MASTER_KEY is not a number in $VALUES_FILE"
highest=$(tr ' ' '\n' <<<"$versions" | sed '/^$/d' | tail -n 1)
active_file=$(secret_file_for "arcanum_master_v$active")
[[ -n $active_file ]] || die "the Compose file mounts no arcanum_master_v$active for $ARCANUM_SERVICE"
# The name of the next version's file and Compose secret follow the active one's.
active_source=$(dc config --format json | jq -r --arg s "$ARCANUM_SERVICE" --arg t "arcanum_master_v$active" \
  '.services[$s].secrets[] | select((.target // .source) == $t) | .source')

mount_lines() { # version
  local src=${active_source%v"$active"}v$1 file=${active_file%v"$active"}v$1
  say "  under the top-level secrets:"
  say "    $src: { file: ${file#"$COMPOSE_DIR"/} }"
  say "  under services.$ARCANUM_SERVICE.secrets:"
  say "    - { source: $src, target: arcanum_master_v$1 }"
}

recreate_or_put_back() { # saved values file
  local out
  if ! out=$(dc run --rm --no-deps -T "$ARCANUM_SERVICE" -config /etc/arcanum/arcanum.yaml -check-config 2>&1); then
    cp "$1" "$VALUES_FILE"; die "-check-config failed, values file put back: $(tail -n 1 <<<"$out")"
  fi
  ok "-check-config: $(tail -n 1 <<<"$out")"
  if dc up -d --no-deps --wait "$ARCANUM_SERVICE" >/dev/null 2>&1; then
    ok "$ARCANUM_SERVICE ready"
  else
    warn "$ARCANUM_SERVICE not ready: $(dc logs --tail 5 "$ARCANUM_SERVICE" 2>&1 | tail -n 5)"
    cp "$1" "$VALUES_FILE"
    dc up -d --no-deps --wait "$ARCANUM_SERVICE" >/dev/null 2>&1 || true
    die "values file put back; $ARCANUM_SERVICE is $(health)"
  fi
}

keys_status() { dc exec -T "$ARCANUM_SERVICE" arcanum admin keys status; }

say "Master key of instance $INSTANCE: active v$active, versions $versions($ARCANUM_SERVICE)"
case $cmd in

prepare)
  next=$((highest + 1))
  file=${active_file%v"$active"}v$next
  step "Prepare v$next"
  custody_has "$next" && die "custody already holds v$next of $INSTANCE: prepare ran already, run activate"
  [[ ! -e $file ]] || die "$file exists already"
  [[ $file == "$SECRETS_DIR"/* ]] || die "$file is outside $SECRETS_DIR"
  (umask 077; openssl rand -hex 32 > "$file"); chmod 644 "$file"   # read by the service user in the container
  custody_put "$next" "$file"
  ok "generated v$next ($file), fingerprint $(fingerprint "$file"); copy in custody, compared"
  journal key-prepare "actor=$actor reason=$reason version=$next fingerprint=$(fingerprint "$file")"
  step "Next: add to the Compose file of $INSTANCE, then run activate"
  mount_lines "$next"
  ;;

activate)
  next=$((highest + 1))
  step "Activate v$next"
  custody_has "$next" || die "custody holds no v$next: run prepare first"
  mounted=$(secret_file_for "arcanum_master_v$next")
  if [[ -z $mounted ]]; then say "The Compose file does not mount v$next yet. Add:"; mount_lines "$next"; die "mount missing"; fi
  [[ -s $mounted ]] || die "the mounted file $mounted is missing or empty"
  [[ $(fingerprint "$mounted") == "$(sed -n 's/^fingerprint=//p' "$(custody_entry "$next").meta")" ]] \
    || die "$mounted does not match the custody entry of v$next"
  ok "Compose mounts v$next from $mounted, same key as custody"
  saved=$(mktemp); cp "$VALUES_FILE" "$saved"; trap 'rm -f "$saved"' EXIT
  set_value MASTER_KEY_VERSIONS "$(printf '%s\n' $versions "$next" | sort -nu | paste -sd,)"
  set_value ACTIVE_MASTER_KEY "$next"
  ok "values file: ACTIVE_MASTER_KEY=$next, MASTER_KEY_VERSIONS=$(value_of MASTER_KEY_VERSIONS)"
  recreate_or_put_back "$saved"
  journal key-activate "actor=$actor reason=$reason version=$next"
  keys_status | sed 's/^/  /'
  say "The re-wrap job moves the old rows in rounds of a minute. Run retire when keys status shows no row on an older version."
  ;;

retire)
  step "Retire every version older than v$active"
  old=$(tr ' ' '\n' <<<"$versions" | awk -v a="$active" '$1 != "" && $1 < a')
  [[ -n $old ]] || { ok "only v$active is configured: nothing to retire"; exit 0; }
  st=$(keys_status) || die "arcanum admin keys status failed"
  for v in $old; do
    rows=$(sed -n "s/^  v$v: \([0-9]*\) row.*/\1/p" <<<"$st")
    [[ -z $rows || $rows == 0 ]] || die "v$v still wraps $rows row(s): wait for the re-wrap job (arcanum admin keys status)"
  done
  grep -q "re-wrap: nothing left" <<<"$st" || die "re-wrap not finished: $(grep re-wrap <<<"$st")"
  ok "no row on $(echo $old | sed 's/\([0-9]\+\)/v\1/g')"
  declare -A host_file=()
  for v in $old; do
    host_file[$v]=${active_file%v"$active"}v$v
    if [[ -n $(secret_file_for "arcanum_master_v$v") ]]; then
      say "The Compose file still mounts v$v. Remove:"; mount_lines "$v"; die "remove the mount of v$v, then run retire again"
    fi
  done
  ok "the Compose file mounts none of them"
  saved=$(mktemp); cp "$VALUES_FILE" "$saved"; trap 'rm -f "$saved"' EXIT
  set_value MASTER_KEY_VERSIONS "$active"
  ok "values file: MASTER_KEY_VERSIONS=$active"
  recreate_or_put_back "$saved"
  for v in $old; do
    f=${host_file[$v]}
    [[ -z $(file_shared_with "$f") ]] || { warn "$f is mounted by another service: kept"; continue; }
    destroy "$f"; ok "destroyed the host copy of v$v ($f)"
    if custody_has "$v"; then custody_retire "$v"; ok "custody entry v$v marked retired: destroy it when the oldest backup that uses it has expired"; fi
  done
  journal key-retire "actor=$actor reason=$reason versions=$(echo $old | tr ' ' ',') active=$active"
  keys_status | sed 's/^/  /'
  ;;
esac
