#!/usr/bin/env bash
# Move the central Keycloak to a release (WP 1.11, design decision 22).
#
#   ops/keycloak/upgrade.sh <Keycloak instance file> <image:tag> --actor NAME --reason TEXT
#                           [--post-check COMMAND]
#
# Steps:
#   1. the image exists, with an explicit release tag (never latest);
#   2. the current state is recorded: realms, users, clients, signing keys;
#   3. a backup set is taken and checked (always: the new release migrates the
#      database when it starts, and there is no schema downgrade);
#   4. the scratch drill of restore.sh is run on that set WITH THE NEW IMAGE: it
#      starts the new release on a copy of the data, so a failing migration is
#      found while the live Keycloak still runs;
#   5. IMAGE_VAR is set, Keycloak is recreated and waited for;
#   6. the state must equal the one of step 2 and the signing keys must be the
#      same; then the post-check runs (POST_UPGRADE_CHECK of the instance file,
#      at least the refresh-nonce test: `prototype/scripts/t-refresh-nonce.sh`),
#      run from COMPOSE_DIR.
# If step 5 or 6 fails, the upgrade is rolled back by RESTORING the set of
# step 3 under the old image. Putting the old image back is not enough: the new
# release has already migrated the database.
# Upgrade one minor release at a time, read the migration guide first, and run
# the whole procedure on the staging Keycloak (README, "Upgrade").
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $# -ge 2 ]] || usage
load_kc "$1"; image=$2; shift 2
actor="" reason="" postcheck=$POST_UPGRADE_CHECK
while [[ $# -gt 0 ]]; do
  case $1 in
    --actor) actor=$2; shift 2 ;;
    --reason) reason=$2; shift 2 ;;
    --post-check) postcheck=$2; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[[ -n $actor && -n $reason ]] || die "--actor and --reason are required"
tag=${image##*:}
[[ $image == *:* && $tag != latest && $tag != */* ]] || die "give an explicit release tag, not latest: $image"
[[ $(kc_health) == healthy ]] || die "Keycloak is not healthy: fix that before an upgrade"
prev_image=$(kc_image); [[ $prev_image != "$image" ]] || { ok "already on $image"; exit 0; }
journal upgrade-start "actor=$actor reason=$reason from=$prev_image to=$image"
timer_start

step "1. Image $image"
docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null || die "image $image not found"
ok "image present; running now: $prev_image"

step "2. State before"
ref=$(mktemp); trap 'rm -f "$ref"' EXIT
for r in $(db_realms "$DB_NAME"); do echo "$r $(live_jwks_kids "$r")"; done > "$ref"
before=$(db_state "$DB_NAME"); ok "$(grep -c '^realm' <<<"$before") realms recorded, keys of each realm recorded"

step "3. Backup"
out=$("$OPS_DIR/keycloak/backup.sh" "$KC_FILE") || { sed 's/^/  /' <<<"$out"; die "backup failed"; }
set_dir=$(sed -n 's/^backup set: //p' <<<"$out"); ok "backup set $set_dir"

step "4. Drill with the new image, on a copy"
if out=$("$OPS_DIR/keycloak/restore.sh" "$KC_FILE" "$set_dir" --image "$image" --actor "$actor" 2>&1); then
  grep -E 'ready on the restored|same signing' <<<"$out" | sed 's/^/  /' | head -n 2
else
  sed 's/^/      | /' <<<"$out" | tail -n 25; die "the new release does not start on a copy of the data, or its checks fail; nothing was changed"
fi
ok "the new release starts on a copy of the data"

set_image() { # value, or empty to remove the line
  local tmp; tmp=$(mktemp); touch "$IMAGE_ENV_FILE"
  grep -v "^$IMAGE_VAR=" "$IMAGE_ENV_FILE" > "$tmp" || true
  [[ -n $1 ]] && echo "$IMAGE_VAR=$1" >> "$tmp"
  cat "$tmp" > "$IMAGE_ENV_FILE"; rm -f "$tmp"   # keeps the file's mode
}
prev_line=$(sed -n "s/^$IMAGE_VAR=//p" "$IMAGE_ENV_FILE" 2>/dev/null | tail -n 1)

rollback() {
  warn "$1"
  step "Rollback: restore $set_dir under $prev_image"
  set_image "$prev_line"
  "$OPS_DIR/keycloak/restore.sh" "$KC_FILE" "$set_dir" --replace --actor "$actor" --reason "rollback of the upgrade to $image" --confirm "$KC_NAME" | sed 's/^/  /' || true
  journal upgrade-rollback "actor=$actor to=$image back_to=$prev_image: $1"
  die "rolled back to $prev_image ($1)"
}

step "5. Switch"
set_image "$image"
dc up -d --wait "$KEYCLOAK_SERVICE" >/dev/null 2>&1 || rollback "Keycloak is not ready on $image"
[[ $(kc_image) == "$image" ]] || rollback "Keycloak did not take the image $image"
ok "Keycloak ready on $image"

step "6. Checks"
[[ $(db_state "$DB_NAME") == "$before" ]] || rollback "the state differs from before the upgrade"
ok "realms, users, clients, credentials and signing-key hash unchanged"
for r in $(db_realms "$DB_NAME"); do
  [[ $(live_jwks_kids "$r") == "$(sed -n "s/^$r //p" "$ref")" ]] || rollback "realm $r publishes other signing keys"
done
ok "every realm publishes the same signing keys"
if [[ -n $postcheck ]]; then
  say "  post-check: $postcheck"
  out=$(cd "$COMPOSE_DIR" && bash -c "$postcheck" 2>&1) && ok "post-check passed" || { sed 's/^/      | /' <<<"$out" | tail -n 15; rollback "the post-check failed"; }
else
  warn "no post-check set (POST_UPGRADE_CHECK): at least run the refresh-nonce test by hand"
fi
journal upgrade "actor=$actor reason=$reason from=$prev_image to=$image"
timer_stop upgrade
say "upgraded $prev_image -> $image in $(( $(date +%s) - _t0 )) s; set $set_dir kept until the release has run a week"
