#!/usr/bin/env bash
# E3: move the Arcanum of one instance to a release (design WP 2.17, R27).
#
#   ops/upgrade.sh <instance file> <image:tag> [--actor NAME --reason TEXT]
#
# One image tag per release, the same on every instance; the tag is the
# release, and `arcanum -version` inside the image must print it. Instances
# are upgraded one at a time, the shared instance first; a dedicated instance
# follows only once the shared one has run the release without trouble
# (ops/README.md, "Upgrade"). Before an upgrade, the instance's last backup must
# be recent: a release may migrate the database, and there is no downgrade
# of the schema.
#
# Steps: the image exists and carries the release; `-check-config` passes with
# the new image on this instance's configuration; IMAGE_VAR is set in
# IMAGE_ENV_FILE; Arcanum is recreated and must be ready on the new release.
# If it is not, the previous image is put back.
source "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $# -ge 2 ]] || usage
load_instance "$1"; image=$2; shift 2
actor=${USER:-unknown} reason=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --actor) actor=$2; shift 2 ;;
    --reason) reason=$2; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
tag=${image##*:}
[[ $image == *:* && $tag != latest && $tag != */* ]] || die "give an explicit release tag, not latest: $image"

step "Release $image for $INSTANCE"
docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null || die "image $image not found"
label=$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$image")
inner=$(docker run --rm "$image" -version)
[[ $label == "$tag" && $inner == "$tag" ]] || die "image $image says release '$inner' (label '$label'), not $tag"
ok "image carries release $tag"
prev_image=$(running_image || true); prev_version=$(running_version || true)
say "  running now: ${prev_image:-none} (release ${prev_version:-?})"
[[ $prev_image != "$image" ]] || { ok "already on $image"; exit 0; }

set_image() { # value, or empty to remove the line
  local tmp; tmp=$(mktemp); touch "$IMAGE_ENV_FILE"
  grep -v "^$IMAGE_VAR=" "$IMAGE_ENV_FILE" > "$tmp" || true
  [[ -n $1 ]] && echo "$IMAGE_VAR=$1" >> "$tmp"
  cat "$tmp" > "$IMAGE_ENV_FILE"; rm -f "$tmp"   # keeps the file's mode
}
prev_line=$(sed -n "s/^$IMAGE_VAR=//p" "$IMAGE_ENV_FILE" 2>/dev/null | tail -n 1)

out=$(env "$IMAGE_VAR=$image" docker compose --project-directory "$COMPOSE_DIR" -f "$COMPOSE_FILE_PATH" \
      run --rm --no-deps -T "$ARCANUM_SERVICE" -config /etc/arcanum/arcanum.yaml -check-config 2>&1) \
  || die "-check-config with $image failed: $out"
ok "-check-config with $image on this instance: $(tail -n 1 <<<"$out")"

set_image "$image"
if dc up -d --no-deps --wait "$ARCANUM_SERVICE" >/dev/null 2>&1 && [[ $(running_version) == "$tag" ]]; then
  ok "$ARCANUM_SERVICE ready on release $(running_version) ($(running_image))"
  journal upgrade "actor=$actor reason=$reason from=${prev_image:-none} to=$image"
else
  warn "$ARCANUM_SERVICE not ready on $image: $(dc logs --tail 5 "$ARCANUM_SERVICE" 2>&1 | tail -n 5)"
  set_image "$prev_line"
  dc up -d --no-deps --wait "$ARCANUM_SERVICE" >/dev/null 2>&1 || true
  journal upgrade-rolled-back "actor=$actor reason=$reason to=$image back=${prev_image:-none}"
  die "rolled back to ${prev_image:-the default image} (release $(running_version || echo '?')); if the new release migrated the database, restore the backup taken before the upgrade"
fi
