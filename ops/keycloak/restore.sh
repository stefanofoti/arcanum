#!/usr/bin/env bash
# Restore drill and restore of the central Keycloak database (WP 1.11, OP2).
#
#   ops/keycloak/restore.sh <Keycloak instance file> <backup set> [--image IMAGE] [--keep]
#       DRILL (default). Restores the set into a scratch database next to the
#       live one and starts a scratch Keycloak on it, on the Compose network
#       and not published. The live Keycloak is not touched. Times each phase.
#   ops/keycloak/restore.sh <Keycloak instance file> <backup set> --replace
#                           --actor NAME --reason TEXT --confirm <KC_NAME>
#       RESTORE. Stops Keycloak, keeps the live database aside, restores the
#       set into its place, starts Keycloak, times it.
#
# Both check afterwards that the restored database holds what state.txt of
# the set says (every realm with its users, clients, identity providers and
# credentials, and the hash of the realm signing keys), that the restored
# Keycloak publishes the same signing keys as the live one (JWKS), and, with
# a probe client, that it issues a token with the same `kid` from the same
# client secret. Same keys: every access token already issued stays valid and
# no client needs a new secret.
#
# The drill uses the image the live Keycloak runs (--image to try another,
# for an upgrade drill) with KC_START_COMMAND of the instance file.
# Exit status 0 when every check passes.
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $# -ge 2 ]] || usage
load_kc "$1"; set_dir=$(realpath "$2"); shift 2
replace=0 keep=0 image="" actor=${USER:-unknown} reason="restore drill" confirm=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --replace) replace=1; shift ;;
    --keep) keep=1; shift ;;
    --image) image=$2; shift 2 ;;
    --actor) actor=$2; shift 2 ;;
    --reason) reason=$2; shift 2 ;;
    --confirm) confirm=$2; shift 2 ;;
    -h|--help) usage ;;
    *) die "unknown argument: $1" ;;
  esac
done
if (( replace )); then
  [[ $reason != "restore drill" && -n $actor ]] || die "--actor and --reason are required"
  [[ $confirm == "$KC_NAME" ]] || die "--confirm $KC_NAME is required: this replaces the database of the central Keycloak"
fi
fail=0; bad() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=1; }
drill_db=${DB_NAME}_drill; drill_ct=$KC_NAME-restore-drill
mode=drill; (( replace )) && mode=restore
journal "restore-$mode-start" "actor=$actor reason=$reason set=$set_dir"

cleanup_drill() {
  docker rm -f "$drill_ct" >/dev/null 2>&1 || true
  (( keep )) || psql_su -d postgres -c "DROP DATABASE IF EXISTS $drill_db WITH (FORCE)" >/dev/null 2>&1 || true
}

# restore_into DATABASE: create it empty, owned by the Keycloak role, load the dump.
restore_into() {
  role_exists || die "role $DB_ROLE does not exist on this Postgres: create it with the password in $DB_PASSWORD_FILE first"
  psql_su -d postgres -c "CREATE DATABASE $1 OWNER $DB_ROLE" >/dev/null
  # as superuser, with the objects given to the Keycloak role
  dc exec -T "$POSTGRES_SERVICE" pg_restore -U "$POSTGRES_SUPERUSER" -d "$1" --no-owner --no-privileges --role="$DB_ROLE" --exit-on-error < "$set_dir/keycloak.dump"
}

wait_ct_ready() { # container, seconds
  local i; for ((i = 0; i < $2; i += 3)); do
    mgmt_get "$1" /health/ready 2>/dev/null | grep -q '"UP"' && return 0
    [[ $(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null) == true ]] || return 1
    sleep 3
  done; return 1
}

# verify_state DATABASE TARGET-HOST: the checks of the header.
verify_state() { # database, host on the Docker network, reference kids file (may be empty)
  local db=$1 host=$2 ref=$3 r got want
  diff -q "$set_dir/state.txt" <(db_state "$db") >/dev/null && ok "database equals state.txt of the set: $(grep -c '^realm' "$set_dir/state.txt") realms, $(awk '/^realm/{split($4,a,"=");n+=a[2]} END{print n+0}' "$set_dir/state.txt") users, signing keys hash $(sed -n 's/^keys //p' "$set_dir/state.txt" | cut -c1-12)" \
    || { bad "database differs from state.txt:"; diff "$set_dir/state.txt" <(db_state "$db") | sed 's/^/        /'; }
  for r in $(db_realms "$db"); do
    got=$(jwks_kids "$host" "$r" 2>/dev/null || true)
    [[ -n $got ]] || { bad "realm $r: restored Keycloak publishes no keys"; continue; }
    want=$(sed -n "s/^$r //p" "$ref" 2>/dev/null)
    if [[ -z $want ]]; then warn "realm $r: no live keys to compare with (keys: $got)"
    elif [[ $got == "$want" ]]; then ok "realm $r: same signing keys as before (kid ${got:0:12}…)"
    else bad "realm $r: signing keys differ (before $want, restored $got)"; fi
  done
  if [[ -n $PROBE_REALM && -f $PROBE_SECRET_FILE ]]; then
    got=$(probe_kid "$host" || true)
    want=$(sed -n "s/^$PROBE_REALM //p" "$ref" 2>/dev/null)
    if [[ -z $got ]]; then bad "probe client $PROBE_CLIENT ($PROBE_REALM): no token from the restored Keycloak (client secret lost?)"
    elif [[ -z $want ]]; then warn "probe client $PROBE_CLIENT issues a token (kid ${got:0:12}…); no live keys to compare with"
    elif [[ ",$want," == *",$got,"* ]]; then ok "probe client $PROBE_CLIENT issues a token with kid ${got:0:12}…, one of the keys published before"
    else bad "probe token kid $got is not among the keys published before"; fi
  fi
}

# Keys published by the live Keycloak, one line per realm: "<realm> <kid,kid>".
ref=$(mktemp); trap 'rm -f "$ref"; [[ $mode == drill ]] && cleanup_drill' EXIT
if [[ $(kc_health) == healthy ]]; then
  for r in $(db_realms "$DB_NAME"); do echo "$r $(live_jwks_kids "$r")"; done > "$ref"
else
  warn "the live Keycloak is not healthy: no reference keys to compare with"
fi

step "1. Backup set"
timer_start
"$OPS_DIR/keycloak/backup-check.sh" "$KC_FILE" "$set_dir" | sed 's/^/  /'
[[ ${PIPESTATUS[0]} == 0 ]] || die "the set does not pass its check"
timer_stop "check the set"

if (( ! replace )); then
  step "2. Restore into scratch database $drill_db"
  cleanup_drill
  timer_start; restore_into "$drill_db" || die "pg_restore failed"; timer_stop "restore the database"
  ok "dump restored ($(sql_value "SELECT pg_size_pretty(pg_database_size('$drill_db'))" "$drill_db"))"

  step "3. Scratch Keycloak on it"
  image=${image:-$(kc_image)}; [[ -n $image ]] || die "no image: the live Keycloak is not running, give --image"
  timer_start
  # shellcheck disable=SC2086
  docker run -d --name "$drill_ct" --network "$(kc_network)" \
    --env-file <(printf 'KC_DB_PASSWORD=%s\n' "$(cat "$DB_PASSWORD_FILE")") \
    -e KC_DB=postgres -e "KC_DB_URL=jdbc:postgresql://$POSTGRES_SERVICE:5432/$drill_db" -e "KC_DB_USERNAME=$DB_ROLE" \
    -e "KC_HOSTNAME=$KC_PUBLIC_URL" -e KC_PROXY_HEADERS=xforwarded -e KC_HTTP_ENABLED=true -e KC_HEALTH_ENABLED=true \
    "$image" $KC_START_COMMAND >/dev/null
  wait_ct_ready "$drill_ct" 600 || { docker logs --tail 20 "$drill_ct" 2>&1 | sed 's/^/      | /'; die "the scratch Keycloak is not ready"; }
  timer_stop "start Keycloak until ready"
  ok "$image ready on the restored database"

  step "4. Checks"
  timer_start; verify_state "$drill_db" "$drill_ct" "$ref"; timer_stop "checks"
  say ""; say "Timings:"; print_timings
  (( keep )) && say "  scratch kept: container $drill_ct, database $drill_db"
  journal restore-drill "actor=$actor set=$set_dir seconds=$TOTAL_SECONDS ok=$((1 - fail))"
  (( fail )) || write_metric "$DRILL_METRIC_FILE" keycloak_restore_drill_last_success_timestamp_seconds
else
  step "2. Stop Keycloak"
  timer_start; dc stop "$KEYCLOAK_SERVICE" >/dev/null 2>&1 || true; timer_stop "stop Keycloak"
  ok "$KEYCLOAK_SERVICE stopped"

  step "3. Database"
  timer_start
  if db_exists; then
    aside=${DB_NAME}_pre_restore_$(date -u +%Y%m%d%H%M%S)
    psql_su -d postgres -c "ALTER DATABASE $DB_NAME WITH ALLOW_CONNECTIONS false" -c "ALTER DATABASE $DB_NAME RENAME TO $aside" >/dev/null
    ok "existing database kept as $aside (drop it once the restore is checked)"
  fi
  restore_into "$DB_NAME" || die "pg_restore failed; the previous database is $aside"
  timer_stop "restore the database"
  ok "dump restored"

  step "4. Start Keycloak"
  timer_start
  dc up -d --wait "$KEYCLOAK_SERVICE" >/dev/null 2>&1 || { dc logs --tail 20 "$KEYCLOAK_SERVICE" | sed 's/^/      | /'; die "Keycloak is not ready; the previous database is ${aside:-absent}"; }
  timer_stop "start Keycloak until ready"
  ok "Keycloak ready"

  step "5. Checks"
  timer_start; verify_state "$DB_NAME" "$(dc ps --format '{{.Name}}' "$KEYCLOAK_SERVICE" | head -n 1)" "$ref"; timer_stop "checks"
  say ""; say "Timings:"; print_timings
  journal restore "actor=$actor reason=$reason set=$set_dir seconds=$TOTAL_SECONDS ok=$((1 - fail))"
  when=$(set_time "$set_dir")
  cat <<MSG

Keycloak is back at the state of $when. Everything since then is lost. Before anyone works:
  1. Users disabled after $when are enabled again.$(awk -F'\t' -v t="$when" '$1 > t && $4 == "offboard" {print "\n       " $1 " " $5}' "$OPS_LOG" 2>/dev/null || true)
     (offboardings since the backup, from this host's journal.) Disable them again (ops/offboard.sh); users created since are gone, users deleted since are back.
  2. On every instance: keep token release stopped until the Arcanum sync has run on the restored Keycloak
     (arcanum admin release pause; until WP 2.10b, keep the callers stopped as ops/restore.sh does), then check
     and resume. Each backend runs its orphan check (OP7).
  3. Keycloak sessions of the lost window are gone: users sign in again. Drop the aside database once checked.
MSG
fi
(( TOTAL_SECONDS <= RTO_MINUTES * 60 )) && ok "restore time $((TOTAL_SECONDS / 60)) min $((TOTAL_SECONDS % 60)) s is within the RTO of $RTO_MINUTES min (OP2; production adds fetching and decrypting the off-host backup)" \
  || bad "restore time $((TOTAL_SECONDS / 60)) min is over the RTO of $RTO_MINUTES min"
exit "$fail"
