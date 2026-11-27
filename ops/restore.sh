#!/usr/bin/env bash
# E2: restore the Arcanum database of one instance from a backup set, with
# the master keys from custody (design OP2, WP 2.17). Also the restore drill.
#
#   ops/restore.sh <instance file> <backup set directory> --actor NAME --reason TEXT
#                  --confirm <instance> [--replace-existing]
#
# Steps:
#   1. ops/backup-check.sh on the set;
#   2. the instance's callers (CALLER_SERVICES) and Arcanum are stopped;
#   3. each master-key version of the template comes from custody into the
#      instance's secret file; a key file already there must match custody;
#   4. the database is recreated and the dump restored into it, owned by the
#      Arcanum role (created if missing, with the instance's password file);
#      an existing database is kept aside as <db>_pre_restore_<time> only with
#      --replace-existing, otherwise the script stops;
#   5. Arcanum starts; it must be ready, every row's key version must be
#      loaded, and the connection count must match the dump;
#   6. RELEASE PAUSE. `arcanum admin release pause` for the whole instance, so
#      that no token is released until the operator has checked the restored
#      state (connections revoked or reconnected after the backup point). The
#      callers also stay stopped: the operator moves their event cursors back
#      before they run. The script prints the checks and the command that
#      closes the step (`arcanum admin release resume`).
source "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $# -ge 2 ]] || usage
load_instance "$1"; set_dir=$(realpath "$2"); shift 2
actor="" reason="" confirm="" replace=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --actor) actor=$2; shift 2 ;;
    --reason) reason=$2; shift 2 ;;
    --confirm) confirm=$2; shift 2 ;;
    --replace-existing) replace=1; shift ;;
    -h|--help) usage ;;
    *) die "unknown argument: $1" ;;
  esac
done
[[ -n $actor && -n $reason ]] || die "--actor and --reason are required"
[[ $confirm == "$INSTANCE" ]] || die "--confirm $INSTANCE is required: this replaces the Arcanum database of $INSTANCE"
dump=$set_dir/$DB_NAME.dump
journal restore-start "actor=$actor reason=$reason set=$set_dir"

step "1. Backup set"
"$OPS_DIR/backup-check.sh" "$INSTANCE_FILE" "$set_dir" | sed 's/^/  /' || die "backup check failed"

step "2. Stop the callers and Arcanum"
# shellcheck disable=SC2086
[[ -n $CALLER_SERVICES ]] && dc stop $CALLER_SERVICES >/dev/null 2>&1
ok "callers stopped: ${CALLER_SERVICES:-none on this instance}"
dc stop "$ARCANUM_SERVICE" >/dev/null 2>&1 || true
ok "$ARCANUM_SERVICE stopped"

step "3. Master keys from custody"
for v in $(template_key_versions); do
  dst=$(secret_file_for "arcanum_master_v$v")
  [[ -n $dst ]] || die "the service mounts no arcanum_master_v$v"
  if [[ -e $dst ]]; then
    meta=$(custody_entry "$v").meta
    [[ -f $meta ]] || die "custody holds no v$v, and the host has one: stop and find out why"
    [[ $(fingerprint "$dst") == "$(sed -n 's/^fingerprint=//p' "$meta")" ]] \
      || die "host key v$v differs from custody: stop and find out which one the data needs"
    ok "v$v on the host matches custody (fingerprint $(fingerprint "$dst"))"
  else
    custody_get "$v" "$dst"
    ok "v$v restored from custody (fingerprint $(fingerprint "$dst"))"
  fi
done

step "4. Database"
if db_exists; then
  (( replace )) || die "database $DB_NAME exists: add --replace-existing to keep it aside and restore"
  aside=${DB_NAME}_pre_restore_$(date -u +%Y%m%d%H%M%S)
  psql_su -d postgres -c "ALTER DATABASE $DB_NAME RENAME TO $aside" >/dev/null
  ok "existing database kept as $aside (drop it once the restore is checked)"
fi
pwfile=$(secret_file_for arcanum_db_password)
if ! role_exists; then
  [[ -s $pwfile ]] || { (umask 077; openssl rand -hex 24 | tr -d '\n' > "$pwfile"); chmod 644 "$pwfile"; ok "new database password generated"; }
  { printf "\\\\set pw '%s'\n" "$(cat "$pwfile")"; echo "CREATE ROLE $DB_ROLE LOGIN PASSWORD :'pw';"; } | psql_su -d postgres >/dev/null
  ok "role $DB_ROLE created"
fi
psql_su -d postgres -c "ALTER ROLE $DB_ROLE SET transaction_timeout = '2s'" \
  -c "CREATE DATABASE $DB_NAME OWNER $DB_ROLE" -c "REVOKE CONNECT ON DATABASE $DB_NAME FROM PUBLIC" >/dev/null
dc exec -T "$POSTGRES_SERVICE" pg_restore -U "$POSTGRES_SUPERUSER" -d "$DB_NAME" --no-owner --no-privileges \
  --role="$DB_ROLE" --exit-on-error < "$dump" || die "pg_restore failed"
want=$(dc exec -T "$POSTGRES_SERVICE" pg_restore -f - < "$dump" | awk '/^COPY public.connections /{f=1; next} f && /^\\\.$/{f=0} f' | wc -l)
got=$(sql_value "SELECT count(*) FROM connections" "$DB_NAME")
[[ $got == "$want" ]] || die "restored $got connections, the dump has $want"
ok "database $DB_NAME restored: $got connection(s)"

step "5. Start Arcanum (callers stay stopped)"
dc up -d --no-deps --wait "$ARCANUM_SERVICE" >/dev/null 2>&1 || die "$ARCANUM_SERVICE not healthy: $(dc logs --tail 5 "$ARCANUM_SERVICE" 2>&1)"
ok "$ARCANUM_SERVICE ready, version $(running_version)"
loaded=" $(template_key_versions | tr '\n' ' ')"
for v in $(sql_value "SELECT DISTINCT master_key_version FROM connections UNION SELECT DISTINCT code_key_version FROM oauth_states WHERE code_key_version IS NOT NULL" "$DB_NAME"); do
  [[ $loaded == *" $v "* ]] || die "rows use master key v$v, which is not loaded"
done
ok "every row's master-key version is loaded:$loaded"
got=$(sql_value "SELECT count(*) FROM connections" "$DB_NAME")
[[ $got == "$want" ]] || die "after start-up $got connections, want $want"

journal restore-done "actor=$actor set=$set_dir connections=$got callers_held=${CALLER_SERVICES:-none}"
step "6. Release pause: open until the check below is closed"
dc exec -T "$ARCANUM_SERVICE" arcanum admin release pause --actor "$actor" --reason "restore of $(basename "$set_dir"): $reason" >/dev/null 2>&1 \
  || die "arcanum admin release pause failed: tokens would be released before the checks"
ok "arcanum admin release pause: no token is released by $ARCANUM_SERVICE"
say "  Before releasing tokens again, check against the time of the backup set ($(basename "$set_dir")):"
say "   - connections revoked after that time (provider console, user reports, backends' event logs):"
say "     revoke them again with arcanum admin connections revoke <id> (or DELETE /v1/connections/{id});"
say "   - users disabled in Keycloak since then: arcanum admin sync run suspends them now (section 4.3a);"
say "   - backends: move each event cursor back to before the backup (section 6.8)."
say "  Then close the step:"
if [[ -n $CALLER_SERVICES ]]; then
  say "    docker compose --project-directory $COMPOSE_DIR start $CALLER_SERVICES"
else
  say "    (no caller service on this instance: nothing to start)"
fi
say "    docker compose --project-directory $COMPOSE_DIR exec $ARCANUM_SERVICE arcanum admin release resume --actor $actor --reason <ticket>"
