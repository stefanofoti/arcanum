#!/usr/bin/env bash
# One backup set of the central Keycloak database (WP 1.11, OP2).
#
#   ops/keycloak/backup.sh <Keycloak instance file>
#
# Writes BACKUP_DIR/<UTC time>/: keycloak.dump (pg_dump, custom format, a
# consistent snapshot of the running database), state.txt (what
# restore.sh must find again: realms, users, clients, signing keys) and
# meta.env. Then runs backup-check.sh on it.
#
# The set holds everything Keycloak knows: password hashes, client secrets,
# the realm signing keys. It is as sensitive as the master keys of Arcanum:
# mode 600 here, and the copy that leaves the host is encrypted (README,
# "Backup"). A daily dump gives RPO 24 hours; the RPO of 5 minutes in OP2 needs
# continuous WAL archiving on the Postgres host, which this script does not do.
source "$(dirname "$0")/lib.sh"
[[ $# -eq 1 ]] || { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
load_kc "$1"
[[ $(kc_health) != absent ]] || warn "Keycloak is not running; the database is dumped anyway"
db_exists || die "database $DB_NAME does not exist"

stamp=$(date -u +%Y%m%dT%H%M%SZ)
set_dir=$BACKUP_DIR/$stamp
(umask 077; mkdir -p "$set_dir")
timer_start
dc exec -T "$POSTGRES_SERVICE" pg_dump -U "$POSTGRES_SUPERUSER" -Fc "$DB_NAME" > "$set_dir/keycloak.dump"
db_state "$DB_NAME" > "$set_dir/state.txt"
{
  echo "taken_at=$(date -u -d "@$(date +%s)" +%FT%TZ)"
  echo "image=$(kc_image || echo unknown)"
  echo "postgres=$(sql_value 'SHOW server_version')"
} > "$set_dir/meta.env"
chmod 600 "$set_dir"/*
timer_stop dump
say "  $(du -h "$set_dir/keycloak.dump" | cut -f1), $(grep -c '^realm' "$set_dir/state.txt") realms, dump in ${TIMINGS[0]##* } s"
journal backup "set=$set_dir"
"$OPS_DIR/keycloak/backup-check.sh" "$KC_FILE" "$set_dir" | sed 's/^/  /'
write_metric "$BACKUP_METRIC_FILE" keycloak_backup_last_success_timestamp_seconds
say "backup set: $set_dir"
