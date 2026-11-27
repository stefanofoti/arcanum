#!/usr/bin/env bash
# Prototype stand-in for the backup of an instance's Postgres (E2, OP2).
#
#   ops/backup.sh <instance file>
#
# In production the instance's Postgres is backed up by the method OP2
# chooses (continuous WAL archiving or a daily dump), with or without Arcanum;
# Arcanum adds nothing to it (R27). The prototype has no such backup, so this
# writes one set the way a daily dump would: the roles (pg_dumpall
# --globals-only) and one custom-format dump per database, into
# BACKUP_DIR/<UTC time>/. ops/backup-check.sh checks a set of this layout.
# It never holds a master key: those are only in custody (section 4.7).
source "$(dirname "$0")/lib/common.sh"
[[ $# -eq 1 ]] || { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
load_instance "$1"

set_dir=$BACKUP_DIR/$(date -u +%Y%m%dT%H%M%SZ)
(umask 077; mkdir -p "$set_dir")
dc exec -T "$POSTGRES_SERVICE" pg_dumpall -U "$POSTGRES_SUPERUSER" --globals-only > "$set_dir/globals.sql"
for db in $(sql_value "SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres' ORDER BY 1"); do
  dc exec -T "$POSTGRES_SERVICE" pg_dump -U "$POSTGRES_SUPERUSER" -Fc "$db" > "$set_dir/$db.dump"
  say "  $db -> $set_dir/$db.dump ($(du -h "$set_dir/$db.dump" | cut -f1))"
done
chmod 600 "$set_dir"/*
journal backup "set=$set_dir"
say "backup set: $set_dir"
