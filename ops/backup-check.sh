#!/usr/bin/env bash
# E2: check that a backup of the instance's Postgres holds the Arcanum
# database, and nothing that would make it readable on its own.
#
#   ops/backup-check.sh <instance file> [<backup set directory>]
#
# Default: the newest set under BACKUP_DIR. A set is the layout of
# ops/backup.sh (globals.sql, <database>.dump). With a physical backup
# (base backup and WAL) every database of the cluster is in it by
# construction; the proof is then the restore drill (ops/restore.sh).
#
# Checks:
#   - <DB_NAME>.dump is there and readable, with the data of every table the
#     live database has (or, if the live database is gone, of `connections`);
#   - the role of Arcanum is in globals.sql;
#   - no master key of the instance is in the dump (keys live only in the
#     secret files and in custody; section 4.7), and no Google refresh token
#     appears in clear;
#   - it reports the number of connections, and the master-key versions the
#     rows use: a restore needs each of them from custody.
source "$(dirname "$0")/lib/common.sh"
[[ $# -ge 1 ]] || { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
load_instance "$1"
set_dir=${2:-$(ls -d "$BACKUP_DIR"/[0-9]*T*Z/ 2>/dev/null | sort | tail -n 1)}
set_dir=${set_dir%/}
[[ -d $set_dir ]] || die "no backup set under $BACKUP_DIR"
dump=$set_dir/$DB_NAME.dump
fail=0; bad() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=1; }

say "Backup set $set_dir, Arcanum of $INSTANCE (database $DB_NAME)"
[[ -s $dump ]] || die "$DB_NAME.dump is not in the set: the instance backup does not include the Arcanum database"
toc=$(dc exec -T "$POSTGRES_SERVICE" pg_restore -l < "$dump") || die "$dump is not a readable custom-format dump"
ok "$DB_NAME.dump readable ($(grep -c 'TABLE DATA' <<<"$toc") tables with data)"
if db_exists; then
  want=$(sql_value "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1" "$DB_NAME")
else
  want=connections
fi
for t in $want; do
  grep -qE "TABLE DATA public $t " <<<"$toc" || bad "table $t has no data entry in the dump"
done
(( fail )) || ok "data of every table: $(echo $want)"
grep -q "CREATE ROLE $DB_ROLE;" "$set_dir/globals.sql" 2>/dev/null && ok "role $DB_ROLE in globals.sql" || bad "role $DB_ROLE not in globals.sql"

sqltext=$(dc exec -T "$POSTGRES_SERVICE" pg_restore -f - < "$dump")
keys_checked=0
for v in $(template_key_versions); do
  for f in "$(secret_file_for "arcanum_master_v$v")" "$(custody_entry "$v").key"; do
    [[ -r $f ]] || continue
    if grep -qiF -f <(tr -d '\n' < "$f"; echo) <<<"$sqltext"; then bad "master key v$v is in the dump"; fi
    keys_checked=$((keys_checked + 1))
  done
done
(( keys_checked > 0 )) && ok "no master key in the dump ($keys_checked key file(s) compared)" || warn "no key file readable here to compare with"
if grep -qE '1//[0-9A-Za-z_-]{30,}' <<<"$sqltext"; then bad "a Google refresh token appears in clear"; else ok "no Google refresh token in clear"; fi

conns=$(awk '/^COPY public.connections /{f=1; next} f && /^\\\.$/{f=0} f' <<<"$sqltext" | wc -l)
cols=$(sed -n 's/^COPY public.connections (\(.*\)) FROM stdin;$/\1/p' <<<"$sqltext" | tr -d ' ' | tr ',' '\n' | grep -n '^master_key_version$' | cut -d: -f1)
used=$(awk '/^COPY public.connections /{f=1; next} f && /^\\\.$/{f=0} f' <<<"$sqltext" | cut -f"${cols:-1}" | sort -u | tr '\n' ' ')
ok "$conns connection(s) in the dump; master-key versions used: ${used:-none}"
for v in $used; do custody_has "$v" && ok "custody holds v$v" || bad "custody holds no v$v: this backup cannot be restored"; done

journal backup-check "set=$set_dir connections=$conns result=$( ((fail)) && echo FAIL || echo ok)"
(( fail )) && { say "backup check: FAILED"; exit 1; }
say "backup check: passed"
