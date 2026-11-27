#!/usr/bin/env bash
# Check one backup set of the central Keycloak database (WP 1.11).
#
#   ops/keycloak/backup-check.sh <Keycloak instance file> [<backup set directory>]
#
# Default: the newest set under BACKUP_DIR. Checks: the dump is readable and
# holds the data of every table the live database has (the tables of realms,
# users, credentials, clients and the keys of the realms among them);
# state.txt and meta.env are there; the files are not readable by others; the
# set is not older than BACKUP_MAX_AGE_HOURS. It prints what the live database
# holds beyond the set (users created since): informational. The proof that a
# set restores is the drill (restore.sh).
# Exit status 0 when every check passes.
source "$(dirname "$0")/lib.sh"
[[ $# -ge 1 ]] || { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
load_kc "$1"
set_dir=${2:-$(latest_set)}; set_dir=${set_dir%/}
[[ -d $set_dir ]] || die "no backup set under $BACKUP_DIR"
fail=0; bad() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=1; }

say "Backup set $set_dir (Keycloak database $DB_NAME)"
[[ -s $set_dir/keycloak.dump ]] || die "keycloak.dump is missing or empty"
toc=$(dc exec -T "$POSTGRES_SERVICE" pg_restore -l < "$set_dir/keycloak.dump") || die "keycloak.dump is not a readable custom-format dump"
ok "keycloak.dump readable ($(grep -c 'TABLE DATA' <<<"$toc") tables with data)"
if db_exists; then
  for t in $(sql_value "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1" "$DB_NAME"); do
    grep -qE "TABLE DATA public $t " <<<"$toc" || bad "table $t has no data entry in the dump"
  done
fi
for t in realm user_entity credential client component_config; do
  grep -qE "TABLE DATA public $t " <<<"$toc" || bad "table $t is not in the dump"
done
[[ $fail == 0 ]] && ok "every table of the live database is in the dump"

[[ -s $set_dir/state.txt && -s $set_dir/meta.env ]] && ok "state.txt and meta.env present" || bad "state.txt or meta.env missing"
grep -q '^keys ' "$set_dir/state.txt" 2>/dev/null && ok "signing-key hash recorded" || bad "no signing-key hash in state.txt"
[[ $(stat -c %a "$set_dir/keycloak.dump") == 600 ]] && ok "dump is mode 600" || bad "dump is readable by others (mode $(stat -c %a "$set_dir/keycloak.dump")): it holds client secrets and signing keys"

when=$(set_time "$set_dir")
if [[ -n $when ]]; then
  age=$(secs_since "$when")
  if (( age <= BACKUP_MAX_AGE_HOURS * 3600 )); then ok "set is $((age / 3600)) h $((age % 3600 / 60)) min old (limit $BACKUP_MAX_AGE_HOURS h)"
  else bad "set is $((age / 3600)) h old (limit $BACKUP_MAX_AGE_HOURS h)"; fi
else
  bad "meta.env has no taken_at"
fi

if db_exists; then
  diff_out=$(diff <(cat "$set_dir/state.txt") <(db_state "$DB_NAME") || true)
  [[ -z $diff_out ]] && ok "live database equals the set" || { say "  info: the live database differs from the set (changes since the backup):"; sed 's/^/        /' <<<"$diff_out"; }
fi
exit "$fail"
