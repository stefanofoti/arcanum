#!/usr/bin/env bash
# E4: take down the Arcanum of one instance for good (design WP 2.17, section 4.8).
#
#   ops/decommission.sh <instance file>
#                       [--actor NAME --reason TEXT --confirm <instance>/<connections>]
#                       [--keep-custody]
#
# Without --confirm it is a dry run: it lists what would be revoked and
# destroyed, and prints the --confirm value to use (section 4.8: a command
# touching more than one connection runs as a dry run by default).
#
# Connections are revoked with `arcanum admin connections revoke` on the
# instance's admin socket (WP 2.10b), whatever their OAuth client: no caller
# credential is needed. Each revocation is in Arcanum's audit log with the
# actor (admin:<actor>) and the reason.
#
# Order:
#   1. the callback route is removed, so no new consent can complete;
#   2. every connection is revoked at the provider and deleted (audit and
#      events written by Arcanum); if any is left, the script stops here and
#      destroys nothing;
#   3. the Arcanum container is removed; database and role are dropped;
#   4. the instance's backups of that database are destroyed;
#   5. the secret files, the values file and, last, the master keys in
#      custody are destroyed. With --keep-custody the custody entries stay,
#      while copies of the backups remain elsewhere (key-custody.md).
# Then the console steps it prints: the instance's OAuth clients at the
# provider (ops/providers.md), the realm (WP 1.2), the DNS record (D1).
source "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $# -ge 1 ]] || usage
load_instance "$1"; shift
actor="" reason="" confirm="" keep_custody=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --revoke-caller) die "--revoke-caller is gone: connections are revoked with arcanum admin connections revoke" ;;
    --actor)   actor=$2; shift 2 ;;
    --reason)  reason=$2; shift 2 ;;
    --confirm) confirm=$2; shift 2 ;;
    --keep-custody) keep_custody=1; shift ;;
    -h|--help) usage ;;
    *) die "unknown argument: $1" ;;
  esac
done

say "Decommissioning the Arcanum of instance $INSTANCE ($ARCANUM_SERVICE, project $COMPOSE_DIR)"

# --- Inventory -------------------------------------------------------------------------------
step "Inventory"
has_db=0; db_exists && has_db=1
n=0; clients=""
if (( has_db )); then
  n=$(sql_value "SELECT count(*) FROM connections" "$DB_NAME")
  clients=$(sql_value "SELECT string_agg(oauth_client || ': ' || c, ', ') FROM (SELECT oauth_client, count(*) c FROM connections GROUP BY 1 ORDER BY 1) x" "$DB_NAME")
fi
say "  database $DB_NAME: $( ((has_db)) && echo "present, $n connection(s)${clients:+ ($clients)}" || echo absent)"
say "  role $DB_ROLE: $(role_exists && echo present || echo absent)"
say "  Arcanum container: $(health)"
say "  callback route: $([[ -f $ROUTE ]] && echo "$ROUTE" || echo absent)"
backups=$(ls "$BACKUP_DIR"/*/"$DB_NAME.dump" 2>/dev/null || true)
say "  backups of $DB_NAME: $(wc -w <<<"$backups") file(s) under $BACKUP_DIR"
mapfile -t secret_lines < <(service_secret_files)
for l in "${secret_lines[@]}"; do
  f=${l#* }; shared=$(file_shared_with "$f" | tr '\n' ' ')
  if [[ -n $shared ]]; then say "  secret ${l%% *}: $f (also mounted by $shared: kept)"
  elif [[ $f != "$SECRETS_DIR"/* ]]; then say "  secret ${l%% *}: $f (outside $SECRETS_DIR: kept)"
  else say "  secret ${l%% *}: $f $([[ -e $f ]] && echo '' || echo '(absent)')"; fi
done
say "  values file: $VALUES_FILE $([[ -e $VALUES_FILE ]] || echo '(absent)')"
say "  custody: $(custody_list | tr '\n' ' ')"

want="$INSTANCE/$n"
if [[ $confirm != "$want" ]]; then
  say
  say "Dry run: nothing changed. To decommission, run again with"
  say "  --actor <name> --reason <ticket> --confirm $want"
  exit 0
fi
[[ -n $actor && -n $reason ]] || die "--actor and --reason are required"
journal decommission-start "actor=$actor reason=$reason connections=$n"

# --- 1. Callback route ---------------------------------------------------------------------------
step "1. Remove the callback route"
host=""; [[ -f $VALUES_FILE ]] && host=$(callback_host)
if [[ -f $ROUTE ]]; then
  rm -f "$ROUTE"
  edge_reload || die "$EDGE reload failed"
fi
if [[ -n $host ]]; then
  code=$(callback_answers "$host" '!400') || die "the callback still reaches Arcanum"
  ok "callback host $host no longer routed (answer: ${code:-none})"
else ok "no route"; fi

# --- 2. Revoke every connection ------------------------------------------------------------------
step "2. Revoke every connection at the provider"
if (( n > 0 )); then
  [[ $(health) == healthy ]] || die "$ARCANUM_SERVICE must be running to revoke (health: $(health))"
  mapfile -t ids < <(sql_value "SELECT id FROM connections ORDER BY created_at" "$DB_NAME")
  started=$(sql_value "SELECT now()" "$DB_NAME")
  for id in "${ids[@]}"; do
    if msg=$(dc exec -T "$ARCANUM_SERVICE" arcanum admin connections revoke "$id" \
               --actor "$actor" --reason "decommission of $INSTANCE: $reason" 2>&1); then
      ok "$id revoked"
    else warn "$id: not revoked ($msg)"; fi
  done
  left=$(sql_value "SELECT count(*) FROM connections" "$DB_NAME")
  if (( left > 0 )); then
    journal decommission-stopped "actor=$actor connections_left=$left"
    die "$left connection(s) left ($(sql_value "SELECT string_agg(id, ', ') FROM connections" "$DB_NAME")). Nothing destroyed; the route stays removed. Run the script again once the cause is fixed."
  fi
  failed=$(sql_value "SELECT count(*) FROM audit_log WHERE action = 'connection.revoke' AND created_at >= '$started' AND outcome <> 'success'" "$DB_NAME")
  revoked=$(sql_value "SELECT count(*) FROM audit_log WHERE action = 'connection.revoke' AND created_at >= '$started'" "$DB_NAME")
  ok "$revoked connection(s) revoked and deleted; provider revocation failed for $failed"
  (( failed == 0 )) || warn "the provider did not confirm $failed revocation(s): deleting the instance's OAuth clients at the provider (below) is then what ends those grants"
else ok "no connection"; fi

# --- 3. Container, database, role -------------------------------------------------------------------
step "3. Arcanum container, database and role"
dc rm -sf "$ARCANUM_SERVICE" >/dev/null 2>&1 || true
[[ -z $(arcanum_container) ]] || die "$ARCANUM_SERVICE still has a container"
ok "container removed"
psql_su -d postgres -c "DROP DATABASE IF EXISTS $DB_NAME WITH (FORCE)" -c "DROP ROLE IF EXISTS $DB_ROLE" >/dev/null
! db_exists && ! role_exists || die "database or role still there"
ok "database $DB_NAME and role $DB_ROLE dropped"

# --- 4. Backups --------------------------------------------------------------------------------------
step "4. Backups of the database"
for f in $backups; do destroy "$f"; ok "destroyed $f"; done
[[ -n $backups ]] || ok "none under $BACKUP_DIR"
say "  Off-host copies of the instance's backups are destroyed by their own retention or by hand (key-custody.md, \"Decommissioning\")."

# --- 5. Secrets, values, keys ----------------------------------------------------------------------------
step "5. Secret files, values file, master keys"
for l in "${secret_lines[@]}"; do
  f=${l#* }
  [[ -z $(file_shared_with "$f") && $f == "$SECRETS_DIR"/* ]] || continue
  [[ -e $f ]] && { destroy "$f"; ok "destroyed ${l%% *} ($f)"; }
done
destroy "$VALUES_FILE"; ok "removed $VALUES_FILE"
keys=$(custody_list | tr '\n' ' ')
if (( keep_custody )); then
  warn "custody entries kept (--keep-custody): ${keys:-none}; destroy them once no backup copy needs them"
else
  custody_destroy_all
  [[ -z $(custody_list) ]] || die "custody entries left"
  ok "custody entries destroyed: ${keys:-none}"
fi
journal decommission-done "actor=$actor reason=$reason connections_revoked=$n keys=$keys"

step "Done. Console steps left (ops/providers.md)"
say "  - delete the OAuth clients of $INSTANCE at each provider (D2): this also ends any grant whose revocation failed;"
say "  - delete the realm $INSTANCE in Keycloak, or disable it (WP 1.2);"
say "  - remove the DNS record of ${host:-the callback host} (D1)."
