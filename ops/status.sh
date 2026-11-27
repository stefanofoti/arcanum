#!/usr/bin/env bash
# E6: the signals of design section 9.10, read on one instance (OP12: no
# fleet view; run it on each instance host). Read-only.
#
#   ops/status.sh <instance file> [--quiet]
#
# A check an operator runs on the host, beside the Prometheus metrics of
# WP 2.10 and their alert rules (ops/arcanum.alerts.rules.yml). The signals
# are read from the container and, with read-only queries as the Postgres
# superuser (no access to the keys, section 4.8 "connections list"), from the
# Arcanum database. Signals Arcanum does not record yet are listed as such.
# Exit status: 0 healthy, 1 an alert below is raised, 2 Arcanum absent.
source "$(dirname "$0")/lib/common.sh"
[[ $# -ge 1 ]] || { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
load_instance "$1"
alerts=0
alert() { printf '  \033[31mALERT\033[0m %s\n' "$*"; alerts=1; }
row()   { printf '  %-44s %s\n' "$1" "$2"; }
q() { psql_su -d "$DB_NAME" -tAc "SET default_transaction_read_only = on; $1" 2>/dev/null | sed '/^SET$/d'; }

say "Arcanum of $INSTANCE on $(hostname), $(date -u +%FT%TZ)"
h=$(health)
row "health" "$h"
if [[ $h == absent ]]; then say "  no Arcanum container: not onboarded, or decommissioned"; exit 2; fi
[[ $h == healthy ]] || alert "Arcanum is $h"
row "release (arcanum -version)" "$(running_version || echo '?')"
row "image" "$(running_image)"
row "restarts / started" "$(docker inspect -f '{{.RestartCount}} / {{.State.StartedAt}}' "$(arcanum_container)")"
pub=$(dc ps --format '{{.Publishers}}' "$ARCANUM_SERVICE")
[[ $pub == '[]' || -z $pub ]] && row "published ports" "none (R24)" || alert "published ports: $pub"
if [[ -f $VALUES_FILE ]]; then
  code=$(pcurl -o /dev/null -w '%{http_code}' "https://$(callback_host)/v1/oauth/callback" 2>/dev/null || true)
  row "callback through Caddy" "$code (400 expected: no state)"
  [[ $code == 400 ]] || alert "the callback route does not reach Arcanum"
fi

db_exists || { alert "database $DB_NAME is missing"; exit 1; }
say "Connections"
row "by state" "$(q "SELECT coalesce(string_agg(status || ' ' || c, ', '), 'none') FROM (SELECT status, count(*) c FROM connections GROUP BY 1 ORDER BY 1) x")"
row "needs_reauth: oldest since" "$(q "SELECT coalesce(min(updated_at)::text, '-') FROM connections WHERE status = 'needs_reauth'")"
row "suspended: count" "$(q "SELECT count(*) FROM connections WHERE status = 'suspended'")"
row "refresh failures by error, 24 h" "$(q "SELECT coalesce(string_agg(e || ' ' || c, ', '), 'none') FROM (SELECT coalesce(last_error, '?') e, count(*) c FROM connections WHERE last_error IS NOT NULL AND updated_at > now() - interval '24 hours' GROUP BY 1) x")"
say "Keycloak user-state sync (section 4.3a)"
age=$(q "SELECT coalesce(extract(epoch FROM now() - last_disabled_check)::int::text, 'never') FROM keycloak_sync")
row "last disabled-users check" "$age s ago"
[[ $age =~ ^[0-9]+$ ]] && (( age <= 300 )) || alert "no completed Keycloak check for more than 5 minutes"
row "last per-owner check" "$(q "SELECT coalesce(extract(epoch FROM now() - last_full_check)::int::text || ' s ago', 'never') FROM keycloak_sync")"
say "Keys (section 4.7)"
row "rows per master-key version" "$(q "SELECT coalesce(string_agg('v' || v || ' ' || c, ', '), 'none') FROM (SELECT master_key_version v, count(*) c FROM connections GROUP BY 1 ORDER BY 1) x")"
row "custody entries" "$(custody_list | tr '\n' ' ')"
for v in $(template_key_versions); do custody_has "$v" || alert "custody holds no master key v$v of $INSTANCE"; done
say "Callers (audit log)"
row "token releases, last minute, per caller" "$(q "SELECT coalesce(string_agg(caller || ' ' || c, ', '), 'none') FROM (SELECT caller, count(*) c FROM audit_log WHERE action = 'token.release' AND outcome = 'success' AND created_at > now() - interval '1 minute' GROUP BY 1) x")"
row "token releases, last hour, per caller" "$(q "SELECT coalesce(string_agg(caller || ' ' || c, ', '), 'none') FROM (SELECT caller, count(*) c FROM audit_log WHERE action = 'token.release' AND outcome = 'success' AND created_at > now() - interval '1 hour' GROUP BY 1) x")"
row "owner_mismatch at completion, 24 h" "$(q "SELECT count(*) FROM audit_log WHERE action = 'connection.complete' AND reason = 'owner_mismatch' AND created_at > now() - interval '24 hours'")"
row "newest event id" "$(q "SELECT coalesce(max(id)::text, 'none') FROM events")"
say "Pauses, and what is not recorded by the service"
row "active release pauses" "$(q "SELECT coalesce(string_agg(CASE caller WHEN '' THEN 'instance' ELSE 'caller:' || caller END || ' by ' || actor || ' since ' || to_char(created_at, 'YYYY-MM-DD HH24:MI'), '; '), 'none') FROM release_pauses")"
row "refresh lease waits and expiries" "not recorded yet"
row "age of each caller's event cursor" "not recorded here (cursors are kept by the backends)"
row "Keycloak login failures and latency" "on the central Keycloak, not per instance"
exit $alerts
