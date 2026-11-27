#!/usr/bin/env bash
# The signals of the central Keycloak (design section 9.10, WP 1.11). Read-only.
#
#   ops/keycloak/status.sh <Keycloak instance file>
#
# Prints the signals and exits 1 when an alert is raised. The same thresholds
# are in alerts.rules.yml for Prometheus, which is what runs continuously in
# production; this script is the check an operator runs on the host, and the
# one the prototype test runs. Signals that exist only as time series
# (rates, latency percentiles) are read as totals since the Keycloak start.
# Exit status: 0 healthy, 1 an alert is raised, 2 Keycloak absent.
source "$(dirname "$0")/lib.sh"
[[ $# -eq 1 ]] || { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
load_kc "$1"
alerts=0
alert() { printf '  \033[31mALERT\033[0m %s\n' "$*"; alerts=1; }
row()   { printf '  %-44s %s\n' "$1" "$2"; }
# Sum of the samples of one metric whose label set matches an extended regex.
# jq does the arithmetic: Prometheus writes 1.39E7, which some awk builds read as 1.39.
metric_sum() { # name, regex on the labels
  { grep -E "^$1\{.*$2" <<<"$METRICS" || true; } | awk '{ print $NF }' | jq -s 'add // 0 | if . == floor then floor else . end'
}

say "Keycloak $KC_NAME on $(hostname), $(date -u +%FT%TZ)"
h=$(kc_health); row "health" "$h"
[[ $h != absent ]] || { say "  no Keycloak container"; exit 2; }
[[ $h == healthy ]] || alert "Keycloak is $h"
id=$(kc_container)
row "image" "$(kc_image)"
row "restarts / started" "$(docker inspect -f '{{.RestartCount}} / {{.State.StartedAt}}' "$id")"
pub=$(docker port "$id")
[[ -z $pub ]] && row "published ports" "none (Caddy is the only way in)" || alert "Keycloak publishes ports: $(tr '\n' ' ' <<<"$pub")"

step "Service"
ready=$(mgmt_get "$id" /health/ready 2>/dev/null | jq -r .status 2>/dev/null || true)
live=$(mgmt_get "$id" /health/live 2>/dev/null | jq -r .status 2>/dev/null || true)
row "ready / live" "${ready:-?} / ${live:-?}"
[[ $ready == UP && $live == UP ]] || alert "health endpoints do not say UP"
METRICS=$(mgmt_get "$id" /metrics 2>/dev/null || true)
if [[ -z $METRICS ]]; then
  alert "no metrics: KC_METRICS_ENABLED is off or the management port is closed"
else
  tok='uri="/realms/\{realm\}/protocol/\{protocol\}/token"'
  n=$(metric_sum http_server_requests_seconds_count "$tok"); t=$(metric_sum http_server_requests_seconds_sum "$tok")
  row "token endpoint: requests / mean latency" "$n / $(awk -v n="$n" -v t="$t" 'BEGIN { if (n > 0) printf "%.0f ms", t / n * 1000; else print "-" }')"
  e5=$(metric_sum http_server_requests_seconds_count 'status="5[0-9][0-9]"')
  row "HTTP 5xx since start" "$e5"; (( e5 == 0 )) || alert "$e5 responses with status 5xx since the start"
  ok_l=$(metric_sum keycloak_user_events_total 'event="login",error=""'); fl=$(metric_sum keycloak_user_events_total 'event="login",error="[^"]+"')
  row "logins: succeeded / failed since start" "$ok_l / $fl"
  row "failed by error" "$(grep -E '^keycloak_user_events_total\{.*event="login",.*error="[^"]+"' <<<"$METRICS" | sed -E 's/.*error="([^"]+)".*\} ([0-9.]+)$/\1 \2/' | awk '{a[$1]+=$2} END {for (k in a) printf "%s %d, ", k, a[k]; print ""}' | sed 's/, $//; s/^$/none/')"
  pool_act=$(metric_sum agroal_active_count 'datasource="default"'); pool_avail=$(metric_sum agroal_available_count 'datasource="default"')
  row "database pool: active / available" "$pool_act / $pool_avail"
  (( pool_avail > 0 )) || alert "the database connection pool is exhausted"
  heap_used=$(metric_sum jvm_memory_used_bytes 'area="heap"'); heap_used=${heap_used%.*}
  heap_max=$(metric_sum jvm_memory_max_bytes 'area="heap",id="G1 Old Gen"'); heap_max=${heap_max%.*}   # the old generation holds the limit; the others report -1
  row "heap used / max" "$((heap_used / 1048576)) / $((heap_max / 1048576)) MB"
  (( heap_max <= 0 || heap_used * 100 / heap_max < 90 )) || alert "heap above 90 % of its maximum"
fi

step "Public side"
code=$(pcurl -o /dev/null -w '%{http_code}' "$KC_PUBLIC_URL/realms/$PROBE_REALM/.well-known/openid-configuration" 2>/dev/null || true)
row "discovery through Caddy ($PROBE_REALM)" "$code"; [[ $code == 200 ]] || alert "the public issuer does not answer 200 (got ${code:-none})"
for p in /admin/master/console/ /realms/master /metrics /health/ready; do
  code=$(pcurl -o /dev/null -w '%{http_code}' "$KC_PUBLIC_URL$p" 2>/dev/null || true)
  [[ $code == 404 || $code == 403 ]] || alert "$KC_PUBLIC_URL$p is served publicly (HTTP $code): WP 1.1 says the admin console, the master realm, metrics and health stay off the public host"
done
row "admin console, master realm, metrics, health" "not public"
host=${KC_PUBLIC_URL#https://}; host=${host%%/*}
end=$(echo | openssl s_client -connect "${PUBLIC_RESOLVE:-$host}:443" -servername "$host" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | sed 's/notAfter=//')
if [[ -n $end ]]; then
  days=$(( ($(date -d "$end" +%s) - $(date +%s)) / 86400 ))
  row "TLS certificate expires in" "$days days ($end)"; (( days >= CERT_MIN_DAYS )) || alert "certificate expires in $days days (limit $CERT_MIN_DAYS)"
else alert "cannot read the TLS certificate of $host"; fi

step "Database"
if db_exists; then
  row "size" "$(sql_value "SELECT pg_size_pretty(pg_database_size('$DB_NAME'))")"
  conns=$(sql_value "SELECT count(*) FROM pg_stat_activity WHERE datname = '$DB_NAME'"); maxc=$(sql_value "SHOW max_connections")
  row "connections / max_connections" "$conns / $maxc"; (( conns * 100 / maxc < 80 )) || alert "connections above 80 % of max_connections"
  row "realms: users" "$(db_state "$DB_NAME" | awk '$1 == "realm" { split($3, u, "="); printf "%s %s, ", $2, u[2] }' | sed 's/, $//')"
else alert "database $DB_NAME is missing"; fi

step "Backup and drill"
last=$(latest_set)
if [[ -z $last ]]; then alert "no backup set under $BACKUP_DIR"
else
  when=$(set_time "$last"); age=$(secs_since "$when")
  row "newest backup set" "$(basename "$last"), $((age / 3600)) h $((age % 3600 / 60)) min old"
  (( age <= BACKUP_MAX_AGE_HOURS * 3600 )) || alert "newest backup set is older than $BACKUP_MAX_AGE_HOURS h"
fi
free=$(df --output=pcent "$(dirname "$BACKUP_DIR")" | tail -n 1 | tr -dc 0-9)
row "backup file system used" "${free:-?} %"; [[ -z $free ]] || (( free < DISK_MAX_PCT )) || alert "backup file system above $DISK_MAX_PCT % full"
drill=$(awk -F'\t' '$4 == "restore-drill" { t = $1; r = $5 } END { print t "\t" r }' "$OPS_LOG" 2>/dev/null || true)
if [[ -z ${drill%$'\t'} ]]; then alert "no restore drill recorded in $OPS_LOG"
else
  dage=$(( $(secs_since "${drill%%$'\t'*}") / 86400 ))
  row "last restore drill" "${drill%%$'\t'*} ($dage days ago; ${drill#*$'\t'})"
  (( dage <= DRILL_MAX_AGE_DAYS )) || alert "last restore drill is $dage days old (limit $DRILL_MAX_AGE_DAYS)"
fi
exit "$alerts"
