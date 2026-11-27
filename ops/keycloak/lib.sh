# shellcheck shell=bash disable=SC2034
# Shared by the scripts of ops/keycloak/ (WP 1.11): the one central Keycloak
# and its database. Sourced, never run. Builds on ../lib/common.sh (docker
# compose, psql as the Postgres superuser, journal). Keycloak is central: these
# scripts run once, on the Keycloak host, not once per instance.
#
# Same rules as ../lib/common.sh: a secret is never printed, never put on a
# command line; the database is reached only through `docker compose exec`.
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"

# load_kc FILE: sources the Keycloak instance file (README.md, "Instance file").
load_kc() {
  local f=$1
  [[ -f $f ]] || die "Keycloak instance file not found: $f"
  KC_FILE=$(cd "$(dirname "$f")" && pwd)/$(basename "$f")
  local here; here=$(dirname "$KC_FILE")
  # shellcheck disable=SC1090
  source "$KC_FILE"
  local v
  for v in KC_NAME COMPOSE_DIR KEYCLOAK_SERVICE POSTGRES_SERVICE DB_NAME DB_ROLE DB_PASSWORD_FILE \
           BACKUP_DIR IMAGE_ENV_FILE IMAGE_VAR KC_PUBLIC_URL KC_START_COMMAND; do
    [[ -n ${!v:-} ]] || die "$KC_FILE: $v is not set"
  done
  [[ $DB_NAME =~ ^[a-z_][a-z0-9_]*$ && $DB_ROLE =~ ^[a-z_][a-z0-9_]*$ ]] || die "DB_NAME and DB_ROLE must be plain SQL identifiers"
  [[ $COMPOSE_DIR == /* ]] || COMPOSE_DIR=$(cd "$here/$COMPOSE_DIR" && pwd)
  COMPOSE_FILE_PATH=$COMPOSE_DIR/${COMPOSE_FILE_NAME:-compose.yaml}
  [[ -f $COMPOSE_FILE_PATH ]] || die "no Compose file at $COMPOSE_FILE_PATH"
  abs() { [[ $1 == /* ]] && echo "$1" || echo "$COMPOSE_DIR/$1"; }
  DB_PASSWORD_FILE=$(abs "$DB_PASSWORD_FILE"); BACKUP_DIR=$(abs "$BACKUP_DIR")
  IMAGE_ENV_FILE=$(abs "$IMAGE_ENV_FILE"); OPS_LOG=$(abs "${OPS_LOG:-ops.log}")
  INSTANCE=$KC_NAME                                  # the journal's instance column
  POSTGRES_SUPERUSER=${POSTGRES_SUPERUSER:-postgres}
  CURL_IMAGE=${CURL_IMAGE:-curlimages/curl:8.11.1}
  KC_MGMT_PORT=${KC_MGMT_PORT:-9000}; KC_HTTP_PORT=${KC_HTTP_PORT:-8080}
  BACKUP_MAX_AGE_HOURS=${BACKUP_MAX_AGE_HOURS:-26}   # a daily dump plus slack
  DRILL_MAX_AGE_DAYS=${DRILL_MAX_AGE_DAYS:-365}      # OP2: drill once a year
  RTO_MINUTES=${RTO_MINUTES:-120}                    # OP2: RTO of Keycloak
  CERT_MIN_DAYS=${CERT_MIN_DAYS:-21}
  DISK_MAX_PCT=${DISK_MAX_PCT:-85}
  PROBE_REALM=${PROBE_REALM:-}; PROBE_CLIENT=${PROBE_CLIENT:-}; PROBE_SECRET_FILE=${PROBE_SECRET_FILE:-}
  [[ -z $PROBE_SECRET_FILE ]] || PROBE_SECRET_FILE=$(abs "$PROBE_SECRET_FILE")
  POST_UPGRADE_CHECK=${POST_UPGRADE_CHECK:-}
  # Optional: Prometheus textfile-collector files (alerts.rules.yml). Absolute paths.
  BACKUP_METRIC_FILE=${BACKUP_METRIC_FILE:-}; DRILL_METRIC_FILE=${DRILL_METRIC_FILE:-}
}

# write_metric FILE NAME: one gauge with the current time, written atomically; no-op without a file.
write_metric() {
  [[ -n $1 ]] || return 0
  local tmp; tmp=$(mktemp "$1.XXXX")
  printf '# TYPE %s gauge\n%s %s\n' "$2" "$2" "$(date +%s)" > "$tmp" && chmod 644 "$tmp" && mv "$tmp" "$1"
}

kc_container() { dc ps -q "$KEYCLOAK_SERVICE"; }
kc_health() { # healthy | unhealthy | starting | absent
  local id; id=$(kc_container); [[ -n $id ]] || { echo absent; return; }
  docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$id"
}
kc_image()   { local id; id=$(kc_container); [[ -n $id ]] && docker inspect -f '{{.Config.Image}}' "$id"; }
kc_network() { docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' "$(dc ps -q "$POSTGRES_SERVICE")" | head -n 1; }   # the Postgres container: up when Keycloak is down
kc_wait_ready() { # seconds; the live service
  local i; for ((i = 0; i < $1; i += 3)); do [[ $(kc_health) == healthy ]] && return 0; sleep 3; done; return 1
}

# GET on a container's management port (Keycloak's image has no curl): bash /dev/tcp.
mgmt_get() { # container id, path
  docker exec "$1" sh -c "exec 3<>/dev/tcp/127.0.0.1/$KC_MGMT_PORT && printf 'GET $2 HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3 && cat <&3" | sed '1,/^\r\{0,1\}$/d'
}

# A throw-away curl on the Keycloak network. The request body comes on stdin.
kc_curl() { docker run --rm -i --network "$(kc_network)" "$CURL_IMAGE" -sS "$@"; }

# State of a Keycloak database, as lines that must be identical after a restore:
# one per realm (users, clients, identity providers), and one hash of the realm
# signing keys, so that a restore that kept every user but regenerated the
# keys is caught. Read-only, as the Postgres superuser.
db_state() { # database
  psql_su -d "$1" -tAF' ' -c "SET default_transaction_read_only = on" -c "
    SELECT 'realm', r.name,
           'users=' || (SELECT count(*) FROM user_entity u WHERE u.realm_id = r.id),
           'clients=' || (SELECT count(*) FROM client c WHERE c.realm_id = r.id),
           'idps=' || (SELECT count(*) FROM identity_provider i WHERE i.realm_id = r.id),
           'credentials=' || (SELECT count(*) FROM credential cr JOIN user_entity u2 ON u2.id = cr.user_id WHERE u2.realm_id = r.id)
      FROM realm r ORDER BY r.name;
    SELECT 'keys', md5(coalesce(string_agg(cc.value, '|' ORDER BY cc.id), ''))
      FROM component_config cc JOIN component co ON co.id = cc.component_id
     WHERE co.provider_type = 'org.keycloak.keys.KeyProvider' AND cc.name IN ('certificate', 'privateKey');" \
  | sed '/^SET$/d'
}

# Realm names of a database.
db_realms() { psql_su -d "$1" -tAc "SELECT name FROM realm ORDER BY 1" | sed '/^$/d'; }

# The ids of the signing keys that a realm publishes, from a curl on the
# network of the Keycloak container $1, to http://$2:$KC_HTTP_PORT.
jwks_kids() { # target host on the network, realm
  kc_curl "http://$1:$KC_HTTP_PORT/realms/$2/protocol/openid-connect/certs" | jq -r '[.keys[].kid] | sort | join(",")'
}
live_jwks_kids() { # realm: through the public URL, as every client sees it; the master realm is not public (WP 1.1), so on the Compose network
  local k; k=$(pcurl "$KC_PUBLIC_URL/realms/$1/protocol/openid-connect/certs" 2>/dev/null | jq -r '[.keys[].kid] | sort | join(",")' 2>/dev/null || true)
  [[ -n $k ]] || k=$(jwks_kids "$KEYCLOAK_SERVICE" "$1" 2>/dev/null || true)
  echo "$k"
}

# A client-credentials token of the probe client, from the host:port $1 on
# the Keycloak network; prints the `kid` of its header. The secret is read by
# curl from a file, never printed.
probe_kid() { # target host on the network
  [[ -n $PROBE_REALM && -f $PROBE_SECRET_FILE ]] || return 1
  local tmp tok; tmp=$(mktemp); chmod 600 "$tmp"
  printf 'grant_type=client_credentials&client_id=%s&client_secret=' "$PROBE_CLIENT" > "$tmp"
  tr -d '\n' < "$PROBE_SECRET_FILE" | jq -sRr @uri >> "$tmp"
  tok=$(kc_curl -d @- "http://$1:$KC_HTTP_PORT/realms/$PROBE_REALM/protocol/openid-connect/token" < "$tmp" | jq -r '.access_token // empty')
  rm -f "$tmp"
  [[ -n $tok ]] || return 1
  printf '%s' "${tok%%.*}" | tr '_-' '/+' | { base64 -d 2>/dev/null || true; } | jq -r .kid 2>/dev/null
}

# Newest backup set of this Keycloak, or the one given.
latest_set() { ls -d "$BACKUP_DIR"/[0-9]*T*Z/ 2>/dev/null | sort | tail -n 1 | sed 's:/$::'; }
set_time()   { sed -n 's/^taken_at=//p' "$1/meta.env"; }
secs_since() { echo $(( $(date -u +%s) - $(date -u -d "$1" +%s) )); }

# Time a phase: timer_start, then timer_stop NAME records "NAME seconds".
TIMINGS=()
timer_start() { _t0=$(date +%s); }
timer_stop()  { TIMINGS+=("$1 $(( $(date +%s) - _t0 ))"); }
print_timings() { # total only
  local t=0 line
  printf '  %-44s %s\n' phase seconds
  for line in "${TIMINGS[@]}"; do printf '  %-44s %s\n' "${line% *}" "${line##* }"; t=$((t + ${line##* })); done
  printf '  %-44s %s (%d min %d s)\n' total "$t" $((t / 60)) $((t % 60))
  TOTAL_SECONDS=$t
}
