# shellcheck shell=bash disable=SC2034
# Shared by the scripts of ops/ (one Arcanum per instance, ops/README.md).
# Sourced, never run. Every script works on one instance, described by an
# instance file (ops/instances/README.md); nothing here acts on more than one
# instance (OP12: no fleet-wide command).
#
# Rules kept by every function:
#   - a secret is never printed, never passed on a command line, never written
#     outside the instance's secret files and the key custody;
#   - the database is read and changed with the instance Postgres superuser
#     through `docker compose exec`, never through a published port.

set -euo pipefail

OPS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

say()  { printf '%s\n' "$*"; }
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mok\033[0m   %s\n' "$*"; }
warn() { printf '  \033[33mwarn\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# --- Instance file ---------------------------------------------------------------
# load_instance FILE: sources the instance file and resolves its paths.
# Paths in the file are relative to COMPOSE_DIR, and COMPOSE_DIR is relative
# to the instance file itself.
load_instance() {
  local f=$1
  [[ -f $f ]] || die "instance file not found: $f"
  INSTANCE_FILE=$(cd "$(dirname "$f")" && pwd)/$(basename "$f")
  local here; here=$(dirname "$INSTANCE_FILE")
  # shellcheck disable=SC1090
  source "$INSTANCE_FILE"
  local v
  EDGE=${EDGE:-caddy}
  local edge_vars
  case $EDGE in
    caddy) edge_vars="CADDY_SERVICE CADDY_ROUTE_DIR CADDY_ROUTE_SNIPPET" ;;
    nginx) edge_vars="NGINX_SERVICE NGINX_ROUTE_DIR NGINX_TLS_INCLUDE" ;;
    *) die "$INSTANCE_FILE: EDGE must be caddy or nginx, not $EDGE" ;;
  esac
  for v in INSTANCE COMPOSE_DIR ARCANUM_SERVICE POSTGRES_SERVICE DB_NAME DB_ROLE TEMPLATE VALUES_FILE \
           $edge_vars CUSTODY_DIR BACKUP_DIR IMAGE_ENV_FILE IMAGE_VAR; do
    [[ -n ${!v:-} ]] || die "$INSTANCE_FILE: $v is not set"
  done
  [[ $INSTANCE =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "INSTANCE must be a realm-style name: $INSTANCE"
  [[ $DB_NAME =~ ^[a-z_][a-z0-9_]*$ && $DB_ROLE =~ ^[a-z_][a-z0-9_]*$ ]] || die "DB_NAME and DB_ROLE must be plain SQL identifiers"
  [[ $COMPOSE_DIR == /* ]] || COMPOSE_DIR=$(cd "$here/$COMPOSE_DIR" && pwd)
  COMPOSE_FILE_PATH=$COMPOSE_DIR/${COMPOSE_FILE_NAME:-compose.yaml}
  [[ -f $COMPOSE_FILE_PATH ]] || die "no Compose file at $COMPOSE_FILE_PATH"
  abs() { [[ $1 == /* ]] && echo "$1" || echo "$COMPOSE_DIR/$1"; }
  TEMPLATE=$(abs "$TEMPLATE"); VALUES_FILE=$(abs "$VALUES_FILE")
  CUSTODY_DIR=$(abs "$CUSTODY_DIR")
  if [[ $EDGE == caddy ]]; then
    EDGE_SERVICE=$CADDY_SERVICE; ROUTE=$(abs "$CADDY_ROUTE_DIR")/$INSTANCE.caddy
  else
    EDGE_SERVICE=$NGINX_SERVICE; ROUTE=$(abs "$NGINX_ROUTE_DIR")/$INSTANCE.conf
  fi
  BACKUP_DIR=$(abs "$BACKUP_DIR"); IMAGE_ENV_FILE=$(abs "$IMAGE_ENV_FILE")
  OPS_LOG=$(abs "${OPS_LOG:-ops.log}")
  SECRETS_DIR=$(abs "${SECRETS_DIR:-secrets}")
  POSTGRES_SUPERUSER=${POSTGRES_SUPERUSER:-postgres}
  SYNC_CLIENT_ID=${SYNC_CLIENT_ID:-arcanum-sync}
  CALLER_SERVICES=${CALLER_SERVICES:-}
  [[ -f $TEMPLATE ]] || die "template not found: $TEMPLATE"
}

# Every docker compose call runs against the instance's project.
dc() { docker compose --project-directory "$COMPOSE_DIR" -f "$COMPOSE_FILE_PATH" "$@"; }

# The edge (EDGE: caddy or nginx) routes only GET /v1/oauth/callback of the
# callback host to Arcanum (R24, T19). Its route is one file, $ROUTE.
route_write() { # callback host
  mkdir -p "$(dirname "$ROUTE")"
  if [[ $EDGE == caddy ]]; then
    cat > "$ROUTE" <<R
# Callback route of the Arcanum of instance $INSTANCE: only GET /v1/oauth/callback
# (snippet $CADDY_ROUTE_SNIPPET). Written by ops/onboard.sh on $(date -u +%F).
$1 {
	import $CADDY_ROUTE_SNIPPET $ARCANUM_SERVICE
}
R
  else
    sed -e "s|@INSTANCE@|$INSTANCE|g" -e "s|@ARCANUM_HOST@|$1|g" -e "s|@NGINX_TLS_INCLUDE@|$NGINX_TLS_INCLUDE|g" \
        -e "s|@ARCANUM_SERVICE@|$ARCANUM_SERVICE|g" "$(dirname "${BASH_SOURCE[0]}")/../proxy/templates/arcanum-callback.nginx.conf.tmpl" > "$ROUTE"
    sed -i "1i # Written by ops/onboard.sh on $(date -u +%F) from ops/proxy/templates/arcanum-callback.nginx.conf.tmpl." "$ROUTE"
  fi
}
edge_reload() { # applies the route files; fails if the edge refuses them
  if [[ $EDGE == caddy ]]; then
    dc exec -T "$EDGE_SERVICE" caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1
  else
    dc exec -T "$EDGE_SERVICE" nginx -t >/dev/null 2>&1 && dc exec -T "$EDGE_SERVICE" nginx -s reload >/dev/null 2>&1
  fi
}
# Waits until the callback answers as wanted: nginx reloads its workers asynchronously.
callback_answers() { # host, wanted code (or !code for "anything else")
  local i code
  for i in $(seq 20); do
    code=$(pcurl -o /dev/null -w '%{http_code}' "https://$1/v1/oauth/callback" 2>/dev/null || true)
    if [[ $2 == '!'* ]]; then [[ $code != "${2#!}" ]] && { echo "$code"; return 0; }
    else [[ $code == "$2" ]] && { echo "$code"; return 0; }; fi
    sleep 0.5
  done
  echo "$code"; return 1
}

# psql as the instance's Postgres superuser, inside the Postgres container.
psql_su() { dc exec -T -e PGOPTIONS='-c client_min_messages=warning' "$POSTGRES_SERVICE" psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_SUPERUSER" "$@"; }
sql_value() { psql_su -d "${2:-postgres}" -tAc "$1"; }   # one value; database defaults to postgres
db_exists()   { [[ $(sql_value "SELECT count(*) FROM pg_database WHERE datname = '$DB_NAME'") == 1 ]]; }
role_exists() { [[ $(sql_value "SELECT count(*) FROM pg_roles WHERE rolname = '$DB_ROLE'") == 1 ]]; }

# Journal of operator actions on this host: who, what, why. What goes through
# the admin socket (revocations, release pauses) is also in Arcanum's audit
# log; host steps Arcanum does not see (database, secrets, keys, images) are
# recorded only here.
journal() { # action, details...
  local who=${SUDO_USER:-${USER:-unknown}}
  mkdir -p "$(dirname "$OPS_LOG")"
  printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$INSTANCE" "$who" "$1" "${*:2}" >> "$OPS_LOG"
}

# --- Template --------------------------------------------------------------------
# The names to fill (${NAME}, the same pattern Arcanum expands, comments
# included) and the Docker secrets it reads (/run/secrets/<name>).
template_vars()    { grep -oE '\$\{[A-Za-z_][A-Za-z0-9_]*\}' "$TEMPLATE" | sed 's/^\${//; s/}$//' | sort -u; }
template_secrets() { grep -oE '/run/secrets/[A-Za-z0-9_.-]+' "$TEMPLATE" | sed 's|^/run/secrets/||' | grep -vx 'arcanum_master_v' | sort -u; }   # the master-key file pattern is not a secret name
# Master-key versions belong to the instance, not to the template (decision 42):
# the instance's values file lists them (MASTER_KEY_VERSIONS=1,2), and each one
# is the secret /run/secrets/arcanum_master_v<n>. Before onboarding there is no
# values file yet, and the first version is 1.
template_key_versions() {
  local v=1
  [[ -f $VALUES_FILE ]] && v=$(sed -n 's/^MASTER_KEY_VERSIONS=//p' "$VALUES_FILE" | tail -n 1)
  tr ',' '\n' <<<"${v:-1}" | tr -d ' ' | sort -n
}

# expand_with_values STRING: replaces ${NAME} with the value in VALUES_FILE.
expand_with_values() {
  local s=$1 name val
  while [[ $s =~ \$\{([A-Za-z_][A-Za-z0-9_]*)\} ]]; do
    name=${BASH_REMATCH[1]}
    val=$(sed -n "s/^$name=//p" "$VALUES_FILE" | tail -n 1)
    s=${s//\$\{$name\}/$val}
  done
  printf '%s' "$s"
}
template_field() { sed -n "s/^[[:space:]]*$1:[[:space:]]*\([^[:space:]#]*\).*/\1/p" "$TEMPLATE" | head -n 1; }
public_url()  { expand_with_values "$(template_field public_url)"; }
issuer_url()  { expand_with_values "$(template_field issuer)"; }
callback_host() { local u; u=$(public_url); u=${u#https://}; u=${u%%/*}; echo "${u%%:*}"; }   # the host name only: a public_url may carry a port (an edge on 8443)
callers_port()  { local l; l=$(template_field callers_listen); l=${l//\"/}; echo "${l##*:}"; }
caller_api()    { echo "http://$ARCANUM_SERVICE:$(callers_port)/v1"; }

# --- Compose: where each secret of the Arcanum service comes from ---------------------
# Prints "<target> <host file>" for each secret mounted into the Arcanum
# service, read from the Compose file itself, so the files the scripts write
# are the files Compose mounts.
service_secret_files() {
  dc config --format json | jq -r --arg s "$ARCANUM_SERVICE" '
    . as $root | ($root.services[$s].secrets // [])[]
    | "\(.target // .source) \($root.secrets[.source].file)"'
}
secret_file_for() { service_secret_files | awk -v t="$1" '$1 == t { print $2 }'; }
# Other services mounting the same host file (never destroyed by
# decommission). The instance's Postgres does not count: a Postgres image may
# mount the role's password to create it at first start (the prototype does),
# and the role goes with the database.
file_shared_with() { # host file
  dc config --format json | jq -r --arg s "$ARCANUM_SERVICE" --arg p "$POSTGRES_SERVICE" --arg f "$1" '
    . as $root | [$root.secrets | to_entries[] | select(.value.file == $f) | .key] as $names
    | $root.services | to_entries[] | select(.key != $s and .key != $p)
    | select([.value.secrets[]?.source] | any(. as $x | $names | index($x))) | .key'
}

# --- Public side: the callback host through Caddy --------------------------------
# PUBLIC_RESOLVE (prototype only) sends every public host to that address,
# PUBLIC_CACERT trusts a development CA.
pcurl() { # curl args..., the URL last
  local url=${!#} host args=(-sS)
  host=${url#https://}; host=${host%%/*}
  local port=443; [[ $host == *:* ]] && { port=${host##*:}; host=${host%:*}; }
  [[ -n ${PUBLIC_RESOLVE:-} ]] && args+=(--resolve "$host:$port:$PUBLIC_RESOLVE")
  [[ -n ${PUBLIC_RESOLVE:-} && -n ${PUBLIC_PORT:-} ]] && args+=(--connect-to "$host:$port:$PUBLIC_RESOLVE:$PUBLIC_PORT")
  [[ -n ${PUBLIC_CACERT:-} ]] && args+=(--cacert "$(abs "$PUBLIC_CACERT")")
  curl "${args[@]}" "$@"
}

# --- Caller API from inside the instance's network -----------------------------------
arcanum_container() { dc ps -q "$ARCANUM_SERVICE"; }

# --- Key custody -----------------------------------------------------------------------
# Section 4.7 and E5 (ops/key-custody.md): one entry per instance and per
# master-key version. The prototype backend is a directory outside the
# repository, mode 700, standing for the separate custody; in production these
# functions call the custody tool instead. Nothing here prints a key.
fingerprint() { sha256sum "$1" | cut -c1-16; }   # identifies a key without revealing it
custody_entry() { echo "$CUSTODY_DIR/$INSTANCE/master_v$1"; }
custody_has() { [[ -f $(custody_entry "$1").key ]]; }
custody_put() { # version, key file
  local e; e=$(custody_entry "$1")
  custody_has "$1" && die "custody already holds $INSTANCE master key v$1"
  (umask 077; mkdir -p "$(dirname "$e")"; cp "$2" "$e.key")
  chmod 700 "$CUSTODY_DIR" "$(dirname "$e")"; chmod 400 "$e.key"
  printf 'instance=%s\nversion=%s\nfingerprint=%s\ncreated=%s\nby=%s\nhost=%s\n' \
    "$INSTANCE" "$1" "$(fingerprint "$2")" "$(date -u +%FT%TZ)" "${SUDO_USER:-${USER:-unknown}}" "$(hostname)" > "$e.meta"
  chmod 400 "$e.meta"
  [[ $(fingerprint "$e.key") == "$(fingerprint "$2")" ]] || die "custody copy of v$1 differs from the key"
}
custody_get() { # version, destination file
  local e; e=$(custody_entry "$1")
  custody_has "$1" || die "custody holds no $INSTANCE master key v$1"
  (umask 077; cp "$e.key" "$2"); chmod 644 "$2"   # read by uid 10001 in the container
  [[ $(fingerprint "$2") == "$(sed -n 's/^fingerprint=//p' "$e.meta")" ]] || die "custody entry v$1 does not match its fingerprint"
}
custody_retire() { # version: the entry stays, marked retired (key-custody.md)
  local m; m=$(custody_entry "$1").meta
  grep -q '^retired=' "$m" && return 0
  chmod u+w "$m"; printf 'retired=%s\n' "$(date -u +%FT%TZ)" >> "$m"; chmod 400 "$m"
}
custody_destroy_all() {
  local d="$CUSTODY_DIR/$INSTANCE"
  [[ -d $d ]] || return 0
  find "$d" -type f -exec chmod u+w {} + -exec shred -u {} + 2>/dev/null || rm -rf "$d"
  rm -rf "$d"
}
custody_list() { ls "$CUSTODY_DIR/$INSTANCE" 2>/dev/null | sed -n 's/\.meta$//p' || true; }

# destroy FILE: overwrite, then remove. Best effort on copy-on-write and SSD
# storage; the protection is that the master key leaves with it.
destroy() { [[ -e $1 ]] || return 0; chmod u+w "$1" 2>/dev/null || true; shred -u "$1" 2>/dev/null || rm -f "$1"; }

# --- Arcanum container -------------------------------------------------------------------
running_image()   { local id; id=$(arcanum_container); [[ -n $id ]] && docker inspect -f '{{.Config.Image}}' "$id"; }
running_version() { dc exec -T "$ARCANUM_SERVICE" arcanum -version 2>/dev/null; }
health()          { local id; id=$(arcanum_container); [[ -n $id ]] && docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$id" || echo absent; }
