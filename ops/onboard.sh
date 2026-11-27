#!/usr/bin/env bash
# E1: bring up the Arcanum of one instance (design WP 2.16, section 4.4).
#
#   ops/onboard.sh <instance file> [--value NAME=VALUE]... [--secret NAME=FILE]...
#
# On the instance's host, with the instance's Compose project running
# (Postgres and the edge, Caddy or nginx, at least), and after:
#   - the realm exists in Keycloak, from the realm template (WP 1.2);
#   - the instance's OAuth clients exist at the provider (D2, ops/providers.md).
# The operator gives the client ids (values) and the secret files: from the
# instance file (VALUE_<NAME>, SECRET_<name>) or with --value and --secret,
# which win. The script creates no OAuth client and no realm.
#
# Steps, each checked before the next:
#   1. inputs: every ${NAME} of the template has a value, every secret the
#      template reads has a file, the Compose service mounts each one;
#   2. nothing of this instance exists yet: database, role, values file,
#      secret files, custody entries, callback route;
#   3. values file, operator secrets copied into place, database password
#      and master key(s) generated (never printed), copy of each key handed
#      to custody and compared with it;
#   4. `arcanum -check-config` in the service's own container set-up;
#      the realm answers, and the realm's sync client gets a token;
#   5. database and role on the instance's Postgres: transaction_timeout 2s,
#      REVOKE CONNECT FROM PUBLIC;
#   6. Arcanum started and ready; its ports are not published;
#   7. edge route (Caddy or nginx, EDGE) for GET /v1/oauth/callback only, on
#      the callback host; the callback answers through the edge.
# On any failure everything created by this run is removed again (nothing has
# been encrypted with the new key yet), unless --keep-on-failure is given.
source "$(dirname "$0")/lib/common.sh"

usage() { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[[ $# -ge 1 ]] || usage
load_instance "$1"; shift
declare -A VAL=() SEC=()
keep=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --value)  [[ $2 == *=* ]] || die "--value NAME=VALUE"; VAL[${2%%=*}]=${2#*=}; shift 2 ;;
    --secret) [[ $2 == *=* ]] || die "--secret NAME=FILE"; SEC[${2%%=*}]=$(realpath -m "${2#*=}"); shift 2 ;;
    --keep-on-failure) keep=1; shift ;;
    -h|--help) usage ;;
    *) die "unknown argument: $1" ;;
  esac
done

say "Onboarding the Arcanum of instance $INSTANCE ($ARCANUM_SERVICE, project $COMPOSE_DIR)"

# --- 1. Inputs -------------------------------------------------------------------------
step "1. Inputs"
missing=()
for name in $(template_vars); do
  [[ -n ${VAL[$name]+x} ]] && continue
  iv="VALUE_$name"
  if [[ -n ${!iv:-} ]]; then VAL[$name]=${!iv}
  elif [[ $name == ARCANUM_DB_NAME ]]; then VAL[$name]=$DB_NAME
  elif [[ $name == ARCANUM_DB_ROLE ]]; then VAL[$name]=$DB_ROLE
  elif [[ $name == ACTIVE_MASTER_KEY || $name == MASTER_KEY_VERSIONS ]]; then VAL[$name]=1   # a new instance starts at version 1
  else missing+=("$name"); fi
done
(( ${#missing[@]} == 0 )) || die "no value for: ${missing[*]} (instance file VALUE_<NAME>, or --value NAME=VALUE)"
ok "values for every \${NAME} of the template: $(template_vars | tr '\n' ' ')"

# Secrets: generated here, or handed over by the operator.
generated=() given=()
versions=$(tr ',' '\n' <<<"${VAL[MASTER_KEY_VERSIONS]}" | tr -d ' ' | sort -n)
for v in $versions; do generated+=("arcanum_master_v$v"); done
for s in $(template_secrets); do
  case $s in
    arcanum_master_v[0-9]*) ;;   # from the values file, above
    arcanum_db_password) generated+=("$s") ;;
    *) given+=("$s") ;;
  esac
done
for s in "${given[@]}"; do
  if [[ -z ${SEC[$s]+x} ]]; then
    is="SECRET_$s"; [[ -n ${!is:-} ]] || die "no file for secret $s (instance file SECRET_$s, or --secret $s=FILE)"
    f=${!is}; [[ $f == /* ]] || f=$COMPOSE_DIR/$f
    SEC[$s]=$f
  fi
  [[ -s ${SEC[$s]} && -r ${SEC[$s]} ]] || die "secret file for $s missing, empty or unreadable: ${SEC[$s]}"
done
ok "operator secrets: ${given[*]}"
ok "generated here: ${generated[*]}"

declare -A DEST=()
for s in "${generated[@]}" "${given[@]}"; do
  DEST[$s]=$(secret_file_for "$s")
  [[ -n ${DEST[$s]} && ${DEST[$s]} != null ]] || die "the Compose service $ARCANUM_SERVICE does not mount a secret with target $s"
  [[ ${DEST[$s]} == "$SECRETS_DIR"/* ]] || die "secret $s is mounted from ${DEST[$s]}, outside $SECRETS_DIR"
done
ok "the Compose service mounts each secret from $SECRETS_DIR"
[[ -n $versions ]] || die "no master-key version: MASTER_KEY_VERSIONS is empty"

# --- 2. Nothing exists yet ----------------------------------------------------------------
step "2. The instance has no Arcanum yet"
dc ps --status running -q "$POSTGRES_SERVICE" | grep -q . || die "$POSTGRES_SERVICE is not running"
dc ps --status running -q "$EDGE_SERVICE" | grep -q . || die "$EDGE_SERVICE ($EDGE) is not running"
[[ -z $(arcanum_container) ]] || die "$ARCANUM_SERVICE has a container already: decommission first, or this is the wrong instance"
db_exists && die "database $DB_NAME exists already"
role_exists && die "role $DB_ROLE exists already"
[[ ! -e $VALUES_FILE ]] || die "values file exists already: $VALUES_FILE"
for s in "${!DEST[@]}"; do [[ ! -e ${DEST[$s]} ]] || die "secret file exists already: ${DEST[$s]}"; done
for v in $versions; do custody_has "$v" && die "custody already holds master key v$v of $INSTANCE"; done
[[ ! -e $ROUTE ]] || die "callback route exists already: $ROUTE"
ok "no database, role, values file, secret file, custody entry or route of $INSTANCE"

# --- Rollback of what this run created ---------------------------------------------------
created_files=() created_custody=0 created_db=0 created_route=0 done_ok=0
rollback() {
  (( done_ok )) && return
  if (( keep )); then warn "failed; --keep-on-failure: leaving what was created"; return; fi
  warn "failed: removing what this run created"
  (( created_route )) && { rm -f "$ROUTE"; edge_reload || true; }
  dc rm -sf "$ARCANUM_SERVICE" >/dev/null 2>&1 || true
  (( created_db )) && psql_su -d postgres -c "DROP DATABASE IF EXISTS $DB_NAME WITH (FORCE)" -c "DROP ROLE IF EXISTS $DB_ROLE" >/dev/null 2>&1 || true
  (( created_custody )) && custody_destroy_all
  local f; for f in "${created_files[@]}"; do destroy "$f"; done
}
trap rollback EXIT

# --- 3. Files -------------------------------------------------------------------------------
step "3. Values file, secrets, master key and custody"
mkdir -p "$(dirname "$VALUES_FILE")"
{
  echo "# Values of the Arcanum of instance $INSTANCE (design section 4.5). Written by ops/onboard.sh"
  echo "# on $(date -u +%F). No secret here."
  for name in $(template_vars); do printf '%s=%s\n' "$name" "${VAL[$name]}"; done
} > "$VALUES_FILE"
created_files+=("$VALUES_FILE")
ok "wrote $VALUES_FILE"

mkdir -p "$SECRETS_DIR"; chmod 700 "$SECRETS_DIR"
put_secret() { # name, generator command | source file
  local dst=${DEST[$1]}
  (umask 077; if [[ $2 == gen:* ]]; then eval "${2#gen:}" | tr -d '\n' > "$dst"; else tr -d '\n' < "$2" > "$dst"; fi)
  chmod 644 "$dst"   # read by uid 10001 in the container; the directory is 700
  created_files+=("$dst")
}
for s in "${given[@]}"; do
  put_secret "$s" "${SEC[$s]}"
  ok "placed $s ($(basename "${DEST[$s]}")), copied from ${SEC[$s]}: a hand-over copy there is no longer needed"
done
[[ -n ${DEST[arcanum_db_password]:-} ]] && { put_secret arcanum_db_password "gen:openssl rand -hex 24"; ok "generated the database password"; }
for v in $versions; do
  put_secret "arcanum_master_v$v" "gen:openssl rand -hex 32"   # section 4.7: 32 random bytes
  created_custody=1
  custody_put "$v" "${DEST[arcanum_master_v$v]}"
  ok "generated master key v$v, fingerprint $(fingerprint "${DEST[arcanum_master_v$v]}"); copy in custody ($(custody_entry "$v")), compared"
done

# --- 4. Configuration and realm ---------------------------------------------------------------
step "4. Configuration and realm"
out=$(dc run --rm --no-deps -T "$ARCANUM_SERVICE" -config /etc/arcanum/arcanum.yaml -check-config 2>&1) \
  || die "arcanum -check-config failed: $out"
ok "arcanum -check-config: $(tail -n 1 <<<"$out")"
iss=$(issuer_url)
got=$(dc run --rm --no-deps -T --entrypoint wget "$ARCANUM_SERVICE" -qO- "$iss/.well-known/openid-configuration" 2>/dev/null | jq -r '.issuer // empty' || true)
[[ $got == "$iss" ]] || die "the realm does not answer as $iss from the Arcanum container (create it first: WP 1.2)"
ok "realm answers: $iss"
# The sync client of the realm (section 4.3a). The body is written inside the
# container by the shell builtin printf, so the secret is in no command line.
tok=$(dc run --rm --no-deps -T --entrypoint sh "$ARCANUM_SERVICE" -c '
  umask 077; printf "grant_type=client_credentials&client_id=%s&client_secret=%s" "$1" "$(cat /run/secrets/kc_arcanum_sync)" > /tmp/b
  wget -qO- --post-file=/tmp/b "$2/protocol/openid-connect/token"' sh "$SYNC_CLIENT_ID" "$iss" 2>/dev/null | jq -r 'if .access_token then "yes" else empty end' || true)
[[ $tok == yes ]] || die "client $SYNC_CLIENT_ID of the realm refused the secret given for kc_arcanum_sync"
ok "realm client $SYNC_CLIENT_ID accepts its secret"

# --- 5. Database ----------------------------------------------------------------------------------
step "5. Database and role on the instance's Postgres"
created_db=1
{
  printf "\\\\set pw '%s'\n" "$(cat "${DEST[arcanum_db_password]}")"
  cat <<SQL
CREATE ROLE $DB_ROLE LOGIN PASSWORD :'pw';
-- Sections 6.8 and 7.2: every Arcanum transaction is shorter than 2 seconds.
ALTER ROLE $DB_ROLE SET transaction_timeout = '2s';
CREATE DATABASE $DB_NAME OWNER $DB_ROLE;
-- Only Arcanum's role connects; the applications' roles cannot (section 4.4).
REVOKE CONNECT ON DATABASE $DB_NAME FROM PUBLIC;
SQL
} | psql_su -d postgres >/dev/null
to=$(sql_value "SELECT array_to_string(setconfig, ',') FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole WHERE r.rolname = '$DB_ROLE'")
pub=$(sql_value "SELECT has_database_privilege('public', '$DB_NAME', 'CONNECT')")
[[ $to == *transaction_timeout=2s* && $pub == f ]] || die "database settings not applied (timeout: $to, public connect: $pub)"
ok "database $DB_NAME, role $DB_ROLE: transaction_timeout 2s, no CONNECT for PUBLIC"

# --- 6. Arcanum -------------------------------------------------------------------------------------
step "6. Start Arcanum"
dc up -d --no-deps --wait "$ARCANUM_SERVICE" >/dev/null 2>&1 || die "$ARCANUM_SERVICE did not become healthy: $(dc logs --tail 5 "$ARCANUM_SERVICE" 2>&1)"
ok "$ARCANUM_SERVICE healthy, version $(running_version), image $(running_image)"
pub=$(dc ps --format '{{.Publishers}}' "$ARCANUM_SERVICE")
[[ $pub == '[]' || -z $pub ]] || die "$ARCANUM_SERVICE publishes ports: $pub (R24)"
ok "no port published (R24)"

# --- 7. Callback route ---------------------------------------------------------------------------------
step "7. $EDGE route of the callback"
host=$(callback_host)
route_write "$host"
created_route=1
edge_reload || die "$EDGE refused the new route"
code=$(callback_answers "$host" 400) || die "callback through $EDGE answered $code, want 400 (Arcanum, no state)"
ok "https://$host/v1/oauth/callback answers through $EDGE (400 without state)"
code=$(pcurl -o /dev/null -w '%{http_code}' "https://$host/readyz" || true)
[[ $code == 404 ]] || die "https://$host/readyz answered $code, want 404: only the callback is routed (T19)"
ok "nothing else routed (/readyz: 404)"

done_ok=1
journal onboard "service=$ARCANUM_SERVICE db=$DB_NAME keys=$(echo $versions) host=$host version=$(running_version)"
step "Done"
say "Arcanum of $INSTANCE is up: callback https://$host/v1/oauth/callback, caller API $(caller_api) on the instance network."
say "Custody: $(for v in $versions; do printf 'v%s ' "$v"; done)under $CUSTODY_DIR/$INSTANCE (key-custody.md)."
say "Next: point the instance's backends at $(caller_api); check with ops/status.sh $INSTANCE_FILE"
