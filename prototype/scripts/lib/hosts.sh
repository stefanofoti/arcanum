# Host names of the prototype, sourced by scripts/init.sh and the test scripts.
# Every name is <host><HOST_SUFFIX>: with the default suffix ".proto.localhost"
# that is auth.proto.localhost; with "-arcanum-test.example.test" it is
# auth-arcanum-test.example.test (one DNS record per name, no wildcard).
# HOST_SUFFIX and PROTO_PROVIDER come from .env, written by scripts/init.sh.
# Run from the prototype directory.

PROTO_HOSTS=(auth app1 app1-acme app2 mcp arcanum arcanum-acme google-mock v2probe)

# Reads one key of .env without sourcing the file (it holds secrets).
env_get() { if [[ -f .env ]]; then sed -n "s/^$1=//p" .env | tail -n 1; fi; }

# The stack runs with the settings in .env, so they win over the shell's.
# scripts/init.sh sets PROTO_INIT=1: it is the one writing them.
if [[ -z ${PROTO_INIT:-} ]]; then
  HOST_SUFFIX=$(env_get HOST_SUFFIX); HOST_SUFFIX=${HOST_SUFFIX:-.proto.localhost}
  PROTO_PROVIDER=$(env_get PROTO_PROVIDER); PROTO_PROVIDER=${PROTO_PROVIDER:-mock}
fi
export HOST_SUFFIX PROTO_PROVIDER

host() { echo "$1$HOST_SUFFIX"; }
H_AUTH=$(host auth); H_APP1=$(host app1); H_APP1_ACME=$(host app1-acme); H_APP2=$(host app2)
H_MCP=$(host mcp); H_ARCANUM=$(host arcanum); H_ARCANUM_ACME=$(host arcanum-acme); H_MOCK=$(host google-mock); H_V2PROBE=$(host v2probe)
KC=https://$H_AUTH
# Admin console and master realm: apart from the public host, on a port reachable from the LAN only.
KC_ADMIN_PORT=8444
KCA=https://$H_AUTH:$KC_ADMIN_PORT
MOCK=https://$H_MOCK

# curl reaches Caddy on 127.0.0.1 under every prototype name, whether or not
# the names resolve yet, and trusts the dev CA.
RES=(); for h in "${PROTO_HOSTS[@]}"; do RES+=(--resolve "$(host "$h"):443:127.0.0.1"); done
RES+=(--resolve "$H_AUTH:$KC_ADMIN_PORT:127.0.0.1")
c() { curl -sS --cacert certs/ca.crt "${RES[@]}" "$@"; }

# OAuth client ids of the identity provider "google" (Keycloak login) and of
# Arcanum's google-app1, so the browser steps can name the client of each
# provider page (lib/login.js). Not secrets.
PROTO_LOGIN_CLIENT_ID=$(env_get GOOGLE_IDP_CLIENT_ID); PROTO_APP1_CLIENT_ID=$(env_get ARCANUM_GOOGLE_APP1_CLIENT_ID)
export PROTO_LOGIN_CLIENT_ID=${PROTO_LOGIN_CLIENT_ID:-google-login} PROTO_APP1_CLIENT_ID=${PROTO_APP1_CLIENT_ID:-google-app1}

# The prototype hosts are on this machine: never through an HTTP proxy that
# the environment may set (curl, Go and Node honour NO_PROXY).
_np=$(IFS=,; echo "${PROTO_HOSTS[*]/%/$HOST_SUFFIX}")
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}$_np" no_proxy="${no_proxy:+$no_proxy,}$_np"
unset _np
