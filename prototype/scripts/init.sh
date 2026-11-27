#!/usr/bin/env bash
# Generates the local development CA, the TLS certificate for the prototype
# host names, every secret of the prototype, the values file of each Arcanum
# (arcanum/values/<instance>.env) and .env. Idempotent: existing
# files are kept; the certificate is renewed when the host names change, .env
# and the values files are rewritten on every run. Prototype only: nothing generated here is ever
# used outside a laptop.
#
# Settings, read from the environment and kept in .env for the next runs:
#   HOST_SUFFIX       appended to each host name (scripts/lib/hosts.sh).
#                     Default ".proto.localhost"; for a real domain resolving
#                     to 127.0.0.1, e.g. "-arcanum-test.example.test".
#   PROTO_PROVIDER    "mock" (default): Google is the provider mock.
#                     "google": Keycloak login and the Arcanum client google-app1
#                     use Google; then also set
#     GOOGLE_LOGIN_CLIENT_ID, GOOGLE_LOGIN_SECRET_FILE   Keycloak login client
#     GOOGLE_APP1_CLIENT_ID,  GOOGLE_APP1_SECRET_FILE    Arcanum client (drive.file)
#   The secret files stay where they are, outside the repository. The login
#   secret is copied into .env (Keycloak realm import reads it from there).
#
# After a change of settings: docker compose down -v && docker compose up -d --build --wait
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p certs secrets
chmod 700 secrets

# --- Settings ---------------------------------------------------------------
prev() { [[ -f .env ]] && sed -n "s/^$1=//p" .env | tail -n 1 || true; }
HOST_SUFFIX=${HOST_SUFFIX:-$(prev HOST_SUFFIX)}
HOST_SUFFIX=${HOST_SUFFIX:-.proto.localhost}
if [[ ! $HOST_SUFFIX =~ ^[.-][a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
  echo "HOST_SUFFIX must start with '.' or '-' and contain only a-z, 0-9, '.' and '-': $HOST_SUFFIX" >&2; exit 1
fi
PROTO_PROVIDER=${PROTO_PROVIDER:-$(prev PROTO_PROVIDER)}
PROTO_PROVIDER=${PROTO_PROVIDER:-mock}
for v in GOOGLE_LOGIN_CLIENT_ID GOOGLE_LOGIN_SECRET_FILE GOOGLE_APP1_CLIENT_ID GOOGLE_APP1_SECRET_FILE \
         ARCANUM_IMAGE_SHARED ARCANUM_IMAGE_ACME; do   # the last two: release of each Arcanum, set by ../ops/upgrade.sh
  [[ -n ${!v:-} ]] || printf -v "$v" '%s' "$(prev "$v")"
done
case $PROTO_PROVIDER in
  mock) ;;
  google)
    for v in GOOGLE_LOGIN_CLIENT_ID GOOGLE_LOGIN_SECRET_FILE GOOGLE_APP1_CLIENT_ID GOOGLE_APP1_SECRET_FILE; do
      [[ -n ${!v} ]] || { echo "PROTO_PROVIDER=google needs $v" >&2; exit 1; }
    done
    for f in "$GOOGLE_LOGIN_SECRET_FILE" "$GOOGLE_APP1_SECRET_FILE"; do
      [[ -s $f ]] || { echo "secret file missing or empty: $f" >&2; exit 1; }
    done
    GOOGLE_LOGIN_SECRET_FILE=$(realpath "$GOOGLE_LOGIN_SECRET_FILE")
    GOOGLE_APP1_SECRET_FILE=$(realpath "$GOOGLE_APP1_SECRET_FILE") ;;
  *) echo "PROTO_PROVIDER must be mock or google: $PROTO_PROVIDER" >&2; exit 1 ;;
esac
PROTO_INIT=1 source scripts/lib/hosts.sh   # host names from HOST_SUFFIX
echo "host names: ${PROTO_HOSTS[*]/%/$HOST_SUFFIX}"
echo "provider:   $PROTO_PROVIDER"

# --- TLS: development CA and server certificate ------------------------------
if [[ ! -f certs/ca.crt ]]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 825 \
    -keyout certs/ca.key -out certs/ca.crt \
    -subj "/CN=Arcanum prototype dev CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  echo "created certs/ca.crt"
fi
# One SAN per host name, no wildcard.
SANS=$(for h in "${PROTO_HOSTS[@]}"; do printf 'DNS:%s,' "$(host "$h")"; done); SANS=${SANS%,}
if [[ ! -f certs/proto.crt || $(cat certs/proto.sans 2>/dev/null) != "$SANS" ]]; then
  openssl req -newkey rsa:2048 -nodes -keyout certs/proto.key -out certs/proto.csr \
    -subj "/CN=$H_AUTH" 2>/dev/null
  openssl x509 -req -in certs/proto.csr -CA certs/ca.crt -CAkey certs/ca.key \
    -CAcreateserial -days 825 -out certs/proto.crt \
    -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n' "$SANS") 2>/dev/null
  rm -f certs/proto.csr
  echo "$SANS" > certs/proto.sans
  echo "created certs/proto.crt for $SANS"
fi
# Version 1.2 had a client CA and one client certificate per instance for the
# Arcanum caller API. Version 1.3 has neither (R24): remove what an earlier
# run generated.
for f in certs/instance-*; do [[ -e $f ]] && rm -f "$f" && echo "removed $f"; done
chmod 644 certs/*.crt certs/*.key

# --- Secrets ----------------------------------------------------------------
secret() { # name, generator
  local f="secrets/$1"
  if [[ ! -f "$f" ]]; then
    eval "$2" | tr -d '\n' > "$f"
    chmod 644 "$f"   # read by non-root container users; the directory itself is 700
    echo "created $f"
  fi
}
hex() { openssl rand -hex "$1"; }

secret postgres_password        "hex 24"
secret keycloak_db_password     "hex 24"
secret keycloak_admin_password  "hex 12"
secret oauth2_proxy_cookie_app1 "hex 16"   # 32 characters = AES-256 key for oauth2-proxy
# One Arcanum per instance (decision 38): each has its own database role and
# master key (decision 42), and its own OAuth clients at the mock (decision 41).
for inst in shared-instance customer-acme; do
  secret "arcanum_${inst}_db_password" "hex 24"
  secret "arcanum_${inst}_master_v1"   "hex 32"   # section 4.7: 32 bytes, as 64 hex characters
done
for f in secrets/arcanum_db_password secrets/arcanum_master_v1; do   # version 1.2 names
  [[ -e $f ]] && rm -f "$f" && echo "removed $f"
done
secret google_app1              "hex 24"   # provider-mock client secrets, shared-instance
secret google_app2              "hex 24"
secret google_app1_acme         "hex 24"   # provider-mock client secrets, customer-acme
secret google_app2_acme         "hex 24"
secret google_login             "hex 24"   # Keycloak identity provider "google" (WP 0.2)
secret google_probe             "hex 24"   # provider-probe, V9 and V14 (scripts/t-provider.sh)

for realm in shared-instance customer-acme; do
  for client in app1 app1-backend app1-ingest app2-backend arcanum-sync; do
    secret "kc_${realm}_${client}" "hex 24"
  done
done
secret test_user_password "hex 8"

# Realm files: rendered from the realm template of ../ops/realm (WP 1.2) and the
# per-realm values in keycloak/realm-values/. Keycloak resolves the secret
# placeholders from its environment at import.
mkdir -p keycloak/realms
for realm in shared-instance customer-acme; do
  ../ops/realm/render.sh "keycloak/realm-values/$realm.json" --placeholders > "keycloak/realms/$realm.json"
done

# oauth2-proxy and Caddy files of application 1, rendered from the templates of
# ../ops/proxy (WP 1.4). Host names follow HOST_SUFFIX, so this runs on every init.
cat > .app1.env <<APP
INSTANCE=shared-instance
APP=app1
APP_HOST=app1$HOST_SUFFIX
ISSUER=https://auth$HOST_SUFFIX/realms/shared-instance
BACKEND=backend-app1:8080
TLS_IMPORT=tls_dev
APP
../ops/proxy/render.sh .app1.env . >/dev/null; rm -f .app1.env

# --- .env for Compose: settings and Keycloak realm-import placeholders ------
# Keycloak resolves ${VAR} in realm files from its environment, so the client
# secrets are passed as environment variables to the Keycloak container only.
# The identity provider "google" of the realms is the mock (type oidc) or
# Google itself (type google), with the matching endpoints.
if [[ $PROTO_PROVIDER == mock ]]; then
  IDP_TYPE=oidc IDP_NAME="Google (mock)" IDP_CLIENT_ID=google-login IDP_SECRET=$(cat secrets/google_login)
  IDP_ISSUER=$MOCK IDP_AUTH=$MOCK/o/oauth2/v2/auth IDP_TOKEN=$MOCK/token
  IDP_USERINFO=$MOCK/v1/userinfo IDP_JWKS=$MOCK/oauth2/v3/certs
  ARCANUM_CONFIG=template.yaml APP1_CLIENT_ID=google-app1 APP1_SECRET_FILE=./secrets/google_app1
else
  IDP_TYPE=google IDP_NAME=Google IDP_CLIENT_ID=$GOOGLE_LOGIN_CLIENT_ID IDP_SECRET=$(tr -d '\n' < "$GOOGLE_LOGIN_SECRET_FILE")
  IDP_ISSUER=https://accounts.google.com IDP_AUTH=https://accounts.google.com/o/oauth2/v2/auth
  IDP_TOKEN=https://oauth2.googleapis.com/token IDP_USERINFO=https://openidconnect.googleapis.com/v1/userinfo
  IDP_JWKS=https://www.googleapis.com/oauth2/v3/certs
  ARCANUM_CONFIG=template.google.yaml APP1_CLIENT_ID=$GOOGLE_APP1_CLIENT_ID APP1_SECRET_FILE=$GOOGLE_APP1_SECRET_FILE
fi

# --- Values file of each Arcanum (design section 4.5, R27) -------------------
# One template (arcanum/template.yaml, or template.google.yaml for the Arcanum
# of shared-instance on Google), one values file per instance. Host names of
# an instance are <host><INSTANCE_HOST_SUFFIX>: arcanum and app1 of
# shared-instance, arcanum-acme and app1-acme of customer-acme. No secret here.
# The second instance always runs on the provider mock.
mkdir -p arcanum/values
values() { # instance, host suffix, database, app1 client id, app2 client id
  # Key versions belong to the instance (decision 42): keep those of an existing file.
  local active=1 versions=1 f="arcanum/values/$1.env"
  if [[ -f $f ]]; then
    active=$(sed -n 's/^ACTIVE_MASTER_KEY=//p' "$f"); active=${active:-1}
    versions=$(sed -n 's/^MASTER_KEY_VERSIONS=//p' "$f"); versions=${versions:-1}
  fi
  cat > "arcanum/values/$1.env" <<VALUES
# Values of the Arcanum of instance $1. Generated by scripts/init.sh.
INSTANCE_HOST_SUFFIX=$2
KEYCLOAK_ISSUER=$KC/realms/$1
KEYCLOAK_ADMIN_URL=$KCA/admin/realms/$1
ARCANUM_DB_NAME=$3
ARCANUM_DB_ROLE=$3
GOOGLE_APP1_CLIENT_ID=$4
GOOGLE_APP2_CLIENT_ID=$5
PROVIDER_MOCK_URL=$MOCK
ACTIVE_MASTER_KEY=$active
MASTER_KEY_VERSIONS=$versions
VALUES
  echo "wrote arcanum/values/$1.env"
}
values shared-instance "$HOST_SUFFIX"      arcanum      "$APP1_CLIENT_ID" google-app2
values customer-acme   "-acme$HOST_SUFFIX" arcanum_acme google-app1-acme  google-app2-acme

# The Arcanum of customer-acme reads copies of its client secrets and of its
# realm's sync secret, as ../ops/onboard.sh places them (E1); the originals
# belong to the mock and to the realm import. A fresh set-up starts with both
# instances up; ../ops/decommission.sh and ../ops/onboard.sh then take
# customer-acme down and up again. Its master key here is not in custody:
# onboard.sh hands one over.
for pair in google_app1:google_app1_acme google_app2:google_app2_acme kc_arcanum_sync:kc_customer-acme_arcanum-sync; do
  dst="secrets/arcanum_customer-acme_${pair%%:*}"
  if [[ ! -f $dst ]]; then cp "secrets/${pair#*:}" "$dst"; chmod 644 "$dst"; echo "created $dst"; fi
done

# --- Callback routes, one file per instance (../ops/onboard.sh writes them) ---
mkdir -p caddy/arcanum.d
route() { # instance, callback host, Arcanum service
  [[ -f caddy/arcanum.d/$1.caddy ]] && grep -q "^$2 {" "caddy/arcanum.d/$1.caddy" && return
  printf '# Callback route of the Arcanum of instance %s. Written by scripts/init.sh.\n%s {\n\timport arcanum_callback %s\n}\n' \
    "$1" "$2" "$3" > "caddy/arcanum.d/$1.caddy"
  echo "wrote caddy/arcanum.d/$1.caddy"
}
route shared-instance "$H_ARCANUM"      arcanum
route customer-acme   "$H_ARCANUM_ACME" arcanum-acme

# --- .env ---------------------------------------------------------------------
{
  echo "# Generated by scripts/init.sh. Do not commit."
  echo "HOST_SUFFIX=$HOST_SUFFIX"
  echo "PROTO_PROVIDER=$PROTO_PROVIDER"
  for v in GOOGLE_LOGIN_CLIENT_ID GOOGLE_LOGIN_SECRET_FILE GOOGLE_APP1_CLIENT_ID GOOGLE_APP1_SECRET_FILE \
           ARCANUM_IMAGE_SHARED ARCANUM_IMAGE_ACME; do
    if [[ -n ${!v} ]]; then echo "$v=${!v}"; fi
  done
  echo "GOOGLE_IDP_TYPE=$IDP_TYPE"
  echo "GOOGLE_IDP_DISPLAY_NAME=$IDP_NAME"
  echo "GOOGLE_IDP_CLIENT_ID=$IDP_CLIENT_ID"
  echo "GOOGLE_IDP_ISSUER=$IDP_ISSUER"
  echo "GOOGLE_IDP_AUTHORIZATION_URL=$IDP_AUTH"
  echo "GOOGLE_IDP_TOKEN_URL=$IDP_TOKEN"
  echo "GOOGLE_IDP_USERINFO_URL=$IDP_USERINFO"
  echo "GOOGLE_IDP_JWKS_URL=$IDP_JWKS"
  echo "ARCANUM_CONFIG=$ARCANUM_CONFIG"
  echo "ARCANUM_GOOGLE_APP1_CLIENT_ID=$APP1_CLIENT_ID"
  echo "ARCANUM_GOOGLE_APP1_SECRET_FILE=$APP1_SECRET_FILE"
  for realm in shared-instance customer-acme; do
    r=$(echo "$realm" | tr 'a-z-' 'A-Z_')
    for client in app1 app1-backend app1-ingest app2-backend arcanum-sync; do
      c=$(echo "$client" | tr 'a-z-' 'A-Z_')
      echo "KC_${r}_${c}_SECRET=$(cat "secrets/kc_${realm}_${client}")"
    done
  done
  echo "GOOGLE_LOGIN_SECRET=$IDP_SECRET"
  echo "KC_TEST_USER_PASSWORD=$(cat secrets/test_user_password)"
  echo "KC_BOOTSTRAP_ADMIN_PASSWORD=$(cat secrets/keycloak_admin_password)"
  echo "KC_DB_PASSWORD=$(cat secrets/keycloak_db_password)"
  echo "OAUTH2_PROXY_COOKIE_SECRET_APP1=$(cat secrets/oauth2_proxy_cookie_app1)"
} > .env
chmod 600 .env
echo "wrote .env"
