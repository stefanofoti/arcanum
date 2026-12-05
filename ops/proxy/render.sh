#!/usr/bin/env bash
# Render the oauth2-proxy and Caddy files of one application (design WP 1.4).
#
#   ops/proxy/render.sh [--runtime] <app.env> <output dir>
#
# --runtime (EDGE=caddy only): no host name in the files. The Caddy block reads
# {$APP_HOST_VAR} from the edge's environment, the oauth2-proxy service its host names
# from the Compose environment (.env). README, "Values read at start".
# Writes into the output dir (the instance's Compose project):
#   oauth2-proxy/<APP>.cfg, oauth2-proxy/<APP>.yaml   oauth2-proxy configuration
#   oauth2-proxy.d/<APP>.compose.yaml                 Compose service (extends: or include:)
#   caddy/apps.d/<APP>.caddy                          Caddy site block, imported by the Caddyfile:
#                                                       import apps.d/*.caddy
# With EDGE=nginx, instead of the Caddy block:
#   nginx/apps.d/<APP>.conf                           nginx server block (http context):
#                                                       include apps.d/*.conf;
#   nginx/arcanum.d/<INSTANCE>.conf                   only with ARCANUM_HOST: the Arcanum callback route
# Placeholders are @NAME@; ${...} in the output is for Compose. An unset value is an error.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
die() { echo "render.sh: $*" >&2; exit 1; }
runtime=false
if [[ ${1:-} == --runtime ]]; then runtime=true; shift; fi
[[ $# -eq 2 ]] || die "usage: render.sh [--runtime] <app.env> <output dir>"
envfile=$1 out=$2
[[ -f $envfile ]] || die "no such file: $envfile"
# shellcheck disable=SC1090
(source "$envfile") >/dev/null 2>&1 || die "$envfile does not source"
source "$envfile"
for v in INSTANCE APP BACKEND; do [[ -n ${!v:-} ]] || die "$envfile: $v is not set"; done
[[ $APP =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "APP must be a client id of letters, digits and -: $APP"
[[ $INSTANCE =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "INSTANCE must be a realm name: $INSTANCE"
up=$(echo "$APP" | tr 'a-z-' 'A-Z_')
if [[ $runtime == true ]]; then
  # Names of the variables that hold the host names at start, not the values.
  APP_HOST_VAR=${APP_HOST_VAR:-${up}_HOST} AUTH_HOST_VAR=${AUTH_HOST_VAR:-AUTH_HOST}
  for v in APP_HOST_VAR AUTH_HOST_VAR; do
    [[ ${!v} =~ ^[A-Z_][A-Z0-9_]*$ ]] || die "$v must be a variable name: ${!v}"
  done
  [[ -z ${APP_HOST:-}${ISSUER:-} ]] || die "--runtime: APP_HOST and ISSUER come from the environment at start; set APP_HOST_VAR and AUTH_HOST_VAR instead"
  APP_HOST="{\$$APP_HOST_VAR}"           # Caddy's placeholder, replaced when the edge starts
  ISSUER='${ARCANUM_ISSUER}'              # oauth2-proxy's alpha configuration, replaced when it starts
else
  for v in APP_HOST ISSUER; do [[ -n ${!v:-} ]] || die "$envfile: $v is not set"; done
  [[ $APP_HOST =~ ^[a-z0-9.-]+$ ]] || die "APP_HOST must be a host name: $APP_HOST"
  [[ $ISSUER == https://*/realms/$INSTANCE ]] || die "ISSUER must be https://<host>/realms/$INSTANCE, not $ISSUER"
  APP_HOST_VAR='' AUTH_HOST_VAR=''
fi
[[ $BACKEND =~ ^[a-z0-9.-]+:[0-9]+$ ]] || die "BACKEND must be service:port: $BACKEND"

PROXY_SERVICE=${PROXY_SERVICE:-oauth2-proxy-$APP}
CLIENT_SECRET_NAME=${CLIENT_SECRET_NAME:-kc_${INSTANCE}_${APP}}
COOKIE_SECRET_VAR=${COOKIE_SECRET_VAR:-OAUTH2_PROXY_COOKIE_SECRET_$up}
REDIS_URL=${REDIS_URL:-redis://redis:6379/0}
COOKIE_REFRESH=${COOKIE_REFRESH:-4m}
# Long sessions (offline_access): the realm's application has "offlineSessions": true. The cookie then lasts as long
# as the realm's longest offline session (offlineSessionMaxLifespan, 90 days by default); Keycloak's offline idle
# timeout (30 days) ends an unused session earlier, at its first refresh.
OFFLINE_ACCESS=${OFFLINE_ACCESS:-false}
[[ $OFFLINE_ACCESS == true || $OFFLINE_ACCESS == false ]] || die "OFFLINE_ACCESS must be true or false: $OFFLINE_ACCESS"
if [[ $OFFLINE_ACCESS == true ]]; then COOKIE_EXPIRE=${COOKIE_EXPIRE:-2160h}; SCOPE="openid email profile offline_access"
else COOKIE_EXPIRE=${COOKIE_EXPIRE:-10h}; SCOPE="openid email profile"; fi
[[ $COOKIE_EXPIRE =~ ^[0-9]+[mh]$ ]] || die "COOKIE_EXPIRE must be minutes or hours, e.g. 10h: $COOKIE_EXPIRE"
OAUTH2_PROXY_IMAGE=${OAUTH2_PROXY_IMAGE:-quay.io/oauth2-proxy/oauth2-proxy:v7.12.0-alpine}
CONFIG_DIR=${CONFIG_DIR:-../oauth2-proxy}   # relative to oauth2-proxy.d/, where Compose resolves extends: paths
EDGE=${EDGE:-caddy}
[[ $EDGE == caddy || $EDGE == nginx ]] || die "EDGE must be caddy or nginx: $EDGE"
[[ $runtime == false || $EDGE == caddy ]] || die "--runtime needs EDGE=caddy: nginx does not read its environment"
APP_VAR=$(echo "$APP" | tr '-' '_')
ARCANUM_SERVICE=${ARCANUM_SERVICE:-arcanum}
if [[ $EDGE == nginx ]]; then
  [[ -n ${NGINX_TLS_INCLUDE:-} ]] || die "EDGE=nginx needs NGINX_TLS_INCLUDE, the file with ssl_certificate and ssl_certificate_key"
  [[ -z ${ARCANUM_HOST:-} || $ARCANUM_HOST =~ ^[a-z0-9.-]+$ ]] || die "ARCANUM_HOST must be a host name: $ARCANUM_HOST"
  [[ $ARCANUM_SERVICE =~ ^[a-z0-9.-]+$ ]] || die "ARCANUM_SERVICE must be a service name: $ARCANUM_SERVICE"
fi
NGINX_TLS_INCLUDE=${NGINX_TLS_INCLUDE:-} ARCANUM_HOST=${ARCANUM_HOST:-}

# Bearer clients. backend (default): straight to the backend, which verifies the JWT.
# proxy: through oauth2-proxy too, which lets in only a JWT of the realm with
# BEARER_AUDIENCE; nothing else with a bearer token reaches the backend, which still
# verifies the JWT.
BEARER=${BEARER:-backend}
[[ $BEARER == backend || $BEARER == proxy ]] || die "BEARER must be backend or proxy: $BEARER"
if [[ $BEARER == proxy ]]; then
  [[ ${BEARER_AUDIENCE:-} =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "BEARER=proxy needs BEARER_AUDIENCE, the audience of the API's JWTs: ${BEARER_AUDIENCE:-}"
fi
# Public routes: paths that reach the backend without a session or a token check at
# the edge, for example "/api/v1/public/* /files/upload/*". An entry ending in /* is
# a prefix; any other entry is an exact path. The edge removes Authorization on them.
PUBLIC_PATHS=${PUBLIC_PATHS:-}
read -r -a public <<< "$PUBLIC_PATHS"
for p in "${public[@]}"; do
  [[ $p =~ ^/[A-Za-z0-9._/-]*(/\*)?$ && $p != *//* ]] || die "PUBLIC_PATHS entry must be /path or /prefix/*: $p"
  [[ $p != /oauth2* && $p != / && $p != /\* ]] || die "PUBLIC_PATHS entry may not cover / or /oauth2: $p"
done

# Snippets for the templates, one line per argument: add VAR line...
add() { local -n _v=$1; shift; local l; for l in "$@"; do _v+=$l$'\n'; done; }
CADDY_PUBLIC='' CADDY_BEARER='' NGINX_PUBLIC='' NGINX_AUTH_HEADER='' NGINX_BEARER_DISPATCH='' NGINX_BEARER_LOCATION='' OAUTH2_BEARER=''
OAUTH2_HOSTS='' OAUTH2_ENV=''
if [[ $runtime == true ]]; then
  add OAUTH2_HOSTS '# redirect_url, whitelist_domains and the bearer issuer come from the environment' \
    '# (render.sh --runtime: the Compose service sets them from .env).'
  add OAUTH2_ENV '      # Host names from .env, read at start (render.sh --runtime).' \
    '      OAUTH2_PROXY_REDIRECT_URL: https://${@APP_HOST_VAR@:?set @APP_HOST_VAR@ in .env}/oauth2/callback' \
    '      OAUTH2_PROXY_WHITELIST_DOMAINS: ${@APP_HOST_VAR@:?set @APP_HOST_VAR@ in .env}' \
    '      ARCANUM_ISSUER: https://${@AUTH_HOST_VAR@:?set @AUTH_HOST_VAR@ in .env}/realms/@INSTANCE@'
else
  add OAUTH2_HOSTS 'redirect_url = "https://@APP_HOST@/oauth2/callback"' 'whitelist_domains = ["@APP_HOST@"]'
fi
if [[ -n $PUBLIC_PATHS ]]; then
  read -r -a public <<< "$PUBLIC_PATHS"
  add CADDY_PUBLIC $'\t# Public routes: no session, no token check here; the backend checks its own' \
    $'\t# tokens. Any Authorization sent by the client is removed.' \
    $'\t@public path '"${public[*]}" $'\thandle @public {' $'\t\trequest_header -Authorization' $'\t\treverse_proxy @BACKEND@' $'\t}' ''
  add NGINX_PUBLIC $'\t# Public routes: no session, no token check here; the backend checks its own' \
    $'\t# tokens. Any Authorization sent by the client is removed.'
  for p in "${public[@]}"; do
    if [[ $p == */\* ]]; then loc="^~ ${p%\*}"; else loc="= $p"; fi
    add NGINX_PUBLIC $'\tlocation '"$loc"' {' $'\t\tproxy_pass http://@BACKEND@;' $'\t\tproxy_set_header Authorization "";' \
      $'\t\tproxy_set_header Host $host;' $'\t\tproxy_set_header X-Forwarded-Proto https;' \
      $'\t\tproxy_set_header X-Forwarded-For $remote_addr;' $'\t}' ''
  done
fi
if [[ $BEARER == backend ]]; then
  add CADDY_BEARER $'\t# Bearer clients (CLI, API tokens) bypass oauth2-proxy and meet the same JWT' \
    $'\t# verification in the backend (section 3.2, point 3).' \
    $'\t@bearer header Authorization "Bearer *"' $'\thandle @bearer {' $'\t\treverse_proxy @BACKEND@' $'\t}'
  add NGINX_AUTH_HEADER $'\t\t# Only the cookie decides; a client Authorization never reaches the check.' \
    $'\t\tproxy_set_header Authorization "";'
  add NGINX_BEARER_DISPATCH $'\t\terror_page 418 = @bearer;' $'\t\tif ($bearer_@APP_VAR@) { return 418; }'
  add NGINX_BEARER_LOCATION $'\t# Bearer clients (CLI, API tokens, native apps) bypass oauth2-proxy and meet the' \
    $'\t# JWT verification in the backend (section 3.2, point 3).' $'\tlocation @bearer {' $'\t\tproxy_pass http://@BACKEND@;' \
    $'\t\tproxy_set_header Host $host;' $'\t\tproxy_set_header X-Forwarded-Proto https;' \
    $'\t\tproxy_set_header X-Forwarded-For $remote_addr;' $'\t}' ''
else
  add CADDY_BEARER $'\t# Bearer clients go through oauth2-proxy too: it lets in only a JWT of the realm' \
    $'\t# with audience @BEARER_AUDIENCE@, and its 401 goes back to the client without a' \
    $'\t# redirect. The backend verifies the JWT again.' \
    $'\t@bearer header Authorization "Bearer *"' $'\thandle @bearer {' $'\t\tforward_auth @PROXY_SERVICE@:4180 {' \
    $'\t\t\turi /oauth2/auth' $'\t\t\tcopy_headers Authorization' $'\t\t}' $'\t\treverse_proxy @BACKEND@' $'\t}'
  add NGINX_AUTH_HEADER $'\t\t# BEARER=proxy: a bearer token is checked here too (skip_jwt_bearer_tokens);' \
    $'\t\t# the backend still receives only the Authorization of the answer.' \
    $'\t\tproxy_set_header Authorization $http_authorization;'
  add OAUTH2_BEARER '' '# BEARER=proxy: a bearer JWT of the realm with audience @BEARER_AUDIENCE@ is a' \
    '# session too; any other bearer token is refused. The backend verifies it again.' \
    'skip_jwt_bearer_tokens = true'
  if [[ $runtime == true ]]; then
    add OAUTH2_ENV '      OAUTH2_PROXY_EXTRA_JWT_ISSUERS: https://${@AUTH_HOST_VAR@:?set @AUTH_HOST_VAR@ in .env}/realms/@INSTANCE@=@BEARER_AUDIENCE@'
  else
    add OAUTH2_BEARER 'extra_jwt_issuers = ["@ISSUER@=@BEARER_AUDIENCE@"]'
  fi
fi
BEARER_AUDIENCE=${BEARER_AUDIENCE:-}
TLS_LINE=
[[ -z ${TLS_IMPORT:-} ]] || TLS_LINE=$'\timport '$TLS_IMPORT
# The refresh must come before the access token expires (decision 47).
[[ $COOKIE_REFRESH =~ ^[0-9]+m$ ]] && (( ${COOKIE_REFRESH%m} < 5 )) || die "COOKIE_REFRESH must be under 5 minutes, e.g. 4m: $COOKIE_REFRESH"
[[ $REDIS_URL == redis://* || $REDIS_URL == rediss://* ]] || die "REDIS_URL must be redis:// or rediss://"

render() { # template, destination
  local t dst=$2 line k
  t=$(cat "$here/templates/$1")
  # Snippets first: they hold placeholders of their own.
  for k in CADDY_PUBLIC CADDY_BEARER NGINX_PUBLIC NGINX_AUTH_HEADER NGINX_BEARER_DISPATCH NGINX_BEARER_LOCATION OAUTH2_BEARER OAUTH2_HOSTS OAUTH2_ENV APP_HOST_VAR AUTH_HOST_VAR INSTANCE APP APP_HOST ISSUER BACKEND PROXY_SERVICE CLIENT_SECRET_NAME COOKIE_SECRET_VAR REDIS_URL COOKIE_REFRESH COOKIE_EXPIRE SCOPE OAUTH2_PROXY_IMAGE CONFIG_DIR TLS_LINE APP_VAR NGINX_TLS_INCLUDE ARCANUM_HOST ARCANUM_SERVICE BEARER_AUDIENCE; do
    t=${t//@$k@/${!k}}
  done
  if [[ $t =~ @[A-Z_]+@ ]]; then
    # Caddy matchers and nginx named locations (@bearer) are lower case; anything upper case left is a missing value.
    die "unreplaced placeholder ${BASH_REMATCH[0]} in $1"
  fi
  mkdir -p "$(dirname "$dst")"
  printf '%s\n' "$t" > "$dst"
  echo "wrote $dst"
}
render oauth2-proxy.cfg.tmpl "$out/oauth2-proxy/$APP.cfg"
render oauth2-proxy.yaml.tmpl "$out/oauth2-proxy/$APP.yaml"
render oauth2-proxy.compose.yaml.tmpl "$out/oauth2-proxy.d/$APP.compose.yaml"
if [[ $EDGE == caddy ]]; then
  render app.caddy.tmpl "$out/caddy/apps.d/$APP.caddy"
else
  render app.nginx.conf.tmpl "$out/nginx/apps.d/$APP.conf"
  [[ -z ${ARCANUM_HOST:-} ]] || render arcanum-callback.nginx.conf.tmpl "$out/nginx/arcanum.d/$INSTANCE.conf"
fi
