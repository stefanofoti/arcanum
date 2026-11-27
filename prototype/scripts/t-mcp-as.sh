#!/usr/bin/env bash
# WP 0.8, V4: Keycloak as authorization server for MCP clients.
# Probes what an MCP client needs: authorization-server metadata with PKCE
# S256; a client (Client ID Metadata Document, dynamic registration, or
# pre-registration); an access token whose audience is the MCP server
# (RFC 8707 resource, or the fallback: an optional client scope with an
# audience mapper). Everything it changes in the realm is restored.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl to Caddy), KC, MOCK
R=shared-instance; MCP=https://${H_MCP}/mcp
row() { printf '  %-58s %s\n' "$1" "$2"; }
claims() { cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null; }

echo "Metadata"
row "RFC 8414, path insertion (what MCP clients request)" "$(c -o /dev/null -w '%{http_code}' "$KC/.well-known/oauth-authorization-server/realms/$R")"
row "OIDC discovery under the realm" "$(c -o /dev/null -w '%{http_code}' "$KC/realms/$R/.well-known/openid-configuration")"
md=$(c "$KC/.well-known/oauth-authorization-server/realms/$R")
row "code_challenge_methods_supported" "$(jq -c .code_challenge_methods_supported <<<"$md")"
row "registration_endpoint" "$(jq -r '.registration_endpoint // "none"' <<<"$md")"
row "client_id_metadata_document_supported" "$(jq -r '.client_id_metadata_document_supported // "absent"' <<<"$md")"

echo "Clients"
row "client_id as a URL (Client ID Metadata Document)" "HTTP $(c -o /dev/null -w '%{http_code}' "$KC/realms/$R/protocol/openid-connect/auth?client_id=https%3A%2F%2Fclient.example%2Fmcp.json&redirect_uri=http%3A%2F%2F127.0.0.1%3A33418%2Fcb&response_type=code&scope=openid&code_challenge=x&code_challenge_method=S256")"
REG='{"client_name":"Probe MCP client","redirect_uris":["http://127.0.0.1:33418/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}'
r=$(c -H 'content-type: application/json' -d "$REG" "$KC/realms/$R/clients-registrations/openid-connect")
row "anonymous dynamic registration, default policies" "$(jq -r '.error_description // ("registered " + .client_id)' <<<"$r")"

ADMIN=$(c -d grant_type=password -d client_id=admin-cli -d username=admin --data-urlencode password="$(cat secrets/keycloak_admin_password)" $KCA/realms/master/protocol/openid-connect/token | jq -r .access_token)
A=(-H "Authorization: Bearer $ADMIN" -H 'content-type: application/json')
POL="$KCA/admin/realms/$R/components?type=org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy"
TH=$(c "${A[@]}" "$POL" | jq -c '[.[] | select(.subType=="anonymous" and .providerId=="trusted-hosts")][0]')
c "${A[@]}" -X DELETE "$KCA/admin/realms/$R/components/$(jq -r .id <<<"$TH")"
r=$(c -H 'content-type: application/json' -d "$REG" "$KC/realms/$R/clients-registrations/openid-connect")
CID=$(jq -r '.client_id // empty' <<<"$r")
row "same, with the Trusted Hosts policy removed" "$(jq -r '.error_description // ("registered, token_endpoint_auth_method " + .token_endpoint_auth_method)' <<<"$r")"
if [[ -n $CID ]]; then
  K=$(c "${A[@]}" "$KCA/admin/realms/$R/clients?clientId=$CID" | jq -r '.[0].id')
  row "  registered client" "$(c "${A[@]}" "$KCA/admin/realms/$R/clients/$K" | jq -c '{publicClient, consentRequired, fullScopeAllowed}')"
  c "${A[@]}" -X DELETE "$KCA/admin/realms/$R/clients/$K"
fi
c "${A[@]}" -X POST -d "$(jq -c 'del(.id)' <<<"$TH")" "$KCA/admin/realms/$R/components" -o /dev/null
row "Trusted Hosts policy restored" "$(c "${A[@]}" "$POL" | jq '[.[] | select(.providerId=="trusted-hosts")] | length') policy"

echo "Audience"
tok() { c -d grant_type=password -d client_id=proto-tester -d username=alice --data-urlencode password="$(cat secrets/test_user_password)" "$@" \
          "$KC/realms/$R/protocol/openid-connect/token" | jq -r .access_token | claims | jq -c .aud; }
row "token without resource" "aud $(tok)"
row "token with resource=$MCP (RFC 8707)" "aud $(tok -d "resource=$MCP")"
c "${A[@]}" -X POST "$KCA/admin/realms/$R/client-scopes" -d '{"name":"mcp-app1","protocol":"openid-connect","attributes":{"include.in.token.scope":"true","display.on.consent.screen":"false"},
  "protocolMappers":[{"name":"audience","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper","config":{"included.custom.audience":"'$MCP'","access.token.claim":"true","id.token.claim":"false"}}]}'
S=$(c "${A[@]}" "$KCA/admin/realms/$R/client-scopes" | jq -r '.[] | select(.name=="mcp-app1") | .id')
P=$(c "${A[@]}" "$KCA/admin/realms/$R/clients?clientId=proto-tester" | jq -r '.[0].id')
c "${A[@]}" -X PUT "$KCA/admin/realms/$R/clients/$P/optional-client-scopes/$S"
row "fallback: optional scope mcp-app1 with an audience mapper" "aud $(tok -d 'scope=openid mcp-app1')"
c "${A[@]}" -X DELETE "$KCA/admin/realms/$R/clients/$P/optional-client-scopes/$S"
c "${A[@]}" -X DELETE "$KCA/admin/realms/$R/client-scopes/$S"
row "probe scope removed" "ok"
