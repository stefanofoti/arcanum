#!/usr/bin/env bash
# Does the ID token Keycloak returns on refresh keep the nonce of the first
# one? oauth2-proxy v7.12 compares them and drops the session if they differ.
# Keycloak 25+ omits it unless the client has the "Nonce backwards compatible"
# mapper, as app1 does (FINDINGS.md, "Session refresh"). Re-run on every
# Keycloak or oauth2-proxy upgrade; if it fails, the fallback is insecureSkipNonce.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl to Caddy), KC, MOCK
export NODE_PATH=${NODE_PATH:-$(npm root -g)}
claims() { python3 -c 'import sys,json,base64;p=sys.stdin.read().strip().split(".")[1];c=json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)));print(json.dumps({k:c.get(k) for k in ("nonce","aud","sid")}))'; }
TOK=$KC/realms/shared-instance/protocol/openid-connect/token
S=(-d client_id=app1 --data-urlencode client_secret="$(cat secrets/kc_shared-instance_app1)")
read -r code verifier < <(node scripts/lib/browser.js code-with-nonce bob secrets/test_user_password n-probe-1)
t1=$(c "${S[@]}" -d grant_type=authorization_code -d code="$code" -d code_verifier="$verifier" -d redirect_uri=https://${H_APP1}/oauth2/callback $TOK)
t2=$(c "${S[@]}" -d grant_type=refresh_token -d refresh_token="$(jq -r .refresh_token <<<"$t1")" $TOK)
n1=$(jq -r .id_token <<<"$t1" | claims); n2=$(jq -r .id_token <<<"$t2" | claims)
echo "ID token after code exchange: $n1"
echo "ID token after refresh:       $n2"
if [[ -z $n1 || $(jq -r '.nonce // empty' <<<"$n1") == "" ]]; then echo "no nonce in the first ID token: the probe itself failed (is NODE_PATH set for Playwright?)"; exit 2
elif [[ $(jq -r .nonce <<<"$n2") == "$(jq -r .nonce <<<"$n1")" ]]; then echo "nonce kept: oauth2-proxy refresh works"; else echo "nonce NOT kept: oauth2-proxy drops the session at its first refresh (is the nonce mapper on app1?)"; exit 1; fi
