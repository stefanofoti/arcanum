#!/usr/bin/env bash
# WP 0.4 acceptance on the running stack: T1, T2, T3, T6 (design section 9.8),
# and the perimeter of each Arcanum (design 1.3): T19, and T13 in its new
# form. Each backend refusal is confirmed by the reason the reference
# middleware logs.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh   # host names, c (curl to Caddy), KC, MOCK

fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

code() { c -o /dev/null -w '%{http_code}' "$@"; }
user_token() { # realm client user
  c -d grant_type=password -d client_id="$2" -d username="$3" --data-urlencode password="$(cat secrets/test_user_password)" \
    "$KC/realms/$1/protocol/openid-connect/token" | jq -r .access_token; }
forge() { docker compose exec -T backend-app1 node -e "$(cat scripts/lib/forge.js)" "$1" "$2"; }
# Reason logged by a backend for its last refusal since a mark.
since() { date -u +%Y-%m-%dT%H:%M:%S; }
reason_since() { docker compose logs --since "$2" "$1" 2>/dev/null | grep -o '401 [A-Z]* [^ ]*: .*' | tail -1 | sed 's/.*: //'; }

T1=$(user_token shared-instance proto-tester alice)
T2=$(user_token shared-instance proto-tester-app2 alice)
ACME=$(user_token customer-acme proto-tester alice)
check "tokens from Keycloak" '[[ ${#T1} -gt 100 && ${#T2} -gt 100 && ${#ACME} -gt 100 ]]'

echo "Positive controls"
r=$(c -H "Authorization: Bearer $T1" https://${H_APP1}/api/whoami)
check "app1 token on backend app1: 200, aud app1-api" '[[ $(jq -r .aud <<<"$r") == app1-api && $(jq -r .service <<<"$r") == backend-app1 ]]'
r=$(c -H "Authorization: Bearer $T2" https://${H_APP2}/api/whoami)
check "app2 token on backend app2: 200, aud app2-api" '[[ $(jq -r .aud <<<"$r") == app2-api && $(jq -r .service <<<"$r") == backend-app2 ]]'

echo "T1: forged identity headers, no JWT"
FORGED=(-H 'X-Forwarded-User: alice' -H 'X-Forwarded-Email: alice@shared-instance.test' -H 'X-Auth-Request-User: alice'
        -H 'X-Auth-Request-Email: alice@shared-instance.test' -H 'X-Forwarded-Preferred-Username: alice' -H 'Remote-User: alice')
check "browser path (no cookie): redirected to sign-in, never reaches the backend" \
  '[[ $(code "${FORGED[@]}" https://${H_APP1}/api/whoami) == 302 ]]'
check "bearer path with a non-JWT: 401" '[[ $(code "${FORGED[@]}" -H "Authorization: Bearer forged" https://${H_APP1}/api/whoami) == 401 ]]'
inside=$(docker compose exec -T caddy wget -S -qO- --header 'X-Forwarded-User: alice' --header 'X-Auth-Request-User: alice' \
           http://backend-app1:8080/api/whoami 2>&1 | grep -o 'HTTP/1.1 [0-9]*' | head -1)
check "inside the network, identity headers only: 401 ($inside)" '[[ $inside == "HTTP/1.1 401" ]]'

echo "T2: fake bearer tokens"
t2() { # label token expected-reason
  local mark; mark=$(since); sleep 1
  local got; got=$(code -H "Authorization: Bearer $2" https://${H_APP1}/api/whoami)
  local why; why=$(reason_since backend-app1 "$mark")
  local want=$3
  check "$1: $got ($why)" '[[ $got == 401 && $why == "$want" ]]'; }
t2 "alg none"                        "$(forge none "$T1")"        "algorithm_not_allowed"
t2 "same kid, signed by another key" "$(forge resigned "$T1")"    "bad_signature"
t2 "unknown key id"                  "$(forge unknown-kid "$T1")" "unknown_key"
t2 "payload changed (sub)"           "$(forge tampered "$T1")"    "bad_signature"
t2 "wrong audience (app2 token)"     "$T2"                        "wrong_audience"
t2 "other realm (customer-acme)"     "$ACME"                      "unknown_key"
ok "expired, wrong issuer with a known key, nbf: covered by stub-backend/test (node --test); a Keycloak token cannot be aged here"

echo "T3: direct port"
ports=$(docker compose ps backend-app1 backend-app2 --format '{{.Ports}}' | tr '\n' ' ')
check "backend ports not published on the host ($ports)" '[[ $ports != *"->"* ]]'
inside=$(docker compose exec -T caddy wget -S -qO- http://backend-app1:8080/api/whoami 2>&1 | grep -o 'HTTP/1.1 [0-9]*' | head -1)
check "from inside the network without JWT: 401 ($inside)" '[[ $inside == "HTTP/1.1 401" ]]'

echo "T6: token of application 1 on application 2"
mark=$(since); sleep 1
got=$(code -H "Authorization: Bearer $T1" https://${H_APP2}/api/whoami)
why=$(reason_since backend-app2 "$mark")
check "app1 token on backend app2: $got ($why)" '[[ $got == 401 && $why == "wrong_audience" ]]'

echo "T19: each Arcanum from outside the instance (R24)"
ports=$(docker compose ps arcanum arcanum-acme --format '{{.Ports}}' | tr '\n' ' ')
check "no Arcanum port published on the host ($ports)" '[[ $ports != *"->"* ]]'
for pair in arcanum:$H_ARCANUM arcanum-acme:$H_ARCANUM_ACME; do
  svc=${pair%%:*} h=${pair#*:}
  # 127.0.0.11 is Docker's embedded DNS resolver, inside the container's network namespace.
  listen=$(docker compose exec -T $svc netstat -ltn 2>/dev/null | awk 'NR>2 && $4 !~ /^127\.0\.0\.11:/ {print $4}' | sed 's/.*://' | sort -u | tr '\n' ' ')
  check "$svc listens only on 8080 (public), 8443 (callers) and 9090 (metrics), no other TCP port ($listen)" '[[ $listen == "8080 8443 9090 " ]]'
  check "the metrics are not through Caddy: https://$h/metrics is not Arcanum's page" '[[ $(code "https://$h/metrics") != 200 ]]'
  got=$(code "https://$h/v1/oauth/callback")
  check "https://$h/v1/oauth/callback: answered by Arcanum ($got, no state)" '[[ $got == 400 ]]'
  for req in "GET /healthz" "GET /readyz" "GET /" "POST /v1/tokens" "GET /v1/events" "GET /v1/connections/conn_x" \
             "POST /v1/connections/authorize" "POST /v1/connections/complete" "POST /v1/oauth/callback"; do
    got=$(code -X "${req% *}" "https://$h${req#* }")
    check "https://$h: $req not routed ($got)" '[[ $got == 404 ]]'
  done
done
ok "admin socket (section 4.8): not built in the spike yet (WP 2.1, 2.10b); its check comes with it"

echo "T13: a token of one realm on the Arcanum of the other (R25)"
svc_token() { # realm client
  c -d grant_type=client_credentials -d client_id="$2" --data-urlencode client_secret="$(cat "secrets/kc_$1_$2")" \
    "$KC/realms/$1/protocol/openid-connect/token" | jq -r .access_token; }
arcanum_api() { docker compose exec -T toolbox curl -sS -o /dev/null -w '%{http_code}' "$@"; }
SVC_SHARED=$(svc_token shared-instance app1-backend)
SVC_ACME=$(svc_token customer-acme app1-backend)
got=$(arcanum_api -H "Authorization: Bearer $SVC_SHARED" http://arcanum:8443/v1/events)
check "positive control: service token of shared-instance on its own Arcanum: $got" '[[ $got == 200 ]]'
mark=$(since); sleep 1
got=$(arcanum_api -H "Authorization: Bearer $SVC_ACME" http://arcanum:8443/v1/events)
why=$(docker compose logs --no-log-prefix --since "$mark" arcanum 2>/dev/null | grep '"authentication refused"' | tail -1 | jq -r .err)
check "service token of customer-acme on the Arcanum of shared-instance: $got ($why)" '[[ $got == 401 ]]'
got=$(arcanum_api -H "Authorization: Bearer $ACME" -H "X-User-Token: $ACME" http://arcanum:8443/v1/events)
check "user JWT of customer-acme as service token on shared-instance: $got" '[[ $got == 401 ]]'
got=$(arcanum_api -H "Authorization: Bearer $SVC_SHARED" http://arcanum-acme:8443/v1/events)
check "service token of shared-instance on the Arcanum of customer-acme: $got" '[[ $got == 401 ]]'
got=$(arcanum_api -H "Authorization: Bearer $SVC_ACME" http://arcanum-acme:8443/v1/events)
check "positive control: service token of customer-acme on its own Arcanum: $got" '[[ $got == 200 ]]'

echo
if (( fail )); then echo "WP 0.4 perimeter, T13, T19: FAILED"; exit 1; else echo "WP 0.4 perimeter, T13, T19: all passed"; fi
