#!/usr/bin/env bash
# CI entry point (WP 1.12): the same steps run on the GitHub runner and on a
# developer machine, so a red pipeline can be reproduced with one command.
#
#   ci/run.sh static        no stack: JWT contract of both middlewares (T1-T3),
#                           proxy templates, shell syntax of ops/ and prototype/
#   ci/run.sh stack         the prototype on the provider mock, from nothing:
#                           init, build, up, then T1-T6 (T5 takes 6 minutes), T19, Arcanum end
#                           to end on both instances (T7, T13), the chained consent, T18 on the
#                           container, WP 1.2/1.10/1.11
#   ci/run.sh slow          the long ones, on the running stack: the 10-minute
#                           session test, the Keycloak and per-instance ops cycles
#   ci/run.sh api           Arcanum: go vet, go test -race, staticcheck against a throwaway
#                           Postgres; api/openapi.yaml valid OpenAPI 3.1 and every call the
#                           acceptance tests make validated against it (WP 2.11). Needs Docker
#                           and: pip install openapi-spec-validator jsonschema pyyaml referencing
#   ci/run.sh load          Arcanum: the concurrency load test of WP 2.18 (about 2 minutes,
#                           Docker only); figures in ci/out/load.json. LOAD_* variables
#                           change it (test/acceptance/load_test.go)
#   ci/run.sh all           static, api, then stack
#
# Every script runs even if an earlier one failed; the summary lists each, and
# the exit status is 1 if any failed. A script's own output goes to
# ci/out/<name>.log, and is printed when it fails.
#
# `stack` and `slow` need Docker, jq, curl, openssl and Node with Playwright
# (NODE_PATH, as the prototype scripts expect; on the runner the workflow
# installs it). They bring up the prototype on the mock, which takes the
# ports 443 and 8444: stop any other copy of the stack first. `stack` starts
# from a clean state only with CI_FRESH=1 (docker compose down -v), which the
# runner sets; locally it keeps your volumes and .env unless you ask.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
OUT=$ROOT/ci/out; mkdir -p "$OUT"
RESULTS=()

run() { # name, directory, command...
  local name=$1 dir=$2; shift 2
  local log=$OUT/$name.log start=$SECONDS
  printf '  %-34s' "$name"
  if (cd "$ROOT/$dir" && "$@") > "$log" 2>&1; then
    printf 'pass  %4ds\n' $((SECONDS - start)); RESULTS+=("pass $name")
  else
    printf 'FAIL  %4ds   (ci/out/%s.log)\n' $((SECONDS - start)) "$name"; RESULTS+=("FAIL $name")
    if [[ -n ${CI:-} ]]; then echo "::group::$name"; tail -n 80 "$log"; echo "::endgroup::"; fi
  fi
}

summary() {
  echo; local fails=0 r
  for r in "${RESULTS[@]}"; do [[ $r == FAIL* ]] && fails=$((fails + 1)); done
  echo "${#RESULTS[@]} steps, $fails failed"
  (( fails == 0 ))
}

static() {
  echo "Static checks"
  run jwt-contract-T1-T3 . modules/jwt/test.sh
  run proxy-templates . ops/proxy/test.sh
  run shell-syntax . bash -c 'for f in $(git ls-files "*.sh" "ops/keycloak/instances/*.env"); do bash -n "$f" || exit 1; done'
  run alert-rules . python3 -c "import yaml; [(lambda d: (d['groups'], [r['expr'] for g in d['groups'] for r in g['rules']]))(yaml.safe_load(open(f))) for f in ('ops/keycloak/alerts.rules.yml', 'ops/arcanum.alerts.rules.yml')]; d = yaml.safe_load(open('ops/arcanum.alerts.rules.yml')); assert len([r for g in d['groups'] for r in g['rules']]) >= 8"
}

api_checks() {
  echo "Arcanum and its API contract (WP 2.11)"
  run api-spec           . python3 api/check.py spec
  run arcanum-go-tests   . ci/arcanum-tests.sh "$OUT/exchanges.jsonl"
  run api-exchanges      . python3 api/check.py exchanges "$OUT/exchanges.jsonl" --min 500
}

load_test() {
  echo "Arcanum under load (WP 2.18)"
  run arcanum-load-test . ci/arcanum-tests.sh --load "$OUT/load.json"
}

stack_up() {
  echo "Stack on the provider mock"
  if [[ ${CI_FRESH:-} == 1 ]]; then (cd prototype && docker compose down -v >/dev/null 2>&1); fi
  run init prototype env PROTO_PROVIDER=mock scripts/init.sh
  run compose-up prototype bash -c 'docker compose up -d --build --wait --wait-timeout 600'
  [[ ${RESULTS[-1]} == pass* ]] || { docker compose -f prototype/compose.yaml ps -a > "$OUT/compose-ps.txt" 2>&1; docker compose -f prototype/compose.yaml logs --tail 40 > "$OUT/compose-logs.txt" 2>&1; return 1; }
}

stack_tests() {
  echo "Perimeter and login (T1-T4, T6, T19)"
  run WP0.1-containers-routes     prototype scripts/check.sh
  run T1-T2-T3-T6-T19-perimeter   prototype scripts/t-perimeter.sh
  run T4-browser-V1-V2            prototype scripts/t-browser.sh
  run WP0.2-login-mock            prototype scripts/t-login.sh
  run refresh-nonce               prototype scripts/t-refresh-nonce.sh
  run T20-native-grant            prototype scripts/t-native-grant.sh
  run T23-allowlist               prototype scripts/t-allowlist.sh
  run nginx-edge-T1-T4-T19        prototype scripts/t-nginx.sh
  echo "Arcanum on the stack (T7-T18 in process are in the api job)"
  run T7-T13-e2e-two-instances    prototype scripts/e2e-arcanum.sh
  run WP0.7-chained-consent       prototype scripts/t-chained.sh
  run T18-admin-socket            prototype scripts/t-admin.sh
  echo "User disabled (T5, about 6 minutes)"
  run T5-user-disabled            prototype scripts/t-disable.sh
  echo "Realm, offboarding, Keycloak operations"
  run WP1.2-realm-template        . ops/realm/test.sh
  run WP1.10-offboarding          prototype scripts/t-offboard.sh
  run WP1.11-backup-check         . ops/keycloak/backup.sh ops/keycloak/instances/prototype.env
  run WP1.11-restore-drill        . bash -c 'ops/keycloak/restore.sh ops/keycloak/instances/prototype.env "$(ls -d prototype/backups-keycloak/[0-9]*T*Z/ | sort | tail -n 1)"'
  # A runner's disk is 85 % full after the images are built: the disk alert is not what this step tests.
  run WP1.11-status               . env DISK_MAX_PCT=97 ops/keycloak/status.sh ops/keycloak/instances/prototype.env
}

slow_tests() {
  export DISK_MAX_PCT=97   # a runner's disk is 85 % full after the images are built; the disk alert is not what these steps test
  echo "Long tests (on the running stack)"
  run WP0.3-session-10min         prototype scripts/t-session.sh
  run WP1.11-keycloak-ops-cycle   prototype scripts/t-kc-ops.sh
  run ops-cycle-instance          prototype scripts/t-ops.sh
  run ops-cycle-nginx-edge        prototype env NGINX_OPS=1 NGINX_REFRESH=1 scripts/t-nginx.sh
}

case ${1:-} in
  static) static ;;
  api)    api_checks ;;
  load)   load_test ;;
  stack)  stack_up && stack_tests ;;
  slow)   slow_tests ;;
  all)    static; api_checks; stack_up && stack_tests ;;
  *)      sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
summary
