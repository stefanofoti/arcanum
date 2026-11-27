#!/usr/bin/env bash
# The ops/ scripts on the prototype (ops/README.md): the operations
# scripts of ../ops run against the Arcanum of customer-acme.
#
#   1. a connection for alice on customer-acme, then E4: decommission
#      (dry run, then for real), and the instance is gone everywhere;
#   2. E1: onboarding from scratch; status.sh healthy;
#   3. E2: a new connection, backup, backup check; then the host loses the
#      database and the master key; restore with the key from custody; the
#      token of the connection is released again;
#   4. E3: upgrade to a release tag and back, version visible;
#   5. E8: master-key rotation drill, v1 to v2 (prepare, activate, re-wrap,
#      retire), then back to the layout of compose.yaml by decommission and
#      onboarding.
# Needs the stack on the mock. Afterwards run check.sh, e2e-arcanum.sh and
# t-perimeter.sh: they must pass on the re-created instance. About 5 minutes.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh
[[ $PROTO_PROVIDER == mock ]] || { echo "t-ops.sh needs the stack on the mock (PROTO_PROVIDER=mock)" >&2; exit 2; }
OPS=../ops
I=$OPS/instances/prototype-customer-acme.env
RELEASE=arcanum-proto/arcanum:0.1.0-proto.1

fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
run()  { local log; log=$(mktemp); if "$@" > "$log" 2>&1; then rm -f "$log"; return 0; else sed 's/^/      | /' "$log" | tail -n 15; rm -f "$log"; return 1; fi; }
api()  { docker compose exec -T toolbox curl -sS "$@"; }
psql_acme() { docker compose exec -T postgres psql -U postgres -d arcanum_acme -tAc "$1" 2>/dev/null; }
token() { c -d grant_type=client_credentials -d client_id=app1-backend --data-urlencode client_secret="$(cat secrets/kc_customer-acme_app1-backend)" \
            "$KC/realms/customer-acme/protocol/openid-connect/token" | jq -r .access_token; }
alice() { c -d grant_type=password -d client_id=proto-tester -d username=alice --data-urlencode password="$(cat secrets/test_user_password)" \
            "$KC/realms/customer-acme/protocol/openid-connect/token" | jq -r .access_token; }
ACME_API=http://arcanum-acme:8443/v1
RET=https://${H_APP1_ACME}/connections/result

connect_alice() { # prints the connection id
  local svc u r authz cb back
  svc=$(token); u=$(alice)
  r=$(api -H "Authorization: Bearer $svc" -H "X-User-Token: $u" -H 'content-type: application/json' \
        -d '{"integration":"drive-file","return_url":"'$RET'"}' $ACME_API/connections/authorize)
  authz=$(jq -r .authorize_url <<<"$r")
  cb=$(c -o /dev/null -w '%{redirect_url}' "$authz&mock_account=alice-acme@gmail.test&mock_auto=1")
  back=$(c -o /dev/null -w '%{redirect_url}' "$cb")
  api -H "Authorization: Bearer $svc" -H "X-User-Token: $u" -H 'content-type: application/json' \
      -d '{"completion":"'${back#*completion=}'"}' $ACME_API/connections/complete | jq -r '.id // empty'
}
release_token() { # prints the HTTP status of POST /tokens for alice
  api -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(token)" -H "X-User-Token: $(alice)" -H 'content-type: application/json' \
      -d '{"integration":"drive-file","owner":{"type":"user"}}' $ACME_API/tokens
}
custody=$(bash -c "source $OPS/lib/common.sh; load_instance $I; echo \$CUSTODY_DIR")/customer-acme

echo "0. Starting point"
h=$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q arcanum-acme)" 2>/dev/null)
check "arcanum-acme is healthy" '[[ $h == healthy ]]'
if [[ -z $(psql_acme "SELECT id FROM connections LIMIT 1") ]]; then
  id=$(connect_alice); check "alice connected on customer-acme ($id)" '[[ $id == conn_* ]]'
fi
n=$(psql_acme "SELECT count(*) FROM connections")
check "customer-acme holds $n connection(s)" '(( n > 0 ))'

echo "1. E4: decommission customer-acme"
out=$($OPS/decommission.sh $I 2>&1)
check "dry run changes nothing and asks for --confirm customer-acme/$n" '[[ $out == *"--confirm customer-acme/$n"* && $(psql_acme "SELECT count(*) FROM connections") == "$n" ]]'
check "the old --revoke-caller flag is refused" '! run $OPS/decommission.sh $I --revoke-caller app1-backend=x'
docker compose stop arcanum-acme >/dev/null 2>&1
check "decommission with Arcanum stopped stops before destroying" \
  '! run $OPS/decommission.sh $I --actor t-ops --reason test --confirm customer-acme/$n && [[ $(psql_acme "SELECT count(*) FROM connections") == "$n" ]]'
docker compose up -d --wait arcanum-acme >/dev/null 2>&1
out=$($OPS/decommission.sh $I --actor t-ops --reason "t-ops.sh" --confirm customer-acme/$n 2>&1); rc=$?
(( rc == 0 )) || sed 's/^/      | /' <<<"$out" | tail -n 15
check "decommission runs" '(( rc == 0 ))'
check "every connection revoked through the admin socket ($(grep -c ' revoked$' <<<"$out"))" '[[ $(grep -c " revoked$" <<<"$out") == "$n" ]]'
check "no arcanum-acme container" '[[ -z $(docker compose ps -aq arcanum-acme) ]]'
check "no database arcanum_acme, no role" '[[ $(docker compose exec -T postgres psql -U postgres -tAc "SELECT count(*) FROM pg_database WHERE datname = '"'arcanum_acme'"'") == 0 && $(docker compose exec -T postgres psql -U postgres -tAc "SELECT count(*) FROM pg_roles WHERE rolname = '"'arcanum_acme'"'") == 0 ]]'
check "no callback route, no values file" '[[ ! -e caddy/arcanum.d/customer-acme.caddy && ! -e arcanum/values/customer-acme.env ]]'
check "no secret file of the Arcanum of customer-acme" '[[ -z $(ls secrets | grep "^arcanum_customer-acme_") ]]'
check "no custody entry" '[[ -z $(ls "$custody" 2>/dev/null) ]]'
code=$(c -o /dev/null -w '%{http_code}' "https://${H_ARCANUM_ACME}/v1/oauth/callback")
check "callback host no longer reaches an Arcanum ($code)" '[[ $code != 400 ]]'
check "the Arcanum of shared-instance is untouched" '[[ $(docker inspect -f "{{.State.Health.Status}}" "$(docker compose ps -q arcanum)") == healthy ]]'

echo "2. E1: onboard customer-acme"
check "onboard runs" 'run $OPS/onboard.sh $I'
check "status.sh: healthy, no alert" 'run $OPS/status.sh $I'
check "custody holds v1" '[[ -f $custody/master_v1.key && -f $custody/master_v1.meta ]]'
check "onboarding again is refused" '! run $OPS/onboard.sh $I'
id=$(connect_alice); check "alice connects on the new instance ($id)" '[[ $id == conn_* ]]'
code=$(release_token); check "token released ($code)" '[[ $code == 200 ]]'

echo "3. E2: backup and restore with the key from custody"
check "backup" 'run $OPS/backup.sh $I'
set_dir=$(ls -d backups/*/ | sort | tail -n 1)
check "backup check: database included, no key, custody holds the versions used" 'run $OPS/backup-check.sh $I $set_dir'
docker compose stop arcanum-acme >/dev/null 2>&1
docker compose exec -T postgres psql -q -U postgres -c 'DROP DATABASE arcanum_acme WITH (FORCE)' >/dev/null
shred -u secrets/arcanum_customer-acme_master_v1
check "disaster: database and host key gone" '[[ ! -e secrets/arcanum_customer-acme_master_v1 ]]'
check "restore runs" 'run $OPS/restore.sh $I $set_dir --actor t-ops --reason "restore drill" --confirm customer-acme'
check "the restored connection is there" '[[ $(psql_acme "SELECT id FROM connections") == "$id" ]]'
code=$(release_token); check "release is paused after the restore ($code)" '[[ $code == 503 ]]'
check "release status says who paused it" 'docker compose exec -T arcanum-acme arcanum admin release status | grep -q "t-ops"'
check "status.sh shows the pause" '$OPS/status.sh $I | grep -q "active release pauses.*instance by t-ops"'
check "release resume" 'docker compose exec -T arcanum-acme arcanum admin release resume --actor t-ops --reason "drill over" | grep -q "resumed"'
code=$(release_token); check "token released with the key from custody ($code)" '[[ $code == 200 ]]'

echo "4. E3: upgrade to a release and back"
docker image inspect $RELEASE >/dev/null 2>&1 || docker build -q --build-arg VERSION=${RELEASE##*:} -t $RELEASE ../arcanum >/dev/null
check "upgrade to ${RELEASE##*:}" 'run $OPS/upgrade.sh $I $RELEASE --actor t-ops --reason test'
v=$(docker compose exec -T arcanum-acme arcanum -version)
check "version visible: $v" '[[ $v == "${RELEASE##*:}" ]]'
docker tag arcanum-proto/arcanum:dev arcanum-proto/arcanum:0.0.0-nomatch
check "a tag that is not the release inside is refused" '! run $OPS/upgrade.sh $I arcanum-proto/arcanum:0.0.0-nomatch'
docker rmi arcanum-proto/arcanum:0.0.0-nomatch >/dev/null
check "back to dev" 'run $OPS/upgrade.sh $I arcanum-proto/arcanum:dev --actor t-ops --reason test'
code=$(release_token); check "token released after the upgrades ($code)" '[[ $code == 200 ]]'

echo "5. E8: master-key rotation drill (v1 to v2)"
# The Compose file is the operator's to edit: the drill edits a copy of it,
# compose.rotate.yaml (ignored by git), and the ops scripts use the copy.
ROT=(env COMPOSE_FILE_NAME=compose.rotate.yaml)
values=arcanum/values/customer-acme.env
rows_on() { psql_acme "SELECT count(*) FROM connections WHERE master_key_version = $1"; }
check "rows on v1 before the rotation ($(rows_on 1))" '(( $(rows_on 1) > 0 ))'
check "prepare" 'run $OPS/rotate-key.sh $I prepare --actor t-ops --reason "rotation drill"'
check "v2 generated, in custody, values file unchanged" '[[ -s secrets/arcanum_customer-acme_master_v2 && -f $custody/master_v2.key && $(grep ^ACTIVE_MASTER_KEY= $values) == ACTIVE_MASTER_KEY=1 ]]'
check "a second prepare is refused" '! run $OPS/rotate-key.sh $I prepare --actor t-ops --reason again'
out=$($OPS/rotate-key.sh $I activate --actor t-ops --reason "rotation drill" 2>&1)
check "activate without the mount is refused and prints it" '[[ $out == *"target: arcanum_master_v2"* && $(grep ^ACTIVE_MASTER_KEY= $values) == ACTIVE_MASTER_KEY=1 ]]'
sed -E '/arcanum_customer-acme_master_v1[,:]/{p;s/master_v1/master_v2/g}' compose.yaml > compose.rotate.yaml
check "activate" 'run "${ROT[@]}" $OPS/rotate-key.sh $I activate --actor t-ops --reason "rotation drill"'
check "values file: v2 active, v1 still read" '[[ $(grep ^ACTIVE_MASTER_KEY= $values) == ACTIVE_MASTER_KEY=2 && $(grep ^MASTER_KEY_VERSIONS= $values) == MASTER_KEY_VERSIONS=1,2 ]]'
code=$(release_token); check "token released during the re-wrap ($code)" '[[ $code == 200 ]]'
for _ in $(seq 1 30); do [[ $(rows_on 1) == 0 ]] && docker compose exec -T arcanum-acme arcanum admin keys status | grep -q "nothing left" && break; sleep 5; done
check "re-wrap job moved every row to v2 ($(rows_on 1) left on v1)" '[[ $(rows_on 1) == 0 && $(rows_on 2) -gt 0 ]]'
check "retire is refused while the Compose file mounts v1" '! run "${ROT[@]}" $OPS/rotate-key.sh $I retire --actor t-ops --reason "rotation drill"'
sed -i '/arcanum_customer-acme_master_v1[,:]/d' compose.rotate.yaml
check "retire" 'run "${ROT[@]}" $OPS/rotate-key.sh $I retire --actor t-ops --reason "rotation drill"'
check "v1 gone from the values file and the host, kept in custody as retired" \
  '[[ $(grep ^MASTER_KEY_VERSIONS= $values) == MASTER_KEY_VERSIONS=2 && ! -e secrets/arcanum_customer-acme_master_v1 && -f $custody/master_v1.key ]] && grep -q "^retired=" $custody/master_v1.meta'
code=$(release_token); check "token released with v2 only ($code)" '[[ $code == 200 ]]'
check "status.sh: no alert on v2" 'run "${ROT[@]}" $OPS/status.sh $I'
check "keys status: v2 only, nothing to re-wrap" 'docker compose exec -T arcanum-acme arcanum admin keys status | grep -q "loaded versions \[2\]"'
# Back to the prototype's layout, where compose.yaml mounts v1: the instance
# is decommissioned from the copy and onboarded again from compose.yaml.
n=$(psql_acme "SELECT count(*) FROM connections")
check "back to the layout of compose.yaml: decommission" 'run "${ROT[@]}" $OPS/decommission.sh $I --actor t-ops --reason "end of rotation drill" --confirm customer-acme/$n'
rm -f compose.rotate.yaml
check "back to the layout of compose.yaml: onboard" 'run $OPS/onboard.sh $I'
check "status.sh after the drill" 'run $OPS/status.sh $I'

echo
if (( fail )); then echo "ops scripts on the prototype: FAILED"; exit 1; else echo "ops scripts on the prototype: all passed"; fi
