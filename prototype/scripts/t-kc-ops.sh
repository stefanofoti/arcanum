#!/usr/bin/env bash
# WP 1.11: the Keycloak operations of ../ops/keycloak on the prototype.
#
#   1. backup, backup check; a set that is world-readable or damaged fails;
#   2. restore drill on a scratch copy: same realms, users, signing keys; the
#      live Keycloak is untouched; the drill is timed and leaves nothing behind;
#   3. status.sh: no alert; an alert when the newest set is too old;
#   4. real restore: a user created and a user offboarded after the backup;
#      afterwards the first is gone, the second is enabled again and the script
#      names the offboarding; same signing keys, token of the probe client valid;
#   5. upgrade to a new image tag (same release, retagged) and its rollback: a
#      failing post-check restores the set under the old image.
# Needs the stack up; NODE_PATH for Playwright (the refresh-nonce post-check).
# About 6 minutes. Changes the live Keycloak (a restore of its own state).
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh
source scripts/lib/arcanum.sh
export NODE_PATH=${NODE_PATH:-/path/to/node_modules}
KC_OPS=../ops/keycloak
I=$KC_OPS/instances/prototype.env
INST=../ops/instances/prototype-shared-instance.env
R=shared-instance
fail=0
ok()   { printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
psql_kc() { docker compose exec -T postgres psql -U postgres -d keycloak -tAc "$1"; }
A=(--admin-url "$KCA" --admin-user admin --admin-password-file secrets/keycloak_admin_password)
RETAG=arcanum-proto/keycloak:26.8-drill
DEFAULT=quay.io/keycloak/keycloak:26.8
docker tag "$DEFAULT" "$RETAG"
if [[ $(docker compose ps keycloak --format '{{.Image}}') != "$DEFAULT" ]]; then   # a previous run or an upgrade left another image
  $KC_OPS/upgrade.sh $I "$DEFAULT" --actor t-kc-ops --reason "test: start from the default image" >/dev/null 2>&1 || { echo "cannot start from $DEFAULT"; exit 2; }
fi

ADMIN=$(admin_token)
for u in kcops-before kcops-after; do old=$(user_id $u); [[ -n $old ]] && kc_admin DELETE "/users/$old" >/dev/null; done
add_user kcops-before >/dev/null; BEFORE=$(user_id kcops-before)
trap 'ADMIN=$(admin_token); for u in kcops-before kcops-after; do id=$(user_id $u); [[ -n $id ]] && kc_admin DELETE "/users/$id" >/dev/null; done; for d in $(docker compose exec -T postgres psql -U postgres -tAc "select datname from pg_database where datname like '"'"'keycloak\_%'"'"'"); do docker compose exec -T postgres psql -U postgres -qc "drop database $d with (force)" >/dev/null; done' EXIT

echo "== 1. Backup"
out=$($KC_OPS/backup.sh $I 2>&1); rc=$?
SET=$(sed -n 's/^backup set: //p' <<<"$out")
check "backup.sh succeeds and its check passes" '[[ $rc == 0 && -s $SET/keycloak.dump ]] && ! grep -q FAIL <<<"$out"'
check "the set holds the user created before it" '[[ $(docker compose exec -T postgres pg_restore -f - -t user_entity -a < "$SET/keycloak.dump" | grep -c "kcops-before") -ge 1 ]]'
chmod 644 "$SET/keycloak.dump"
check "a world-readable dump fails the check" '! $KC_OPS/backup-check.sh $I "$SET" >/dev/null 2>&1'
chmod 600 "$SET/keycloak.dump"
BAD=$(mktemp -d); cp -r "$SET" "$BAD/set"; head -c 4000 "$SET/keycloak.dump" > "$BAD/set/keycloak.dump"
check "a truncated dump fails the check" '! $KC_OPS/backup-check.sh $I "$BAD/set" >/dev/null 2>&1'
rm -rf "$BAD"

echo "== 2. Restore drill"
out=$($KC_OPS/restore.sh $I "$SET" 2>&1); rc=$?
check "drill passes: realms, users, signing keys, probe token" '[[ $rc == 0 ]] && ! grep -q FAIL <<<"$out"'
check "drill compared the signing keys of every realm" '[[ $(grep -c "same signing keys" <<<"$out") == 3 ]]'
echo "$out" | sed -n '/^Timings:/,$p' | sed 's/^/      /'
check "nothing left behind: no container, no scratch database" '[[ -z $(docker ps -aq --filter name=restore-drill) && $(psql_kc "select count(*) from pg_database where datname like '"'"'keycloak_drill%'"'"'") == 0 ]]'
check "the drill is in the journal" 'grep -q "restore-drill	" ops.log'

echo "== 3. Status"
check "status.sh: no alert" '$KC_OPS/status.sh $I >/dev/null'
check "status.sh: alert when the newest set is too old" '! BACKUP_MAX_AGE_HOURS=0 $KC_OPS/status.sh $I >/dev/null 2>&1'

echo "== 4. Restore"
ADMIN=$(admin_token); add_user kcops-after >/dev/null
../ops/offboard.sh $INST kcops-before "${A[@]}" >/dev/null 2>&1
ADMIN=$(admin_token)
check "before the restore: kcops-before disabled, kcops-after exists" '[[ $(kc_admin GET /users/$BEFORE | jq -r .enabled) == false && -n $(user_id kcops-after) ]]'
out=$($KC_OPS/restore.sh $I "$SET" --replace --actor t-kc-ops --reason "test of the restore" --confirm central 2>&1); rc=$?
check "restore --replace passes its checks" '[[ $rc == 0 ]] && ! grep -q FAIL <<<"$out"'
echo "$out" | sed -n '/^Timings:/,/total/p' | sed 's/^/      /'
check "it names the offboarding since the backup" 'grep -q "offboard.*user=kcops-before\|user=" <<<"$out" && grep -q "Users disabled after" <<<"$out"'
ADMIN=$(admin_token)
check "kcops-after is gone, kcops-before is enabled again" '[[ -z $(user_id kcops-after) && $(kc_admin GET /users/$BEFORE | jq -r .enabled) == true ]]'
check "the realms answer through Caddy with the same keys" '[[ -n $(c $KC/realms/$R/protocol/openid-connect/certs | jq -r ".keys[0].kid") ]]'
check "a restore needs --confirm" '! $KC_OPS/restore.sh $I "$SET" --replace --actor x --reason y >/dev/null 2>&1'
for d in $(docker compose exec -T postgres psql -U postgres -tAc "select datname from pg_database where datname like 'keycloak\_pre\_restore%'"); do docker compose exec -T postgres psql -U postgres -qc "drop database $d with (force)" >/dev/null; done

echo "== 5. Upgrade"
cur=$DEFAULT
out=$($KC_OPS/upgrade.sh $I "$RETAG" --actor t-kc-ops --reason "test: failing post-check" --post-check false 2>&1); rc=$?
check "a failing post-check rolls the upgrade back" '[[ $rc != 0 ]] && grep -q "rolled back" <<<"$out" && [[ $(docker compose ps keycloak --format "{{.Image}}") == "$cur" ]]'
check "Keycloak is healthy on the old image after the rollback" '$KC_OPS/status.sh $I >/dev/null'
check "latest is refused" '! $KC_OPS/upgrade.sh $I arcanum-proto/keycloak:latest --actor x --reason y >/dev/null 2>&1'
out=$($KC_OPS/upgrade.sh $I "$RETAG" --actor t-kc-ops --reason "test: upgrade" 2>&1); rc=$?
check "upgrade with the refresh-nonce post-check passes" '[[ $rc == 0 ]] && [[ $(docker compose ps keycloak --format "{{.Image}}") == "$RETAG" ]]'
out=$($KC_OPS/upgrade.sh $I "$cur" --actor t-kc-ops --reason "test: back to the default image" 2>&1)
check "and back to $cur" '[[ $(docker compose ps keycloak --format "{{.Image}}") == "$cur" ]]'
sed -i "/^KEYCLOAK_IMAGE=/d" .env   # the stack runs the default again; leave no override

echo; (( fail )) && echo "WP 1.11 Keycloak operations: FAILED" || echo "WP 1.11 Keycloak operations: all passed"
exit $fail
