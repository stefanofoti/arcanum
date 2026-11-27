#!/usr/bin/env bash
# Keycloak login theme "arcanum": structure checks and screenshots of the login pages in both realms,
# Italian and English, dark and light, desktop and phone width.
# Screenshots go to evidence/<date>-theme/. Needs Playwright (NODE_PATH, see README).
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/hosts.sh

export NODE_PATH=${NODE_PATH:-$(npm root -g)} HOST_SUFFIX
OUT=${THEME_OUT:-evidence/$(date +%F)-theme}
fail=0
for realm in shared-instance customer-acme; do
  echo "realm $realm"
  res=$(node scripts/lib/theme.js "$realm" "$OUT") || { echo "  FAIL the browser step crashed"; fail=1; continue; }
  while IFS=$'\t' read -r ok name detail; do
    if [[ $ok == true ]]; then printf '  \033[32mok\033[0m   %s\n' "$name"
    else printf '  \033[31mFAIL\033[0m %s %s\n' "$name" "$detail"; fail=1; fi
  done < <(jq -r '.[] | [.ok, .name, .detail] | @tsv' <<<"$res")
done
echo "screenshots: $OUT"
exit $fail
