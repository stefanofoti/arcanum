#!/usr/bin/env bash
# The Go tests of Arcanum, with a throwaway Postgres (WP 2.11, 2.18).
#
#   ci/arcanum-tests.sh [exchange log]
#   ci/arcanum-tests.sh --load [report file]
#
# Runs `go vet`, `go test -race ./...` and staticcheck in a golang image, against
# a Postgres container that is removed afterwards. With a log file name, every
# call the acceptance tests make is recorded there for `api/check.py exchanges`.
# With --load it runs the load test of WP 2.18 instead (test/acceptance/load_test.go,
# about 2 minutes; LOAD_* variables are passed through) and writes its figures
# to the report file. Needs only Docker. The Go build cache is a Docker volume, so a second run is quick.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
LOAD=0; [[ ${1:-} == --load ]] && { LOAD=1; shift; }
LOG=${1:-}
GO_IMAGE=${GO_IMAGE:-golang:1.26}
DB=arcanum-ci-db-$$
cleanup() { docker rm -f "$DB" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$DB" -e POSTGRES_PASSWORD=test -p 127.0.0.1::5432 postgres:17-alpine >/dev/null
port=$(docker port "$DB" 5432/tcp | head -n 1 | sed 's/.*://')
for _ in $(seq 1 60); do
  docker exec "$DB" pg_isready -U postgres >/dev/null 2>&1 && break
  sleep 1
done
docker exec "$DB" pg_isready -U postgres >/dev/null 2>&1 || { echo "Postgres did not start" >&2; exit 1; }

env_args=(-e "ARCANUM_TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:$port/postgres?sslmode=disable" -e GOCACHE=/go/cache)
mounts=(-v "$ROOT":/repo -v arcanum-gocache:/go)
if (( LOAD )); then
  [[ -n $LOG ]] && { mkdir -p "$(dirname "$LOG")"; env_args+=(-e "LOAD_REPORT=/repo/${LOG#"$ROOT"/}"); }
  for v in $(compgen -e | grep '^LOAD_' | grep -v '^LOAD_REPORT$' || true); do env_args+=(-e "$v"); done
  docker run --rm --network host "${mounts[@]}" -w /repo/arcanum "${env_args[@]}" "$GO_IMAGE" \
    go test -tags load -run TestLoad -count 1 -v -timeout 30m ./test/acceptance
  exit $?
fi
if [[ -n $LOG ]]; then
  rm -f "$LOG"; mkdir -p "$(dirname "$LOG")"; : > "$LOG"; chmod 666 "$LOG"
  env_args+=(-e ARCANUM_EXCHANGE_LOG=/repo/${LOG#"$ROOT"/})
fi
docker run --rm --network host "${mounts[@]}" -w /repo/arcanum "${env_args[@]}" "$GO_IMAGE" sh -c '
  set -e
  test -z "$(gofmt -l .)" || { echo "gofmt:"; gofmt -l .; exit 1; }
  go vet ./... && go vet -tags load ./test/acceptance
  go test -race ./...
  go run honnef.co/go/tools/cmd/staticcheck@latest ./...'
