#!/usr/bin/env bash
set -euo pipefail

[[ "${W2CPAY_RUN_M55_JOURNAL_ADVISORY_CONTAINER_TEST:-}" == I_UNDERSTAND_THIS_DESTROYS_THE_DISPOSABLE_CONTAINER ]] || {
  echo 'explicit opt-in required' >&2
  exit 64
}

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../docker/w2cpay-docker-test-lifecycle.sh
source "$root/tests/docker/w2cpay-docker-test-lifecycle.sh"
w2cpay_test_lifecycle_init
w2cpay_test_install_traps
docker_root="$(w2cpay_test_docker_host_path "$root")"

suffix="${W2CPAY_TEST_RUN_ID:0:12}"
container="w2cpay-m55-advisory-pg16-${suffix}"
test_container="w2cpay-m55-advisory-go-${suffix}"
network="w2cpay-m55-advisory-net-${suffix}"
pg_data_volume="w2cpay-m55-advisory-pgdata-${suffix}"
db='w2cpay_m55_journal_concurrency_fixture'
password="fixture-${W2CPAY_TEST_RUN_ID}"
pg_env_file="$(mktemp)"
w2cpay_test_register_secret_file "$pg_env_file"
test_env_file="$(mktemp)"
w2cpay_test_register_secret_file "$test_env_file"
w2cpay_test_register_secret_value "$password"
chmod 600 "$pg_env_file" "$test_env_file"

printf 'POSTGRES_DB=%s\nPOSTGRES_USER=postgres\nPOSTGRES_PASSWORD=%s\n' \
  "$db" "$password" >"$pg_env_file"
printf 'W2CPAY_RUN_M55_JOURNAL_ADVISORY_INTEGRATION=1\nW2CPAY_TEST_M55_JOURNAL_ADVISORY_DATABASE_URL=postgres://postgres:%s@%s:5432/%s?sslmode=disable\n' \
  "$password" "$container" "$db" >"$test_env_file"

docker network create "${W2CPAY_TEST_LABEL_ARGS[@]}" "$network" >/dev/null
docker volume create "${W2CPAY_TEST_LABEL_ARGS[@]}" "$pg_data_volume" >/dev/null
MSYS2_ARG_CONV_EXCL='type=volume' docker run -d "${W2CPAY_TEST_LABEL_ARGS[@]}" --name "$container" --network "$network" \
  --env-file "$pg_env_file" \
  --mount "type=volume,src=${pg_data_volume},dst=/var/lib/postgresql/data" \
  postgres:16.14-alpine3.23 -c w2cpay.fixture_mode=advisory_concurrency >/dev/null

consecutive=0
for _ in $(seq 1 60); do
  if docker exec "$container" psql -U postgres -d "$db" -Atqc 'SELECT 1' >/dev/null 2>&1; then
    consecutive=$((consecutive + 1))
  else
    consecutive=0
  fi
  [[ "$consecutive" -ge 3 ]] && break
  sleep 1
done
[[ "$consecutive" -ge 3 ]] || { echo 'postgres database not stably ready' >&2; exit 1; }
docker exec "$container" psql -v ON_ERROR_STOP=1 -U postgres -d "$db" -c 'CREATE EXTENSION pgcrypto'
docker exec -i "$container" psql -v ON_ERROR_STOP=1 -U postgres -d "$db" \
  <"$root/tests/sql/082_m55_m29_v2_journal_advisory_concurrency_fixture.sql"

set +e
output="$(MSYS2_ARG_CONV_EXCL='type=bind;/src' docker run "${W2CPAY_TEST_LABEL_ARGS[@]}" --name "$test_container" --network "$network" \
  --env-file "$test_env_file" --mount "type=bind,src=${docker_root},dst=/src" -w /src \
  golang:1.26.5-bookworm go test ./internal/paymentreconcilerjournalpg \
  -run '^TestPostgres16JournalAtomicAdvisoryConcurrency$' -count=1 -v 2>&1)"
test_status=$?
set -e
[[ "$output" != *"$password"* ]] || { echo 'secret appeared in test output' >&2; exit 1; }
if (( test_status != 0 )); then
  printf '%s\n' "$output" | w2cpay_test_redact_stream | tail -n 200 >&2
  exit "$test_status"
fi
w2cpay_test_cleanup_resources
w2cpay_test_assert_no_residue
w2cpay_test_secure_remove_registered_files
trap - EXIT INT TERM
printf '%s\n' "$output"
