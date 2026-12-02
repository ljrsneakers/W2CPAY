#!/usr/bin/env bash
set -euo pipefail

[[ "${W2CPAY_RUN_M55_JOURNAL_ACL_CONTAINER_TEST:-}" == I_UNDERSTAND_THIS_DESTROYS_THE_DISPOSABLE_CONTAINER ]] || {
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
container="w2cpay-m55-acl-pg16-$suffix"
test_container="w2cpay-m55-acl-go-$suffix"
network="w2cpay-m55-acl-net-$suffix"
pg_data_volume="w2cpay-m55-acl-pgdata-$suffix"
db='w2cpay_m55_journal_acl_fixture'
admin="fixture-$W2CPAY_TEST_RUN_ID"
dispatcher_password="$(openssl rand -hex 16)"
reconciler_password="$(openssl rand -hex 16)"
promoter_password="$(openssl rand -hex 16)"
outsider_password="$(openssl rand -hex 16)"
pg_env_file="$(mktemp)"
w2cpay_test_register_secret_file "$pg_env_file"
test_env_file="$(mktemp)"
w2cpay_test_register_secret_file "$test_env_file"
for secret in "$admin" "$dispatcher_password" "$reconciler_password" "$promoter_password" "$outsider_password"; do
  w2cpay_test_register_secret_value "$secret"
done
chmod 600 "$pg_env_file" "$test_env_file"

printf '%s\n' "POSTGRES_DB=$db" 'POSTGRES_USER=postgres' "POSTGRES_PASSWORD=$admin" >"$pg_env_file"
printf '%s\n' \
  'W2CPAY_RUN_M55_JOURNAL_ACL_INTEGRATION=1' \
  "W2CPAY_TEST_M55_ACL_DISPATCHER_URL=postgres://w2cpay_m55_acl_dispatcher_login:$dispatcher_password@$container:5432/$db?sslmode=disable" \
  "W2CPAY_TEST_M55_ACL_RECONCILER_URL=postgres://w2cpay_m55_acl_reconciler_login:$reconciler_password@$container:5432/$db?sslmode=disable" \
  "W2CPAY_TEST_M55_ACL_PROMOTER_URL=postgres://w2cpay_m55_acl_promoter_login:$promoter_password@$container:5432/$db?sslmode=disable" \
  "W2CPAY_TEST_M55_ACL_OUTSIDER_URL=postgres://w2cpay_m55_acl_outsider_login:$outsider_password@$container:5432/$db?sslmode=disable" \
  >"$test_env_file"

echo 'MODEL ONLY: disposable PostgreSQL ACL fixture; never runtime or production'
echo "SQL083 SHA256=$(sha256sum "$root/tests/sql/083_m55_m29_v2_journal_role_acl_fixture.sql" | awk '{print $1}')"

docker network create "${W2CPAY_TEST_LABEL_ARGS[@]}" "$network" >/dev/null
docker volume create "${W2CPAY_TEST_LABEL_ARGS[@]}" "$pg_data_volume" >/dev/null
MSYS2_ARG_CONV_EXCL='type=volume' docker run -d "${W2CPAY_TEST_LABEL_ARGS[@]}" --name "$container" --network "$network" \
  --env-file "$pg_env_file" \
  --mount "type=volume,src=${pg_data_volume},dst=/var/lib/postgresql/data" \
  postgres:16.14-alpine3.23 -c w2cpay.fixture_mode=role_acl >/dev/null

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
docker exec "$container" psql -v ON_ERROR_STOP=1 -U postgres -d "$db" -c 'CREATE EXTENSION pgcrypto' >/dev/null
docker exec -i "$container" psql -v ON_ERROR_STOP=1 -U postgres -d "$db" \
  <"$root/tests/sql/083_m55_m29_v2_journal_role_acl_fixture.sql"
printf "ALTER ROLE w2cpay_m55_acl_dispatcher_login PASSWORD '%s';ALTER ROLE w2cpay_m55_acl_reconciler_login PASSWORD '%s';ALTER ROLE w2cpay_m55_acl_promoter_login PASSWORD '%s';ALTER ROLE w2cpay_m55_acl_outsider_login PASSWORD '%s';" \
  "$dispatcher_password" "$reconciler_password" "$promoter_password" "$outsider_password" | \
  docker exec -i "$container" psql -v ON_ERROR_STOP=1 -U postgres -d "$db" >/dev/null
docker exec "$container" postgres --version

set +e
output="$(MSYS2_ARG_CONV_EXCL='type=bind;/src' docker run "${W2CPAY_TEST_LABEL_ARGS[@]}" --name "$test_container" --network "$network" \
  --env-file "$test_env_file" --mount "type=bind,src=${docker_root},dst=/src" -w /src \
  golang:1.26.5-bookworm go test ./internal/paymentreconcilerjournalpg \
  -run '^TestPostgres16JournalNonSuperuserACL$' -count=1 -v 2>&1)"
test_status=$?
set -e
for secret in "$dispatcher_password" "$reconciler_password" "$promoter_password" "$outsider_password" "$admin"; do
  [[ "$output" != *"$secret"* ]] || { echo 'secret appeared in output' >&2; exit 1; }
done
if (( test_status != 0 )); then
  printf '%s\n' "$output" | w2cpay_test_redact_stream | tail -n 200 >&2
  exit "$test_status"
fi
w2cpay_test_cleanup_resources
w2cpay_test_assert_no_residue
w2cpay_test_secure_remove_registered_files
trap - EXIT INT TERM
printf '%s\n' "$output"
