#!/usr/bin/env bash
set -Eeuo pipefail

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../docker/w2cpay-docker-test-lifecycle.sh
source "$repo/tests/docker/w2cpay-docker-test-lifecycle.sh"
w2cpay_test_lifecycle_init
w2cpay_test_install_traps
docker_repo="$(w2cpay_test_docker_host_path "$repo")"

image="${W2CPAY_TEST_POSTGRES_IMAGE:-postgres:16-alpine}"
suffix="${W2CPAY_TEST_RUN_ID:0:12}"
name="w2cpay-isolation-pg16-$suffix"
network="w2cpay-isolation-net-$suffix"
pg_data_volume="w2cpay-isolation-pgdata-$suffix"
target="w2cpay_restore_it_$suffix"
primary="w2cpay_primary_it_$suffix"
password="fixture-$W2CPAY_TEST_RUN_ID"
pg_env_file="$(mktemp)"
w2cpay_test_register_secret_file "$pg_env_file"
w2cpay_test_register_secret_value "$password"
chmod 600 "$pg_env_file"
printf 'POSTGRES_PASSWORD=%s\n' "$password" >"$pg_env_file"

fail() { echo "014_restore_isolation_postgres16_integration.sh: FAIL: $*" >&2; exit 1; }

docker network create "${W2CPAY_TEST_LABEL_ARGS[@]}" --internal "$network" >/dev/null
docker volume create "${W2CPAY_TEST_LABEL_ARGS[@]}" "$pg_data_volume" >/dev/null
MSYS2_ARG_CONV_EXCL='type=volume' docker run -d "${W2CPAY_TEST_LABEL_ARGS[@]}" \
  --name "$name" --network "$network" --env-file "$pg_env_file" \
  --mount "type=volume,src=${pg_data_volume},dst=/var/lib/postgresql/data" \
  "$image" >/dev/null
MSYS2_ARG_CONV_EXCL="${name}:" docker cp \
  "$docker_repo/deploy/postgres/prepare-restore-isolation.sh" \
  "$name:/test-prepare-restore-isolation.sh"

consecutive=0
for _ in {1..60}; do
  if docker exec "$name" pg_isready -h 127.0.0.1 -U postgres -d postgres >/dev/null 2>&1; then
    consecutive=$((consecutive + 1))
  else
    consecutive=0
  fi
  [[ "$consecutive" -ge 3 ]] && break
  sleep 1
done
[[ "$consecutive" -ge 3 ]] || fail 'temporary PostgreSQL 16 did not become stably ready'

sql() { docker exec -i "$name" psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres "$@"; }
can_connect() { docker exec -u postgres "$name" psql -X -Atq -v ON_ERROR_STOP=1 -U "$1" -d "$target" -c 'SELECT 1' 2>/dev/null | grep -qx 1; }
isolate() {
  MSYS2_ARG_CONV_EXCL='PGHOST=;/test-prepare-restore-isolation.sh' docker exec \
    -e PGHOST=/var/run/postgresql -e PGUSER=postgres \
    -e W2CPAY_ISOLATE_TARGET_DB="$target" -e W2CPAY_PRIMARY_DATABASE="$primary" \
    "$name" sh /test-prepare-restore-isolation.sh
}

sql <<SQL >/dev/null
CREATE DATABASE "$primary";
CREATE DATABASE "$target";
CREATE ROLE w2cpay_table_owner NOLOGIN NOSUPERUSER NOINHERIT;
CREATE ROLE w2cpay_restore_marker NOLOGIN NOSUPERUSER NOINHERIT;
CREATE ROLE w2cpay_restore_verifier NOLOGIN NOSUPERUSER NOINHERIT;
CREATE ROLE w2cpay_restore_approver NOLOGIN NOSUPERUSER NOINHERIT;
CREATE ROLE w2cpay_restore_exporter NOLOGIN NOSUPERUSER NOINHERIT;
CREATE ROLE w2cpay_restore_drill_exporter NOLOGIN NOSUPERUSER NOINHERIT;
CREATE ROLE w2cpay_api NOLOGIN NOSUPERUSER;
CREATE ROLE runtime_parent NOLOGIN NOSUPERUSER;
CREATE ROLE runtime_login LOGIN NOSUPERUSER;
CREATE ROLE restore_marker_login LOGIN NOSUPERUSER;
CREATE ROLE restore_nested_parent NOLOGIN NOSUPERUSER;
CREATE ROLE restore_nested_login LOGIN NOSUPERUSER;
GRANT w2cpay_api TO runtime_parent;
GRANT runtime_parent TO runtime_login;
GRANT w2cpay_restore_marker TO restore_marker_login;
GRANT w2cpay_restore_verifier TO restore_nested_parent;
GRANT restore_nested_parent TO restore_nested_login;
GRANT CONNECT ON DATABASE "$target" TO w2cpay_api, runtime_login, PUBLIC;
SQL

can_connect runtime_login || fail 'runtime login could not connect before isolation'

# Hold a runtime session open; isolation must terminate it after revocation.
docker exec -u postgres -d "$name" sh -c "exec psql -X -U runtime_login -d '$target' -c 'SELECT pg_sleep(300)'" >/dev/null
for _ in {1..20}; do
  sessions="$(sql -Atq -c "SELECT count(*) FROM pg_stat_activity WHERE datname='$target' AND usename='runtime_login'")"
  [[ "$sessions" == 1 ]] && break
  sleep 0.2
done
[[ "$sessions" == 1 ]] || fail 'runtime test session was not established'

isolate

can_connect runtime_login && fail 'runtime login retained CONNECT through inherited roles'
can_connect restore_marker_login || fail 'direct restore-duty member cannot connect'
can_connect restore_nested_login || fail 'nested restore-duty member cannot connect'
sessions="$(sql -Atq -c "SELECT count(*) FROM pg_stat_activity WHERE datname='$target' AND usename='runtime_login'")"
[[ "$sessions" == 0 ]] || fail 'pre-existing runtime session was not terminated'

# Re-running is safe and preserves the exact effective allow-list.
isolate
can_connect runtime_login && fail 'runtime login connected after idempotent rerun'
can_connect restore_marker_login || fail 'restore duty was lost after idempotent rerun'
unexpected="$(sql -Atq -c "SELECT count(*) FROM pg_roles r WHERE NOT r.rolsuper AND has_database_privilege(r.oid, '$target', 'CONNECT') AND NOT (pg_has_role(r.oid,'w2cpay_table_owner','MEMBER') OR pg_has_role(r.oid,'w2cpay_restore_marker','MEMBER') OR pg_has_role(r.oid,'w2cpay_restore_verifier','MEMBER') OR pg_has_role(r.oid,'w2cpay_restore_approver','MEMBER') OR pg_has_role(r.oid,'w2cpay_restore_exporter','MEMBER') OR pg_has_role(r.oid,'w2cpay_restore_drill_exporter','MEMBER'))")"
[[ "$unexpected" == 0 ]] || fail "$unexpected unexpected non-restore roles retain CONNECT"

# A runtime LOGIN cannot launder its capability through direct or transitive
# restore membership. Isolation must fail closed rather than admitting it.
sql <<SQL >/dev/null
GRANT w2cpay_restore_marker TO runtime_parent;
SQL
if isolate >/dev/null 2>&1; then
  fail 'mixed runtime/restore membership was accepted'
fi
sql -c 'REVOKE w2cpay_restore_marker FROM runtime_parent' >/dev/null

# Restore duties must remain mutually separated, including through nesting.
sql -c 'GRANT w2cpay_restore_approver TO restore_nested_parent' >/dev/null
if isolate >/dev/null 2>&1; then
  fail 'one principal inherited multiple restore duties'
fi
sql -c 'REVOKE w2cpay_restore_approver FROM restore_nested_parent' >/dev/null
isolate >/dev/null

# Primary protection must reject before changing privileges or killing sessions.
before="$(sql -Atq -c "SELECT has_database_privilege('restore_marker_login', '$target', 'CONNECT')::int")"
if MSYS2_ARG_CONV_EXCL='/test-prepare-restore-isolation.sh' docker exec \
  -e PGUSER=postgres -e W2CPAY_ISOLATE_TARGET_DB="$target" -e W2CPAY_PRIMARY_DATABASE="$target" \
  "$name" sh /test-prepare-restore-isolation.sh >/dev/null 2>&1; then
  fail 'primary target was accepted'
fi
after="$(sql -Atq -c "SELECT has_database_privilege('restore_marker_login', '$target', 'CONNECT')::int")"
[[ "$before" == 1 && "$after" == 1 ]] || fail 'primary rejection changed database privileges'

version="$(sql -Atq -c 'SHOW server_version_num')"
[[ "$version" == 16* ]] || fail "test did not run on PostgreSQL 16: $version"

w2cpay_test_cleanup_resources
w2cpay_test_assert_no_residue
w2cpay_test_secure_remove_registered_files
trap - EXIT INT TERM
echo '014_restore_isolation_postgres16_integration.sh: PASS'
