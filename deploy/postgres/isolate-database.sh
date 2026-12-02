#!/bin/sh
set -eu

target_database="${W2CPAY_ISOLATE_TARGET_DB:-}"

case "$target_database" in
  ''|*[!a-z0-9_]*)
    echo "Isolation target must match [a-z0-9_]+ and must not be empty" >&2
    exit 2
    ;;
esac
if [ "${#target_database}" -gt 63 ]; then
  echo "Isolation target exceeds PostgreSQL's 63-byte identifier limit" >&2
  exit 2
fi

pg_host="${PGHOST:-/var/run/postgresql}"
pg_port="${PGPORT:-5432}"
pg_user="${PGUSER:-${POSTGRES_USER:-w2cpay_owner}}"

echo "Isolating database from non-superuser connections: $target_database" >&2
psql -X -q \
  --set=ON_ERROR_STOP=1 \
  --set=target_database="$target_database" \
  --host="$pg_host" \
  --port="$pg_port" \
  --username="$pg_user" \
  --dbname=postgres <<'SQL' >/dev/null
SELECT format(
    'REVOKE CONNECT ON DATABASE %I FROM PUBLIC',
    :'target_database'
)
\gexec

SELECT format(
    'REVOKE CONNECT ON DATABASE %I FROM %I',
    :'target_database',
    direct_grantee.rolname
)
FROM (
    SELECT DISTINCT role_state.rolname
    FROM pg_catalog.pg_database AS database_state
    CROSS JOIN LATERAL pg_catalog.aclexplode(
        COALESCE(
            database_state.datacl,
            pg_catalog.acldefault('d', database_state.datdba)
        )
    ) AS database_acl
    JOIN pg_catalog.pg_roles AS role_state
      ON role_state.oid = database_acl.grantee
    WHERE database_state.datname = :'target_database'
      AND database_acl.privilege_type = 'CONNECT'
      AND NOT role_state.rolsuper
) AS direct_grantee
\gexec

SELECT pg_catalog.pg_terminate_backend(activity.pid)
FROM pg_catalog.pg_stat_activity AS activity
WHERE activity.datname = :'target_database'
  AND activity.pid <> pg_catalog.pg_backend_pid();
SQL

remaining_connection_count="$(
  psql -X -Atq \
    --host="$pg_host" \
    --port="$pg_port" \
    --username="$pg_user" \
    --dbname=postgres \
    --command="SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE datname = '$target_database'"
)"
if [ "$remaining_connection_count" != "0" ]; then
  echo "Database still has active sessions after isolation: $target_database" >&2
  exit 1
fi

remaining_effective_connect_count="$(
  psql -X -Atq \
    --host="$pg_host" \
    --port="$pg_port" \
    --username="$pg_user" \
    --dbname=postgres \
    --command="SELECT count(*) FROM pg_catalog.pg_roles AS role_state CROSS JOIN pg_catalog.pg_database AS database_state WHERE database_state.datname = '$target_database' AND NOT role_state.rolsuper AND pg_catalog.has_database_privilege(role_state.oid, database_state.oid, 'CONNECT')"
)"
if [ "$remaining_effective_connect_count" != "0" ]; then
  echo "A non-superuser retains effective CONNECT after database isolation: $target_database" >&2
  exit 1
fi

echo "Database connection isolation complete: $target_database" >&2
