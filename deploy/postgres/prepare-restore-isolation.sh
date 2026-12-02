#!/bin/sh
set -eu

target_database="${W2CPAY_ISOLATE_TARGET_DB:-}"
primary_database="${W2CPAY_PRIMARY_DATABASE:-}"

case "$target_database" in
  ''|*[!a-z0-9_]*) echo "Isolation target must match [a-z0-9_]+" >&2; exit 2 ;;
esac
if [ "${#target_database}" -gt 63 ]; then
  echo "Isolation target exceeds PostgreSQL's 63-byte identifier limit" >&2
  exit 2
fi
if [ -z "$primary_database" ] || [ "$target_database" = "$primary_database" ]; then
  echo "Pre-marker isolation preparation is forbidden for the primary database" >&2
  exit 2
fi

pg_host="${PGHOST:-/var/run/postgresql}"
pg_port="${PGPORT:-5432}"
pg_user="${PGUSER:-${POSTGRES_USER:-w2cpay_owner}}"

# Revoke first, terminate second, then admit only the migration owner and five
# mutually separated restore capabilities. Runtime capabilities never receive
# CONNECT during restore, migration, manifest construction, or approval.
psql -X -q --set=ON_ERROR_STOP=1 \
  --set=target_database="$target_database" \
  --host="$pg_host" --port="$pg_port" --username="$pg_user" --dbname=postgres <<'SQL' >/dev/null
SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', :'target_database')
\gexec

SELECT format('REVOKE CONNECT ON DATABASE %I FROM %I', :'target_database', r.rolname)
FROM pg_catalog.pg_roles r
WHERE NOT r.rolsuper
  AND pg_catalog.has_database_privilege(r.oid, :'target_database', 'CONNECT')
\gexec

SELECT pg_catalog.pg_terminate_backend(a.pid)
FROM pg_catalog.pg_stat_activity a
WHERE a.datname = :'target_database'
  AND a.pid <> pg_catalog.pg_backend_pid();

DO $do$
DECLARE role_name text;
BEGIN
  FOREACH role_name IN ARRAY ARRAY[
    'w2cpay_table_owner',
    'w2cpay_restore_marker',
    'w2cpay_restore_verifier',
    'w2cpay_restore_approver',
    'w2cpay_restore_exporter',
    'w2cpay_restore_drill_exporter'
  ] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles
      WHERE rolname = role_name
        AND NOT rolcanlogin AND NOT rolsuper
        AND NOT rolcreatedb AND NOT rolcreaterole
        AND NOT rolreplication AND NOT rolbypassrls
        AND NOT rolinherit
    ) THEN
      RAISE EXCEPTION 'missing or unsafe restore capability role: %', role_name;
    END IF;
  END LOOP;
END
$do$;

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'target_database', role_name)
FROM (VALUES
  ('w2cpay_table_owner'),
  ('w2cpay_restore_marker'),
  ('w2cpay_restore_verifier'),
  ('w2cpay_restore_approver'),
  ('w2cpay_restore_exporter'),
  ('w2cpay_restore_drill_exporter')
) AS admitted(role_name)
\gexec
SQL

unexpected="$({
  psql -X -Atq --set=ON_ERROR_STOP=1 \
    --set=target_database="$target_database" \
    --host="$pg_host" --port="$pg_port" --username="$pg_user" --dbname=postgres <<'SQL'
SELECT count(*)
FROM pg_catalog.pg_roles r
WHERE NOT r.rolsuper
  AND pg_catalog.has_database_privilege(r.oid, :'target_database', 'CONNECT')
  AND (
    -- Every admitted principal must derive CONNECT from exactly one restore
    -- capability (or be the NOLOGIN migration owner itself).  In particular,
    -- a runtime LOGIN cannot become admissible merely by also receiving a
    -- direct or transitive restore membership.
    (
      r.rolname <> 'w2cpay_table_owner'
      AND (
        SELECT count(*)
        FROM (VALUES
          ('w2cpay_restore_marker'),
          ('w2cpay_restore_verifier'),
          ('w2cpay_restore_approver'),
          ('w2cpay_restore_exporter'),
          ('w2cpay_restore_drill_exporter')
        ) AS restore_role(role_name)
        WHERE pg_catalog.pg_has_role(r.oid, restore_role.role_name, 'MEMBER')
      ) <> 1
    )
    OR EXISTS (
      SELECT 1
      FROM pg_catalog.pg_roles forbidden
      WHERE forbidden.rolname LIKE 'w2cpay\_%' ESCAPE '\'
        AND NOT forbidden.rolcanlogin
        AND forbidden.rolname NOT IN (
          'w2cpay_table_owner',
          'w2cpay_restore_marker',
          'w2cpay_restore_verifier',
          'w2cpay_restore_approver',
          'w2cpay_restore_exporter',
          'w2cpay_restore_drill_exporter'
        )
        AND pg_catalog.pg_has_role(r.oid, forbidden.oid, 'MEMBER')
    )
  );
SQL
} 2>/dev/null)" || { echo "Cannot verify pre-marker isolation" >&2; exit 1; }

if [ "$unexpected" != "0" ]; then
  echo "A non-restore principal retains effective CONNECT during pre-marker isolation" >&2
  exit 1
fi

echo "Pre-marker database isolation admits restore duties only: $target_database" >&2
