#!/bin/sh
set -eu

target_database="${W2CPAY_RESTORE_TARGET_DB:-}"
execute_confirmation="${W2CPAY_RESTORE_EXECUTE:-}"
primary_database="${W2CPAY_PRIMARY_DATABASE:-w2cpay}"
password_file="${W2CPAY_POSTGRES_PASSWORD_FILE:-/run/secrets/postgres_password}"
isolation_script="${W2CPAY_ISOLATE_DATABASE_SCRIPT:-/opt/w2cpay/isolate-database.sh}"

case "$target_database" in
  ''|*[!a-z0-9_]*)
    echo "Restore target must match [a-z0-9_]+ and must not be empty" >&2
    exit 2
    ;;
esac
if [ "${#target_database}" -gt 63 ]; then
  echo "Restore target exceeds PostgreSQL's 63-byte identifier limit" >&2
  exit 2
fi
if [ "$target_database" = "$primary_database" ] && [ "${W2CPAY_RESTORE_ALLOW_PRIMARY:-}" != "RESTORE_PRIMARY_DATABASE" ]; then
  echo "Primary database restore confirmation is missing" >&2
  exit 2
fi
if [ "$execute_confirmation" != "RESTORE_DATABASE" ]; then
  echo "Restore execution confirmation is missing" >&2
  exit 2
fi
if [ ! -r "$password_file" ]; then
  echo "Migrator database password is missing" >&2
  exit 1
fi
if [ ! -r "$isolation_script" ]; then
  echo "Database isolation helper is missing" >&2
  exit 1
fi

export PGPASSWORD
PGPASSWORD="$(tr -d '\r\n' < "$password_file")"
restore_principal="${PGUSER:-w2cpay_owner}"
restore_principal_is_superuser="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="$restore_principal" \
    --dbname=postgres \
    --command="SELECT CASE WHEN rolsuper THEN 1 ELSE 0 END FROM pg_catalog.pg_roles WHERE rolname = current_user"
)"
if [ "$restore_principal_is_superuser" != "1" ]; then
  echo "Restore principal must be a PostgreSQL superuser" >&2
  exit 1
fi

required_roles="w2cpay_table_owner w2cpay_state_owner w2cpay_api w2cpay_auth w2cpay_bootstrap w2cpay_worker w2cpay_watcher w2cpay_rate_ingestor w2cpay_matcher w2cpay_reconciler w2cpay_finality_attestor w2cpay_readonly w2cpay_backup"
for required_role in $required_roles; do
  role_exists="$(
    psql -X -Atq \
      --host="${PGHOST:-postgres}" \
      --port="${PGPORT:-5432}" \
      --username="${PGUSER:-w2cpay_owner}" \
      --dbname=postgres \
      --command="SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '$required_role'"
  )"
  if [ "$role_exists" != "1" ]; then
    echo "Required owner/capability role is missing: $required_role" >&2
    echo "Apply the role bootstrap before restoring the archive" >&2
    exit 1
  fi
done

unsafe_role_count="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname=postgres \
    --command="SELECT count(*) FROM pg_catalog.pg_authid WHERE rolname IN ('w2cpay_table_owner','w2cpay_state_owner','w2cpay_api','w2cpay_auth','w2cpay_bootstrap','w2cpay_worker','w2cpay_watcher','w2cpay_rate_ingestor','w2cpay_matcher','w2cpay_reconciler','w2cpay_finality_attestor','w2cpay_readonly','w2cpay_backup') AND (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolconnlimit <> -1 OR rolpassword IS NOT NULL OR rolvaliduntil IS DISTINCT FROM 'infinity'::timestamptz)"
)"
if [ "$unsafe_role_count" != "0" ]; then
  echo "Required owner/capability roles have unsafe attributes" >&2
  echo "Reapply the role bootstrap before restoring the archive" >&2
  exit 1
fi

unsafe_finality_role_setting_count="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname=postgres \
    --command="SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_finality_attestor' AND rolconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, chain']::text[]"
)"
if [ "$unsafe_finality_role_setting_count" != "0" ]; then
  echo "The finality-attestor capability has unsafe role settings" >&2
  echo "Reapply the role bootstrap before restoring the archive" >&2
  exit 1
fi

unsafe_matcher_role_setting_count="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname=postgres \
    --command="SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_matcher' AND rolconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, chain, payments']::text[]"
)"
if [ "$unsafe_matcher_role_setting_count" != "0" ]; then
  echo "The matcher capability has unsafe role settings" >&2
  echo "Reapply the role bootstrap before restoring the archive" >&2
  exit 1
fi

unsafe_reconciler_role_setting_count="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname=postgres \
    --command="SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_reconciler' AND rolconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, payments']::text[]"
)"
if [ "$unsafe_reconciler_role_setting_count" != "0" ]; then
  echo "The reconciler capability has unsafe role settings" >&2
  echo "Reapply the role bootstrap before restoring the archive" >&2
  exit 1
fi

unsafe_login_count="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname=postgres \
    --command="SELECT count(*) FROM pg_catalog.pg_authid WHERE rolname IN ('w2cpay_api_login','w2cpay_auth_login','w2cpay_bootstrap_login','w2cpay_worker_login','w2cpay_watcher_login','w2cpay_rate_ingestor_login','w2cpay_matcher_login','w2cpay_reconciler_login','w2cpay_readonly_login','w2cpay_backup_login') AND (NOT rolcanlogin OR NOT rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolvaliduntil IS DISTINCT FROM 'infinity'::timestamptz OR (rolname = 'w2cpay_bootstrap_login' AND rolconnlimit <> 1) OR (rolname <> 'w2cpay_bootstrap_login' AND rolconnlimit <> -1))"
)"
if [ "$unsafe_login_count" != "0" ]; then
  echo "An existing W2C runtime LOGIN has unsafe attributes" >&2
  echo "Deprovision it or complete a reviewed credential normalization before restore" >&2
  exit 1
fi

unsafe_database_setting_count="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname=postgres \
    --command="SELECT count(*) FROM pg_catalog.pg_db_role_setting setting_state JOIN pg_catalog.pg_roles role_state ON role_state.oid = setting_state.setrole WHERE setting_state.setdatabase <> 0 AND role_state.rolname IN ('w2cpay_table_owner','w2cpay_state_owner','w2cpay_api','w2cpay_auth','w2cpay_bootstrap','w2cpay_worker','w2cpay_watcher','w2cpay_rate_ingestor','w2cpay_matcher','w2cpay_reconciler','w2cpay_finality_attestor','w2cpay_readonly','w2cpay_backup','w2cpay_api_login','w2cpay_auth_login','w2cpay_bootstrap_login','w2cpay_worker_login','w2cpay_watcher_login','w2cpay_rate_ingestor_login','w2cpay_matcher_login','w2cpay_reconciler_login','w2cpay_readonly_login','w2cpay_backup_login')"
)"
if [ "$unsafe_database_setting_count" != "0" ]; then
  echo "A managed W2C role retains database-specific settings" >&2
  echo "Reapply the role bootstrap and runtime role normalization before restore" >&2
  exit 1
fi

unsafe_membership_count="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname=postgres \
    --command="SELECT count(*) FROM pg_catalog.pg_auth_members am JOIN pg_catalog.pg_roles granted ON granted.oid = am.roleid JOIN pg_catalog.pg_roles member_role ON member_role.oid = am.member JOIN pg_catalog.pg_roles grantor ON grantor.oid = am.grantor WHERE (member_role.rolname IN ('w2cpay_table_owner','w2cpay_state_owner','w2cpay_api','w2cpay_auth','w2cpay_bootstrap','w2cpay_worker','w2cpay_watcher','w2cpay_rate_ingestor','w2cpay_matcher','w2cpay_reconciler','w2cpay_finality_attestor','w2cpay_readonly','w2cpay_backup','w2cpay_api_login','w2cpay_auth_login','w2cpay_bootstrap_login','w2cpay_worker_login','w2cpay_watcher_login','w2cpay_rate_ingestor_login','w2cpay_matcher_login','w2cpay_reconciler_login','w2cpay_readonly_login','w2cpay_backup_login') OR granted.rolname IN ('w2cpay_table_owner','w2cpay_state_owner','w2cpay_api','w2cpay_auth','w2cpay_bootstrap','w2cpay_worker','w2cpay_watcher','w2cpay_rate_ingestor','w2cpay_matcher','w2cpay_reconciler','w2cpay_finality_attestor','w2cpay_readonly','w2cpay_backup','w2cpay_api_login','w2cpay_auth_login','w2cpay_bootstrap_login','w2cpay_worker_login','w2cpay_watcher_login','w2cpay_rate_ingestor_login','w2cpay_matcher_login','w2cpay_reconciler_login','w2cpay_readonly_login','w2cpay_backup_login') OR grantor.rolname = 'w2cpay_finality_attestor') AND NOT ((granted.rolname, member_role.rolname) IN (('w2cpay_api','w2cpay_api_login'),('w2cpay_auth','w2cpay_auth_login'),('w2cpay_bootstrap','w2cpay_bootstrap_login'),('w2cpay_watcher','w2cpay_watcher_login'),('w2cpay_worker','w2cpay_worker_login'),('w2cpay_rate_ingestor','w2cpay_rate_ingestor_login'),('w2cpay_matcher','w2cpay_matcher_login'),('w2cpay_reconciler','w2cpay_reconciler_login'),('w2cpay_readonly','w2cpay_readonly_login'),('w2cpay_backup','w2cpay_backup_login')) AND NOT am.admin_option AND am.inherit_option AND NOT am.set_option) AND NOT (granted.rolname = 'w2cpay_watcher' AND member_role.rolname = 'w2cpay_matcher' AND NOT am.admin_option AND NOT am.inherit_option AND NOT am.set_option) AND NOT (granted.rolname = 'w2cpay_finality_attestor' AND member_role.rolname ~ '^w2cpay_finality_[a-z0-9_]{1,48}_login$' AND member_role.rolcanlogin AND NOT am.admin_option AND am.inherit_option AND NOT am.set_option)"
)"
if [ "$unsafe_membership_count" != "0" ]; then
  echo "The managed W2C authorization graph has unsafe membership edges" >&2
  echo "Reapply the role bootstrap before restoring the archive" >&2
  exit 1
fi

database_exists="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname=postgres \
    --command="SELECT 1 FROM pg_catalog.pg_database WHERE datname = '$target_database'"
)"
if [ "$database_exists" != "1" ]; then
  echo "Target database does not exist; create an empty target explicitly first" >&2
  exit 1
fi

database_owner="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname=postgres \
    --command="SELECT owner_role.rolname FROM pg_catalog.pg_database database_state JOIN pg_catalog.pg_roles owner_role ON owner_role.oid = database_state.datdba WHERE database_state.datname = '$target_database'"
)"
if [ "$database_owner" != "${PGUSER:-w2cpay_owner}" ]; then
  echo "Target database must be owned by the restore principal" >&2
  exit 1
fi

# The bootstrap may be rerun in a cluster that already contains another
# legitimate v25 database, so cross-database ACLs are not rejected here.
# Within this exact restore target, however, the pre-created finality
# capability may have only a direct CONNECT grant. The isolation step below
# removes that grant before pg_restore. Any target-local ownership, object ACL,
# or additional database privilege is a confused-deputy boundary violation.
unsafe_finality_target_acl_count="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname=postgres \
    --command="
WITH finality_role AS (
    SELECT oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_finality_attestor'
),
target_database AS (
    SELECT oid, datacl, datdba
    FROM pg_catalog.pg_database
    WHERE datname = '$target_database'
)
SELECT CASE
    WHEN EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        CROSS JOIN finality_role
        CROSS JOIN target_database
        WHERE dependency.refclassid =
              'pg_catalog.pg_authid'::regclass
          AND dependency.refobjid = finality_role.oid
          AND (
              dependency.dbid = target_database.oid
              OR (
                  dependency.dbid = 0
                  AND dependency.classid =
                      'pg_catalog.pg_database'::regclass
                  AND dependency.objid = target_database.oid
              )
          )
          AND NOT (
              dependency.dbid = 0
              AND dependency.classid =
                  'pg_catalog.pg_database'::regclass
              AND dependency.objid = target_database.oid
              AND dependency.objsubid = 0
              AND dependency.deptype = 'a'
          )
    )
    OR EXISTS (
        SELECT 1
        FROM finality_role
        CROSS JOIN target_database
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                target_database.datacl,
                pg_catalog.acldefault('d', target_database.datdba)
            )
        ) AS database_acl
        WHERE database_acl.grantee = finality_role.oid
          AND database_acl.privilege_type <> 'CONNECT'
    )
    OR (
        EXISTS (
            SELECT 1
            FROM pg_catalog.pg_shdepend AS dependency
            CROSS JOIN finality_role
            CROSS JOIN target_database
            WHERE dependency.refclassid =
                  'pg_catalog.pg_authid'::regclass
              AND dependency.refobjid = finality_role.oid
              AND dependency.dbid = 0
              AND dependency.classid =
                  'pg_catalog.pg_database'::regclass
              AND dependency.objid = target_database.oid
        )
        AND NOT EXISTS (
            SELECT 1
            FROM finality_role
            CROSS JOIN target_database
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    target_database.datacl,
                    pg_catalog.acldefault(
                        'd',
                        target_database.datdba
                    )
                )
            ) AS database_acl
            WHERE database_acl.grantee = finality_role.oid
              AND database_acl.privilege_type = 'CONNECT'
        )
    )
    THEN 1
    ELSE 0
END
FROM finality_role
CROSS JOIN target_database"
)"
if [ "$unsafe_finality_target_acl_count" != "0" ]; then
  echo "The finality-attestor capability has an unsafe target-database ACL or ownership" >&2
  echo "Use a clean target and reapply the role bootstrap before restore" >&2
  exit 1
fi

relation_count="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname="$target_database" \
    --command="SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_toast' AND c.relkind IN ('r','p','v','m','S','f')"
)"

set -- \
  --host="${PGHOST:-postgres}" \
  --port="${PGPORT:-5432}" \
  --username="${PGUSER:-w2cpay_owner}" \
  --dbname="$target_database" \
  --exit-on-error \
  --single-transaction

if [ "$relation_count" != "0" ]; then
  if [ "${W2CPAY_RESTORE_ALLOW_NONEMPTY:-}" != "RESTORE_NONEMPTY_DATABASE" ]; then
    echo "Target database is not empty; refusing restore" >&2
    exit 1
  fi
  set -- "$@" --clean --if-exists
fi

W2CPAY_ISOLATE_TARGET_DB="$target_database" sh "$isolation_script"

echo "Starting controlled restore into database: $target_database" >&2
pg_restore "$@"

security_owner_count="$(
  psql -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname="$target_database" \
    --command="SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace JOIN pg_catalog.pg_roles r ON r.oid = p.proowner WHERE n.nspname = 'payments' AND p.prosecdef AND r.rolname = 'w2cpay_state_owner'"
)"
if [ "$security_owner_count" -lt 4 ]; then
  echo "Post-restore security validation failed: SECURITY DEFINER ownership is incomplete" >&2
  exit 1
fi

echo "Post-restore owner and SECURITY DEFINER validation passed." >&2
