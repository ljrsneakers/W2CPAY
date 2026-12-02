#!/bin/sh
set -eu

target_database="${W2CPAY_RESTORE_TARGET_DB:-}"
case "$target_database" in
  ''|*[!a-z0-9_]*)
    echo "Restore verification target is invalid" >&2
    exit 2
    ;;
esac

read_secret() {
  secret_path="$1"
  if [ ! -r "$secret_path" ]; then
    echo "Required verification secret is missing" >&2
    exit 1
  fi
  tr -d '\r\n' < "$secret_path"
}

owner_password="$(read_secret "${W2CPAY_POSTGRES_PASSWORD_FILE:-/run/secrets/postgres_password}")"
api_password="$(read_secret "${W2CPAY_DATABASE_API_PASSWORD_FILE:-/run/secrets/database_api_password}")"
auth_password="$(read_secret "${W2CPAY_DATABASE_AUTH_PASSWORD_FILE:-/run/secrets/database_auth_password}")"
bootstrap_password="$(read_secret "${W2CPAY_DATABASE_BOOTSTRAP_PASSWORD_FILE:-/run/secrets/database_bootstrap_password}")"
worker_password="$(read_secret "${W2CPAY_DATABASE_WORKER_PASSWORD_FILE:-/run/secrets/database_worker_password}")"
rate_ingestor_password="$(read_secret "${W2CPAY_DATABASE_RATE_INGESTOR_PASSWORD_FILE:-/run/secrets/database_rate_ingestor_password}")"
matcher_password="$(read_secret "${W2CPAY_DATABASE_MATCHER_PASSWORD_FILE:-/run/secrets/database_matcher_password}")"
reconciler_password="$(read_secret "${W2CPAY_DATABASE_RECONCILER_PASSWORD_FILE:-/run/secrets/database_reconciler_password}")"
watcher_password="$(read_secret "${W2CPAY_DATABASE_WATCHER_PASSWORD_FILE:-/run/secrets/database_watcher_password}")"

connect_boundary="$(
  PGPASSWORD="$owner_password" psql \
    -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname=postgres \
    --set=ON_ERROR_STOP=1 \
    --command="WITH expected(role_name) AS (VALUES ('w2cpay_api'),('w2cpay_auth'),('w2cpay_bootstrap'),('w2cpay_worker'),('w2cpay_watcher'),('w2cpay_rate_ingestor'),('w2cpay_matcher'),('w2cpay_reconciler'),('w2cpay_readonly'),('w2cpay_backup'),('w2cpay_api_login'),('w2cpay_auth_login'),('w2cpay_bootstrap_login'),('w2cpay_worker_login'),('w2cpay_watcher_login'),('w2cpay_rate_ingestor_login'),('w2cpay_matcher_login'),('w2cpay_reconciler_login'),('w2cpay_readonly_login'),('w2cpay_backup_login')), effective(role_name) AS (SELECT role_state.rolname FROM pg_catalog.pg_roles AS role_state CROSS JOIN pg_catalog.pg_database AS database_state WHERE database_state.datname = '$target_database' AND NOT role_state.rolsuper AND pg_catalog.has_database_privilege(role_state.oid, database_state.oid, 'CONNECT')) SELECT CASE WHEN NOT EXISTS (SELECT role_name FROM expected EXCEPT SELECT role_name FROM effective) AND NOT EXISTS (SELECT role_name FROM effective EXCEPT SELECT role_name FROM expected) THEN 1 ELSE 0 END"
)"
if [ "$connect_boundary" != "1" ]; then
  echo "SECURITY TEST FAILED: effective database CONNECT graph is not exact" >&2
  exit 1
fi
echo "Exact effective database CONNECT graph passed."

PGPASSWORD="$owner_password" psql \
  -X \
  --host="${PGHOST:-postgres}" \
  --port="${PGPORT:-5432}" \
  --username="${PGUSER:-w2cpay_owner}" \
  --dbname="$target_database" \
  --set=ON_ERROR_STOP=1 \
  --file=/opt/w2cpay/tests/001_schema_smoke.sql

PGPASSWORD="$owner_password" psql \
  -X \
  --host="${PGHOST:-postgres}" \
  --port="${PGPORT:-5432}" \
  --username="${PGUSER:-w2cpay_owner}" \
  --dbname="$target_database" \
  --set=ON_ERROR_STOP=1 \
  --file=/opt/w2cpay/tests/023_rate_ingestor_capability_boundary.sql

PGPASSWORD="$owner_password" psql \
  -X \
  --host="${PGHOST:-postgres}" \
  --port="${PGPORT:-5432}" \
  --username="${PGUSER:-w2cpay_owner}" \
  --dbname="$target_database" \
  --set=ON_ERROR_STOP=1 \
  --file=/opt/w2cpay/tests/025_tron_finality_capability_boundary.sql

PGPASSWORD="$owner_password" psql \
  -X \
  --host="${PGHOST:-postgres}" \
  --port="${PGPORT:-5432}" \
  --username="${PGUSER:-w2cpay_owner}" \
  --dbname="$target_database" \
  --set=ON_ERROR_STOP=1 \
  --file=/opt/w2cpay/tests/035_reconciler_capability_boundary.sql

migration_state="$(
  PGPASSWORD="$owner_password" psql \
    -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="${PGUSER:-w2cpay_owner}" \
    --dbname="$target_database" \
    --set=ON_ERROR_STOP=1 \
    --command="SELECT version::text || ':' || CASE WHEN dirty THEN 'dirty' ELSE 'clean' END FROM public.schema_migrations;"
)"
if [ "$migration_state" != "29:clean" ]; then
  echo "SECURITY TEST FAILED: restored schema is not exactly v29 with dirty=false" >&2
  exit 1
fi
echo "Exact clean v29 migration boundary passed."

rate_claim_probe="$(
  PGPASSWORD="$rate_ingestor_password" psql \
    -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username=w2cpay_rate_ingestor_login \
    --dbname="$target_database" \
    --set=ON_ERROR_STOP=1 \
    --command="BEGIN; SELECT count(*) FROM pricing.claim_due_rate_provider_pairs_v1('00000000-0000-7000-8000-000000000201', 5, 1); ROLLBACK;"
)"
case "$rate_claim_probe" in
  ''|*[!0-9]*)
    echo "SECURITY TEST FAILED: rate-ingestor claim capability probe returned an unexpected result" >&2
    exit 1
    ;;
esac

rate_ingest_probe="$(
  PGPASSWORD="$rate_ingestor_password" psql \
    -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username=w2cpay_rate_ingestor_login \
    --dbname="$target_database" \
    --set=ON_ERROR_STOP=1 \
    --command="SELECT result_status FROM pricing.ingest_exchange_rate_observation_v1(NULL::uuid, NULL::integer, NULL::uuid, NULL::integer, NULL::uuid, NULL::integer, NULL::uuid, NULL::bigint, NULL::varchar, NULL::numeric, NULL::timestamptz, NULL::timestamptz, NULL::jsonb);"
)"
if [ "$rate_ingest_probe" != "INVALID_ARGUMENT" ]; then
  echo "SECURITY TEST FAILED: rate-ingestor ingest capability probe returned an unexpected result" >&2
  exit 1
fi

rate_complete_probe="$(
  PGPASSWORD="$rate_ingestor_password" psql \
    -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username=w2cpay_rate_ingestor_login \
    --dbname="$target_database" \
    --set=ON_ERROR_STOP=1 \
    --command="SELECT result_status FROM pricing.complete_rate_provider_poll_v1(NULL::uuid, NULL::integer, NULL::uuid, NULL::bigint, NULL::varchar, NULL::varchar, NULL::integer, NULL::integer);"
)"
if [ "$rate_complete_probe" != "INVALID_ARGUMENT" ]; then
  echo "SECURITY TEST FAILED: rate-ingestor completion capability probe returned an unexpected result" >&2
  exit 1
fi
echo "Dedicated rate-ingestor LOGIN function boundary passed."

reconciler_identity_probe="$(
  PGPASSWORD="$reconciler_password" psql \
    -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username=w2cpay_reconciler_login \
    --dbname="$target_database" \
    --set=ON_ERROR_STOP=1 \
    --command="SELECT CASE WHEN session_user = 'w2cpay_reconciler_login' AND current_user = 'w2cpay_reconciler_login' AND pg_catalog.pg_has_role(current_user, 'w2cpay_reconciler', 'MEMBER') AND NOT pg_catalog.pg_has_role(current_user, 'w2cpay_matcher', 'MEMBER') AND current_setting('search_path') = 'pg_catalog, payments' THEN 1 ELSE 0 END;"
)"
if [ "$reconciler_identity_probe" != "1" ]; then
  echo "SECURITY TEST FAILED: dedicated reconciler LOGIN identity boundary is not exact" >&2
  exit 1
fi
echo "Dedicated reconciler LOGIN identity boundary passed."

assert_update_denied() {
  role_name="$1"
  role_password="$2"
  statement="$3"
  output_file="$(mktemp)"

  if PGPASSWORD="$role_password" psql \
    -X \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="$role_name" \
    --dbname="$target_database" \
    --set=ON_ERROR_STOP=1 \
    --command="$statement" >"$output_file" 2>&1
  then
    rm -f "$output_file"
    echo "SECURITY TEST FAILED: protected UPDATE succeeded for $role_name" >&2
    return 1
  fi

  if ! grep -qi "permission denied" "$output_file"; then
    sed -E 's/(password|secret|token)=[^ ]+/\1=[REDACTED]/gi' "$output_file" >&2
    rm -f "$output_file"
    echo "SECURITY TEST FAILED: unexpected denial for $role_name" >&2
    return 1
  fi
  rm -f "$output_file"
  echo "Protected UPDATE denied as expected: $role_name"
}

assert_update_denied \
  w2cpay_api_login \
  "$api_password" \
  "UPDATE payments.invoices SET status = 'PAID';"
assert_update_denied \
  w2cpay_worker_login \
  "$worker_password" \
  "UPDATE payments.invoices SET invoice_version = invoice_version + 1;"
assert_update_denied \
  w2cpay_rate_ingestor_login \
  "$rate_ingestor_password" \
  "UPDATE payments.invoices SET invoice_version = invoice_version + 1;"
assert_update_denied \
  w2cpay_watcher_login \
  "$watcher_password" \
  "UPDATE payments.invoices SET received_amount_atomic = 1;"
assert_update_denied \
  w2cpay_matcher_login \
  "$matcher_password" \
  "UPDATE payments.invoices SET status = 'PAID';"
assert_update_denied \
  w2cpay_reconciler_login \
  "$reconciler_password" \
  "UPDATE payments.invoices SET status = 'PAID';"

assert_function_denied() {
  role_name="$1"
  role_password="$2"
  statement="$3"
  output_file="$(mktemp)"

  if PGPASSWORD="$role_password" psql \
    -X \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username="$role_name" \
    --dbname="$target_database" \
    --set=ON_ERROR_STOP=1 \
    --command="$statement" >"$output_file" 2>&1
  then
    rm -f "$output_file"
    echo "SECURITY TEST FAILED: protected function succeeded for $role_name" >&2
    return 1
  fi

  if ! grep -qi "permission denied" "$output_file"; then
    sed -E 's/(password|secret|token)=[^ ]+/\1=[REDACTED]/gi' "$output_file" >&2
    rm -f "$output_file"
    echo "SECURITY TEST FAILED: unexpected function denial for $role_name" >&2
    return 1
  fi
  rm -f "$output_file"
  echo "Protected function denied as expected: $role_name"
}

assert_function_denied \
  w2cpay_api_login \
  "$api_password" \
  "SELECT * FROM auth.complete_admin_login_mfa_preauth(decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), 1, '203.0.113.1', '00000000-0000-7000-8000-000000000101', '00000000-0000-7000-8000-000000000102', '00000000-0000-7000-8000-000000000103', decode(repeat('03', 32), 'hex'), NULL, decode(repeat('04', 32), 'hex'), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '30 minutes');"
assert_function_denied \
  w2cpay_api_login \
  "$api_password" \
  "SELECT * FROM auth.rotate_admin_refresh_token(decode(repeat('01', 32), 'hex'), '00000000-0000-7000-8000-000000000104', decode(repeat('03', 32), 'hex'), clock_timestamp() + interval '1 hour', '203.0.113.1', decode(repeat('04', 32), 'hex'));"
assert_function_denied \
  w2cpay_api_login \
  "$api_password" \
  "SELECT * FROM auth.revoke_admin_session_by_refresh_hash(decode(repeat('01', 32), 'hex'), '203.0.113.1', decode(repeat('04', 32), 'hex'));"
assert_function_denied \
  w2cpay_api_login \
  "$api_password" \
  "SELECT * FROM auth.load_initial_super_admin_totp_enrollment();"
assert_function_denied \
  w2cpay_api_login \
  "$api_password" \
  "SELECT * FROM pricing.claim_due_rate_provider_pairs_v1('00000000-0000-7000-8000-000000000202', 5, 1);"
assert_function_denied \
  w2cpay_api_login \
  "$api_password" \
  "SELECT * FROM auth.activate_initial_super_admin_totp('00000000-0000-7000-8000-000000000105', 1, decode(repeat('05', 36), 'hex'), decode(repeat('06', 12), 'hex'), 1, floor(extract(epoch FROM statement_timestamp()) / 30)::bigint);"
assert_function_denied \
  w2cpay_auth_login \
  "$auth_password" \
  "SELECT * FROM auth.rotate_auth_refresh_token('00000000-0000-7000-8000-000000000101', '00000000-0000-7000-8000-000000000102', decode(repeat('01', 32), 'hex'), '00000000-0000-7000-8000-000000000104', decode(repeat('03', 32), 'hex'), clock_timestamp() + interval '1 hour', '203.0.113.1', decode(repeat('04', 32), 'hex'));"
assert_function_denied \
  w2cpay_auth_login \
  "$auth_password" \
  "SELECT * FROM auth.revoke_auth_session('00000000-0000-7000-8000-000000000101', '00000000-0000-7000-8000-000000000102', '00000000-0000-7000-8000-000000000103', 'LOGOUT', '203.0.113.1', decode(repeat('04', 32), 'hex'));"
assert_function_denied \
  w2cpay_auth_login \
  "$auth_password" \
  "SELECT * FROM auth.load_initial_super_admin_totp_enrollment();"
assert_function_denied \
  w2cpay_auth_login \
  "$auth_password" \
  "SELECT * FROM auth.activate_initial_super_admin_totp('00000000-0000-7000-8000-000000000105', 1, decode(repeat('05', 36), 'hex'), decode(repeat('06', 12), 'hex'), 1, floor(extract(epoch FROM statement_timestamp()) / 30)::bigint);"
assert_function_denied \
  w2cpay_bootstrap_login \
  "$bootstrap_password" \
  "SELECT 1 FROM auth.initial_admin_mfa_enrollments;"

auth_probe="$(
  PGPASSWORD="$auth_password" psql \
    -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username=w2cpay_auth_login \
    --dbname="$target_database" \
    --set=ON_ERROR_STOP=1 \
    --command="SELECT result_status FROM auth.load_admin_login_mfa_preauth(decode(repeat('01', 32), 'hex'), decode(repeat('02', 32), 'hex'), '203.0.113.1');"
)"
if [ "$auth_probe" != "CHALLENGE_NOT_FOUND" ]; then
  echo "SECURITY TEST FAILED: dedicated auth capability probe returned an unexpected result" >&2
  exit 1
fi
echo "Dedicated auth LOGIN function boundary passed."

refresh_probe="$(
  PGPASSWORD="$auth_password" psql \
    -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username=w2cpay_auth_login \
    --dbname="$target_database" \
    --set=ON_ERROR_STOP=1 \
    --command="SELECT result_status FROM auth.rotate_admin_refresh_token(decode(repeat('01', 32), 'hex'), '00000000-0000-7000-8000-000000000104', decode(repeat('03', 32), 'hex'), clock_timestamp() + interval '1 hour', '203.0.113.1', decode(repeat('04', 32), 'hex'));"
)"
if [ "$refresh_probe" != "TOKEN_NOT_FOUND" ]; then
  echo "SECURITY TEST FAILED: hash-only refresh probe returned an unexpected result" >&2
  exit 1
fi
echo "Hash-only refresh LOGIN function boundary passed."

logout_probe="$(
  PGPASSWORD="$auth_password" psql \
    -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username=w2cpay_auth_login \
    --dbname="$target_database" \
    --set=ON_ERROR_STOP=1 \
    --command="SELECT result_status FROM auth.revoke_admin_session_by_refresh_hash(decode(repeat('01', 32), 'hex'), '203.0.113.1', decode(repeat('04', 32), 'hex'));"
)"
if [ "$logout_probe" != "TOKEN_NOT_FOUND" ]; then
  echo "SECURITY TEST FAILED: hash-only logout probe returned an unexpected result" >&2
  exit 1
fi
echo "Hash-only logout LOGIN function boundary passed."

bootstrap_probe="$(
  PGPASSWORD="$bootstrap_password" psql \
    -X -Atq \
    --host="${PGHOST:-postgres}" \
    --port="${PGPORT:-5432}" \
    --username=w2cpay_bootstrap_login \
    --dbname="$target_database" \
    --set=ON_ERROR_STOP=1 \
    --command="SELECT result_status FROM auth.load_initial_super_admin_totp_enrollment();"
)"
case "$bootstrap_probe" in
  INITIAL_ADMIN_UNAVAILABLE|READY|ALREADY_ACTIVATED|ALREADY_ENROLLED|USER_NOT_ACTIVE|BINDING_INVALID)
    ;;
  *)
    echo "SECURITY TEST FAILED: bootstrap enrollment probe returned an unexpected result" >&2
    exit 1
    ;;
esac
echo "Bootstrap-only initial administrator enrollment boundary passed."

unset owner_password api_password auth_password bootstrap_password worker_password watcher_password
unset rate_ingestor_password matcher_password reconciler_password readonly_password backup_password
unset migration_state rate_claim_probe rate_ingest_probe rate_complete_probe
unset reconciler_identity_probe auth_probe refresh_probe logout_probe bootstrap_probe
echo "Post-restore schema and real LOGIN security verification passed."
