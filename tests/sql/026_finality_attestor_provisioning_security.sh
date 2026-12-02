#!/bin/sh
set -eu
set +x

# This test is destructive and must run only against a disposable, supported
# clean v25 through v29 PostgreSQL 16 database. It creates cluster roles and
# persistent finality principal fixtures which the evidence trigger
# intentionally prevents from being deleted.

: "${PGHOST:?PGHOST is required}"
: "${PGPORT:?PGPORT is required}"
: "${PGUSER:?PGUSER is required}"
: "${PGDATABASE:?PGDATABASE is required}"
: "${W2CPAY_TEST_POSTGRES_PASSWORD:?W2CPAY_TEST_POSTGRES_PASSWORD is required}"

case "$W2CPAY_TEST_POSTGRES_PASSWORD" in
  *[!A-Za-z0-9._~-]*|'')
    echo "Test owner password must be a non-empty URL-safe value" >&2
    exit 1
    ;;
esac

workspace="${W2CPAY_TEST_WORKSPACE:-/workspace}"
provision_script="$workspace/deploy/postgres/provision-finality-attestors.sh"
provision_sql="$workspace/db/provision-finality-attestors.sql"
capability_audit="$workspace/tests/sql/025_tron_finality_capability_boundary.sql"
dual_discovery_audit="$workspace/tests/sql/030_tron_dual_source_discovery_capability_boundary.sql"
matcher_audit="$workspace/tests/sql/032_matcher_capability_boundary.sql"
fixture_dir="$(mktemp -d)"
proxy_reconnect_stop_file="$fixture_dir/proxy-reconnect.stop"
reconnect_contender_stop_file="$fixture_dir/reconnect-contender.stop"
foreign_database="w2cpay_finality_foreign_$$"
template_database="w2cpay_finality_template_$$"
foreign_database_created=0
template_database_created=0
long_session_pid=''
proxy_session_pid=''
proxy_reconnect_pid=''
self_alter_holder_pid=''
reconnect_contender_pid=''

cleanup() {
  cleanup_status=$?
  set +e

  if [ -n "$long_session_pid" ]; then
    terminate_test_application \
      "w2cpay-finality-provision-b-long-session" \
      >/dev/null 2>&1
    wait "$long_session_pid" >/dev/null 2>&1
  fi
  if [ -n "$proxy_session_pid" ]; then
    terminate_test_application \
      "w2cpay-finality-provision-proxy-set-role-session" \
      >/dev/null 2>&1
    wait "$proxy_session_pid" >/dev/null 2>&1
  fi
  if [ -n "$proxy_reconnect_pid" ]; then
    : >"$proxy_reconnect_stop_file"
    terminate_test_application \
      "w2cpay-finality-provision-proxy-reconnect" \
      >/dev/null 2>&1
    wait "$proxy_reconnect_pid" >/dev/null 2>&1
  fi
  if [ -n "$self_alter_holder_pid" ]; then
    terminate_test_application \
      "w2cpay-finality-self-alter-holder" \
      >/dev/null 2>&1
    wait "$self_alter_holder_pid" >/dev/null 2>&1
  fi
  if [ -n "$reconnect_contender_pid" ]; then
    : >"$reconnect_contender_stop_file"
    terminate_test_application \
      "w2cpay-finality-reconnect-contender" \
      >/dev/null 2>&1
    wait "$reconnect_contender_pid" >/dev/null 2>&1
  fi

  if [ "$template_database_created" -eq 1 ]; then
    owner_psql -q -c \
      "ALTER DATABASE $template_database ALLOW_CONNECTIONS true" \
      >/dev/null 2>&1
    owner_psql -q -c \
      "ALTER DATABASE $template_database IS_TEMPLATE false" \
      >/dev/null 2>&1
    owner_psql -q -c \
      "DROP DATABASE $template_database WITH (FORCE)" \
      >/dev/null 2>&1
  fi
  if [ "$foreign_database_created" -eq 1 ]; then
    owner_psql -q -c \
      "DROP DATABASE $foreign_database WITH (FORCE)" \
      >/dev/null 2>&1
  fi

  rm -f "$fixture_dir"/*
  rmdir "$fixture_dir"
  exit "$cleanup_status"
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

owner_psql() {
  PGPASSWORD="$W2CPAY_TEST_POSTGRES_PASSWORD" \
    psql -X -v ON_ERROR_STOP=1 "$@"
}

terminate_test_application() {
  test_application_name="$1"
  owner_psql -Atq -c \
    "SELECT pg_catalog.pg_terminate_backend(pid, 5000) FROM pg_catalog.pg_stat_activity WHERE pid <> pg_catalog.pg_backend_pid() AND application_name = '$test_application_name'"
}

run_provision() {
  manifest_path="$1"
  output_path="$2"
  if ! W2CPAY_POSTGRES_PASSWORD="$W2CPAY_TEST_POSTGRES_PASSWORD" \
    W2CPAY_FINALITY_ATTESTOR_SQL="$provision_sql" \
    W2CPAY_FINALITY_ATTESTOR_MANIFEST_FILE="$manifest_path" \
    sh "$provision_script" >"$output_path" 2>&1; then
    return 1
  fi
}

assert_no_secret_output() {
  output_path="$1"
  shift
  for forbidden_secret in "$@"; do
    if grep -Fq -- "$forbidden_secret" "$output_path"; then
      echo "Provisioning output exposed a database password" >&2
      exit 1
    fi
  done
}

require_provision() {
  manifest_path="$1"
  output_path="$2"
  shift 2

  if run_provision "$manifest_path" "$output_path"; then
    return
  fi

  # Prove first that diagnostic output contains none of the supplied secrets;
  # only then make the bounded server error visible to the test runner.
  assert_no_secret_output "$output_path" "$@"
  echo "Expected finality attestor provisioning to succeed" >&2
  sed -n '1,80p' "$output_path" >&2
  exit 1
}

require_capability_audit() {
  output_path="$1"

  if owner_psql \
    -f "$capability_audit" \
    >"$output_path" 2>&1; then
    return
  fi

  echo "Expected the read-only finality capability audit to pass" >&2
  sed -n '1,80p' "$output_path" >&2
  exit 1
}

require_dual_discovery_audit() {
  output_path="$1"

  if [ "$schema_version_number" != "27" ]; then
    return
  fi

  if owner_psql \
    -f "$dual_discovery_audit" \
    >"$output_path" 2>&1; then
    return
  fi

  echo "Expected the read-only v27 dual-discovery capability audit to pass" >&2
  sed -n '1,80p' "$output_path" >&2
  exit 1
}

require_matcher_audit() {
  output_path="$1"

  if [ "$schema_version_number" != "28" ]; then
    return
  fi

  # SQL032 also verifies the purpose-specific runtime LOGIN. A migration-only
  # disposable database has no runtime credentials yet, so defer that exact
  # production audit until the LOGIN has been provisioned.
  matcher_login_exists="$(
    owner_psql -Atq -c \
      "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_matcher_login'"
  )"
  if [ "$matcher_login_exists" = "0" ]; then
    return
  fi
  if [ "$matcher_login_exists" != "1" ]; then
    echo "Unexpected Matcher LOGIN role count" >&2
    exit 1
  fi

  if owner_psql \
    -f "$matcher_audit" \
    >"$output_path" 2>&1; then
    return
  fi

  echo "Expected the read-only v28 Matcher capability audit to pass" >&2
  sed -n '1,80p' "$output_path" >&2
  exit 1
}

restore_quiesced_capability_acl() {
  audit_output_path="$1"

  owner_psql <<'SQL'
SELECT pg_catalog.format(
    'REVOKE CONNECT ON DATABASE %I FROM PUBLIC',
    current_database()
)
\gexec

SELECT pg_catalog.format(
    'GRANT CONNECT ON DATABASE %I TO w2cpay_finality_attestor',
    current_database()
)
\gexec

GRANT USAGE
ON SCHEMA chain
TO w2cpay_finality_attestor;

GRANT EXECUTE
ON FUNCTION chain.claim_chain_finality_probes_v1(
    uuid,
    integer,
    integer
)
TO w2cpay_finality_attestor;

GRANT EXECUTE
ON FUNCTION chain.ingest_chain_finality_attestation_v1(
    uuid,
    integer,
    uuid,
    bigint,
    character varying,
    character varying,
    character varying,
    bigint,
    character varying,
    bigint,
    character varying,
    bigint,
    character varying,
    timestamp with time zone,
    character varying,
    integer,
    boolean,
    bytea,
    character varying,
    bytea,
    bytea,
    bytea,
    numeric,
    bytea,
    bytea,
    timestamp with time zone
)
TO w2cpay_finality_attestor;

GRANT EXECUTE
ON FUNCTION chain.complete_chain_finality_probe_v1(
    uuid,
    integer,
    uuid,
    bigint,
    character varying,
    character varying,
    integer
)
TO w2cpay_finality_attestor;
SQL

  require_capability_audit "$audit_output_path"
}

require_initial_ab_quiescence() {
  safe_login_count="$(
    owner_psql -Atq -c \
      "SELECT count(*) FROM pg_catalog.pg_roles AS role_state JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid = role_state.oid WHERE role_state.rolname IN ('w2cpay_finality_provision_a_login','w2cpay_finality_provision_b_login') AND NOT role_state.rolcanlogin AND role_state.rolinherit AND NOT role_state.rolsuper AND NOT role_state.rolcreatedb AND NOT role_state.rolcreaterole AND NOT role_state.rolreplication AND NOT role_state.rolbypassrls AND role_state.rolconnlimit = -1 AND role_state.rolvaliduntil = 'infinity'::timestamptz AND auth_state.rolpassword IS NULL"
  )"
  safe_capability_count="$(
    owner_psql -Atq -c \
      "SELECT count(*) FROM pg_catalog.pg_roles AS role_state JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid = role_state.oid WHERE role_state.rolname = 'w2cpay_finality_attestor' AND NOT role_state.rolcanlogin AND NOT role_state.rolinherit AND NOT role_state.rolsuper AND NOT role_state.rolcreatedb AND NOT role_state.rolcreaterole AND NOT role_state.rolreplication AND NOT role_state.rolbypassrls AND role_state.rolconnlimit = -1 AND role_state.rolvaliduntil = 'infinity'::timestamptz AND role_state.rolconfig IS NOT DISTINCT FROM ARRAY['search_path=pg_catalog, chain']::text[] AND auth_state.rolpassword IS NULL"
  )"
  touching_memberships="$(
    owner_psql -Atq -c \
      "SELECT count(*) FROM pg_catalog.pg_auth_members AS membership JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = membership.grantor WHERE granted.rolname IN ('w2cpay_finality_attestor','w2cpay_finality_provision_a_login','w2cpay_finality_provision_b_login') OR member.rolname IN ('w2cpay_finality_attestor','w2cpay_finality_provision_a_login','w2cpay_finality_provision_b_login') OR grantor.rolname IN ('w2cpay_finality_attestor','w2cpay_finality_provision_a_login','w2cpay_finality_provision_b_login')"
  )"
  principal_count="$(
    owner_psql -Atq -c \
      "SELECT count(*) FROM chain.chain_finality_attestor_principals"
  )"

  if [ "$safe_login_count" != "2" ] ||
     [ "$safe_capability_count" != "1" ] ||
     [ "$touching_memberships" != "0" ] ||
     [ "$principal_count" != "0" ]; then
    echo "Post-quiesce failure did not preserve the initial safe A/B boundary" >&2
    exit 1
  fi
}

require_active_ab_after_control_gate() {
  fixture_name="$1"
  active_login_count="$(
    owner_psql -Atq -c \
      "SELECT count(*) FROM chain.chain_finality_attestor_principals AS principal JOIN pg_catalog.pg_roles AS role_state ON role_state.rolname = principal.login_role_name::text WHERE principal.login_role_name::text IN ('w2cpay_finality_provision_a_login','w2cpay_finality_provision_b_login') AND principal.status = 'ACTIVE' AND role_state.rolcanlogin"
  )"

  if [ "$active_login_count" != "2" ]; then
    echo "$fixture_name control-gate failure changed A/B ACTIVE+LOGIN state" >&2
    exit 1
  fi
}

schema_version="$(
  owner_psql -Atq -c \
    "SELECT version::text || ':' || dirty::text FROM public.schema_migrations"
)"
case "$schema_version" in
  25:false|26:false|27:false|28:false|29:false) ;;
  *)
    echo "Test database must be a supported clean schema v25 through v29" >&2
    exit 1
    ;;
esac
schema_version_number="${schema_version%%:*}"

# On V27 this is an exact role/function/ACL audit, not merely a version check.
# Run it before any provisioning fixture so later audits prove that finality
# identity rotation did not widen or replace the independent Watcher boundary.
require_dual_discovery_audit \
  "$fixture_dir/v27-discovery-before-provision.out"
require_matcher_audit \
  "$fixture_dir/v28-matcher-before-provision.out"

# Password rotation assertions are meaningful only through a pg_hba path that
# actually enforces SCRAM.  Refuse local trust/peer test endpoints instead of
# reporting a false credential result.
if PGPASSWORD='W2CPayDeliberatelyWrongOwnerPassword_0123456789' \
  psql -X -Atq -c "SELECT 1" >/dev/null 2>&1; then
  echo "Test connection must enforce password authentication (not trust/peer)" >&2
  exit 1
fi

# Establish a deterministic dedicated-cluster baseline.  Individual drift
# fixtures below are introduced one at a time so one preflight failure cannot
# mask another.
owner_psql <<'SQL'
SELECT pg_catalog.format(
    'REVOKE CONNECT ON DATABASE %I FROM PUBLIC',
    current_database()
)
\gexec

SELECT pg_catalog.format(
    'REVOKE CONNECT ON DATABASE %I FROM PUBLIC',
    database_state.datname
)
FROM pg_catalog.pg_database AS database_state
WHERE database_state.datallowconn
  AND database_state.datname <> current_database()
\gexec

SELECT pg_catalog.format(
    'REVOKE CONNECT ON DATABASE %I FROM w2cpay_finality_attestor',
    database_state.datname
)
FROM pg_catalog.pg_database AS database_state
WHERE database_state.datallowconn
  AND database_state.datname <> current_database()
\gexec
SQL

owner_psql <<'SQL'
INSERT INTO chain.chain_provider_groups (
    group_code,
    network,
    chain_id,
    operator_key,
    operator_name,
    trust_domain,
    assurance_type,
    expected_network_identity,
    status,
    config_version
)
VALUES
(
    'PROVISION_A',
    'TRON',
    'mainnet',
    'provision.operator.a',
    'Provision Operator A',
    'provision-a.example',
    'EXTERNAL_OPERATOR',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'ACTIVE',
    1
),
(
    'PROVISION_B',
    'TRON',
    'mainnet',
    'provision.operator.b',
    'Provision Operator B',
    'provision-b.example',
    'SELF_HOSTED',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'ACTIVE',
    1
),
(
    'PROVISION_C',
    'TRON',
    'mainnet',
    'provision.operator.c',
    'Provision Operator C',
    'provision-c.example',
    'EXTERNAL_OPERATOR',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'ACTIVE',
    1
)
ON CONFLICT (network, chain_id, group_code)
DO NOTHING;
SQL

password_a_old='FinalityProvision_A_0123456789abcdef'
password_a_new='FinalityProvision_A_Rotated_987654321'
password_b='FinalityProvision_B_0123456789abcdef'
password_c='FinalityProvision_C_0123456789abcdef'
password_proxy='FinalityProvision_Proxy_TestOnly_0123456789'
password_capability='FinalityProvision_Capability_TestOnly_0123456789'

printf '%s\n' "$password_a_old" >"$fixture_dir/password-a"
printf '%s\n' "$password_b" >"$fixture_dir/password-b"
printf '%s\n' "$password_c" >"$fixture_dir/password-c"
printf '%s\n' \
  "w2cpay_finality_provision_a_login|PROVISION_A|1|file:$fixture_dir/password-a" \
  "w2cpay_finality_provision_b_login|PROVISION_B|1|file:$fixture_dir/password-b" \
  >"$fixture_dir/manifest-ab"
printf '%s\n' \
  "w2cpay_finality_provision_a_login|PROVISION_A|1|file:$fixture_dir/password-a" \
  "w2cpay_finality_provision_c_login|PROVISION_C|1|file:$fixture_dir/password-c" \
  >"$fixture_dir/manifest-ac"

# A collector password must never reuse the PostgreSQL owner/superuser
# credential.  Point these invocations at an unreachable endpoint and require
# the shell's local diagnostic: that proves rejection occurs before psql while
# neither the secret nor a cluster role is exposed.
printf '%s\n' \
  "$W2CPAY_TEST_POSTGRES_PASSWORD" \
  >"$fixture_dir/password-owner-reused"
printf '%s\n' \
  "w2cpay_finality_provision_a_login|PROVISION_A|1|file:$fixture_dir/password-owner-reused" \
  "w2cpay_finality_provision_b_login|PROVISION_B|1|file:$fixture_dir/password-b" \
  >"$fixture_dir/invalid-owner-secret-file.manifest"

if PGHOST=127.0.0.1 \
  PGPORT=1 \
  W2CPAY_POSTGRES_PASSWORD="$W2CPAY_TEST_POSTGRES_PASSWORD" \
  W2CPAY_FINALITY_ATTESTOR_SQL="$provision_sql" \
  W2CPAY_FINALITY_ATTESTOR_MANIFEST_FILE="$fixture_dir/invalid-owner-secret-file.manifest" \
  sh "$provision_script" \
    >"$fixture_dir/invalid-owner-secret-file.out" 2>&1; then
  echo "Owner password reuse from a file was accepted" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/invalid-owner-secret-file.out" \
  "$W2CPAY_TEST_POSTGRES_PASSWORD" \
  "$password_b"
if ! grep -Fq \
  "must differ from the PostgreSQL owner password" \
  "$fixture_dir/invalid-owner-secret-file.out"; then
  echo "Owner password file reuse was not rejected before psql" >&2
  exit 1
fi

printf '%s\n' \
  "w2cpay_finality_provision_a_login|PROVISION_A|1|env:W2CPAY_TEST_REUSED_ATTESTOR_PASSWORD" \
  "w2cpay_finality_provision_b_login|PROVISION_B|1|file:$fixture_dir/password-b" \
  >"$fixture_dir/invalid-owner-secret-env.manifest"

if PGHOST=127.0.0.1 \
  PGPORT=1 \
  W2CPAY_TEST_REUSED_ATTESTOR_PASSWORD="$W2CPAY_TEST_POSTGRES_PASSWORD" \
  W2CPAY_POSTGRES_PASSWORD="$W2CPAY_TEST_POSTGRES_PASSWORD" \
  W2CPAY_FINALITY_ATTESTOR_SQL="$provision_sql" \
  W2CPAY_FINALITY_ATTESTOR_MANIFEST_FILE="$fixture_dir/invalid-owner-secret-env.manifest" \
  sh "$provision_script" \
    >"$fixture_dir/invalid-owner-secret-env.out" 2>&1; then
  echo "Owner password reuse from an environment secret was accepted" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/invalid-owner-secret-env.out" \
  "$W2CPAY_TEST_POSTGRES_PASSWORD" \
  "$password_b"
if ! grep -Fq \
  "must differ from the PostgreSQL owner password" \
  "$fixture_dir/invalid-owner-secret-env.out"; then
  echo "Owner password environment reuse was not rejected before psql" >&2
  exit 1
fi

unexpected_roles="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN ('w2cpay_finality_provision_a_login','w2cpay_finality_provision_b_login')"
)"
if [ "$unexpected_roles" != "0" ]; then
  echo "Rejected owner-password reuse changed cluster roles" >&2
  exit 1
fi

# Generic pg_shdepend verification must catch shared-object ACL classes that
# are easy to miss in an enumerated database-local audit.  This read-only gate
# must reject a parameter ACL without mutating any identity; the live
# post-quiesce provisioning path is exercised after A/B is ACTIVE below.
owner_psql -q -c \
  "GRANT ALTER SYSTEM ON PARAMETER archive_command TO w2cpay_finality_attestor"

if owner_psql \
  -f "$capability_audit" \
  >"$fixture_dir/parameter-acl-audit.out" 2>&1; then
  echo "Read-only capability audit accepted parameter ACL drift" >&2
  exit 1
fi
if ! grep -Fq \
  "finality attestor has an unexpected shared dependency" \
  "$fixture_dir/parameter-acl-audit.out"; then
  echo "Parameter ACL drift did not fail the pg_shdepend audit gate" >&2
  exit 1
fi

unexpected_roles="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN ('w2cpay_finality_provision_a_login','w2cpay_finality_provision_b_login')"
)"
unexpected_principals="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM chain.chain_finality_attestor_principals"
)"
if [ "$unexpected_roles" != "0" ] ||
   [ "$unexpected_principals" != "0" ]; then
  echo "Read-only parameter ACL audit changed attestor identities" >&2
  exit 1
fi

owner_psql -q -c \
  "REVOKE ALL ON PARAMETER archive_command FROM w2cpay_finality_attestor"

require_capability_audit \
  "$fixture_dir/parameter-acl-audit-recovered.out"

# Create one deliberately exposed foreign database.  Provisioning must reject
# it before quiescing any identity.
owner_psql -q -c "CREATE DATABASE $foreign_database"
foreign_database_created=1

# Any connectable foreign database granting PUBLIC CONNECT violates the
# dedicated-cluster boundary.  Live provisioning must first commit phase F and
# phase Q, then reject the exposure inside rolled-back phase A.
if owner_psql \
  -f "$capability_audit" \
  >"$fixture_dir/foreign-public-audit.out" 2>&1; then
  echo "Read-only capability audit accepted foreign PUBLIC CONNECT" >&2
  exit 1
fi
if ! grep -Fq \
  "finality attestor cluster database isolation is unsafe" \
  "$fixture_dir/foreign-public-audit.out"; then
  echo "Foreign PUBLIC CONNECT did not fail the cluster audit gate" >&2
  exit 1
fi

if run_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/foreign-connect.out"; then
  echo "Cross-database PUBLIC CONNECT exposure was accepted" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/foreign-connect.out" \
  "$password_a_old" \
  "$password_b"

require_initial_ab_quiescence

owner_psql -q -c \
  "REVOKE CONNECT ON DATABASE $foreign_database FROM PUBLIC"

restore_quiesced_capability_acl \
  "$fixture_dir/foreign-public-recovered-audit.out"

# A direct capability grant is independently unsafe even after PUBLIC is
# closed.  Both the restore audit and live provisioner must reject it.
owner_psql -q -c \
  "GRANT CONNECT ON DATABASE $foreign_database TO w2cpay_finality_attestor"

if owner_psql \
  -f "$capability_audit" \
  >"$fixture_dir/foreign-capability-audit.out" 2>&1; then
  echo "Read-only capability audit accepted foreign effective CONNECT" >&2
  exit 1
fi
if ! grep -Eq \
  "finality attestor database boundary is unsafe|finality attestor cluster database isolation is unsafe|finality attestor has an unexpected shared dependency" \
  "$fixture_dir/foreign-capability-audit.out"; then
  echo "Foreign capability CONNECT did not fail the audit gate" >&2
  exit 1
fi

if run_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/foreign-capability-connect.out"; then
  echo "Foreign capability CONNECT was accepted by provisioning" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/foreign-capability-connect.out" \
  "$password_a_old" \
  "$password_b"

require_initial_ab_quiescence

owner_psql -q -c \
  "REVOKE CONNECT ON DATABASE $foreign_database FROM w2cpay_finality_attestor"

restore_quiesced_capability_acl \
  "$fixture_dir/foreign-capability-recovered-audit.out"

# Being marked as a template is not an isolation boundary.  A connectable
# template database with PUBLIC CONNECT must fail both the restore audit and
# live provisioning.
owner_psql -q -c "CREATE DATABASE $template_database"
template_database_created=1
owner_psql -q -c \
  "ALTER DATABASE $template_database IS_TEMPLATE true"
owner_psql -q -c \
  "GRANT CONNECT ON DATABASE $template_database TO PUBLIC"

if owner_psql \
  -f "$capability_audit" \
  >"$fixture_dir/template-public-audit.out" 2>&1; then
  echo "Read-only capability audit accepted template PUBLIC CONNECT" >&2
  exit 1
fi
if ! grep -Fq \
  "finality attestor cluster database isolation is unsafe" \
  "$fixture_dir/template-public-audit.out"; then
  echo "Template PUBLIC CONNECT did not fail the cluster audit gate" >&2
  exit 1
fi

if run_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/template-public-connect.out"; then
  echo "Connectable template PUBLIC CONNECT exposure was accepted" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/template-public-connect.out" \
  "$password_a_old" \
  "$password_b"

require_initial_ab_quiescence

owner_psql -q -c \
  "REVOKE CONNECT ON DATABASE $template_database FROM PUBLIC"

restore_quiesced_capability_acl \
  "$fixture_dir/template-public-recovered-audit.out"

owner_psql -q -c \
  "GRANT CONNECT ON DATABASE $template_database TO w2cpay_finality_attestor"

# Effective CONNECT granted directly to the capability is equally unsafe while
# the template database remains connectable.
if owner_psql \
  -f "$capability_audit" \
  >"$fixture_dir/template-capability-audit.out" 2>&1; then
  echo "Read-only capability audit accepted template effective CONNECT" >&2
  exit 1
fi
if ! grep -Eq \
  "finality attestor database boundary is unsafe|finality attestor cluster database isolation is unsafe|finality attestor has an unexpected shared dependency" \
  "$fixture_dir/template-capability-audit.out"; then
  echo "Template capability CONNECT did not fail the audit gate" >&2
  exit 1
fi

if run_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/template-capability-connect.out"; then
  echo "Connectable template capability CONNECT was accepted" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/template-capability-connect.out" \
  "$password_a_old" \
  "$password_b"

require_initial_ab_quiescence

owner_psql -q -c \
  "REVOKE CONNECT ON DATABASE $template_database FROM w2cpay_finality_attestor"

restore_quiesced_capability_acl \
  "$fixture_dir/template-capability-recovered-audit.out"

owner_psql -q -c \
  "GRANT CONNECT ON DATABASE $template_database TO PUBLIC"
owner_psql -q -c \
  "ALTER DATABASE $template_database ALLOW_CONNECTIONS false"

# Only a database that cannot accept connections may be ignored.  Retain
# PUBLIC CONNECT in its ACL so this success proves datallowconn—not the
# datistemplate marker—is the sole exception.
require_capability_audit \
  "$fixture_dir/nonconnectable-template-audit.out"

require_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/initial.out" \
  "$password_a_old" \
  "$password_b"
assert_no_secret_output \
  "$fixture_dir/initial.out" \
  "$password_a_old" \
  "$password_b"

owner_psql <<'SQL'
DO $assert_initial_posture$
DECLARE
    v_role_count integer;
BEGIN
    SELECT count(*)
    INTO v_role_count
    FROM pg_catalog.pg_roles AS role_state
    JOIN pg_catalog.pg_authid AS auth_state
      ON auth_state.oid = role_state.oid
    WHERE role_state.rolname IN (
        'w2cpay_finality_provision_a_login',
        'w2cpay_finality_provision_b_login'
    )
      AND role_state.rolcanlogin
      AND role_state.rolinherit
      AND NOT role_state.rolsuper
      AND NOT role_state.rolcreatedb
      AND NOT role_state.rolcreaterole
      AND NOT role_state.rolreplication
      AND NOT role_state.rolbypassrls
      AND role_state.rolconnlimit = -1
      AND auth_state.rolpassword LIKE 'SCRAM-SHA-256$%';

    IF v_role_count <> 2
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           JOIN pg_catalog.pg_roles AS member
             ON member.oid = membership.member
           WHERE member.rolname IN (
               'w2cpay_finality_provision_a_login',
               'w2cpay_finality_provision_b_login'
           )
             AND granted.rolname = 'w2cpay_finality_attestor'
             AND NOT membership.admin_option
             AND membership.inherit_option
             AND NOT membership.set_option
       ) <> 2
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           JOIN pg_catalog.pg_roles AS member
             ON member.oid = membership.member
           JOIN pg_catalog.pg_roles AS grantor
             ON grantor.oid = membership.grantor
           WHERE (
               member.rolname IN (
                   'w2cpay_finality_provision_a_login',
                   'w2cpay_finality_provision_b_login'
               )
               AND granted.rolname <> 'w2cpay_finality_attestor'
           )
              OR granted.rolname IN (
                  'w2cpay_finality_provision_a_login',
                  'w2cpay_finality_provision_b_login'
              )
              OR grantor.rolname IN (
                  'w2cpay_finality_provision_a_login',
                  'w2cpay_finality_provision_b_login'
              )
       )
       OR (
           SELECT count(*)
           FROM chain.chain_finality_attestor_principals AS principal
           JOIN chain.chain_provider_groups AS provider_group
             ON provider_group.id = principal.provider_group_id
           WHERE principal.login_role_name::text IN (
               'w2cpay_finality_provision_a_login',
               'w2cpay_finality_provision_b_login'
           )
             AND principal.status = 'ACTIVE'
             AND principal.provider_group_config_version = 1
             AND provider_group.status = 'ACTIVE'
             AND provider_group.group_code IN (
                 'PROVISION_A',
                 'PROVISION_B'
             )
       ) <> 2
       OR (
           SELECT count(DISTINCT provider_group.operator_key)
           FROM chain.chain_finality_attestor_principals AS principal
           JOIN chain.chain_provider_groups AS provider_group
             ON provider_group.id = principal.provider_group_id
           WHERE principal.login_role_name::text IN (
               'w2cpay_finality_provision_a_login',
               'w2cpay_finality_provision_b_login'
           )
       ) <> 2
       OR (
           SELECT count(DISTINCT provider_group.trust_domain)
           FROM chain.chain_finality_attestor_principals AS principal
           JOIN chain.chain_provider_groups AS provider_group
             ON provider_group.id = principal.provider_group_id
           WHERE principal.login_role_name::text IN (
               'w2cpay_finality_provision_a_login',
               'w2cpay_finality_provision_b_login'
           )
       ) <> 2
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_shdepend AS dependency
           JOIN pg_catalog.pg_roles AS role_state
             ON role_state.oid = dependency.refobjid
           WHERE dependency.refclassid =
                 'pg_catalog.pg_authid'::regclass
             AND dependency.deptype IN ('a', 'o')
             AND role_state.rolname IN (
                 'w2cpay_finality_provision_a_login',
                 'w2cpay_finality_provision_b_login'
             )
       )
       OR pg_catalog.has_database_privilege(
           'public',
           current_database(),
           'CONNECT'
       )
       OR NOT pg_catalog.has_database_privilege(
           'w2cpay_finality_attestor',
           current_database(),
           'CONNECT'
       )
    THEN
        RAISE EXCEPTION 'unsafe initial finality attestor posture';
    END IF;
END
$assert_initial_posture$;
SQL

# The first successful A/B activation must leave the applicable V27 discovery
# and V28 Matcher roles, functions, table ACLs, and retired entrypoints exactly
# unchanged.
require_dual_discovery_audit \
  "$fixture_dir/v27-discovery-after-initial-provision.out"
require_matcher_audit \
  "$fixture_dir/v28-matcher-after-initial-provision.out"

# A desired collector must not have an outgoing authority path to an elevated
# role.  This is a pre-F trusted-control-plane failure: the membership and both
# ACTIVE LOGIN identities must remain untouched.
owner_psql <<'SQL'
CREATE ROLE w2cpay_finality_provision_outgoing_control
    NOLOGIN INHERIT NOSUPERUSER NOCREATEDB CREATEROLE
    NOREPLICATION NOBYPASSRLS PASSWORD NULL;
GRANT w2cpay_finality_provision_outgoing_control
TO w2cpay_finality_provision_b_login
WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
SQL

if run_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/outgoing-control-gate.out"; then
  echo "Outgoing collector path to a CREATEROLE authority was accepted" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/outgoing-control-gate.out" \
  "$password_a_old" \
  "$password_b"
if ! grep -Fq \
  "finality attestor trusted control-plane boundary is compromised" \
  "$fixture_dir/outgoing-control-gate.out"; then
  echo "Outgoing control path did not fail at the pre-F control gate" >&2
  exit 1
fi
require_active_ab_after_control_gate "Outgoing"
outgoing_control_membership="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM pg_catalog.pg_auth_members AS membership JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member WHERE granted.rolname = 'w2cpay_finality_provision_outgoing_control' AND member.rolname = 'w2cpay_finality_provision_b_login' AND membership.inherit_option"
)"
if [ "$outgoing_control_membership" != "1" ]; then
  echo "Outgoing control-gate failure crossed the phase-F membership fence" >&2
  exit 1
fi
owner_psql <<'SQL'
REVOKE w2cpay_finality_provision_outgoing_control
FROM w2cpay_finality_provision_b_login;
DROP ROLE w2cpay_finality_provision_outgoing_control;
SQL

# An elevated session-authorization role that can inherit B is the inverse
# graph edge and is equally unsafe.  It must also fail before phase F mutates
# the live collector identities or their membership graph.
owner_psql <<'SQL'
CREATE ROLE w2cpay_finality_provision_incoming_control
    NOLOGIN INHERIT NOSUPERUSER NOCREATEDB CREATEROLE
    NOREPLICATION NOBYPASSRLS PASSWORD NULL;
GRANT w2cpay_finality_provision_b_login
TO w2cpay_finality_provision_incoming_control
WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
SQL

if run_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/incoming-control-gate.out"; then
  echo "Incoming CREATEROLE session authority over a collector was accepted" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/incoming-control-gate.out" \
  "$password_a_old" \
  "$password_b"
if ! grep -Fq \
  "finality attestor trusted control-plane boundary is compromised" \
  "$fixture_dir/incoming-control-gate.out"; then
  echo "Incoming control path did not fail at the pre-F control gate" >&2
  exit 1
fi
require_active_ab_after_control_gate "Incoming"
incoming_control_membership="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM pg_catalog.pg_auth_members AS membership JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member WHERE granted.rolname = 'w2cpay_finality_provision_b_login' AND member.rolname = 'w2cpay_finality_provision_incoming_control' AND membership.inherit_option"
)"
if [ "$incoming_control_membership" != "1" ]; then
  echo "Incoming control-gate failure crossed the phase-F membership fence" >&2
  exit 1
fi
owner_psql <<'SQL'
REVOKE w2cpay_finality_provision_b_login
FROM w2cpay_finality_provision_incoming_control;
DROP ROLE w2cpay_finality_provision_incoming_control;
SQL

# Exact reruns are safe and retain the same identities and provider bindings.
require_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/idempotent.out" \
  "$password_a_old" \
  "$password_b"
assert_no_secret_output \
  "$fixture_dir/idempotent.out" \
  "$password_a_old" \
  "$password_b"

password_hash_before="$(
  owner_psql -Atq -c \
    "SELECT rolpassword FROM pg_catalog.pg_authid WHERE rolname = 'w2cpay_finality_provision_a_login'"
)"

printf '%s\n' "$password_a_new" >"$fixture_dir/password-a"
require_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/rotated.out" \
  "$password_a_new" \
  "$password_b"
assert_no_secret_output \
  "$fixture_dir/rotated.out" \
  "$password_a_new" \
  "$password_b"

password_hash_after="$(
  owner_psql -Atq -c \
    "SELECT rolpassword FROM pg_catalog.pg_authid WHERE rolname = 'w2cpay_finality_provision_a_login'"
)"
if [ -z "$password_hash_before" ] ||
   [ -z "$password_hash_after" ] ||
   [ "$password_hash_before" = "$password_hash_after" ]; then
  echo "Finality attestor password rotation did not replace the SCRAM verifier" >&2
  exit 1
fi

if PGPASSWORD="$password_a_old" \
  psql -X -Atq -U w2cpay_finality_provision_a_login \
    -c "SELECT 1" >/dev/null 2>&1; then
  echo "Old finality attestor password still authenticates" >&2
  exit 1
fi

new_identity="$(
  PGPASSWORD="$password_a_new" \
    psql -X -Atq -U w2cpay_finality_provision_a_login \
      -c "SELECT session_user"
)"
if [ "$new_identity" != "w2cpay_finality_provision_a_login" ]; then
  echo "Rotated finality attestor password cannot authenticate" >&2
  exit 1
fi

if PGPASSWORD="$password_a_new" \
  psql -X -Atq -U w2cpay_finality_provision_a_login \
    -c "SELECT count(*) FROM chain.chain_finality_attestor_principals" \
    >/dev/null 2>&1; then
  echo "Finality attestor LOGIN unexpectedly has direct table access" >&2
  exit 1
fi

# An unexpected capability ACL on either a schema or a function must first
# fence and quiesce the ACTIVE A/B identities, then fail inside phase A before
# any desired identity can be reactivated.  Removing the drift permits an
# explicit recovery run with fresh SCRAM verifiers.
owner_psql <<'SQL'
CREATE SCHEMA finality_provision_acl_drift
    AUTHORIZATION w2cpay_table_owner;

CREATE FUNCTION finality_provision_acl_drift.probe()
RETURNS integer
LANGUAGE sql
IMMUTABLE
AS $function$
    SELECT 1
$function$;

REVOKE ALL PRIVILEGES
ON SCHEMA finality_provision_acl_drift
FROM PUBLIC;
REVOKE ALL PRIVILEGES
ON FUNCTION finality_provision_acl_drift.probe()
FROM PUBLIC;

GRANT USAGE
ON SCHEMA finality_provision_acl_drift
TO w2cpay_finality_attestor;
GRANT EXECUTE
ON FUNCTION finality_provision_acl_drift.probe()
TO w2cpay_finality_attestor;
SQL

if run_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/capability-drift.out"; then
  echo "Capability ACL drift was accepted" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/capability-drift.out" \
  "$password_a_new" \
  "$password_b"

quiesced_roles="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM pg_catalog.pg_roles AS role_state JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid = role_state.oid WHERE role_state.rolname IN ('w2cpay_finality_provision_a_login','w2cpay_finality_provision_b_login') AND NOT role_state.rolcanlogin AND auth_state.rolpassword IS NULL"
)"
if [ "$quiesced_roles" != "2" ]; then
  echo "Capability drift failure did not leave desired LOGINs quiesced" >&2
  exit 1
fi

owner_psql <<'SQL'
REVOKE ALL PRIVILEGES
ON FUNCTION finality_provision_acl_drift.probe()
FROM w2cpay_finality_attestor;
REVOKE ALL PRIVILEGES
ON SCHEMA finality_provision_acl_drift
FROM w2cpay_finality_attestor;
DROP SCHEMA finality_provision_acl_drift CASCADE;
SQL

require_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/capability-drift-recovered.out" \
  "$password_a_new" \
  "$password_b"
assert_no_secret_output \
  "$fixture_dir/capability-drift-recovered.out" \
  "$password_a_new" \
  "$password_b"

# A restricted collector can ALTER ROLE CURRENT_USER inside a long transaction
# and hold pg_authid/pg_db_role_setting locks.  A second process continuously
# reconnects and repeats the self-mutation.  The committed phase-F connection
# fence must succeed without touching those catalogs, terminate both old
# sessions, and let phase Q acquire its explicit catalog locks before restoring
# A/B in phase A.
PGAPPNAME=w2cpay-finality-self-alter-holder \
PGPASSWORD="$password_b" \
  psql -X -Atq -U w2cpay_finality_provision_b_login \
    -c "BEGIN; ALTER ROLE CURRENT_USER PASSWORD 'FinalityProvision_SelfAlter_TestOnly_012345'; SELECT pg_sleep(60)" \
    >"$fixture_dir/self-alter-holder.out" 2>&1 &
self_alter_holder_pid=$!

(
  while [ ! -f "$reconnect_contender_stop_file" ] &&
    PGAPPNAME=w2cpay-finality-reconnect-contender \
    PGPASSWORD="$password_b" \
    psql -X -Atq -U w2cpay_finality_provision_b_login \
      -c "ALTER ROLE CURRENT_USER SET application_name = 'self-alter-contender'; SELECT pg_sleep(0.2)" \
      >>"$fixture_dir/reconnect-contender.out" 2>&1
  do
    :
  done
  exit 97
) &
reconnect_contender_pid=$!

self_alter_ready=0
self_alter_poll=0
while [ "$self_alter_poll" -lt 100 ]; do
  holder_lock_count="$(
    owner_psql -Atq -c \
      "SELECT count(*) FROM pg_catalog.pg_stat_activity AS activity WHERE activity.usename = 'w2cpay_finality_provision_b_login' AND activity.application_name = 'w2cpay-finality-self-alter-holder' AND EXISTS (SELECT 1 FROM pg_catalog.pg_locks AS lock_state WHERE lock_state.pid = activity.pid AND lock_state.relation = 'pg_catalog.pg_authid'::regclass AND lock_state.mode = 'RowExclusiveLock' AND lock_state.granted)"
  )"
  contender_count="$(
    owner_psql -Atq -c \
      "SELECT count(*) FROM pg_catalog.pg_stat_activity AS activity WHERE activity.usename = 'w2cpay_finality_provision_b_login' AND activity.application_name = 'w2cpay-finality-reconnect-contender'"
  )"
  if [ "$holder_lock_count" = "1" ] &&
     [ "$contender_count" -ge 1 ]; then
    self_alter_ready=1
    break
  fi
  self_alter_poll=$((self_alter_poll + 1))
  sleep 0.05
done
if [ "$self_alter_ready" -ne 1 ]; then
  echo "Could not establish self-ALTER holder and reconnect contender" >&2
  exit 1
fi

require_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/self-alter-fenced.out" \
  "$password_a_new" \
  "$password_b"
assert_no_secret_output \
  "$fixture_dir/self-alter-fenced.out" \
  "$password_a_new" \
  "$password_b"

if wait "$self_alter_holder_pid"; then
  echo "Self-ALTER lock holder survived phase-F termination" >&2
  exit 1
fi
self_alter_holder_pid=''
if wait "$reconnect_contender_pid"; then
  echo "Reconnect contender did not hit the committed connection fence" >&2
  exit 1
fi
reconnect_contender_pid=''

self_alter_recovered="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM pg_catalog.pg_roles AS role_state JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid = role_state.oid WHERE role_state.rolname IN ('w2cpay_finality_provision_a_login','w2cpay_finality_provision_b_login') AND role_state.rolcanlogin AND role_state.rolinherit AND role_state.rolconfig IS NOT DISTINCT FROM ARRAY['search_path=pg_catalog, chain']::text[] AND auth_state.rolpassword LIKE 'SCRAM-SHA-256$%'"
)"
if [ "$self_alter_recovered" != "2" ]; then
  echo "Self-ALTER recovery did not restore exact ACTIVE A/B roles" >&2
  exit 1
fi

# V1 forbids prepared transactions cluster-wide.  The setting is postmaster
# scoped, so this disposable zero-2PC server cannot safely toggle it in place.
# Pin both the live deployment prerequisite and the provisioning source's
# explicit non-zero preflight; a dedicated restart-configured test is required
# before relaxing this invariant in a future version.
max_prepared_transactions="$(
  owner_psql -Atq -c "SHOW max_prepared_transactions"
)"
if [ "$max_prepared_transactions" != "0" ]; then
  echo "V1 test cluster must set max_prepared_transactions=0" >&2
  exit 1
fi
if ! grep -Fq \
  "finality attestor provisioning requires max_prepared_transactions=0" \
  "$provision_sql"; then
  echo "Provisioning source lacks the V1 non-zero 2PC preflight" >&2
  exit 1
fi
if ! grep -Fq \
  "TRON finality restore gate requires max_prepared_transactions=0" \
  "$capability_audit"; then
  echo "Read-only restore audit lacks the V1 non-zero 2PC preflight" >&2
  exit 1
fi
if grep -Eq \
  'pg_(try_)?advisory_(lock|unlock)' \
  "$provision_sql"; then
  echo "Provisioning must not depend on a globally callable advisory lock" >&2
  exit 1
fi
if grep -Fq \
  "assert_finality_attestor_capability_v1(false, false)" \
  "$provision_sql"; then
  echo "Exact capability verification still runs before committed quiescence" >&2
  exit 1
fi
exact_verifier_calls="$(
  grep -Fc \
    "SELECT pg_temp.assert_finality_attestor_capability_v1(true, true);" \
    "$provision_sql"
)"
if [ "$exact_verifier_calls" != "1" ]; then
  echo "Provisioning must run one exact capability verifier in phase A" >&2
  exit 1
fi
echo "SKIP non-zero 2PC execution: max_prepared_transactions is postmaster-scoped; V1 zero-setting and preflight source contract verified"

# Give B ownership drift, an anomalous extra membership, and a direct session
# holding the provisioner's retired fixed advisory key.  A proxy keeps one old
# SET ROLE B session while a separate loop continuously reconnects under its
# own independent CONNECT grant.  An A/B recovery must terminate the two old
# authority sessions and fail only on ownership; a newly reconnected proxy has
# no membership after phase F and must not cause a username-based revocation
# DoS.
owner_psql <<'SQL'
CREATE ROLE w2cpay_finality_provision_anomaly
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS PASSWORD NULL;
GRANT w2cpay_finality_provision_anomaly
TO w2cpay_finality_provision_b_login
WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;

-- This fixed password belongs only to the disposable regression role.  It is
-- intentionally not a production or operator secret.
CREATE ROLE w2cpay_finality_provision_proxy_login
    LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS
    PASSWORD 'FinalityProvision_Proxy_TestOnly_0123456789';
GRANT w2cpay_finality_provision_b_login
TO w2cpay_finality_provision_proxy_login
WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;

SELECT pg_catalog.format(
    'GRANT CONNECT ON DATABASE %I TO w2cpay_finality_provision_proxy_login',
    current_database()
)
\gexec

CREATE SCHEMA finality_provision_b_owned
    AUTHORIZATION w2cpay_finality_provision_b_login;
SQL

PGAPPNAME=w2cpay-finality-provision-b-long-session \
PGPASSWORD="$password_b" \
  psql -X -Atq -U w2cpay_finality_provision_b_login \
    -c "SELECT pg_advisory_lock(1465004593, 25); SELECT pg_sleep(60)" \
    >"$fixture_dir/b-long-session.out" 2>&1 &
long_session_pid=$!

PGAPPNAME=w2cpay-finality-provision-proxy-set-role-session \
PGPASSWORD="$password_proxy" \
  psql -X -Atq -U w2cpay_finality_provision_proxy_login \
    -c "SET ROLE w2cpay_finality_provision_b_login; SELECT pg_sleep(60)" \
    >"$fixture_dir/proxy-set-role-session.out" 2>&1 &
proxy_session_pid=$!

(
  while [ ! -f "$proxy_reconnect_stop_file" ]
  do
    PGAPPNAME=w2cpay-finality-provision-proxy-reconnect \
    PGPASSWORD="$password_proxy" \
      psql -X -Atq -U w2cpay_finality_provision_proxy_login \
        -c "SELECT pg_sleep(2)" \
        >>"$fixture_dir/proxy-reconnect.out" 2>&1 || :
  done
) &
proxy_reconnect_pid=$!

session_seen=0
session_poll=0
while [ "$session_poll" -lt 100 ]; do
  active_managed_sessions="$(
    owner_psql -Atq -c \
      "SELECT count(*) FROM pg_catalog.pg_stat_activity AS activity WHERE (activity.usename = 'w2cpay_finality_provision_b_login' AND activity.application_name = 'w2cpay-finality-provision-b-long-session' AND EXISTS (SELECT 1 FROM pg_catalog.pg_locks AS lock_state WHERE lock_state.pid = activity.pid AND lock_state.locktype = 'advisory' AND lock_state.granted)) OR (activity.usename = 'w2cpay_finality_provision_proxy_login' AND activity.application_name = 'w2cpay-finality-provision-proxy-set-role-session')"
  )"
  reconnecting_proxy_sessions="$(
    owner_psql -Atq -c \
      "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE usename = 'w2cpay_finality_provision_proxy_login' AND application_name = 'w2cpay-finality-provision-proxy-reconnect'"
  )"
  if [ "$active_managed_sessions" = "2" ] &&
     [ "$reconnecting_proxy_sessions" -ge 1 ]; then
    session_seen=1
    break
  fi
  session_poll=$((session_poll + 1))
  sleep 0.05
done
if [ "$session_seen" -ne 1 ]; then
  echo "Could not establish the lock-holding B and proxy SET ROLE sessions" >&2
  exit 1
fi

if run_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/ownership-drift-ab.out"; then
  echo "A/B recovery activated identities despite B ownership drift" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/ownership-drift-ab.out" \
  "$password_a_new" \
  "$password_b"
if ! grep -Fq \
  "finality attestor activation boundary changed while quiesced" \
  "$fixture_dir/ownership-drift-ab.out"; then
  echo "B ownership drift did not fail at the post-quiesce boundary" >&2
  exit 1
fi

remaining_cutover_sessions="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE (usename = 'w2cpay_finality_provision_b_login' AND application_name = 'w2cpay-finality-provision-b-long-session') OR (usename = 'w2cpay_finality_provision_proxy_login' AND application_name = 'w2cpay-finality-provision-proxy-set-role-session')"
)"
if [ "$remaining_cutover_sessions" != "0" ]; then
  echo "Fail-closed A/B ownership check left an old authority session alive" >&2
  exit 1
fi

proxy_reconnected=0
proxy_reconnect_poll=0
while [ "$proxy_reconnect_poll" -lt 100 ]; do
  reconnecting_proxy_sessions="$(
    owner_psql -Atq -c \
      "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE usename = 'w2cpay_finality_provision_proxy_login' AND application_name = 'w2cpay-finality-provision-proxy-reconnect'"
  )"
  if [ "$reconnecting_proxy_sessions" -ge 1 ]; then
    proxy_reconnected=1
    break
  fi
  proxy_reconnect_poll=$((proxy_reconnect_poll + 1))
  sleep 0.05
done
if [ "$proxy_reconnected" -ne 1 ]; then
  echo "Independent proxy did not reconnect after losing B membership" >&2
  exit 1
fi

if wait "$long_session_pid"; then
  echo "B session survived the fail-closed A/B ownership check" >&2
  exit 1
fi
long_session_pid=''
if wait "$proxy_session_pid"; then
  echo "Proxy SET ROLE B session survived the fail-closed A/B ownership check" >&2
  exit 1
fi
proxy_session_pid=''

: >"$proxy_reconnect_stop_file"
terminate_test_application \
  "w2cpay-finality-provision-proxy-reconnect" \
  >/dev/null
wait "$proxy_reconnect_pid" >/dev/null 2>&1 || :
proxy_reconnect_pid=''

owner_psql <<'SQL'
DO $assert_failed_ownership_quiescence$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM chain.chain_finality_attestor_principals AS principal
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.rolname =
             principal.login_role_name::text
        JOIN pg_catalog.pg_authid AS auth_state
          ON auth_state.oid = role_state.oid
        WHERE principal.login_role_name =
              'w2cpay_finality_provision_b_login'
          AND principal.status = 'ACTIVE'
          AND NOT role_state.rolcanlogin
          AND auth_state.rolpassword IS NULL
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = membership.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = membership.member
        JOIN pg_catalog.pg_roles AS grantor
          ON grantor.oid = membership.grantor
        WHERE 'w2cpay_finality_attestor' IN (
                  granted.rolname,
                  member.rolname,
                  grantor.rolname
              )
           OR granted.rolname IN (
                  'w2cpay_finality_provision_a_login',
                  'w2cpay_finality_provision_b_login'
              )
           OR member.rolname IN (
                  'w2cpay_finality_provision_a_login',
                  'w2cpay_finality_provision_b_login'
              )
           OR grantor.rolname IN (
                  'w2cpay_finality_provision_a_login',
                  'w2cpay_finality_provision_b_login'
              )
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace AS namespace_state
        JOIN pg_catalog.pg_roles AS owner_role
          ON owner_role.oid = namespace_state.nspowner
        WHERE namespace_state.nspname =
              'finality_provision_b_owned'
          AND owner_role.rolname =
              'w2cpay_finality_provision_b_login'
    ) OR (
        SELECT count(*)
        FROM pg_catalog.pg_roles AS role_state
        JOIN pg_catalog.pg_authid AS auth_state
          ON auth_state.oid = role_state.oid
        WHERE role_state.rolname IN (
            'w2cpay_finality_provision_a_login',
            'w2cpay_finality_provision_b_login'
        )
          AND NOT role_state.rolcanlogin
          AND auth_state.rolpassword IS NULL
    ) <> 2
       OR pg_catalog.has_database_privilege(
           'w2cpay_finality_attestor',
           current_database(),
           'CONNECT'
       )
       OR pg_catalog.has_schema_privilege(
           'w2cpay_finality_attestor',
           'chain',
           'USAGE'
       )
       OR pg_catalog.has_function_privilege(
           'w2cpay_finality_attestor',
           'chain.claim_chain_finality_probes_v1(uuid,integer,integer)',
           'EXECUTE'
       )
    THEN
        RAISE EXCEPTION
            'ownership failure did not preserve committed A/B quiescence';
    END IF;
END
$assert_failed_ownership_quiescence$;

DROP SCHEMA finality_provision_b_owned CASCADE;
SQL

require_provision \
  "$fixture_dir/manifest-ac" \
  "$fixture_dir/cutover-ac.out" \
  "$password_a_new" \
  "$password_c"
assert_no_secret_output \
  "$fixture_dir/cutover-ac.out" \
  "$password_a_new" \
  "$password_c"

owner_psql <<'SQL'
DO $assert_authoritative_cutover$
BEGIN
    IF (
        SELECT count(*)
        FROM chain.chain_finality_attestor_principals AS principal
        WHERE principal.status = 'ACTIVE'
          AND principal.login_role_name::text IN (
              'w2cpay_finality_provision_a_login',
              'w2cpay_finality_provision_c_login'
          )
    ) <> 2
       OR EXISTS (
           SELECT 1
           FROM chain.chain_finality_attestor_principals AS principal
           WHERE principal.status = 'ACTIVE'
             AND principal.login_role_name::text NOT IN (
                 'w2cpay_finality_provision_a_login',
                 'w2cpay_finality_provision_c_login'
             )
       )
       OR NOT EXISTS (
           SELECT 1
           FROM chain.chain_finality_attestor_principals AS principal
           WHERE principal.login_role_name =
                 'w2cpay_finality_provision_b_login'
             AND principal.status = 'REVOKED'
       )
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_roles AS role_state
           JOIN pg_catalog.pg_authid AS auth_state
             ON auth_state.oid = role_state.oid
           WHERE role_state.rolname =
                 'w2cpay_finality_provision_b_login'
             AND NOT role_state.rolcanlogin
             AND auth_state.rolpassword IS NULL
       )
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           JOIN pg_catalog.pg_roles AS member
             ON member.oid = membership.member
           JOIN pg_catalog.pg_roles AS grantor
             ON grantor.oid = membership.grantor
           WHERE 'w2cpay_finality_provision_b_login' IN (
               granted.rolname,
               member.rolname,
               grantor.rolname
           )
       )
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_roles AS role_state
           JOIN pg_catalog.pg_authid AS auth_state
             ON auth_state.oid = role_state.oid
           WHERE role_state.rolname =
                 'w2cpay_finality_provision_proxy_login'
             AND role_state.rolcanlogin
             AND auth_state.rolpassword LIKE 'SCRAM-SHA-256$%'
             AND pg_catalog.has_database_privilege(
                 role_state.oid,
                 current_database(),
                 'CONNECT'
             )
       )
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           JOIN pg_catalog.pg_roles AS member
             ON member.oid = membership.member
           WHERE granted.rolname =
                 'w2cpay_finality_provision_b_login'
             AND member.rolname =
                 'w2cpay_finality_provision_proxy_login'
       )
    THEN
        RAISE EXCEPTION
            'authoritative A/B to A/C cutover left unsafe identity state';
    END IF;
END
$assert_authoritative_cutover$;
SQL

if PGPASSWORD="$password_b" \
  psql -X -Atq -U w2cpay_finality_provision_b_login \
    -c "SELECT 1" >/dev/null 2>&1; then
  echo "Revoked B password still authenticates after A/C cutover" >&2
  exit 1
fi

proxy_identity="$(
  PGPASSWORD="$password_proxy" \
    psql -X -Atq -U w2cpay_finality_provision_proxy_login \
      -c "SELECT session_user"
)"
if [ "$proxy_identity" != "w2cpay_finality_provision_proxy_login" ]; then
  echo "Proxy identity was destructively changed by A/C cutover" >&2
  exit 1
fi

if PGPASSWORD="$password_proxy" \
  psql -X -Atq -U w2cpay_finality_provision_proxy_login \
    -c "SET ROLE w2cpay_finality_provision_b_login" \
    >/dev/null 2>&1; then
  echo "Proxy can still SET ROLE to revoked B after A/C cutover" >&2
  exit 1
fi

c_identity="$(
  PGPASSWORD="$password_c" \
    psql -X -Atq -U w2cpay_finality_provision_c_login \
      -c "SELECT session_user"
)"
if [ "$c_identity" != "w2cpay_finality_provision_c_login" ]; then
  echo "Replacement C finality attestor cannot authenticate" >&2
  exit 1
fi

# A stale A/B manifest contains a terminally revoked identity and must fail
# before quiescing the live A/C set.  It cannot resurrect B.
if run_provision \
  "$fixture_dir/manifest-ab" \
  "$fixture_dir/revive-b.out"; then
  echo "Authoritative manifest resurrected terminally revoked B" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/revive-b.out" \
  "$password_a_new" \
  "$password_b"

safe_cutover_roles="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN ('w2cpay_finality_provision_a_login','w2cpay_finality_provision_c_login') AND rolcanlogin"
)"
revoked_b_posture="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM pg_catalog.pg_roles AS role_state JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid = role_state.oid JOIN chain.chain_finality_attestor_principals AS principal ON principal.login_role_name::text = role_state.rolname WHERE role_state.rolname = 'w2cpay_finality_provision_b_login' AND NOT role_state.rolcanlogin AND auth_state.rolpassword IS NULL AND principal.status = 'REVOKED'"
)"
if [ "$safe_cutover_roles" != "2" ] ||
   [ "$revoked_b_posture" != "1" ]; then
  echo "Rejected A/B manifest changed the authoritative A/C posture" >&2
  exit 1
fi

# Duplicate provider-group identity must fail before either requested role is
# created, and no secret may appear in the diagnostic output.
password_d='FinalityProvision_D_0123456789abcdef'
password_e='FinalityProvision_E_0123456789abcdef'
printf '%s\n' "$password_d" >"$fixture_dir/password-d"
printf '%s\n' "$password_e" >"$fixture_dir/password-e"
printf '%s\n' \
  "w2cpay_finality_duplicate_d_login|PROVISION_A|1|file:$fixture_dir/password-d" \
  "w2cpay_finality_duplicate_e_login|PROVISION_A|1|file:$fixture_dir/password-e" \
  >"$fixture_dir/invalid-duplicate.manifest"

if run_provision \
  "$fixture_dir/invalid-duplicate.manifest" \
  "$fixture_dir/invalid-duplicate.out"; then
  echo "Duplicate provider-group provisioning unexpectedly succeeded" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/invalid-duplicate.out" \
  "$password_d" \
  "$password_e"

unexpected_roles="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN ('w2cpay_finality_duplicate_d_login','w2cpay_finality_duplicate_e_login')"
)"
if [ "$unexpected_roles" != "0" ]; then
  echo "Failed duplicate-group provisioning created a LOGIN role" >&2
  exit 1
fi

# A stale group generation must not quiesce the currently valid identities.
printf '%s\n' \
  "w2cpay_finality_provision_a_login|PROVISION_A|2|file:$fixture_dir/password-a" \
  "w2cpay_finality_provision_c_login|PROVISION_C|1|file:$fixture_dir/password-c" \
  >"$fixture_dir/invalid-stale.manifest"

if run_provision \
  "$fixture_dir/invalid-stale.manifest" \
  "$fixture_dir/invalid-stale.out"; then
  echo "Stale provider-group generation unexpectedly succeeded" >&2
  exit 1
fi
assert_no_secret_output \
  "$fixture_dir/invalid-stale.out" \
  "$password_a_new" \
  "$password_c"

active_roles="$(
  owner_psql -Atq -c \
    "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN ('w2cpay_finality_provision_a_login','w2cpay_finality_provision_c_login') AND rolcanlogin"
)"
if [ "$active_roles" != "2" ]; then
  echo "Rejected stale configuration changed valid LOGIN availability" >&2
  exit 1
fi

# Re-run the applicable read-only V27/V28 gate after rotations, quiescence
# failures, and A/B-to-A/C cutover. This catches any cross-capability ACL or
# role mutation introduced by the provisioner.
require_dual_discovery_audit \
  "$fixture_dir/v27-discovery-after-final-provision.out"
require_matcher_audit \
  "$fixture_dir/v28-matcher-after-final-provision.out"

echo "026_finality_attestor_provisioning_security.sh: PASS"
