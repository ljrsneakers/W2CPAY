#!/bin/sh
set -eu
set +x

# Destructive concurrency regression for a disposable PostgreSQL 16 database
# already migrated to exact clean-v28. The setup is the reviewed SQL031 fixture
# stopped immediately before its positive Matcher call, so the two sessions
# below race over the same three invoices and finalized transfer facts.

: "${PGHOST:?PGHOST is required}"
: "${PGPORT:?PGPORT is required}"
: "${PGUSER:?PGUSER is required}"
: "${PGDATABASE:?PGDATABASE is required}"
: "${W2CPAY_TEST_POSTGRES_PASSWORD:?W2CPAY_TEST_POSTGRES_PASSWORD is required}"

workspace="${W2CPAY_TEST_WORKSPACE:-/workspace}"
fixture_sql="$workspace/tests/sql/031_finalized_payment_matcher_security.sql"
audit_sql="$workspace/tests/sql/032_matcher_capability_boundary.sql"
fixture_dir="$(mktemp -d)"
setup_sql="$fixture_dir/matcher-concurrency-setup.sql"
result_a="$fixture_dir/matcher-a.result"
result_b="$fixture_dir/matcher-b.result"
matcher_a_pid=''
matcher_b_pid=''
test_role_created=0

owner_psql() {
  PGPASSWORD="$W2CPAY_TEST_POSTGRES_PASSWORD" \
    psql -X --set=ON_ERROR_STOP=1 \
      --host="$PGHOST" \
      --port="$PGPORT" \
      --username="$PGUSER" \
      --dbname="$PGDATABASE" \
      "$@"
}

cleanup() {
  cleanup_status=$?
  set +e

  if [ -n "$matcher_a_pid" ]; then
    wait "$matcher_a_pid" >/dev/null 2>&1
  fi
  if [ -n "$matcher_b_pid" ]; then
    wait "$matcher_b_pid" >/dev/null 2>&1
  fi
  if [ "$test_role_created" -eq 1 ]; then
    owner_psql -q -c \
      "DROP ROLE IF EXISTS w2cpay_matcher_test_login;" \
      >/dev/null 2>&1
  fi

  rm -f "$fixture_dir"/*
  rmdir "$fixture_dir"
  exit "$cleanup_status"
}
trap cleanup 0

if [ ! -r "$fixture_sql" ] || [ ! -r "$audit_sql" ]; then
  echo "SQL031 and SQL032 must be readable below W2CPAY_TEST_WORKSPACE" >&2
  exit 1
fi

server_version="$(owner_psql -qAt -c "SHOW server_version_num")"
if [ "$server_version" -lt 160000 ] || [ "$server_version" -ge 170000 ]; then
  echo "Matcher concurrency regression requires PostgreSQL 16" >&2
  exit 1
fi

migration_state="$(
  owner_psql -qAt -c \
    "SELECT version::text || ':' || dirty::text
       FROM public.schema_migrations"
)"
if [ "$migration_state" != "28:false" ]; then
  echo "Matcher concurrency regression requires exact clean-v28" >&2
  exit 1
fi

if owner_psql -qAt -c \
  "SELECT 1
     FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_matcher_test_login'" |
  grep -qx 1; then
  echo "Matcher concurrency test role already exists" >&2
  exit 1
fi

awk '
  /^-- V28_CONCURRENCY_CUTPOINT$/ {
    print "COMMIT;"
    found = 1
    exit
  }
  { print }
  END {
    if (!found) {
      exit 42
    }
  }
' "$fixture_sql" >"$setup_sql"

test_role_created=1
owner_psql --file="$setup_sql"

run_matcher() {
  owner_psql -qAt -c \
    "SET SESSION AUTHORIZATION w2cpay_matcher_test_login;
     SELECT scanned::text || ':' || matched::text || ':' || skipped::text
       FROM payments.process_finalized_tron_exact_matches_v1(100);"
}

run_matcher >"$result_a" &
matcher_a_pid=$!
run_matcher >"$result_b" &
matcher_b_pid=$!

set +e
wait "$matcher_a_pid"
matcher_a_status=$?
matcher_a_pid=''
wait "$matcher_b_pid"
matcher_b_status=$?
matcher_b_pid=''
set -e

if [ "$matcher_a_status" -ne 0 ] || [ "$matcher_b_status" -ne 0 ]; then
  echo "A concurrent Matcher session failed" >&2
  exit 1
fi

result_a_value="$(tail -n 1 "$result_a")"
result_b_value="$(tail -n 1 "$result_b")"
printf '%s\n%s\n' "$result_a_value" "$result_b_value" |
  grep -Eq '^[0-9]+:[0-9]+:[0-9]+$' || {
  echo "Matcher returned a malformed batch result" >&2
  exit 1
}

old_ifs=$IFS
IFS=:
set -- $result_a_value
a_scanned=$1
a_matched=$2
a_skipped=$3
set -- $result_b_value
b_scanned=$1
b_matched=$2
b_skipped=$3
IFS=$old_ifs

if [ $((a_scanned + b_scanned)) -ne 3 ] ||
   [ $((a_matched + b_matched)) -ne 3 ] ||
   [ $((a_skipped + b_skipped)) -ne 0 ]; then
  echo \
    "Concurrent Matcher totals diverged: A=$result_a_value B=$result_b_value" \
    >&2
  exit 1
fi

invariants_hold="$(
  owner_psql -qAt -c "
    SELECT
      (
        SELECT count(*)
          FROM payments.invoices
         WHERE id IN (
           '28000000-0000-7000-8000-000000000601',
           '28000000-0000-7000-8000-000000000602',
           '28000000-0000-7000-8000-000000000603'
         )
           AND status = 'PAID'
           AND funding_outcome = 'EXACT'
           AND invoice_version = 4
      ) = 3
      AND (
        SELECT count(*)
          FROM payments.payment_allocations
         WHERE invoice_id IN (
           '28000000-0000-7000-8000-000000000601',
           '28000000-0000-7000-8000-000000000602',
           '28000000-0000-7000-8000-000000000603'
         )
           AND match_contract_version = 1
           AND status = 'CONFIRMED'
      ) = 3
      AND (
        SELECT count(DISTINCT invoice_id)
          FROM payments.payment_allocations
         WHERE match_contract_version = 1
      ) = 3
      AND (
        SELECT count(DISTINCT blockchain_transaction_id)
          FROM payments.payment_allocations
         WHERE match_contract_version = 1
      ) = 3
      AND (
        SELECT count(*)
          FROM payments.invoice_status_history
         WHERE invoice_id IN (
           '28000000-0000-7000-8000-000000000601',
           '28000000-0000-7000-8000-000000000602',
           '28000000-0000-7000-8000-000000000603'
         )
           AND reason_code IN (
             'V28_FINALIZED_EXACT_DETECTED',
             'V28_FINALIZED_EXACT_CONFIRMING',
             'V28_FINALIZED_EXACT_PAID'
           )
      ) = 9
      AND (
        SELECT count(DISTINCT (invoice_id, to_status))
          FROM payments.invoice_status_history
         WHERE invoice_id IN (
           '28000000-0000-7000-8000-000000000601',
           '28000000-0000-7000-8000-000000000602',
           '28000000-0000-7000-8000-000000000603'
         )
           AND reason_code IN (
             'V28_FINALIZED_EXACT_DETECTED',
             'V28_FINALIZED_EXACT_CONFIRMING',
             'V28_FINALIZED_EXACT_PAID'
           )
      ) = 9
      AND (
        SELECT count(*)
          FROM infra.outbox_events
         WHERE aggregate_id IN (
           '28000000-0000-7000-8000-000000000601',
           '28000000-0000-7000-8000-000000000602',
           '28000000-0000-7000-8000-000000000603'
         )
           AND event_type IN (
             'payment.detected',
             'payment.confirming',
             'payment.paid'
           )
      ) = 9
      AND (
        SELECT count(DISTINCT (aggregate_id, event_type))
          FROM infra.outbox_events
         WHERE aggregate_id IN (
           '28000000-0000-7000-8000-000000000601',
           '28000000-0000-7000-8000-000000000602',
           '28000000-0000-7000-8000-000000000603'
         )
           AND event_type IN (
             'payment.detected',
             'payment.confirming',
             'payment.paid'
           )
      ) = 9;"
)"
if [ "$invariants_hold" != "t" ]; then
  echo "Concurrent Matcher persistence graph diverged" >&2
  exit 1
fi

replay_result="$(run_matcher | tail -n 1)"
if [ "$replay_result" != "0:0:0" ]; then
  echo "Concurrent Matcher replay was not idempotent: $replay_result" >&2
  exit 1
fi

owner_psql -q -c \
  "REVOKE w2cpay_matcher FROM w2cpay_matcher_test_login;
   DROP ROLE w2cpay_matcher_test_login;"
test_role_created=0

owner_psql --file="$audit_sql"

echo \
  "v28 concurrent Matcher passed: A=$result_a_value B=$result_b_value total=3"
