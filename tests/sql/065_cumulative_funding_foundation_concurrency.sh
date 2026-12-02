#!/usr/bin/env bash
set -euo pipefail

: "${PGHOST:?}" "${PGPORT:?}" "${PGUSER:?}" "${PGDATABASE:?}"
: "${W2CPAY_TEST_POSTGRES_PASSWORD:?}"

psql_owner() {
  PGPASSWORD="$W2CPAY_TEST_POSTGRES_PASSWORD" psql -X -Atq \
    -v ON_ERROR_STOP=1 -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" \
    -d "$PGDATABASE" "$@"
}

before="$(psql_owner -c "SELECT concat_ws('|',infra.restore_table_fingerprint_v1('payments.payment_allocations'),infra.restore_table_fingerprint_v1('payments.invoices'),infra.restore_table_fingerprint_v1('payments.invoice_status_history'),infra.restore_table_fingerprint_v1('infra.outbox_events'),infra.restore_table_fingerprint_v1('fulfillment.holds'))")"

tmpdir="$(mktemp -d)"
trap 'rm -rf -- "$tmpdir"' EXIT

invoke() {
  local output="$1"
  set +e
  psql_owner -c 'SELECT * FROM payments.process_finalized_tron_cumulative_matches_v2(100)' \
    >"$output" 2>&1
  local rc=$?
  set -e
  [[ $rc -ne 0 ]] || return 1
  grep -Fq 'M52 cumulative matcher capability is not activated' "$output"
}

invoke "$tmpdir/a" & a=$!
invoke "$tmpdir/b" & b=$!
wait "$a"
wait "$b"

after="$(psql_owner -c "SELECT concat_ws('|',infra.restore_table_fingerprint_v1('payments.payment_allocations'),infra.restore_table_fingerprint_v1('payments.invoices'),infra.restore_table_fingerprint_v1('payments.invoice_status_history'),infra.restore_table_fingerprint_v1('infra.outbox_events'),infra.restore_table_fingerprint_v1('fulfillment.holds'))")"
[[ "$after" == "$before" ]] || {
  echo 'disabled concurrent M52 calls changed money or fulfillment facts' >&2
  exit 1
}

echo 'SQL065 cumulative funding disabled-concurrency boundary: PASS'
