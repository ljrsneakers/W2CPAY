#!/usr/bin/env bash
set -euo pipefail
: "${PGHOST:?}" "${PGPORT:?}" "${PGUSER:?}" "${PGDATABASE:?}" "${W2CPAY_TEST_POSTGRES_PASSWORD:?}"
q(){ PGPASSWORD="$W2CPAY_TEST_POSTGRES_PASSWORD" psql -X -Atq -v ON_ERROR_STOP=1 -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" "$@"; }
fp(){ q -c "SELECT concat_ws('|',infra.restore_table_fingerprint_v1('payments.payment_allocations'),infra.restore_table_fingerprint_v1('payments.invoices'),infra.restore_table_fingerprint_v1('payments.invoice_status_history'),infra.restore_table_fingerprint_v1('infra.outbox_events'),infra.restore_table_fingerprint_v1('fulfillment.holds'))"; }
before="$(fp)"; id=67000000-0000-7000-8000-000000000001
q -c "SELECT * FROM payments.classify_cumulative_candidate_internal_v1('$id')" >/dev/null & a=$!
q -c "SELECT * FROM payments.classify_cumulative_candidate_internal_v1('$id')" >/dev/null & b=$!
wait "$a";wait "$b"
after="$(fp)"; [[ "$before" == "$after" ]] || { echo 'classifier changed money facts' >&2;exit 1; }
echo 'SQL067 cumulative classifier concurrency: PASS'
