#!/bin/sh
set -eu

db="${POSTGRES_DB:?POSTGRES_DB required}"
psql_base="psql -X -A -t -v ON_ERROR_STOP=1 -U postgres -d $db"
asset_a='10000000-0000-0000-0000-000000000001'
asset_b='10000000-0000-0000-0000-000000000002'
hash_a='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'

assert_sql() {
  name="$1" expression="$2" detail="$3"
  value=$($psql_base -c "SELECT CASE WHEN ($expression) THEN '1' ELSE '0' END")
  if [ "$value" != 1 ]; then
    echo "ASSERT_FAIL|$name|$detail" >&2
    exit 1
  fi
  echo "ASSERT_OK|$name"
}

create_expired() {
  iid="$1" address="$2" amount="$3"
  $psql_base -c "SELECT late_evidence_tombstone_candidate.test_seed_invoice_v1(
    '$iid','$asset_a','$address',$amount,
    clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour','MANUAL_REVIEW')" >/dev/null
}

create_pending() {
  iid="$1" address="$2" amount="$3"
  $psql_base -c "SELECT late_evidence_tombstone_candidate.test_seed_invoice_v1(
    '$iid','$asset_a','$address',$amount,
    clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour','PENDING')" >/dev/null
}

resolve_invoice() {
  iid="$1" cid="$2" idem="$3"
  $psql_base -c "BEGIN ISOLATION LEVEL SERIALIZABLE;
    SELECT * FROM late_evidence_tombstone_candidate.test_resolve_v1('$cid','$iid','$idem',1,1);
    COMMIT" >/dev/null
}

expect_state_error() {
  name="$1" expected="$2" sql="$3" log="/tmp/w2cpay-tombstone-$name.log"
  set +e
  $psql_base -v VERBOSITY=verbose -c "$sql" >"$log" 2>&1
  status=$?
  set -e
  if [ "$status" -eq 0 ] || ! grep -q "$expected" "$log"; then
    echo "expected SQLSTATE $expected for $name" >&2
    tail -c 4000 "$log" >&2 || true
    exit 1
  fi
  echo "EXPECTED_ERROR_OK|$name|$expected"
}

wait_for_activity() {
  app="$1" event="$2" i=0
  while [ "$i" -lt 120 ]; do
    if [ "$($psql_base -c "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE application_name='$app' AND wait_event='$event'")" -gt 0 ]; then
      return 0
    fi
    i=$((i+1)); sleep 0.05
  done
  echo "activity barrier not reached: $app/$event" >&2
  return 1
}

claim_barrier_dir=''
claim_barrier_fifo=''
claim_barrier_pid=''
claim_barrier_log=''
claim_barrier_fd_open=0
claim_contender_pid=''
claim_contender_app=''

cleanup_claim_barrier() {
  if [ -n "$claim_contender_app" ]; then
    $psql_base -c "SELECT pg_catalog.pg_terminate_backend(pid)
      FROM pg_catalog.pg_stat_activity
      WHERE application_name='$claim_contender_app'
        AND pid<>pg_catalog.pg_backend_pid()" >/dev/null 2>&1 || true
    claim_contender_app=''
  fi
  if [ -n "$claim_contender_pid" ]; then
    cleanup_contender_pid="$claim_contender_pid"
    claim_contender_pid=''
    kill "$cleanup_contender_pid" 2>/dev/null || true
    wait "$cleanup_contender_pid" 2>/dev/null || true
  fi
  if [ "$claim_barrier_fd_open" -eq 1 ]; then
    exec 9>&-
    claim_barrier_fd_open=0
  fi
  if [ -n "$claim_barrier_pid" ]; then
    cleanup_winner_pid="$claim_barrier_pid"
    claim_barrier_pid=''
    kill "$cleanup_winner_pid" 2>/dev/null || true
    wait "$cleanup_winner_pid" 2>/dev/null || true
  fi
  if [ -n "$claim_barrier_fifo" ]; then rm -f "$claim_barrier_fifo"; fi
  if [ -n "$claim_barrier_dir" ]; then rmdir "$claim_barrier_dir" 2>/dev/null || true; fi
  claim_barrier_fifo=''
  claim_barrier_dir=''
}
trap cleanup_claim_barrier 0

start_claim_winner() {
  claim_barrier_app="$1"
  claim_barrier_log="$2"
  claim_barrier_sql="$3"
  if [ -n "$claim_barrier_pid" ] || [ "$claim_barrier_fd_open" -ne 0 ]; then
    echo 'claim winner barrier already active' >&2
    return 1
  fi
  claim_barrier_dir=$(mktemp -d "${TMPDIR:-/tmp}/w2cpay-claim-barrier.XXXXXX")
  claim_barrier_fifo="$claim_barrier_dir/sql"
  mkfifo "$claim_barrier_fifo"
  PGAPPNAME="$claim_barrier_app" $psql_base <"$claim_barrier_fifo" \
    >"$claim_barrier_log" 2>&1 & claim_barrier_pid=$!
  exec 9>"$claim_barrier_fifo"
  claim_barrier_fd_open=1
  printf '%s\n' 'BEGIN;' "$claim_barrier_sql" >&9
}

wait_for_claim_winner() {
  claim_wait_app="$1"
  claim_wait_i=0
  while [ "$claim_wait_i" -lt 400 ]; do
    if ! kill -0 "$claim_barrier_pid" 2>/dev/null; then
      exited_winner_pid="$claim_barrier_pid"
      wait "$exited_winner_pid" 2>/dev/null || true
      claim_barrier_pid=''
      cat "$claim_barrier_log" >&2
      echo "claim winner exited before barrier: $claim_wait_app" >&2
      return 1
    fi
    claim_wait_n=$($psql_base -c "SELECT count(*) FROM pg_catalog.pg_stat_activity
      WHERE application_name='$claim_wait_app'
        AND state='idle in transaction' AND wait_event='ClientRead'
        AND query LIKE '%commit_claim_v1%'")
    if [ "$claim_wait_n" -gt 0 ]; then return 0; fi
    claim_wait_i=$((claim_wait_i+1)); sleep 0.05
  done
  echo "claim winner barrier not reached: $claim_wait_app" >&2
  return 1
}

wait_for_blocker() {
  blocked_app="$1"
  blocker_app="$2"
  blocker_wait_i=0
  while [ "$blocker_wait_i" -lt 400 ]; do
    blocker_wait_n=$($psql_base -c "SELECT count(*)
      FROM pg_catalog.pg_stat_activity blocked
      WHERE blocked.application_name='$blocked_app'
        AND blocked.wait_event='transactionid'
        AND EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity blocker
          WHERE blocker.application_name='$blocker_app'
            AND blocker.pid=ANY(pg_catalog.pg_blocking_pids(blocked.pid)))")
    if [ "$blocker_wait_n" -gt 0 ]; then return 0; fi
    blocker_wait_i=$((blocker_wait_i+1)); sleep 0.05
  done
  echo "blocking edge not reached: $blocked_app <- $blocker_app" >&2
  return 1
}

release_claim_winner() {
  printf '%s\n' 'COMMIT;' '\q' >&9
  exec 9>&-
  claim_barrier_fd_open=0
  released_winner_pid="$claim_barrier_pid"
  set +e
  wait "$released_winner_pid"
  released_winner_status=$?
  claim_barrier_pid=''
  set -e
  if [ "$released_winner_status" -ne 0 ]; then
    cat "$claim_barrier_log" >&2
    echo 'claim winner failed while releasing barrier' >&2
    return 1
  fi
  rm -f "$claim_barrier_fifo"
  rmdir "$claim_barrier_dir"
  claim_barrier_fifo=''
  claim_barrier_dir=''
}

echo 'STAGE=canonical_atomic_input_and_created_at_boundary'
fractional_inv='22000000-0000-0000-0000-000000000001'
fractional_tx='52000000-0000-0000-0000-000000000001'
while IFS='|' read -r bad_name bad_atomic; do
  expect_state_error "invoice_atomic_$bad_name" 22023 "SELECT late_evidence_tombstone_candidate.create_invoice_v1(
   '$fractional_inv','$asset_a','TFRACTIONALINVOICE',$bad_atomic,interval '1 hour','MANUAL_REVIEW')"
  expect_state_error "evidence_atomic_$bad_name" 22023 "SELECT * FROM late_evidence_tombstone_candidate.record_inbound_evidence_v1(
   '$fractional_tx','$asset_a','fractional-evidence',0,'TFRACTIONALEVIDENCE',$bad_atomic,90,'$hash_a',
   clock_timestamp()-interval '90 minutes')"
done <<'BAD_ATOMICS'
nan|'NaN'::numeric
positive_infinity|'Infinity'::numeric
negative_infinity|'-Infinity'::numeric
null|NULL::numeric
zero|0
negative|-1
fraction|1.5
over_78_digits|repeat('9',79)::numeric
BAD_ATOMICS
assert_sql fractional_inputs_leave_no_facts \
 "NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.invoices WHERE id='$fractional_inv')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.chain_transactions WHERE id='$fractional_tx')" \
 'fractional atomic amounts were rejected before durable mutation'

echo 'STAGE=db_clock_invoice_and_cross_row_quarantine'
db_clock_inv='22000000-0000-0000-0000-000000000009'
$psql_base -c "SELECT late_evidence_tombstone_candidate.create_invoice_v1(
 '$db_clock_inv','$asset_a','TDBCLOCKCREATE',1000000,interval '1 hour','PENDING')" >/dev/null
assert_sql db_clock_invoice_root \
 "(SELECT matching_from=created_at
      AND created_at<=clock_timestamp() AND created_at>=clock_timestamp()-interval '1 minute'
      AND matching_until-created_at=interval '1 hour'
      AND address_reuse_after-matching_until=interval '15 minutes'
    FROM late_evidence_tombstone_candidate.invoices WHERE id='$db_clock_inv')" \
 'non-test create entry did not derive matching root and reuse boundary from DB time'

quarantine_seed='22000000-0000-0000-0000-000000000010'
quarantine_late='22000000-0000-0000-0000-000000000011'
create_pending "$quarantine_seed" 'TQUARANTINEBOUNDARY' 1000000
expect_state_error quarantine_equal_rejected 55000 "SELECT late_evidence_tombstone_candidate.test_create_invoice_after_quarantine_v1(
 '22000000-0000-0000-0000-000000000090','$asset_a','TQUARANTINEBOUNDARY',1000000,
 (SELECT address_reuse_after FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_seed'),
 (SELECT address_reuse_after+interval '1 hour' FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_seed'),'PENDING')"
expect_state_error quarantine_earlier_rejected 55000 "SELECT late_evidence_tombstone_candidate.test_create_invoice_after_quarantine_v1(
 '22000000-0000-0000-0000-000000000091','$asset_a','TQUARANTINEBOUNDARY',1000000,
 (SELECT address_reuse_after-interval '1 microsecond' FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_seed'),
 (SELECT address_reuse_after+interval '1 hour' FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_seed'),'PENDING')"
$psql_base -c "SELECT late_evidence_tombstone_candidate.test_create_invoice_after_quarantine_v1(
 '$quarantine_late','$asset_a','TQUARANTINEBOUNDARY',1000000,
 (SELECT address_reuse_after+interval '1 microsecond' FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_seed'),
 (SELECT address_reuse_after+interval '1 hour' FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_seed'),'PENDING')" >/dev/null
assert_sql quarantine_strictly_later_allowed \
 "(SELECT n.created_at>s.address_reuse_after
    FROM late_evidence_tombstone_candidate.invoices n
    JOIN late_evidence_tombstone_candidate.invoices s ON s.id='$quarantine_seed'
    WHERE n.id='$quarantine_late')" \
 'strictly later test-only matching root was not accepted under the address lock'

quarantine_race_seed='22000000-0000-0000-0000-000000000012'
quarantine_race_winner='22000000-0000-0000-0000-000000000013'
quarantine_race_loser='22000000-0000-0000-0000-000000000014'
create_pending "$quarantine_race_seed" 'TQUARANTINERACE' 1000000
PGAPPNAME=w2cpay_tombstone_quarantine_winner $psql_base -c "BEGIN;
 SELECT late_evidence_tombstone_candidate.test_create_invoice_after_quarantine_v1(
  '$quarantine_race_winner','$asset_a','TQUARANTINERACE',1000000,
  (SELECT address_reuse_after+interval '1 microsecond' FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_race_seed'),
  (SELECT address_reuse_after+interval '1 hour' FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_race_seed'),'PENDING');
 SELECT pg_sleep(3);COMMIT" >/tmp/w2cpay-tombstone-quarantine-winner.log 2>&1 & quarantine_winner_pid=$!
wait_for_activity w2cpay_tombstone_quarantine_winner PgSleep
set +e
PGAPPNAME=w2cpay_tombstone_quarantine_loser $psql_base -v VERBOSITY=verbose -c \
 "SELECT late_evidence_tombstone_candidate.test_create_invoice_after_quarantine_v1(
  '$quarantine_race_loser','$asset_a','TQUARANTINERACE',1000000,
  (SELECT address_reuse_after+interval '1 microsecond' FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_race_seed'),
  (SELECT address_reuse_after+interval '1 hour' FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_race_seed'),'PENDING')" \
 >/tmp/w2cpay-tombstone-quarantine-loser.log 2>&1 & quarantine_loser_pid=$!
set -e
wait_for_activity w2cpay_tombstone_quarantine_loser transactionid
wait "$quarantine_winner_pid"
set +e; wait "$quarantine_loser_pid"; quarantine_loser_status=$?; set -e
if [ "$quarantine_loser_status" -eq 0 ] || ! grep -q '55000' /tmp/w2cpay-tombstone-quarantine-loser.log; then
  cat /tmp/w2cpay-tombstone-quarantine-loser.log >&2
  exit 1
fi
assert_sql quarantine_concurrent_single_winner \
 "EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_race_winner')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.invoices WHERE id='$quarantine_race_loser')" \
 'two concurrent invoices crossed the same prior address reuse boundary'

boundary_inv='22000000-0000-0000-0000-000000000002'
boundary_tx='52000000-0000-0000-0000-000000000002'
boundary_cmd='42000000-0000-0000-0000-000000000002'
create_expired "$boundary_inv" 'TCREATEDATBOUNDARY' 1000000
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.record_inbound_evidence_v1(
 '$boundary_tx','$asset_a','created-at-boundary',0,'TCREATEDATBOUNDARY',1,91,'$hash_a',
 (SELECT created_at FROM late_evidence_tombstone_candidate.invoices WHERE id='$boundary_inv'))" >/dev/null
expect_state_error created_at_boundary_blocks_m5 55000 "BEGIN ISOLATION LEVEL SERIALIZABLE;
 SELECT * FROM late_evidence_tombstone_candidate.test_resolve_v1(
 '$boundary_cmd','$boundary_inv','created-at-boundary',1,1);COMMIT"
assert_sql persisted_created_at_is_inclusive \
 "EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.chain_transactions t
    JOIN late_evidence_tombstone_candidate.invoices i ON i.id='$boundary_inv'
    WHERE t.id='$boundary_tx' AND t.block_timestamp=i.created_at)
  AND EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.evidence_dispositions
    WHERE invoice_id='$boundary_inv' AND blockchain_transaction_id='$boundary_tx'
      AND classification='AMBIGUOUS_CUTOVER')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.payment_allocations
    WHERE blockchain_transaction_id='$boundary_tx')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.settlement_tombstones
    WHERE invoice_id='$boundary_inv')" \
 'positive evidence exactly at immutable created_at was retained and forbade closure'

echo 'STAGE=claim_atomic_window_and_cursor_fail_closed'
atomic_claim_inv='22000000-0000-0000-0000-000000000006'
atomic_claim_id='32000000-0000-0000-0000-000000000006'
atomic_claim_tx='52000000-0000-0000-0000-000000000006'
create_pending "$atomic_claim_inv" 'TATOMICCLAIM' 1000000
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.claim_work_v1(
 '$atomic_claim_id','V27_ATOMIC_CLAIM','$atomic_claim_inv')" >/dev/null
atomic_activity_before=$($psql_base -c "SELECT activity_version FROM late_evidence_tombstone_candidate.scope_activity WHERE chain_asset_id='$asset_a'")
while IFS='|' read -r bad_name bad_atomic; do
  expect_state_error "claim_atomic_$bad_name" 22023 "SELECT late_evidence_tombstone_candidate.commit_claim_v1(
   '$atomic_claim_id','$atomic_claim_tx','atomic-claim',0,'TATOMICCLAIM',$bad_atomic,92,'$hash_a',
   (SELECT created_at+interval '30 minutes' FROM late_evidence_tombstone_candidate.invoices
     WHERE id='$atomic_claim_inv'))"
done <<'BAD_CLAIM_ATOMICS'
nan|'NaN'::numeric
positive_infinity|'Infinity'::numeric
negative_infinity|'-Infinity'::numeric
null|NULL::numeric
zero|0
negative|-1
fraction|1.5
over_78_digits|repeat('9',79)::numeric
BAD_CLAIM_ATOMICS
expect_state_error claimed_window_omission 40001 "SELECT late_evidence_tombstone_candidate.commit_claim_v1(
 '$atomic_claim_id','$atomic_claim_tx','atomic-claim-outside',0,'TATOMICCLAIM',1000000,92,'$hash_a',
 (SELECT created_at-interval '1 microsecond' FROM late_evidence_tombstone_candidate.invoices
   WHERE id='$atomic_claim_inv'))"
atomic_activity_after=$($psql_base -c "SELECT activity_version FROM late_evidence_tombstone_candidate.scope_activity WHERE chain_asset_id='$asset_a'")
if [ "$atomic_activity_before" != "$atomic_activity_after" ]; then
  echo 'rejected atomic/window claim changed durable activity' >&2
  exit 1
fi
assert_sql rejected_claim_result_rolls_back \
 "(SELECT status='CLAIMED' AND result_transaction_id IS NULL
    FROM late_evidence_tombstone_candidate.work_claims WHERE id='$atomic_claim_id')
  AND (SELECT cursor_value=0 AND safe_height=0 FROM late_evidence_tombstone_candidate.work_cursors
    WHERE work_kind='V27_ATOMIC_CLAIM' AND chain_asset_id='$asset_a')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.chain_transactions
    WHERE id='$atomic_claim_tx' OR txid IN('atomic-claim','atomic-claim-outside'))" \
 'invalid or window-omitted claim result advanced claim, cursor, transaction, or activity'

missing_cursor_inv='22000000-0000-0000-0000-000000000007'
missing_cursor_claim='32000000-0000-0000-0000-000000000007'
missing_cursor_tx='52000000-0000-0000-0000-000000000007'
create_pending "$missing_cursor_inv" 'TMISSINGCURSOR' 1000000
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.claim_work_v1(
 '$missing_cursor_claim','V27_MISSING_CURSOR','$missing_cursor_inv')" >/dev/null
$psql_base -c "DELETE FROM late_evidence_tombstone_candidate.work_cursors
 WHERE work_kind='V27_MISSING_CURSOR' AND chain_asset_id='$asset_a'" >/dev/null
expect_state_error missing_cursor_cas 40001 "SELECT late_evidence_tombstone_candidate.commit_claim_v1(
 '$missing_cursor_claim','$missing_cursor_tx','missing-cursor',0,'TMISSINGCURSOR',1000000,93,'$hash_a',
 (SELECT created_at+interval '30 minutes' FROM late_evidence_tombstone_candidate.invoices
   WHERE id='$missing_cursor_inv'))"
assert_sql missing_cursor_rolls_back_all_effects \
 "(SELECT status='CLAIMED' AND result_transaction_id IS NULL
    FROM late_evidence_tombstone_candidate.work_claims WHERE id='$missing_cursor_claim')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.chain_transactions
    WHERE id='$missing_cursor_tx' OR txid='missing-cursor')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.payment_allocations
    WHERE invoice_id='$missing_cursor_inv')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.outbox_events
    WHERE invoice_id='$missing_cursor_inv')
  AND (SELECT status='PENDING' AND invoice_version=1
    FROM late_evidence_tombstone_candidate.invoices WHERE id='$missing_cursor_inv')" \
 'missing cursor did not roll back transaction, allocation, invoice, outbox, and claim effects'

echo 'STAGE=claim_stale_and_late_partial'
stale_inv='21000000-0000-0000-0000-000000000001'
stale_claim='31000000-0000-0000-0000-000000000001'
stale_cmd='41000000-0000-0000-0000-000000000001'
stale_tx='51000000-0000-0000-0000-000000000001'
create_expired "$stale_inv" 'TSTALEPARTIAL' 1000000
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.claim_work_v1(
 '$stale_claim','V27_COMMIT','$stale_inv')" >/dev/null
resolve_invoice "$stale_inv" "$stale_cmd" 'stale-claim-close'
expect_state_error stale_commit 40001 "SELECT late_evidence_tombstone_candidate.commit_claim_v1(
 '$stale_claim','$stale_tx','stale-tx',0,'TSTALEPARTIAL',400000,100,'$hash_a',
 clock_timestamp()-interval '90 minutes')"
expect_state_error stale_fail 40001 "SELECT late_evidence_tombstone_candidate.fail_claim_v1('$stale_claim')"
expect_state_error stale_renew 40001 "SELECT late_evidence_tombstone_candidate.renew_claim_v1('$stale_claim')"
expect_state_error m5_first_new_claim 55000 "SELECT * FROM late_evidence_tombstone_candidate.claim_work_v1(
 '31000000-0000-0000-0000-000000000099','V27_COMMIT','$stale_inv')"
assert_sql stale_before_any_dml \
 "NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.chain_transactions WHERE id='$stale_tx')
  AND (SELECT status='CLAIMED' FROM late_evidence_tombstone_candidate.work_claims WHERE id='$stale_claim')
  AND (SELECT cursor_value=0 AND safe_height=0 FROM late_evidence_tombstone_candidate.work_cursors WHERE work_kind='V27_COMMIT' AND chain_asset_id='$asset_a')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.work_claims WHERE id='31000000-0000-0000-0000-000000000099')" \
 'stale commit/fail changed no transaction, claim, cursor, or safe height'
$psql_base -c "SELECT late_evidence_tombstone_candidate.reap_stale_claims_v1('$asset_a')" >/dev/null
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.record_inbound_evidence_v1(
 '$stale_tx','$asset_a','stale-tx',0,'TSTALEPARTIAL',400000,100,'$hash_a',
 clock_timestamp()-interval '90 minutes')" >/dev/null
assert_sql late_partial_manual \
 "(SELECT classification='LATE_TOMBSTONED' FROM late_evidence_tombstone_candidate.evidence_dispositions WHERE blockchain_transaction_id='$stale_tx')
  AND (SELECT status='MANUAL_REVIEW' FROM late_evidence_tombstone_candidate.invoices WHERE id='$stale_inv')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.payment_allocations WHERE blockchain_transaction_id='$stale_tx')" \
 'arbitrary positive partial amount did not route to immutable manual review'

echo 'STAGE=exact_overpaid_split_and_replay'
exact_inv='21000000-0000-0000-0000-000000000002'; exact_cmd='41000000-0000-0000-0000-000000000002'
over_inv='21000000-0000-0000-0000-000000000003'; over_cmd='41000000-0000-0000-0000-000000000003'
split_inv='21000000-0000-0000-0000-000000000004'; split_cmd='41000000-0000-0000-0000-000000000004'
create_expired "$exact_inv" 'TEXACTLATE' 1000000; resolve_invoice "$exact_inv" "$exact_cmd" 'exact-close'
create_expired "$over_inv" 'TOVERLATE' 1000000; resolve_invoice "$over_inv" "$over_cmd" 'over-close'
create_expired "$split_inv" 'TSPLITLATE' 1000000; resolve_invoice "$split_inv" "$split_cmd" 'split-close'
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.record_inbound_evidence_v1(
 '51000000-0000-0000-0000-000000000002','$asset_a','exact-late',0,'TEXACTLATE',1000000,101,'$hash_a',
 (SELECT created_at+interval '30 minutes' FROM late_evidence_tombstone_candidate.invoices WHERE id='$exact_inv'))" >/dev/null
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.record_inbound_evidence_v1(
 '51000000-0000-0000-0000-000000000003','$asset_a','over-late',0,'TOVERLATE',1500000,102,'$hash_a',clock_timestamp()-interval '90 minutes')" >/dev/null
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.record_inbound_evidence_v1(
 '51000000-0000-0000-0000-000000000004','$asset_a','split-late-a',0,'TSPLITLATE',400000,103,'$hash_a',clock_timestamp()-interval '90 minutes')" >/dev/null
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.record_inbound_evidence_v1(
 '51000000-0000-0000-0000-000000000005','$asset_a','split-late-b',0,'TSPLITLATE',600000,104,'$hash_a',clock_timestamp()-interval '89 minutes')" >/dev/null
before_replay=$($psql_base -c "SELECT
 (SELECT count(*) FROM late_evidence_tombstone_candidate.chain_transactions WHERE id='51000000-0000-0000-0000-000000000002')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.evidence_dispositions WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.review_cases WHERE invoice_id='$exact_inv')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.review_findings WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.invoice_history WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.audit_records WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.outbox_events WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')")
if [ "$before_replay" != '1|1|1|1|1|1|1' ]; then echo "unexpected first-write effect multiplicity: $before_replay" >&2; exit 1; fi
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.record_inbound_evidence_v1(
 '51000000-0000-0000-0000-000000000002','$asset_a','exact-late',0,'TEXACTLATE',1000000,101,'$hash_a',
 (SELECT created_at+interval '30 minutes' FROM late_evidence_tombstone_candidate.invoices WHERE id='$exact_inv'))" >/dev/null
after_replay=$($psql_base -c "SELECT
 (SELECT count(*) FROM late_evidence_tombstone_candidate.chain_transactions WHERE id='51000000-0000-0000-0000-000000000002')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.evidence_dispositions WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.review_cases WHERE invoice_id='$exact_inv')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.review_findings WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.invoice_history WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.audit_records WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')||'|'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.outbox_events WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')")
if [ "$before_replay" != "$after_replay" ]; then echo 'late replay duplicated effects' >&2; exit 1; fi
expect_state_error immutable_replay_timestamp_mismatch 23514 "SELECT * FROM late_evidence_tombstone_candidate.record_inbound_evidence_v1(
 '51000000-0000-0000-0000-000000000002','$asset_a','exact-late',0,'TEXACTLATE',1000000,101,'$hash_a',
 (SELECT created_at+interval '30 minutes 1 microsecond' FROM late_evidence_tombstone_candidate.invoices WHERE id='$exact_inv'))"
assert_sql immutable_replay_mismatch_leaves_no_effects \
 "(SELECT count(*) FROM late_evidence_tombstone_candidate.chain_transactions WHERE id='51000000-0000-0000-0000-000000000002')=1
  AND (SELECT count(*) FROM late_evidence_tombstone_candidate.evidence_dispositions WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')=1
  AND (SELECT count(*) FROM late_evidence_tombstone_candidate.review_cases WHERE invoice_id='$exact_inv')=1
  AND (SELECT count(*) FROM late_evidence_tombstone_candidate.review_findings WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')=1
  AND (SELECT count(*) FROM late_evidence_tombstone_candidate.invoice_history WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')=1
  AND (SELECT count(*) FROM late_evidence_tombstone_candidate.audit_records WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')=1
  AND (SELECT count(*) FROM late_evidence_tombstone_candidate.outbox_events WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000002')=1" \
 'an immutable timestamp mismatch changed disposition, finding or outbox counts'
assert_sql all_late_amount_shapes \
 "(SELECT count(*)=5 AND bool_and(classification='LATE_TOMBSTONED') FROM late_evidence_tombstone_candidate.evidence_dispositions WHERE blockchain_transaction_id IN(
  '$stale_tx','51000000-0000-0000-0000-000000000002','51000000-0000-0000-0000-000000000003','51000000-0000-0000-0000-000000000004','51000000-0000-0000-0000-000000000005'))
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.payment_allocations WHERE blockchain_transaction_id IN(
  '$stale_tx','51000000-0000-0000-0000-000000000002','51000000-0000-0000-0000-000000000003','51000000-0000-0000-0000-000000000004','51000000-0000-0000-0000-000000000005'))
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.outbox_events WHERE blockchain_transaction_id IS NOT NULL AND event_type IN('payment.partial','payment.overpaid','payment.paid'))" \
 'exact, partial, split and overpaid late facts must not allocate or publish money states'

echo 'STAGE=overlapping_candidates'
amb_a='21000000-0000-0000-0000-000000000005'; amb_b='21000000-0000-0000-0000-000000000006'
create_expired "$amb_a" 'TAMBIGUOUS' 1000000; create_expired "$amb_b" 'TAMBIGUOUS' 2000000
resolve_invoice "$amb_a" '41000000-0000-0000-0000-000000000005' 'amb-a-close'
resolve_invoice "$amb_b" '41000000-0000-0000-0000-000000000006' 'amb-b-close'
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.record_inbound_evidence_v1(
 '51000000-0000-0000-0000-000000000006','$asset_a','ambiguous-late',0,'TAMBIGUOUS',700000,105,'$hash_a',clock_timestamp()-interval '90 minutes')" >/dev/null
assert_sql complete_ambiguous_set \
 "(SELECT count(*)=2 AND bool_and(classification='AMBIGUOUS_CUTOVER')
    AND min(candidate_set_count)=2 AND max(candidate_set_count)=2
    AND count(DISTINCT candidate_set_digest)=1
    FROM late_evidence_tombstone_candidate.evidence_dispositions
    WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000006')
  AND (SELECT count(*)=2 FROM late_evidence_tombstone_candidate.review_findings
       WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000006')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.payment_allocations
       WHERE blockchain_transaction_id='51000000-0000-0000-0000-000000000006')" \
 'overlapping address/window candidates were not all bound and reviewed'

echo 'STAGE=idempotent_resolution_unknown_commit_readback'
replay_activity_before=$($psql_base -c "SELECT activity_version FROM late_evidence_tombstone_candidate.scope_activity WHERE chain_asset_id='$asset_a'")
$psql_base -c "BEGIN ISOLATION LEVEL SERIALIZABLE;SELECT * FROM late_evidence_tombstone_candidate.test_resolve_v1(
 '$exact_cmd','$exact_inv','exact-close',1,1);COMMIT" >/dev/null
replay_activity_after=$($psql_base -c "SELECT activity_version FROM late_evidence_tombstone_candidate.scope_activity WHERE chain_asset_id='$asset_a'")
if [ "$replay_activity_before" != "$replay_activity_after" ]; then
  echo 'same-authority resolution replay changed scope activity' >&2
  exit 1
fi
assert_sql resolution_replay_one_effect_set \
 "(SELECT count(*)=1 AND bool_and(original_target_status='MANUAL_REVIEW')
    FROM late_evidence_tombstone_candidate.resolution_commands WHERE id='$exact_cmd')
  AND (SELECT count(*)=1 AND bool_and(pre_status='MANUAL_REVIEW' AND target_status='EXPIRED')
    FROM late_evidence_tombstone_candidate.settlement_tombstones WHERE resolution_command_id='$exact_cmd')
  AND (SELECT count(*)=1 FROM late_evidence_tombstone_candidate.outbox_events WHERE resolution_command_id='$exact_cmd' AND event_type='payment.expired')
  AND (SELECT status='MANUAL_REVIEW' FROM late_evidence_tombstone_candidate.invoices WHERE id='$exact_inv')" \
 'same command retry did not return immutable result plus current state'
assert_sql source_case_resolution_is_complete \
 "EXISTS(SELECT 1
    FROM late_evidence_tombstone_candidate.manual_review_source_case_resolutions r
    JOIN late_evidence_tombstone_candidate.manual_review_source_cases s ON s.id=r.source_case_id
    JOIN late_evidence_tombstone_candidate.resolution_commands c ON c.id=r.resolution_command_id
    JOIN late_evidence_tombstone_candidate.settlement_tombstones t
      ON t.source_case_resolution_id=r.id AND t.resolution_command_id=c.id
    JOIN late_evidence_tombstone_candidate.invoice_history h ON h.id=r.history_id
    JOIN late_evidence_tombstone_candidate.audit_records a ON a.id=r.audit_id
    JOIN late_evidence_tombstone_candidate.outbox_events o ON o.id=r.outbox_id
    WHERE s.invoice_id='$exact_inv' AND c.id='$exact_cmd'
      AND r.source_case_version=s.case_version AND r.source_case_reason=s.reason
      AND r.actor_id=c.actor_id AND r.actor_id=t.actor_id
      AND r.resolution_reason='NO_VALID_PAYMENT' AND r.target_status='EXPIRED'
      AND r.effect_digest=a.evidence_digest AND r.effect_digest=o.payload_digest
      AND t.source_review_case_id=s.id AND t.source_case_version=s.case_version
      AND t.source_case_reason=s.reason AND t.history_id=h.id
      AND t.audit_id=a.id AND t.outbox_id=o.id)
  AND (SELECT count(*)=1
       FROM late_evidence_tombstone_candidate.manual_review_source_case_resolutions r
       JOIN late_evidence_tombstone_candidate.manual_review_source_cases s ON s.id=r.source_case_id
       WHERE s.invoice_id='$exact_inv')" \
 'source case was not append-only resolved with its command, actor, reason, version, and effects'

echo 'STAGE=expired_lease_same_lineage_readback'
lease_inv='22000000-0000-0000-0000-000000000008'
lease_cmd='42000000-0000-0000-0000-000000000008'
$psql_base -c "UPDATE late_evidence_tombstone_candidate.money_epoch
 SET external_primary_lease_digest=public.digest(convert_to('short-lived-lease','UTF8'),'sha256'),
     external_primary_lease_valid_from=clock_timestamp()-interval '1 minute',
     external_primary_lease_valid_until=clock_timestamp()+interval '5 seconds'" >/dev/null
create_expired "$lease_inv" 'TLEASEREADBACK' 1000000
resolve_invoice "$lease_inv" "$lease_cmd" 'lease-readback'
$psql_base -c "SELECT pg_sleep(6)" >/dev/null
$psql_base -c "UPDATE late_evidence_tombstone_candidate.money_epoch
 SET external_primary_lease_digest=public.digest(convert_to('renewed-lease','UTF8'),'sha256'),
     external_primary_lease_valid_from=clock_timestamp()-interval '1 minute',
     external_primary_lease_valid_until=clock_timestamp()+interval '1 day',
     updated_at=clock_timestamp()" >/dev/null
lease_readback_before=$($psql_base -c "SELECT
 (SELECT activity_version FROM late_evidence_tombstone_candidate.scope_activity WHERE chain_asset_id='$asset_a')::text||':'||
 money_path_epoch::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.resolution_commands WHERE invoice_id='$lease_inv')::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.settlement_tombstones WHERE invoice_id='$lease_inv')::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.manual_review_source_case_resolutions r
   JOIN late_evidence_tombstone_candidate.manual_review_source_cases s ON s.id=r.source_case_id
   WHERE s.invoice_id='$lease_inv')::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.invoice_history WHERE resolution_command_id='$lease_cmd')::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.audit_records WHERE resolution_command_id='$lease_cmd')::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.outbox_events WHERE resolution_command_id='$lease_cmd')::text
 FROM late_evidence_tombstone_candidate.money_epoch WHERE singleton")
$psql_base -c "BEGIN ISOLATION LEVEL SERIALIZABLE;
 SELECT * FROM late_evidence_tombstone_candidate.test_resolve_v1(
 '$lease_cmd','$lease_inv','lease-readback',1,1);COMMIT" >/tmp/w2cpay-tombstone-lease-readback.log 2>&1
lease_readback_after=$($psql_base -c "SELECT
 (SELECT activity_version FROM late_evidence_tombstone_candidate.scope_activity WHERE chain_asset_id='$asset_a')::text||':'||
 money_path_epoch::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.resolution_commands WHERE invoice_id='$lease_inv')::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.settlement_tombstones WHERE invoice_id='$lease_inv')::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.manual_review_source_case_resolutions r
   JOIN late_evidence_tombstone_candidate.manual_review_source_cases s ON s.id=r.source_case_id
   WHERE s.invoice_id='$lease_inv')::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.invoice_history WHERE resolution_command_id='$lease_cmd')::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.audit_records WHERE resolution_command_id='$lease_cmd')::text||':'||
 (SELECT count(*) FROM late_evidence_tombstone_candidate.outbox_events WHERE resolution_command_id='$lease_cmd')::text
 FROM late_evidence_tombstone_candidate.money_epoch WHERE singleton")
if [ "$lease_readback_before" != "$lease_readback_after" ]; then
  cat /tmp/w2cpay-tombstone-lease-readback.log >&2
  echo 'renewed lease readback changed activity, epoch, or effects' >&2
  exit 1
fi
assert_sql renewed_lease_readback_preserves_original_status \
 "(SELECT original_target_status='MANUAL_REVIEW'
    FROM late_evidence_tombstone_candidate.resolution_commands WHERE id='$lease_cmd')
  AND (SELECT pre_status='MANUAL_REVIEW' AND target_status='EXPIRED'
    FROM late_evidence_tombstone_candidate.settlement_tombstones WHERE invoice_id='$lease_inv')
  AND (SELECT external_primary_lease_digest<>
      (SELECT external_primary_lease_digest FROM late_evidence_tombstone_candidate.money_epoch WHERE singleton)
      AND external_primary_lease_valid_until<clock_timestamp()
    FROM late_evidence_tombstone_candidate.resolution_commands WHERE id='$lease_cmd')" \
 'same deployment/system authority lease renewal or old lease expiry broke immutable readback'

echo 'STAGE=same_claim_same_transaction_race'
same_claim_inv='22000000-0000-0000-0000-000000000003'
same_claim_id='32000000-0000-0000-0000-000000000003'
same_claim_tx='52000000-0000-0000-0000-000000000003'
create_pending "$same_claim_inv" 'TSAMECLAIMTX' 1000000
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.claim_work_v1(
 '$same_claim_id','V27_SAME_CLAIM','$same_claim_inv')" >/dev/null
same_claim_activity_before=$($psql_base -c "SELECT activity_version FROM late_evidence_tombstone_candidate.scope_activity WHERE chain_asset_id='$asset_a'")
start_claim_winner w2cpay_tombstone_same_claim_winner \
 /tmp/w2cpay-tombstone-same-claim-winner.log \
 "SELECT late_evidence_tombstone_candidate.commit_claim_v1(
  '$same_claim_id','$same_claim_tx','same-claim-winner',0,'TSAMECLAIMTX',1000000,110,'$hash_a',
  (SELECT created_at+interval '30 minutes' FROM late_evidence_tombstone_candidate.invoices
    WHERE id='$same_claim_inv'));"
wait_for_claim_winner w2cpay_tombstone_same_claim_winner
set +e
claim_contender_app=w2cpay_tombstone_same_claim_replay
PGAPPNAME=w2cpay_tombstone_same_claim_replay $psql_base -v VERBOSITY=verbose -c "SELECT late_evidence_tombstone_candidate.commit_claim_v1(
 '$same_claim_id','$same_claim_tx','same-claim-winner',0,'TSAMECLAIMTX',1000000,110,'$hash_a',
 (SELECT created_at+interval '30 minutes' FROM late_evidence_tombstone_candidate.invoices
   WHERE id='$same_claim_inv'))" >/tmp/w2cpay-tombstone-same-claim-replay.log 2>&1 & claim_contender_pid=$!
same_replay_pid="$claim_contender_pid"
set -e
wait_for_blocker w2cpay_tombstone_same_claim_replay w2cpay_tombstone_same_claim_winner
release_claim_winner
set +e
wait "$same_replay_pid"
same_replay_status=$?
claim_contender_pid=''
claim_contender_app=''
set -e
if [ "$same_replay_status" -eq 0 ] \
   || ! grep -q '40001' /tmp/w2cpay-tombstone-same-claim-replay.log \
   || ! grep -Fq 'claim completed after activity fence' /tmp/w2cpay-tombstone-same-claim-replay.log; then
  cat /tmp/w2cpay-tombstone-same-claim-replay.log >&2
  exit 1
fi
same_claim_activity_after_commit=$($psql_base -c "SELECT activity_version FROM late_evidence_tombstone_candidate.scope_activity WHERE chain_asset_id='$asset_a'")
if [ "$same_claim_activity_after_commit" -ne $((same_claim_activity_before+1)) ]; then
  echo 'winning claim commit did not advance activity exactly once' >&2
  exit 1
fi
same_claim_activity_before_replay="$same_claim_activity_after_commit"
$psql_base -c "SELECT late_evidence_tombstone_candidate.commit_claim_v1(
 '$same_claim_id','$same_claim_tx','same-claim-winner',0,'TSAMECLAIMTX',1000000,110,'$hash_a',
 (SELECT created_at+interval '30 minutes' FROM late_evidence_tombstone_candidate.invoices
   WHERE id='$same_claim_inv'))" >/dev/null
same_claim_activity_after=$($psql_base -c "SELECT activity_version FROM late_evidence_tombstone_candidate.scope_activity WHERE chain_asset_id='$asset_a'")
if [ "$same_claim_activity_before_replay" != "$same_claim_activity_after" ]; then
  echo 'post-COMMIT same-transaction claim replay changed activity' >&2
  exit 1
fi
expect_state_error same_claim_payload_mismatch 23505 "SELECT late_evidence_tombstone_candidate.commit_claim_v1(
 '$same_claim_id','$same_claim_tx','same-claim-winner',0,'TSAMECLAIMTX',999999,110,'$hash_a',
 (SELECT created_at+interval '30 minutes' FROM late_evidence_tombstone_candidate.invoices
   WHERE id='$same_claim_inv'))"
assert_sql same_claim_same_transaction_single_effect \
 "(SELECT status='COMMITTED' AND result_transaction_id='$same_claim_tx'
    FROM late_evidence_tombstone_candidate.work_claims WHERE id='$same_claim_id')
  AND (SELECT cursor_value=1 AND safe_height=0
    FROM late_evidence_tombstone_candidate.work_cursors
    WHERE work_kind='V27_SAME_CLAIM' AND chain_asset_id='$asset_a')
  AND (SELECT count(*)=1 FROM late_evidence_tombstone_candidate.chain_transactions
    WHERE id='$same_claim_tx' AND txid='same-claim-winner')
  AND (SELECT count(*)=1 FROM late_evidence_tombstone_candidate.evidence_dispositions
    WHERE blockchain_transaction_id='$same_claim_tx')
  AND (SELECT count(*)=1 FROM late_evidence_tombstone_candidate.payment_allocations
    WHERE blockchain_transaction_id='$same_claim_tx')
  AND (SELECT count(*)=1 FROM late_evidence_tombstone_candidate.outbox_events
    WHERE blockchain_transaction_id='$same_claim_tx' AND event_type='payment.paid')
  AND (SELECT count(*)=1 FROM late_evidence_tombstone_candidate.paid_outbox
    WHERE invoice_id='$same_claim_inv' AND settlement_generation=1)" \
 'two same-transaction claim committers produced more than one transition, cursor, or effect set'

echo 'STAGE=same_claim_different_transaction_race'
diff_claim_inv='22000000-0000-0000-0000-000000000004'
diff_claim_id='32000000-0000-0000-0000-000000000004'
diff_winner_tx='52000000-0000-0000-0000-000000000004'
diff_loser_tx='52000000-0000-0000-0000-000000000005'
create_pending "$diff_claim_inv" 'TDIFFCLAIMTX' 1000000
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.claim_work_v1(
 '$diff_claim_id','V27_DIFF_CLAIM','$diff_claim_inv')" >/dev/null
diff_claim_activity_before=$($psql_base -c "SELECT activity_version FROM late_evidence_tombstone_candidate.scope_activity WHERE chain_asset_id='$asset_a'")
start_claim_winner w2cpay_tombstone_diff_claim_winner \
 /tmp/w2cpay-tombstone-diff-claim-winner.log \
 "SELECT late_evidence_tombstone_candidate.commit_claim_v1(
  '$diff_claim_id','$diff_winner_tx','diff-claim-winner',0,'TDIFFCLAIMTX',1000000,111,'$hash_a',
  (SELECT created_at+interval '30 minutes' FROM late_evidence_tombstone_candidate.invoices
    WHERE id='$diff_claim_inv'));"
wait_for_claim_winner w2cpay_tombstone_diff_claim_winner
set +e
claim_contender_app=w2cpay_tombstone_diff_claim_loser
PGAPPNAME=w2cpay_tombstone_diff_claim_loser $psql_base -v VERBOSITY=verbose -c \
 "SELECT late_evidence_tombstone_candidate.commit_claim_v1(
  '$diff_claim_id','$diff_loser_tx','diff-claim-loser',0,'TDIFFCLAIMTX',1000000,112,'$hash_a',
  (SELECT created_at+interval '30 minutes' FROM late_evidence_tombstone_candidate.invoices
    WHERE id='$diff_claim_inv'))" >/tmp/w2cpay-tombstone-diff-claim-loser.log 2>&1 & claim_contender_pid=$!
diff_loser_pid="$claim_contender_pid"
set -e
wait_for_blocker w2cpay_tombstone_diff_claim_loser w2cpay_tombstone_diff_claim_winner
release_claim_winner
set +e
wait "$diff_loser_pid"
diff_loser_status=$?
claim_contender_pid=''
claim_contender_app=''
set -e
if [ "$diff_loser_status" -eq 0 ] \
   || ! grep -q '40001' /tmp/w2cpay-tombstone-diff-claim-loser.log \
   || ! grep -Fq 'claim completed after activity fence' /tmp/w2cpay-tombstone-diff-claim-loser.log; then
  cat /tmp/w2cpay-tombstone-diff-claim-loser.log >&2
  exit 1
fi
diff_claim_activity_after=$($psql_base -c "SELECT activity_version FROM late_evidence_tombstone_candidate.scope_activity WHERE chain_asset_id='$asset_a'")
if [ "$diff_claim_activity_after" -ne $((diff_claim_activity_before+1)) ]; then
  echo 'different-transaction claim race changed activity by more than the winner' >&2
  exit 1
fi
expect_state_error different_transaction_readback_conflict 23505 "SELECT late_evidence_tombstone_candidate.commit_claim_v1(
 '$diff_claim_id','$diff_loser_tx','diff-claim-loser',0,'TDIFFCLAIMTX',1000000,112,'$hash_a',
 (SELECT created_at+interval '30 minutes' FROM late_evidence_tombstone_candidate.invoices
   WHERE id='$diff_claim_inv'))"
assert_sql same_claim_different_transaction_one_winner \
 "(SELECT status='COMMITTED' AND result_transaction_id='$diff_winner_tx'
    FROM late_evidence_tombstone_candidate.work_claims WHERE id='$diff_claim_id')
  AND (SELECT cursor_value=1 AND safe_height=0
    FROM late_evidence_tombstone_candidate.work_cursors
    WHERE work_kind='V27_DIFF_CLAIM' AND chain_asset_id='$asset_a')
  AND (SELECT count(*)=1 FROM late_evidence_tombstone_candidate.chain_transactions
    WHERE id='$diff_winner_tx')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.chain_transactions
    WHERE id='$diff_loser_tx' OR txid='diff-claim-loser')
  AND (SELECT count(*)=1 FROM late_evidence_tombstone_candidate.payment_allocations
    WHERE blockchain_transaction_id='$diff_winner_tx')
  AND (SELECT count(*)=1 FROM late_evidence_tombstone_candidate.outbox_events
    WHERE blockchain_transaction_id='$diff_winner_tx' AND event_type='payment.paid')" \
 'different transaction IDs shared one claim or advanced its cursor more than once'

echo 'STAGE=concurrent_stale_claim_reapers'
reaper_inv='22000000-0000-0000-0000-000000000005'
reaper_claim='32000000-0000-0000-0000-000000000005'
reaper_cmd='42000000-0000-0000-0000-000000000005'
create_expired "$reaper_inv" 'TREAPERRACE' 1000000
$psql_base -c "SELECT * FROM late_evidence_tombstone_candidate.claim_work_v1(
 '$reaper_claim','V27_REAPER_RACE','$reaper_inv')" >/dev/null
resolve_invoice "$reaper_inv" "$reaper_cmd" 'reaper-race-close'
reaper_progress_before=$($psql_base -c "SELECT cursor_value::text||':'||safe_height::text
 FROM late_evidence_tombstone_candidate.work_cursors
 WHERE work_kind='V27_REAPER_RACE' AND chain_asset_id='$asset_a'")
PGAPPNAME=w2cpay_tombstone_reaper_first $psql_base -c "BEGIN;
 SELECT 'REAPER='||late_evidence_tombstone_candidate.reap_stale_claims_v1('$asset_a');
 SELECT pg_sleep(3);COMMIT" >/tmp/w2cpay-tombstone-reaper-first.log 2>&1 & reaper_first_pid=$!
wait_for_activity w2cpay_tombstone_reaper_first PgSleep
PGAPPNAME=w2cpay_tombstone_reaper_second $psql_base -c \
 "SELECT 'REAPER='||late_evidence_tombstone_candidate.reap_stale_claims_v1('$asset_a')" \
 >/tmp/w2cpay-tombstone-reaper-second.log 2>&1 & reaper_second_pid=$!
wait_for_activity w2cpay_tombstone_reaper_second transactionid
wait "$reaper_first_pid"; wait "$reaper_second_pid"
reaper_results=$(grep -h '^REAPER=' /tmp/w2cpay-tombstone-reaper-first.log \
 /tmp/w2cpay-tombstone-reaper-second.log | sort | tr '\n' '|')
if [ "$reaper_results" != 'REAPER=0|REAPER=1|' ]; then
  cat /tmp/w2cpay-tombstone-reaper-first.log >&2
  cat /tmp/w2cpay-tombstone-reaper-second.log >&2
  exit 1
fi
reaper_progress_after=$($psql_base -c "SELECT cursor_value::text||':'||safe_height::text
 FROM late_evidence_tombstone_candidate.work_cursors
 WHERE work_kind='V27_REAPER_RACE' AND chain_asset_id='$asset_a'")
if [ "$reaper_progress_before" != "$reaper_progress_after" ]; then
  echo 'concurrent reaper advanced cursor or safe height' >&2
  exit 1
fi
assert_sql concurrent_reaper_exactly_one_transition \
 "(SELECT status='STALE' AND result_transaction_id IS NULL
    FROM late_evidence_tombstone_candidate.work_claims WHERE id='$reaper_claim')
  AND (SELECT cursor_value=0 AND safe_height=0
    FROM late_evidence_tombstone_candidate.work_cursors
    WHERE work_kind='V27_REAPER_RACE' AND chain_asset_id='$asset_a')" \
 'two reapers did not produce exactly one CLAIMED-to-STALE transition with zero progress'

echo 'STAGE=paid_outbox_escape_fence'
safe_inv='21000000-0000-0000-0000-000000000007'; safe_out='61000000-0000-0000-0000-000000000001'
create_expired "$safe_inv" 'TSAFEPENDINGOUT' 1000000
$psql_base -c "INSERT INTO late_evidence_tombstone_candidate.paid_outbox(id,invoice_id,settlement_generation,status)
 VALUES('$safe_out','$safe_inv',1,'PENDING')" >/dev/null
resolve_invoice "$safe_inv" '41000000-0000-0000-0000-000000000007' 'safe-pending-outbox'
assert_sql pending_outbox_atomically_dead \
 "(SELECT status='DEAD' FROM late_evidence_tombstone_candidate.paid_outbox WHERE id='$safe_out')
  AND (SELECT status='EXPIRED' AND generation_closed FROM late_evidence_tombstone_candidate.invoices WHERE id='$safe_inv')
  AND (SELECT pre_status='MANUAL_REVIEW' AND target_status='EXPIRED'
       AND safe_through_set_id='70000000-0000-0000-0000-000000000001'
       FROM late_evidence_tombstone_candidate.settlement_tombstones WHERE invoice_id='$safe_inv')
  AND EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.invoice_history
       WHERE invoice_id='$safe_inv' AND from_status='MANUAL_REVIEW' AND to_status='EXPIRED')" \
 'never-attempted pending paid outbox was not atomically suppressed'
assert_sql canonical_snapshots_detect_scoped_set_swap \
 "(SELECT octet_length(scope_set_digest)=32
      AND octet_length(transaction_evidence_digest)=32
      AND octet_length(finality_snapshot_digest)=32
      AND octet_length(allocation_snapshot_digest)=32
      AND octet_length(reconciliation_snapshot_digest)=32
      AND octet_length(payment_effect_snapshot_digest)=32
    FROM late_evidence_tombstone_candidate.settlement_tombstones WHERE invoice_id='$safe_inv')
  AND (SELECT s.scope_set_digest<>e.scope_set_digest
          AND s.transaction_evidence_digest<>e.transaction_evidence_digest
          AND s.finality_snapshot_digest<>e.finality_snapshot_digest
          AND s.allocation_snapshot_digest<>e.allocation_snapshot_digest
          AND s.reconciliation_snapshot_digest<>e.reconciliation_snapshot_digest
          AND s.payment_effect_snapshot_digest<>e.payment_effect_snapshot_digest
          AND s.transaction_evidence_digest=late_evidence_tombstone_candidate.digest_jsonb_v1(
            jsonb_build_array('TRANSACTION_SNAPSHOT_V1',encode(s.scope_set_digest,'hex'),'[]'::jsonb))
          AND e.transaction_evidence_digest=late_evidence_tombstone_candidate.digest_jsonb_v1(
            jsonb_build_array('TRANSACTION_SNAPSHOT_V1',encode(e.scope_set_digest,'hex'),'[]'::jsonb))
          AND s.allocation_snapshot_digest=late_evidence_tombstone_candidate.digest_jsonb_v1(
            jsonb_build_array('ALLOCATION_DISPOSITION_SNAPSHOT_V1',encode(s.scope_set_digest,'hex'),'[]'::jsonb))
          AND e.allocation_snapshot_digest=late_evidence_tombstone_candidate.digest_jsonb_v1(
            jsonb_build_array('ALLOCATION_DISPOSITION_SNAPSHOT_V1',encode(e.scope_set_digest,'hex'),'[]'::jsonb))
          AND s.payment_effect_snapshot_digest<>late_evidence_tombstone_candidate.digest_jsonb_v1(
            jsonb_build_array('PAYMENT_EFFECT_SNAPSHOT_V1',encode(s.scope_set_digest,'hex'),'[]'::jsonb))
          AND e.payment_effect_snapshot_digest=late_evidence_tombstone_candidate.digest_jsonb_v1(
            jsonb_build_array('PAYMENT_EFFECT_SNAPSHOT_V1',encode(e.scope_set_digest,'hex'),'[]'::jsonb))
       FROM late_evidence_tombstone_candidate.settlement_tombstones s
       CROSS JOIN late_evidence_tombstone_candidate.settlement_tombstones e
       WHERE s.invoice_id='$safe_inv' AND e.invoice_id='$exact_inv')" \
 'equal empty transaction/allocation counts hid a paid-outbox set swap from canonical scoped digests'
$psql_base -c "DO \$\$DECLARE ts timestamptz:=to_timestamp(1785251940.123456);
 utc_digest bytea;localized_digest bytea;
 BEGIN
  PERFORM set_config('TimeZone','UTC',true);PERFORM set_config('DateStyle','ISO, MDY',true);
  utc_digest:=late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
    'TZ_STYLE_V1',late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(ts),E'line one\\nline two'));
  PERFORM set_config('TimeZone','Asia/Shanghai',true);PERFORM set_config('DateStyle','German, DMY',true);
  localized_digest:=late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
    'TZ_STYLE_V1',late_evidence_tombstone_candidate.timestamp_epoch_micros_v1(ts),E'line one\\nline two'));
  IF utc_digest<>localized_digest THEN RAISE EXCEPTION 'TimeZone/DateStyle changed canonical digest';END IF;
  IF late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
       'SAME_SCOPE_EQUAL_COUNT',jsonb_build_array(E'a\\nb','c'))) =
     late_evidence_tombstone_candidate.digest_jsonb_v1(jsonb_build_array(
       'SAME_SCOPE_EQUAL_COUNT',jsonb_build_array('a',E'b\\nc'))) THEN
    RAISE EXCEPTION 'equal-count newline row swap collided';
  END IF;
 END\$\$" >/dev/null
echo 'ASSERT_OK|canonical_timezone_datestyle_and_newline'

escaped_inv='21000000-0000-0000-0000-000000000008'; escaped_out='61000000-0000-0000-0000-000000000002'
create_expired "$escaped_inv" 'TESCAPEDOUT' 1000000
$psql_base -c "INSERT INTO late_evidence_tombstone_candidate.paid_outbox(id,invoice_id,settlement_generation,status)
 VALUES('$escaped_out','$escaped_inv',1,'PENDING');SELECT late_evidence_tombstone_candidate.materialize_paid_outbox_v1('$escaped_out')" >/dev/null
expect_state_error escaped_paid_effect 55000 "BEGIN ISOLATION LEVEL SERIALIZABLE;
 SELECT * FROM late_evidence_tombstone_candidate.test_resolve_v1(
 '41000000-0000-0000-0000-000000000008','$escaped_inv','escaped-effect',1,1);COMMIT"
assert_sql escaped_effect_blocks_closure \
 "NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.settlement_tombstones WHERE invoice_id='$escaped_inv')
  AND EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.webhook_events WHERE paid_outbox_id='$escaped_out')" \
 'materialized paid webhook did not fail closure closed'

echo 'STAGE=m5_first_materializer_race'
race_inv='21000000-0000-0000-0000-000000000009'; race_out='61000000-0000-0000-0000-000000000003'
create_expired "$race_inv" 'TM5FIRSTOUT' 1000000
$psql_base -c "INSERT INTO late_evidence_tombstone_candidate.paid_outbox(id,invoice_id,settlement_generation,status)
 VALUES('$race_out','$race_inv',1,'PENDING')" >/dev/null
PGAPPNAME=w2cpay_tombstone_m5_first $psql_base -c "BEGIN ISOLATION LEVEL SERIALIZABLE;
 SELECT * FROM late_evidence_tombstone_candidate.test_resolve_v1(
 '41000000-0000-0000-0000-000000000009','$race_inv','m5-first-race',1,1);
 SELECT pg_sleep(3);COMMIT" >/tmp/w2cpay-tombstone-m5-first.log 2>&1 & m5_first_pid=$!
wait_for_activity w2cpay_tombstone_m5_first PgSleep
set +e
PGAPPNAME=w2cpay_tombstone_materializer $psql_base -v VERBOSITY=verbose -c \
 "SELECT late_evidence_tombstone_candidate.materialize_paid_outbox_v1('$race_out')" \
 >/tmp/w2cpay-tombstone-materializer.log 2>&1 & materializer_pid=$!
set -e
wait "$m5_first_pid"
set +e; wait "$materializer_pid"; materializer_status=$?; set -e
if [ "$materializer_status" -eq 0 ] || ! grep -q '55000' /tmp/w2cpay-tombstone-materializer.log; then
  cat /tmp/w2cpay-tombstone-materializer.log >&2; exit 1; fi
assert_sql m5_first_prevents_materialize \
 "(SELECT status='DEAD' FROM late_evidence_tombstone_candidate.paid_outbox WHERE id='$race_out')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.webhook_events WHERE paid_outbox_id='$race_out')" \
 'post-tombstone materializer crossed the exclusive gate'

echo 'STAGE=serializable_activity_version_retry'
phantom_inv='21000000-0000-0000-0000-000000000010'
create_expired "$phantom_inv" 'TPHANTOM' 1000000
PGAPPNAME=w2cpay_tombstone_old_writer $psql_base -c "BEGIN;
 SELECT * FROM late_evidence_tombstone_candidate.begin_ordinary_v1(ARRAY['$asset_a'::uuid]);
 SELECT pg_sleep(4);
 INSERT INTO late_evidence_tombstone_candidate.chain_transactions
 (id,chain_asset_id,txid,event_index,to_address,amount_atomic,block_number,block_hash,block_timestamp,origin_epoch)
 SELECT '51000000-0000-0000-0000-000000000010','$asset_a','phantom-old-writer',0,'TPHANTOM',1,106,'$hash_a',
        clock_timestamp()-interval '90 minutes',money_path_epoch
 FROM late_evidence_tombstone_candidate.money_epoch WHERE singleton;
 COMMIT" >/tmp/w2cpay-tombstone-old-writer.log 2>&1 & old_writer_pid=$!
wait_for_activity w2cpay_tombstone_old_writer PgSleep
set +e
PGAPPNAME=w2cpay_tombstone_snapshot_m5 $psql_base -v VERBOSITY=verbose -c \
 "BEGIN ISOLATION LEVEL SERIALIZABLE;SELECT * FROM late_evidence_tombstone_candidate.test_resolve_v1(
 '41000000-0000-0000-0000-000000000010','$phantom_inv','phantom-race',1,1);COMMIT" \
 >/tmp/w2cpay-tombstone-snapshot-m5.log 2>&1 & snapshot_m5_pid=$!
set -e
wait "$old_writer_pid"
set +e; wait "$snapshot_m5_pid"; snapshot_status=$?; set -e
if [ "$snapshot_status" -eq 0 ] || ! grep -q '40001' /tmp/w2cpay-tombstone-snapshot-m5.log; then
  cat /tmp/w2cpay-tombstone-snapshot-m5.log >&2; exit 1; fi
expect_state_error phantom_visible_on_retry 55000 "BEGIN ISOLATION LEVEL SERIALIZABLE;
 SELECT * FROM late_evidence_tombstone_candidate.test_resolve_v1(
 '41000000-0000-0000-0000-000000000010','$phantom_inv','phantom-race',1,1);COMMIT"
assert_sql snapshot_retry_no_false_absence \
 "NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.settlement_tombstones WHERE invoice_id='$phantom_inv')
  AND EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.chain_transactions WHERE txid='phantom-old-writer')" \
 'M5 did not abort/retry around an old shared writer pure insert'

echo 'STAGE=rollback_backend_termination'
rollback_inv='21000000-0000-0000-0000-000000000011'; epoch_before=$($psql_base -c "SELECT money_path_epoch FROM late_evidence_tombstone_candidate.money_epoch")
create_expired "$rollback_inv" 'TROLLBACK' 1000000
PGAPPNAME=w2cpay_tombstone_crash $psql_base -c "BEGIN ISOLATION LEVEL SERIALIZABLE;
 SELECT * FROM late_evidence_tombstone_candidate.test_resolve_v1(
 '41000000-0000-0000-0000-000000000011','$rollback_inv','crash-rollback',1,1);
 SELECT pg_sleep(30);COMMIT" >/tmp/w2cpay-tombstone-crash.log 2>&1 & crash_pid=$!
wait_for_activity w2cpay_tombstone_crash PgSleep
$psql_base -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='w2cpay_tombstone_crash'" >/dev/null
set +e; wait "$crash_pid"; crash_status=$?; set -e
if [ "$crash_status" -eq 0 ]; then echo 'terminated M5 unexpectedly committed' >&2; exit 1; fi
assert_sql terminated_transaction_atomic \
 "NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.resolution_commands WHERE id='41000000-0000-0000-0000-000000000011')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.settlement_tombstones WHERE invoice_id='$rollback_inv')
  AND (SELECT money_path_epoch=$epoch_before FROM late_evidence_tombstone_candidate.money_epoch)
  AND (SELECT NOT generation_closed AND status='MANUAL_REVIEW' FROM late_evidence_tombstone_candidate.invoices WHERE id='$rollback_inv')" \
 'backend termination left a partial command, tombstone, epoch, or invoice closure'

echo 'STAGE=reverse_asset_order'
PGAPPNAME=w2cpay_tombstone_assets_left $psql_base -c "BEGIN;
 SELECT * FROM late_evidence_tombstone_candidate.begin_ordinary_v1(
  ARRAY['$asset_a'::uuid,'$asset_b'::uuid]);SELECT pg_sleep(2);COMMIT" >/tmp/w2cpay-tombstone-assets-left.log 2>&1 & left_pid=$!
wait_for_activity w2cpay_tombstone_assets_left PgSleep
PGAPPNAME=w2cpay_tombstone_assets_right $psql_base -c "BEGIN;
 SELECT * FROM late_evidence_tombstone_candidate.begin_ordinary_v1(
  ARRAY['$asset_b'::uuid,'$asset_a'::uuid]);COMMIT" >/tmp/w2cpay-tombstone-assets-right.log 2>&1 & right_pid=$!
wait "$left_pid"; wait "$right_pid"

echo 'STAGE=immutability_and_acl'
assert_sql immutable_truncate_leaf_precondition \
 "EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.evidence_dispositions)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
    WHERE contype='f'
      AND confrelid='late_evidence_tombstone_candidate.evidence_dispositions'::regclass)" \
 'the TRUNCATE guard fixture was empty or protected by an inbound foreign key'
immutable_disposition_count_before=$($psql_base -c "SELECT count(*) FROM late_evidence_tombstone_candidate.evidence_dispositions")
DO_SQL="DO \$\$BEGIN
 BEGIN UPDATE late_evidence_tombstone_candidate.invoices SET payment_address='TDRIFT' WHERE id='$exact_inv';RAISE EXCEPTION 'scope drift accepted';EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL;END;
 BEGIN UPDATE late_evidence_tombstone_candidate.settlement_tombstones SET target_status='EXPIRED' WHERE invoice_id='$exact_inv';RAISE EXCEPTION 'update accepted';EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL;END;
 BEGIN UPDATE late_evidence_tombstone_candidate.manual_review_source_case_resolutions SET source_case_reason='DRIFT' WHERE resolution_command_id='$exact_cmd';RAISE EXCEPTION 'source resolution update accepted';EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL;END;
 BEGIN DELETE FROM late_evidence_tombstone_candidate.evidence_dispositions WHERE invoice_id='$exact_inv';RAISE EXCEPTION 'delete accepted';EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL;END;
 BEGIN TRUNCATE late_evidence_tombstone_candidate.settlement_tombstones;RAISE EXCEPTION 'referenced truncate accepted';EXCEPTION WHEN feature_not_supported THEN NULL;END;
 BEGIN DELETE FROM late_evidence_tombstone_candidate.invoices WHERE id='$exact_inv';RAISE EXCEPTION 'cascade accepted';EXCEPTION WHEN foreign_key_violation THEN NULL;END;
END\$\$"
$psql_base -c "$DO_SQL" >/dev/null
expect_state_error immutable_leaf_truncate 55000 \
 "TRUNCATE late_evidence_tombstone_candidate.evidence_dispositions"
if ! grep -Fq 'immutable settlement evidence cannot be mutated or truncated' \
  /tmp/w2cpay-tombstone-immutable_leaf_truncate.log; then
  cat /tmp/w2cpay-tombstone-immutable_leaf_truncate.log >&2
  echo 'immutable leaf TRUNCATE returned the wrong failure reason' >&2
  exit 1
fi
immutable_disposition_count_after=$($psql_base -c "SELECT count(*) FROM late_evidence_tombstone_candidate.evidence_dispositions")
if [ "$immutable_disposition_count_before" != "$immutable_disposition_count_after" ]; then
  echo 'immutable leaf TRUNCATE changed durable row count' >&2
  exit 1
fi

assert_sql final_invariants \
 "NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.payment_allocations a
   JOIN late_evidence_tombstone_candidate.settlement_tombstones t
    ON t.invoice_id=a.invoice_id AND t.closed_generation=a.settlement_generation)
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.invoices
    WHERE generation_closed AND status IN('PENDING','PARTIAL','PAID','OVERPAID'))
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.outbox_events o
    JOIN late_evidence_tombstone_candidate.settlement_tombstones t ON t.invoice_id=o.invoice_id
    WHERE o.blockchain_transaction_id IS NOT NULL AND o.event_type<>'payment.manual_review')
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.invoices
    WHERE address_reuse_after<=matching_until OR matching_from<>created_at)
  AND NOT EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.settlement_tombstones
    WHERE address_reuse_after<=matching_until)
  AND (SELECT bool_and(address_reuse_after-matching_until>=interval '15 minutes')
       FROM late_evidence_tombstone_candidate.invoices)
  AND (SELECT count(*)=0 FROM pg_catalog.pg_stat_activity WHERE application_name LIKE 'w2cpay_tombstone_%')" \
 'closed generation regained a money state/effect or test sessions leaked'

SELECT_MARKER=$($psql_base -c "SELECT 'LATE_EVIDENCE_TOMBSTONE_CONCURRENCY_OK|1'")
echo "$SELECT_MARKER"
