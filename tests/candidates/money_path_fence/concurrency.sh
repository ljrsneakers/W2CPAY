#!/bin/sh
set -eu

db="${POSTGRES_DB:?}"
asset_a='11111111-1111-4111-8111-111111111111'
asset_b='22222222-2222-4222-8222-222222222222'
psql_base="psql -X -A -t -v ON_ERROR_STOP=1 -U postgres -d $db"

asset_key_a="$($psql_base -c "SELECT infra.money_path_fence_key_v1('TRON','mainnet','$asset_a')")"
asset_key_b="$($psql_base -c "SELECT infra.money_path_fence_key_v1('TRON','mainnet','$asset_b')")"
global_key="$($psql_base -c "SELECT infra.money_path_global_gate_key_v1(generation) FROM infra.runtime_disposition_v1 WHERE singleton")"
database_oid="$($psql_base -c "SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()")"

assert_sql() {
  name="$1"
  predicate="$2"
  detail="$3"
  $psql_base -c "INSERT INTO money_path_fence_candidate.assertions(assertion_name,passed,detail) SELECT '$name',($predicate),'$detail'"
}

path_sql() {
  fn="$1"
  tag="$2"
  asset="$3"
  hold_ms="$4"
  case "$fn" in
    reorg_v1|m5_v1)
      printf "%s" "SET statement_timeout='10s'; SET deadlock_timeout='100ms'; BEGIN ISOLATION LEVEL SERIALIZABLE; SELECT * FROM money_path_fence_candidate.$fn('$tag','$asset',$hold_ms); COMMIT"
      ;;
    *)
      printf "%s" "SET statement_timeout='10s'; SET deadlock_timeout='100ms'; SELECT * FROM money_path_fence_candidate.$fn('$tag','$asset',$hold_ms)"
      ;;
  esac
}

# Exact bigint advisory-lock tuple predicate. PostgreSQL stores the signed key
# as unsigned high/low 32-bit halves and objsubid=1.
exact_wait_seen() {
  app_left="$1"
  app_right="$2"
  expected_key="$3"
  left_mode="$4"
  right_mode="$5"
  $psql_base -c "
    WITH lp AS (SELECT pid FROM pg_catalog.pg_stat_activity WHERE application_name='$app_left'),
         rp AS (SELECT pid FROM pg_catalog.pg_stat_activity WHERE application_name='$app_right')
    SELECT CASE WHEN (SELECT count(*) FROM lp)=1 AND (SELECT count(*) FROM rp)=1
      AND EXISTS (
        SELECT 1 FROM lp JOIN pg_catalog.pg_locks l ON l.pid=lp.pid
        WHERE l.locktype='advisory' AND l.database=$database_oid
          AND l.classid::bigint=((($expected_key)::bigint >> 32) & 4294967295)
          AND l.objid::bigint=(($expected_key)::bigint & 4294967295)
          AND l.objsubid=1 AND l.mode='$left_mode' AND l.granted)
      AND EXISTS (
        SELECT 1 FROM rp JOIN lp ON true
        JOIN pg_catalog.pg_stat_activity a ON a.pid=rp.pid
        JOIN pg_catalog.pg_locks l ON l.pid=rp.pid
        WHERE l.locktype='advisory' AND l.database=$database_oid
          AND l.classid::bigint=((($expected_key)::bigint >> 32) & 4294967295)
          AND l.objid::bigint=(($expected_key)::bigint & 4294967295)
          AND l.objsubid=1 AND l.mode='$right_mode' AND NOT l.granted
          AND pg_catalog.pg_blocking_pids(rp.pid)=ARRAY[lp.pid]::integer[])
      THEN 1 ELSE 0 END"
}

run_pair() {
  tag="$1"
  left_fn="$2"
  right_fn="$3"
  left_asset="$4"
  right_asset="$5"
  expected_key="$6"
  left_mode="$7"
  right_mode="$8"
  expect_serial_retry="$9"
  left_app="w2cpay_fence_${tag}_left"
  right_app="w2cpay_fence_${tag}_right"
  left_sql="$(path_sql "$left_fn" "$tag" "$left_asset" 1200)"
  right_sql="$(path_sql "$right_fn" "$tag" "$right_asset" 1200)"

  PGAPPNAME="$left_app" psql -X -A -t -v ON_ERROR_STOP=1 -v VERBOSITY=verbose \
    -U postgres -d "$db" -c "$left_sql" >/tmp/w2cpay-fence-left.log 2>&1 &
  left_client=$!
  sleep 0.12
  PGAPPNAME="$right_app" psql -X -A -t -v ON_ERROR_STOP=1 -v VERBOSITY=verbose \
    -U postgres -d "$db" -c "$right_sql" >/tmp/w2cpay-fence-right.log 2>&1 &
  right_client=$!

  wait_seen=0
  i=0
  while [ "$i" -lt 40 ]; do
    if [ "$(exact_wait_seen "$left_app" "$right_app" "$expected_key" "$left_mode" "$right_mode")" -eq 1 ]; then
      wait_seen=1
      break
    fi
    i=$((i+1))
    sleep 0.04
  done
  if [ "$wait_seen" -ne 1 ]; then
    cat /tmp/w2cpay-fence-left.log /tmp/w2cpay-fence-right.log
    echo "exact advisory tuple/blocker wait was not observed for $tag" >&2
    return 1
  fi

  if ! wait "$left_client"; then cat /tmp/w2cpay-fence-left.log; return 1; fi
  set +e
  wait "$right_client"
  right_status=$?
  set -e
  if [ "$expect_serial_retry" -eq 1 ]; then
    if [ "$right_status" -eq 0 ] || ! grep -q '40001' /tmp/w2cpay-fence-right.log; then
      cat /tmp/w2cpay-fence-right.log
      echo "expected SERIALIZABLE retry signal was absent for $tag" >&2
      return 1
    fi
    retry_sql="$(path_sql "$right_fn" "$tag" "$right_asset" 1200)"
    PGAPPNAME="w2cpay_fence_${tag}_right_retry" psql -X -A -t -v ON_ERROR_STOP=1 \
      -U postgres -d "$db" -c "$retry_sql" >/tmp/w2cpay-fence-right-retry.log 2>&1 || {
        cat /tmp/w2cpay-fence-right-retry.log
        return 1
      }
    assert_sql "${tag}_serializable_retry" "true" \
      'blocked destructive peer retried after deterministic 40001'
  elif [ "$right_status" -ne 0 ]; then
    cat /tmp/w2cpay-fence-right.log
    return 1
  fi

  assert_sql "${tag}_exact_advisory_wait" "true" \
    'expected advisory tuple, lock modes, and exact blocker PID observed'
}

run_pair reverse_pm promoter_v1 matcher_v1 "$asset_a" "$asset_a" \
  "$asset_key_a" ExclusiveLock ExclusiveLock 0
assert_sql reverse_promoter_matcher_serialized \
  "(SELECT extract(epoch FROM max(observed_at)-min(observed_at)) >= 1.05 FROM money_path_fence_candidate.events WHERE run_tag='reverse_pm' AND stage='ACQUIRED')" \
  'ordinary same-asset writers share global gate and serialize on asset fence'

# Destructive REORG takes the exclusive global prefix before ordinary FINALITY
# can reach any asset fence. Both invocations use the required isolation level
# where applicable.
run_pair reverse_fr reorg_v1 finality_v1 "$asset_a" "$asset_a" \
  "$global_key" ExclusiveLock ShareLock 0
assert_sql reverse_finality_reorg_serialized \
  "(SELECT extract(epoch FROM max(observed_at)-min(observed_at)) >= 1.05 FROM money_path_fence_candidate.events WHERE run_tag='reverse_fr' AND stage='ACQUIRED')" \
  'exclusive destructive global gate serialized finality and reorg'

# Both destructive commands are SERIALIZABLE and exclusive-global. The waiter
# must treat its stale serializable snapshot as a 40001 retry, then succeed.
run_pair reverse_rm reorg_v1 m5_v1 "$asset_a" "$asset_a" \
  "$global_key" ExclusiveLock ExclusiveLock 1
assert_sql reverse_reorg_m5_serialized \
  "(SELECT extract(epoch FROM max(observed_at)-min(observed_at)) >= 1.05 FROM money_path_fence_candidate.events WHERE run_tag='reverse_rm' AND stage='ACQUIRED')" \
  'destructive peers used exclusive global gate and serializable retry'

# Ordinary writers on different assets must hold the shared global prefix and
# distinct exclusive asset keys simultaneously.
echo 'STAGE=distinct_assets'
left_app='w2cpay_fence_distinct_left'
right_app='w2cpay_fence_distinct_right'
left_sql="$(path_sql promoter_v1 distinct_assets "$asset_a" 1200)"
right_sql="$(path_sql matcher_v1 distinct_assets "$asset_b" 1200)"
PGAPPNAME="$left_app" psql -X -A -t -v ON_ERROR_STOP=1 -U postgres -d "$db" -c "$left_sql" >/tmp/w2cpay-distinct-left.log 2>&1 &
distinct_left=$!
PGAPPNAME="$right_app" psql -X -A -t -v ON_ERROR_STOP=1 -U postgres -d "$db" -c "$right_sql" >/tmp/w2cpay-distinct-right.log 2>&1 &
distinct_right=$!
distinct_seen=0
i=0
while [ "$i" -lt 40 ]; do
  exact="$($psql_base -c "
    WITH lp AS (SELECT pid FROM pg_catalog.pg_stat_activity WHERE application_name='$left_app'),
         rp AS (SELECT pid FROM pg_catalog.pg_stat_activity WHERE application_name='$right_app')
    SELECT CASE WHEN (SELECT count(*) FROM lp)=1 AND (SELECT count(*) FROM rp)=1
      AND (SELECT count(*) FROM pg_catalog.pg_locks l,lp WHERE l.pid=lp.pid AND l.locktype='advisory' AND l.database=$database_oid AND l.granted AND l.mode='ShareLock' AND l.classid::bigint=((($global_key)::bigint>>32)&4294967295) AND l.objid::bigint=(($global_key)::bigint&4294967295) AND l.objsubid=1)=1
      AND (SELECT count(*) FROM pg_catalog.pg_locks l,rp WHERE l.pid=rp.pid AND l.locktype='advisory' AND l.database=$database_oid AND l.granted AND l.mode='ShareLock' AND l.classid::bigint=((($global_key)::bigint>>32)&4294967295) AND l.objid::bigint=(($global_key)::bigint&4294967295) AND l.objsubid=1)=1
      AND (SELECT count(*) FROM pg_catalog.pg_locks l,lp WHERE l.pid=lp.pid AND l.locktype='advisory' AND l.database=$database_oid AND l.granted AND l.mode='ExclusiveLock' AND l.classid::bigint=((($asset_key_a)::bigint>>32)&4294967295) AND l.objid::bigint=(($asset_key_a)::bigint&4294967295) AND l.objsubid=1)=1
      AND (SELECT count(*) FROM pg_catalog.pg_locks l,rp WHERE l.pid=rp.pid AND l.locktype='advisory' AND l.database=$database_oid AND l.granted AND l.mode='ExclusiveLock' AND l.classid::bigint=((($asset_key_b)::bigint>>32)&4294967295) AND l.objid::bigint=(($asset_key_b)::bigint&4294967295) AND l.objsubid=1)=1
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_locks l WHERE l.pid IN ((SELECT pid FROM lp),(SELECT pid FROM rp)) AND l.locktype='advisory' AND NOT l.granted)
      THEN 1 ELSE 0 END")"
  if [ "$exact" -eq 1 ]; then distinct_seen=1; break; fi
  i=$((i+1))
  sleep 0.04
done
if ! wait "$distinct_left"; then cat /tmp/w2cpay-distinct-left.log; exit 1; fi
if ! wait "$distinct_right"; then cat /tmp/w2cpay-distinct-right.log; exit 1; fi
if [ "$distinct_seen" -ne 1 ]; then echo 'distinct exact simultaneous locks not observed' >&2; exit 1; fi
assert_sql distinct_assets_exact_simultaneous_locks "true" \
  'both sessions simultaneously held shared global and distinct granted asset tuples'
assert_sql distinct_assets_not_globally_serialized \
  "(SELECT extract(epoch FROM max(observed_at)-min(observed_at)) < 0.50 FROM money_path_fence_candidate.events WHERE run_tag='distinct_assets' AND stage='ACQUIRED')" \
  'ordinary different-asset writers retained concurrency'

# Rollback releases both shared global and per-asset xact locks while the
# connection remains alive.
echo 'STAGE=rollback_release'
PGAPPNAME=w2cpay_fence_rollback_holder psql -X -A -t -v ON_ERROR_STOP=1 -U postgres -d "$db" \
  -c "BEGIN; SELECT * FROM money_path_fence_candidate.promoter_v1('rollback_probe','$asset_a',0); ROLLBACK; SELECT pg_sleep(5)" \
  >/tmp/w2cpay-fence-rollback.log 2>&1 &
rollback_client=$!
sleep 0.65
if [ "$($psql_base -c "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE application_name='w2cpay_fence_rollback_holder' AND state='active' AND wait_event='PgSleep'")" -ne 1 ]; then
  cat /tmp/w2cpay-fence-rollback.log
  exit 1
fi
assert_sql rollback_released_full_protocol \
  "pg_catalog.pg_try_advisory_xact_lock(($global_key)::bigint) AND pg_catalog.pg_try_advisory_xact_lock(($asset_key_a)::bigint)" \
  'rollback released global shared gate and per-asset fence'
wait "$rollback_client"

tripwire_value() {
  $psql_base -c "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM money_path_fence_candidate.dml_attempt_tripwire_seq"
}

run_scope_drift() {
  drift_kind="$1"
  tag="scope_${drift_kind}_drift"
  before_tripwire="$(tripwire_value)"
  before_mutations="$($psql_base -c "SELECT sum(mutation_count) FROM money_path_fence_candidate.downstream_rows WHERE chain_asset_id='$asset_a'")"
  app="w2cpay_fence_${tag}"
  PGAPPNAME="$app" psql -X -A -t -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -U postgres -d "$db" \
    -c "SELECT * FROM money_path_fence_candidate.scope_drift_probe_v1('$tag','$asset_a',2000)" \
    >/tmp/w2cpay-scope-drift.log 2>&1 &
  drift_client=$!
  sleep 0.65
  if [ "$($psql_base -c "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE application_name='$app' AND state='active' AND wait_event='PgSleep'")" -ne 1 ]; then
    cat /tmp/w2cpay-scope-drift.log
    return 1
  fi
  case "$drift_kind" in
    version) $psql_base -c "UPDATE money_path_fence_candidate.assets SET scope_version=2 WHERE chain_asset_id='$asset_a'" >/dev/null ;;
    network) $psql_base -c "UPDATE money_path_fence_candidate.assets SET network='TRON_ALT' WHERE chain_asset_id='$asset_a'" >/dev/null ;;
    chain) $psql_base -c "UPDATE money_path_fence_candidate.assets SET chain_id='mainnet-alt' WHERE chain_asset_id='$asset_a'" >/dev/null ;;
    *) return 1 ;;
  esac
  set +e
  wait "$drift_client"
  drift_status=$?
  set -e
  if [ "$drift_status" -eq 0 ] || ! grep -q '40001' /tmp/w2cpay-scope-drift.log ||
     ! grep -q 'money-path scope changed across fence acquisition' /tmp/w2cpay-scope-drift.log; then
    cat /tmp/w2cpay-scope-drift.log
    return 1
  fi
  after_tripwire="$(tripwire_value)"
  assert_sql "${tag}_failed_before_dml_attempt" \
    "($before_tripwire=$after_tripwire AND (SELECT count(*)=0 FROM money_path_fence_candidate.events WHERE run_tag='$tag') AND (SELECT sum(mutation_count)=$before_mutations FROM money_path_fence_candidate.downstream_rows WHERE chain_asset_id='$asset_a'))" \
    "$drift_kind drift raised fixed 40001 before event/downstream statement trigger"
  $psql_base -c "UPDATE money_path_fence_candidate.assets SET network='TRON',chain_id='mainnet',scope_version=1 WHERE chain_asset_id='$asset_a'" >/dev/null
}

echo 'STAGE=scope_drift_tripwire'
run_scope_drift version
run_scope_drift network
run_scope_drift chain

# Reverse-input overlapping batches share the global gate and wait on the exact
# first signed per-asset tuple, not on input order.
scopes_ab='[{"network":"TRON","chain_id":"mainnet","chain_asset_id":"11111111-1111-4111-8111-111111111111"},{"network":"TRON","chain_id":"mainnet","chain_asset_id":"22222222-2222-4222-8222-222222222222"}]'
scopes_ba='[{"network":"TRON","chain_id":"mainnet","chain_asset_id":"22222222-2222-4222-8222-222222222222"},{"network":"TRON","chain_id":"mainnet","chain_asset_id":"11111111-1111-4111-8111-111111111111"}]'
if [ "$asset_key_a" -lt "$asset_key_b" ]; then first_batch_key="$asset_key_a"; else first_batch_key="$asset_key_b"; fi
echo 'STAGE=reverse_batch'
left_app='w2cpay_fence_batch_left'
right_app='w2cpay_fence_batch_right'
PGAPPNAME="$left_app" $psql_base -c "SET statement_timeout='10s'; SELECT * FROM money_path_fence_candidate.batch_probe_v1('batch_reverse','$scopes_ab',1200)" >/tmp/w2cpay-batch-left.log 2>&1 &
batch_left=$!
sleep 0.12
PGAPPNAME="$right_app" $psql_base -c "SET statement_timeout='10s'; SELECT * FROM money_path_fence_candidate.batch_probe_v1('batch_reverse','$scopes_ba',1200)" >/tmp/w2cpay-batch-right.log 2>&1 &
batch_right=$!
batch_wait=0
i=0
while [ "$i" -lt 40 ]; do
  if [ "$(exact_wait_seen "$left_app" "$right_app" "$first_batch_key" ExclusiveLock ExclusiveLock)" -eq 1 ]; then batch_wait=1; break; fi
  i=$((i+1))
  sleep 0.04
done
if ! wait "$batch_left"; then cat /tmp/w2cpay-batch-left.log; exit 1; fi
if ! wait "$batch_right"; then cat /tmp/w2cpay-batch-right.log; exit 1; fi
if [ "$batch_wait" -ne 1 ]; then echo 'reverse batch exact asset wait not observed' >&2; exit 1; fi
assert_sql reverse_batch_actual_key_order \
  "(SELECT count(*)=2 AND count(DISTINCT fence_keys)=1 AND bool_and(fence_keys[1] < fence_keys[2]) AND bool_and(global_gate_mode='SHARED' AND global_gate_key=$global_key) FROM money_path_fence_candidate.batch_events WHERE run_tag='batch_reverse' AND stage='ACQUIRED')" \
  'reverse batches held shared global gate and identical signed asset-key order'

# Backend termination releases runtime row, global, and asset transaction locks.
echo 'STAGE=crash_release'
PGAPPNAME=w2cpay_fence_crash psql -X -A -t -v ON_ERROR_STOP=1 -U postgres -d "$db" -c "
  BEGIN;
  SELECT * FROM money_path_fence_candidate.lock_live_runtime_disposition_v1();
  SELECT infra.acquire_money_path_global_gate_v1(1,'SHARED');
  SELECT infra.acquire_money_path_fence_v1('TRON','mainnet','$asset_a',($global_key)::bigint);
  SELECT pg_sleep(30);
  COMMIT" >/tmp/w2cpay-fence-crash.log 2>&1 &
crash_client=$!
sleep 0.65
if [ "$($psql_base -c "SELECT count(*) FROM pg_catalog.pg_stat_activity a JOIN pg_catalog.pg_locks l ON l.pid=a.pid WHERE a.application_name='w2cpay_fence_crash' AND a.wait_event='PgSleep' AND l.locktype='advisory' AND l.granted")" -ne 2 ]; then
  cat /tmp/w2cpay-fence-crash.log
  exit 1
fi
$psql_base -c "SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE application_name='w2cpay_fence_crash'" >/dev/null
set +e
wait "$crash_client"
crash_status=$?
set -e
if [ "$crash_status" -eq 0 ]; then echo 'crash client unexpectedly completed' >&2; exit 1; fi
assert_sql crash_released_full_protocol \
  "pg_catalog.pg_try_advisory_xact_lock(($global_key)::bigint) AND pg_catalog.pg_try_advisory_xact_lock(($asset_key_a)::bigint) AND EXISTS(SELECT 1 FROM infra.runtime_disposition_v1 WHERE singleton FOR UPDATE)" \
  'backend termination released runtime row, global gate, and asset fence'

# Every candidate client has exited and none of the protocol keys remains held.
assert_sql protocol_sessions_and_locks_quiescent \
  "((SELECT count(*)=0 FROM pg_catalog.pg_stat_activity WHERE application_name LIKE 'w2cpay_fence_%') AND (SELECT count(*)=0 FROM pg_catalog.pg_locks l WHERE l.locktype='advisory' AND l.database=$database_oid AND l.objsubid=1 AND ((l.classid::bigint=((($global_key)::bigint>>32)&4294967295) AND l.objid::bigint=(($global_key)::bigint&4294967295)) OR (l.classid::bigint=((($asset_key_a)::bigint>>32)&4294967295) AND l.objid::bigint=(($asset_key_a)::bigint&4294967295)) OR (l.classid::bigint=((($asset_key_b)::bigint>>32)&4294967295) AND l.objid::bigint=(($asset_key_b)::bigint&4294967295)))))" \
  'all protocol sessions exited and relevant advisory tuples are unheld'

$psql_base <<'SQL'
DO $$
DECLARE
  failed text;
  bad_events bigint;
  bad_batches bigint;
BEGIN
  SELECT string_agg(assertion_name, ',' ORDER BY assertion_name) INTO failed
  FROM money_path_fence_candidate.assertions WHERE NOT passed;
  IF failed IS NOT NULL THEN RAISE EXCEPTION 'concurrency assertions failed: %', failed; END IF;

  SELECT count(*) INTO bad_events
  FROM money_path_fence_candidate.events e
  WHERE e.fence_key <> infra.money_path_fence_key_v1('TRON','mainnet',e.chain_asset_id)
     OR e.rederived_fence_key <> e.fence_key
     OR e.runtime_generation <> 1
     OR e.global_gate_key <> infra.money_path_global_gate_key_v1(e.runtime_generation)
     OR e.global_gate_mode <> CASE WHEN e.actor IN ('REORG','M5') THEN 'EXCLUSIVE' ELSE 'SHARED' END
     OR e.backend_pid <= 0 OR e.backend_start IS NULL
     OR e.database_oid <> (SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
     OR e.session_user_name <> 'postgres' OR e.current_user_name <> 'postgres'
     OR e.transaction_isolation <> CASE WHEN e.actor IN ('REORG','M5') THEN 'serializable' ELSE 'read committed' END
     OR e.transaction_read_only OR NOT e.row_security
     OR e.effective_search_path <> 'pg_catalog, pg_temp'
     OR e.transaction_id <= 0
     OR (e.stage IN ('RE_READ','COMPLETED') AND
         (e.scope_version <> 1 OR e.scope_re_read_at IS NULL));
  IF bad_events <> 0 THEN RAISE EXCEPTION 'invalid global/asset evidence rows: %', bad_events; END IF;

  SELECT count(*) INTO bad_batches
  FROM money_path_fence_candidate.batch_events b
  WHERE b.runtime_generation <> 1
     OR b.global_gate_key <> infra.money_path_global_gate_key_v1(b.runtime_generation)
     OR b.global_gate_mode <> 'SHARED' OR b.backend_pid <= 0 OR b.backend_start IS NULL
     OR b.database_oid <> (SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
     OR b.session_user_name <> 'postgres' OR b.current_user_name <> 'postgres'
     OR b.transaction_isolation <> 'read committed' OR b.transaction_read_only
     OR NOT b.row_security OR b.effective_search_path <> 'pg_catalog, pg_temp'
     OR b.transaction_id <= 0;
  IF bad_batches <> 0 THEN RAISE EXCEPTION 'invalid batch protocol evidence rows: %', bad_batches; END IF;

  IF (SELECT count(*) FROM money_path_fence_candidate.assertions) <> 16 THEN
    RAISE EXCEPTION 'assertion ledger incomplete: %',
      (SELECT count(*) FROM money_path_fence_candidate.assertions);
  END IF;
END $$;

SELECT 'MONEY_PATH_FENCE_CONCURRENCY_OK|1';
SQL
