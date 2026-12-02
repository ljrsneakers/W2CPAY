#!/bin/sh
set -eu

: "${POSTGRES_DB:?POSTGRES_DB is required}"

schema='finality_activation_fence_candidate'
app_prefix='w2cpay_finality_fence_'
tmp_root="$(mktemp -d /tmp/w2cpay-finality-fence.XXXXXX)"
session_pids=''
session_fds=''

cleanup_sessions() {
  set +e
  for fd in $session_fds; do
    eval "exec ${fd}>&-"
  done
  for pid in $session_pids; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in $session_pids; do
    wait "$pid" 2>/dev/null || true
  done
  case "$tmp_root" in
    /tmp/w2cpay-finality-fence.*) rm -rf -- "$tmp_root" ;;
    *) echo "refusing to remove unexpected temporary path: $tmp_root" >&2 ;;
  esac
}
trap cleanup_sessions EXIT HUP INT TERM

forget_session_pid() {
  completed_pid=$1
  remaining_pids=''
  for tracked_pid in $session_pids; do
    if [ "$tracked_pid" != "$completed_pid" ]; then
      remaining_pids="$remaining_pids $tracked_pid"
    fi
  done
  session_pids=$remaining_pids
}

forget_session_fd() {
  closed_fd=$1
  remaining_fds=''
  for tracked_fd in $session_fds; do
    if [ "$tracked_fd" != "$closed_fd" ]; then
      remaining_fds="$remaining_fds $tracked_fd"
    fi
  done
  session_fds=$remaining_fds
}

psql_query() {
  psql -X -A -t -q -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" "$@"
}

assert_sql() {
  assertion_name=$1
  predicate=$2
  failure=$3
  got="$(psql_query -c "SELECT CASE WHEN ($predicate) THEN 't' ELSE 'f' END")"
  if [ "$got" != 't' ]; then
    echo "ASSERT_FAIL|$assertion_name|$failure" >&2
    exit 1
  fi
  echo "ASSERT_OK|$assertion_name"
}

assert_query_equals() {
  assertion_name=$1
  expected=$2
  sql=$3
  failure=$4
  got="$(psql_query -c "$sql")"
  if [ "$got" != "$expected" ]; then
    echo "ASSERT_FAIL|$assertion_name|$failure|expected=$expected|actual=$got" >&2
    exit 1
  fi
  echo "ASSERT_OK|$assertion_name"
}

wait_until_sql_true() {
  assertion_name=$1
  predicate=$2
  attempts=0
  while [ "$attempts" -lt 2000 ]; do
    got="$(psql_query -c "SELECT CASE WHEN ($predicate) THEN 't' ELSE 'f' END")"
    if [ "$got" = 't' ]; then
      echo "CLOCK_EDGE_OK|$assertion_name"
      return 0
    fi
    attempts=$((attempts + 1))
  done
  echo "ASSERT_FAIL|$assertion_name|database clock did not reach the validity margin" >&2
  exit 1
}

expect_state_error() {
  assertion_name=$1
  expected_state=$2
  sql=$3
  log="$tmp_root/$assertion_name.error.log"
  set +e
  psql -X -A -t -q -v ON_ERROR_STOP=1 -v VERBOSITY=verbose \
    -U postgres -d "$POSTGRES_DB" -c "$sql" >"$log" 2>&1
  status=$?
  set -e
  if [ "$status" -eq 0 ] || ! grep -Fq "$expected_state" "$log"; then
    cat "$log" >&2
    echo "ASSERT_FAIL|$assertion_name|expected SQLSTATE $expected_state" >&2
    exit 1
  fi
  echo "ASSERT_OK|$assertion_name"
}

wait_for_client_barrier() {
  app=$1
  os_pid=$2
  log=$3
  attempts=0
  while [ "$attempts" -lt 600 ]; do
    row="$(psql_query -c "
      SELECT pid::text||'|'||state||'|'||coalesce(wait_event_type,'')||'|'||coalesce(wait_event,'')
      FROM pg_catalog.pg_stat_activity
      WHERE datname=current_database() AND application_name='$app'
      ORDER BY pid")"
    case "$row" in
      *'|idle in transaction|Client|ClientRead')
        printf '%s\n' "${row%%|*}"
        return 0
        ;;
    esac
    if ! kill -0 "$os_pid" 2>/dev/null; then
      cat "$log" >&2
      echo "barrier session $app exited before ClientRead" >&2
      exit 1
    fi
    attempts=$((attempts + 1))
  done
  cat "$log" >&2
  echo "timed out waiting for ClientRead barrier: $app" >&2
  exit 1
}

start_barrier_session() {
  key=$1
  fd=$2
  app=$3
  sql=$4
  dir="$tmp_root/$key"
  fifo="$dir/input.fifo"
  log="$dir/session.log"
  mkdir -p "$dir"
  mkfifo "$fifo"
  PGAPPNAME="$app" psql -X -A -t -q -v ON_ERROR_STOP=1 -v VERBOSITY=verbose \
    -U postgres -d "$POSTGRES_DB" <"$fifo" >"$log" 2>&1 &
  os_pid=$!
  session_pids="$session_pids $os_pid"
  session_fds="$session_fds $fd"
  eval "exec ${fd}>\"$fifo\""
  eval "printf '%s\\n' \"\$sql\" >&${fd}"
  backend_pid="$(wait_for_client_barrier "$app" "$os_pid" "$log")"
  eval "${key}_fd=$fd"
  eval "${key}_app=\$app"
  eval "${key}_os_pid=$os_pid"
  eval "${key}_backend_pid=$backend_pid"
  eval "${key}_log=\$log"
}

commit_barrier_session() {
  key=$1
  eval "fd=\$${key}_fd"
  eval "os_pid=\$${key}_os_pid"
  eval "log=\$${key}_log"
  eval "printf '%s\\n' 'COMMIT;' '\\q' >&${fd}"
  eval "exec ${fd}>&-"
  forget_session_fd "$fd"
  set +e
  wait "$os_pid"
  status=$?
  set -e
  forget_session_pid "$os_pid"
  if [ "$status" -ne 0 ]; then
    cat "$log" >&2
    echo "barrier session $key failed while committing" >&2
    exit 1
  fi
}

start_background_command() {
  key=$1
  app=$2
  sql=$3
  log="$tmp_root/$key.command.log"
  PGAPPNAME="$app" psql -X -A -t -q -v ON_ERROR_STOP=1 -v VERBOSITY=verbose \
    -U postgres -d "$POSTGRES_DB" -c "$sql" >"$log" 2>&1 &
  os_pid=$!
  session_pids="$session_pids $os_pid"
  eval "${key}_app=\$app"
  eval "${key}_os_pid=$os_pid"
  eval "${key}_log=\$log"
}

wait_background_command() {
  key=$1
  expected=$2
  eval "os_pid=\$${key}_os_pid"
  eval "log=\$${key}_log"
  set +e
  wait "$os_pid"
  status=$?
  set -e
  forget_session_pid "$os_pid"
  case "$expected" in
    success)
      if [ "$status" -ne 0 ]; then cat "$log" >&2; exit 1; fi
      ;;
    55000|23514|42501|W2E01|40001|40P01)
      if [ "$status" -eq 0 ] || ! grep -Fq "$expected" "$log"; then
        cat "$log" >&2
        echo "background command $key did not fail with SQLSTATE $expected" >&2
        exit 1
      fi
      ;;
    retry_or_closed)
      if [ "$status" -eq 0 ]; then :
      elif grep -Eq '40001|40P01|55000' "$log"; then :
      else cat "$log" >&2; exit 1
      fi
      ;;
    *) echo "unknown expected command result: $expected" >&2; exit 1 ;;
  esac
}

assert_background_log_matches() {
  key=$1
  pattern=$2
  failure=$3
  eval "log=\$${key}_log"
  if ! grep -Eq "$pattern" "$log"; then
    cat "$log" >&2
    echo "ASSERT_FAIL|$key|$failure" >&2
    exit 1
  fi
  echo "ASSERT_OK|${key}_result"
}

wait_for_lock_edge() {
  waiter_app=$1
  blocker_app=$2
  attempts=0
  while [ "$attempts" -lt 600 ]; do
    proved="$(psql_query -c "
      WITH blocker AS (
        SELECT pid FROM pg_catalog.pg_stat_activity
        WHERE datname=current_database() AND application_name='$blocker_app'
      ), waiter AS (
        SELECT pid,wait_event_type,wait_event FROM pg_catalog.pg_stat_activity
        WHERE datname=current_database() AND application_name='$waiter_app'
      ), fence AS (
        SELECT tableoid,(ctid::text::point)[0]::integer AS page,
               (ctid::text::point)[1]::integer AS tuple
        FROM $schema.trust_fence WHERE singleton
      )
      SELECT CASE WHEN
        (SELECT count(*) FROM blocker)=1 AND (SELECT count(*) FROM waiter)=1
        AND (SELECT wait_event_type='Lock' AND wait_event='transactionid' FROM waiter)
        AND (SELECT pg_catalog.pg_blocking_pids(waiter.pid)=ARRAY[blocker.pid]
             FROM waiter CROSS JOIN blocker)
        AND EXISTS(
          SELECT 1 FROM waiter w
          JOIN pg_catalog.pg_locks wl ON wl.pid=w.pid
          JOIN pg_catalog.pg_locks bl
            ON bl.locktype='transactionid' AND bl.transactionid=wl.transactionid
           AND bl.granted AND bl.mode='ExclusiveLock'
          JOIN blocker b ON b.pid=bl.pid
          WHERE wl.locktype='transactionid' AND NOT wl.granted
            AND wl.mode='ShareLock')
        AND EXISTS(
          SELECT 1 FROM waiter w CROSS JOIN fence f
          JOIN pg_catalog.pg_locks tl
            ON tl.pid=w.pid AND tl.locktype='tuple' AND tl.relation=f.tableoid
           AND tl.page=f.page AND tl.tuple=f.tuple AND tl.granted)
        AND EXISTS(
          SELECT 1 FROM blocker b CROSS JOIN fence f
          JOIN pg_catalog.pg_locks rl
            ON rl.pid=b.pid AND rl.locktype='relation' AND rl.relation=f.tableoid
           AND rl.granted AND rl.mode IN('RowShareLock','RowExclusiveLock'))
      THEN 't' ELSE 'f' END")"
    if [ "$proved" = 't' ]; then
      echo "LOCK_EDGE_OK|waiter=$waiter_app|blocker=$blocker_app"
      return 0
    fi
    attempts=$((attempts + 1))
  done
  echo "failed to prove exact trust-fence lock edge: waiter=$waiter_app blocker=$blocker_app" >&2
  psql_query -c "
    SELECT a.pid,a.application_name,a.state,a.wait_event_type,a.wait_event,
           l.locktype,l.mode,l.granted,l.relation,l.page,l.tuple,l.transactionid
    FROM pg_catalog.pg_stat_activity a
    LEFT JOIN pg_catalog.pg_locks l ON l.pid=a.pid
    WHERE a.application_name IN('$waiter_app','$blocker_app')
    ORDER BY a.pid,l.locktype,l.mode" >&2 || true
  exit 1
}

wait_for_two_blockers() {
  waiter_app=$1
  blocker_a_app=$2
  blocker_b_app=$3
  attempts=0
  while [ "$attempts" -lt 100 ]; do
    proved="$(psql_query -c "
      WITH waiter AS (
        SELECT pid,wait_event_type,wait_event
        FROM pg_catalog.pg_stat_activity
        WHERE datname=current_database() AND application_name='$waiter_app'
      ), blockers AS (
        SELECT pg_catalog.array_agg(pid ORDER BY pid) AS pids
        FROM pg_catalog.pg_stat_activity
        WHERE datname=current_database()
          AND application_name IN('$blocker_a_app','$blocker_b_app')
      ), fence AS (
        SELECT tableoid,(ctid::text::point)[0]::integer AS page,
               (ctid::text::point)[1]::integer AS tuple
        FROM $schema.trust_fence WHERE singleton
      )
      SELECT CASE WHEN
        (SELECT count(*) FROM waiter)=1
        AND (SELECT cardinality(pids)=2 FROM blockers)
        AND (SELECT wait_event_type='Lock' AND wait_event='transactionid'
             FROM waiter)
        AND (SELECT
               cardinality(pg_catalog.pg_blocking_pids(waiter.pid)) BETWEEN 1 AND 2
               AND pg_catalog.pg_blocking_pids(waiter.pid) <@ blockers.pids
             FROM waiter CROSS JOIN blockers)
        AND (SELECT count(*)=2
             FROM pg_catalog.pg_stat_activity activity
             WHERE activity.application_name IN('$blocker_a_app','$blocker_b_app')
               AND activity.state='idle in transaction'
               AND activity.wait_event_type='Client'
               AND activity.wait_event='ClientRead')
        AND (SELECT count(DISTINCT lock.pid)=2
             FROM pg_catalog.pg_stat_activity activity
             JOIN pg_catalog.pg_locks lock ON lock.pid=activity.pid
             CROSS JOIN fence
             WHERE activity.application_name IN('$blocker_a_app','$blocker_b_app')
               AND lock.locktype='relation' AND lock.relation=fence.tableoid
               AND lock.granted
               AND lock.mode IN('RowShareLock','RowExclusiveLock'))
      THEN 't' ELSE 'f' END")"
    if [ "$proved" = 't' ]; then
      echo "LOCK_EDGE_OK|waiter=$waiter_app|blockers=$blocker_a_app,$blocker_b_app"
      return 0
    fi
    attempts=$((attempts + 1))
  done
  echo "failed to prove two-blocker trust-fence edge: waiter=$waiter_app" >&2
  psql_query -c "
    SELECT activity.pid,activity.application_name,activity.state,
           activity.wait_event_type,activity.wait_event,
           pg_catalog.pg_blocking_pids(activity.pid) AS blocking_pids,
           lock.locktype,lock.mode,lock.granted,lock.relation,
           lock.page,lock.tuple,lock.transactionid
    FROM pg_catalog.pg_stat_activity activity
    LEFT JOIN pg_catalog.pg_locks lock ON lock.pid=activity.pid
    WHERE activity.application_name IN(
      '$waiter_app','$blocker_a_app','$blocker_b_app')
    ORDER BY activity.pid,lock.locktype,lock.mode" >&2 || true
  exit 1
}

json_key() {
  fixture=$1
  key=$2
  printf '%s\n' "SELECT :'fixture'::jsonb->>:'json_key'" | \
    psql_query -v fixture="$fixture" -v json_key="$key"
}

seed_fixture() {
  case_name=$1
  required_groups=${2:-2}
  valid_for=${3:-10 minutes}
  psql_query -c "SELECT $schema.contract_reset_v1();" >/dev/null
  printf '%s\n' "SELECT $schema.contract_seed_fixture_v1(
       :'case_name', :'required_groups'::integer, :'valid_for'::interval)" | \
    psql_query -v case_name="$case_name" -v required_groups="$required_groups" \
      -v valid_for="$valid_for"
}

uuid_for() {
  printf '%s\n' "SELECT $schema.contract_uuid_v1(:'seed')" | \
    psql_query -v seed="$1"
}

assert_quiescent() {
  attempts=0
  while [ "$attempts" -lt 600 ]; do
    active="$(psql_query -c "SELECT count(*) FROM pg_catalog.pg_stat_activity
      WHERE application_name LIKE '${app_prefix}%'")"
    if [ "$active" = '0' ]; then
      echo 'ASSERT_OK|no_concurrency_sessions_leaked'
      return 0
    fi
    attempts=$((attempts + 1))
  done
  psql_query -c "SELECT pid,application_name,state,wait_event_type,wait_event
    FROM pg_catalog.pg_stat_activity
    WHERE application_name LIKE '${app_prefix}%'
    ORDER BY pid" >&2 || true
  echo 'ASSERT_FAIL|no_concurrency_sessions_leaked|a finality-fence test backend remained connected' >&2
  exit 1
}

force_disconnect_after_commit() {
  assertion_name=$1
  sql=$2
  log="$tmp_root/$assertion_name.unknown-commit.log"
  set +e
  PGAPPNAME="${app_prefix}${assertion_name}" \
    psql -X -A -t -q -v ON_ERROR_STOP=1 -v VERBOSITY=verbose \
      -U postgres -d "$POSTGRES_DB" -c \
      "BEGIN;
       DO \$fault\$ BEGIN $sql END; \$fault\$;
       COMMIT;
       SELECT pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid());" \
      >"$log" 2>&1
  status=$?
  set -e
  if [ "$status" -eq 0 ] ||
     ! grep -Eq 'terminating connection|server closed the connection unexpectedly|connection to server was lost|FATAL:' "$log"; then
    cat "$log" >&2
    echo "ASSERT_FAIL|$assertion_name|post-commit disconnect was not injected" >&2
    exit 1
  fi
  echo "ASSERT_OK|$assertion_name"
}

# Every ordering edge below is a FIFO ClientRead barrier plus an exact
# pg_locks/pg_blocking_pids assertion against the singleton tuple.  No sleep is
# used as evidence that a lock was acquired.

assert_sql concurrency_sessions_use_read_committed \
  "pg_catalog.current_setting('transaction_isolation')='read committed'" \
  'the concurrency harness did not use the only sanctioned snapshot mode'

echo 'STAGE=settlement_first_invalidation_second'
fixture="$(seed_fixture 'settlement_first')"
decision_id="$(json_key "$fixture" decision_id)"
cause_id="$(json_key "$fixture" source_a_id)"
settlement_op="$(uuid_for 'settlement_first:settle-op')"
invalidation_op="$(uuid_for 'settlement_first:invalidate-op')"
start_barrier_session settlement_first 3 "${app_prefix}settlement_first" \
  "BEGIN; SELECT * FROM $schema.settle_v1('$decision_id','$settlement_op');"
start_background_command invalidation_second "${app_prefix}invalidation_second" \
  "BEGIN; SELECT * FROM $schema.invalidate_v1(
     'PROVIDER_MANIFEST','$cause_id','$invalidation_op'); COMMIT;"
wait_for_lock_edge "${app_prefix}invalidation_second" "${app_prefix}settlement_first"
assert_sql settlement_first_uncommitted_is_invisible \
  "(SELECT generation=1 FROM $schema.trust_fence WHERE singleton)
   AND NOT EXISTS(SELECT 1 FROM $schema.settlement_effects)
   AND NOT EXISTS(SELECT 1 FROM $schema.trust_invalidations)" \
  'uncommitted settlement or invalidation escaped transaction visibility'
commit_barrier_session settlement_first
wait_background_command invalidation_second success
assert_sql settlement_first_is_contained_before_revoker_returns \
  "(SELECT generation=2 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT count(*)=1 AND bool_and(state='HELD') FROM $schema.settlement_effects)
   AND (SELECT count(*)=1 FROM $schema.decision_activation_bindings)
   AND (SELECT count(*)=1 AND bool_and(classification='HELD') FROM $schema.effect_dispositions)
   AND (SELECT count(*)=1
              AND min(generation_before)=1 AND min(generation_after)=2
              AND min(effect_upper_sequence)=1
              AND min(examined_count)=1 AND min(held_count)=1
              AND min(in_flight_uncertain_count)=0
              AND min(published_count)=0 AND min(acknowledged_count)=0
        FROM $schema.trust_invalidations)
   AND NOT EXISTS(SELECT 1 FROM $schema.settlement_effects
                  WHERE state IN('PENDING','PROCESSING'))" \
  'settlement-first history was not atomically held and receipted'

echo 'STAGE=invalidation_first_settlement_second'
fixture="$(seed_fixture 'invalidation_first')"
decision_id="$(json_key "$fixture" decision_id)"
cause_id="$(json_key "$fixture" source_a_id)"
settlement_op="$(uuid_for 'invalidation_first:settle-op')"
invalidation_op="$(uuid_for 'invalidation_first:invalidate-op')"
start_barrier_session invalidation_first 3 "${app_prefix}invalidation_first" \
  "BEGIN; SELECT * FROM $schema.invalidate_v1(
     'PROVIDER_MANIFEST','$cause_id','$invalidation_op');"
start_background_command settlement_second "${app_prefix}settlement_second" \
  "BEGIN; SELECT * FROM $schema.settle_v1('$decision_id','$settlement_op'); COMMIT;"
wait_for_lock_edge "${app_prefix}settlement_second" "${app_prefix}invalidation_first"
assert_sql invalidation_first_uncommitted_is_invisible \
  "(SELECT generation=1 FROM $schema.trust_fence WHERE singleton)
   AND NOT EXISTS(SELECT 1 FROM $schema.trust_invalidations)
   AND NOT EXISTS(SELECT 1 FROM $schema.settlement_effects)" \
  'exclusive invalidation leaked before commit'
commit_barrier_session invalidation_first
wait_background_command settlement_second 23514
assert_sql invalidation_first_forces_zero_effect \
  "(SELECT generation=2 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT count(*)=1 AND min(examined_count)=0
        FROM $schema.trust_invalidations)
   AND NOT EXISTS(SELECT 1 FROM $schema.decision_activation_bindings)
   AND NOT EXISTS(SELECT 1 FROM $schema.settlement_effects)
   AND NOT EXISTS(SELECT 1 FROM $schema.effect_dispositions)" \
  'settlement committed after the invalidating generation'

echo 'STAGE=invalidation_blocks_settlement_replay_readback'
fixture="$(seed_fixture 'replay_crosses_fence')"
decision_id="$(json_key "$fixture" decision_id)"
cause_id="$(json_key "$fixture" source_a_id)"
settlement_op="$(uuid_for 'replay_crosses_fence:settle-op')"
invalidation_op="$(uuid_for 'replay_crosses_fence:invalidate-op')"
effect_id="$(psql_query -c \
  "SELECT result_effect_id FROM $schema.settle_v1('$decision_id','$settlement_op')")"
start_barrier_session replay_invalidation_first 3 \
  "${app_prefix}replay_invalidation_first" \
  "BEGIN; SELECT * FROM $schema.invalidate_v1(
     'PROVIDER_MANIFEST','$cause_id','$invalidation_op');"
start_background_command settlement_replay_second \
  "${app_prefix}settlement_replay_second" \
  "BEGIN; SELECT * FROM $schema.settle_v1('$decision_id','$settlement_op'); COMMIT;"
wait_for_lock_edge "${app_prefix}settlement_replay_second" \
  "${app_prefix}replay_invalidation_first"
commit_barrier_session replay_invalidation_first
wait_background_command settlement_replay_second success
assert_background_log_matches settlement_replay_second \
  '^[0-9a-f-]{36}\|1\|1\|HELD\|t$' \
  'settlement replay returned a pre-invalidation PENDING readback'
assert_sql settlement_replay_observes_committed_containment \
  "(SELECT generation=2 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT count(*)=1 AND bool_and(id='$effect_id'::uuid)
              AND min(state)='HELD' AND min(trust_generation)=1
        FROM $schema.settlement_effects)
   AND (SELECT count(*)=1 AND min(examined_count)=1 AND min(held_count)=1
        FROM $schema.trust_invalidations)
   AND (SELECT count(*)=1 AND min(classification)='HELD'
        FROM $schema.effect_dispositions)" \
  'replay bypassed the fence or containment duplicated its immutable effect'

echo 'STAGE=concurrent_same_key_same_decision_retry_replay'
fixture="$(seed_fixture 'same_key_replay')"
decision_id="$(json_key "$fixture" decision_id)"
shared_op="$(uuid_for 'same_key_replay:shared-op')"
start_barrier_session same_key_replay_winner 3 \
  "${app_prefix}same_key_replay_winner" \
  "BEGIN; SELECT * FROM $schema.settle_v1('$decision_id','$shared_op');"
start_background_command same_key_replay_busy \
  "${app_prefix}same_key_replay_busy" \
  "BEGIN; SELECT * FROM $schema.settle_v1('$decision_id','$shared_op'); COMMIT;"
wait_background_command same_key_replay_busy 40001
assert_sql same_key_replay_busy_is_side_effect_free \
  "NOT EXISTS(SELECT 1 FROM $schema.settlement_effects)
   AND EXISTS(
     SELECT 1 FROM pg_catalog.pg_stat_activity activity
     JOIN pg_catalog.pg_locks advisory_lock ON advisory_lock.pid=activity.pid
     WHERE activity.application_name='${app_prefix}same_key_replay_winner'
       AND activity.state='idle in transaction'
       AND activity.wait_event_type='Client'
       AND activity.wait_event='ClientRead'
       AND advisory_lock.locktype='advisory'
       AND advisory_lock.mode='ExclusiveLock'
       AND advisory_lock.granted)" \
  'same-decision busy retry mutated state or the winner did not own the key lock'
commit_barrier_session same_key_replay_winner
assert_query_equals same_key_retry_returns_replay 'true|PENDING' \
  "SELECT CASE WHEN result_replayed THEN 'true' ELSE 'false' END||'|'||result_state
   FROM $schema.settle_v1('$decision_id','$shared_op')" \
  'same-decision retry did not read back the committed winner'
assert_sql same_key_replay_has_exactly_one_effect \
  "(SELECT generation=1 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT count(*)=1 AND bool_and(decision_id='$decision_id'::uuid)
              AND min(state)='PENDING'
        FROM $schema.settlement_effects)
   AND (SELECT count(*)=1 FROM $schema.decision_activation_bindings)" \
  'same-decision retry duplicated the binding or settlement effect'

echo 'STAGE=concurrent_same_key_different_decision_conflict'
fixture="$(seed_fixture 'same_key_conflict_base')"
decision_a="$(json_key "$fixture" decision_id)"
decision_b="$(printf '%s\n' "SELECT $schema.contract_clone_decision_v1(
     :'source_decision'::uuid,'same_key_conflict_clone')" | \
  psql_query -v source_decision="$decision_a")"
shared_op="$(uuid_for 'same_key_conflict:shared-op')"
start_barrier_session same_key_winner 3 "${app_prefix}same_key_winner" \
  "BEGIN; SELECT * FROM $schema.settle_v1('$decision_a','$shared_op');"
start_background_command same_key_loser "${app_prefix}same_key_loser" \
  "BEGIN; SELECT * FROM $schema.settle_v1('$decision_b','$shared_op'); COMMIT;"
wait_background_command same_key_loser 40001
assert_sql same_key_busy_retry_is_bounded \
  "NOT EXISTS(SELECT 1 FROM $schema.settlement_effects)
   AND EXISTS(
     SELECT 1 FROM pg_catalog.pg_stat_activity activity
     JOIN pg_catalog.pg_locks advisory_lock ON advisory_lock.pid=activity.pid
     WHERE activity.application_name='${app_prefix}same_key_winner'
       AND activity.state='idle in transaction'
       AND activity.wait_event_type='Client'
       AND activity.wait_event='ClientRead'
       AND advisory_lock.locktype='advisory'
       AND advisory_lock.mode='ExclusiveLock'
       AND advisory_lock.granted)" \
  'busy same-key contender waited, mutated, or missed the bounded 40001 classification'
commit_barrier_session same_key_winner
expect_state_error same_key_loser_retry_conflict W2E01 \
  "SELECT * FROM $schema.settle_v1('$decision_b','$shared_op')"
assert_sql same_key_conflict_has_one_stable_winner \
  "(SELECT generation=1 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT count(*)=1 AND bool_and(decision_id='$decision_a'::uuid)
              AND min(state)='PENDING' AND min(trust_generation)=1
        FROM $schema.settlement_effects)
   AND (SELECT count(*)=1 AND bool_and(decision_id='$decision_a'::uuid)
        FROM $schema.decision_activation_bindings)
   AND NOT EXISTS(SELECT 1 FROM $schema.settlement_effects
                  WHERE decision_id='$decision_b')
   AND (SELECT result_replayed AND result_state='PENDING'
        FROM $schema.settle_v1('$decision_a','$shared_op'))
   AND (SELECT count(*)=1 FROM $schema.settlement_effects)" \
  'same-key contention leaked a unique violation, second effect, or unstable replay'

echo 'STAGE=multiple_shared_matchers_exact_horizon'
fixture="$(seed_fixture 'multi_matcher_base')"
decision_a="$(json_key "$fixture" decision_id)"
cause_id="$(json_key "$fixture" source_a_id)"
decision_b="$(printf '%s\n' "SELECT $schema.contract_clone_decision_v1(
     :'source_decision'::uuid,'multi_matcher_clone')" | \
  psql_query -v source_decision="$decision_a")"
settlement_a_op="$(uuid_for 'multi_matcher:a:settle-op')"
settlement_b_op="$(uuid_for 'multi_matcher:b:settle-op')"
invalidation_op="$(uuid_for 'multi_matcher:invalidate-op')"
start_barrier_session multi_matcher_a 3 "${app_prefix}multi_matcher_a" \
  "BEGIN; SELECT * FROM $schema.settle_v1('$decision_a','$settlement_a_op');"
start_barrier_session multi_matcher_b 4 "${app_prefix}multi_matcher_b" \
  "BEGIN; SELECT * FROM $schema.settle_v1('$decision_b','$settlement_b_op');"
start_background_command multi_invalidator "${app_prefix}multi_invalidator" \
  "BEGIN; SELECT * FROM $schema.invalidate_v1(
     'PROVIDER_MANIFEST','$cause_id','$invalidation_op'); COMMIT;"
wait_for_two_blockers "${app_prefix}multi_invalidator" \
  "${app_prefix}multi_matcher_a" "${app_prefix}multi_matcher_b"
commit_barrier_session multi_matcher_a
wait_for_lock_edge "${app_prefix}multi_invalidator" "${app_prefix}multi_matcher_b"
commit_barrier_session multi_matcher_b
wait_background_command multi_invalidator success
assert_sql multiple_matchers_cannot_escape_receipt_horizon \
  "(SELECT generation=2 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT count(*)=2 AND bool_and(state='HELD') FROM $schema.settlement_effects)
   AND (SELECT count(*)=2 FROM $schema.decision_activation_bindings)
   AND (SELECT count(*)=2 AND bool_and(classification='HELD') FROM $schema.effect_dispositions)
   AND (SELECT count(*)=1
              AND min(effect_upper_sequence)=2
              AND min(examined_count)=2 AND min(held_count)=2
              AND min(in_flight_uncertain_count)=0
              AND min(published_count)=0 AND min(acknowledged_count)=0
        FROM $schema.trust_invalidations)
   AND (SELECT invalidation.effect_set_digest =
          $schema.digest_jsonb_v1(
            pg_catalog.jsonb_build_array(
              'W2CPAY_TRUST_INVALIDATION_EFFECT_SET_V1',
              invalidation.effect_upper_sequence::text,
              (SELECT coalesce(
                 pg_catalog.jsonb_agg(
                   pg_catalog.jsonb_build_array(
                     disposition.effect_id::text,
                     disposition.effect_sequence::text,
                     disposition.prior_state,
                     disposition.classification,
                     pg_catalog.encode(disposition.disposition_digest,'hex'))
                   ORDER BY disposition.effect_sequence,disposition.effect_id),
                 '[]'::jsonb)
               FROM $schema.effect_dispositions disposition
               WHERE disposition.invalidation_id=invalidation.id)))
        FROM $schema.trust_invalidations invalidation)" \
  'exclusive invalidation omitted a matcher that already held the shared fence'

echo 'STAGE=sender_first_invalidation_second'
fixture="$(seed_fixture 'sender_first')"
decision_id="$(json_key "$fixture" decision_id)"
cause_id="$(json_key "$fixture" source_a_id)"
settlement_op="$(uuid_for 'sender_first:settle-op')"
invalidation_op="$(uuid_for 'sender_first:invalidate-op')"
effect_id="$(psql_query -c \
  "SELECT result_effect_id FROM $schema.settle_v1('$decision_id','$settlement_op')")"
assert_sql sender_claim_authorized \
  "(SELECT result_authorized AND result_state='PROCESSING'
     FROM $schema.outbound_admit_v1('$effect_id','CLAIM'))" \
  'initial sender claim was not admitted under current trust'
start_barrier_session sender_first 3 "${app_prefix}sender_first" \
  "BEGIN; SELECT * FROM $schema.outbound_admit_v1('$effect_id','PUBLISH');"
start_background_command sender_invalidator "${app_prefix}sender_invalidator" \
  "BEGIN; SELECT * FROM $schema.invalidate_v1(
     'PROVIDER_MANIFEST','$cause_id','$invalidation_op'); COMMIT;"
wait_for_lock_edge "${app_prefix}sender_invalidator" "${app_prefix}sender_first"
assert_sql sender_publish_uncommitted \
  "(SELECT state='PROCESSING' FROM $schema.settlement_effects WHERE id='$effect_id')
   AND NOT EXISTS(SELECT 1 FROM $schema.trust_invalidations)" \
  'publisher state leaked before its transaction committed'
commit_barrier_session sender_first
wait_background_command sender_invalidator success
assert_query_equals sender_first_reauthorization_denied 'false|PUBLISHED' \
  "SELECT CASE WHEN result_authorized THEN 'true' ELSE 'false' END||'|'||result_state
   FROM $schema.outbound_admit_v1('$effect_id','PUBLISH')" \
  'an escaped published effect was reauthorized after invalidation'
assert_sql sender_first_is_classified_escaped \
  "(SELECT generation=2 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT state='PUBLISHED' FROM $schema.settlement_effects WHERE id='$effect_id')
   AND (SELECT count(*)=1 AND min(prior_state)='PUBLISHED'
              AND min(classification)='PUBLISHED'
        FROM $schema.effect_dispositions WHERE effect_id='$effect_id')
   AND (SELECT count(*)=1 AND min(published_count)=1
              AND min(examined_count)=1 AND min(held_count)=0
        FROM $schema.trust_invalidations)
   AND NOT EXISTS(SELECT 1 FROM $schema.effect_admissions
                  WHERE effect_id='$effect_id' AND action='ACK')" \
  'sender-first effect was recalled, reauthorized, or omitted from escaped risk'

echo 'STAGE=invalidation_first_sender_second'
fixture="$(seed_fixture 'sender_second')"
decision_id="$(json_key "$fixture" decision_id)"
cause_id="$(json_key "$fixture" source_a_id)"
settlement_op="$(uuid_for 'sender_second:settle-op')"
invalidation_op="$(uuid_for 'sender_second:invalidate-op')"
effect_id="$(psql_query -c \
  "SELECT result_effect_id FROM $schema.settle_v1('$decision_id','$settlement_op')")"
start_barrier_session sender_invalidation_first 3 "${app_prefix}sender_invalidation_first" \
  "BEGIN; SELECT * FROM $schema.invalidate_v1(
     'PROVIDER_MANIFEST','$cause_id','$invalidation_op');"
start_background_command sender_second "${app_prefix}sender_second" \
  "BEGIN; SELECT * FROM $schema.outbound_admit_v1('$effect_id','CLAIM'); COMMIT;"
wait_for_lock_edge "${app_prefix}sender_second" "${app_prefix}sender_invalidation_first"
commit_barrier_session sender_invalidation_first
wait_background_command sender_second success
assert_query_equals sender_denial_replay_is_stable 'false|HELD|true' \
  "SELECT CASE WHEN result_authorized THEN 'true' ELSE 'false' END||'|'||
          result_state||'|'||
          CASE WHEN result_replayed THEN 'true' ELSE 'false' END
   FROM $schema.outbound_admit_v1('$effect_id','CLAIM')" \
  'post-invalidation sender replay changed the denial result'
assert_sql invalidation_first_denies_sender_and_holds \
  "(SELECT generation=2 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT state='HELD' FROM $schema.settlement_effects WHERE id='$effect_id')
   AND NOT EXISTS(SELECT 1 FROM $schema.effect_admissions WHERE effect_id='$effect_id')
   AND (SELECT count(*)=1 AND min(classification)='HELD'
        FROM $schema.effect_dispositions WHERE effect_id='$effect_id')
   AND (SELECT count(*)=1 AND min(classification)='HELD'
        FROM $schema.effect_admission_denials WHERE effect_id='$effect_id')" \
  'post-revocation sender obtained an admission or left a deliverable effect'

echo 'STAGE=activation_expiry_after_settlement_before_outbound'
fixture="$(seed_fixture 'activation_short_lived')"
decision_id="$(json_key "$fixture" decision_id)"
settlement_op="$(uuid_for 'activation_short_lived:settle-op')"
effect_id="$(psql_query -c \
  "SELECT result_effect_id FROM $schema.settle_v1('$decision_id','$settlement_op')")"
wait_until_sql_true activation_validity_margin_reached \
  "(SELECT activation_valid_until <= pg_catalog.clock_timestamp()+interval '30 seconds'
     FROM $schema.external_receipts)"
assert_query_equals activation_expiry_denial_result 'false|HELD' \
  "SELECT CASE WHEN result_authorized THEN 'true' ELSE 'false' END||'|'||result_state
   FROM $schema.outbound_admit_v1('$effect_id','CLAIM')" \
  'activation expiry admission did not fail closed'
assert_sql expired_activation_holds_unpublished_effect \
  "(SELECT state='HELD' FROM $schema.settlement_effects WHERE id='$effect_id')
   AND (SELECT count(*)=1 AND min(reason)='ACTIVATION_NOT_CURRENT'
              AND min(classification)='HELD'
        FROM $schema.effect_admission_denials WHERE effect_id='$effect_id')
   AND NOT EXISTS(SELECT 1 FROM $schema.effect_admissions WHERE effect_id='$effect_id')" \
  'activation expiry left an unpublished payment effect deliverable'

echo 'STAGE=receipt_expiry_after_settlement_before_outbound'
fixture="$(seed_fixture 'receipt_short_lived')"
decision_id="$(json_key "$fixture" decision_id)"
settlement_op="$(uuid_for 'receipt_short_lived:settle-op')"
effect_id="$(psql_query -c \
  "SELECT result_effect_id FROM $schema.settle_v1('$decision_id','$settlement_op')")"
wait_until_sql_true receipt_validity_margin_reached \
  "(SELECT valid_until <= pg_catalog.clock_timestamp()+interval '30 seconds'
     FROM $schema.external_receipts)"
assert_query_equals receipt_expiry_denial_result 'false|HELD' \
  "SELECT CASE WHEN result_authorized THEN 'true' ELSE 'false' END||'|'||result_state
   FROM $schema.outbound_admit_v1('$effect_id','CLAIM')" \
  'external receipt expiry admission did not fail closed'
assert_sql expired_receipt_holds_unpublished_effect \
  "(SELECT state='HELD' FROM $schema.settlement_effects WHERE id='$effect_id')
   AND (SELECT count(*)=1 AND min(reason)='RECEIPT_NOT_CURRENT'
              AND min(classification)='HELD'
        FROM $schema.effect_admission_denials WHERE effect_id='$effect_id')
   AND NOT EXISTS(SELECT 1 FROM $schema.effect_admissions WHERE effect_id='$effect_id')" \
  'receipt expiry left an unpublished payment effect deliverable'

echo 'STAGE=manifest_expiry_after_settlement_before_outbound'
fixture="$(seed_fixture 'manifest_short_lived')"
decision_id="$(json_key "$fixture" decision_id)"
settlement_op="$(uuid_for 'manifest_short_lived:settle-op')"
effect_id="$(psql_query -c \
  "SELECT result_effect_id FROM $schema.settle_v1('$decision_id','$settlement_op')")"
wait_until_sql_true manifest_validity_margin_reached \
  "EXISTS(SELECT 1 FROM $schema.source_states
          WHERE manifest_valid_until <= pg_catalog.clock_timestamp()+interval '30 seconds')"
assert_query_equals manifest_expiry_denial_result 'false|HELD' \
  "SELECT CASE WHEN result_authorized THEN 'true' ELSE 'false' END||'|'||result_state
   FROM $schema.outbound_admit_v1('$effect_id','CLAIM')" \
  'manifest expiry admission did not fail closed'
assert_sql expired_manifest_holds_unpublished_effect \
  "(SELECT state='HELD' FROM $schema.settlement_effects WHERE id='$effect_id')
   AND (SELECT count(*)=1 AND min(reason)='MANIFEST_NOT_CURRENT'
              AND min(classification)='HELD'
        FROM $schema.effect_admission_denials WHERE effect_id='$effect_id')" \
  'manifest expiry left an unpublished payment effect deliverable'

echo 'STAGE=expiry_after_publication_is_external_risk'
fixture="$(seed_fixture 'published_receipt_short_lived')"
decision_id="$(json_key "$fixture" decision_id)"
settlement_op="$(uuid_for 'published_receipt_short_lived:settle-op')"
effect_id="$(psql_query -c \
  "SELECT result_effect_id FROM $schema.settle_v1('$decision_id','$settlement_op')")"
psql_query -c "SELECT * FROM $schema.outbound_admit_v1('$effect_id','CLAIM');
  SELECT * FROM $schema.outbound_admit_v1('$effect_id','PUBLISH');" >/dev/null
wait_until_sql_true published_receipt_validity_margin_reached \
  "(SELECT valid_until <= pg_catalog.clock_timestamp()+interval '30 seconds'
     FROM $schema.external_receipts)"
assert_query_equals published_expiry_denial_result 'false|PUBLISHED' \
  "SELECT CASE WHEN result_authorized THEN 'true' ELSE 'false' END||'|'||result_state
   FROM $schema.outbound_admit_v1('$effect_id','ACK')" \
  'published receipt expiry did not produce escaped-risk denial'
assert_sql published_expiry_is_not_described_as_recalled \
  "(SELECT state='PUBLISHED' FROM $schema.settlement_effects WHERE id='$effect_id')
   AND (SELECT count(*)=1 AND min(reason)='RECEIPT_NOT_CURRENT'
              AND min(classification)='PUBLISHED'
        FROM $schema.effect_admission_denials WHERE effect_id='$effect_id')
   AND NOT EXISTS(SELECT 1 FROM $schema.effect_admissions
                  WHERE effect_id='$effect_id' AND action='ACK')" \
  'an expired published effect was rewritten, acknowledged, or called safely held'

echo 'STAGE=late_contradiction_serializes_after_settlement'
fixture="$(seed_fixture 'late_contradiction_race')"
decision_id="$(json_key "$fixture" decision_id)"
source_id="$(json_key "$fixture" source_a_id)"
settlement_op="$(uuid_for 'late_contradiction_race:settle-op')"
late_op="$(uuid_for 'late_contradiction_race:late-op')"
start_barrier_session late_settlement_first 3 "${app_prefix}late_settlement_first" \
  "BEGIN; SELECT * FROM $schema.settle_v1('$decision_id','$settlement_op');"
start_background_command late_contradiction_second \
  "${app_prefix}late_contradiction_second" \
  "BEGIN; SELECT * FROM $schema.record_late_contradiction_v1(
     '$decision_id','$source_id',
     pg_catalog.decode(pg_catalog.repeat('c3',32),'hex'),'$late_op'); COMMIT;"
wait_for_lock_edge "${app_prefix}late_contradiction_second" \
  "${app_prefix}late_settlement_first"
commit_barrier_session late_settlement_first
wait_background_command late_contradiction_second success
assert_sql late_contradiction_contains_prior_settlement \
  "(SELECT generation=2 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT count(*)=1 AND bool_and(contradictory)
        FROM $schema.late_attestations)
   AND (SELECT count(*)=1 AND min(cause_kind)='FINALITY_DECISION'
              AND bool_and(cause_id='$decision_id'::uuid)
              AND min(examined_count)=1 AND min(held_count)=1
        FROM $schema.trust_invalidations)
   AND (SELECT count(*)=1 AND bool_and(state='HELD')
        FROM $schema.settlement_effects)
   AND (SELECT count(*)=1 AND min(classification)='HELD'
        FROM $schema.effect_dispositions)" \
  'late contradictory evidence returned without containing the settled effect'

echo 'STAGE=reverse_cause_order_deadlock_smoke'
fixture="$(seed_fixture 'reverse_cause_order')"
source_a="$(json_key "$fixture" source_a_id)"
source_b="$(json_key "$fixture" source_b_id)"
reverse_b_op="$(uuid_for 'reverse_cause_order:b-op')"
reverse_a_op="$(uuid_for 'reverse_cause_order:a-op')"
start_barrier_session reverse_b_first 3 "${app_prefix}reverse_b_first" \
  "BEGIN; SELECT * FROM $schema.invalidate_v1(
     'PROVIDER_MANIFEST','$source_b','$reverse_b_op');"
start_background_command reverse_a_second "${app_prefix}reverse_a_second" \
  "BEGIN; SELECT * FROM $schema.invalidate_v1(
     'PROVIDER_MANIFEST','$source_a','$reverse_a_op'); COMMIT;"
wait_for_lock_edge "${app_prefix}reverse_a_second" "${app_prefix}reverse_b_first"
commit_barrier_session reverse_b_first
wait_background_command reverse_a_second success
assert_sql reverse_order_serializes_without_deadlock \
  "(SELECT generation=3 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT count(*)=2
              AND min(generation_before)=1 AND max(generation_before)=2
              AND min(generation_after)=2 AND max(generation_after)=3
              AND sum(examined_count)=0
        FROM $schema.trust_invalidations)
   AND (SELECT result_replayed FROM $schema.invalidate_v1(
          'PROVIDER_MANIFEST','$source_b','$reverse_b_op'))
   AND (SELECT result_replayed FROM $schema.invalidate_v1(
          'PROVIDER_MANIFEST','$source_a','$reverse_a_op'))
   AND (SELECT count(*)=2 FROM $schema.trust_invalidations)" \
  'reverse cause order deadlocked, duplicated a receipt, or advanced generation on retry'
expect_state_error reverse_order_retry_conflict W2E01 \
  "SELECT * FROM $schema.invalidate_v1(
     'PROVIDER_MANIFEST','$source_b','$reverse_a_op')"
assert_sql reverse_order_conflict_is_side_effect_free \
  "(SELECT generation=3 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT count(*)=2 FROM $schema.trust_invalidations)
   AND NOT EXISTS(SELECT 1 FROM $schema.settlement_effects)" \
  'bounded retry conflict changed generation or candidate effects'

echo 'STAGE=settlement_unknown_commit_recovery'
fixture="$(seed_fixture 'settlement_unknown_commit')"
decision_id="$(json_key "$fixture" decision_id)"
settlement_op="$(uuid_for 'settlement_unknown_commit:settle-op')"
force_disconnect_after_commit settlement_unknown_commit \
  "PERFORM 1 FROM $schema.settle_v1('$decision_id','$settlement_op');"
assert_sql settlement_commit_survived_lost_connection \
  "(SELECT count(*)=1 AND bool_and(state='PENDING')
        AND min(effect_sequence)=1 AND min(trust_generation)=1
     FROM $schema.settlement_effects)
   AND (SELECT count(*)=1 FROM $schema.decision_activation_bindings)
   AND (SELECT result_replayed AND result_effect_sequence=1
              AND result_trust_generation=1 AND result_state='PENDING'
        FROM $schema.settle_v1('$decision_id','$settlement_op'))
   AND (SELECT count(*)=1 FROM $schema.settlement_effects)
   AND (SELECT count(*)=1 FROM $schema.decision_activation_bindings)" \
  'settlement retry after unknown commit lost or duplicated the effect/binding'

echo 'STAGE=invalidation_unknown_commit_recovery'
fixture="$(seed_fixture 'invalidation_unknown_commit')"
decision_id="$(json_key "$fixture" decision_id)"
cause_id="$(json_key "$fixture" source_a_id)"
settlement_op="$(uuid_for 'invalidation_unknown_commit:settle-op')"
invalidation_op="$(uuid_for 'invalidation_unknown_commit:invalidate-op')"
effect_id="$(psql_query -c \
  "SELECT result_effect_id FROM $schema.settle_v1('$decision_id','$settlement_op')")"
force_disconnect_after_commit invalidation_unknown_commit \
  "PERFORM 1 FROM $schema.invalidate_v1(
     'PROVIDER_MANIFEST','$cause_id','$invalidation_op');"
assert_sql invalidation_commit_survived_lost_connection \
  "(SELECT generation=2 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT count(*)=1 AND bool_and(state='HELD')
        FROM $schema.settlement_effects)
   AND (SELECT count(*)=1
              AND min(effect_upper_sequence)=1
              AND min(examined_count)=1 AND min(held_count)=1
              AND min(in_flight_uncertain_count)=0
              AND min(published_count)=0 AND min(acknowledged_count)=0
        FROM $schema.trust_invalidations)
   AND (SELECT count(*)=1 AND min(classification)='HELD'
        FROM $schema.effect_dispositions)
   AND (SELECT result_replayed AND result_generation_before=1
              AND result_generation_after=2
              AND result_effect_upper_sequence=1
              AND result_examined_count=1 AND result_held_count=1
        FROM $schema.invalidate_v1(
          'PROVIDER_MANIFEST','$cause_id','$invalidation_op'))
   AND (SELECT count(*)=1 FROM $schema.trust_invalidations)
   AND (SELECT count(*)=1 FROM $schema.effect_dispositions)" \
  'invalidation retry after unknown commit lost or duplicated containment'
assert_query_equals unknown_commit_outbound_denial 'false|HELD' \
  "SELECT CASE WHEN result_authorized THEN 'true' ELSE 'false' END||'|'||result_state
   FROM $schema.outbound_admit_v1('$effect_id','CLAIM')" \
  'unknown invalidation outcome admitted its held effect'
assert_sql unknown_commit_effect_cannot_be_resurrected \
  "NOT EXISTS(SELECT 1 FROM $schema.effect_admissions
                  WHERE effect_id='$effect_id')
   AND (SELECT count(*)=1 AND min(classification)='HELD'
        FROM $schema.effect_admission_denials WHERE effect_id='$effect_id')
   AND NOT EXISTS(SELECT 1 FROM $schema.settlement_effects
                  WHERE state IN('PENDING','PROCESSING'))" \
  'unknown invalidation outcome left a resurrectable outbound effect'

assert_quiescent
assert_sql final_concurrency_invariants \
  "(SELECT generation=2 FROM $schema.trust_fence WHERE singleton)
   AND (SELECT count(*)=1 AND bool_and(state='HELD')
        FROM $schema.settlement_effects)
   AND (SELECT count(*)=1 FROM $schema.trust_invalidations)
   AND (SELECT count(*)=1 FROM $schema.effect_dispositions)
   AND NOT EXISTS(SELECT 1 FROM $schema.effect_admissions)
   AND NOT EXISTS(SELECT 1 FROM $schema.settlement_effects
                  WHERE state IN('PENDING','PROCESSING'))" \
  'final concurrent history violates the singleton containment invariant'

echo 'FINALITY_ACTIVATION_FENCE_CONCURRENCY_OK|1'
