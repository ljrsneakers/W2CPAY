#!/bin/sh
set -eu

: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${PGPASSWORD:?PGPASSWORD is required}"
: "${UNKNOWN_COMMIT_PROXY_HOST:?UNKNOWN_COMMIT_PROXY_HOST is required}"
: "${UNKNOWN_COMMIT_PROXY_PORT:=15432}"

work=/tmp/finality-anchor-exact-result-ledger-v2
rm -rf "$work"
mkdir -p "$work"

psql_base() {
  psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" "$@"
}

prepare_sql() {
  actor="$1"
  fixture="$2"
  cat <<SQL
SET ROLE $actor;
WITH called AS MATERIALIZED (
  SELECT finality_anchor_exact_result_ledger_v2_candidate.commit_prepare(
    request_raw, evidence_raw, artifact_raw, response_raw, receipt_raw,
    historical_trust_store_raw, before_checkpoint_raw
  ) AS reply
  FROM public.exact_result_concurrency_fixture
  WHERE fixture_name = '$fixture'
)
SELECT (reply).http_status::text || '|' || (reply).outcome || '|' || (reply).response_sha256
FROM called;
SQL
}

resolve_sql() {
  actor="$1"
  fixture="$2"
  cat <<SQL
SET ROLE $actor;
WITH called AS MATERIALIZED (
  SELECT finality_anchor_exact_result_ledger_v2_candidate.resolve_exact(query_raw) AS reply
  FROM public.exact_result_concurrency_fixture
  WHERE fixture_name = '$fixture'
)
SELECT (reply).http_status::text || '|' || (reply).outcome || '|' ||
       (reply).response_sha256 || '|' || (reply).signed_receipt_sha256
FROM called;
SQL
}

# 100 simultaneous identical requests must create exactly one immutable slot,
# one transition/result row, and one non-genesis state version.
pids=''
index=1
while [ "$index" -le 100 ]; do
  prepare_sql w2cpay_fa_exact_v2_same same |
    psql_base -A -t >"$work/same.$index.out" 2>"$work/same.$index.err" &
  pids="$pids $!"
  index=$((index + 1))
done
same_failed=0
for pid in $pids; do
  if ! wait "$pid"; then same_failed=$((same_failed + 1)); fi
done
if [ "$same_failed" -ne 0 ]; then
  tail -n 40 "$work"/same.*.err >&2 || true
  echo "identical request failures=$same_failed" >&2
  exit 1
fi
completed_count="$(grep -h '^200|COMPLETED|' "$work"/same.*.out | wc -l | tr -d ' ')"
replay_count="$(grep -h '^200|EXACT_REPLAY|' "$work"/same.*.out | wc -l | tr -d ' ')"
digest_count="$(cut -d'|' -f3 "$work"/same.*.out | grep -E '^[0-9a-f]{64}$' | sort -u | wc -l | tr -d ' ')"
if [ "$completed_count" -ne 1 ] || [ "$replay_count" -ne 99 ] || [ "$digest_count" -ne 1 ]; then
  echo "identical replay mismatch completed=$completed_count replay=$replay_count digests=$digest_count" >&2
  exit 1
fi
same_counts="$(psql_base -A -t -c "SELECT
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys WHERE principal_id='principal.concurrent.same')::text || '|' ||
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.atomic_results WHERE principal_id='principal.concurrent.same')::text || '|' ||
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions WHERE state_namespace='floor.concurrent.same')::text")"
if [ "$same_counts" != '1|1|2' ]; then
  echo "identical atomic counts mismatch: $same_counts" >&2
  exit 1
fi

# Hold the namespace row so mutation acquires its key barrier and inserts its
# uncommitted slot before blocking. Resolve must then block on that same key,
# and after commit return 200 rather than racing to an incorrect 404.
psql_base -A -t >"$work/barrier.blocker.out" 2>"$work/barrier.blocker.err" <<'SQL' &
BEGIN;
SELECT state_namespace
FROM finality_anchor_exact_result_ledger_v2_candidate.state_namespaces
WHERE state_namespace='floor.concurrent.barrier'
FOR UPDATE;
SELECT pg_sleep(4);
COMMIT;
SQL
blocker_pid=$!
sleep 0.4
prepare_sql w2cpay_fa_exact_v2_barrier barrier |
  psql_base -A -t >"$work/barrier.mutation.out" 2>"$work/barrier.mutation.err" &
mutation_pid=$!

mutation_waiting=0
attempt=1
while [ "$attempt" -le 50 ]; do
  waiting="$(psql_base -A -t -c "SELECT count(*) FROM pg_catalog.pg_stat_activity
    WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%commit_prepare%'")"
  if [ "$waiting" -ge 1 ]; then mutation_waiting=1; break; fi
  sleep 0.1
  attempt=$((attempt + 1))
done
if [ "$mutation_waiting" -ne 1 ]; then
  kill "$blocker_pid" "$mutation_pid" 2>/dev/null || true
  wait "$blocker_pid" 2>/dev/null || true
  wait "$mutation_pid" 2>/dev/null || true
  echo 'mutation did not reach the namespace lock behind its key barrier' >&2
  exit 1
fi

resolve_sql w2cpay_fa_exact_v2_barrier barrier |
  psql_base -A -t >"$work/barrier.resolve.out" 2>"$work/barrier.resolve.err" &
resolve_pid=$!
resolver_waiting=0
attempt=1
while [ "$attempt" -le 30 ]; do
  waiting="$(psql_base -A -t -c "SELECT count(*) FROM pg_catalog.pg_stat_activity
    WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%resolve_exact%'")"
  if [ "$waiting" -ge 1 ]; then resolver_waiting=1; break; fi
  sleep 0.1
  attempt=$((attempt + 1))
done
if [ "$resolver_waiting" -ne 1 ]; then
  kill "$blocker_pid" "$mutation_pid" "$resolve_pid" 2>/dev/null || true
  wait "$blocker_pid" 2>/dev/null || true
  wait "$mutation_pid" 2>/dev/null || true
  wait "$resolve_pid" 2>/dev/null || true
  echo 'Resolve did not wait on the in-flight mutation key barrier' >&2
  exit 1
fi
wait "$blocker_pid"
wait "$mutation_pid"
wait "$resolve_pid"
if ! grep -q '^200|COMPLETED|' "$work/barrier.mutation.out" ||
   ! grep -q '^200|EXACT_REPLAY|' "$work/barrier.resolve.out" ||
   grep -q '^404|' "$work/barrier.resolve.out"; then
  cat "$work/barrier.mutation.err" "$work/barrier.resolve.err" >&2
  echo 'Resolve barrier returned an incorrect outcome' >&2
  exit 1
fi

# Exercise a true unknown-commit boundary through a one-shot PostgreSQL wire
# proxy. The proxy forwards only startup/authentication through the initial
# ReadyForQuery. It forwards this entire simple-query request upstream, then
# suppresses every query response including COMMIT's CommandComplete and the
# final ReadyForQuery before closing the connection. SET LOCAL plus the runner's
# server setting require synchronous_commit=on, so visibility from a fresh
# connection proves that PostgreSQL made the transaction durable even though
# this invocation received no result bytes and no commit acknowledgement.
unknown_before="$(psql_base -A -t -c "SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.atomic_results WHERE principal_id='principal.concurrent.unknown'")"
if [ "$unknown_before" -ne 0 ]; then
  echo "unknown-commit fixture was already consumed: $unknown_before" >&2
  exit 1
fi
unknown_sql="$(
  {
    echo 'BEGIN;'
    echo 'SET LOCAL synchronous_commit=on;'
    prepare_sql w2cpay_fa_exact_v2_unknown unknown
    echo 'COMMIT;'
  }
)"
set +e
PGHOST="$UNKNOWN_COMMIT_PROXY_HOST" \
PGPORT="$UNKNOWN_COMMIT_PROXY_PORT" \
PGSSLMODE=disable \
PGGSSENCMODE=disable \
psql -X -v ON_ERROR_STOP=1 -U postgres -d "$POSTGRES_DB" -A -t \
  -c "$unknown_sql" >"$work/unknown.unacknowledged.out" 2>"$work/unknown.unacknowledged.err"
unknown_status=$?
set -e
if [ "$unknown_status" -eq 0 ]; then
  echo 'unknown-commit invocation unexpectedly received a successful response' >&2
  exit 1
fi
if [ -s "$work/unknown.unacknowledged.out" ]; then
  cat "$work/unknown.unacknowledged.out" >&2
  echo 'unknown-commit invocation received query or COMMIT response bytes' >&2
  exit 1
fi
unknown_committed="$(psql_base -A -t -c "SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.atomic_results WHERE principal_id='principal.concurrent.unknown'")"
if [ "$unknown_committed" -ne 1 ]; then
  cat "$work/unknown.unacknowledged.err" >&2
  echo "unacknowledged mutation was not durable: $unknown_committed" >&2
  exit 1
fi
resolve_sql w2cpay_fa_exact_v2_unknown unknown |
  psql_base -A -t >"$work/unknown.resolve.out" 2>"$work/unknown.resolve.err"
if ! grep -q '^200|EXACT_REPLAY|' "$work/unknown.resolve.out"; then
  cat "$work/unknown.resolve.err" >&2
  echo 'fresh Resolve did not recover the durable unknown-commit result' >&2
  exit 1
fi
unknown_expected_digest="$(psql_base -A -t -c "SELECT encode(sha256(response_raw),'hex') FROM public.exact_result_concurrency_fixture WHERE fixture_name='unknown'")"
unknown_resolved_digest="$(cut -d'|' -f3 "$work/unknown.resolve.out" | tail -n 1)"
if [ "$unknown_resolved_digest" != "$unknown_expected_digest" ]; then
  echo 'unknown-commit Resolve did not return the original response bytes' >&2
  exit 1
fi
unknown_expected_receipt_digest="$(psql_base -A -t -c "SELECT encode(sha256(receipt_raw),'hex') FROM public.exact_result_concurrency_fixture WHERE fixture_name='unknown'")"
unknown_resolved_receipt_digest="$(cut -d'|' -f4 "$work/unknown.resolve.out" | tail -n 1)"
if [ "$unknown_resolved_receipt_digest" != "$unknown_expected_receipt_digest" ]; then
  echo 'unknown-commit Resolve did not return the original signed receipt bytes' >&2
  exit 1
fi
unknown_counts="$(psql_base -A -t -c "SELECT
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys WHERE principal_id='principal.concurrent.unknown')::text || '|' ||
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.atomic_results WHERE principal_id='principal.concurrent.unknown')::text || '|' ||
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions WHERE state_namespace='floor.concurrent.unknown')::text")"
if [ "$unknown_counts" != '1|1|2' ]; then
  echo "unknown-commit replay executed more than one transition: $unknown_counts" >&2
  exit 1
fi

# Distinct idempotency keys race one authoritative checkpoint. Lock order is
# independent key barrier -> slot -> common namespace row, so exactly one CAS
# commits and the losing slot is rolled back with no orphan reservation.
set +e
prepare_sql w2cpay_fa_exact_v2_cas cas-a |
  psql_base -A -t >"$work/cas.a.out" 2>"$work/cas.a.err" &
cas_a_pid=$!
prepare_sql w2cpay_fa_exact_v2_cas cas-b |
  psql_base -A -t >"$work/cas.b.out" 2>"$work/cas.b.err" &
cas_b_pid=$!
wait "$cas_a_pid"; cas_a_status=$?
wait "$cas_b_pid"; cas_b_status=$?
set -e
cas_successes=0
[ "$cas_a_status" -eq 0 ] && cas_successes=$((cas_successes + 1))
[ "$cas_b_status" -eq 0 ] && cas_successes=$((cas_successes + 1))
cas_conflicts="$(grep -h -c 'STATE_CAS_CONFLICT' "$work"/cas.*.err | awk '{s+=$1} END {print s+0}')"
if [ "$cas_successes" -ne 1 ] || [ "$cas_conflicts" -ne 1 ]; then
  cat "$work"/cas.*.out "$work"/cas.*.err >&2
  echo "competing CAS mismatch successes=$cas_successes conflicts=$cas_conflicts" >&2
  exit 1
fi
cas_counts="$(psql_base -A -t -c "SELECT
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys WHERE principal_id='principal.concurrent.cas')::text || '|' ||
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.atomic_results WHERE principal_id='principal.concurrent.cas')::text || '|' ||
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions WHERE state_namespace='floor.concurrent.cas')::text")"
if [ "$cas_counts" != '1|1|2' ]; then
  echo "competing CAS left a partial reservation: $cas_counts" >&2
  exit 1
fi

echo 'FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_CONCURRENCY_OK|1'
