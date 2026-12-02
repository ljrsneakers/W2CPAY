#!/usr/bin/env bash
set -Eeuo pipefail

source_repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
restore_verify="$source_repo/deploy/postgres/restore-verify.sh"
v25_audit="$source_repo/tests/sql/025_tron_finality_capability_boundary.sql"
v27_audit="$source_repo/tests/sql/030_tron_dual_source_discovery_capability_boundary.sql"
v29_audit="$source_repo/tests/sql/035_reconciler_capability_boundary.sql"
v27_fixture="$source_repo/tests/sql/029_tron_dual_source_discovery_security.sql"
v27_down="$source_repo/migrations/000027_tron_dual_source_discovery.down.sql"
compose_file="$source_repo/docker-compose.yml"

fail() {
  echo "SECURITY TEST FAILED: $*" >&2
  exit 1
}

for required_file in \
  "$restore_verify" \
  "$v25_audit" \
  "$v27_audit" \
  "$v29_audit" \
  "$v27_fixture" \
  "$v27_down" \
  "$compose_file"
do
  [[ -r "$required_file" ]] ||
    fail "required v27 restore capability file is missing: $required_file"
done

v25_target='--file=/opt/w2cpay/tests/025_tron_finality_capability_boundary.sql'
v29_target='--file=/opt/w2cpay/tests/035_reconciler_capability_boundary.sql'

grep -Fq -- "$v25_target" "$restore_verify" ||
  fail "restore verification no longer runs the retained v25 finality audit"
grep -Fq -- "$v29_target" "$restore_verify" ||
  fail "restore verification does not run the current v29 reconciler audit"

v25_line="$(
  grep -nF -- "$v25_target" "$restore_verify" | cut -d: -f1
)"
v29_line="$(
  grep -nF -- "$v29_target" "$restore_verify" | cut -d: -f1
)"
[[ "$v25_line" =~ ^[0-9]+$ && "$v29_line" =~ ^[0-9]+$ &&
   "$v25_line" -lt "$v29_line" ]] ||
  fail "the retained finality audit must precede the v29 reconciler audit"

for destructive_name in \
  '027_chain_discovery_security.sql' \
  '028_tron_shadow_discovery_capability_boundary.sql' \
  '029_tron_dual_source_discovery_security.sql' \
  '030_tron_dual_source_discovery_capability_boundary.sql'
do
  if grep -Fq -- "$destructive_name" "$restore_verify"; then
    fail "restore verification invokes destructive fixture $destructive_name"
  fi
done

grep -Fq -- '[ "$migration_state" != "29:clean" ]' "$restore_verify" ||
  fail "restore verification does not require exact clean v29"
if grep -Eq -- \
  '\[ "\$migration_state" != "(25|26|27|28):clean" \]' \
  "$restore_verify"; then
  fail "restore verification still accepts an older exact schema boundary"
fi

grep -Eq -- \
  'min\(version\)[[:space:]]+NOT BETWEEN 25 AND 29' \
  "$v25_audit" ||
  fail "the reusable v25 finality audit does not accept clean v29"
grep -Fq -- 'SET TRANSACTION READ ONLY;' "$v25_audit" ||
  fail "the retained v25 finality audit is not read-only"
grep -Fq -- 'SET TRANSACTION READ ONLY;' "$v27_audit" ||
  fail "the v27 dual-discovery audit is not read-only"
grep -Fq -- 'min(version) <> 27' "$v27_audit" ||
  fail "the v27 dual-discovery audit lacks its exact version gate"
grep -Fq -- 'SET TRANSACTION READ ONLY;' "$v29_audit" ||
  fail "the v29 reconciler capability audit is not read-only"
grep -Fq -- 'min(version) <> 29' "$v29_audit" ||
  fail "the v29 reconciler capability audit lacks its exact version gate"

if grep -Eq -- \
  '^[[:space:]]*(INSERT[[:space:]]+INTO|UPDATE[[:space:]]+[[:alnum:]_."]+[[:space:]]+SET|DELETE[[:space:]]+FROM|TRUNCATE[[:space:]]|COPY[[:space:]]+[[:alnum:]_."]+[[:space:]]+FROM|CREATE[[:space:]]+(TABLE|FUNCTION|PROCEDURE|SCHEMA|ROLE)|ALTER[[:space:]]+(TABLE|ROLE)|DROP[[:space:]])' \
  "$v27_audit"; then
  fail "the v27 restore audit contains a persistent mutation statement"
fi

for required_audit_guard in \
  'chain.chain_discovery_cohorts' \
  'chain.chain_dual_discovery_batches' \
  'chain.chain_dual_discovery_block_observations' \
  'chain.chain_dual_discovery_event_observations' \
  'chain.chain_dual_discovery_event_decisions' \
  'chain.chain_dual_discovery_conflict_witnesses' \
  'chain.list_tron_discovery_targets_v2' \
  'chain.claim_tron_discovery_window_v2' \
  'chain.commit_tron_discovery_window_v2' \
  'chain.fail_tron_discovery_window_v2' \
  'replay_scope_fingerprint_sha256' \
  'result_has_committed_history' \
  'uq_dual_discovery_committed_scope' \
  'uq_dual_discovery_committed_comparison' \
  'ix_dual_discovery_committed_source_a_solidified' \
  'ix_dual_discovery_committed_source_b_solidified' \
  'ix_dual_block_observation_height_hash' \
  'cursor_baseline_conflict' \
  'source_finality_conflict' \
  'SOURCE_A_HISTORICAL_SOLIDIFIED_HASH_DRIFT' \
  'SOURCE_A_HISTORICAL_BLOCK_HASH_DRIFT' \
  'SOURCE_B_HISTORICAL_BLOCK_HASH_DRIFT' \
  'ORDER BY locked_height.block_number' \
  'v_conflict_latch_guard_position' \
  'v_conflict_latch_position' \
  'v_first_batch_insert_position' \
  'leased_independence_checked_at' \
  'BASELINE_HASH_MISMATCH' \
  'REORG_SUSPECTED' \
  'chain.claim_chain_finality_probes_v1' \
  'w2cpay_finality_attestor' \
  'payments.payment_allocations' \
  'infra.outbox_events' \
  'RECORDED_CONFLICT' \
  'DISPUTED'
do
  grep -Fq -- "$required_audit_guard" "$v27_audit" ||
    fail "v27 read-only audit lost required boundary: $required_audit_guard"
done

for required_down_guard in \
  'LOCK TABLE' \
  'IN ACCESS EXCLUSIVE MODE' \
  'chain.chain_discovery_cohorts' \
  'chain.chain_dual_discovery_batches' \
  'chain.chain_dual_discovery_block_observations' \
  'chain.chain_dual_discovery_event_observations' \
  'chain.chain_dual_discovery_event_decisions' \
  'chain.chain_dual_discovery_conflict_witnesses' \
  'discovery_contract_version = 2' \
  "ERRCODE = '55000'"
do
  grep -Fq -- "$required_down_guard" "$v27_down" ||
    fail "v27 down migration lost evidence guard: $required_down_guard"
done

if grep -Eq -- \
  '^[[:space:]]*(DELETE[[:space:]]+FROM|TRUNCATE[[:space:]])[[:space:]]+chain\.(chain_dual_discovery|chain_discovery_cohorts)' \
  "$v27_down"; then
  fail "v27 down migration deletes discovery configuration or evidence"
fi

python_bin="${W2CPAY_TEST_PYTHON:-}"
if [[ -z "$python_bin" ]]; then
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import pathlib, sys' >/dev/null 2>&1; then
      python_bin="$candidate"
      break
    fi
  done
fi
[[ -n "$python_bin" ]] ||
  fail "set W2CPAY_TEST_PYTHON to a working Python 3 executable"

"$python_bin" - "$compose_file" <<'PY'
import pathlib
import sys


def fail(message):
    raise SystemExit(f"SECURITY TEST FAILED: {message}")


compose = pathlib.Path(sys.argv[1]).read_text()
start = compose.find("\n  restore-verify-tool:\n")
end = compose.find("\n  nginx:\n", start)
if start < 0 or end < 0:
    fail("restore-verify-tool is missing from the tools profile")
service = compose[start:end]

expected_source = (
    "source: ./tests/sql/"
    "035_reconciler_capability_boundary.sql"
)
expected_target = (
    "target: /opt/w2cpay/tests/"
    "035_reconciler_capability_boundary.sql"
)
source_pos = service.find(expected_source)
target_pos = service.find(expected_target, source_pos)
readonly_pos = service.find("read_only: true", target_pos)
if source_pos < 0 or target_pos < 0:
    fail("restore-verify-tool does not mount SQL035")
if readonly_pos < 0 or readonly_pos > target_pos + 200:
    fail("SQL035 mount is not read-only")

for forbidden in (
    "027_chain_discovery_security.sql",
    "028_tron_shadow_discovery_capability_boundary.sql",
    "029_tron_dual_source_discovery_security.sql",
    "030_tron_dual_source_discovery_capability_boundary.sql",
):
    if forbidden in service:
        fail(f"restore-verify-tool mounts forbidden discovery SQL: {forbidden}")
PY

bash -n "$restore_verify"
bash -n "$source_repo/tests/deploy/005_restore_v27_capability_gate.sh"

echo "005_restore_v27_capability_gate.sh: PASS"
