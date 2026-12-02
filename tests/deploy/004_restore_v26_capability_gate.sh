#!/usr/bin/env bash
set -Eeuo pipefail

source_repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
restore_verify="$source_repo/deploy/postgres/restore-verify.sh"
v25_audit="$source_repo/tests/sql/025_tron_finality_capability_boundary.sql"
v26_audit="$source_repo/tests/sql/028_tron_shadow_discovery_capability_boundary.sql"
v29_audit="$source_repo/tests/sql/035_reconciler_capability_boundary.sql"
v26_down="$source_repo/migrations/000026_tron_shadow_discovery.down.sql"
compose_file="$source_repo/docker-compose.yml"

fail() {
  echo "SECURITY TEST FAILED: $*" >&2
  exit 1
}

for required_file in \
  "$restore_verify" \
  "$v25_audit" \
  "$v26_audit" \
  "$v29_audit" \
  "$v26_down" \
  "$compose_file"
do
  [[ -r "$required_file" ]] ||
    fail "required restore capability file is missing: $required_file"
done

grep -Fq -- \
  '--file=/opt/w2cpay/tests/025_tron_finality_capability_boundary.sql' \
  "$restore_verify" ||
  fail "restore verification no longer runs the preserved v25 finality audit"
grep -Fq -- \
  '--file=/opt/w2cpay/tests/035_reconciler_capability_boundary.sql' \
  "$restore_verify" ||
  fail "restore verification does not run the current v29 reconciler audit"

v25_line="$(
  grep -nF -- \
    '--file=/opt/w2cpay/tests/025_tron_finality_capability_boundary.sql' \
    "$restore_verify" | cut -d: -f1
)"
v29_line="$(
  grep -nF -- \
    '--file=/opt/w2cpay/tests/035_reconciler_capability_boundary.sql' \
    "$restore_verify" | cut -d: -f1
)"
[[ "$v25_line" =~ ^[0-9]+$ && "$v29_line" =~ ^[0-9]+$ &&
   "$v25_line" -lt "$v29_line" ]] ||
  fail "v25 finality audit must precede the v29 reconciler audit"

for forbidden_name in \
  '027_chain_discovery_security.sql' \
  '028_tron_shadow_discovery_capability_boundary.sql'
do
  if grep -Fq -- "$forbidden_name" "$restore_verify"; then
    fail "restore verification invokes forbidden historical SQL $forbidden_name"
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
  fail "the reusable v25 capability audit does not accept clean v29"
grep -Fq -- 'SET TRANSACTION READ ONLY;' "$v25_audit" ||
  fail "the v25 finality capability audit is not read-only"
grep -Fq -- 'SET TRANSACTION READ ONLY;' "$v26_audit" ||
  fail "the v26 discovery capability audit is not read-only"
grep -Fq -- 'min(version) <> 26' "$v26_audit" ||
  fail "the v26 discovery capability audit lacks its exact version gate"
grep -Fq -- 'SET TRANSACTION READ ONLY;' "$v29_audit" ||
  fail "the v29 reconciler capability audit is not read-only"
grep -Fq -- 'min(version) <> 29' "$v29_audit" ||
  fail "the v29 reconciler capability audit lacks its exact version gate"

if grep -Eq -- \
  '^[[:space:]]*(INSERT[[:space:]]+INTO|UPDATE[[:space:]]+[[:alnum:]_."]+[[:space:]]+SET|DELETE[[:space:]]+FROM|TRUNCATE[[:space:]]|CREATE[[:space:]]+(TABLE|FUNCTION|PROCEDURE|SCHEMA|ROLE)|ALTER[[:space:]]+(TABLE|ROLE)|DROP[[:space:]])' \
  "$v26_audit"; then
  fail "the v26 restore audit contains a persistent mutation statement"
fi

for required_guard in \
  'LOCK TABLE' \
  'IN ACCESS EXCLUSIVE MODE' \
  'chain.chain_scan_cursors' \
  'chain.chain_discovery_batches' \
  'transaction_state.discovery_contract_version IS NOT NULL' \
  "ERRCODE = '55000'" \
  'refusing to remove configured or persisted TRON discovery evidence'
do
  grep -Fq -- "$required_guard" "$v26_down" ||
    fail "v26 down migration lost evidence guard: $required_guard"
done

python_bin="${W2CPAY_TEST_PYTHON:-}"
if [[ -z "$python_bin" ]]; then
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import json, pathlib, sys' >/dev/null 2>&1; then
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
):
    if forbidden in service:
        fail(f"restore-verify-tool mounts forbidden historical SQL: {forbidden}")
PY

echo "004_restore_v26_capability_gate.sh: PASS"
