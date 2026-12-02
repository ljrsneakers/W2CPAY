#!/usr/bin/env bash
# govet-check.sh — run `go vet ./...` and fail only on findings NOT in the
# baseline (tests/ci/govet-baseline.txt). This closes the whole-repo vet gap
# while tolerating pre-existing debt that lives in out-of-scope code.
#
# Runs anywhere a Go toolchain is present: inside the one-shot golang container
# used by tests/ci/run.sh, or natively on a CI runner. Working directory is
# resolved from the script location, so it may be invoked from anywhere.
set -euo pipefail

cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
BASELINE="tests/ci/govet-baseline.txt"
[[ -f "$BASELINE" ]] || { echo "govet-check: missing $BASELINE" >&2; exit 2; }

# Normalization MUST stay identical to the header of govet-baseline.txt.
normalize() { sed -E 's/:[0-9]+:[0-9]+:/:LINE:COL:/; s/line [0-9]+/line N/g'; }

live="$(mktemp)"; base="$(mktemp)"
trap 'rm -f "$live" "$base"' EXIT

# `go vet` exits non-zero when it reports findings; that is EXPECTED and the findings
# themselves drive the verdict. But a non-zero exit with NO parseable `.go:line:col:`
# findings means a toolchain/module failure (bad go.mod, missing toolchain, vet infra
# error) — NOT a clean run — and must never be swallowed into a vacuous PASS. So capture
# rc + raw separately and distinguish: findings present → diff against baseline; rc!=0 且
# 解析不出任何 finding → 工具链失败 → 大声 FAIL(exit 3),绝不空过。
set +e
vet_raw="$(go vet ./... 2>&1)"; vet_rc=$?
set -e
printf '%s\n' "$vet_raw" | grep -E '\.go:[0-9]+:[0-9]+: ' | normalize | LC_ALL=C sort -u > "$live" || true
if [[ $vet_rc -ne 0 && ! -s "$live" ]]; then
  echo "govet-check: FAIL — 'go vet ./...' exited $vet_rc but produced no parseable findings" >&2
  echo "  (toolchain/module failure, not a clean vet run — refusing to pass vacuously)." >&2
  printf '%s\n' "$vet_raw" | sed 's/^/  | /' >&2
  exit 3
fi
grep -vE '^[[:space:]]*(#|$)' "$BASELINE" | LC_ALL=C sort -u > "$base"

new="$(comm -23 "$live" "$base" || true)"
gone="$(comm -13 "$live" "$base" || true)"

if [[ -n "$gone" ]]; then
  echo "govet-check: NOTE — baseline entries no longer reported (fixed?); trim the baseline:"
  printf '%s\n' "$gone" | sed 's/^/  - /'
fi
if [[ -n "$new" ]]; then
  echo "govet-check: FAIL — new go vet findings beyond the baseline:" >&2
  printf '%s\n' "$new" | sed 's/^/  + /' >&2
  exit 1
fi
echo "govet-check: PASS — no new go vet findings ($(wc -l < "$base" | tr -d ' ') baselined)"
