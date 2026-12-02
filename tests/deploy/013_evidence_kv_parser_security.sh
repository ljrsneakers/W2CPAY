#!/usr/bin/env bash
set -Eeuo pipefail
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$repo/deploy/scripts/evidence-kv-lib.sh"
tmp="$(mktemp -d)"; trap 'rm -rf -- "$tmp"' EXIT
fail(){ echo "013_evidence_kv_parser_security.sh: FAIL: $*" >&2; exit 1; }
keys=$'format\nid\nnote'
printf 'format=v1\nid=abc\nnote=value=with=equals\n' >"$tmp/good"
w2cpay_evidence_require_schema "$tmp/good" "$keys" 128 || fail 'canonical evidence rejected'
[[ "$(w2cpay_evidence_value "$tmp/good" note)" == 'value=with=equals' ]] || fail 'value was truncated at equals'

printf 'format=v1\nid=abc\nid=shadow\nnote=x\n' >"$tmp/duplicate"
! w2cpay_evidence_require_schema "$tmp/duplicate" "$keys" 128 || fail 'duplicate key accepted'
printf 'format=v1\nid=abc\nunknown=x\nnote=x\n' >"$tmp/unknown"
! w2cpay_evidence_require_schema "$tmp/unknown" "$keys" 128 || fail 'unknown key accepted'
printf 'format=v1\nnote=x\nid=abc\n' >"$tmp/reordered"
! w2cpay_evidence_require_schema "$tmp/reordered" "$keys" 128 || fail 'non-canonical key order accepted'
printf 'format=v1\r\nid=abc\r\nnote=x\r\n' >"$tmp/crlf"
! w2cpay_evidence_require_schema "$tmp/crlf" "$keys" 128 || fail 'CRLF/control bytes accepted'
printf 'format=v1\nid=abc\nnote=x' >"$tmp/no-final-lf"
! w2cpay_evidence_require_schema "$tmp/no-final-lf" "$keys" 128 || fail 'unterminated final line accepted'
printf 'format=v1\nid=abc\nnote=x\nextra-padding-that-exceeds-bound\n' >"$tmp/large"
! w2cpay_evidence_require_schema "$tmp/large" "$keys" 16 || fail 'oversize evidence accepted'
ln -s "$tmp/good" "$tmp/link"
! w2cpay_evidence_require_schema "$tmp/link" "$keys" 128 || fail 'symlink accepted'

cleanup="$repo/deploy/scripts/dr-drill-cleanup.sh"
gate="$repo/deploy/scripts/production-release-gate.sh"
grep -Fq 'Legacy evidence cannot authorize cleanup.' "$cleanup" || fail 'legacy cleanup downgrade remains enabled'
grep -Fq 'W2CPAY_DR_DRILL_SIGNING_PUBLIC_KEY_SHA256' "$cleanup" || fail 'cleanup trust root is not pinned'
grep -Fq '/proc/self/fd/$key_fd' "$cleanup" || fail 'cleanup verification key is TOCTOU mutable'
grep -Fq '"$tmp/evidence.sig" "$tmp/evidence"' "$cleanup" || fail 'cleanup signature is not frozen with evidence'
grep -Fq '"$tmp/run-state.sig" "$tmp/run-state"' "$cleanup" || fail 'run-state signature is not frozen with evidence'
grep -Fq 'w2cpay_evidence_require_schema "$manifest"' "$gate" || fail 'release manifest schema is not closed'
grep -Fq 'w2cpay_evidence_require_schema "$drill"' "$gate" || fail 'drill evidence schema is not closed'
grep -Fq 'cp -- "/proc/self/fd/$signature_fd" "$frozen_signature"' "$gate" || fail 'release detached signatures remain TOCTOU mutable'
grep -Fq 'freeze_file "$evidence_public_key" "$tmp_dir/release-public-key"' "$gate" || fail 'release verification key remains TOCTOU mutable'
grep -Fq 'freeze_file "$drill_public_key" "$tmp_dir/drill-public-key"' "$gate" || fail 'drill verification key remains TOCTOU mutable'
grep -Fq 'freeze_file "$activation_export" "$tmp_dir/activation-export"' "$gate" || fail 'activation evidence remains TOCTOU mutable'
grep -Fq 'freeze_file "$activation_service" "$tmp_dir/activation-service"' "$gate" || fail 'activation verifier service remains TOCTOU mutable'
grep -Fq 'freeze_file "$release_summary_service" "$tmp_dir/release-summary-service"' "$gate" || fail 'release summary service remains TOCTOU mutable'
grep -Fq 'gate_now_epoch="$(date -u +%s)"' "$gate" || fail 'release freshness uses inconsistent clock reads'
grep -Fq 'for numeric_key in total_rows expected_chunks built_chunks' "$gate" || fail 'signed drill counters are not type checked'
echo '013_evidence_kv_parser_security.sh: PASS'
