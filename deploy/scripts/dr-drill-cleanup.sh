#!/usr/bin/env bash
set -Eeuo pipefail
[[ $# -eq 3 || $# -eq 4 ]] || { echo "Usage: $0 TARGET_DATABASE RUN_ID EVIDENCE_FILE [RUN_STATE_FILE]" >&2; exit 2; }
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"; target="$1"; run_id="$2"; evidence="$3"
source "$repo_dir/deploy/scripts/evidence-kv-lib.sh"
[[ "${W2CPAY_DR_DRILL_CLEANUP_CONFIRM:-}" == "DROP_DR_DRILL:$target:$run_id" ]] || { echo "Explicit cleanup confirmation required." >&2; exit 2; }
[[ "$target" =~ ^[a-z0-9_]{1,63}$ && "$run_id" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]] || exit 2
compose=(docker compose --file "$repo_dir/docker-compose.yml"); [[ -r "${W2CPAY_ENV_FILE:-$repo_dir/.env}" ]] && compose+=(--env-file "${W2CPAY_ENV_FILE:-$repo_dir/.env}")
primary="$("${compose[@]}" config | awk '$1=="POSTGRES_DB:"{gsub(/"/,"",$2);print $2;exit}')"; [[ "$target" != "$primary" ]] || { echo "Primary cleanup refused." >&2; exit 1; }
key="${W2CPAY_DR_DRILL_SIGNING_PUBLIC_KEY_FILE:?}"; key_sha256="${W2CPAY_DR_DRILL_SIGNING_PUBLIC_KEY_SHA256:?}"; sig="$evidence.sig"; tmp="$(mktemp -d)"; trap 'rm -rf -- "$tmp"' EXIT
[[ "$key_sha256" =~ ^[0-9a-f]{64}$ && -f "$key" && ! -L "$key" && -r "$key" ]] || { echo "Pinned cleanup verification key is invalid." >&2; exit 1; }
exec {key_fd}<"$key"; cp "/proc/self/fd/$key_fd" "$tmp/public-key"; exec {key_fd}<&-
[[ "$(sha256sum "$tmp/public-key" | awk '{print $1}')" == "$key_sha256" ]] || { echo "Cleanup verification key does not match its pin." >&2; exit 1; }
[[ -f "$evidence" && ! -L "$evidence" && -f "$sig" && ! -L "$sig" ]] || exit 1
exec {fd}<"$evidence"; cp "/proc/self/fd/$fd" "$tmp/evidence"; exec {fd}<&-
exec {sig_fd}<"$sig"; cp "/proc/self/fd/$sig_fd" "$tmp/evidence.sig"; exec {sig_fd}<&-
openssl dgst -sha256 -verify "$tmp/public-key" -signature "$tmp/evidence.sig" "$tmp/evidence" >/dev/null || exit 1
value(){ w2cpay_evidence_value "$tmp/evidence" "$1"; }
format="$(value format)"; result="$(value result)"; evidence_disposition="$(value runtime_disposition)"
v3_keys=$'format\ndrill_run_id\ntarget_database\ncompleted_at_epoch\nresult\nbackup_id\nbackup_completed_at\nbackup_sha256\nmigrations_tree_sha256\nschema_version\nmanifest_root_sha256\ntotal_rows\nexpected_chunks\nbuilt_chunks\nstaged_domains\nremaining_chunks\nmanifest_state\nobserved_rpo_seconds\nobserved_rto_seconds\napproved\nruntime_disposition'
failure_v2_keys=$'format\ndrill_run_id\ntarget_database\nresult\napproved\nruntime_disposition\nrun_state_sha256'
if [[ "$format" == w2cpay-dr-drill-evidence-v3 ]]; then
  w2cpay_evidence_require_schema "$tmp/evidence" "$v3_keys" 4096 || { echo "Non-canonical cleanup evidence." >&2; exit 1; }
elif [[ "$format" == w2cpay-dr-drill-failure-v2 ]]; then
  w2cpay_evidence_require_schema "$tmp/evidence" "$failure_v2_keys" 2048 || { echo "Non-canonical failure evidence." >&2; exit 1; }
else
  # Legacy V2/V1 artifacts are evidence-only and cannot authorize deletion.
  echo "Legacy evidence cannot authorize cleanup." >&2; exit 1
fi
[[ "$(value target_database)" == "$target" && "$(value drill_run_id)" == "$run_id" && "$(value approved)" == false ]] || { echo "Evidence does not authorize this cleanup target." >&2; exit 1; }
early_cleanup=0
if [[ "$format|$result|$evidence_disposition" == 'w2cpay-dr-drill-failure-v2|FAIL|UNKNOWN' ]]; then
  [[ $# -eq 4 ]] || { echo "Authenticated run state is required for pre-marker cleanup." >&2; exit 1; }
  run_state="$4"; run_state_sig="$run_state.sig"
  [[ -f "$run_state" && ! -L "$run_state" && -f "$run_state_sig" && ! -L "$run_state_sig" ]] || exit 1
  exec {state_fd}<"$run_state"; cp "/proc/self/fd/$state_fd" "$tmp/run-state"; exec {state_fd}<&-
  exec {state_sig_fd}<"$run_state_sig"; cp "/proc/self/fd/$state_sig_fd" "$tmp/run-state.sig"; exec {state_sig_fd}<&-
  openssl dgst -sha256 -verify "$tmp/public-key" -signature "$tmp/run-state.sig" "$tmp/run-state" >/dev/null || exit 1
  run_state_keys=$'format\ndrill_run_id\ntarget_database\nprimary_database\nreserved_at_epoch\ntarget_absent_at_reservation\napproved'
  w2cpay_evidence_require_schema "$tmp/run-state" "$run_state_keys" 2048 || { echo "Non-canonical run state." >&2; exit 1; }
  state_value(){ w2cpay_evidence_value "$tmp/run-state" "$1"; }
  [[ "$(state_value format)" == w2cpay-dr-drill-run-state-v1 && "$(state_value drill_run_id)" == "$run_id" && "$(state_value target_database)" == "$target" && "$(state_value primary_database)" == "$primary" && "$(state_value target_absent_at_reservation)" == true && "$(state_value approved)" == false ]] || { echo "Run state does not authorize this cleanup target." >&2; exit 1; }
  [[ "$(value run_state_sha256)" == "$(sha256sum "$tmp/run-state" | awk '{print $1}')" ]] || { echo "Failure evidence is not bound to run state." >&2; exit 1; }
  early_cleanup=1
elif [[ "$format|$result|$evidence_disposition" != 'w2cpay-dr-drill-evidence-v3|PASS|RESTORE_CANDIDATE' ]]; then
  echo "Evidence does not authorize this cleanup target." >&2; exit 1
fi
marker_schema="$("${compose[@]}" exec -T postgres psql -X -Atq -U "${W2CPAY_POSTGRES_USER:-w2cpay_owner}" -d "$target" -c "SELECT (to_regclass('infra.runtime_disposition_v1') IS NOT NULL AND to_regclass('infra.restore_markers_v1') IS NOT NULL)::int")"
if [[ "$marker_schema" == 1 ]]; then
  facts="$("${compose[@]}" exec -T postgres psql -X -Atq -U "${W2CPAY_POSTGRES_USER:-w2cpay_owner}" -d "$target" -v r="$run_id" -c "SELECT d.disposition||'|'||count(m.id) FROM infra.runtime_disposition_v1 d LEFT JOIN infra.restore_markers_v1 m ON m.restore_run_id=:'r'::uuid WHERE d.singleton GROUP BY d.disposition")"
else
  facts=NO_MARKER_SCHEMA
fi
if (( early_cleanup )); then
  [[ "$facts" == 'NO_MARKER_SCHEMA' || "$facts" == 'RESTORE_CANDIDATE|1' || "$facts" == 'LIVE|0' ]] || { echo "Database facts contradict early drill cleanup." >&2; exit 1; }
else
  [[ "$facts" == 'RESTORE_CANDIDATE|1' ]] || { echo "Database facts do not match isolated drill evidence." >&2; exit 1; }
fi
"${compose[@]}" exec -T postgres psql -X -q -U "${W2CPAY_POSTGRES_USER:-w2cpay_owner}" -d postgres -v n="$target" <<'SQL'
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=:'n' AND pid<>pg_backend_pid();
SELECT format('DROP DATABASE %I', :'n')
\gexec
SQL
echo "Isolated DR drill database removed: $target"
