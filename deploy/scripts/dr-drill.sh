#!/usr/bin/env bash
set -Eeuo pipefail
[[ $# -eq 3 ]] || { echo "Usage: $0 BACKUP.dump.enc TARGET_DATABASE RUN_ID" >&2; exit 2; }
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
backup_file="$1"; target_database="$2"; run_id="$3"
drill_started_epoch="$(date -u +%s)"
env_file="${W2CPAY_ENV_FILE:-$repo_dir/.env}"
state_dir="${W2CPAY_DR_DRILL_STATE_DIR:-$repo_dir/deploy/state/dr-drills}"
evidence_file="${W2CPAY_DR_DRILL_EVIDENCE_FILE:-$state_dir/$run_id.evidence}"
signing_key="${W2CPAY_DR_DRILL_SIGNING_PRIVATE_KEY_FILE:-$repo_dir/deploy/secrets/dr_drill_signing_private.pem}"
preserve_on_failure="${W2CPAY_DR_DRILL_PRESERVE_ON_FAILURE:-1}"
compose=(docker compose --file "$repo_dir/docker-compose.yml"); [[ -r "$env_file" ]] && compose+=(--env-file "$env_file")
die(){ echo "DR drill: BLOCKED: $*" >&2; exit 1; }
[[ "$target_database" =~ ^[a-z0-9_]{1,63}$ ]] || die "invalid target database"
[[ "$run_id" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]] || die "invalid run ID"
[[ "$preserve_on_failure" == 0 || "$preserve_on_failure" == 1 ]] || die "invalid failure preservation policy"
build_batch="${W2CPAY_DR_DRILL_BUILD_BATCH_SIZE:-100}"; [[ "$build_batch" =~ ^[0-9]+$ && "$build_batch" -ge 1 && "$build_batch" -le 1000 ]] || die "build batch must be 1..1000"
max_build_cycles="${W2CPAY_DR_DRILL_MAX_BUILD_CYCLES:-100000}"; [[ "$max_build_cycles" =~ ^[1-9][0-9]*$ ]] || die "invalid build cycle limit"
max_rpo_seconds="${W2CPAY_DR_DRILL_MAX_RPO_SECONDS:-86400}"; max_rto_seconds="${W2CPAY_DR_DRILL_MAX_RTO_SECONDS:-3600}"
[[ "$max_rpo_seconds" =~ ^[1-9][0-9]*$ && "$max_rto_seconds" =~ ^[1-9][0-9]*$ ]] || die "RPO/RTO limits must be positive integers"
mark_timeout="${W2CPAY_DR_DRILL_MARK_TIMEOUT_SECONDS:-900}"; stage_timeout="${W2CPAY_DR_DRILL_STAGE_TIMEOUT_SECONDS:-3600}"; build_timeout="${W2CPAY_DR_DRILL_BUILD_TIMEOUT_SECONDS:-300}"; finalize_timeout="${W2CPAY_DR_DRILL_FINALIZE_TIMEOUT_SECONDS:-300}"; verify_timeout="${W2CPAY_DR_DRILL_VERIFY_TIMEOUT_SECONDS:-7200}"; status_timeout="${W2CPAY_DR_DRILL_STATUS_TIMEOUT_SECONDS:-30}"
for timeout_value in "$mark_timeout" "$stage_timeout" "$build_timeout" "$finalize_timeout" "$verify_timeout" "$status_timeout"; do [[ "$timeout_value" =~ ^[0-9]+$ && "$timeout_value" -ge 10 && "$timeout_value" -le 7200 ]] || die "command timeout must be 10..7200 seconds"; done
[[ -f "$signing_key" && ! -L "$signing_key" && -r "$signing_key" ]] || die "independent drill signing key unavailable"
command -v jq >/dev/null || die "jq is required"
mkdir -p "$state_dir"; [[ ! -L "$state_dir" && -d "$state_dir" ]] || die "unsafe drill state directory"; chmod 0700 "$state_dir"
[[ ! -e "$state_dir/$run_id.lock" && ! -e "$evidence_file" && ! -e "$evidence_file.sig" ]] || die "run ID was already used"
mkdir "$state_dir/$run_id.lock"; chmod 0700 "$state_dir/$run_id.lock"

primary_database="$("${compose[@]}" config | awk '$1=="POSTGRES_DB:"{gsub(/"/,"",$2);print $2;exit}')"
[[ "$target_database" != "$primary_database" ]] || die "primary database is never a DR drill target"
exists="$("${compose[@]}" exec -T postgres psql -X -Atq -U "${W2CPAY_POSTGRES_USER:-w2cpay_owner}" -d postgres -v n="$target_database" -c "SELECT count(*) FROM pg_database WHERE datname=:'n'")"
[[ "$exists" == 0 ]] || die "drill target database already exists"

# Authenticate the exact non-primary target before restore.sh can create it.
# This reservation is required to clean a target that fails before migrations
# have installed the database-resident restore marker.
run_state="$state_dir/$run_id.run-state"
printf 'format=w2cpay-dr-drill-run-state-v1\ndrill_run_id=%s\ntarget_database=%s\nprimary_database=%s\nreserved_at_epoch=%s\ntarget_absent_at_reservation=true\napproved=false\n' \
  "$run_id" "$target_database" "$primary_database" "$(date -u +%s)" >"$run_state.partial"
openssl dgst -sha256 -sign "$signing_key" -out "$run_state.sig.partial" "$run_state.partial"
chmod 0400 "$run_state.partial" "$run_state.sig.partial"
mv "$run_state.sig.partial" "$run_state.sig"; mv "$run_state.partial" "$run_state"
run_state_sha256="$(sha256sum "$run_state" | awk '{print $1}')"

core_services=(api worker watcher rate-ingestor matcher reconciler)
before_services="$(for s in "${core_services[@]}"; do printf '%s=%s\n' "$s" "$("${compose[@]}" ps --all -q "$s")"; done)"
target_created=0; completed=0
isolate(){ "${compose[@]}" exec -T -e "W2CPAY_ISOLATE_TARGET_DB=$target_database" postgres sh -s < "$repo_dir/deploy/postgres/isolate-database.sh"; }
cleanup_target(){
  [[ "$target_database" != "$primary_database" && "$target_database" =~ ^[a-z0-9_]{1,63}$ ]] || return 1
  "${compose[@]}" exec -T postgres psql -X -q -U "${W2CPAY_POSTGRES_USER:-w2cpay_owner}" -d postgres -v n="$target_database" <<'SQL'
SELECT format('DROP DATABASE %I', :'n')
WHERE EXISTS(SELECT 1 FROM pg_database WHERE datname=:'n')
\gexec
SQL
}
on_exit(){
  status=$?; trap - EXIT INT TERM
  if declare -F w2cpay_restore_snapshot_cleanup >/dev/null && [[ "${W2CPAY_RESTORE_SNAPSHOT_ACTIVE:-0}" == 1 ]]; then w2cpay_restore_snapshot_cleanup || true; fi
  if (( status != 0 && target_created )); then
    isolate >/dev/null 2>&1 || true
    if [[ "$preserve_on_failure" == 1 ]]; then
      printf 'FAILED_PRESERVED\n' >"$state_dir/$run_id.lock/status"
      failed_evidence="$state_dir/$run_id.failed.evidence"
      printf 'format=w2cpay-dr-drill-failure-v2\ndrill_run_id=%s\ntarget_database=%s\nresult=FAIL\napproved=false\nruntime_disposition=UNKNOWN\nrun_state_sha256=%s\n' "$run_id" "$target_database" "$run_state_sha256" >"$failed_evidence.partial"
      openssl dgst -sha256 -sign "$signing_key" -out "$failed_evidence.sig.partial" "$failed_evidence.partial" || true
      if [[ -s "$failed_evidence.sig.partial" ]]; then chmod 0400 "$failed_evidence.partial" "$failed_evidence.sig.partial"; mv "$failed_evidence.sig.partial" "$failed_evidence.sig"; mv "$failed_evidence.partial" "$failed_evidence"; fi
    else cleanup_target || true; rm -rf -- "$state_dir/$run_id.lock"; fi
  elif (( status != 0 )); then
    rm -rf -- "$state_dir/$run_id.lock"
  fi
  exit "$status"
}
trap on_exit EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

# Freeze and authenticate V46 metadata before any database operation.
source "$repo_dir/deploy/scripts/restore-snapshot-lib.sh"
w2cpay_restore_snapshot_create "$backup_file" "${W2CPAY_BACKUP_PASSPHRASE_FILE:-$repo_dir/deploy/secrets/backup_passphrase}" "${W2CPAY_BACKUP_SIGNING_PUBLIC_KEY_FILE:-$repo_dir/deploy/secrets/backup_signing_public.pem}"
trap on_exit EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
w2cpay_restore_snapshot_verify
backup_sha256="$W2CPAY_RESTORE_VERIFIED_ARCHIVE_SHA256"
verified_backup_id="$W2CPAY_RESTORE_VERIFIED_BACKUP_ID"
verified_backup_completed_at="$W2CPAY_RESTORE_VERIFIED_BACKUP_COMPLETED_AT"
w2cpay_restore_snapshot_cleanup; trap on_exit EXIT

mark_evidence="$(printf '%s' "$run_id|mark|$backup_sha256" | sha256sum | awk '{print $1}')"
mark_idem="$(printf '%s' "$run_id|mark-idempotency|$target_database" | sha256sum | awk '{print $1}')"
target_created=1
W2CPAY_RESTORE_CONFIRM="RESTORE:$target_database" \
W2CPAY_RESTORE_RUN_ID="$run_id" \
W2CPAY_RESTORE_MAX_RPO_SECONDS="$max_rpo_seconds" \
W2CPAY_RESTORE_MAX_RTO_SECONDS="$max_rto_seconds" \
W2CPAY_RESTORE_MARK_REASON="isolated V51 disaster recovery drill marker" \
W2CPAY_RESTORE_MARK_EVIDENCE_SHA256="$mark_evidence" \
W2CPAY_RESTORE_MARK_IDEMPOTENCY_SHA256="$mark_idem" \
W2CPAY_RESTORE_DEFER_MARKER="ISOLATED_DR_DRILL_V2:$run_id" \
W2CPAY_RESTORE_EXPECTED_ARCHIVE_SHA256="$backup_sha256" \
W2CPAY_RESTORE_EXPECTED_BACKUP_ID="$verified_backup_id" \
W2CPAY_RESTORE_EXPECTED_BACKUP_COMPLETED_AT="$verified_backup_completed_at" \
bash "$repo_dir/deploy/scripts/restore.sh" "$backup_file" "$target_database"

mark_json="$("${compose[@]}" --profile dr-drill-marker run --rm --no-deps dr-drill-marker mark --execute --timeout-seconds "$mark_timeout" --expected-database "$target_database" --drill-id "$run_id" --backup-id "$verified_backup_id" --backup-completed-at "$verified_backup_completed_at" --restore-started-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --max-rpo-seconds "$max_rpo_seconds" --max-rto-seconds "$max_rto_seconds" --chunk-size "${W2CPAY_DR_DRILL_CHUNK_SIZE:-1000}" --reason 'isolated V54 disaster recovery drill marker' --evidence-sha256 "$mark_evidence" --idempotency-sha256 "$mark_idem")"
jq -e --arg run "$run_id" 'select(.run_id==$run and .disposition=="RESTORE_CANDIDATE")' <<<"$mark_json" >/dev/null

for ((i=0;i<34;i++)); do
  stage_json="$("${compose[@]}" --profile dr-drill-marker run --rm --no-deps dr-drill-marker stage-next --execute --timeout-seconds "$stage_timeout" --expected-database "$target_database" --run-id "$run_id" --limit 1)"
  [[ "$(jq -er '.remaining_domains' <<<"$stage_json")" == 0 ]] && break
done
[[ "${stage_json:-}" == *'"remaining_domains":0'* ]] || die "V2 domain staging did not converge"
for ((i=0;i<max_build_cycles;i++)); do
  build_json="$("${compose[@]}" --profile dr-drill-marker run --rm --no-deps dr-drill-marker build-next --execute --timeout-seconds "$build_timeout" --expected-database "$target_database" --run-id "$run_id" --limit "$build_batch")"
  [[ "$(jq -er '.remaining' <<<"$build_json")" == 0 ]] && break
done
[[ "${build_json:-}" == *'"remaining":0'* ]] || die "V2 chunk build did not converge"
final_json="$("${compose[@]}" --profile dr-drill-marker run --rm --no-deps dr-drill-marker finalize --execute --timeout-seconds "$finalize_timeout" --expected-database "$target_database" --run-id "$run_id")"
manifest_root="$(jq -er '.root_sha256|select(test("^[0-9a-f]{64}$"))' <<<"$final_json")"
verify_evidence="$(printf '%s' "$run_id|verify|$manifest_root" | sha256sum | awk '{print $1}')"; verify_idem="$(printf '%s' "$run_id|verify-idempotency|$manifest_root" | sha256sum | awk '{print $1}')"
verify_json="$("${compose[@]}" --profile dr-drill-verifier run --rm --no-deps dr-drill-verifier verify --execute --timeout-seconds "$verify_timeout" --expected-database "$target_database" --run-id "$run_id" --evidence-sha256 "$verify_evidence" --idempotency-sha256 "$verify_idem")"
[[ "$(jq -er '.root_sha256' <<<"$verify_json")" == "$manifest_root" ]] || die "V2 verifier root mismatch"
summary="$("${compose[@]}" --profile dr-drill-exporter run --rm --no-deps dr-drill-exporter status --timeout-seconds "$status_timeout" --expected-database "$target_database" --run-id "$run_id")"
jq -e --arg run "$run_id" 'select(.run_id==$run and .purpose=="ISOLATED_DR_DRILL" and .disposition=="RESTORE_CANDIDATE" and .schema_version==54 and .schema_dirty==false and .staged_domains==34 and .built_chunks==.expected_chunks and .remaining_chunks==0 and .root_sha256!=null and .verified==true and .approved==false and .approval_generation==null and .manifest_state=="DRILL_VERIFIED" and .unresolved_activation_impacts==0 and .unassessed_revocations==0)' <<<"$summary" >/dev/null || die "V2 drill summary did not pass"
total_rows="$(jq -er '.total_rows' <<<"$summary")"; expected_chunks="$(jq -er '.expected_chunks' <<<"$summary")"; built_chunks="$(jq -er '.built_chunks' <<<"$summary")"
drill_completed_epoch="$(date -u +%s)"
backup_completed_epoch="$(date -u -d "$verified_backup_completed_at" +%s)"
rpo="$(( drill_completed_epoch - backup_completed_epoch ))"; rto="$(( drill_completed_epoch - drill_started_epoch ))"
(( rpo >= 0 && rpo <= max_rpo_seconds && rto >= 0 && rto <= max_rto_seconds )) || die "completed drill exceeded the configured RPO/RTO objective"
isolate
after_services="$(for s in "${core_services[@]}"; do printf '%s=%s\n' "$s" "$("${compose[@]}" ps --all -q "$s")"; done)"
[[ "$before_services" == "$after_services" ]] || die "a core payment service was started or replaced during drill"

mkdir -p "$(dirname -- "$evidence_file")"; tmp="$evidence_file.partial"; sigtmp="$evidence_file.sig.partial"
migrations_tree="$(cd "$repo_dir" && find migrations -type f -name '*.sql' | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f"; done | sha256sum | awk '{print $1}')"
printf 'format=w2cpay-dr-drill-evidence-v3\ndrill_run_id=%s\ntarget_database=%s\ncompleted_at_epoch=%s\nresult=PASS\nbackup_id=%s\nbackup_completed_at=%s\nbackup_sha256=%s\nmigrations_tree_sha256=%s\nschema_version=54\nmanifest_root_sha256=%s\ntotal_rows=%s\nexpected_chunks=%s\nbuilt_chunks=%s\nstaged_domains=34\nremaining_chunks=0\nmanifest_state=DRILL_VERIFIED\nobserved_rpo_seconds=%s\nobserved_rto_seconds=%s\napproved=false\nruntime_disposition=RESTORE_CANDIDATE\n' "$run_id" "$target_database" "$drill_completed_epoch" "$verified_backup_id" "$verified_backup_completed_at" "$backup_sha256" "$migrations_tree" "$manifest_root" "$total_rows" "$expected_chunks" "$built_chunks" "$rpo" "$rto" >"$tmp"
openssl dgst -sha256 -sign "$signing_key" -out "$sigtmp" "$tmp"
chmod 0400 "$tmp" "$sigtmp"; mv "$sigtmp" "$evidence_file.sig"; mv "$tmp" "$evidence_file"
completed=1; printf 'PASS_CANDIDATE_PRESERVED\n' >"$state_dir/$run_id.lock/status"; chmod 0400 "$state_dir/$run_id.lock/status"; trap - EXIT INT TERM
echo "DR drill PASS; candidate remains isolated and unapproved: $target_database"
echo "Evidence: $evidence_file"
