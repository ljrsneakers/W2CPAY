#!/usr/bin/env bash
set -Eeuo pipefail

[[ $# -eq 1 ]] || {
  echo "Usage: $0 TARGET_DATABASE" >&2
  exit 2
}

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
target_database="$1"
env_file="${W2CPAY_ENV_FILE:-$repo_dir/.env}"

command -v jq >/dev/null || { echo "jq is required for restore promotion output validation." >&2; exit 1; }
for required in W2CPAY_RESTORE_MARKER_ID W2CPAY_RESTORE_VERIFY_EVIDENCE_SHA256 W2CPAY_RESTORE_VERIFY_IDEMPOTENCY_SHA256 W2CPAY_RESTORE_APPROVAL_REASON W2CPAY_RESTORE_APPROVAL_EVIDENCE_SHA256 W2CPAY_RESTORE_APPROVAL_IDEMPOTENCY_SHA256; do
  [[ -n "${!required:-}" ]] || { echo "$required is required." >&2; exit 2; }
done
[[ "$W2CPAY_RESTORE_MARKER_ID" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]] || { echo "Invalid restore marker ID." >&2; exit 2; }
for digest in "$W2CPAY_RESTORE_VERIFY_EVIDENCE_SHA256" "$W2CPAY_RESTORE_VERIFY_IDEMPOTENCY_SHA256" "$W2CPAY_RESTORE_APPROVAL_EVIDENCE_SHA256" "$W2CPAY_RESTORE_APPROVAL_IDEMPOTENCY_SHA256"; do
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || { echo "Promotion evidence/idempotency digests must be lowercase SHA-256." >&2; exit 2; }
done

[[ "$target_database" =~ ^[a-z0-9_]{1,63}$ ]] || {
  echo "TARGET_DATABASE must match [a-z0-9_]{1,63}" >&2
  exit 2
}
[[ "${W2CPAY_PROMOTE_CONFIRM:-}" == "PROMOTE:${target_database}" ]] || {
  echo "Set W2CPAY_PROMOTE_CONFIRM=PROMOTE:${target_database} to continue." >&2
  exit 2
}
[[ "${W2CPAY_RPO_RECONCILED:-}" == "RPO_GAP_RECONCILED" ]] || {
  echo "Set W2CPAY_RPO_RECONCILED=RPO_GAP_RECONCILED only after chain RPO-gap reconciliation is complete." >&2
  exit 2
}

compose=(docker compose --file "$repo_dir/docker-compose.yml")
[[ -r "$env_file" ]] && compose+=(--env-file "$env_file")

primary_database="$("${compose[@]}" config | awk '$1 == "POSTGRES_DB:" { gsub(/"/, "", $2); print $2; exit }')"
[[ "$primary_database" =~ ^[a-z0-9_]{1,63}$ ]] || {
  echo "Cannot determine the configured primary database safely." >&2
  exit 1
}

postgres_container="$("${compose[@]}" ps -q postgres)"
[[ -n "$postgres_container" ]] || {
  echo "PostgreSQL is not running." >&2
  exit 1
}
postgres_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$postgres_container")"
[[ "$postgres_health" == "healthy" ]] || {
  echo "PostgreSQL is not healthy." >&2
  exit 1
}

if [[ "$target_database" == "$primary_database" ]]; then
  running="$("${compose[@]}" ps --status running --services api worker watcher rate-ingestor matcher reconciler 2>/dev/null || true)"
  [[ -z "$running" ]] || {
    echo "Stop API, Worker, Watcher, Rate Ingestor, Matcher, and Reconciler before promoting the primary database." >&2
    exit 1
  }
fi

isolate_target() {
  "${compose[@]}" exec -T \
    -e "W2CPAY_ISOLATE_TARGET_DB=$target_database" \
    postgres sh -s < "$repo_dir/deploy/postgres/isolate-database.sh"
}

promotion_guard_active=false

promotion_exit_guard() {
  local exit_status=$?

  trap - EXIT INT TERM
  if [[ "$promotion_guard_active" == true ]]; then
    echo "Restore promotion did not complete; re-isolating target database." >&2
    if ! isolate_target; then
      echo "CRITICAL: automatic target re-isolation failed; keep all traffic stopped." >&2
    fi
  fi
  exit "$exit_status"
}

promotion_guard_active=true
trap promotion_exit_guard EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Verification and approval use different LOGINs, DSNs, profiles, and operator
# evidence. Neither client can perform the other's duty.
verify_json="$("${compose[@]}" --profile restore-candidate-verifier run --rm --no-deps restore-candidate-verifier verify-v2 --execute --timeout-seconds "${W2CPAY_RESTORE_VERIFY_TIMEOUT_SECONDS:-7200}" \
  --expected-database "$target_database" \
  --run-id "$W2CPAY_RESTORE_MARKER_ID" \
  --evidence-sha256 "$W2CPAY_RESTORE_VERIFY_EVIDENCE_SHA256" \
  --idempotency-sha256 "$W2CPAY_RESTORE_VERIFY_IDEMPOTENCY_SHA256")"
verification_id="$(jq -er '.verification_id|select(type=="string")' <<<"$verify_json")"
[[ "$verification_id" =~ ^[0-9a-f-]{36}$ ]] || { echo "Verifier returned invalid identity." >&2; exit 1; }

approve_json="$("${compose[@]}" --profile restore-candidate-approver run --rm --no-deps restore-candidate-approver approve-v2 --execute --timeout-seconds "${W2CPAY_RESTORE_APPROVE_TIMEOUT_SECONDS:-7200}" \
  --expected-database "$target_database" \
  --run-id "$W2CPAY_RESTORE_MARKER_ID" \
  --verification-id "$verification_id" \
  --reason "$W2CPAY_RESTORE_APPROVAL_REASON" \
  --evidence-sha256 "$W2CPAY_RESTORE_APPROVAL_EVIDENCE_SHA256" \
  --idempotency-sha256 "$W2CPAY_RESTORE_APPROVAL_IDEMPOTENCY_SHA256")"
jq -e 'select(.disposition=="LIVE")|.approval_id|select(type=="string")' <<<"$approve_json" >/dev/null

# Accept promotion only from the read-only exporter summary. It checks the
# global activation clearance, approval generation, schema, and manifest state.
release_json="$("${compose[@]}" --profile restore-release-exporter run --rm --no-deps restore-release-exporter status-v2 --timeout-seconds "${W2CPAY_RESTORE_STATUS_TIMEOUT_SECONDS:-30}" --expected-database "$target_database" --run-id "$W2CPAY_RESTORE_MARKER_ID")"
jq -e --arg run "$W2CPAY_RESTORE_MARKER_ID" 'select(.run_id==$run and .purpose=="PRODUCTION_RESTORE" and .disposition=="LIVE" and .schema_version==54 and .schema_dirty==false and .staged_domains==34 and .built_chunks==.expected_chunks and .remaining_chunks==0 and .root_sha256!=null and .verified==true and .approved==true and .manifest_state=="APPROVED" and .approval_generation==.generation and .unresolved_activation_impacts==0 and .unassessed_revocations==0)' <<<"$release_json" >/dev/null

# Approval changes only the database disposition. Keep every application
# stopped and revoke all non-superuser CONNECT until a separate release action.
isolate_target

promotion_guard_active=false
trap - EXIT INT TERM

echo "Restored database independently verified and approved: $target_database"
echo "Database remains connection-isolated; application services were not started."
