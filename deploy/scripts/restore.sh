#!/usr/bin/env bash
set -Eeuo pipefail

[[ $# -eq 2 ]] || {
  echo "Usage: $0 BACKUP.dump.enc TARGET_DATABASE" >&2
  exit 2
}

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
backup_file="$(cd -- "$(dirname -- "$1")" && pwd -P)/$(basename -- "$1")"
target_database="$2"
env_file="${W2CPAY_ENV_FILE:-$repo_dir/.env}"
passphrase_file="${W2CPAY_BACKUP_PASSPHRASE_FILE:-$repo_dir/deploy/secrets/backup_passphrase}"
signing_public_key="${W2CPAY_BACKUP_SIGNING_PUBLIC_KEY_FILE:-$repo_dir/deploy/secrets/backup_signing_public.pem}"
restore_started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

command -v jq >/dev/null || { echo "jq is required for restore-candidate output validation." >&2; exit 1; }
for required in W2CPAY_RESTORE_RUN_ID W2CPAY_RESTORE_MAX_RPO_SECONDS W2CPAY_RESTORE_MAX_RTO_SECONDS W2CPAY_RESTORE_MARK_REASON W2CPAY_RESTORE_MARK_EVIDENCE_SHA256 W2CPAY_RESTORE_MARK_IDEMPOTENCY_SHA256; do
  [[ -n "${!required:-}" ]] || { echo "$required is required." >&2; exit 2; }
done
[[ "$W2CPAY_RESTORE_RUN_ID" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]] || { echo "Invalid restore run ID." >&2; exit 2; }
[[ "$W2CPAY_RESTORE_MAX_RPO_SECONDS" =~ ^[1-9][0-9]*$ && "$W2CPAY_RESTORE_MAX_RTO_SECONDS" =~ ^[1-9][0-9]*$ ]] || { echo "RPO/RTO limits must be positive integers." >&2; exit 2; }
[[ "$W2CPAY_RESTORE_MARK_EVIDENCE_SHA256" =~ ^[0-9a-f]{64}$ && "$W2CPAY_RESTORE_MARK_IDEMPOTENCY_SHA256" =~ ^[0-9a-f]{64}$ ]] || { echo "Marker evidence/idempotency digests must be lowercase SHA-256." >&2; exit 2; }

[[ "$target_database" =~ ^[a-z0-9_]{1,63}$ ]] || {
  echo "TARGET_DATABASE must match [a-z0-9_]{1,63}" >&2
  exit 2
}
[[ "${W2CPAY_RESTORE_CONFIRM:-}" == "RESTORE:${target_database}" ]] || {
  echo "Set W2CPAY_RESTORE_CONFIRM=RESTORE:${target_database} to continue." >&2
  exit 2
}
# Freeze every restore input before any verification. Signature checking,
# checksum calculation, archive inspection, and the privileged restore all use
# this same private snapshot.
# shellcheck source=restore-snapshot-lib.sh
source "$repo_dir/deploy/scripts/restore-snapshot-lib.sh"
w2cpay_restore_snapshot_create \
  "$backup_file" \
  "$passphrase_file" \
  "$signing_public_key"

compose=(docker compose --file "$repo_dir/docker-compose.yml")
[[ -r "$env_file" ]] && compose+=(--env-file "$env_file")

restore_guard_active=false
restore_verified=false

isolate_restored_target() {
  "${compose[@]}" exec -T \
    -e "W2CPAY_ISOLATE_TARGET_DB=$target_database" \
    postgres sh -s < "$repo_dir/deploy/postgres/isolate-database.sh"
}

restore_exit_guard() {
  local exit_status=$?

  trap - EXIT INT TERM
  if [[ "$restore_guard_active" == true && "$restore_verified" != true ]]; then
    echo "Restore verification did not complete; re-isolating target database." >&2
    if ! isolate_restored_target; then
      echo "CRITICAL: automatic target re-isolation failed; keep all traffic stopped." >&2
    fi
  fi
  exit "$exit_status"
}

primary_database="$("${compose[@]}" config | awk '$1 == "POSTGRES_DB:" { gsub(/"/, "", $2); print $2; exit }')"
[[ "$primary_database" =~ ^[a-z0-9_]{1,63}$ ]] || {
  echo "Cannot determine the configured primary database safely." >&2
  exit 1
}

postgres_container="$("${compose[@]}" ps -q postgres)"
[[ -n "$postgres_container" ]] || { echo "PostgreSQL is not running." >&2; exit 1; }
postgres_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$postgres_container")"
[[ "$postgres_health" == "healthy" ]] || { echo "PostgreSQL is not healthy." >&2; exit 1; }

w2cpay_restore_snapshot_verify
verified_backup_id="$W2CPAY_RESTORE_VERIFIED_BACKUP_ID"
verified_backup_completed_at="$W2CPAY_RESTORE_VERIFIED_BACKUP_COMPLETED_AT"
verified_archive_sha256="$W2CPAY_RESTORE_VERIFIED_ARCHIVE_SHA256"

# A coordinating workflow (notably the isolated DR drill) may authenticate the
# backup before invoking this script. Bind this independently frozen snapshot
# back to that exact identity so a source-path replacement between the two
# operations cannot restore different bytes under the earlier evidence.
if [[ -n "${W2CPAY_RESTORE_EXPECTED_ARCHIVE_SHA256:-}" ]]; then
  [[ "$W2CPAY_RESTORE_EXPECTED_ARCHIVE_SHA256" =~ ^[0-9a-f]{64}$ && "$verified_archive_sha256" == "$W2CPAY_RESTORE_EXPECTED_ARCHIVE_SHA256" ]] || {
    echo "Restored snapshot does not match the coordinator's authenticated archive SHA-256." >&2
    exit 1
  }
fi
if [[ -n "${W2CPAY_RESTORE_EXPECTED_BACKUP_ID:-}" ]]; then
  [[ "$verified_backup_id" == "$W2CPAY_RESTORE_EXPECTED_BACKUP_ID" ]] || {
    echo "Restored snapshot does not match the coordinator's authenticated backup ID." >&2
    exit 1
  }
fi
if [[ -n "${W2CPAY_RESTORE_EXPECTED_BACKUP_COMPLETED_AT:-}" ]]; then
  [[ "$verified_backup_completed_at" == "$W2CPAY_RESTORE_EXPECTED_BACKUP_COMPLETED_AT" ]] || {
    echo "Restored snapshot does not match the coordinator's authenticated completion time." >&2
    exit 1
  }
fi

restore_args=(
  --profile tools run --rm -T --no-deps
  -e "W2CPAY_RESTORE_TARGET_DB=$target_database"
  -e "W2CPAY_RESTORE_EXECUTE=RESTORE_DATABASE"
  -e "W2CPAY_PRIMARY_DATABASE=$primary_database"
)

if [[ "$target_database" == "$primary_database" ]]; then
  [[ "${W2CPAY_RESTORE_ALLOW_PRIMARY:-}" == "RESTORE_PRIMARY_DATABASE" ]] || {
    echo "Primary restore requires W2CPAY_RESTORE_ALLOW_PRIMARY=RESTORE_PRIMARY_DATABASE." >&2
    exit 2
  }
  running="$("${compose[@]}" ps --status running --services api worker watcher rate-ingestor matcher reconciler 2>/dev/null || true)"
  [[ -z "$running" ]] || {
    echo "Stop API, Worker, Watcher, Rate Ingestor, Matcher, and Reconciler before restoring the primary database." >&2
    exit 1
  }
  restore_args+=(-e "W2CPAY_RESTORE_ALLOW_PRIMARY=RESTORE_PRIMARY_DATABASE")
fi

if [[ "${W2CPAY_RESTORE_ALLOW_NONEMPTY:-}" == "RESTORE_NONEMPTY_DATABASE" ]]; then
  restore_args+=(-e "W2CPAY_RESTORE_ALLOW_NONEMPTY=RESTORE_NONEMPTY_DATABASE")
fi

openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
  -pass "file:$W2CPAY_RESTORE_SNAPSHOT_PASSPHRASE" \
  -in "$W2CPAY_RESTORE_SNAPSHOT_ARCHIVE" |
  "${compose[@]}" "${restore_args[@]}" restore-tool

w2cpay_restore_snapshot_cleanup
trap - EXIT INT TERM

restore_guard_active=true
trap restore_exit_guard EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# pg_restore starts from a fully connection-isolated target.  Before migration,
# keep runtime principals excluded and admit only the separated restore duties.
# This helper refuses the configured primary database.  Primary restores retain
# their existing stopped-runtime procedure and are not modified by this path.
if [[ "$target_database" != "$primary_database" ]]; then
  "${compose[@]}" exec -T \
    -e "W2CPAY_ISOLATE_TARGET_DB=$target_database" \
    -e "W2CPAY_PRIMARY_DATABASE=$primary_database" \
    postgres sh -s < "$repo_dir/deploy/postgres/prepare-restore-isolation.sh"
fi

# Migration is the only database writer allowed before the marker. The
# purpose-specific restore migrator DSN must target TARGET_DATABASE.
"${compose[@]}" --profile restore-migrate run --rm --no-deps restore-migrate up-to 54

# The isolated V51 drill runner owns the mandatory V2 marker immediately after
# this process returns. This escape is valid only for a non-primary target and
# an exact run UUID; ordinary production restore can never defer its marker.
if [[ "${W2CPAY_RESTORE_DEFER_MARKER:-}" == "ISOLATED_DR_DRILL_V2:${W2CPAY_RESTORE_RUN_ID}" ]]; then
  [[ "$target_database" != "$primary_database" ]] || { echo "Primary restore cannot defer its marker." >&2; exit 1; }
  restore_verified=true; restore_guard_active=false; trap - EXIT INT TERM
  echo "Restore migrated for immediate isolated V2 drill marking: $target_database"
  exit 0
fi

# This is intentionally the first post-migration write. The V2 marker requires
# clean V51 and atomically changes disposition to
# RESTORE_CANDIDATE. A failure leaves the EXIT guard active and re-isolates the
# database; this script never updates disposition directly.
marker_json="$("${compose[@]}" --profile restore-candidate-marker run --rm --no-deps restore-candidate-marker mark-v2 --execute --timeout-seconds "${W2CPAY_RESTORE_MARK_TIMEOUT_SECONDS:-900}" \
  --expected-database "$target_database" \
  --restore-run-id "$W2CPAY_RESTORE_RUN_ID" \
  --backup-id "$verified_backup_id" \
  --backup-completed-at "$verified_backup_completed_at" \
  --restore-started-at "$restore_started_at" \
  --max-rpo-seconds "$W2CPAY_RESTORE_MAX_RPO_SECONDS" \
  --max-rto-seconds "$W2CPAY_RESTORE_MAX_RTO_SECONDS" \
  --chunk-size "${W2CPAY_RESTORE_MANIFEST_CHUNK_SIZE:-1000}" \
  --reason "$W2CPAY_RESTORE_MARK_REASON" \
  --evidence-sha256 "$W2CPAY_RESTORE_MARK_EVIDENCE_SHA256" \
  --idempotency-sha256 "$W2CPAY_RESTORE_MARK_IDEMPOTENCY_SHA256")"
restore_run_id="$(jq -er 'select(.disposition=="RESTORE_CANDIDATE")|.run_id|select(type=="string")' <<<"$marker_json")"
[[ "$restore_run_id" == "$W2CPAY_RESTORE_RUN_ID" ]] || { echo "V2 marker returned wrong run identity." >&2; exit 1; }
for ((i=0;i<34;i++)); do
  stage_json="$("${compose[@]}" --profile restore-candidate-marker run --rm --no-deps restore-candidate-marker stage-v2 --execute --timeout-seconds "${W2CPAY_RESTORE_STAGE_TIMEOUT_SECONDS:-3600}" --expected-database "$target_database" --run-id "$restore_run_id" --limit 1)"
  [[ "$(jq -er '.remaining_domains' <<<"$stage_json")" == 0 ]] && break
done
[[ "$(jq -er '.remaining_domains' <<<"$stage_json")" == 0 ]] || { echo "V2 domain staging did not converge." >&2; exit 1; }
build_batch="${W2CPAY_RESTORE_BUILD_BATCH_SIZE:-100}"
max_build_cycles="${W2CPAY_RESTORE_MAX_BUILD_CYCLES:-100000}"
[[ "$build_batch" =~ ^[0-9]+$ && "$build_batch" -ge 1 && "$build_batch" -le 1000 ]] || {
  echo "W2CPAY_RESTORE_BUILD_BATCH_SIZE must be an integer from 1 through 1000." >&2
  exit 2
}
[[ "$max_build_cycles" =~ ^[0-9]+$ && "$max_build_cycles" -ge 1 && "$max_build_cycles" -le 100000 ]] || {
  echo "W2CPAY_RESTORE_MAX_BUILD_CYCLES must be an integer from 1 through 100000." >&2
  exit 2
}
for ((i=0;i<max_build_cycles;i++)); do
  build_json="$("${compose[@]}" --profile restore-candidate-marker run --rm --no-deps restore-candidate-marker build-v2 --execute --timeout-seconds "${W2CPAY_RESTORE_BUILD_TIMEOUT_SECONDS:-300}" --expected-database "$target_database" --run-id "$restore_run_id" --limit "$build_batch")"
  [[ "$(jq -er '.remaining' <<<"$build_json")" == 0 ]] && break
done
[[ "$(jq -er '.remaining' <<<"$build_json")" == 0 ]] || { echo "V2 chunk build did not converge." >&2; exit 1; }
final_json="$("${compose[@]}" --profile restore-candidate-marker run --rm --no-deps restore-candidate-marker finalize-v2 --execute --timeout-seconds "${W2CPAY_RESTORE_FINALIZE_TIMEOUT_SECONDS:-300}" --expected-database "$target_database" --run-id "$restore_run_id")"
jq -e '.root_sha256|select(test("^[0-9a-f]{64}$"))' <<<"$final_json" >/dev/null

echo "Restore is logically isolated as RESTORE_CANDIDATE: $target_database"
echo "Restore V2 run ID: $restore_run_id"
echo "Verified backup archive SHA-256: $verified_archive_sha256"

restore_verified=true
restore_guard_active=false
trap - EXIT INT TERM

echo "Restore, clean V51 migration, and complete V2 candidate manifest completed: $target_database"
echo "Complete independent verification, approval, and RPO-gap reconciliation before serving traffic."
