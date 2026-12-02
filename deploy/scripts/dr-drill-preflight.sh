#!/usr/bin/env bash
set -Eeuo pipefail

[[ $# -eq 3 ]] || { echo "Usage: $0 BACKUP.dump.enc TARGET_DATABASE RUN_ID" >&2; exit 2; }
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
backup_file="$1"; target_database="$2"; run_id="$3"
env_file="${W2CPAY_ENV_FILE:-$repo_dir/.env}"
state_dir="${W2CPAY_DR_DRILL_STATE_DIR:-$repo_dir/deploy/state/dr-drills}"
report_file="${W2CPAY_DR_DRILL_PREFLIGHT_REPORT:-$state_dir/$run_id.preflight}"
backup_key="${W2CPAY_BACKUP_SIGNING_PUBLIC_KEY_FILE:-$repo_dir/deploy/secrets/backup_signing_public.pem}"
backup_key_pin="${W2CPAY_BACKUP_SIGNING_PUBLIC_KEY_SHA256:-}"
drill_public_key="${W2CPAY_DR_DRILL_SIGNING_PUBLIC_KEY_FILE:-$repo_dir/deploy/secrets/dr_drill_signing_public.pem}"
drill_key_pin="${W2CPAY_DR_DRILL_SIGNING_PUBLIC_KEY_SHA256:-}"
drill_private_key="${W2CPAY_DR_DRILL_SIGNING_PRIVATE_KEY_FILE:-$repo_dir/deploy/secrets/dr_drill_signing_private.pem}"
passphrase_file="${W2CPAY_BACKUP_PASSPHRASE_FILE:-$repo_dir/deploy/secrets/backup_passphrase}"
max_rpo="${W2CPAY_DR_DRILL_MAX_RPO_SECONDS:-86400}"
max_rto="${W2CPAY_DR_DRILL_MAX_RTO_SECONDS:-3600}"
max_clock_skew="${W2CPAY_DR_DRILL_MAX_CLOCK_SKEW_SECONDS:-30}"
capacity_factor="${W2CPAY_DR_DRILL_CAPACITY_FACTOR:-4}"
compose=(docker compose --file "$repo_dir/docker-compose.yml"); [[ -r "$env_file" ]] && compose+=(--env-file "$env_file")
die(){ echo "DR preflight: BLOCKED: $*" >&2; exit 1; }
regular(){ [[ -f "$1" && ! -L "$1" && -r "$1" ]] || die "$2 must be a readable regular file"; }

[[ "$target_database" =~ ^[a-z0-9_]{1,63}$ ]] || die "invalid target database"
[[ "$run_id" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]] || die "invalid run ID"
for n in "$max_rpo" "$max_rto" "$max_clock_skew" "$capacity_factor"; do [[ "$n" =~ ^[1-9][0-9]*$ ]] || die "RPO, RTO, clock skew and capacity factor must be positive integers"; done
for tool in docker openssl sha256sum awk date df stat jq; do command -v "$tool" >/dev/null 2>&1 || die "$tool is required"; done
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required"
regular "$backup_key" "backup verification key"; regular "$drill_public_key" "drill verification key"; regular "$drill_private_key" "drill signing key"
[[ "$backup_key_pin" =~ ^[0-9a-f]{64}$ && "$drill_key_pin" =~ ^[0-9a-f]{64}$ ]] || die "backup and drill public-key SHA-256 pins are required"
[[ "$backup_key_pin" != "$drill_key_pin" ]] || die "backup and drill trust roots must be independent"
key_snapshot="$(mktemp -d)"; chmod 0700 "$key_snapshot"
cleanup_all(){
  status=$?; trap - EXIT ERR INT TERM
  rm -f -- "${report_file:-}.partial" "${report_file:-}.sig.partial" 2>/dev/null || true
  if declare -F w2cpay_restore_snapshot_cleanup >/dev/null; then w2cpay_restore_snapshot_cleanup || true; fi
  rm -f -- "$key_snapshot/private.pem" "$key_snapshot/public.pem" "$key_snapshot/derived.pem" 2>/dev/null || true
  rmdir -- "$key_snapshot" 2>/dev/null || true
  exit "$status"
}
trap cleanup_all EXIT ERR INT TERM
cp -P -- "$drill_private_key" "$key_snapshot/private.pem"; cp -P -- "$drill_public_key" "$key_snapshot/public.pem"
[[ -f "$key_snapshot/private.pem" && ! -L "$key_snapshot/private.pem" && -f "$key_snapshot/public.pem" && ! -L "$key_snapshot/public.pem" ]] || die "drill keys changed type while frozen"
chmod 0400 "$key_snapshot/private.pem" "$key_snapshot/public.pem"
[[ "$(sha256sum "$key_snapshot/public.pem" | awk '{print $1}')" == "$drill_key_pin" ]] || die "drill verification key pin mismatch"
openssl pkey -in "$key_snapshot/private.pem" -pubout -out "$key_snapshot/derived.pem" >/dev/null 2>&1 || die "drill private key is invalid"
[[ "$(openssl pkey -pubin -in "$key_snapshot/derived.pem" -outform DER 2>/dev/null | sha256sum | awk '{print $1}')" == "$(openssl pkey -pubin -in "$key_snapshot/public.pem" -outform DER 2>/dev/null | sha256sum | awk '{print $1}')" ]] || die "drill signing key does not match pinned verification key"

[[ ! -e "$report_file" && ! -e "$report_file.sig" ]] || die "preflight report already exists"
report_parent="$(dirname -- "$report_file")"; mkdir -p -- "$report_parent"
[[ -d "$report_parent" && ! -L "$report_parent" ]] || die "unsafe report directory"
chmod 0700 "$report_parent"; [[ "$(stat -c '%a' "$report_parent")" == 700 ]] || die "report directory must be mode 0700"
[[ ! -e "$state_dir/$run_id.lock" && ! -e "$state_dir/$run_id.run-state" && ! -e "$state_dir/$run_id.evidence" ]] || die "run ID was already used"

primary_database="$("${compose[@]}" config | awk '$1=="POSTGRES_DB:"{gsub(/"/,"",$2);print $2;exit}')"
[[ -n "$primary_database" && "$target_database" != "$primary_database" ]] || die "target is empty or is the primary database"
db_facts="$("${compose[@]}" exec -T postgres psql -X -Atq -U "${W2CPAY_POSTGRES_USER:-w2cpay_owner}" -d postgres -v ON_ERROR_STOP=1 -v n="$target_database" -c "SELECT current_setting('server_version_num')::int, extract(epoch FROM clock_timestamp())::bigint, (SELECT count(*) FROM pg_database WHERE datname=:'n')")" || die "PostgreSQL readiness query failed"
IFS='|' read -r pg_version db_epoch exists extra <<<"$db_facts"
[[ -z "${extra:-}" && "$pg_version" =~ ^[0-9]+$ && "$pg_version" -ge 160000 && "$pg_version" -lt 170000 ]] || die "PostgreSQL 16 is required"
[[ "$exists" == 0 ]] || die "target database already exists"
host_epoch="$(date -u +%s)"; skew=$(( host_epoch > db_epoch ? host_epoch-db_epoch : db_epoch-host_epoch ))
(( skew <= max_clock_skew )) || die "host/PostgreSQL clock skew exceeds policy"

# Freeze, authenticate and structurally inspect the encrypted archive. This never restores it.
source "$repo_dir/deploy/scripts/restore-snapshot-lib.sh"
w2cpay_restore_snapshot_create "$backup_file" "$passphrase_file" "$backup_key"
trap cleanup_all EXIT ERR INT TERM
[[ "$(sha256sum "$W2CPAY_RESTORE_SNAPSHOT_PUBLIC_KEY" | awk '{print $1}')" == "$backup_key_pin" ]] || die "frozen backup verification key pin mismatch"
w2cpay_restore_snapshot_verify
backup_epoch="$(date -u -d "$W2CPAY_RESTORE_VERIFIED_BACKUP_COMPLETED_AT" +%s 2>/dev/null)" || die "backup completion time is invalid"
rpo=$(( host_epoch-backup_epoch )); (( rpo >= 0 && rpo <= max_rpo )) || die "backup is outside the RPO preflight objective"
archive_bytes="$(stat -c '%s' "$backup_file")"; host_available_kib="$(df -Pk "$report_parent" | awk 'NR==2{print $4}')"
postgres_available_kib="$("${compose[@]}" exec -T postgres sh -c 'df -Pk "${PGDATA:-/var/lib/postgresql/data}" | awk '\''NR==2{print $4}'\''')" || die "cannot determine PostgreSQL volume capacity"
[[ "$archive_bytes" =~ ^[0-9]+$ && "$host_available_kib" =~ ^[0-9]+$ && "$postgres_available_kib" =~ ^[0-9]+$ ]] || die "cannot determine capacity"
required_bytes=$(( archive_bytes*capacity_factor )); host_available_bytes=$(( host_available_kib*1024 )); postgres_available_bytes=$(( postgres_available_kib*1024 ))
(( host_available_bytes >= required_bytes && postgres_available_bytes >= required_bytes )) || die "insufficient capacity for frozen inputs, restore and evidence"

# Cleanup authorization needs the same pinned drill public key, an unused run id,
# and the exact confirmation string below. No cleanup or database mutation occurs here.
cleanup_confirm="DROP_DR_DRILL:$target_database:$run_id"
checked_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
tmp="$report_file.partial"
printf 'format=w2cpay-dr-drill-preflight-v1\ndrill_run_id=%s\ntarget_database=%s\nprimary_database=%s\nchecked_at=%s\nbackup_id=%s\nbackup_completed_at=%s\nbackup_sha256=%s\nbackup_key_sha256=%s\ndrill_key_sha256=%s\npostgres_major=16\nclock_skew_seconds=%s\nmax_rpo_seconds=%s\nmax_rto_seconds=%s\nobserved_backup_age_seconds=%s\ncapacity_factor=%s\nrequired_capacity_bytes=%s\nhost_available_capacity_bytes=%s\npostgres_available_capacity_bytes=%s\nevidence_directory_mode=0700\ncleanup_confirmation=%s\nresult=PASS\ndatabase_modified=false\n' \
  "$run_id" "$target_database" "$primary_database" "$checked_at" "$W2CPAY_RESTORE_VERIFIED_BACKUP_ID" "$W2CPAY_RESTORE_VERIFIED_BACKUP_COMPLETED_AT" "$W2CPAY_RESTORE_VERIFIED_ARCHIVE_SHA256" "$backup_key_pin" "$drill_key_pin" "$skew" "$max_rpo" "$max_rto" "$rpo" "$capacity_factor" "$required_bytes" "$host_available_bytes" "$postgres_available_bytes" "$cleanup_confirm" >"$tmp"
openssl dgst -sha256 -sign "$key_snapshot/private.pem" -out "$report_file.sig.partial" "$tmp"
chmod 0400 "$tmp" "$report_file.sig.partial"; mv "$report_file.sig.partial" "$report_file.sig"; mv "$tmp" "$report_file"
w2cpay_restore_snapshot_cleanup
rm -f -- "$key_snapshot/private.pem" "$key_snapshot/public.pem" "$key_snapshot/derived.pem"; rmdir -- "$key_snapshot"; trap - EXIT INT TERM
echo "DR drill preflight: PASS"
echo "Signed report: $report_file"
echo "No database was created, restored, dropped, migrated, or modified."
