#!/usr/bin/env bash
set -Eeuo pipefail

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
compose_file="$repo_dir/docker-compose.yml"
env_file="${W2CPAY_ENV_FILE:-$repo_dir/.env}"
backup_dir="${W2CPAY_BACKUP_DIR:-$repo_dir/backups}"
passphrase_file="${W2CPAY_BACKUP_PASSPHRASE_FILE:-$repo_dir/deploy/secrets/backup_passphrase}"
signing_key_file="${W2CPAY_BACKUP_SIGNING_PRIVATE_KEY_FILE:-$repo_dir/deploy/secrets/backup_signing_private.pem}"
retention_days="${W2CPAY_BACKUP_RETENTION_DAYS:-30}"

command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
[[ -r "$passphrase_file" ]] || { echo "Backup passphrase file is unreadable" >&2; exit 1; }
[[ -r "$signing_key_file" ]] || { echo "Backup signing private key is unreadable" >&2; exit 1; }
[[ "$retention_days" =~ ^[1-9][0-9]*$ ]] || { echo "Invalid retention days" >&2; exit 1; }

mkdir -p "$backup_dir"
backup_dir="$(cd "$backup_dir" && pwd -P)"
[[ "$backup_dir" != "/" && "$backup_dir" != "$HOME" ]] || {
  echo "Refusing unsafe backup directory: $backup_dir" >&2
  exit 1
}
chmod 0700 "$backup_dir"
umask 077

lock_dir="$backup_dir/.w2cpay-backup.lock"
if ! mkdir -- "$lock_dir" 2>/dev/null; then
  echo "Another backup may be active: $lock_dir" >&2
  echo "Remove this lock only after confirming no backup process is running." >&2
  exit 1
fi
printf '%s\n' "$$" > "$lock_dir/pid"
release_backup_lock() {
  rm -f -- "$lock_dir/pid"
  rmdir -- "$lock_dir" 2>/dev/null || true
}
trap release_backup_lock EXIT

compose=(docker compose --file "$compose_file")
[[ -r "$env_file" ]] && compose+=(--env-file "$env_file")

timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
final_file="$backup_dir/w2cpay-${timestamp}.dump.enc"
temporary_file="$final_file.partial"
manifest_file="$final_file.sha256"
signature_file="$final_file.sig"
metadata_file="$final_file.metadata"
metadata_signature_file="$final_file.metadata.sig"
temporary_signature="$signature_file.partial"
temporary_manifest="$manifest_file.partial"
temporary_metadata="$metadata_file.partial"
temporary_metadata_signature="$metadata_signature_file.partial"
temporary_schema_state="$final_file.schema-state.partial"
for candidate in \
  "$final_file" "$signature_file" "$manifest_file" "$metadata_file" "$metadata_signature_file" \
  "$temporary_file" "$temporary_signature" "$temporary_manifest" "$temporary_metadata" "$temporary_metadata_signature" \
  "$temporary_schema_state"; do
  [[ ! -e "$candidate" ]] || {
    echo "Refusing to overwrite an existing backup artifact: $candidate" >&2
    exit 1
  }
done

committed=false
published_archive=false
published_signature=false
published_manifest=false
cleanup_backup_publish() {
  rm -f -- "$temporary_file" "$temporary_signature" "$temporary_manifest" "$temporary_metadata" "$temporary_metadata_signature" "$temporary_schema_state"
  if [[ "$committed" != true ]]; then
    [[ "$published_archive" != true ]] || rm -f -- "$final_file"
    [[ "$published_signature" != true ]] || rm -f -- "$signature_file"
    [[ "$published_manifest" != true ]] || rm -f -- "$manifest_file"
    rm -f -- "$metadata_file" "$metadata_signature_file"
  fi
  release_backup_lock
}
trap cleanup_backup_publish EXIT

"${compose[@]}" --profile tools run --rm -T backup-tool |
  {
    IFS= read -r schema_state
    case "$schema_state" in
      'W2CPAY_BACKUP_STREAM_V1|schema_version=54|schema_dirty=false')
        printf '%s\n' '54' > "$temporary_schema_state"
        ;;
      *)
        echo "Backup tool returned an invalid or unsafe schema state" >&2
        exit 1
        ;;
    esac
    cat
  } |
  openssl enc -aes-256-cbc -salt -pbkdf2 -iter 600000 \
    -pass "file:$passphrase_file" -out "$temporary_file"

test -s "$temporary_file"
test -s "$temporary_schema_state"
schema_version="$(tr -d '\r\n' < "$temporary_schema_state")"
[[ "$schema_version" == "54" ]] || {
  echo "Backup tool did not bind a clean approved schema version" >&2
  exit 1
}
openssl dgst -sha256 -sign "$signing_key_file" -out "$temporary_signature" "$temporary_file"
test -s "$temporary_signature"
archive_sha256="$(sha256sum "$temporary_file" | awk '{print $1}')"
printf '%s  %s\n' "$archive_sha256" "$(basename -- "$final_file")" > "$temporary_manifest"
test -s "$temporary_manifest"
completed_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
backup_id="w2cpay-${timestamp}-${archive_sha256:0:16}"
printf 'format=w2cpay-backup-metadata-v1\nbackup_id=%s\ncompleted_at=%s\narchive_sha256=%s\nschema_version=%s\n' \
  "$backup_id" "$completed_at" "$archive_sha256" "$schema_version" > "$temporary_metadata"
openssl dgst -sha256 -sign "$signing_key_file" -out "$temporary_metadata_signature" "$temporary_metadata"
test -s "$temporary_metadata"; test -s "$temporary_metadata_signature"
rm -f -- "$temporary_schema_state"

# Publish sidecars first and the encrypted archive last. The archive name is the
# commit marker: consumers never observe it before its signature and manifest.
mv -- "$temporary_signature" "$signature_file"
published_signature=true
mv -- "$temporary_manifest" "$manifest_file"
published_manifest=true
mv -- "$temporary_metadata_signature" "$metadata_signature_file"
mv -- "$temporary_metadata" "$metadata_file"
mv -- "$temporary_file" "$final_file"
published_archive=true
committed=true

find "$backup_dir" -maxdepth 1 -type f \
  \( -name 'w2cpay-*.dump.enc' -o -name 'w2cpay-*.dump.enc.sha256' -o -name 'w2cpay-*.dump.enc.sig' -o -name 'w2cpay-*.dump.enc.metadata' -o -name 'w2cpay-*.dump.enc.metadata.sig' \) \
  -mtime "+$retention_days" -delete

trap - EXIT
release_backup_lock
echo "Encrypted backup created: $final_file"
echo "Integrity manifest: $manifest_file"
echo "Authenticity signature: $signature_file"
echo "Signed canonical metadata: $metadata_file"
