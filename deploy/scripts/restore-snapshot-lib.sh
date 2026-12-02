#!/usr/bin/env bash

# Shared, sourced-only helpers for restore-check.sh and restore.sh.
# Callers must enable `set -Eeuo pipefail`.

w2cpay_restore_require_command() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "$1 is required" >&2
    return 1
  }
}

w2cpay_restore_require_regular_source() {
  local source_path="$1"
  local source_label="$2"

  if [[ -L "$source_path" ]]; then
    echo "$source_label must not be a symbolic link" >&2
    return 1
  fi
  if [[ ! -f "$source_path" || ! -r "$source_path" ]]; then
    echo "$source_label must be a readable regular file" >&2
    return 1
  fi
}

w2cpay_restore_absolute_source() {
  local source_path="$1"
  local source_label="$2"
  local source_dir source_name

  source_dir="$(cd -- "$(dirname -- "$source_path")" && pwd -P)" || {
    echo "$source_label parent directory is unavailable" >&2
    return 1
  }
  source_name="$(basename -- "$source_path")"
  case "$source_name" in
    *$'\n'* | *$'\r'*)
      echo "$source_label filename contains a forbidden line break" >&2
      return 1
      ;;
  esac
  printf '%s/%s' "$source_dir" "$source_name"
}

w2cpay_restore_snapshot_cleanup() {
  local snapshot_dir snapshot_identity

  if [[ "${W2CPAY_RESTORE_SNAPSHOT_ACTIVE:-0}" != "1" ]]; then
    return 0
  fi
  snapshot_dir="${W2CPAY_RESTORE_SNAPSHOT_DIR:-}"
  if [[ -z "$snapshot_dir" || -L "$snapshot_dir" || ! -d "$snapshot_dir" ]]; then
    echo "Refusing to clean an invalid restore snapshot directory" >&2
    return 1
  fi
  if ! snapshot_identity="$(stat -c '%d:%i' -- "$snapshot_dir")"; then
    echo "Cannot verify the restore snapshot directory identity" >&2
    return 1
  fi
  if [[ "$snapshot_identity" != "${W2CPAY_RESTORE_SNAPSHOT_ID:-}" ]]; then
    echo "Refusing to clean a replaced restore snapshot directory" >&2
    return 1
  fi

  chmod 0700 "$snapshot_dir" 2>/dev/null || true
  rm -f -- \
    "$snapshot_dir/archive.dump.enc" \
    "$snapshot_dir/archive.dump.enc.sha256" \
    "$snapshot_dir/archive.dump.enc.sig" \
    "$snapshot_dir/archive.dump.enc.metadata" \
    "$snapshot_dir/archive.dump.enc.metadata.sig" \
    "$snapshot_dir/passphrase" \
    "$snapshot_dir/signing-public.pem" \
    "$snapshot_dir/archive.list"
  rmdir -- "$snapshot_dir"

  unset W2CPAY_RESTORE_SNAPSHOT_ACTIVE
  unset W2CPAY_RESTORE_SNAPSHOT_ID
  unset W2CPAY_RESTORE_SNAPSHOT_DIR
  unset W2CPAY_RESTORE_SNAPSHOT_ARCHIVE
  unset W2CPAY_RESTORE_SNAPSHOT_MANIFEST
  unset W2CPAY_RESTORE_SNAPSHOT_SIGNATURE
  unset W2CPAY_RESTORE_SNAPSHOT_METADATA
  unset W2CPAY_RESTORE_SNAPSHOT_METADATA_SIGNATURE
  unset W2CPAY_RESTORE_SNAPSHOT_PASSPHRASE
  unset W2CPAY_RESTORE_SNAPSHOT_PUBLIC_KEY
  unset W2CPAY_RESTORE_SNAPSHOT_LIST
  unset W2CPAY_RESTORE_ORIGINAL_BASENAME
  unset W2CPAY_RESTORE_VERIFIED_BACKUP_ID
  unset W2CPAY_RESTORE_VERIFIED_BACKUP_COMPLETED_AT
  unset W2CPAY_RESTORE_VERIFIED_ARCHIVE_SHA256
}

w2cpay_restore_snapshot_copy() {
  local source_path="$1"
  local destination_path="$2"
  local source_label="$3"

  # Recheck immediately before copying. `cp -P` never dereferences a SOURCE
  # symlink; if a concurrent rename changes the source into one, the snapshot
  # becomes a symlink and the post-copy check rejects it.
  w2cpay_restore_require_regular_source "$source_path" "$source_label"
  cp -P -- "$source_path" "$destination_path"
  if [[ -L "$destination_path" || ! -f "$destination_path" ]]; then
    echo "$source_label changed type while the private snapshot was created" >&2
    return 1
  fi
  chmod 0400 "$destination_path"
}

w2cpay_restore_snapshot_create() {
  local selected_archive="$1"
  local passphrase_source="$2"
  local public_key_source="$3"
  local archive_source manifest_source signature_source metadata_source metadata_signature_source
  local snapshot_parent

  if [[ "${W2CPAY_RESTORE_SNAPSHOT_ACTIVE:-0}" == "1" ]]; then
    echo "A restore input snapshot is already active" >&2
    return 1
  fi
  unset W2CPAY_RESTORE_SNAPSHOT_ACTIVE
  unset W2CPAY_RESTORE_SNAPSHOT_ID
  unset W2CPAY_RESTORE_SNAPSHOT_DIR
  unset W2CPAY_RESTORE_SNAPSHOT_ARCHIVE
  unset W2CPAY_RESTORE_SNAPSHOT_MANIFEST
  unset W2CPAY_RESTORE_SNAPSHOT_SIGNATURE
  unset W2CPAY_RESTORE_SNAPSHOT_METADATA
  unset W2CPAY_RESTORE_SNAPSHOT_METADATA_SIGNATURE
  unset W2CPAY_RESTORE_SNAPSHOT_PASSPHRASE
  unset W2CPAY_RESTORE_SNAPSHOT_PUBLIC_KEY
  unset W2CPAY_RESTORE_SNAPSHOT_LIST
  unset W2CPAY_RESTORE_ORIGINAL_BASENAME
  unset W2CPAY_RESTORE_VERIFIED_BACKUP_ID
  unset W2CPAY_RESTORE_VERIFIED_BACKUP_COMPLETED_AT
  unset W2CPAY_RESTORE_VERIFIED_ARCHIVE_SHA256

  w2cpay_restore_require_command mktemp
  w2cpay_restore_require_command cp
  w2cpay_restore_require_command chmod
  w2cpay_restore_require_command stat

  archive_source="$(
    w2cpay_restore_absolute_source "$selected_archive" "Backup archive"
  )"
  passphrase_source="$(
    w2cpay_restore_absolute_source "$passphrase_source" "Backup passphrase"
  )"
  public_key_source="$(
    w2cpay_restore_absolute_source "$public_key_source" "Backup signing public key"
  )"
  manifest_source="$archive_source.sha256"
  signature_source="$archive_source.sig"
  metadata_source="$archive_source.metadata"
  metadata_signature_source="$archive_source.metadata.sig"

  w2cpay_restore_require_regular_source "$archive_source" "Backup archive"
  w2cpay_restore_require_regular_source "$manifest_source" "Backup SHA-256 manifest"
  w2cpay_restore_require_regular_source "$signature_source" "Backup signature"
  w2cpay_restore_require_regular_source "$metadata_source" "Backup canonical metadata"
  w2cpay_restore_require_regular_source "$metadata_signature_source" "Backup metadata signature"
  w2cpay_restore_require_regular_source "$passphrase_source" "Backup passphrase"
  w2cpay_restore_require_regular_source "$public_key_source" "Backup signing public key"

  snapshot_parent="${W2CPAY_RESTORE_SNAPSHOT_PARENT:-${TMPDIR:-/tmp}}"
  if [[ -L "$snapshot_parent" || ! -d "$snapshot_parent" || ! -w "$snapshot_parent" ]]; then
    echo "Restore snapshot parent must be a writable regular directory, not a symlink" >&2
    return 1
  fi

  umask 077
  W2CPAY_RESTORE_SNAPSHOT_DIR="$(
    mktemp -d "$snapshot_parent/w2cpay-restore.XXXXXXXX"
  )"
  chmod 0700 "$W2CPAY_RESTORE_SNAPSHOT_DIR"

  W2CPAY_RESTORE_SNAPSHOT_ARCHIVE="$W2CPAY_RESTORE_SNAPSHOT_DIR/archive.dump.enc"
  W2CPAY_RESTORE_SNAPSHOT_MANIFEST="$W2CPAY_RESTORE_SNAPSHOT_DIR/archive.dump.enc.sha256"
  W2CPAY_RESTORE_SNAPSHOT_SIGNATURE="$W2CPAY_RESTORE_SNAPSHOT_DIR/archive.dump.enc.sig"
  W2CPAY_RESTORE_SNAPSHOT_METADATA="$W2CPAY_RESTORE_SNAPSHOT_DIR/archive.dump.enc.metadata"
  W2CPAY_RESTORE_SNAPSHOT_METADATA_SIGNATURE="$W2CPAY_RESTORE_SNAPSHOT_DIR/archive.dump.enc.metadata.sig"
  W2CPAY_RESTORE_SNAPSHOT_PASSPHRASE="$W2CPAY_RESTORE_SNAPSHOT_DIR/passphrase"
  W2CPAY_RESTORE_SNAPSHOT_PUBLIC_KEY="$W2CPAY_RESTORE_SNAPSHOT_DIR/signing-public.pem"
  W2CPAY_RESTORE_SNAPSHOT_LIST="$W2CPAY_RESTORE_SNAPSHOT_DIR/archive.list"
  W2CPAY_RESTORE_ORIGINAL_BASENAME="$(basename -- "$archive_source")"
  W2CPAY_RESTORE_SNAPSHOT_ID="$(
    stat -c '%d:%i' -- "$W2CPAY_RESTORE_SNAPSHOT_DIR"
  )"
  W2CPAY_RESTORE_SNAPSHOT_ACTIVE=1
  trap w2cpay_restore_snapshot_cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  w2cpay_restore_snapshot_copy \
    "$archive_source" "$W2CPAY_RESTORE_SNAPSHOT_ARCHIVE" "Backup archive"
  w2cpay_restore_snapshot_copy \
    "$manifest_source" "$W2CPAY_RESTORE_SNAPSHOT_MANIFEST" "Backup SHA-256 manifest"
  w2cpay_restore_snapshot_copy \
    "$signature_source" "$W2CPAY_RESTORE_SNAPSHOT_SIGNATURE" "Backup signature"
  w2cpay_restore_snapshot_copy \
    "$metadata_source" "$W2CPAY_RESTORE_SNAPSHOT_METADATA" "Backup canonical metadata"
  w2cpay_restore_snapshot_copy \
    "$metadata_signature_source" "$W2CPAY_RESTORE_SNAPSHOT_METADATA_SIGNATURE" "Backup metadata signature"
  w2cpay_restore_snapshot_copy \
    "$passphrase_source" "$W2CPAY_RESTORE_SNAPSHOT_PASSPHRASE" "Backup passphrase"
  w2cpay_restore_snapshot_copy \
    "$public_key_source" "$W2CPAY_RESTORE_SNAPSHOT_PUBLIC_KEY" "Backup signing public key"

  : > "$W2CPAY_RESTORE_SNAPSHOT_LIST"
  chmod 0600 "$W2CPAY_RESTORE_SNAPSHOT_LIST"
  chmod 0500 "$W2CPAY_RESTORE_SNAPSHOT_DIR"
}

w2cpay_restore_snapshot_verify() {
  local expected_hash expected_name manifest_extra actual_hash metadata_format metadata_backup_id metadata_completed_at metadata_archive_sha metadata_schema
  local postgres_image="${W2CPAY_POSTGRES_IMAGE:-postgres:16.14-alpine3.23}"

  w2cpay_restore_require_command docker
  w2cpay_restore_require_command openssl
  w2cpay_restore_require_command sha256sum
  w2cpay_restore_require_command awk

  openssl dgst -sha256 \
    -verify "$W2CPAY_RESTORE_SNAPSHOT_PUBLIC_KEY" \
    -signature "$W2CPAY_RESTORE_SNAPSHOT_SIGNATURE" \
    "$W2CPAY_RESTORE_SNAPSHOT_ARCHIVE"
  openssl dgst -sha256 \
    -verify "$W2CPAY_RESTORE_SNAPSHOT_PUBLIC_KEY" \
    -signature "$W2CPAY_RESTORE_SNAPSHOT_METADATA_SIGNATURE" \
    "$W2CPAY_RESTORE_SNAPSHOT_METADATA"

  IFS=' ' read -r expected_hash expected_name manifest_extra \
    < "$W2CPAY_RESTORE_SNAPSHOT_MANIFEST"
  case "$expected_hash" in
    '' | *[!0-9a-fA-F]*)
      echo "Backup manifest hash is invalid" >&2
      return 1
      ;;
  esac
  if [[ "${#expected_hash}" -ne 64 || -n "$manifest_extra" ]]; then
    echo "Backup manifest record is invalid" >&2
    return 1
  fi
  expected_name="${expected_name#\*}"
  if [[ "$expected_name" != "$W2CPAY_RESTORE_ORIGINAL_BASENAME" ]]; then
    echo "Backup manifest filename does not match the selected archive" >&2
    return 1
  fi

  actual_hash="$(sha256sum "$W2CPAY_RESTORE_SNAPSHOT_ARCHIVE" | awk '{print $1}')"
  if [[ "$actual_hash" != "${expected_hash,,}" ]]; then
    echo "Backup checksum mismatch" >&2
    return 1
  fi

  metadata_format="$(awk -F= '$1=="format"{n++;v=$2}END{if(n!=1)exit 1;print v}' "$W2CPAY_RESTORE_SNAPSHOT_METADATA")"
  metadata_backup_id="$(awk -F= '$1=="backup_id"{n++;v=$2}END{if(n!=1)exit 1;print v}' "$W2CPAY_RESTORE_SNAPSHOT_METADATA")"
  metadata_completed_at="$(awk -F= '$1=="completed_at"{n++;v=$2}END{if(n!=1)exit 1;print v}' "$W2CPAY_RESTORE_SNAPSHOT_METADATA")"
  metadata_archive_sha="$(awk -F= '$1=="archive_sha256"{n++;v=$2}END{if(n!=1)exit 1;print v}' "$W2CPAY_RESTORE_SNAPSHOT_METADATA")"
  metadata_schema="$(awk -F= '$1=="schema_version"{n++;v=$2}END{if(n!=1)exit 1;print v}' "$W2CPAY_RESTORE_SNAPSHOT_METADATA")"
  [[ "$(wc -l < "$W2CPAY_RESTORE_SNAPSHOT_METADATA")" -eq 5 && "$metadata_format" == w2cpay-backup-metadata-v1 && "$metadata_backup_id" =~ ^[A-Za-z0-9._:-]{8,128}$ && "$metadata_completed_at" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ && "$metadata_archive_sha" == "$actual_hash" && ( "$metadata_schema" == 46 || "$metadata_schema" == 47 || "$metadata_schema" == 48 || "$metadata_schema" == 49 || "$metadata_schema" == 50 || "$metadata_schema" == 51 || "$metadata_schema" == 52 || "$metadata_schema" == 53 || "$metadata_schema" == 54 ) ]] || { echo "Backup canonical metadata is invalid or does not bind the archive" >&2; return 1; }
  W2CPAY_RESTORE_VERIFIED_BACKUP_ID="$metadata_backup_id"
  W2CPAY_RESTORE_VERIFIED_BACKUP_COMPLETED_AT="$metadata_completed_at"
  W2CPAY_RESTORE_VERIFIED_ARCHIVE_SHA256="$metadata_archive_sha"
  export W2CPAY_RESTORE_VERIFIED_BACKUP_ID W2CPAY_RESTORE_VERIFIED_BACKUP_COMPLETED_AT W2CPAY_RESTORE_VERIFIED_ARCHIVE_SHA256

  openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
    -pass "file:$W2CPAY_RESTORE_SNAPSHOT_PASSPHRASE" \
    -in "$W2CPAY_RESTORE_SNAPSHOT_ARCHIVE" |
    docker run --rm -i \
      --network none \
      --read-only \
      --cap-drop ALL \
      --security-opt no-new-privileges \
      --user 70:70 \
      "$postgres_image" pg_restore --list \
      > "$W2CPAY_RESTORE_SNAPSHOT_LIST"

  grep -q 'w2cpay_table_owner' "$W2CPAY_RESTORE_SNAPSHOT_LIST" || {
    echo "Archive does not preserve w2cpay_table_owner metadata" >&2
    return 1
  }
  grep -q 'w2cpay_state_owner' "$W2CPAY_RESTORE_SNAPSHOT_LIST" || {
    echo "Archive does not preserve w2cpay_state_owner metadata" >&2
    return 1
  }
  grep -Eq '[[:space:]]ACL[[:space:]]' "$W2CPAY_RESTORE_SNAPSHOT_LIST" || {
    echo "Archive does not contain ACL entries" >&2
    return 1
  }
}
