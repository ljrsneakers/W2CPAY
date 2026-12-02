#!/usr/bin/env bash
set -Eeuo pipefail

[[ $# -eq 1 ]] || { echo "Usage: $0 BACKUP.dump.enc" >&2; exit 2; }
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
passphrase_file="${W2CPAY_BACKUP_PASSPHRASE_FILE:-$repo_dir/deploy/secrets/backup_passphrase}"
signing_public_key="${W2CPAY_BACKUP_SIGNING_PUBLIC_KEY_FILE:-$repo_dir/deploy/secrets/backup_signing_public.pem}"

# shellcheck source=restore-snapshot-lib.sh
source "$repo_dir/deploy/scripts/restore-snapshot-lib.sh"

w2cpay_restore_snapshot_create "$1" "$passphrase_file" "$signing_public_key"
w2cpay_restore_snapshot_verify
w2cpay_restore_snapshot_cleanup
trap - EXIT INT TERM

echo "Restore preflight passed: archive and canonical metadata signatures, bound checksum, decryption, archive structure, owners, and ACL metadata are valid."
echo "No database was modified."
