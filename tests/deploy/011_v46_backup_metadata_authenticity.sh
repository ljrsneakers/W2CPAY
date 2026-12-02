#!/usr/bin/env bash
set -Eeuo pipefail
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
backup="$repo/deploy/scripts/backup.sh"
entrypoint="$repo/deploy/postgres/backup-entrypoint.sh"
snapshot="$repo/deploy/scripts/restore-snapshot-lib.sh"
fail(){ echo "011_v46_backup_metadata_authenticity.sh: FAIL: $*" >&2; exit 1; }
grep -Fq 'format=w2cpay-backup-metadata-v1' "$backup" || fail 'backup does not emit canonical V1 metadata'
grep -Fq 'archive_sha256=%s' "$backup" || fail 'metadata does not bind encrypted archive digest'
grep -Fq 'schema_version=%s' "$backup" || fail 'metadata does not bind the database-reported schema version'
grep -Fq 'W2CPAY_BACKUP_STREAM_V1|schema_version=54|schema_dirty=false' "$backup" || fail 'backup does not require the exact clean-V54 stream frame'
grep -Fq 'pg_advisory_xact_lock(6283158442108079431)' "$entrypoint" || fail 'backup does not hold the W2C release-operation fence during pg_dump'
grep -Fq 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY' "$entrypoint" || fail 'backup schema proof is not a stable database snapshot'
grep -Fq 'pg_export_snapshot()' "$entrypoint" || fail 'backup does not export the validated Schema54 snapshot'
grep -Fq -- '--snapshot="$snapshot_id"' "$entrypoint" || fail 'pg_dump is not bound to the validated Schema54 snapshot'
grep -Fq 'v_count <> 1' "$entrypoint" || fail 'backup accepts a malformed migration marker relation'
grep -Fq 'v_version IS DISTINCT FROM 54' "$entrypoint" || fail 'backup does not require the approved schema ceiling'
grep -Fq 'v_dirty IS DISTINCT FROM false' "$entrypoint" || fail 'backup accepts a dirty schema'
grep -Fq 'openssl dgst -sha256 -sign "$signing_key_file"' "$backup" || fail 'metadata lacks detached signature'
grep -Fq 'Backup metadata signature' "$snapshot" || fail 'restore does not freeze metadata signature'
grep -Fq 'W2CPAY_RESTORE_SNAPSHOT_METADATA_SIGNATURE' "$snapshot" || fail 'restore does not verify frozen metadata signature'
grep -Fq 'metadata_archive_sha" == "$actual_hash"' "$snapshot" || fail 'signed metadata digest is not compared to frozen archive'
grep -Fq 'W2CPAY_RESTORE_VERIFIED_BACKUP_COMPLETED_AT' "$snapshot" || fail 'verified completion time is not exported to marker'
grep -Fq 'metadata_schema" == 46 || "$metadata_schema" == 47 || "$metadata_schema" == 48' "$snapshot" || fail 'signed V46/V47/V48 metadata policy is absent'
echo '011_v46_backup_metadata_authenticity.sh: PASS'
