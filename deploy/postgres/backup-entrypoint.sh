#!/bin/sh
set -eu

secret_file="${W2CPAY_DATABASE_BACKUP_PASSWORD_FILE:-/run/secrets/database_backup_password}"
if [ ! -r "$secret_file" ]; then
  echo "Backup database password is missing" >&2
  exit 1
fi

export PGPASSWORD
PGPASSWORD="$(tr -d '\r\n' < "$secret_file")"

export PGHOST="${PGHOST:-postgres}"
export PGPORT="${PGPORT:-5432}"
export PGUSER="${PGUSER:-w2cpay_backup_login}"
export PGDATABASE="${PGDATABASE:-w2cpay}"

# The coordinator transaction validates clean Schema54, holds the same W2C
# release-operation advisory fence used by supported migrators, and exports a
# REPEATABLE READ snapshot. pg_dump imports that exact snapshot. Therefore the
# schema marker reported in the frame and the bytes in the dump are one
# database view even if an unsupported raw migrator ignores the W2C fence.
coordinator_pid=""
work_dir="$(mktemp -d /tmp/w2cpay-backup-snapshot.XXXXXX)"
chmod 0700 "$work_dir"
coordinator_in="$work_dir/coordinator.in"
coordinator_out="$work_dir/coordinator.out"
coordinator_error="$work_dir/coordinator.error"
mkfifo "$coordinator_in" "$coordinator_out"
chmod 0600 "$coordinator_in" "$coordinator_out"
: > "$coordinator_error"
chmod 0600 "$coordinator_error"

cleanup() {
  exec 3>&- 2>/dev/null || true
  exec 4<&- 2>/dev/null || true
  if [ -n "$coordinator_pid" ]; then
    kill "$coordinator_pid" 2>/dev/null || true
    wait "$coordinator_pid" 2>/dev/null || true
  fi
  rm -f -- "$coordinator_in" "$coordinator_out" "$coordinator_error"
  rmdir -- "$work_dir" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

psql \
  --no-psqlrc \
  --quiet \
  --no-align \
  --tuples-only \
  --set=ON_ERROR_STOP=1 \
  < "$coordinator_in" \
  > "$coordinator_out" \
  2> "$coordinator_error" &
coordinator_pid=$!

# Keep the input descriptor open after the first command batch. The psql
# session cannot commit and release its exported snapshot until pg_dump has
# completed and this script explicitly sends COMMIT.
exec 3> "$coordinator_in"
exec 4< "$coordinator_out"
cat >&3 <<'PSQL'
\o /dev/null
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL idle_in_transaction_session_timeout = 0;
SELECT pg_catalog.pg_advisory_xact_lock(6283158442108079431);

DO $schema_guard$
DECLARE
    v_count bigint;
    v_version bigint;
    v_dirty boolean;
BEGIN
    SELECT count(*), min(version), bool_or(dirty)
    INTO v_count, v_version, v_dirty
    FROM public.schema_migrations;

    IF v_count <> 1
       OR v_version IS DISTINCT FROM 54
       OR v_dirty IS DISTINCT FROM false THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'backup requires exactly clean Schema54';
    END IF;
END
$schema_guard$;
\o
SELECT
    'W2CPAY_BACKUP_SNAPSHOT_V1|schema_version=54|schema_dirty=false|snapshot='
    || pg_catalog.pg_export_snapshot();
PSQL

if ! IFS= read -r snapshot_frame <&4; then
  echo "Backup refused: snapshot coordinator exited before readiness" >&2
  cat "$coordinator_error" >&2
  exit 1
fi

case "$snapshot_frame" in
  'W2CPAY_BACKUP_SNAPSHOT_V1|schema_version=54|schema_dirty=false|snapshot='*)
    snapshot_id="${snapshot_frame#*|snapshot=}"
    ;;
  *)
    echo "Backup refused: snapshot coordinator returned an invalid frame" >&2
    exit 1
    ;;
esac
if ! printf '%s\n' "$snapshot_id" |
  grep -Eq '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{8}-[1-9][0-9]*$'; then
  echo "Backup refused: exported PostgreSQL snapshot identity is invalid" >&2
  exit 1
fi

# stdout is a fixed state frame followed immediately by one custom-format
# dump. The frame is emitted only after the snapshot's Schema54 marker has
# been validated; a pg_dump failure makes the whole pipeline fail closed.
printf '%s\n' 'W2CPAY_BACKUP_STREAM_V1|schema_version=54|schema_dirty=false'
if ! pg_dump \
  --format=custom \
  --compress=9 \
  --snapshot="$snapshot_id"; then
  echo "Backup refused: pg_dump failed" >&2
  exit 1
fi

cat >&3 <<'PSQL'
\o /dev/null
COMMIT;
\q
PSQL
exec 3>&-
if ! wait "$coordinator_pid"; then
  echo "Backup refused: snapshot coordinator did not commit cleanly" >&2
  cat "$coordinator_error" >&2
  exit 1
fi
coordinator_pid=""

trap - EXIT HUP INT TERM
cleanup
