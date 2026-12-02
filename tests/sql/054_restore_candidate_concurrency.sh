#!/bin/sh
set -eu
set +x

# Destructive regression for a disposable, exact clean-v46 PostgreSQL 16 DB.
# It proves the marker cannot return until an already-running money-path
# statement commits, and no money-path statement can commit after marker return.
: "${PGHOST:?}" "${PGPORT:?}" "${PGUSER:?}" "${PGDATABASE:?}" "${W2CPAY_TEST_POSTGRES_PASSWORD:?}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
psql_owner(){ PGPASSWORD="$W2CPAY_TEST_POSTGRES_PASSWORD" psql -X -v ON_ERROR_STOP=1 -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" "$@"; }

[ "$(psql_owner -qAtc "select version||':'||dirty from public.schema_migrations")" = "46:false" ] || { echo 'exact clean v46 required' >&2; exit 1; }
psql_owner -q <<'SQL'
CREATE ROLE sql054_marker LOGIN IN ROLE w2cpay_restore_marker;
SET ROLE w2cpay_table_owner;
INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES('00000000-0000-7000-8000-000000005401','sql054_marker','sql054m@example.invalid',repeat('m',32),true);
INSERT INTO infra.restore_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES('sql054_marker','00000000-0000-7000-8000-000000005401','MARKER',decode(repeat('54',32),'hex'));
RESET ROLE;
SQL

psql_owner -q >"$tmp/worker" 2>&1 <<'SQL' &
BEGIN;
UPDATE webhook.deliveries SET updated_at=updated_at WHERE false;
SELECT pg_sleep(3);
COMMIT;
SQL
worker=$!
sleep 1
started="$(date +%s)"
psql_owner -qAt >"$tmp/marker" <<'SQL'
SET SESSION AUTHORIZATION sql054_marker;
SELECT result_disposition FROM infra.mark_restore_candidate_v1('54000000-0000-7000-8000-000000000001','sql054-backup-0001',statement_timestamp()-interval '20 seconds',statement_timestamp()-interval '10 seconds',60,60,'concurrent marker serialization evidence',decode(repeat('61',32),'hex'),decode(repeat('62',32),'hex'));
SQL
elapsed=$(( $(date +%s) - started ))
wait "$worker"
[ "$elapsed" -ge 2 ] || { echo "marker returned before old worker commit (${elapsed}s)" >&2; exit 1; }
grep -qx 'RESTORE_CANDIDATE' "$tmp/marker"

if psql_owner -q -c 'UPDATE webhook.deliveries SET updated_at=updated_at WHERE false' >"$tmp/post" 2>&1; then
  echo 'post-marker worker escaped fence' >&2; exit 1
fi
grep -q 'restore candidate' "$tmp/post"
if psql_owner -q -c "UPDATE infra.restore_markers_v1 SET reason='tampered restore marker evidence'" >"$tmp/tamper" 2>&1; then
  echo 'restore marker tamper succeeded' >&2; exit 1
fi
grep -q 'append-only' "$tmp/tamper"
echo 'SQL054 restore marker concurrency and tamper: PASS'
