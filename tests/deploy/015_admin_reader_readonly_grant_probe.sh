#!/usr/bin/env bash
set -Eeuo pipefail

# Real-database permission probe for the invoice/wallet admin readers.
#
# Purpose: close the runtime-42501 validation gap that Docker Go unit tests
# structurally cannot cover (mock queryer, no real roles) and the sole DB
# integration test cannot cover (schema pinned to v19, before the 000022
# REVOKE). This stands up an ephemeral PostgreSQL 16, applies the released
# migrations up-to 54 exactly as the production migrator does, provisions the
# two runtime logins exactly as deploy/postgres does, then proves three things
# purely by observing SELECT permission:
#
#   (A) POSITIVE  -- w2cpay_readonly_login (the pool option (2) routes the
#       invoice/wallet readers to) can SELECT every reader table. This is the
#       empirical proof that the read-only pool actually resolves 42501.
#   (B) NEGATIVE  -- w2cpay_api_login is DENIED (SQLSTATE 42501) on the four
#       tables 000022 revoked from w2cpay_api. This proves the bug is real at
#       the release ceiling (v54), i.e. the reader would 42501 on the api pool.
#   (C) CONTROL   -- w2cpay_api_login still reads merchant.merchants (never
#       revoked). This proves the api login itself is functional, so the four
#       denials above are genuinely table-level permission, not a broken login.
#
# Read-only observation only: applies existing released migrations to a
# throwaway container, creates no production object, changes no ceiling, and
# touches no money/finality path.

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../docker/w2cpay-docker-test-lifecycle.sh
source "$repo/tests/docker/w2cpay-docker-test-lifecycle.sh"
w2cpay_test_lifecycle_init
w2cpay_test_install_traps

image="${W2CPAY_TEST_POSTGRES_IMAGE:-postgres:16-alpine}"
suffix="${W2CPAY_TEST_RUN_ID:0:12}"
name="w2cpay-reader-probe-pg16-$suffix"
network="w2cpay-reader-probe-net-$suffix"
pg_data_volume="w2cpay-reader-probe-pgdata-$suffix"
database="w2cpay"
password="fixture-$W2CPAY_TEST_RUN_ID"
schema_target=54
pg_env_file="$(mktemp)"
migrate_log="$(mktemp)"
w2cpay_test_register_secret_file "$pg_env_file"
w2cpay_test_register_secret_file "$migrate_log"
w2cpay_test_register_secret_value "$password"
chmod 600 "$pg_env_file"
printf 'POSTGRES_PASSWORD=%s\nPOSTGRES_DB=%s\n' "$password" "$database" >"$pg_env_file"

fail() { echo "015_admin_reader_readonly_grant_probe.sh: FAIL: $*" >&2; exit 1; }

docker network create "${W2CPAY_TEST_LABEL_ARGS[@]}" --internal "$network" >/dev/null
docker volume create "${W2CPAY_TEST_LABEL_ARGS[@]}" "$pg_data_volume" >/dev/null
MSYS2_ARG_CONV_EXCL='type=volume' docker run -d "${W2CPAY_TEST_LABEL_ARGS[@]}" \
  --name "$name" --network "$network" --env-file "$pg_env_file" \
  --mount "type=volume,src=${pg_data_volume},dst=/var/lib/postgresql/data" \
  "$image" >/dev/null

consecutive=0
for _ in {1..60}; do
  if docker exec "$name" pg_isready -h 127.0.0.1 -U postgres -d postgres >/dev/null 2>&1; then
    consecutive=$((consecutive + 1))
  else
    consecutive=0
  fi
  [[ "$consecutive" -ge 3 ]] && break
  sleep 1
done
[[ "$consecutive" -ge 3 ]] || fail 'temporary PostgreSQL 16 did not become stably ready'

# Superuser command channel (heredoc-friendly) and scalar query helper.
psql_super() { docker exec -i "$name" psql -X -q -v ON_ERROR_STOP=1 -U postgres -d "$database" "$@"; }
psql_scalar() { docker exec "$name" psql -X -Atq -v ON_ERROR_STOP=1 -U postgres -d "$database" -c "$1"; }
can_connect() { docker exec -u postgres "$name" psql -X -Atq -v ON_ERROR_STOP=1 -U "$1" -d "$database" -c 'SELECT 1' 2>/dev/null | grep -qx 1; }

# Observe SELECT permission as a given login role, distinguishing OK from a
# 42501 (insufficient_privilege) denial by a sentinel raised as the connected
# role -- version-independent, no reliance on psql error-text formatting.
probe() {
  local role="$1" src="$2" sql out
  sql="SET client_min_messages TO notice; DO \$p\$ BEGIN PERFORM ${src} LIMIT 1; RAISE NOTICE 'W2CPAY_PROBE=OK'; EXCEPTION WHEN insufficient_privilege THEN RAISE NOTICE 'W2CPAY_PROBE=DENIED'; END \$p\$;"
  out="$(docker exec -u postgres "$name" psql -X -Atq -U "$role" -d "$database" -c "$sql" 2>&1)" || true
  if printf '%s\n' "$out" | grep -q 'W2CPAY_PROBE=OK'; then
    printf 'OK'
  elif printf '%s\n' "$out" | grep -q 'W2CPAY_PROBE=DENIED'; then
    printf 'DENIED'
  else
    printf 'ERR(%s)' "$(printf '%s' "$out" | tr '\n' ' ' | sed 's/  */ /g')"
  fi
}

# Apply the released migrations 000001..000054 as the postgres superuser, in
# numeric order, exactly matching the production migrator's `up-to 54`. Files
# 000055+ are candidate-only and are deliberately excluded. psql-as-superuser
# is required because migrations SET ROLE to the owner roles.
echo "== applying released migrations up-to ${schema_target} (matches production migrator) =="
shopt -s nullglob
migration_files=("$repo"/migrations/*.up.sql)
shopt -u nullglob
[[ ${#migration_files[@]} -gt 0 ]] || fail 'no migration files were found under migrations/'
applied=0
for f in "${migration_files[@]}"; do
  base="$(basename "$f")"
  num="${base%%_*}"
  case "$num" in ''|*[!0-9]*) continue ;; esac
  num=$((10#$num))
  (( num >= 1 && num <= schema_target )) || continue
  if ! docker exec -i "$name" psql -X -q -v ON_ERROR_STOP=1 -U postgres -d "$database" >>"$migrate_log" 2>&1 <"$f"; then
    echo "----- migration $base failed; last log lines -----" >&2
    tail -n 40 "$migrate_log" >&2 || true
    fail "migration $base failed to apply under plain psql"
  fi
  applied=$((applied + 1))
  (( applied % 10 == 0 )) && echo "  ... applied ${applied} migrations"
done
(( applied == schema_target )) || fail "expected to apply ${schema_target} released migrations, applied ${applied}"
echo "  applied ${applied}/${schema_target} released migrations"

# Provision the two runtime logins exactly as db/provision-runtime-logins.sql
# does: LOGIN INHERIT roles joined to their capability group with INHERIT TRUE,
# SET FALSE -- so privileges are inherited on plain connect (the pgxpool path),
# never via SET ROLE. CONNECT is granted explicitly to guarantee reachability;
# it is orthogonal to the table-level SELECT permission under test.
echo "== provisioning runtime logins (w2cpay_api_login, w2cpay_readonly_login) =="
if ! psql_super >/dev/null <<SQL
CREATE ROLE w2cpay_api_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_readonly_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT w2cpay_api      TO w2cpay_api_login      WITH INHERIT TRUE, SET FALSE;
GRANT w2cpay_readonly TO w2cpay_readonly_login WITH INHERIT TRUE, SET FALSE;
GRANT CONNECT ON DATABASE "$database" TO w2cpay_api_login, w2cpay_readonly_login;
SQL
then
  fail 'could not provision the runtime login roles'
fi

can_connect w2cpay_readonly_login || fail 'w2cpay_readonly_login cannot connect (reachability, not permission)'
can_connect w2cpay_api_login || fail 'w2cpay_api_login cannot connect (reachability, not permission)'

# ---- (A) POSITIVE: read-only login must read every reader table ----
echo "== (A) positive: w2cpay_readonly_login must SELECT every reader table =="
ro_fail=0
for spec in \
  "id FROM payments.invoices" \
  "1 FROM payments.payment_intents" \
  "1 FROM payments.invoice_status_history" \
  "1 FROM wallet.wallets" \
  "1 FROM merchant.merchants"; do
  r="$(probe w2cpay_readonly_login "$spec")"
  printf '  readonly  %-34s -> %s\n' "${spec#* FROM }" "$r"
  [[ "$r" == OK ]] || ro_fail=1
done
(( ro_fail == 0 )) || fail 'readonly login was denied on a reader table -- option (2) would NOT resolve 42501'

# ---- (B) NEGATIVE control: api login must be denied on the revoked four ----
echo "== (B) negative control: w2cpay_api_login must be DENIED (42501) on the revoked tables =="
api_fail=0
for spec in \
  "id FROM payments.invoices" \
  "1 FROM payments.payment_intents" \
  "1 FROM payments.invoice_status_history" \
  "1 FROM wallet.wallets"; do
  r="$(probe w2cpay_api_login "$spec")"
  printf '  api       %-34s -> %s\n' "${spec#* FROM }" "$r"
  [[ "$r" == DENIED ]] || api_fail=1
done
(( api_fail == 0 )) || fail 'api login was NOT denied on a revoked reader table -- the 42501 bug is not reproduced'

# ---- (C) POSITIVE control: api login still reads the non-revoked merchant table ----
echo "== (C) positive control: w2cpay_api_login still reads merchant.merchants =="
r="$(probe w2cpay_api_login "1 FROM merchant.merchants")"
printf '  api       %-34s -> %s\n' "merchant.merchants" "$r"
[[ "$r" == OK ]] || fail 'api login could not read merchant.merchants -- the login is broken, invalidating the probe'

version="$(psql_scalar 'SHOW server_version_num')"
[[ "$version" == 16* ]] || fail "probe did not run on PostgreSQL 16: $version"

w2cpay_test_cleanup_resources
w2cpay_test_assert_no_residue
w2cpay_test_secure_remove_registered_files
trap - EXIT INT TERM
echo '015_admin_reader_readonly_grant_probe.sh: PASS'
