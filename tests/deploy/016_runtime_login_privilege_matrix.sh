#!/usr/bin/env bash
set -Eeuo pipefail

# Demand-driven runtime-login privilege sweep for the admin API.
#
# Companion to 015 (which proves the invoice/wallet readers are fixed by the
# read-only pool). This probes the OTHER direct-table / function cells that the
# code-map sweep flagged as 42501 candidates -- checkout, step-up, tenant, and
# the auth authorization/access-validation path -- against the real release
# ceiling (schema v54), as the actual runtime login roles.
#
# For every candidate it OBSERVES whether the login role that runs it can
# perform the operation (OK) or is denied (DENIED / SQLSTATE 42501), using the
# same connect-as-login + insufficient_privilege sentinel as 015 (the INHERIT
# path pgxpool uses; SET ROLE is disabled by SET FALSE, so it is never used).
# Function EXECUTE candidates use has_function_privilege on the login role.
#
# Hard assertions cover only the ledger-certain, stable facts (regression
# guard). Newly-flagged candidates are REPORTED, not asserted, so a surprising
# verdict surfaces as a finding rather than a script failure.
#
# Read-only observation only: applies existing released migrations to a
# throwaway container, provisions the runtime logins exactly as deploy does,
# creates no production object, changes no ceiling, touches no money path.

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../docker/w2cpay-docker-test-lifecycle.sh
source "$repo/tests/docker/w2cpay-docker-test-lifecycle.sh"
w2cpay_test_lifecycle_init
w2cpay_test_install_traps

image="${W2CPAY_TEST_POSTGRES_IMAGE:-postgres:16-alpine}"
suffix="${W2CPAY_TEST_RUN_ID:0:12}"
name="w2cpay-priv-sweep-pg16-$suffix"
network="w2cpay-priv-sweep-net-$suffix"
pg_data_volume="w2cpay-priv-sweep-pgdata-$suffix"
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

fail() { echo "016_runtime_login_privilege_matrix.sh: FAIL: $*" >&2; exit 1; }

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

psql_super() { docker exec -i "$name" psql -X -q -v ON_ERROR_STOP=1 -U postgres -d "$database" "$@"; }
psql_scalar() { docker exec "$name" psql -X -Atq -v ON_ERROR_STOP=1 -U postgres -d "$database" -c "$1"; }
can_connect() { docker exec -u postgres "$name" psql -X -Atq -v ON_ERROR_STOP=1 -U "$1" -d "$database" -c 'SELECT 1' 2>/dev/null | grep -qx 1; }

# Observe whether a login role can read <src>, distinguishing OK from a 42501
# (insufficient_privilege) denial via a sentinel raised as the connected role.
# Any other error (e.g. undefined table/column) surfaces as ERR(...) so a
# mistaken object name is visible rather than silently miscounted.
probe() {
  local role="$1" src="$2" sql out
  sql="SET client_min_messages TO notice; DO \$p\$ BEGIN PERFORM ${src} LIMIT 1; RAISE NOTICE 'W2CPAY_PROBE=OK'; EXCEPTION WHEN insufficient_privilege THEN RAISE NOTICE 'W2CPAY_PROBE=DENIED'; END \$p\$;"
  out="$(docker exec -u postgres "$name" psql -X -Atq -U "$role" -d "$database" -c "$sql" 2>&1)" || true
  if printf '%s\n' "$out" | grep -q 'W2CPAY_PROBE=OK'; then printf 'OK'
  elif printf '%s\n' "$out" | grep -q 'W2CPAY_PROBE=DENIED'; then printf 'DENIED'
  else printf 'ERR(%s)' "$(printf '%s' "$out" | tr '\n' ' ' | sed 's/  */ /g' | cut -c1-80)"; fi
}

# Effective EXECUTE privilege of a login role on a function signature (inherited
# through group membership) -> EXEC / NOEXEC / ERR.
func_exec() {
  local role="$1" sig="$2" v
  v="$(docker exec "$name" psql -X -Atq -U postgres -d "$database" \
        -c "SELECT has_function_privilege('${role}', '${sig}', 'EXECUTE')" 2>/dev/null || true)"
  case "$v" in t) printf 'EXEC' ;; f) printf 'NOEXEC' ;; *) printf 'ERR' ;; esac
}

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

echo "== provisioning the three runtime logins (api / auth / readonly) =="
if ! psql_super >/dev/null <<SQL
CREATE ROLE w2cpay_api_login      LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_auth_login     LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE w2cpay_readonly_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT w2cpay_api      TO w2cpay_api_login      WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_auth     TO w2cpay_auth_login     WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_readonly TO w2cpay_readonly_login WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT CONNECT ON DATABASE "$database" TO w2cpay_api_login, w2cpay_auth_login, w2cpay_readonly_login;
SQL
then
  fail 'could not provision the three runtime login roles'
fi
can_connect w2cpay_api_login || fail 'w2cpay_api_login cannot connect'
can_connect w2cpay_auth_login || fail 'w2cpay_auth_login cannot connect'
can_connect w2cpay_readonly_login || fail 'w2cpay_readonly_login cannot connect'

# --- Section 1: api-pool direct-table candidates (what code runs on the api login) ---
echo
echo "== [1] api login (w2cpay_api_login) direct-table SELECT candidates =="
echo "   caller legend: CK=checkout view  SU=step-up action  TN=tenant reader  AZ=authz resolver  AR=audit reader"
declare -A api_tbl
while IFS='|' read -r label src caller expect; do
  label="${label%"${label##*[![:space:]]}"}"   # strip heredoc alignment padding
  [[ -n "$label" ]] || continue
  r="$(probe w2cpay_api_login "$src")"
  api_tbl["$label"]="$r"
  printf '  %-42s %-8s -> %-8s (expect %s)\n' "$label" "$caller" "$r" "$expect"
done <<'CELLS'
payments.invoices [id]                    |id FROM payments.invoices|CK/SU|DENIED
payments.invoices [checkout_token_hash]   |checkout_token_hash FROM payments.invoices|CK|DENIED
payments.payment_intents                  |1 FROM payments.payment_intents|CK|DENIED
payments.payment_allocations              |1 FROM payments.payment_allocations|CK|DENIED
payments.invoice_status_history           |1 FROM payments.invoice_status_history|reader|DENIED
wallet.wallets                            |1 FROM wallet.wallets|reader|DENIED
pricing.currencies                        |1 FROM pricing.currencies|TN|OK
chain.blockchain_transactions             |1 FROM chain.blockchain_transactions|CK|OK
merchant.stores                           |1 FROM merchant.stores|CK/SU/TN|OK
merchant.merchants                        |1 FROM merchant.merchants|many|OK
audit.audit_logs                          |1 FROM audit.audit_logs|AR|OK
auth.users                                |1 FROM auth.users|AZ|?
auth.permissions                          |1 FROM auth.permissions|AZ|?
auth.user_role_bindings                   |1 FROM auth.user_role_bindings|AZ|?
auth.roles                                |1 FROM auth.roles|AZ|?
auth.role_permissions                     |1 FROM auth.role_permissions|AZ|?
CELLS

# --- Section 2: api-pool function EXECUTE candidates (cross-domain functions) ---
echo
echo "== [2] api login function EXECUTE candidates =="
declare -A api_fn
while IFS='|' read -r label sig caller expect; do
  label="${label%"${label##*[![:space:]]}"}"
  [[ -n "$label" ]] || continue
  r="$(func_exec w2cpay_api_login "$sig")"
  api_fn["$label"]="$r"
  printf '  %-52s %-4s -> %-7s (expect %s)\n' "$label" "$caller" "$r" "$expect"
done <<'FNS'
auth.validate_admin_access_session(uuid,uuid)|auth.validate_admin_access_session(uuid,uuid)|AZ|EXEC
FNS

# --- Section 3: does option (2) read-only pool cover the checkout path? ---
echo
echo "== [3] readonly login (option 2 feasibility for checkout / step-up) =="
declare -A ro_tbl
while IFS='|' read -r label src expect; do
  label="${label%"${label##*[![:space:]]}"}"
  [[ -n "$label" ]] || continue
  r="$(probe w2cpay_readonly_login "$src")"
  ro_tbl["$label"]="$r"
  printf '  %-42s -> %-8s (expect %s)\n' "$label" "$r" "$expect"
done <<'ROCELLS'
payments.invoices [id]                    |id FROM payments.invoices|OK
payments.invoices [invoice_no]            |invoice_no FROM payments.invoices|OK (step-up F2 col)
payments.invoices [merchant_id]           |merchant_id FROM payments.invoices|OK (step-up F2 col)
payments.invoices [checkout_token_hash]   |checkout_token_hash FROM payments.invoices|DENIED-col-not-granted
payments.payment_intents                  |1 FROM payments.payment_intents|OK
payments.payment_allocations              |1 FROM payments.payment_allocations|?
ROCELLS

# ---- Hard assertions: ledger-certain, stable regression facts only ----
echo
echo "== asserting ledger-certain invariants (regression guard) =="
for label in \
  "payments.invoices [id]" \
  "payments.payment_intents" \
  "payments.payment_allocations" \
  "payments.invoice_status_history" \
  "wallet.wallets"; do
  [[ "${api_tbl[$label]:-MISSING}" == DENIED ]] || \
    fail "api login expected DENIED on '${label}' (000022 landmine) but got '${api_tbl[$label]:-MISSING}'"
done
[[ "${api_tbl[pricing.currencies]:-MISSING}" == OK ]] || \
  fail "api login expected OK on pricing.currencies (SELECT retained) but got '${api_tbl[pricing.currencies]:-MISSING}'"
[[ "${api_tbl[merchant.merchants]:-MISSING}" == OK ]] || \
  fail "api login expected OK on merchant.merchants (control) but got '${api_tbl[merchant.merchants]:-MISSING}'"
[[ "${ro_tbl[payments.payment_intents]:-MISSING}" == OK ]] || \
  fail "readonly login expected OK on payments.payment_intents but got '${ro_tbl[payments.payment_intents]:-MISSING}'"
# F2 (step-up resolveInvoiceAction) is only option-(2)-fixable if readonly holds
# the exact columns it projects: id (asserted via 015), invoice_no, merchant_id.
[[ "${ro_tbl["payments.invoices [invoice_no]"]:-MISSING}" == OK ]] || \
  fail "readonly login expected OK on payments.invoices.invoice_no (F2 feasibility) but got '${ro_tbl["payments.invoices [invoice_no]"]:-MISSING}'"
[[ "${ro_tbl["payments.invoices [merchant_id]"]:-MISSING}" == OK ]] || \
  fail "readonly login expected OK on payments.invoices.merchant_id (F2 feasibility) but got '${ro_tbl["payments.invoices [merchant_id]"]:-MISSING}'"

version="$(psql_scalar 'SHOW server_version_num')"
[[ "$version" == 16* ]] || fail "probe did not run on PostgreSQL 16: $version"

w2cpay_test_cleanup_resources
w2cpay_test_assert_no_residue
w2cpay_test_secure_remove_registered_files
trap - EXIT INT TERM
echo '016_runtime_login_privilege_matrix.sh: PASS'
