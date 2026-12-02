#!/usr/bin/env bash
set -Eeuo pipefail

source_repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
compose_file="$source_repo/docker-compose.yml"
dockerfile="$source_repo/Dockerfile"
restore_entrypoint="$source_repo/deploy/postgres/restore-entrypoint.sh"
restore_verify="$source_repo/deploy/postgres/restore-verify.sh"
update_script="$source_repo/deploy/scripts/update.sh"
rollback_script="$source_repo/deploy/scripts/rollback.sh"
restore_script="$source_repo/deploy/scripts/restore.sh"
promote_script="$source_repo/deploy/scripts/promote-restore.sh"
rotate_script="$source_repo/deploy/scripts/rotate-runtime-db-credentials.sh"
init_secrets="$source_repo/deploy/scripts/init-secrets.sh"
bootstrap_roles="$source_repo/db/bootstrap-cluster-roles.sql"
provision_roles="$source_repo/db/provision-runtime-logins.sql"
deprovision_roles="$source_repo/db/deprovision-runtime-logins.sql"
v29_audit="$source_repo/tests/sql/035_reconciler_capability_boundary.sql"
reconciler_repository="$source_repo/internal/paymentreconcilerpg/postgres.go"

fail() {
  echo "SECURITY TEST FAILED: $*" >&2
  exit 1
}

for required_file in \
  "$compose_file" \
  "$dockerfile" \
  "$restore_entrypoint" \
  "$restore_verify" \
  "$update_script" \
  "$rollback_script" \
  "$restore_script" \
  "$promote_script" \
  "$rotate_script" \
  "$init_secrets" \
  "$bootstrap_roles" \
  "$provision_roles" \
  "$deprovision_roles" \
  "$v29_audit" \
  "$reconciler_repository"
do
  [[ -r "$required_file" ]] ||
    fail "required V29 deployment file is missing: $required_file"
done

grep -Fq -- '-o /out/reconciler ./cmd/reconciler' "$dockerfile" ||
  fail "application image does not build the Reconciler binary"

for role_file in \
  "$bootstrap_roles" \
  "$provision_roles" \
  "$deprovision_roles" \
  "$restore_entrypoint"
do
  grep -Fq -- 'w2cpay_reconciler' "$role_file" ||
    fail "Reconciler capability is missing from $role_file"
  grep -Fq -- 'w2cpay_reconciler_login' "$role_file" ||
    fail "Reconciler LOGIN is missing from $role_file"
done

grep -Fq -- 'ALTER ROLE w2cpay_reconciler SET search_path =' \
  "$bootstrap_roles" ||
  fail "cluster bootstrap does not configure the Reconciler search_path"
grep -Fq -- 'pg_catalog, payments;' "$bootstrap_roles" ||
  fail "cluster bootstrap does not pin the Reconciler search_path"
grep -Fq -- 'GRANT w2cpay_reconciler TO w2cpay_reconciler_login' \
  "$provision_roles" ||
  fail "runtime provisioning lacks the exact Reconciler LOGIN mapping"
grep -Fq -- 'WITH ADMIN FALSE, INHERIT TRUE, SET FALSE' "$provision_roles" ||
  fail "runtime provisioning does not enforce non-admin Reconciler membership"
grep -Fq -- 'DROP ROLE IF EXISTS w2cpay_reconciler_login;' \
  "$deprovision_roles" ||
  fail "runtime deprovisioning does not remove the Reconciler LOGIN"

grep -Fq -- '[ "$migration_state" != "29:clean" ]' "$restore_verify" ||
  fail "restore verification is not pinned to exact clean V29"
grep -Fq -- \
  '--file=/opt/w2cpay/tests/035_reconciler_capability_boundary.sql' \
  "$restore_verify" ||
  fail "restore verification does not run SQL035"
for forbidden_restore_audit in \
  '032_matcher_capability_boundary.sql' \
  '034_paid_payment_reconciliation_security.sql'
do
  if grep -Fq -- "$forbidden_restore_audit" "$restore_verify"; then
    fail "restore verification invokes unsafe or historical audit: $forbidden_restore_audit"
  fi
done
grep -Fq -- 'SET TRANSACTION READ ONLY;' "$v29_audit" ||
  fail "SQL035 is not explicitly read-only"
grep -Eq -- 'min\(version\)[[:space:]]*<>[[:space:]]*29' "$v29_audit" ||
  fail "SQL035 is not pinned to exact V29"

for required_identity_guard in \
  'const reconcilerLoginRole = "w2cpay_reconciler_login"' \
  "session_user = 'w2cpay_reconciler_login'" \
  'current_user = session_user' \
  'FROM pg_catalog.pg_auth_members AS membership' \
  'NOT membership.admin_option' \
  'membership.inherit_option' \
  'NOT membership.set_option' \
  'login_role.rolcanlogin' \
  'login_role.rolinherit' \
  'login_role.rolcreatedb' \
  'login_role.rolcreaterole' \
  'login_role.rolreplication' \
  'login_role.rolconnlimit' \
  'login_role.rolvaliduntil' \
  'login_role.rolconfig' \
  'capability_role.rolcanlogin' \
  'capability_role.rolinherit' \
  'capability_role.rolcreatedb' \
  'capability_role.rolcreaterole' \
  'capability_role.rolreplication' \
  'capability_role.rolconnlimit' \
  'capability_role.rolvaliduntil' \
  'capability_role.rolconfig' \
  "current_setting('search_path')" \
  'search_path=pg_catalog, payments' \
  'sessionUser != reconcilerLoginRole' \
  'currentUser != reconcilerLoginRole' \
  '!strictIdentity' \
  'login_role.rolsuper' \
  'login_role.rolbypassrls' \
  'capability_role.rolsuper' \
  'capability_role.rolbypassrls'
do
  grep -Fq -- "$required_identity_guard" "$reconciler_repository" ||
    fail "Reconciler runtime identity guard is missing: $required_identity_guard"
done
if grep -Fq -- 'pg_has_role' "$reconciler_repository"; then
  fail "Reconciler runtime boundary accepts transitive membership"
fi

grep -Fq -- 'database_reconciler_password' "$init_secrets" ||
  fail "secret initialization omits the Reconciler password"
grep -Fq -- 'w2cpay_reconciler_login:' "$init_secrets" ||
  fail "secret initialization omits the Reconciler DSN"
grep -Fq -- \
  'roles=(api auth worker watcher rate_ingestor matcher reconciler readonly backup)' \
  "$rotate_script" ||
  fail "credential rotation omits the Reconciler credential pair"

for lifecycle_script in \
  "$update_script" \
  "$rollback_script" \
  "$restore_script" \
  "$promote_script" \
  "$rotate_script"
do
  grep -Fq -- 'reconciler' "$lifecycle_script" ||
    fail "Reconciler is absent from lifecycle script: $lifecycle_script"
done
grep -Fq -- \
  'stop --timeout 30 api worker rate-ingestor watcher matcher reconciler' \
  "$update_script" ||
  fail "update does not quiesce the Reconciler"
grep -Fq -- \
  'up -d --no-deps --no-build api worker watcher rate-ingestor matcher reconciler' \
  "$rollback_script" ||
  fail "rollback does not recreate the Reconciler"
grep -Fq -- 'test -x /app/matcher && test -x /app/reconciler' \
  "$rollback_script" ||
  fail "rollback does not reject images missing either V29 runtime"

rollback_probe_line="$(
  grep -nF -- 'test -x /app/matcher && test -x /app/reconciler' \
    "$rollback_script" | head -n 1 | cut -d: -f1
)"
rollback_tag_line="$(
  grep -nF -- 'docker image tag "$approved_image"' \
    "$rollback_script" | head -n 1 | cut -d: -f1
)"
[[ "$rollback_probe_line" =~ ^[0-9]+$ &&
   "$rollback_tag_line" =~ ^[0-9]+$ &&
   "$rollback_probe_line" -lt "$rollback_tag_line" ]] ||
  fail "rollback probes V29 image compatibility only after changing image state"

python_bin="${W2CPAY_TEST_PYTHON:-}"
if [[ -z "$python_bin" ]]; then
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import json, pathlib, sys' >/dev/null 2>&1; then
      python_bin="$candidate"
      break
    fi
  done
fi
[[ -n "$python_bin" ]] ||
  fail "set W2CPAY_TEST_PYTHON to a working Python 3 executable"

test_root="$(mktemp -d)"
cleanup() {
  rm -rf -- "$test_root"
}
trap cleanup EXIT

default_config="$test_root/default.json"
tools_config="$test_root/tools.json"
compose=(docker compose)
compose_file_arg="$compose_file"
env_file_arg="$source_repo/.env.example"
if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null &&
   command -v docker.exe >/dev/null 2>&1 &&
   command -v wslpath >/dev/null 2>&1; then
  compose=(docker.exe compose)
  compose_file_arg="$(wslpath -m "$compose_file")"
  env_file_arg="$(wslpath -m "$source_repo/.env.example")"
fi

COMPOSE_PROFILES= "${compose[@]}" \
  --file "$compose_file_arg" \
  --env-file "$env_file_arg" \
  config --format json > "$default_config"
COMPOSE_PROFILES= "${compose[@]}" \
  --file "$compose_file_arg" \
  --env-file "$env_file_arg" \
  --profile tools \
  config --format json > "$tools_config"

"$python_bin" - "$default_config" "$tools_config" <<'PY'
import json
import pathlib
import sys


def fail(message):
    raise SystemExit(f"SECURITY TEST FAILED: {message}")


default_model = json.loads(pathlib.Path(sys.argv[1]).read_text())
tools_model = json.loads(pathlib.Path(sys.argv[2]).read_text())
services = default_model.get("services", {})
if "reconciler" not in services:
    fail("Reconciler is not enabled in the default deployment")

reconciler = services["reconciler"]
if reconciler.get("profiles"):
    fail("Reconciler remains hidden behind a preview profile")
if reconciler.get("entrypoint") != ["/app/reconciler"]:
    fail("Reconciler does not run its dedicated binary")
if reconciler.get("user") != "10001:10001":
    fail("Reconciler does not run as the non-root application user")
if reconciler.get("read_only") is not True:
    fail("Reconciler root filesystem is writable")
if set(reconciler.get("cap_drop", ())) != {"ALL"}:
    fail("Reconciler retains Linux capabilities")
if "no-new-privileges:true" not in reconciler.get("security_opt", ()):
    fail("Reconciler lacks no-new-privileges")
if set(reconciler.get("networks", {})) != {"database"}:
    fail("Reconciler has an unsafe or missing network attachment")
if reconciler.get("ports") or reconciler.get("volumes"):
    fail("Reconciler publishes a port or mounts a persistent volume")

depends = reconciler.get("depends_on", {})
if set(depends) != {"migrate", "provision-runtime-logins"}:
    fail("Reconciler does not wait for migration and LOGIN provisioning")
for dependency in depends.values():
    if dependency.get("condition") != "service_completed_successfully":
        fail("Reconciler dependency is not fail-closed")

expected_secret = [
    {"source": "database_reconciler_url", "target": "database_url"}
]
if reconciler.get("secrets") != expected_secret:
    fail("Reconciler mounts a shared or unexpected secret")

environment = reconciler.get("environment", {})
expected_environment = {
    "W2CPAY_DATABASE_MAX_CONNS",
    "W2CPAY_DATABASE_MIN_CONNS",
    "W2CPAY_DATABASE_URL_FILE",
    "W2CPAY_ENVIRONMENT",
    "W2CPAY_HEARTBEAT_FILE",
    "W2CPAY_HEARTBEAT_INTERVAL",
    "W2CPAY_LOG_LEVEL",
    "W2CPAY_RECONCILER_BATCH_SIZE",
    "W2CPAY_RECONCILER_INITIAL_BACKOFF",
    "W2CPAY_RECONCILER_POLL_INTERVAL",
    "W2CPAY_RECONCILER_RUN_TIMEOUT",
}
if set(environment) != expected_environment:
    fail("Reconciler received an unexpected environment capability")
if environment.get("W2CPAY_DATABASE_URL_FILE") != "/run/secrets/database_url":
    fail("Reconciler does not consume its purpose-specific DSN")
if environment.get("W2CPAY_HEARTBEAT_FILE") != (
    "/tmp/w2cpay-reconciler-heartbeat"
):
    fail("Reconciler heartbeat marker is not independent")
for prefix in (
    "W2CPAY_REDIS_",
    "W2CPAY_TRON_",
    "W2CPAY_FINALITY_",
    "W2CPAY_JWT_",
    "W2CPAY_CONFIG_ENCRYPTION_",
    "W2CPAY_API_KEY_",
):
    if any(key.startswith(prefix) for key in environment):
        fail(f"Reconciler received forbidden {prefix} configuration")

health = reconciler.get("healthcheck", {})
health_command = " ".join(health.get("test", ()))
if "/tmp/w2cpay-reconciler-heartbeat" not in health_command:
    fail("Reconciler healthcheck is not tied to its heartbeat")
if "age" not in health_command or "-le 60" not in health_command:
    fail("Reconciler healthcheck does not fail on stale progress")

secrets = default_model.get("secrets", {})
reconciler_secret = secrets.get("database_reconciler_url", {}).get("file")
matcher_secret = secrets.get("database_matcher_url", {}).get("file")
watcher_secret = secrets.get("database_watcher_url", {}).get("file")
if not reconciler_secret or reconciler_secret in {
    matcher_secret,
    watcher_secret,
}:
    fail("Reconciler DSN secret is absent or shared")

provision = services.get("provision-runtime-logins", {})
if (
    provision.get("environment", {}).get(
        "W2CPAY_DATABASE_RECONCILER_PASSWORD_FILE"
    )
    != "/run/secrets/database_reconciler_password"
):
    fail("runtime LOGIN provisioner lacks the Reconciler password path")
if not any(
    item.get("source") == "database_reconciler_password"
    for item in provision.get("secrets", ())
):
    fail("runtime LOGIN provisioner does not mount the Reconciler password")

restore = tools_model.get("services", {}).get("restore-verify-tool")
if not restore:
    fail("restore-verify-tool is missing from the tools profile")
if (
    restore.get("environment", {}).get(
        "W2CPAY_DATABASE_RECONCILER_PASSWORD_FILE"
    )
    != "/run/secrets/database_reconciler_password"
):
    fail("restore verification lacks the Reconciler password path")
if not any(
    item.get("source") == "database_reconciler_password"
    for item in restore.get("secrets", ())
):
    fail("restore verification does not mount the Reconciler password")

mount_targets = {
    item.get("target"): item for item in restore.get("volumes", ())
}
v29_target = "/opt/w2cpay/tests/035_reconciler_capability_boundary.sql"
if v29_target not in mount_targets:
    fail("restore verification does not mount SQL035")
if mount_targets[v29_target].get("read_only") is not True:
    fail("SQL035 restore-audit mount is writable")
for forbidden in (
    "/opt/w2cpay/tests/032_matcher_capability_boundary.sql",
    "/opt/w2cpay/tests/034_paid_payment_reconciliation_security.sql",
):
    if forbidden in mount_targets:
        fail(f"restore verification mounts unsafe or historical SQL: {forbidden}")
PY

for shell_file in \
  "$restore_entrypoint" \
  "$restore_verify" \
  "$update_script" \
  "$rollback_script" \
  "$restore_script" \
  "$promote_script" \
  "$rotate_script" \
  "$source_repo/tests/deploy/007_v29_reconciler_runtime_gate.sh"
do
  bash -n "$shell_file"
done

echo "007_v29_reconciler_runtime_gate.sh: PASS"
