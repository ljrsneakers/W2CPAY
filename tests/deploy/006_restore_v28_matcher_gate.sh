#!/usr/bin/env bash
set -Eeuo pipefail

source_repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
restore_verify="$source_repo/deploy/postgres/restore-verify.sh"
restore_entrypoint="$source_repo/deploy/postgres/restore-entrypoint.sh"
v25_audit="$source_repo/tests/sql/025_tron_finality_capability_boundary.sql"
v28_audit="$source_repo/tests/sql/032_matcher_capability_boundary.sql"
v29_audit="$source_repo/tests/sql/035_reconciler_capability_boundary.sql"
v28_up="$source_repo/migrations/000028_finalized_payment_matcher.up.sql"
v28_down="$source_repo/migrations/000028_finalized_payment_matcher.down.sql"
compose_file="$source_repo/docker-compose.yml"
dockerfile="$source_repo/Dockerfile"
bootstrap_roles="$source_repo/db/bootstrap-cluster-roles.sql"
provision_roles="$source_repo/db/provision-runtime-logins.sql"
deprovision_roles="$source_repo/db/deprovision-runtime-logins.sql"
provision_finality="$source_repo/db/provision-finality-attestors.sql"
finality_provision_test="$source_repo/tests/sql/026_finality_attestor_provisioning_security.sh"
init_secrets="$source_repo/deploy/scripts/init-secrets.sh"
rotate_credentials="$source_repo/deploy/scripts/rotate-runtime-db-credentials.sh"
rollback_script="$source_repo/deploy/scripts/rollback.sh"

fail() {
  echo "SECURITY TEST FAILED: $*" >&2
  exit 1
}

for required_file in \
  "$restore_verify" \
  "$restore_entrypoint" \
  "$v25_audit" \
  "$v28_audit" \
  "$v29_audit" \
  "$v28_up" \
  "$v28_down" \
  "$compose_file" \
  "$dockerfile" \
  "$bootstrap_roles" \
  "$provision_roles" \
  "$deprovision_roles" \
  "$provision_finality" \
  "$finality_provision_test" \
  "$init_secrets" \
  "$rotate_credentials" \
  "$rollback_script"
do
  [[ -r "$required_file" ]] ||
    fail "required v28 Matcher deployment file is missing: $required_file"
done

v25_target='--file=/opt/w2cpay/tests/025_tron_finality_capability_boundary.sql'
v29_target='--file=/opt/w2cpay/tests/035_reconciler_capability_boundary.sql'

grep -Fq -- "$v25_target" "$restore_verify" ||
  fail "restore verification no longer runs the reusable finality audit"
grep -Fq -- "$v29_target" "$restore_verify" ||
  fail "restore verification does not run the v29 Reconciler audit"

v25_line="$(
  grep -nF -- "$v25_target" "$restore_verify" | cut -d: -f1
)"
v29_line="$(
  grep -nF -- "$v29_target" "$restore_verify" | cut -d: -f1
)"
[[ "$v25_line" =~ ^[0-9]+$ && "$v29_line" =~ ^[0-9]+$ &&
   "$v25_line" -lt "$v29_line" ]] ||
  fail "the reusable finality audit must precede the v29 Reconciler audit"

for forbidden_name in \
  '029_tron_dual_source_discovery_security.sql' \
  '030_tron_dual_source_discovery_capability_boundary.sql' \
  '031_finalized_payment_matcher_security.sql' \
  '032_matcher_capability_boundary.sql' \
  '034_paid_payment_reconciliation_security.sql'
do
  if grep -Fq -- "$forbidden_name" "$restore_verify"; then
    fail "restore verification invokes destructive or exact-old fixture $forbidden_name"
  fi
done

grep -Fq -- '[ "$migration_state" != "29:clean" ]' "$restore_verify" ||
  fail "restore verification does not require exact clean v29"
if grep -Eq -- \
  '\[ "\$migration_state" != "(25|26|27|28):clean" \]' \
  "$restore_verify"; then
  fail "restore verification still accepts an older exact schema boundary"
fi

grep -Eq -- \
  'min\(version\)[[:space:]]+NOT BETWEEN 25 AND 29' \
  "$v25_audit" ||
  fail "the reusable finality audit does not accept clean v29"
grep -Fq -- 'SET TRANSACTION READ ONLY;' "$v25_audit" ||
  fail "the reusable finality audit is not read-only"
grep -Fq -- 'v_schema_version >= 28' "$v25_audit" ||
  fail "the reusable finality audit still grants direct evaluator use to V28 Watcher"
grep -Fq -- 'SET TRANSACTION READ ONLY;' "$v28_audit" ||
  fail "the v28 Matcher audit is not read-only"
grep -Eq -- 'min\(version\)[[:space:]]*<>[[:space:]]*28' "$v28_audit" ||
  fail "the v28 Matcher audit lacks its exact version gate"
grep -Fq -- 'SET TRANSACTION READ ONLY;' "$v29_audit" ||
  fail "the v29 Reconciler restore audit is not read-only"
grep -Eq -- 'min\(version\)[[:space:]]*<>[[:space:]]*29' "$v29_audit" ||
  fail "the v29 Reconciler restore audit lacks its exact version gate"

if grep -Eq -- \
  '^[[:space:]]*(INSERT[[:space:]]+INTO|UPDATE[[:space:]]+[[:alnum:]_."]+[[:space:]]+SET|DELETE[[:space:]]+FROM|TRUNCATE[[:space:]]|COPY[[:space:]]+[[:alnum:]_."]+[[:space:]]+FROM|CREATE[[:space:]]+(TABLE|FUNCTION|PROCEDURE|SCHEMA|ROLE)|ALTER[[:space:]]+(TABLE|ROLE)|DROP[[:space:]])' \
  "$v28_audit"; then
  fail "the v28 restore audit contains a persistent mutation statement"
fi

for required_v28_boundary in \
  'w2cpay_matcher' \
  'w2cpay_matcher_login' \
  'chain.process_pending_finality_for_matcher_v1' \
  'payments.process_finalized_tron_exact_matches_v1' \
  'payments.invoices' \
  'payments.payment_allocations'
do
  grep -Fq -- "$required_v28_boundary" "$v28_audit" ||
    fail "v28 read-only audit lost required boundary: $required_v28_boundary"
done

for required_up_boundary in \
  'CREATE ROLE w2cpay_matcher' \
  'NOLOGIN NOINHERIT' \
  'GRANT w2cpay_watcher TO w2cpay_matcher' \
  'WITH ADMIN FALSE, INHERIT FALSE, SET FALSE' \
  'chain.process_pending_finality_for_matcher_v1' \
  'payments.process_finalized_tron_exact_matches_v1' \
  'GRANT USAGE ON SCHEMA chain, payments TO w2cpay_matcher'
do
  grep -Fq -- "$required_up_boundary" "$v28_up" ||
    fail "v28 migration lost required Matcher boundary: $required_up_boundary"
done

for required_down_guard in \
  'LOCK TABLE' \
  'IN ACCESS EXCLUSIVE MODE' \
  'payments.payment_allocations' \
  'infra.outbox_events' \
  "ERRCODE = '55000'"
do
  grep -Fq -- "$required_down_guard" "$v28_down" ||
    fail "v28 down migration lost evidence guard: $required_down_guard"
done

for role_file in "$bootstrap_roles" "$provision_roles" "$restore_entrypoint"; do
  grep -Fq -- 'w2cpay_matcher' "$role_file" ||
    fail "Matcher capability is missing from $role_file"
  grep -Fq -- 'w2cpay_matcher_login' "$role_file" ||
    fail "Matcher LOGIN is missing from $role_file"
  grep -Fq -- 'w2cpay_watcher' "$role_file" ||
    fail "Matcher identity bridge source is missing from $role_file"
done

grep -Fq -- 'GRANT w2cpay_watcher TO w2cpay_matcher' "$bootstrap_roles" ||
  fail "cluster bootstrap does not recreate the Matcher identity bridge"
grep -Fq -- 'GRANT w2cpay_watcher TO w2cpay_matcher' "$provision_roles" ||
  fail "runtime provisioning does not recreate the Matcher identity bridge"
for role_file in "$bootstrap_roles" "$provision_roles"; do
  grep -Fq -- 'WITH ADMIN FALSE, INHERIT FALSE, SET FALSE' "$role_file" ||
    fail "Matcher identity bridge is not non-inheriting/non-settable in $role_file"
done

grep -Fq -- 'GRANT w2cpay_matcher TO w2cpay_matcher_login' "$provision_roles" ||
  fail "runtime provisioning lacks the exact Matcher LOGIN mapping"
grep -Fq -- 'ALTER ROLE w2cpay_matcher SET search_path = pg_catalog, chain, payments;' \
  "$provision_roles" ||
  fail "Matcher capability search_path is not exact"
if grep -Fq -- 'GRANT w2cpay_matcher TO w2cpay_watcher_login' "$provision_roles"; then
  fail "Watcher LOGIN inherits the Matcher capability"
fi
grep -Fq -- 'DROP ROLE IF EXISTS w2cpay_matcher_login;' "$deprovision_roles" ||
  fail "runtime deprovisioning does not remove the Matcher LOGIN"

for finality_version_gate in \
  'CHECK (schema_version IN (25, 26, 27, 28, 29))' \
  'min(version) NOT IN (25, 26, 27, 28, 29)'
do
  grep -Fq -- "$finality_version_gate" "$provision_finality" ||
    fail "finality attestor provisioning does not preserve clean v25-v28 compatibility"
done
grep -Fq -- '25:false|26:false|27:false|28:false|29:false' "$finality_provision_test" ||
  fail "finality attestor regression does not accept clean v29"
grep -Fq -- '032_matcher_capability_boundary.sql' "$finality_provision_test" ||
  fail "v28 finality credential rotation does not re-audit the Matcher boundary"

grep -Fq -- '-o /out/matcher ./cmd/matcher' "$dockerfile" ||
  fail "application image does not build the dedicated Matcher binary"
grep -Fq -- 'database_matcher_password' "$init_secrets" ||
  fail "secret initialization omits the Matcher password"
grep -Fq -- 'w2cpay_matcher_login:' "$init_secrets" ||
  fail "secret initialization omits the purpose-specific Matcher DSN"
grep -Fq -- 'roles=(api auth worker watcher rate_ingestor matcher reconciler readonly backup)' \
  "$rotate_credentials" ||
  fail "credential rotation omits the Matcher/Reconciler password/DSN pairs"

for rollback_guard in \
  '--network none' \
  '--read-only' \
  '--cap-drop ALL' \
  'test -x /app/matcher' \
  'the current runtime was not changed'
do
  grep -Fq -- "$rollback_guard" "$rollback_script" ||
    fail "rollback lacks the V29 image compatibility guard: $rollback_guard"
done
rollback_probe_line="$(
  grep -nF -- 'test -x /app/matcher' "$rollback_script" |
    head -n 1 | cut -d: -f1
)"
rollback_tag_line="$(
  grep -nF -- 'docker image tag "$approved_image"' "$rollback_script" |
    head -n 1 | cut -d: -f1
)"
[[ "$rollback_probe_line" =~ ^[0-9]+$ &&
   "$rollback_tag_line" =~ ^[0-9]+$ &&
   "$rollback_probe_line" -lt "$rollback_tag_line" ]] ||
  fail "rollback probes Matcher compatibility only after changing image state"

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
if "matcher" not in services:
    fail("Matcher is not enabled in the default deployment")

matcher = services["matcher"]
if matcher.get("entrypoint") != ["/app/matcher"]:
    fail("Matcher does not run the dedicated binary")
if matcher.get("user") != "10001:10001":
    fail("Matcher does not run as the non-root application user")
if matcher.get("read_only") is not True:
    fail("Matcher root filesystem is writable")
if set(matcher.get("cap_drop", ())) != {"ALL"}:
    fail("Matcher retains Linux capabilities")
if "no-new-privileges:true" not in matcher.get("security_opt", ()):
    fail("Matcher lacks no-new-privileges")
if set(matcher.get("networks", {})) != {"database"}:
    fail("Matcher has an unsafe or missing network attachment")
if matcher.get("ports") or matcher.get("volumes"):
    fail("Matcher publishes a port or mounts a persistent volume")

depends = matcher.get("depends_on", {})
if set(depends) != {"migrate", "provision-runtime-logins"}:
    fail("Matcher startup does not wait for migration and LOGIN provisioning")
for dependency in depends.values():
    if dependency.get("condition") != "service_completed_successfully":
        fail("Matcher dependency is not fail-closed")

expected_secret = [{"source": "database_matcher_url", "target": "database_url"}]
if matcher.get("secrets") != expected_secret:
    fail("Matcher mounts a shared or unexpected secret")

environment = matcher.get("environment", {})
expected_environment = {
    "W2CPAY_DATABASE_URL_FILE",
    "W2CPAY_ENVIRONMENT",
    "W2CPAY_HEARTBEAT_FILE",
    "W2CPAY_HEARTBEAT_INTERVAL",
    "W2CPAY_LOG_LEVEL",
    "W2CPAY_MATCHER_BATCH_SIZE",
    "W2CPAY_MATCHER_INITIAL_BACKOFF",
    "W2CPAY_MATCHER_POLL_INTERVAL",
    "W2CPAY_MATCHER_RUN_TIMEOUT",
}
if set(environment) != expected_environment:
    fail("Matcher received an unexpected environment capability")
if environment.get("W2CPAY_DATABASE_URL_FILE") != "/run/secrets/database_url":
    fail("Matcher does not consume its purpose-specific DSN target")
if environment.get("W2CPAY_HEARTBEAT_FILE") != (
    "/tmp/w2cpay-matcher-heartbeat"
):
    fail("Matcher heartbeat marker is not independent")
for prefix in (
    "W2CPAY_REDIS_",
    "W2CPAY_TRON_",
    "W2CPAY_FINALITY_",
    "W2CPAY_JWT_",
    "W2CPAY_CONFIG_ENCRYPTION_",
    "W2CPAY_API_KEY_",
):
    if any(key.startswith(prefix) for key in environment):
        fail(f"Matcher received forbidden {prefix} configuration")

health = matcher.get("healthcheck", {})
health_command = " ".join(health.get("test", ()))
if "/tmp/w2cpay-matcher-heartbeat" not in health_command:
    fail("Matcher healthcheck is not tied to its heartbeat")
if "age" not in health_command or "-le 60" not in health_command:
    fail("Matcher healthcheck does not fail on stale progress")

secrets = default_model.get("secrets", {})
matcher_secret_file = secrets.get("database_matcher_url", {}).get("file")
watcher_secret_file = secrets.get("database_watcher_url", {}).get("file")
if not matcher_secret_file or matcher_secret_file == watcher_secret_file:
    fail("Matcher and Watcher resolve to the same host DSN secret")

provision = services.get("provision-runtime-logins", {})
if (
    provision.get("environment", {}).get(
        "W2CPAY_DATABASE_MATCHER_PASSWORD_FILE"
    )
    != "/run/secrets/database_matcher_password"
):
    fail("runtime LOGIN provisioner lacks the Matcher password path")
if not any(
    item.get("source") == "database_matcher_password"
    for item in provision.get("secrets", ())
):
    fail("runtime LOGIN provisioner does not mount the Matcher password")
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
        "W2CPAY_DATABASE_MATCHER_PASSWORD_FILE"
    )
    != "/run/secrets/database_matcher_password"
):
    fail("restore verification lacks the Matcher LOGIN password path")
if not any(
    item.get("source") == "database_matcher_password"
    for item in restore.get("secrets", ())
):
    fail("restore verification does not mount the Matcher LOGIN password")
if (
    restore.get("environment", {}).get(
        "W2CPAY_DATABASE_RECONCILER_PASSWORD_FILE"
    )
    != "/run/secrets/database_reconciler_password"
):
    fail("restore verification lacks the Reconciler LOGIN password path")
if not any(
    item.get("source") == "database_reconciler_password"
    for item in restore.get("secrets", ())
):
    fail("restore verification does not mount the Reconciler LOGIN password")

mount_targets = {
    item.get("target"): item
    for item in restore.get("volumes", ())
}
v29_target = "/opt/w2cpay/tests/035_reconciler_capability_boundary.sql"
if v29_target not in mount_targets:
    fail("restore verification does not mount SQL035")
if mount_targets[v29_target].get("read_only") is not True:
    fail("SQL035 restore-audit mount is writable")
for forbidden in (
    "/opt/w2cpay/tests/029_tron_dual_source_discovery_security.sql",
    "/opt/w2cpay/tests/030_tron_dual_source_discovery_capability_boundary.sql",
    "/opt/w2cpay/tests/031_finalized_payment_matcher_security.sql",
    "/opt/w2cpay/tests/032_matcher_capability_boundary.sql",
    "/opt/w2cpay/tests/034_paid_payment_reconciliation_security.sql",
):
    if forbidden in mount_targets:
        fail(f"restore verification mounts forbidden SQL: {forbidden}")
PY

bash -n "$restore_verify"
bash -n "$restore_entrypoint"
bash -n "$source_repo/tests/deploy/006_restore_v28_matcher_gate.sh"

echo "006_restore_v28_matcher_gate.sh: PASS"
