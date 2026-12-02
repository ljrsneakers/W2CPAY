#!/bin/sh
set -eu
root="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
fail(){ printf 'FAIL: %s\n' "$*" >&2; exit 1; }
compose="$root/docker-compose.yml"; dockerfile="$root/Dockerfile"; cli="$root/cmd/discovery-recovery/main.go"
env_example="$root/.env.example"; runbook="$root/docs/operations/discovery-provider-auth-and-recovery.md"

grep -Fq '/out/discovery-recovery ./cmd/discovery-recovery' "$dockerfile" || fail 'recovery binary is not built'
grep -Fq 'schema_min_version=54' "$dockerfile" || fail 'image does not require schema 54'
grep -Fq 'migration_49_sha256=' "$dockerfile" || fail 'migration 49 is not byte-bound'
grep -Fq 'migration_50_sha256=' "$dockerfile" || fail 'migration 50 is not byte-bound'
grep -Fq 'migration_51_sha256=' "$dockerfile" || fail 'migration 51 is not byte-bound'
grep -Fq 'migration_52_sha256=' "$dockerfile" || fail 'migration 52 is not byte-bound'
grep -Fq 'migration_53_sha256=' "$dockerfile" || fail 'migration 53 is not byte-bound'
grep -Fq 'migration_54_sha256=' "$dockerfile" || fail 'migration 54 is not byte-bound'
for duty in requester security operations executor; do
  grep -Fq "discovery-recovery-$duty:" "$compose" || fail "missing $duty service"
  grep -Fq "profiles: [\"discovery-recovery-$duty\"]" "$compose" || fail "missing $duty profile"
  grep -Fq "discovery_recovery_${duty}_dsn" "$compose" || fail "missing $duty private DSN"
  upper=$(printf '%s' "$duty" | tr '[:lower:]' '[:upper:]')
  grep -Fq "W2CPAY_DISCOVERY_RECOVERY_${upper}_DSN_FILE=" "$env_example" || fail "missing $duty env contract"
  block=$(sed -n "/^  discovery-recovery-$duty:/,/^  [a-zA-Z0-9_-][a-zA-Z0-9_-]*:/p" "$compose")
  printf '%s' "$block" | grep -Fq '<<: *app-security' || fail "$duty does not inherit read-only security boundary"
  printf '%s' "$block" | grep -Fq 'networks: [database]' || fail "$duty has a non-database network"
  printf '%s' "$block" | grep -Fq 'read_only: true' || fail "$duty DSN is not read-only"
  if printf '%s' "$block" | grep -Eq '^[[:space:]]+ports:'; then fail "$duty publishes ports"; fi
  docker compose --env-file "$env_example" --profile "discovery-recovery-$duty" config --quiet >/dev/null || fail "$duty profile is invalid"
done
grep -Fq 'expected-database' "$cli" || fail 'expected database binding missing'
grep -Fq 'payments_changed' "$cli" || fail 'dry-run money mutation fact missing'
grep -Fq 'if mutation && !*execute' "$cli" || fail 'mutations are not dry-run by default'
if grep -Eiq 'skip|latest|force-unblock' "$cli"; then fail 'unsafe recovery shortcut present'; fi
grep -Fq 'Requester' "$runbook" && grep -Fq 'Security' "$runbook" && grep -Fq 'Operations' "$runbook" && grep -Fq 'Executor' "$runbook" || fail 'four-duty runbook missing'
grep -Fq 'payments_changed=false' "$runbook" || fail 'money isolation is not documented'
grep -Fq 'fulfillment_changed=false' "$runbook" || fail 'fulfillment isolation is not documented'
grep -Fq 'ABANDONED' "$runbook" && grep -Fq 'COMMITTED' "$runbook" || fail 'incident terminal states are not documented'
printf 'PASS: V52 discovery recovery runtime is fail-closed and duty separated\n'
