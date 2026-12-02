#!/usr/bin/env bash
set -Eeuo pipefail
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
p="$repo/deploy/scripts/dr-drill-preflight.sh"
fail(){ echo "FAIL: $*" >&2; exit 1; }
bash -n "$p" || fail "preflight syntax"
grep -Fq 'target_database" != "$primary_database' "$p" || fail "primary database is not rejected"
grep -Fq 'SELECT count(*) FROM pg_database' "$p" || fail "target absence is not checked"
grep -Fq 'PostgreSQL 16 is required' "$p" || fail "PostgreSQL major is not pinned"
grep -Fq 'clock skew exceeds policy' "$p" || fail "clock is not checked"
grep -Fq 'outside the RPO preflight objective' "$p" || fail "RPO is not checked"
grep -Fq 'max_rto_seconds=%s' "$p" || fail "RTO policy is not bound into report"
grep -Fq 'insufficient capacity' "$p" || fail "capacity is not checked"
grep -Fq 'postgres_available_capacity_bytes=%s' "$p" || fail "PostgreSQL volume capacity is not bound"
grep -Fq 'backup and drill trust roots must be independent' "$p" || fail "signing domains are not isolated"
grep -Fq 'frozen backup verification key pin mismatch' "$p" || fail "backup key pin is not checked after freeze"
grep -Fq 'key_snapshot/private.pem' "$p" || fail "drill signing key is not frozen"
grep -Fq 'drill signing key does not match pinned verification key' "$p" || fail "private key is not matched to pin"
grep -Fq 'cleanup_confirmation=%s' "$p" || fail "cleanup material is not emitted"
grep -Fq 'database_modified=false' "$p" || fail "read-only result is not explicit"
if grep -Eq 'CREATE DATABASE|DROP DATABASE|pg_restore --dbname|migrate --execute' "$p"; then fail "preflight contains a database mutation"; fi
echo "PASS: DR drill preflight is fail-closed and read-only"
