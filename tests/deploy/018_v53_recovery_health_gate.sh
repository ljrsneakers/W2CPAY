#!/usr/bin/env bash
set -Eeuo pipefail
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
verify="$repo/deploy/discovery/verify-recovery-readiness.sh"
gate="$repo/deploy/scripts/production-release-gate.sh"
start="$repo/deploy/discovery/start-production-discovery.sh"
fail(){ echo "018_v53_recovery_health_gate.sh: FAIL: $*" >&2; exit 1; }

grep -Fq 'production_recovery_health_v1' "$verify" || fail 'readiness does not query the DB recovery health contract'
grep -Fq 'verify-recovery-readiness.sh' "$gate" || fail 'release gate omits recovery health'
grep -Fq 'verify-recovery-readiness.sh' "$start" || fail 'production discovery startup omits recovery health'
grep -Fq 'migration_50_sha256' "$gate" || fail 'release compatibility does not bind migration 50'
grep -Fq 'migration_51_sha256' "$gate" || fail 'release compatibility does not bind migration 51'
grep -Fq 'migration_52_sha256' "$gate" || fail 'release compatibility does not bind migration 52'
grep -Fq 'migration_53_sha256' "$gate" || fail 'release compatibility does not bind migration 53'
grep -Fq 'migration_54_sha256' "$gate" || fail 'release compatibility does not bind migration 54'
grep -Fq 'schema_min_version)" == 54' "$gate" || fail 'release gate does not require schema 54'

tmp="$(mktemp -d)"; trap 'rm -rf -- "$tmp"' EXIT
cat >"$tmp/service" <<'EOF'
[restore-release-exporter]
user=w2cpay_restore_exporter_login
dbname=w2cpay
EOF
chmod 0600 "$tmp/service"
cat >"$tmp/psql" <<'EOF'
#!/bin/sh
printf '%s\n' "${W2CPAY_TEST_RECOVERY_HEALTH:?}"
EOF
cat >"$tmp/stat" <<'EOF'
#!/bin/sh
case "$2" in '%u') echo 0;; '%a') echo 600;; *) exec /usr/bin/stat "$@";; esac
EOF
chmod +x "$tmp/psql" "$tmp/stat"
PATH="$tmp:$PATH" W2CPAY_TEST_RECOVERY_HEALTH='READY|0|0|0|0|0' /bin/sh "$verify" "$tmp/service" >/dev/null || fail 'clear health was rejected'
for row in 'BLOCKED|1|0|0|0|0' 'BLOCKED|0|1|0|0|0' 'BLOCKED|0|0|1|0|0' 'BLOCKED|0|0|0|1|0' 'BLOCKED|0|0|0|0|1' 'READY|0|0|0|0|0|extra'; do
  if PATH="$tmp:$PATH" W2CPAY_TEST_RECOVERY_HEALTH="$row" /bin/sh "$verify" "$tmp/service" >/dev/null 2>&1; then fail "unsafe health passed: $row"; fi
done
echo '018_v53_recovery_health_gate.sh: PASS'
