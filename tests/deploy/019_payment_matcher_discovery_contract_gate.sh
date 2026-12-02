#!/usr/bin/env bash
set -euo pipefail
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
check="$repo/deploy/discovery/verify-payment-matcher-compatibility.sh"
gate="$repo/deploy/scripts/production-release-gate.sh"
fail(){ echo "019_payment_matcher_discovery_contract_gate.sh: FAIL: $*" >&2;exit 1; }

grep -Fq "DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE" "$check" || fail 'stable BLOCKED code missing'
grep -Fq "commit_tron_discovery_promotion_v1" "$check" || fail 'safe promotion contract is not inspected'
grep -Fq "process_finalized_tron_exact_matches_v1" "$check" || fail 'active exact Matcher is not inspected'
grep -Fq "discovery_contract_version = 2" "$check" || fail 'legacy Matcher V2 dependency is absent'
grep -Fq "discovery_contract_version = 3" "$check" || fail 'V3 compatibility check is absent'
grep -Fq "verify-payment-matcher-compatibility.sh" "$gate" || fail 'release gate omits compatibility preflight'
grep -Fq "DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE" "$gate" || fail 'release gate reason is unstable'

# A fake psql proves the canonical fail-closed response without a production DB.
tmp="$(mktemp -d)";trap 'rm -rf -- "$tmp"' EXIT
printf '[restore-release-exporter]\nuser=w2cpay_restore_exporter_login\n' >"$tmp/service"
cat >"$tmp/psql" <<'SH'
#!/bin/sh
printf 't|t|f\n'
SH
chmod 0700 "$tmp/psql"
set +e
out="$(PATH="$tmp:$PATH" /bin/sh "$check" "$tmp/service")";rc=$?
set -e
[[ $rc -ne 0 && "$out" == '{"status":"BLOCKED","code":"DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE"}' ]] || fail 'known V3/V2 mismatch did not block canonically'

cat >"$tmp/psql" <<'SH'
#!/bin/sh
printf 't|f|t\n'
SH
chmod 0700 "$tmp/psql"
out="$(PATH="$tmp:$PATH" /bin/sh "$check" "$tmp/service")"
[[ "$out" == '{"status":"PASS","code":"PAYMENT_MATCHER_DISCOVERY_CONTRACT_COMPATIBLE"}' ]] || fail 'compatible contract did not pass'

echo '019_payment_matcher_discovery_contract_gate.sh: PASS'
