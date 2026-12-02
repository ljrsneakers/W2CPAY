#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cat >"$tmp/verifier" <<'EOF'
[activation-verifier]
user=w2cpay_activation_verifier_login
EOF
cat >"$tmp/readonly" <<'EOF'
[activation-impact-readonly]
user=w2cpay_readonly_login
EOF
cat >"$tmp/export" <<'EOF'
attestation_id=49100000-0000-7000-8000-000000000049
provider_group_a_id=49100000-0000-7000-8000-00000000000a
provider_group_b_id=49100000-0000-7000-8000-00000000000b
EOF
chmod 600 "$tmp/verifier" "$tmp/readonly" "$tmp/export"

cat >"$tmp/bin/psql" <<'EOF'
#!/bin/sh
case "$*" in
  *production_activation_health_v1*) printf '%s\n' "${MOCK_HEALTH:-ACTIVE|null}";;
  *production_activation_impact_status_v1*)
    [ "${MOCK_IMPACT_FAIL:-0}" = 0 ] || exit 1
    printf '%s\n' "${MOCK_IMPACT:-49100000-0000-7000-8000-000000000051|PENDING_APPROVAL|0|100|2|7|2|1|1|0|1785600000|null}";;
  *) exit 91;;
esac
EOF
chmod +x "$tmp/bin/psql"
run="$root/deploy/discovery/report-activation-payment-impact.sh"

PATH="$tmp/bin:$PATH" MOCK_HEALTH='ACTIVE|null' sh "$run" "$tmp/verifier" "$tmp/readonly" "$tmp/export" 10 >"$tmp/out" 2>"$tmp/err"
[ ! -s "$tmp/err" ] && grep -q '"action":"NONE"' "$tmp/out"

set +e
PATH="$tmp/bin:$PATH" MOCK_HEALTH='EXPIRING|null' sh "$run" "$tmp/verifier" "$tmp/readonly" "$tmp/export" 10 >"$tmp/out" 2>"$tmp/err"; rc=$?
set -e
[ "$rc" -eq 2 ] && grep -q '"action":"ALERT_ONLY"' "$tmp/err"

set +e
PATH="$tmp/bin:$PATH" MOCK_HEALTH='REVOKED|1785600000' MOCK_IMPACT='49100000-0000-7000-8000-000000000051|CONTAINED|0|100|3|11|3|1|1|1|1785600000|1785600100' sh "$run" "$tmp/verifier" "$tmp/readonly" "$tmp/export" 10 >"$tmp/out" 2>"$tmp/err"; rc=$?
set -e
[ "$rc" -eq 4 ] && [ ! -s "$tmp/out" ]
grep -q '"action":"ALERT_AND_EXTERNAL_REVIEW"' "$tmp/err"
grep -q '"ambiguous_evidence_only":11' "$tmp/err"
grep -q '"hold_required":1' "$tmp/err"
grep -q '"delivered_unacknowledged_risk":1' "$tmp/err"
grep -q '"acknowledged_external_action_required":1' "$tmp/err"

set +e
PATH="$tmp/bin:$PATH" MOCK_HEALTH='REVOKED|1785600000' MOCK_IMPACT_FAIL=1 sh "$run" "$tmp/verifier" "$tmp/readonly" "$tmp/export" 10 >"$tmp/out" 2>"$tmp/err"; rc=$?
set -e
[ "$rc" -eq 3 ] && grep -q '"impact_scan":"FAILED"' "$tmp/err"

set +e
PATH="$tmp/bin:$PATH" sh "$run" "$tmp/verifier" "$tmp/readonly" "$tmp/export" 10001 >/dev/null 2>&1; rc=$?
set -e
[ "$rc" -eq 2 ]

raw=$(cat "$run")
case "$raw" in *'UPDATE payments.invoices'*|*'DELETE FROM'*|*'docker compose'*|*'stop --timeout'*) echo 'impact report contains mutation or service stop' >&2; exit 1;; esac
printf '%s' "$raw" | grep -q "production_activation_impact_status_v1"
printf '%s' "$raw" | grep -q "service=activation-verifier"
printf '%s' "$raw" | grep -q 'ambiguous_evidence_only'
printf '%s' "$raw" | grep -q 'delivered_unacknowledged_risk'
printf '%s' "$raw" | grep -q 'acknowledged_external_action_required'

echo 'Activation payment impact deployment boundary: PASS'
