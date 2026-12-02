#!/bin/sh
set -eu
root=${1:-/workspace}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/deploy/discovery"
cp "$root/deploy/discovery/provider-acceptance-preflight.sh" "$tmp/deploy/discovery/"

cat > "$tmp/deploy/discovery/verify-production-readiness.sh" <<'EOF'
#!/bin/sh
[ "${MOCK_TOPOLOGY:-PASS}" = PASS ]
EOF
cat > "$tmp/deploy/discovery/verify-provider-independence-attestation.sh" <<'EOF'
#!/bin/sh
[ "${MOCK_EVIDENCE:-PASS}" = PASS ]
EOF
cat > "$tmp/deploy/discovery/verify-live-db-activation.sh" <<'EOF'
#!/bin/sh
[ "${MOCK_ACTIVATION:-PASS}" = PASS ]
EOF
chmod +x "$tmp/deploy/discovery/"*.sh

for n in $(seq 1 17); do : > "$tmp/$n"; done
cat > "$tmp/9" <<EOF
attestation_id=51000000-0000-7000-8000-000000000001
EOF
printf 'signed-report-bytes\n' > "$tmp/10"
args=''
for n in $(seq 1 17); do args="$args $tmp/$n"; done

# shellcheck disable=SC2086
out=$($tmp/deploy/discovery/provider-acceptance-preflight.sh $args)
printf '%s' "$out" | grep -Eq '^\{"status":"PASS","code":"PRODUCTION_PROVIDER_ACCEPTED","phase":"COMPLETE","scope":"TRON_MAINNET_USDT_TRC20","report_sha256":"[0-9a-f]{64}","activation_attestation_id":"51000000-0000-7000-8000-000000000001"\}$'

for phase in TOPOLOGY EVIDENCE ACTIVATION; do
  case "$phase" in
    TOPOLOGY) env='MOCK_TOPOLOGY=FAIL'; expected='TOPOLOGY_OR_DSN_ISOLATION_FAILED';;
    EVIDENCE) env='MOCK_EVIDENCE=FAIL'; expected='EXTERNAL_EVIDENCE_REJECTED';;
    ACTIVATION) env='MOCK_ACTIVATION=FAIL'; expected='LIVE_ACTIVATION_REJECTED';;
  esac
  # shellcheck disable=SC2086
  if out=$(env $env $tmp/deploy/discovery/provider-acceptance-preflight.sh $args); then
    echo "$phase failure was accepted" >&2; exit 1
  fi
  printf '%s' "$out" | grep -Fq "\"status\":\"BLOCKED\",\"code\":\"$expected\"" || {
    echo "$phase did not return canonical BLOCKED" >&2; exit 1;
  }
done

grep -Fq 'provider-acceptance-preflight.sh' "$root/deploy/scripts/production-release-gate.sh"
grep -Fq 'W2CPAY_DISCOVERY_ACCEPTANCE_REPORT_FILE' "$root/deploy/scripts/production-release-gate.sh"
echo '016_provider_acceptance_preflight.sh: PASS'
