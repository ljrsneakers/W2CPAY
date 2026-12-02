#!/bin/sh
set -u

# Read-only production-provider acceptance. This command never creates evidence,
# activates a provider, or contacts a TRON provider. It only validates evidence
# already collected and approved through the production contracts.
[ "$#" -eq 17 ] || {
  printf '%s\n' '{"status":"BLOCKED","code":"INVALID_ARGUMENTS","phase":"INPUT"}'
  exit 2
}

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
ma=$1; mb=$2; dsn_a=$3; dsn_b=$4; dsn_aggregator=$5; dsn_promoter=$6
ea=$7; eb=$8; db=$9; report=${10}; pub_a=${11}; sig_a=${12}; pub_b=${13}; sig_b=${14}
pin_a=${15}; pin_b=${16}; activation_service=${17}

blocked() {
  phase=$1 code=$2
  printf '{"status":"BLOCKED","code":"%s","phase":"%s"}\n' "$code" "$phase"
  exit 1
}

# Keep dependency diagnostics out of the machine contract: operators can run
# the named verifier directly for detail, while callers get stable fail-closed
# codes and never receive DSNs or credential-bearing error output.
"$root/deploy/discovery/verify-production-readiness.sh" \
  "$ma" "$mb" "$dsn_a" "$dsn_b" "$dsn_aggregator" "$dsn_promoter" \
  >/dev/null 2>&1 || blocked TOPOLOGY TOPOLOGY_OR_DSN_ISOLATION_FAILED

"$root/deploy/discovery/verify-provider-independence-attestation.sh" \
  "$ma" "$mb" "$ea" "$eb" "$db" "$report" \
  "$pub_a" "$sig_a" "$pub_b" "$sig_b" "$pin_a" "$pin_b" \
  >/dev/null 2>&1 || blocked EXTERNAL_EVIDENCE EXTERNAL_EVIDENCE_REJECTED

"$root/deploy/discovery/verify-live-db-activation.sh" \
  "$activation_service" "$db" >/dev/null 2>&1 || \
  blocked ACTIVATION LIVE_ACTIVATION_REJECTED

report_sha256=$(sha256sum "$report" | awk '{print $1}')
attestation_id=$(sed -n 's/^attestation_id=//p' "$db")
case "$attestation_id" in
  ????????-????-????-????-????????????) : ;;
  *) blocked ACTIVATION INVALID_ACTIVATION_ID ;;
esac
printf '{"status":"PASS","code":"PRODUCTION_PROVIDER_ACCEPTED","phase":"COMPLETE","scope":"TRON_MAINNET_USDT_TRC20","report_sha256":"%s","activation_attestation_id":"%s"}\n' \
  "$report_sha256" "$attestation_id"
