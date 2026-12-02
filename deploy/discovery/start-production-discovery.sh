#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"

manifest_a=${W2CPAY_DISCOVERY_MANIFEST_A_FILE:-./deploy/discovery/manifests/a.env.example}
manifest_b=${W2CPAY_DISCOVERY_MANIFEST_B_FILE:-./deploy/discovery/manifests/b.env.example}
dsn_a=${W2CPAY_DATABASE_DISCOVERY_COLLECTOR_A_URL_FILE:-./deploy/secrets/database_discovery_collector_a_url}
dsn_b=${W2CPAY_DATABASE_DISCOVERY_COLLECTOR_B_URL_FILE:-./deploy/secrets/database_discovery_collector_b_url}
dsn_aggregator=${W2CPAY_DATABASE_DISCOVERY_AGGREGATOR_URL_FILE:-./deploy/secrets/database_discovery_aggregator_url}
dsn_promoter=${W2CPAY_DATABASE_DISCOVERY_PROMOTER_URL_FILE:-./deploy/secrets/database_discovery_promoter_url}
provider_key_a=${W2CPAY_DISCOVERY_PROVIDER_API_KEY_A_FILE:-./deploy/secrets/discovery_provider_api_key_a}
provider_key_b=${W2CPAY_DISCOVERY_PROVIDER_API_KEY_B_FILE:-./deploy/secrets/discovery_provider_api_key_b}
credential_ref_a=${W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF_A:-secret://blocked-change-me-a}
credential_ref_b=${W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF_B:-secret://blocked-change-me-b}
evidence_a=${W2CPAY_DISCOVERY_INDEPENDENCE_EVIDENCE_A_FILE:-./deploy/discovery/attestations/BLOCKED-evidence-a.env}
evidence_b=${W2CPAY_DISCOVERY_INDEPENDENCE_EVIDENCE_B_FILE:-./deploy/discovery/attestations/BLOCKED-evidence-b.env}
db_attestation=${W2CPAY_DISCOVERY_DB_ACTIVATION_ATTESTATION_FILE:-./deploy/discovery/attestations/BLOCKED-db-activation.env}
acceptance_report=${W2CPAY_DISCOVERY_ACCEPTANCE_REPORT_FILE:-./deploy/discovery/attestations/BLOCKED-report.env}
reviewer_a_sig=${W2CPAY_DISCOVERY_REVIEWER_A_SIGNATURE_FILE:-./deploy/discovery/attestations/BLOCKED-reviewer-a.sig}
reviewer_b_sig=${W2CPAY_DISCOVERY_REVIEWER_B_SIGNATURE_FILE:-./deploy/discovery/attestations/BLOCKED-reviewer-b.sig}
reviewer_a_pub=/etc/w2cpay/discovery-trust/reviewer-a.pem
reviewer_b_pub=/etc/w2cpay/discovery-trust/reviewer-b.pem
reviewer_a_pin_file=/etc/w2cpay/discovery-trust/reviewer-a.sha256
reviewer_b_pin_file=/etc/w2cpay/discovery-trust/reviewer-b.sha256
activation_verifier_service=${W2CPAY_DATABASE_ACTIVATION_VERIFIER_SERVICE_FILE:-./deploy/secrets/database_activation_verifier_service.conf}
release_summary_service=${W2CPAY_DATABASE_RELEASE_SUMMARY_SERVICE_FILE:-./deploy/secrets/database_restore_release_exporter_service.conf}

./deploy/discovery/verify-production-readiness.sh \
  "$manifest_a" "$manifest_b" "$dsn_a" "$dsn_b" "$dsn_aggregator" "$dsn_promoter"
/bin/sh ./deploy/discovery/verify-provider-auth-readiness.sh \
  "$manifest_a" "$manifest_b" "$provider_key_a" "$provider_key_b" \
  "$credential_ref_a" "$credential_ref_b"
read_trust_pin() {
  file=$1
  [ -f "$file" ] && [ ! -L "$file" ] && [ "$(stat -c '%u' "$file")" = 0 ] || { echo 'root-owned reviewer pin file required' >&2; exit 1; }
  mode=$(stat -c '%a' "$file"); case "$mode" in 400|444) :;; *) echo 'reviewer pin mode must be 0400 or 0444' >&2; exit 1;; esac
  pin=$(cat "$file")
  [ "${#pin}" -eq 64 ] && case "$pin" in *[!0-9a-f]*) false;; *) printf '%s' "$pin";; esac || { echo 'invalid reviewer pin' >&2; exit 1; }
}
reviewer_a_pin=$(read_trust_pin "$reviewer_a_pin_file")
reviewer_b_pin=$(read_trust_pin "$reviewer_b_pin_file")
/bin/sh ./deploy/discovery/verify-provider-independence-attestation.sh \
  "$manifest_a" "$manifest_b" "$evidence_a" "$evidence_b" \
  "$db_attestation" "$acceptance_report" \
  "$reviewer_a_pub" "$reviewer_a_sig" "$reviewer_b_pub" "$reviewer_b_sig" \
  "$reviewer_a_pin" "$reviewer_b_pin"
/bin/sh ./deploy/discovery/verify-live-db-activation.sh \
  "$activation_verifier_service" "$db_attestation"
/bin/sh ./deploy/discovery/verify-recovery-readiness.sh "$release_summary_service"

# The gate exists only in this child environment after all fail-closed checks
# pass. Operators should use this entrypoint instead of invoking the profile
# directly.
export W2CPAY_DISCOVERY_PRODUCTION_GATE=INDEPENDENCE_REVIEWED
exec docker compose --profile production-discovery up -d \
  discovery-collector-a discovery-collector-b discovery-aggregator \
  discovery-promoter
