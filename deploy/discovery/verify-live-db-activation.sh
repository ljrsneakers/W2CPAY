#!/bin/sh
set -eu

[ "$#" -eq 2 ] || { echo 'usage: verify-live-db-activation.sh VERIFIER_PGSERVICE_FILE DB_ATTESTATION_EXPORT' >&2; exit 2; }
service_file=$1; export_file=$2
[ -f "$service_file" ] && [ ! -L "$service_file" ] && [ -r "$service_file" ] && [ -s "$service_file" ] || { echo 'activation verifier service file unavailable' >&2; exit 1; }
mode=$(stat -c '%a' "$service_file"); case "$mode" in 400|600) :;; *) echo 'activation verifier service file mode must be 0400 or 0600' >&2; exit 1;; esac
[ "$(stat -c '%u' "$service_file")" = 0 ] || { echo 'activation verifier service file must be root-owned' >&2; exit 1; }
grep -Eq '^\[activation-verifier\]$' "$service_file" && grep -Eq '^user=w2cpay_activation_verifier_login$' "$service_file" || { echo 'activation verifier service file uses wrong service or LOGIN' >&2; exit 1; }
command -v psql >/dev/null 2>&1 || { echo 'psql is required for live activation verification' >&2; exit 1; }
value() { count=$(grep -c "^$2=" "$1" || true); [ "$count" -eq 1 ] || exit 1; sed -n "s/^$2=//p" "$1"; }
att=$(value "$export_file" attestation_id); fp=$(value "$export_file" request_fingerprint_sha256); drill=$(value "$export_file" test_report_sha256)
printf '%s' "$att" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' || { echo 'invalid activation attestation ID' >&2; exit 1; }
for digest in "$fp" "$drill"; do [ "${#digest}" -eq 64 ] && case "$digest" in *[!0-9a-f]*) false;; *) true;; esac || { echo 'invalid activation digest input' >&2; exit 1; }; done

expected="$(value "$export_file" attestation_id)|$(value "$export_file" request_id)|$fp|$(value "$export_file" security_approval_id)|$(value "$export_file" operations_approval_id)|$(value "$export_file" valid_until)|$(value "$export_file" provider_group_a_id)|$(value "$export_file" provider_manifest_a_id)|$(value "$export_file" provider_group_config_version_a)|$(value "$export_file" provider_group_b_id)|$(value "$export_file" provider_manifest_b_id)|$(value "$export_file" provider_group_config_version_b)"
actual=$(PGTZ=UTC PGSERVICEFILE="$service_file" psql "service=activation-verifier" -X -A -t -q -v ON_ERROR_STOP=1 -v att="$att" -v fp="$fp" -v drill="$drill" -c "SELECT concat_ws('|',result_attestation_id,result_request_id,encode(result_request_fingerprint_sha256,'hex'),result_security_approval_id,result_operations_approval_id,extract(epoch from result_valid_until)::bigint,result_provider_group_a_id,result_provider_manifest_a_id,result_provider_group_a_config_version,result_provider_group_b_id,result_provider_manifest_b_id,result_provider_group_b_config_version) FROM chain.verify_production_activation_v1(:'att'::uuid,decode(:'fp','hex'),decode(:'drill','hex'))")
[ "$actual" = "$expected" ] || { echo 'live database activation does not match signed export' >&2; exit 1; }
echo 'live database production activation: PASS'
