#!/bin/sh
set -eu

[ "$#" -eq 12 ] || {
  echo 'usage: verify-provider-independence-attestation.sh MANIFEST_A MANIFEST_B EVIDENCE_A EVIDENCE_B DB_ATTESTATION REPORT REVIEWER_A_PUB REVIEWER_A_SIG REVIEWER_B_PUB REVIEWER_B_SIG EXPECTED_REVIEWER_A_PUB_SHA256 EXPECTED_REVIEWER_B_PUB_SHA256' >&2
  exit 2
}
command -v openssl >/dev/null 2>&1 || { echo 'openssl is required for attestation verification' >&2; exit 1; }

ma=$1; mb=$2; ea=$3; eb=$4; db=$5; report=$6; pub_a=$7; sig_a=$8; pub_b=$9; sig_b=${10}
expected_pub_a=${11}; expected_pub_b=${12}
for file in "$ma" "$mb" "$ea" "$eb" "$db" "$report" "$pub_a" "$sig_a" "$pub_b" "$sig_b"; do
  [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] && [ -s "$file" ] || {
    echo 'attestation input must be a readable regular non-symlink file' >&2; exit 1
  }
done
for trust_file in "$pub_a" "$pub_b"; do
  [ "$(stat -c '%u' "$trust_file")" = 0 ] || { echo 'reviewer trust key must be root-owned' >&2; exit 1; }
  mode=$(stat -c '%a' "$trust_file"); case "$mode" in 400|444) :;; *) echo 'reviewer trust key mode must be 0400 or 0444' >&2; exit 1;; esac
done

value() {
  file=$1 key=$2
  count=$(grep -c "^${key}=" "$file" || true)
  [ "$count" -eq 1 ] || { echo "attestation key ${key} missing or duplicated" >&2; exit 1; }
  sed -n "s/^${key}=//p" "$file"
}
strict_keys() {
  file=$1; shift; expected="$*"
  if LC_ALL=C grep -En -v '^[A-Za-z0-9_]+=[!-~]+$' "$file" >/dev/null; then
    echo "non-canonical attestation line: $file" >&2; exit 1
  fi
  actual=$(sed -n 's/^\([A-Za-z0-9_]*\)=.*/\1/p' "$file" | sort | tr '\n' ' ' | sed 's/ $//')
  wanted=$(printf '%s\n' $expected | sort | tr '\n' ' ' | sed 's/ $//')
  [ "$actual" = "$wanted" ] || { echo "unexpected or malformed attestation fields: $file" >&2; exit 1; }
}
hex64() { [ "${#1}" -eq 64 ] && case "$1" in *[!0-9a-f]*) false;; *) true;; esac; }
uuid() { printf '%s' "$1" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'; }
file_hash() { sha256sum "$1" | awk '{print $1}'; }

evidence_keys='slot provider_group_id endpoint_origin resolved_ip_set dns_resolution_evidence_sha256 asn asn_evidence_sha256 egress_policy_sha256 cloud_account_sha256 operator_legal_entity_sha256 backend_implementation_sha256 collected_at expires_at'
strict_keys "$ea" $evidence_keys
strict_keys "$eb" $evidence_keys
[ "$(value "$ea" slot)" = A ] && [ "$(value "$eb" slot)" = B ] || { echo 'evidence slot mismatch' >&2; exit 1; }
[ "$(value "$ea" provider_group_id)" = "$(value "$ma" provider_group_id)" ] &&
 [ "$(value "$eb" provider_group_id)" = "$(value "$mb" provider_group_id)" ] || { echo 'evidence provider group does not match manifest' >&2; exit 1; }
[ "$(value "$ea" endpoint_origin)" = "$(value "$ma" endpoint_origin)" ] &&
 [ "$(value "$eb" endpoint_origin)" = "$(value "$mb" endpoint_origin)" ] || { echo 'evidence endpoint does not match manifest' >&2; exit 1; }

now=$(date +%s)
for file in "$ea" "$eb"; do
  ips=$(value "$file" resolved_ip_set)
  case "$ips" in ''|*[!0-9a-fA-F:.,]*) echo 'resolved IP set is not canonical evidence input' >&2; exit 1;; esac
  normalized=$(printf '%s' "$ips" | tr ',' '\n' | sort -u | paste -sd, -)
  [ "$ips" = "$normalized" ] || { echo 'resolved IP set must be sorted and unique' >&2; exit 1; }
  asn=$(value "$file" asn); printf '%s' "$asn" | grep -Eq '^AS[1-9][0-9]*$' || { echo 'invalid ASN evidence input' >&2; exit 1; }
  for key in dns_resolution_evidence_sha256 asn_evidence_sha256 egress_policy_sha256 cloud_account_sha256 operator_legal_entity_sha256 backend_implementation_sha256; do
    hex64 "$(value "$file" "$key")" || { echo "invalid evidence digest: $key" >&2; exit 1; }
  done
  collected=$(value "$file" collected_at); expires=$(value "$file" expires_at)
  case "$collected:$expires" in *[!0-9:]*|:*) echo 'invalid evidence time' >&2; exit 1;; esac
  [ "$collected" -le "$((now + 300))" ] && [ "$expires" -gt "$now" ] && [ "$expires" -le "$((collected + 86400))" ] || {
    echo 'provider independence evidence is stale or has excessive lifetime' >&2; exit 1
  }
done
for key in resolved_ip_set asn dns_resolution_evidence_sha256 asn_evidence_sha256 egress_policy_sha256 cloud_account_sha256 operator_legal_entity_sha256 backend_implementation_sha256; do
  [ "$(value "$ea" "$key")" != "$(value "$eb" "$key")" ] || { echo "A/B independence evidence collision: $key" >&2; exit 1; }
done
ips_a=$(value "$ea" resolved_ip_set); ips_b=$(value "$eb" resolved_ip_set)
old_ifs=$IFS; IFS=,
for ip_a in $ips_a; do for ip_b in $ips_b; do [ "$ip_a" != "$ip_b" ] || { echo 'A/B resolved IP sets overlap' >&2; exit 1; }; done; done
IFS=$old_ifs

db_keys='schema_version attestation_id request_id request_fingerprint_sha256 test_report_sha256 security_approval_id operations_approval_id provider_group_a_id provider_manifest_a_id provider_group_config_version_a provider_group_b_id provider_manifest_b_id provider_group_config_version_b valid_until database_query_evidence_sha256'
strict_keys "$db" $db_keys
[ "$(value "$db" schema_version)" = 42 ] || { echo 'database activation export is not schema-v42' >&2; exit 1; }
for key in attestation_id request_id security_approval_id operations_approval_id provider_group_a_id provider_manifest_a_id provider_group_b_id provider_manifest_b_id; do uuid "$(value "$db" "$key")" || { echo "invalid DB activation UUID: $key" >&2; exit 1; }; done
for key in request_fingerprint_sha256 test_report_sha256 database_query_evidence_sha256; do hex64 "$(value "$db" "$key")" || { echo "invalid DB activation digest: $key" >&2; exit 1; }; done
[ "$(value "$db" security_approval_id)" != "$(value "$db" operations_approval_id)" ] || { echo 'DB activation approval IDs collide' >&2; exit 1; }
[ "$(value "$db" provider_group_a_id)" = "$(value "$ma" provider_group_id)" ] && [ "$(value "$db" provider_group_b_id)" = "$(value "$mb" provider_group_id)" ] || { echo 'DB activation provider group does not match manifest' >&2; exit 1; }
for key in provider_group_config_version_a provider_group_config_version_b; do ver=$(value "$db" "$key"); case "$ver" in ''|*[!0-9]*|0) echo 'invalid DB provider group version' >&2; exit 1;; esac; done
db_expires=$(value "$db" valid_until); case "$db_expires" in ''|*[!0-9]*) echo 'invalid database attestation expiry' >&2; exit 1;; esac
[ "$db_expires" -gt "$now" ] && [ "$db_expires" -le "$((now + 2592000))" ] || { echo 'database activation attestation is stale or exceeds the 30-day database policy' >&2; exit 1; }

report_keys='version scope manifest_a_sha256 manifest_b_sha256 evidence_a_sha256 evidence_b_sha256 database_attestation_sha256 test_report_sha256 reviewer_a_identity reviewer_b_identity generated_at expires_at'
strict_keys "$report" $report_keys
[ "$(value "$report" version)" = 1 ] && [ "$(value "$report" scope)" = TRON_MAINNET_USDT_TRC20 ] || { echo 'invalid acceptance report scope/version' >&2; exit 1; }
[ "$(value "$report" manifest_a_sha256)" = "$(file_hash "$ma")" ] && [ "$(value "$report" manifest_b_sha256)" = "$(file_hash "$mb")" ] &&
 [ "$(value "$report" evidence_a_sha256)" = "$(file_hash "$ea")" ] && [ "$(value "$report" evidence_b_sha256)" = "$(file_hash "$eb")" ] &&
 [ "$(value "$report" database_attestation_sha256)" = "$(file_hash "$db")" ] || { echo 'acceptance report input digest mismatch' >&2; exit 1; }
[ "$(value "$report" test_report_sha256)" = "$(value "$db" test_report_sha256)" ] || { echo 'failure drill report digest does not match DB activation' >&2; exit 1; }
reviewer_a=$(value "$report" reviewer_a_identity); reviewer_b=$(value "$report" reviewer_b_identity)
[ -n "$reviewer_a" ] && [ -n "$reviewer_b" ] && [ "$reviewer_a" != "$reviewer_b" ] || { echo 'two distinct reviewer identities are required' >&2; exit 1; }
hex64 "$expected_pub_a" && hex64 "$expected_pub_b" && [ "$expected_pub_a" != "$expected_pub_b" ] || { echo 'trusted reviewer key pins are invalid' >&2; exit 1; }
[ "$(file_hash "$pub_a")" = "$expected_pub_a" ] && [ "$(file_hash "$pub_b")" = "$expected_pub_b" ] || { echo 'reviewer public key does not match trusted pin' >&2; exit 1; }
generated=$(value "$report" generated_at); report_expires=$(value "$report" expires_at)
case "$generated:$report_expires" in *[!0-9:]*|:*) echo 'invalid report time' >&2; exit 1;; esac
[ "$generated" -le "$((now + 300))" ] && [ "$report_expires" -gt "$now" ] && [ "$report_expires" -le "$((generated + 3600))" ] || { echo 'acceptance report is stale or overlong' >&2; exit 1; }

openssl dgst -sha256 -verify "$pub_a" -signature "$sig_a" "$report" >/dev/null 2>&1 || { echo 'reviewer A signature invalid' >&2; exit 1; }
openssl dgst -sha256 -verify "$pub_b" -signature "$sig_b" "$report" >/dev/null 2>&1 || { echo 'reviewer B signature invalid' >&2; exit 1; }

echo "production provider independence attestation: PASS report_sha256=$(file_hash "$report")"
