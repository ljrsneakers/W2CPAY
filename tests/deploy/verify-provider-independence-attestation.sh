#!/bin/sh
set -eu

root=${1:-/workspace}
verify="$root/deploy/discovery/verify-provider-independence-attestation.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$root/tests/deploy/fixtures/discovery-a.env" "$tmp/manifest-a.env"
cp "$root/tests/deploy/fixtures/discovery-b.env" "$tmp/manifest-b.env"
sed -i 's/^provider_group_id=.*/provider_group_id=41000000-0000-7000-8000-0000000000aa/' "$tmp/manifest-a.env"
sed -i 's/^provider_group_id=.*/provider_group_id=41000000-0000-7000-8000-0000000000bb/' "$tmp/manifest-b.env"
now=$(date +%s); evidence_expires=$((now+7200)); report_expires=$((now+1800))

write_evidence() {
  file=$1 slot=$2 group=$3 origin=$4 ips=$5 asn=$6 marker=$7
  cat > "$file" <<EOF
slot=$slot
provider_group_id=$group
endpoint_origin=$origin
resolved_ip_set=$ips
dns_resolution_evidence_sha256=$(printf '%064d' "$marker")
asn=$asn
asn_evidence_sha256=$(printf '%064d' "$((marker+10))")
egress_policy_sha256=$(printf '%064d' "$((marker+20))")
cloud_account_sha256=$(printf '%064d' "$((marker+30))")
operator_legal_entity_sha256=$(printf '%064d' "$((marker+40))")
backend_implementation_sha256=$(printf '%064d' "$((marker+50))")
collected_at=$now
expires_at=$evidence_expires
EOF
}
write_evidence "$tmp/evidence-a.env" A 41000000-0000-7000-8000-0000000000aa https://discovery-node-a.example 203.0.113.10 AS64510 1
write_evidence "$tmp/evidence-b.env" B 41000000-0000-7000-8000-0000000000bb https://discovery-node-b.example 198.51.100.20 AS64520 2

ma=$(sha256sum "$tmp/manifest-a.env"|awk '{print $1}'); mb=$(sha256sum "$tmp/manifest-b.env"|awk '{print $1}')
cat > "$tmp/db.env" <<EOF
schema_version=42
attestation_id=42000000-0000-7000-8000-000000000001
request_id=42000000-0000-7000-8000-000000000002
request_fingerprint_sha256=$(printf '%064d' 71)
test_report_sha256=$(printf '%064d' 72)
security_approval_id=42000000-0000-7000-8000-000000000003
operations_approval_id=42000000-0000-7000-8000-000000000004
provider_group_a_id=41000000-0000-7000-8000-0000000000aa
provider_manifest_a_id=42000000-0000-7000-8000-00000000000a
provider_group_config_version_a=3
provider_group_b_id=41000000-0000-7000-8000-0000000000bb
provider_manifest_b_id=42000000-0000-7000-8000-00000000000b
provider_group_config_version_b=4
valid_until=$report_expires
database_query_evidence_sha256=$(printf '%064d' 99)
EOF
ea=$(sha256sum "$tmp/evidence-a.env"|awk '{print $1}'); eb=$(sha256sum "$tmp/evidence-b.env"|awk '{print $1}'); db=$(sha256sum "$tmp/db.env"|awk '{print $1}')
cat > "$tmp/report.env" <<EOF
version=1
scope=TRON_MAINNET_USDT_TRC20
manifest_a_sha256=$ma
manifest_b_sha256=$mb
evidence_a_sha256=$ea
evidence_b_sha256=$eb
database_attestation_sha256=$db
test_report_sha256=$(printf '%064d' 72)
reviewer_a_identity=security-reviewer-a
reviewer_b_identity=security-reviewer-b
generated_at=$now
expires_at=$report_expires
EOF
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/a.key" >/dev/null 2>&1
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/b.key" >/dev/null 2>&1
openssl pkey -in "$tmp/a.key" -pubout -out "$tmp/a.pub" >/dev/null 2>&1
openssl pkey -in "$tmp/b.key" -pubout -out "$tmp/b.pub" >/dev/null 2>&1
chmod 444 "$tmp/a.pub" "$tmp/b.pub"
openssl dgst -sha256 -sign "$tmp/a.key" -out "$tmp/a.sig" "$tmp/report.env"
openssl dgst -sha256 -sign "$tmp/b.key" -out "$tmp/b.sig" "$tmp/report.env"
pin_a=$(sha256sum "$tmp/a.pub"|awk '{print $1}'); pin_b=$(sha256sum "$tmp/b.pub"|awk '{print $1}')

args="$tmp/manifest-a.env $tmp/manifest-b.env $tmp/evidence-a.env $tmp/evidence-b.env $tmp/db.env $tmp/report.env $tmp/a.pub $tmp/a.sig $tmp/b.pub $tmp/b.sig $pin_a $pin_b"
# shellcheck disable=SC2086
"$verify" $args

cp "$tmp/evidence-b.env" "$tmp/evidence-b-good.env"
sed 's/^asn=AS64520$/asn=AS64510/' "$tmp/evidence-b-good.env" > "$tmp/evidence-b.env"
# shellcheck disable=SC2086
if "$verify" $args >/dev/null 2>&1; then echo 'A/B ASN collision accepted' >&2; exit 1; fi
mv "$tmp/evidence-b-good.env" "$tmp/evidence-b.env"
# A package cannot replace reviewer B's trust root and pin with reviewer A.
bad_pin_args="$tmp/manifest-a.env $tmp/manifest-b.env $tmp/evidence-a.env $tmp/evidence-b.env $tmp/db.env $tmp/report.env $tmp/a.pub $tmp/a.sig $tmp/b.pub $tmp/b.sig $pin_a $pin_a"
# shellcheck disable=SC2086
if "$verify" $bad_pin_args >/dev/null 2>&1; then echo 'colliding reviewer trust pins accepted' >&2; exit 1; fi
printf 'x' >> "$tmp/report.env"
# shellcheck disable=SC2086
if "$verify" $args >/dev/null 2>&1; then echo 'tampered signed report accepted' >&2; exit 1; fi

echo 'Production provider independence attestation fixtures: PASS'
