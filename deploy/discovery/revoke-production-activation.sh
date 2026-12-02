#!/bin/sh
set -eu

[ "$#" -eq 5 ] || { echo 'usage: revoke-production-activation.sh REVOKER_PGSERVICE_FILE ATTESTATION_ID REASON_FILE EVIDENCE_SHA256 IDEMPOTENCY_SHA256' >&2; exit 2; }
service_file=$1; att=$2; reason_file=$3; evidence=$4; idempotency=$5
for file in "$service_file" "$reason_file"; do [ -f "$file" ] && [ ! -L "$file" ] && [ "$(stat -c '%u' "$file")" = 0 ] || { echo 'revocation inputs must be root-owned regular files' >&2; exit 1; }; mode=$(stat -c '%a' "$file"); case "$mode" in 400|600) :;; *) echo 'revocation input mode must be 0400 or 0600' >&2; exit 1;; esac; done
grep -Eq '^\[activation-revoker\]$' "$service_file" && grep -Eq '^user=w2cpay_activation_revoker_login$' "$service_file" || { echo 'activation revoker service identity mismatch' >&2; exit 1; }
printf '%s' "$att" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' || { echo 'invalid attestation ID' >&2; exit 1; }
for digest in "$evidence" "$idempotency"; do [ "${#digest}" -eq 64 ] && case "$digest" in *[!0-9a-f]*) false;; *) true;; esac || { echo 'invalid revocation digest' >&2; exit 1; }; done
reason_size=$(wc -c < "$reason_file" | tr -d ' '); printable_size=$(LC_ALL=C tr -cd '\040-\176' < "$reason_file" | wc -c | tr -d ' ')
[ "$reason_size" -ge 16 ] && [ "$reason_size" -le 512 ] && [ "$printable_size" = "$reason_size" ] || { echo 'revocation reason must be one printable 16..512 character line without newline' >&2; exit 1; }
reason=$(cat "$reason_file")
command -v psql >/dev/null 2>&1 || { echo 'psql is required for activation revocation' >&2; exit 1; }
result=$(PGTZ=UTC PGSERVICEFILE="$service_file" psql "service=activation-revoker" -X -A -t -q -v ON_ERROR_STOP=1 -v att="$att" -v reason="$reason" -v evidence="$evidence" -v idem="$idempotency" -c "SELECT concat_ws('|',result_revocation_id,result_status,extract(epoch from result_revoked_at)::bigint) FROM chain.revoke_production_activation_v1(:'att'::uuid,:'reason',decode(:'evidence','hex'),decode(:'idem','hex'))")
printf '%s' "$result" | grep -Eq '^[0-9a-f-]{36}\|REVOKED\|[0-9]+$' || { echo 'database did not return a canonical revocation receipt' >&2; exit 1; }
printf 'production activation revocation: %s\n' "$result"
