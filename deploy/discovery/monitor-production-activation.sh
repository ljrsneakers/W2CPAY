#!/bin/sh
set -eu

[ "$#" -eq 2 ] || { echo 'usage: monitor-production-activation.sh VERIFIER_PGSERVICE_FILE DB_ATTESTATION_EXPORT' >&2; exit 2; }
service_file=$1; export_file=$2
[ -f "$service_file" ] && [ ! -L "$service_file" ] && [ "$(stat -c '%u' "$service_file")" = 0 ] || { echo 'root-owned activation verifier service file required' >&2; exit 3; }
service_mode=$(stat -c '%a' "$service_file"); case "$service_mode" in 400|600) :;; *) echo 'activation verifier service mode must be 0400 or 0600' >&2; exit 3;; esac
grep -Eq '^\[activation-verifier\]$' "$service_file" && grep -Eq '^user=w2cpay_activation_verifier_login$' "$service_file" || { echo 'activation verifier service identity mismatch' >&2; exit 3; }
[ -f "$export_file" ] && [ ! -L "$export_file" ] && [ "$(stat -c '%u' "$export_file")" = 0 ] || { echo 'root-owned activation export required' >&2; exit 3; }
export_mode=$(stat -c '%a' "$export_file"); case "$export_mode" in 400|444|600) :;; *) echo 'activation export mode must be private/read-only' >&2; exit 3;; esac
command -v psql >/dev/null 2>&1 || { echo 'psql is required for activation lifecycle monitoring' >&2; exit 3; }

count=$(grep -c '^attestation_id=' "$export_file" || true); [ "$count" -eq 1 ] || { echo 'activation export attestation ID missing or duplicated' >&2; exit 3; }
att=$(sed -n 's/^attestation_id=//p' "$export_file")
printf '%s' "$att" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' || { echo 'invalid activation attestation ID' >&2; exit 3; }

set +e
row=$(PGTZ=UTC PGSERVICEFILE="$service_file" psql "service=activation-verifier" -X -A -t -q -v ON_ERROR_STOP=1 -v att="$att" -c "SELECT concat_ws('|',result_attestation_id,result_status,extract(epoch from result_valid_until)::bigint,result_remaining_seconds,coalesce(extract(epoch from result_revoked_at)::bigint::text,'null')) FROM chain.production_activation_health_v1(:'att'::uuid)" 2>/dev/null)
query_exit=$?
set -e
if [ "$query_exit" -ne 0 ]; then
  printf '{"component":"production-discovery-activation","status":"UNKNOWN","action":"ALERT_ONLY","attestation_id":"%s"}\n' "$att" >&2
  exit 3
fi

old_ifs=$IFS; IFS='|'; set -- $row; IFS=$old_ifs
[ "$#" -eq 5 ] && [ "$1" = "$att" ] || { echo 'invalid activation health response' >&2; exit 3; }
status=$2; valid_until=$3; remaining=$4; revoked_at=$5
case "$valid_until:$remaining" in *[!0-9:]*|:*) echo 'invalid activation health values' >&2; exit 3;; esac
case "$revoked_at" in null) :;; ''|*[!0-9]*) echo 'invalid activation revocation time' >&2; exit 3;; esac

case "$status" in
  ACTIVE)
    [ "$remaining" -gt 86400 ] || { echo 'ACTIVE activation returned inside warning window' >&2; exit 3; }
    printf '{"component":"production-discovery-activation","status":"ACTIVE","action":"NONE","attestation_id":"%s","valid_until":%s,"remaining_seconds":%s}\n' "$att" "$valid_until" "$remaining"
    ;;
  EXPIRING)
    [ "$remaining" -gt 0 ] && [ "$remaining" -le 86400 ] || { echo 'invalid EXPIRING window' >&2; exit 3; }
    printf '{"component":"production-discovery-activation","status":"EXPIRING","action":"ALERT","attestation_id":"%s","valid_until":%s,"remaining_seconds":%s}\n' "$att" "$valid_until" "$remaining" >&2
    exit 2
    ;;
  EXPIRED|REVOKED|INVALIDATED)
    [ "$remaining" -eq 0 ] || { [ "$status" != EXPIRED ] || { echo 'expired activation has remaining lifetime' >&2; exit 3; }; }
    root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
    cd "$root"
    # The stop allowlist is intentionally literal. Never widen it to API,
    # Worker, PostgreSQL, Redis, Nginx, Matcher, or Finality services.
    docker compose --profile production-discovery stop --timeout 30 \
      discovery-collector-a discovery-collector-b discovery-aggregator discovery-promoter
    printf '{"component":"production-discovery-activation","status":"%s","action":"DISCOVERY_PIPELINE_STOPPED","attestation_id":"%s","valid_until":%s,"remaining_seconds":%s,"revoked_at":%s}\n' "$status" "$att" "$valid_until" "$remaining" "$revoked_at" >&2
    exit 4
    ;;
  *) echo 'unknown activation lifecycle status' >&2; exit 3 ;;
esac
