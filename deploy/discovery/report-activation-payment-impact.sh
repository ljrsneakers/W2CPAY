#!/bin/sh
set -eu

[ "$#" -eq 2 ] || [ "$#" -eq 4 ] || {
  echo 'usage: report-activation-payment-impact.sh VERIFIER_PGSERVICE_FILE DB_ATTESTATION_EXPORT' >&2
  echo 'legacy: report-activation-payment-impact.sh VERIFIER_PGSERVICE_FILE READONLY_PGSERVICE_FILE DB_ATTESTATION_EXPORT BATCH_LIMIT' >&2
  exit 2
}
verifier_file=$1
if [ "$#" -eq 4 ]; then
  # Compatibility only. The V44 report no longer queries broad read-only tables.
  readonly_file=$2; export_file=$3; legacy_limit=$4
else
  readonly_file=; export_file=$2; legacy_limit=
fi

secure_service_file() {
  file=$1 service=$2 login=$3
  [ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] && [ "$(stat -c '%u' "$file")" = 0 ] || return 1
  mode=$(stat -c '%a' "$file"); case "$mode" in 400|600) :;; *) return 1;; esac
  grep -Eq "^\[$service\]$" "$file" && grep -Eq "^user=$login$" "$file"
}
secure_service_file "$verifier_file" activation-verifier w2cpay_activation_verifier_login || {
  echo 'root-owned activation verifier service file required' >&2; exit 3;
}
if [ -n "$readonly_file" ]; then
  secure_service_file "$readonly_file" activation-impact-readonly w2cpay_readonly_login || {
    echo 'root-owned legacy activation impact read-only service file required' >&2; exit 3;
  }
fi
[ -f "$export_file" ] && [ ! -L "$export_file" ] && [ "$(stat -c '%u' "$export_file")" = 0 ] || {
  echo 'root-owned activation export required' >&2; exit 3;
}
mode=$(stat -c '%a' "$export_file"); case "$mode" in 400|444|600) :;; *) echo 'activation export mode rejected' >&2; exit 3;; esac
if [ -n "$legacy_limit" ]; then
  case "$legacy_limit" in ''|*[!0-9]*) echo 'legacy batch limit must be an integer' >&2; exit 2;; esac
  [ "$legacy_limit" -ge 1 ] && [ "$legacy_limit" -le 10000 ] || { echo 'legacy batch limit must be between 1 and 10000' >&2; exit 2; }
fi
command -v psql >/dev/null 2>&1 || { echo 'psql is required' >&2; exit 3; }

value() { [ "$(grep -c "^$2=" "$1" || true)" -eq 1 ] || return 1; sed -n "s/^$2=//p" "$1"; }
att=$(value "$export_file" attestation_id) || { echo 'attestation ID missing or duplicated' >&2; exit 3; }
printf '%s' "$att" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' || {
  echo 'invalid activation scope UUID' >&2; exit 3;
}

set +e
health=$(PGTZ=UTC PGSERVICEFILE="$verifier_file" psql "service=activation-verifier" -X -A -t -q -v ON_ERROR_STOP=1 \
  -v att="$att" -c "SELECT concat_ws('|',result_status,coalesce(extract(epoch from result_revoked_at)::bigint::text,'null')) FROM chain.production_activation_health_v1(:'att'::uuid)" 2>/dev/null)
health_exit=$?
set -e
[ "$health_exit" -eq 0 ] || { printf '{"component":"activation-payment-impact","status":"UNKNOWN","action":"ALERT_ONLY","attestation_id":"%s"}\n' "$att" >&2; exit 3; }
old_ifs=$IFS; IFS='|'; set -- $health; IFS=$old_ifs
[ "$#" -eq 2 ] || { echo 'invalid activation health response' >&2; exit 3; }
status=$1 revoked_at=$2
case "$status" in
  ACTIVE) printf '{"component":"activation-payment-impact","status":"ACTIVE","action":"NONE","attestation_id":"%s"}\n' "$att"; exit 0;;
  EXPIRING) printf '{"component":"activation-payment-impact","status":"EXPIRING","action":"ALERT_ONLY","attestation_id":"%s"}\n' "$att" >&2; exit 2;;
  EXPIRED|INVALIDATED|REVOKED) :;;
  *) echo 'unknown activation lifecycle status' >&2; exit 3;;
esac
case "$revoked_at" in null) :;; ''|*[!0-9]*) echo 'invalid activation revocation time' >&2; exit 3;; esac

# The database assessment owns exact attribution and keeps historical candidates
# non-actionable. This report reads only the newest immutable assessment receipt.
set +e
impact=$(PGTZ=UTC PGSERVICEFILE="$verifier_file" psql "service=activation-verifier" -X -A -t -q -v ON_ERROR_STOP=1 \
  -v att="$att" -c "SELECT concat_ws('|',assessment_id,status,scope_from_block,scope_through_block,transaction_count,ambiguous_candidate_count,invoice_count,hold_required_count,delivered_unacknowledged_risk_count,acknowledged_external_action_required_count,extract(epoch from created_at)::bigint,coalesce(extract(epoch from approved_at)::bigint::text,'null')) FROM chain.production_activation_impact_status_v1(:'att'::uuid) ORDER BY created_at DESC,assessment_id DESC LIMIT 1" 2>/dev/null)
impact_exit=$?
set -e
[ "$impact_exit" -eq 0 ] || { printf '{"component":"activation-payment-impact","status":"%s","action":"ALERT_ONLY","attestation_id":"%s","impact_scan":"FAILED"}\n' "$status" "$att" >&2; exit 3; }
[ -n "$impact" ] || { printf '{"component":"activation-payment-impact","status":"%s","action":"ASSESSMENT_REQUIRED","attestation_id":"%s","exact_attribution":"NOT_ASSESSED","ambiguous_history":"EVIDENCE_ONLY"}\n' "$status" "$att" >&2; exit 4; }
old_ifs=$IFS; IFS='|'; set -- $impact; IFS=$old_ifs
[ "$#" -eq 12 ] || { echo 'invalid impact query response' >&2; exit 3; }
assessment=$1; assessment_status=$2; shift 2
printf '%s' "$assessment" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' || { echo 'invalid impact assessment ID' >&2; exit 3; }
case "$assessment_status" in PENDING_APPROVAL|CONTAINED|REJECTED) :;; *) echo 'invalid impact assessment status' >&2; exit 3;; esac
for n in "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9"; do case "$n" in ''|*[!0-9]*) echo 'invalid impact count or scope' >&2; exit 3;; esac; done
[ "$2" -ge "$1" ] || { echo 'invalid impact block scope' >&2; exit 3; }
case "${10}" in null) :;; ''|*[!0-9]*) echo 'invalid impact approval time' >&2; exit 3;; esac
case "$assessment_status" in PENDING_APPROVAL) action=HUMAN_APPROVAL_REQUIRED;; CONTAINED) action=ALERT_AND_EXTERNAL_REVIEW;; REJECTED) action=ALERT_ONLY;; esac
printf '{"component":"activation-payment-impact","status":"%s","action":"%s","attestation_id":"%s","assessment_id":"%s","assessment_status":"%s","scope_from_block":%s,"scope_through_block":%s,"exact_transactions":%s,"ambiguous_evidence_only":%s,"impacted_invoices":%s,"hold_required":%s,"delivered_unacknowledged_risk":%s,"acknowledged_external_action_required":%s}\n' \
  "$status" "$action" "$att" "$assessment" "$assessment_status" "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" >&2
exit 4
