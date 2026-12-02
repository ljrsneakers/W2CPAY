#!/bin/sh
set -eu

[ "$#" -eq 1 ] || { echo 'usage: verify-recovery-readiness.sh RELEASE_SUMMARY_SERVICE_FILE' >&2; exit 2; }
service_file=$1
[ -f "$service_file" ] && [ ! -L "$service_file" ] && [ -r "$service_file" ] || { echo 'recovery health service file is unsafe' >&2; exit 2; }
[ "$(stat -c '%u' "$service_file")" = 0 ] || { echo 'recovery health service file must be root-owned' >&2; exit 2; }
mode=$(stat -c '%a' "$service_file"); case "$mode" in 400|600) :;; *) echo 'recovery health service mode must be 0400 or 0600' >&2; exit 2;; esac
grep -Eq '^\[restore-release-exporter\]$' "$service_file" &&
  grep -Eq '^user=w2cpay_restore_exporter_login$' "$service_file" || {
    echo 'recovery health service uses the wrong service or LOGIN' >&2; exit 2;
  }

row=$(PGTZ=UTC PGSERVICEFILE="$service_file" psql 'service=restore-release-exporter' \
  -X -A -t -q -v ON_ERROR_STOP=1 -F '|' \
  -c "SELECT result_status,result_blocked_promotions,result_active_requests,result_approved_unexecuted,result_expired_nonterminal,result_abandoned_unprogressed FROM chain.production_recovery_health_v1()") || {
    echo 'production recovery health query failed' >&2; exit 3;
  }
IFS='|' read -r status blocked active approved expired abandoned extra <<EOF
$row
EOF
[ -z "${extra:-}" ] && [ "$status" = READY ] && [ "$blocked" = 0 ] &&
  [ "$active" = 0 ] && [ "$approved" = 0 ] && [ "$expired" = 0 ] &&
  [ "$abandoned" = 0 ] || {
    echo 'production recovery health is BLOCKED' >&2; exit 3;
  }
printf '%s\n' '{"status":"READY","code":"RECOVERY_CLEAR"}'
