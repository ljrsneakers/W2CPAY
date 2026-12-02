#!/bin/sh
set -eu

service_file="${1:-}"
blocked_code='DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE'

blocked() {
  printf '%s\n' "{\"status\":\"BLOCKED\",\"code\":\"$blocked_code\"}"
  exit 1
}

[ -n "$service_file" ] && [ -f "$service_file" ] && [ ! -L "$service_file" ] || blocked

# This is deliberately a source-contract check against the live database.  A
# V3 safe-promotion transaction cannot be consumed by the legacy exact Matcher
# whose candidate and deferred assertions require discovery contract V2.
result="$(PGTZ=UTC PGSERVICEFILE="$service_file" psql \
  'service=restore-release-exporter' -X -A -t -q -v ON_ERROR_STOP=1 -F '|' \
  -c "SELECT
    pg_get_functiondef('chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)'::regprocedure)
      LIKE '%discovery_contract_version%3%',
    pg_get_functiondef('payments.process_finalized_tron_exact_matches_v1(integer)'::regprocedure)
      LIKE '%discovery_contract_version = 2%',
    pg_get_functiondef('payments.process_finalized_tron_exact_matches_v1(integer)'::regprocedure)
      LIKE '%discovery_contract_version = 3%'" 2>/dev/null)" || blocked

[ "$result" = 't|t|f' ] || {
  printf '%s\n' '{"status":"PASS","code":"PAYMENT_MATCHER_DISCOVERY_CONTRACT_COMPATIBLE"}'
  exit 0
}

blocked
