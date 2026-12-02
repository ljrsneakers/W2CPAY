#!/bin/sh
set -eu
set +x

# Destructive fixture continuation: run only after SQL058 committed on a
# disposable clean-v49 PostgreSQL 16 database.
: "${PGHOST:?}" "${PGPORT:?}" "${PGUSER:?}" "${PGDATABASE:?}" "${W2CPAY_TEST_POSTGRES_PASSWORD:?}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
owner_psql(){ PGPASSWORD="$W2CPAY_TEST_POSTGRES_PASSWORD" psql -X -v ON_ERROR_STOP=1 -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" "$@"; }

[ "$(owner_psql -Atqc "SELECT version||':'||dirty FROM public.schema_migrations")" = "49:false" ] || {
  echo 'exact clean v49 required' >&2; exit 1;
}
request="$(owner_psql -Atqc "SELECT id FROM chain.chain_discovery_recovery_requests_v2 WHERE blocked_promotion_id='58100000-0000-7000-8000-000000000008' AND generation=2 AND status='APPROVED'")"
[ -n "$request" ] || { echo 'committed SQL058 approved generation-two fixture required' >&2; exit 1; }

owner_psql -q <<'SQL'
CREATE TEMP TABLE baseline AS SELECT 1;
DO $$BEGIN
 IF (SELECT count(*) FROM chain.chain_discovery_recovery_requests_v2 WHERE blocked_promotion_id='58100000-0000-7000-8000-000000000008' AND status IN('PENDING_APPROVALS','APPROVED'))<>1 THEN
  RAISE EXCEPTION 'fixture must expose exactly one active recovery';
 END IF;
END$$;
SQL

snapshot="$(owner_psql -Atqc "SELECT concat_ws('|',infra.restore_table_fingerprint_v1('chain.blockchain_transactions'),infra.restore_table_fingerprint_v1('payments.payment_allocations'),infra.restore_table_fingerprint_v1('payments.invoices'),infra.restore_table_fingerprint_v1('webhook.deliveries'),infra.restore_table_fingerprint_v1('fulfillment.holds'))")"

# Approval is not a stale capability: a revocation inserted after both
# approvals must make execution fail closed.  The connection abort rolls the
# injected revocation back, leaving the approved fixture available for the
# real concurrency race below.
if owner_psql -q -v req="$request" >"$tmp/revoked" 2>&1 <<'SQL'
BEGIN;
SET ROLE w2cpay_table_owner;
INSERT INTO chain.chain_production_activation_revocations_v1(
 attestation_id,revoker_user_id,revoker_login_role,reason,evidence_sha256,
 idempotency_key_sha256,request_fingerprint_sha256)
SELECT activation_attestation_id,'58100000-0000-7000-8000-000000000001','sql058_requester',
 'SQL059 post-approval revocation fixture',decode(repeat('81',32),'hex'),
 decode(repeat('82',32),'hex'),decode(repeat('83',32),'hex')
FROM chain.chain_discovery_recovery_requests_v2 WHERE id=:'req'::uuid;
RESET ROLE;
SET SESSION AUTHORIZATION sql058_executor;
SELECT * FROM chain.execute_blocked_promotion_recovery_v2(
 :'req'::uuid,decode(repeat('24',32),'hex'),decode(repeat('84',32),'hex'));
COMMIT;
SQL
then
  echo 'post-approval revocation did not fence execution' >&2; exit 1
fi
grep -q 'stale, conflicted, revoked, or uncontained' "$tmp/revoked" || {
  echo 'revocation refusal did not come from readiness fence' >&2; cat "$tmp/revoked" >&2; exit 1;
}

run_executor(){
  idem="$1"; out="$2"
  PGPASSWORD="$W2CPAY_TEST_POSTGRES_PASSWORD" psql -X -Atq -v ON_ERROR_STOP=1 \
    -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" -v req="$request" -v idem="$idem" >"$out" 2>&1 <<'SQL'
SET SESSION AUTHORIZATION sql058_executor;
SELECT result_status FROM chain.execute_blocked_promotion_recovery_v2(:'req'::uuid,decode(repeat('24',32),'hex'),decode(:'idem','hex'));
SQL
}

run_executor "$(printf '34%.0s' $(seq 1 32))" "$tmp/a" & a=$!
run_executor "$(printf '35%.0s' $(seq 1 32))" "$tmp/b" & b=$!
ok=0
if wait "$a"; then ok=$((ok+1)); fi
if wait "$b"; then ok=$((ok+1)); fi
[ "$ok" -eq 1 ] || { echo "expected one executor success, got $ok" >&2; cat "$tmp/a" "$tmp/b" >&2; exit 1; }

owner_psql -q -v req="$request" -v snap="$snapshot" <<'SQL'
SELECT set_config('w2cpay.test.request', :'req', false),set_config('w2cpay.test.snapshot', :'snap', false);
DO $$DECLARE now_snapshot text;BEGIN
 SELECT concat_ws('|',infra.restore_table_fingerprint_v1('chain.blockchain_transactions'),infra.restore_table_fingerprint_v1('payments.payment_allocations'),infra.restore_table_fingerprint_v1('payments.invoices'),infra.restore_table_fingerprint_v1('webhook.deliveries'),infra.restore_table_fingerprint_v1('fulfillment.holds')) INTO now_snapshot;
 IF now_snapshot<>current_setting('w2cpay.test.snapshot') THEN RAISE EXCEPTION 'recovery changed money facts';END IF;
 IF (SELECT count(*) FROM chain.chain_discovery_recovery_executions_v2 WHERE request_id=current_setting('w2cpay.test.request')::uuid)<>1 OR
    (SELECT count(*) FROM chain.chain_discovery_recovery_requests_v2 WHERE blocked_promotion_id='58100000-0000-7000-8000-000000000008' AND status IN('PENDING_APPROVALS','APPROVED'))<>0 OR
    (SELECT status FROM chain.chain_discovery_promotions_v1 WHERE id='58100000-0000-7000-8000-000000000008')<>'ABANDONED' OR
    (SELECT status FROM chain.chain_discovery_aggregations_v3 WHERE id='58100000-0000-7000-8000-00000000000c')<>'COMMITTED' THEN
  RAISE EXCEPTION 'concurrent execution violated terminal isolation';
 END IF;
END$$;
SQL

after="$(owner_psql -Atqc "SELECT concat_ws('|',infra.restore_table_fingerprint_v1('chain.blockchain_transactions'),infra.restore_table_fingerprint_v1('payments.payment_allocations'),infra.restore_table_fingerprint_v1('payments.invoices'),infra.restore_table_fingerprint_v1('webhook.deliveries'),infra.restore_table_fingerprint_v1('fulfillment.holds'))")"
[ "$after" = "$snapshot" ] || { echo 'concurrent recovery changed money/webhook/fulfillment facts' >&2; exit 1; }
echo 'SQL059 blocked recovery V2 concurrency: PASS'
