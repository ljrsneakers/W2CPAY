\set ON_ERROR_STOP on

-- Destructive V29 Reconciler regression. Run only after SQL031 on a
-- disposable PostgreSQL 16 database migrated to exact clean V29.

CREATE FUNCTION pg_temp.assert_true(p_condition boolean, p_message text)
RETURNS void LANGUAGE plpgsql AS $f$
BEGIN
    IF p_condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION '%', p_message;
    END IF;
END
$f$;

DO $preflight$
BEGIN
    IF current_setting('server_version_num')::integer < 160000
       OR current_setting('max_prepared_transactions')::integer <> 0
       OR NOT EXISTS (
            SELECT 1 FROM public.schema_migrations
            WHERE version = 29 AND NOT dirty
       )
    THEN
        RAISE EXCEPTION 'SQL034 requires PG16, 2PC disabled, exact clean V29';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_reconciler_test_login'
    ) THEN
        RAISE EXCEPTION 'SQL034 requires a clean test login';
    END IF;
    CREATE ROLE w2cpay_reconciler_test_login
        LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
        NOREPLICATION NOBYPASSRLS;
END
$preflight$;

GRANT w2cpay_reconciler TO w2cpay_reconciler_test_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;

SET SESSION AUTHORIZATION w2cpay_watcher;
\set ON_ERROR_STOP off
SELECT * FROM payments.process_paid_reconciliation_v1(1);
\set watcher_state :SQLSTATE
\set ON_ERROR_STOP on
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
\set ON_ERROR_STOP off
SELECT * FROM payments.process_paid_reconciliation_v1(0);
\set zero_state :SQLSTATE
SELECT * FROM payments.process_paid_reconciliation_v1(101);
\set high_state :SQLSTATE
SELECT count(*) FROM payments.payment_reconciliation_findings;
\set table_state :SQLSTATE
\set ON_ERROR_STOP on
RESET SESSION AUTHORIZATION;

BEGIN ISOLATION LEVEL REPEATABLE READ;
SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
\set ON_ERROR_STOP off
SELECT * FROM payments.process_paid_reconciliation_v1(1);
\set rr_state :SQLSTATE
\set ON_ERROR_STOP on
ROLLBACK;
RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'watcher_state' = '42501'
    AND :'zero_state' = '22023'
    AND :'high_state' = '22023'
    AND :'table_state' = '42501'
    AND :'rr_state' = '25001',
    'Reconciler capability, argument, or isolation boundary failed'
);

BEGIN;
SET LOCAL DateStyle = 'SQL, DMY';

-- SQL031 inserts decisions with replication_role=replica. Persist exact
-- snapshots for 801 and 803 before simulating historical policy rotation.
INSERT INTO chain.chain_finality_decision_policy_snapshots (
    finality_decision_id, blockchain_transaction_id, chain_asset_id,
    policy_version, required_independent_groups,
    not_found_solidified_margin_blocks, snapshot_basis,
    decision_decided_at, snapshot_sha256, captured_at
)
SELECT d.id, d.blockchain_transaction_id, t.chain_asset_id,
       d.policy_version, d.required_independent_groups,
       0, 'EXACT_POLICY_ROW', d.decided_at,
       chain.compute_finality_policy_snapshot_sha256_v1(
           d.id, d.blockchain_transaction_id, t.chain_asset_id,
           d.policy_version, d.required_independent_groups,
           0, 'EXACT_POLICY_ROW', d.decided_at
       ), clock_timestamp()
FROM chain.chain_finality_decisions AS d
JOIN chain.blockchain_transactions AS t
  ON t.id = d.blockchain_transaction_id
WHERE d.id IN (
    '28000000-0000-7000-8000-000000000801',
    '28000000-0000-7000-8000-000000000803'
);

SET LOCAL session_replication_role = replica;
UPDATE chain.chain_finality_policies
SET policy_version = 2
WHERE chain_asset_id = '28000000-0000-7000-8000-000000000004';
SET LOCAL session_replication_role = origin;

-- Decision 802 can no longer be reconstructed exactly; the V25 maximum of
-- 1000 blocks is a conservative historical upper bound.
INSERT INTO chain.chain_finality_decision_policy_snapshots (
    finality_decision_id, blockchain_transaction_id, chain_asset_id,
    policy_version, required_independent_groups,
    not_found_solidified_margin_blocks, snapshot_basis,
    decision_decided_at, snapshot_sha256, captured_at
)
SELECT d.id, d.blockchain_transaction_id, t.chain_asset_id,
       d.policy_version, d.required_independent_groups,
       1000, 'CONSERVATIVE_V25_MAX', d.decided_at,
       chain.compute_finality_policy_snapshot_sha256_v1(
           d.id, d.blockchain_transaction_id, t.chain_asset_id,
           d.policy_version, d.required_independent_groups,
           1000, 'CONSERVATIVE_V25_MAX', d.decided_at
       ), clock_timestamp()
FROM chain.chain_finality_decisions AS d
JOIN chain.blockchain_transactions AS t
  ON t.id = d.blockchain_transaction_id
WHERE d.id = '28000000-0000-7000-8000-000000000802';

-- Post-decision PRESENT mismatch for invoice 601.
INSERT INTO chain.chain_finality_attestations(
 id,blockchain_transaction_id,provider_group_id,provider_group_config_version,
 provider_id,provider_config_version,endpoint_id,endpoint_config_version,
 attestor_principal_name,probe_lease_owner,probe_lease_generation,
 operator_key_snapshot,trust_domain_snapshot,network_identity,
 observation_result,provider_head_number,provider_head_hash,
 solidified_head_number,solidified_head_hash,transaction_block_number,
 transaction_block_hash,block_timestamp,txid,event_index,receipt_success,
 transfer_topic,token_contract,token_contract_canonical,
 from_address_canonical,to_address_canonical,amount_atomic,
 external_attestation_id_sha256,event_fingerprint_sha256,
 content_fingerprint_sha256,receipt_digest_sha256,raw_response_sha256,
 observed_at,received_at,valid_until,created_at
)
SELECT
 '29000000-0000-7000-8000-000000000811',a.blockchain_transaction_id,
 a.provider_group_id,a.provider_group_config_version,a.provider_id,
 a.provider_config_version,a.endpoint_id,a.endpoint_config_version,
 a.attestor_principal_name,a.probe_lease_owner,a.probe_lease_generation,
 a.operator_key_snapshot,a.trust_domain_snapshot,a.network_identity,
 'PRESENT',a.provider_head_number,a.provider_head_hash,
 a.solidified_head_number,a.solidified_head_hash,a.transaction_block_number,
 a.transaction_block_hash,a.block_timestamp,a.txid,a.event_index,true,
 a.transfer_topic,a.token_contract,a.token_contract_canonical,
 a.from_address_canonical,a.to_address_canonical,a.amount_atomic,
 decode(repeat('91',32),'hex'),decode(repeat('92',32),'hex'),
 decode(repeat('93',32),'hex'),a.receipt_digest_sha256,
 decode(repeat('94',32),'hex'),clock_timestamp()-interval '1 second',
 clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()
FROM chain.chain_finality_attestations AS a
WHERE a.id='28000000-0000-7000-8000-000000000811';

-- Invoice 602 reaches the conservative +1000 boundary; 603 uses exact +0.
WITH spec(
 id,base_id,transaction_id,solidified,head,
 external_byte,content_byte,raw_byte
) AS (VALUES
 ('29000000-0000-7000-8000-000000000813'::uuid,
  '28000000-0000-7000-8000-000000000813'::uuid,
  '28000000-0000-7000-8000-000000000702'::uuid,
  2002::bigint,2102::bigint,'95','96','97'),
 ('29000000-0000-7000-8000-000000000815'::uuid,
  '28000000-0000-7000-8000-000000000815'::uuid,
  '28000000-0000-7000-8000-000000000703'::uuid,
  1003::bigint,1103::bigint,'98','99','9a')
)
INSERT INTO chain.chain_finality_attestations(
 id,blockchain_transaction_id,provider_group_id,provider_group_config_version,
 provider_id,provider_config_version,endpoint_id,endpoint_config_version,
 attestor_principal_name,probe_lease_owner,probe_lease_generation,
 operator_key_snapshot,trust_domain_snapshot,network_identity,
 observation_result,provider_head_number,provider_head_hash,
 solidified_head_number,solidified_head_hash,transaction_block_number,
 transaction_block_hash,block_timestamp,txid,event_index,receipt_success,
 transfer_topic,token_contract,token_contract_canonical,
 from_address_canonical,to_address_canonical,amount_atomic,
 external_attestation_id_sha256,event_fingerprint_sha256,
 content_fingerprint_sha256,receipt_digest_sha256,raw_response_sha256,
 observed_at,received_at,valid_until,created_at
)
SELECT
 s.id,s.transaction_id,a.provider_group_id,a.provider_group_config_version,
 a.provider_id,a.provider_config_version,a.endpoint_id,
 a.endpoint_config_version,a.attestor_principal_name,a.probe_lease_owner,
 a.probe_lease_generation,a.operator_key_snapshot,a.trust_domain_snapshot,
 a.network_identity,'NOT_FOUND',s.head,
 (encode(int8send(s.head),'hex')||repeat('a',48))::char(64),s.solidified,
 (encode(int8send(s.solidified),'hex')||repeat('b',48))::char(64),
 NULL,NULL,NULL,t.txid,t.event_index,NULL,NULL,NULL,NULL,NULL,NULL,NULL,
 decode(repeat(s.external_byte,32),'hex'),NULL,
 decode(repeat(s.content_byte,32),'hex'),NULL,
 decode(repeat(s.raw_byte,32),'hex'),clock_timestamp()-interval '1 second',
 clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()
FROM spec AS s
JOIN chain.chain_finality_attestations AS a ON a.id=s.base_id
JOIN chain.blockchain_transactions AS t ON t.id=s.transaction_id;

SET LOCAL DateStyle='ISO, YMD';

-- Five original payment.paid delivery states. Each savepoint proves atomic
-- disposition and then rolls all money facts back before the next state.
SAVEPOINT pending_state;
UPDATE payments.paid_reconciliation_scan_state
SET last_paid_at=NULL,last_invoice_id=NULL,
    scan_through_paid_at=NULL,scan_through_invoice_id=NULL
WHERE singleton_id=1;
SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(100) \gset pending_
RESET SESSION AUTHORIZATION;
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(
 :'pending_examined'::bigint=3 AND :'pending_escalated'::bigint=3
 AND EXISTS(
  SELECT 1 FROM payments.payment_reconciliation_findings AS f
  JOIN infra.outbox_events AS o ON o.id=f.prior_paid_outbox_id
  WHERE f.invoice_id='28000000-0000-7000-8000-000000000601'
    AND f.prior_paid_outbox_state='PENDING'
    AND NOT f.paid_outbox_may_have_escaped
    AND f.paid_outbox_superseded_at IS NOT NULL
    AND o.state='DEAD'
    AND o.last_error_code='V29_SUPERSEDED_MANUAL_REVIEW'
 ),'virgin PENDING paid outbox was not safely superseded');
ROLLBACK TO SAVEPOINT pending_state;

SAVEPOINT failed_state;
UPDATE infra.outbox_events SET state='FAILED',attempt_count=1,
 last_error_code='TEST_TRANSIENT',locked_by=NULL,locked_until=NULL,
 published_at=NULL
WHERE aggregate_id='28000000-0000-7000-8000-000000000601'
  AND event_type='payment.paid';
UPDATE payments.paid_reconciliation_scan_state
SET last_paid_at=NULL,last_invoice_id=NULL,
    scan_through_paid_at=NULL,scan_through_invoice_id=NULL
WHERE singleton_id=1;
SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(100) \gset failed_
RESET SESSION AUTHORIZATION;
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(EXISTS(
 SELECT 1 FROM payments.payment_reconciliation_findings AS f
 JOIN infra.outbox_events AS o ON o.id=f.prior_paid_outbox_id
 WHERE f.invoice_id='28000000-0000-7000-8000-000000000601'
   AND f.prior_paid_outbox_state='FAILED'
   AND f.paid_outbox_may_have_escaped AND o.state='DEAD'
   AND o.last_error_code='V29_SUPERSEDED_MANUAL_REVIEW'
),'FAILED paid outbox did not preserve delivery uncertainty');
ROLLBACK TO SAVEPOINT failed_state;

SAVEPOINT dead_state;
UPDATE infra.outbox_events SET state='DEAD',attempt_count=2,
 available_at=clock_timestamp()-interval '1 minute',
 last_error_code='TEST_PERMANENT',locked_by=NULL,locked_until=NULL,
 published_at=NULL
WHERE aggregate_id='28000000-0000-7000-8000-000000000601'
  AND event_type='payment.paid';
UPDATE payments.paid_reconciliation_scan_state
SET last_paid_at=NULL,last_invoice_id=NULL,
    scan_through_paid_at=NULL,scan_through_invoice_id=NULL
WHERE singleton_id=1;
SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(100) \gset dead_
RESET SESSION AUTHORIZATION;
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(EXISTS(
 SELECT 1 FROM payments.payment_reconciliation_findings AS f
 JOIN infra.outbox_events AS o ON o.id=f.prior_paid_outbox_id
 WHERE f.invoice_id='28000000-0000-7000-8000-000000000601'
   AND f.prior_paid_outbox_state='DEAD'
   AND f.prior_paid_outbox_attempt_count=2
   AND f.paid_outbox_may_have_escaped AND o.state='DEAD'
   AND o.attempt_count=2
   AND o.available_at IS NOT DISTINCT FROM f.paid_outbox_superseded_at
   AND o.last_error_code='V29_SUPERSEDED_MANUAL_REVIEW'
),'DEAD paid outbox was not rebound to the immutable hold');
ROLLBACK TO SAVEPOINT dead_state;

SAVEPOINT processing_state;
UPDATE infra.outbox_events SET state='PROCESSING',attempt_count=1,
 locked_by='29000000-0000-7000-8000-000000000001',
 locked_until=clock_timestamp()+interval '1 minute',last_error_code=NULL,
 published_at=NULL
WHERE aggregate_id='28000000-0000-7000-8000-000000000601'
  AND event_type='payment.paid';
UPDATE payments.paid_reconciliation_scan_state
SET last_paid_at=NULL,last_invoice_id=NULL,
    scan_through_paid_at=NULL,scan_through_invoice_id=NULL
WHERE singleton_id=1;
SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(100) \gset processing_
RESET SESSION AUTHORIZATION;
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(EXISTS(
 SELECT 1 FROM payments.payment_reconciliation_findings AS f
 JOIN infra.outbox_events AS o ON o.id=f.prior_paid_outbox_id
 WHERE f.invoice_id='28000000-0000-7000-8000-000000000601'
   AND f.prior_paid_outbox_state='PROCESSING'
   AND f.prior_paid_outbox_locked_by IS NOT NULL
   AND f.paid_outbox_may_have_escaped AND o.state='DEAD'
   AND o.locked_by IS NULL AND o.locked_until IS NULL
),'PROCESSING paid outbox did not fail closed');
ROLLBACK TO SAVEPOINT processing_state;

SAVEPOINT published_state;
UPDATE infra.outbox_events SET state='PUBLISHED',attempt_count=1,
 locked_by=NULL,locked_until=NULL,last_error_code=NULL,
 published_at=clock_timestamp()
WHERE aggregate_id='28000000-0000-7000-8000-000000000601'
  AND event_type='payment.paid';
UPDATE payments.paid_reconciliation_scan_state
SET last_paid_at=NULL,last_invoice_id=NULL,
    scan_through_paid_at=NULL,scan_through_invoice_id=NULL
WHERE singleton_id=1;
SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(100) \gset published_
RESET SESSION AUTHORIZATION;
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(EXISTS(
 SELECT 1 FROM payments.payment_reconciliation_findings AS f
 JOIN infra.outbox_events AS o ON o.id=f.prior_paid_outbox_id
 WHERE f.invoice_id='28000000-0000-7000-8000-000000000601'
   AND f.prior_paid_outbox_state='PUBLISHED'
   AND f.prior_paid_outbox_published_at IS NOT NULL
   AND f.paid_outbox_superseded_at IS NULL
   AND f.paid_outbox_may_have_escaped AND o.state='PUBLISHED'
),'PUBLISHED paid outbox was rewritten or lost uncertainty');
ROLLBACK TO SAVEPOINT published_state;

-- Freeze a generation at invoice 603, then keep adding later PAID rows. The
-- moving tail must not extend the in-flight generation or starve older facts.
SAVEPOINT moving_tail_state;
UPDATE payments.paid_reconciliation_scan_state
SET last_paid_at=NULL,last_invoice_id=NULL,
    scan_through_paid_at=NULL,scan_through_invoice_id=NULL
WHERE singleton_id=1;
SELECT scan_generation AS start_generation
FROM payments.paid_reconciliation_scan_state
WHERE singleton_id=1 \gset moving_

SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(1) \gset moving1_
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
 (SELECT scan_through_invoice_id
  FROM payments.paid_reconciliation_scan_state
  WHERE singleton_id=1)=
  '28000000-0000-7000-8000-000000000603'::uuid,
 'moving-tail generation did not freeze at invoice 603');

SET LOCAL session_replication_role=replica;
WITH source_json AS (
 SELECT to_jsonb(i) || jsonb_build_object(
  'id','28000000-0000-7000-8000-000000000604',
  'invoice_no','inv_v29_moving_tail_604',
  'attempt_no',2,
  'supersedes_invoice_id',i.id::text,
  'reissue_reason','V29 moving-tail regression fixture',
  'exchange_rate_quote_id','28000000-0000-7000-8000-000000000404',
  'status','PAID','funding_outcome','EXACT','review_required',false,
  'invoice_version',4,
  'checkout_token_hash',to_jsonb(decode(repeat('04',32),'hex')),
  'checkout_token_ciphertext',to_jsonb(decode(repeat('14',16),'hex')),
  'checkout_token_nonce',to_jsonb(decode(repeat('24',12),'hex')),
  'paid_at',to_jsonb((
      SELECT scan_through_paid_at+interval '1 second'
      FROM payments.paid_reconciliation_scan_state
      WHERE singleton_id=1
  )),
  'updated_at',to_jsonb(clock_timestamp())
 ) payload
 FROM payments.invoices AS i
 WHERE i.id='28000000-0000-7000-8000-000000000603'
)
INSERT INTO payments.invoices
SELECT (jsonb_populate_record(NULL::payments.invoices,payload)).*
FROM source_json;
SET LOCAL session_replication_role=origin;

SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(1) \gset moving2_
RESET SESSION AUTHORIZATION;
SELECT pg_temp.assert_true(
 (SELECT scan_through_invoice_id
  FROM payments.paid_reconciliation_scan_state
  WHERE singleton_id=1)=
  '28000000-0000-7000-8000-000000000603'::uuid,
 'first appended tail row extended the frozen generation');

SET LOCAL session_replication_role=replica;
WITH source_json AS (
 SELECT to_jsonb(i) || jsonb_build_object(
  'id','28000000-0000-7000-8000-000000000605',
  'invoice_no','inv_v29_moving_tail_605',
  'attempt_no',3,
  'supersedes_invoice_id',
      '28000000-0000-7000-8000-000000000604',
  'reissue_reason','V29 moving-tail regression fixture',
  'exchange_rate_quote_id','28000000-0000-7000-8000-000000000405',
  'status','PAID','funding_outcome','EXACT','review_required',false,
  'invoice_version',4,
  'checkout_token_hash',to_jsonb(decode(repeat('05',32),'hex')),
  'checkout_token_ciphertext',to_jsonb(decode(repeat('15',16),'hex')),
  'checkout_token_nonce',to_jsonb(decode(repeat('25',12),'hex')),
  'paid_at',to_jsonb((
      SELECT scan_through_paid_at+interval '2 seconds'
      FROM payments.paid_reconciliation_scan_state
      WHERE singleton_id=1
  )),
  'updated_at',to_jsonb(clock_timestamp())
 ) payload
 FROM payments.invoices AS i
 WHERE i.id='28000000-0000-7000-8000-000000000603'
)
INSERT INTO payments.invoices
SELECT (jsonb_populate_record(NULL::payments.invoices,payload)).*
FROM source_json;
SET LOCAL session_replication_role=origin;

SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(1) \gset moving3_
RESET SESSION AUTHORIZATION;
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(
 :'moving1_examined'::bigint=1
 AND :'moving2_examined'::bigint=1
 AND :'moving3_examined'::bigint=1
 AND (SELECT last_paid_at IS NULL AND last_invoice_id IS NULL
             AND scan_through_paid_at IS NULL
             AND scan_through_invoice_id IS NULL
             AND scan_generation=:'moving_start_generation'::bigint+1
      FROM payments.paid_reconciliation_scan_state
      WHERE singleton_id=1)
 AND (SELECT count(*) FROM payments.invoices
      WHERE id IN(
       '28000000-0000-7000-8000-000000000604',
       '28000000-0000-7000-8000-000000000605'))=2,
 'moving PAID tail prevented a finite frozen-generation wrap');
ROLLBACK TO SAVEPOINT moving_tail_state;

-- Persist three escalations with limit=1. The cursor must reach the newest
-- eligible invoice in one bounded sweep instead of restarting at the oldest.
UPDATE infra.outbox_events SET state='PUBLISHED',attempt_count=1,
 locked_by=NULL,locked_until=NULL,last_error_code=NULL,
 published_at=clock_timestamp()
WHERE aggregate_id='28000000-0000-7000-8000-000000000603'
  AND event_type='payment.paid';
UPDATE payments.paid_reconciliation_scan_state
SET last_paid_at=NULL,last_invoice_id=NULL,
    scan_through_paid_at=NULL,scan_through_invoice_id=NULL
WHERE singleton_id=1;
SET LOCAL DateStyle='SQL, DMY';
SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(1) \gset cycle1_
SELECT * FROM payments.process_paid_reconciliation_v1(1) \gset cycle2_
SELECT * FROM payments.process_paid_reconciliation_v1(1) \gset cycle3_
RESET SESSION AUTHORIZATION;
SET LOCAL DateStyle='ISO, YMD';
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;

SELECT pg_temp.assert_true(
 :'cycle1_examined'::bigint=1 AND :'cycle1_escalated'::bigint=1
 AND :'cycle2_examined'::bigint=1 AND :'cycle2_escalated'::bigint=1
 AND :'cycle3_examined'::bigint=1 AND :'cycle3_escalated'::bigint=1,
 'bounded round-robin cursor starved a newer contradiction');

SELECT pg_temp.assert_true(
 (SELECT count(*) FROM payments.invoices
  WHERE id IN(
   '28000000-0000-7000-8000-000000000601',
   '28000000-0000-7000-8000-000000000602',
   '28000000-0000-7000-8000-000000000603')
  AND status='MANUAL_REVIEW' AND review_required
  AND invoice_version=5 AND funding_outcome='EXACT')=3
 AND (SELECT count(*) FROM payments.payment_reconciliation_findings)=3,
 'three paid invoices were not escalated exactly once');

SELECT pg_temp.assert_true(
 (SELECT evidence#>>'{source,finality_policy_basis}'
  FROM payments.payment_reconciliation_findings
  WHERE invoice_id='28000000-0000-7000-8000-000000000602')
   ='CONSERVATIVE_V25_MAX'
 AND (SELECT (evidence#>>
       '{source,effective_not_found_solidified_margin_blocks}')::integer
      FROM payments.payment_reconciliation_findings
      WHERE invoice_id='28000000-0000-7000-8000-000000000602')=1000
 AND (SELECT evidence#>>'{source,finality_policy_basis}'
      FROM payments.payment_reconciliation_findings
      WHERE invoice_id='28000000-0000-7000-8000-000000000603')
   ='EXACT_POLICY_ROW',
 'snapshot basis or effective margin was not persisted');

SELECT pg_temp.assert_true(NOT EXISTS(
 SELECT 1 FROM payments.payment_reconciliation_findings AS f
 WHERE f.evidence IS DISTINCT FROM
       payments.recompute_paid_reconciliation_evidence_v1(f.id)
    OR f.evidence_sha256 IS DISTINCT FROM
       digest(convert_to(f.evidence::text,'UTF8'),'sha256')
),'DateStyle changed immutable evidence recomputation');

SELECT pg_temp.assert_true(NOT EXISTS(
 SELECT 1 FROM chain.chain_finality_decision_policy_snapshots AS s
 WHERE s.snapshot_sha256 IS DISTINCT FROM
       chain.compute_finality_policy_snapshot_sha256_v1(
        s.finality_decision_id,s.blockchain_transaction_id,s.chain_asset_id,
        s.policy_version,s.required_independent_groups,
        s.not_found_solidified_margin_blocks,s.snapshot_basis,
        s.decision_decided_at)
),'DateStyle changed policy snapshot hash');

-- Clone the committed discovery scope as an immutable conflict incident.
-- The range alone must not create a finding until an exact witness exists.
SET LOCAL session_replication_role=replica;
INSERT INTO chain.chain_dual_discovery_batches(
 batch_id,cursor_id,chain_asset_id,lease_generation,discovery_cohort_id,
 discovery_cohort_config_version,independence_evidence_sha256,
 independence_checked_at,independence_valid_until,network_identity,
 scan_from_block,scan_through_block,manifest_block_count,
 source_a_provider_group_id,source_a_provider_group_config_version,
 source_a_operator_key_snapshot,source_a_trust_domain_snapshot,
 source_a_provider_id,source_a_provider_config_version,source_a_endpoint_id,
 source_a_endpoint_config_version,source_a_endpoint_authority_snapshot,
 source_a_latest_block,source_a_latest_block_hash,source_a_solidified_block,
 source_a_solidified_block_hash,source_a_event_count,
 source_a_observation_fingerprint_sha256,source_b_provider_group_id,
 source_b_provider_group_config_version,source_b_operator_key_snapshot,
 source_b_trust_domain_snapshot,source_b_provider_id,
 source_b_provider_config_version,source_b_endpoint_id,
 source_b_endpoint_config_version,source_b_endpoint_authority_snapshot,
 source_b_latest_block,source_b_latest_block_hash,source_b_solidified_block,
 source_b_solidified_block_hash,source_b_event_count,
 source_b_observation_fingerprint_sha256,union_event_count,
 shared_event_count,source_a_only_event_count,source_b_only_event_count,
 diverged_block_count,inserted_transaction_count,replayed_transaction_count,
 initialized_probe_count,outcome_status,comparison_status,
 committed_next_block_number,replay_scope_fingerprint_sha256,
 comparison_fingerprint_sha256,batch_fingerprint_sha256,recorded_at
)
SELECT
 '29000000-0000-7000-8000-000000000203',b.cursor_id,b.chain_asset_id,
 b.lease_generation,b.discovery_cohort_id,b.discovery_cohort_config_version,
 b.independence_evidence_sha256,b.independence_checked_at,
 b.independence_valid_until,b.network_identity,b.scan_from_block,
 b.scan_through_block,b.manifest_block_count,b.source_a_provider_group_id,
 b.source_a_provider_group_config_version,b.source_a_operator_key_snapshot,
 b.source_a_trust_domain_snapshot,b.source_a_provider_id,
 b.source_a_provider_config_version,b.source_a_endpoint_id,
 b.source_a_endpoint_config_version,b.source_a_endpoint_authority_snapshot,
 b.source_a_latest_block,b.source_a_latest_block_hash,
 b.source_a_solidified_block,b.source_a_solidified_block_hash,
 b.source_a_event_count,decode(repeat('a4',32),'hex'),
 b.source_b_provider_group_id,b.source_b_provider_group_config_version,
 b.source_b_operator_key_snapshot,b.source_b_trust_domain_snapshot,
 b.source_b_provider_id,b.source_b_provider_config_version,
 b.source_b_endpoint_id,b.source_b_endpoint_config_version,
 b.source_b_endpoint_authority_snapshot,b.source_b_latest_block,
 b.source_b_latest_block_hash,b.source_b_solidified_block,
 b.source_b_solidified_block_hash,b.source_b_event_count,
 decode(repeat('b4',32),'hex'),b.union_event_count,b.shared_event_count,
 b.source_a_only_event_count,b.source_b_only_event_count,
 b.diverged_block_count,0,0,0,'RECORDED_CONFLICT','EVENT_CONFLICT',NULL,
 decode(repeat('c4',32),'hex'),decode(repeat('d4',32),'hex'),
 decode(repeat('e4',32),'hex'),clock_timestamp()
FROM chain.chain_dual_discovery_batches AS b
WHERE b.batch_id='28000000-0000-7000-8000-000000000203';
SET LOCAL session_replication_role=origin;

UPDATE payments.paid_reconciliation_scan_state
SET last_paid_at=NULL,last_invoice_id=NULL,
    scan_through_paid_at=NULL,scan_through_invoice_id=NULL
WHERE singleton_id=1;
SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(100) \gset range_only_
RESET SESSION AUTHORIZATION;
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(
 :'range_only_appended'::bigint=0
 AND (SELECT count(*) FROM payments.payment_reconciliation_findings)=3,
 'range-only conflict created a post-payment finding');

SET LOCAL session_replication_role=replica;
INSERT INTO chain.chain_dual_discovery_conflict_witnesses(
 id,batch_id,conflict_type,source_slot,block_number,txid,event_index,
 source_a_value,source_b_value,witness_fingerprint_sha256,created_at
) VALUES(
 '29000000-0000-7000-8000-000000000901',
 '29000000-0000-7000-8000-000000000203','EVENT_FACT_MISMATCH',
 NULL,NULL,repeat('1',64),0,
 jsonb_build_object('txid',repeat('1',64),'event_index',0,
                    'amount_atomic','100000001'),
 jsonb_build_object('txid',repeat('1',64),'event_index',0,
                    'amount_atomic','100000099'),
 decode(repeat('f4',32),'hex'),clock_timestamp());
SET LOCAL session_replication_role=origin;

UPDATE payments.paid_reconciliation_scan_state
SET last_paid_at=NULL,last_invoice_id=NULL,
    scan_through_paid_at=NULL,scan_through_invoice_id=NULL
WHERE singleton_id=1;
SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(100) \gset witness_
RESET SESSION AUTHORIZATION;
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(
 :'witness_appended'::bigint=1 AND EXISTS(
  SELECT 1 FROM payments.payment_reconciliation_findings
  WHERE invoice_id='28000000-0000-7000-8000-000000000601'
    AND finding_type='CANONICAL_REORG_CONFLICT'
    AND trigger_conflict_witness_id=
        '29000000-0000-7000-8000-000000000901'
 ),'exact conflict witness was not appended');

-- A second SHARED exact transfer after expires_at but before matching_until
-- remains the original invoice's late-payment evidence.
SET LOCAL session_replication_role=replica;
INSERT INTO chain.blockchain_transactions(
 id,network,chain_asset_id,txid,event_index,block_number,block_hash,
 token_contract,from_address,to_address,from_address_canonical,
 to_address_canonical,amount,amount_atomic,transaction_status,
 confirmation_status,finality_status,match_status,block_timestamp,
 raw_payload,first_seen_at,confirmed_at,created_at,finality_decision_id,
 discovery_contract_version,discovery_provider_group_id,
 discovery_provider_group_config_version,discovery_provider_id,
 discovery_provider_config_version,discovery_endpoint_id,
 discovery_endpoint_config_version,discovery_event_fingerprint_sha256,
 raw_response_digest_sha256,last_seen_at
)
SELECT
 '29000000-0000-7000-8000-000000000701','TRON',i.chain_asset_id,
 repeat('9',64),0,1003,'00000000000003eb'||repeat('9',48),
 i.token_contract,'TFromLateExact',i.payment_address,
 decode('41'||repeat('bb',20),'hex'),i.payment_address_canonical,
 i.expected_payment_amount,i.expected_amount_atomic,'SUCCESS','CONFIRMING',
 'PENDING','UNMATCHED',i.expires_at+interval '1 second','{}'::jsonb,
 i.expires_at+interval '2 seconds',NULL,i.expires_at+interval '2 seconds',
 NULL,2,'28000000-0000-7000-8000-000000000101',1,
 '28000000-0000-7000-8000-000000000111',1,
 '28000000-0000-7000-8000-000000000121',1,
 decode(repeat('a7',32),'hex'),decode(repeat('b7',32),'hex'),
 i.expires_at+interval '3 seconds'
FROM payments.invoices AS i
WHERE i.id='28000000-0000-7000-8000-000000000601';

INSERT INTO chain.chain_dual_discovery_event_decisions(
 batch_id,blockchain_transaction_id,txid,event_index,observation_status,
 source_a_observation_fingerprint_sha256,
 source_b_observation_fingerprint_sha256,fact_fingerprint_sha256,created_at
) VALUES(
 '28000000-0000-7000-8000-000000000203',
 '29000000-0000-7000-8000-000000000701',repeat('9',64),0,'SHARED',
 decode(repeat('c7',32),'hex'),decode(repeat('d7',32),'hex'),
 decode(repeat('a7',32),'hex'),clock_timestamp());
SET LOCAL session_replication_role=origin;

UPDATE payments.paid_reconciliation_scan_state
SET last_paid_at=NULL,last_invoice_id=NULL,
    scan_through_paid_at=NULL,scan_through_invoice_id=NULL
WHERE singleton_id=1;
SET SESSION AUTHORIZATION w2cpay_reconciler_test_login;
SELECT * FROM payments.process_paid_reconciliation_v1(100) \gset extra_
RESET SESSION AUTHORIZATION;
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.assert_true(
 :'extra_appended'::bigint=1 AND EXISTS(
  SELECT 1 FROM payments.payment_reconciliation_findings AS f
  JOIN chain.blockchain_transactions AS t ON t.id=f.trigger_transaction_id
  JOIN payments.invoices AS i ON i.id=f.invoice_id
  WHERE f.invoice_id='28000000-0000-7000-8000-000000000601'
    AND f.finding_type='ADDITIONAL_EXACT_TRANSFER'
    AND t.block_timestamp>i.expires_at
    AND t.block_timestamp<=i.matching_until
 ),'matching_until late exact transfer was missed');

SELECT pg_temp.assert_true(
 (SELECT count(*) FROM payments.payment_reconciliation_findings)=5
 AND (SELECT count(*) FROM payments.payment_reconciliation_findings
      WHERE invoice_id='28000000-0000-7000-8000-000000000601')=3
 AND (SELECT invoice_version FROM payments.invoices
      WHERE id='28000000-0000-7000-8000-000000000601')=7
 AND (SELECT count(DISTINCT manual_review_case_id)
      FROM payments.payment_reconciliation_findings
      WHERE invoice_id='28000000-0000-7000-8000-000000000601')=1,
 'multiple findings did not append to one case/version chain');

WITH ordered AS(
 SELECT f.*,
  lag(review_invoice_version) OVER(
   PARTITION BY invoice_id ORDER BY review_invoice_version) AS prev_review,
  row_number() OVER(
   PARTITION BY invoice_id ORDER BY review_invoice_version) AS row_no
 FROM payments.payment_reconciliation_findings AS f
)
SELECT pg_temp.assert_true(NOT EXISTS(
 SELECT 1 FROM ordered
 WHERE (row_no=1 AND prior_status<>'PAID')
    OR (row_no>1 AND (prior_status<>'MANUAL_REVIEW'
                     OR prior_invoice_version<>prev_review))
    OR review_invoice_version<>prior_invoice_version+1
),'finding version chain forked');

SELECT pg_temp.assert_true(
 NOT EXISTS(
  SELECT 1 FROM payments.payment_reconciliation_findings AS f
  JOIN payments.payment_allocations AS a ON a.id=f.allocation_id
  JOIN payments.invoices AS i ON i.id=f.invoice_id
  WHERE a.status<>'CONFIRMED' OR a.match_contract_version<>1
     OR i.received_amount_atomic<>f.prior_received_amount_atomic
     OR i.confirmed_amount_atomic<>f.prior_confirmed_amount_atomic
     OR i.paid_at IS DISTINCT FROM f.prior_paid_at
 ) AND NOT EXISTS(
  SELECT 1 FROM infra.outbox_events
  WHERE event_type='payment.manual_review'
    AND (payload->>'fulfillment_hold_required')::boolean
        IS DISTINCT FROM true
 ) AND NOT EXISTS(
  SELECT 1
  FROM payments.payment_reconciliation_findings AS f
  JOIN infra.outbox_events AS o
    ON o.aggregate_type='INVOICE'
   AND o.aggregate_id=f.invoice_id
   AND o.aggregate_version=f.review_invoice_version
   AND o.event_type='payment.manual_review'
  WHERE o.payload IS DISTINCT FROM
        payments.build_paid_reconciliation_outbox_v1(f.id)
 ),'reconciliation mutated money truth or omitted fulfillment hold');

-- FIAT and CRYPTO are pricing kinds; both settle in the same USDT-TRC20
-- asset and must survive reconciliation without a fiat-only assumption.
SELECT pg_temp.assert_true((
 SELECT count(DISTINCT c.kind)
 FROM payments.invoices AS i
 JOIN payments.payment_intents AS pi ON pi.id=i.payment_intent_id
 JOIN pricing.currencies AS c ON c.id=pi.pricing_currency_id
 WHERE i.id IN(
  '28000000-0000-7000-8000-000000000601',
  '28000000-0000-7000-8000-000000000602',
  '28000000-0000-7000-8000-000000000603')
)=2,'reconciliation regressed to fiat-only pricing');

SAVEPOINT resurrect_guard;
\set ON_ERROR_STOP off
UPDATE infra.outbox_events SET state='PENDING',last_error_code=NULL
WHERE aggregate_id='28000000-0000-7000-8000-000000000601'
  AND event_type='payment.paid';
\set resurrect_state :SQLSTATE
\set ON_ERROR_STOP on
ROLLBACK TO SAVEPOINT resurrect_guard;

SAVEPOINT recovery_guard;
\set ON_ERROR_STOP off
UPDATE payments.invoices SET status='PAID',review_required=false
WHERE id='28000000-0000-7000-8000-000000000601';
\set recovery_state :SQLSTATE
\set ON_ERROR_STOP on
ROLLBACK TO SAVEPOINT recovery_guard;

SAVEPOINT finding_guard;
\set ON_ERROR_STOP off
UPDATE payments.payment_reconciliation_findings SET reason_code='FORGED'
WHERE invoice_id='28000000-0000-7000-8000-000000000601';
\set finding_state :SQLSTATE
\set ON_ERROR_STOP on
ROLLBACK TO SAVEPOINT finding_guard;

SAVEPOINT snapshot_guard;
\set ON_ERROR_STOP off
UPDATE chain.chain_finality_decision_policy_snapshots
SET snapshot_basis='EXACT_POLICY_ROW'
WHERE finality_decision_id='28000000-0000-7000-8000-000000000802';
\set snapshot_state :SQLSTATE
\set ON_ERROR_STOP on
ROLLBACK TO SAVEPOINT snapshot_guard;

SELECT pg_temp.assert_true(
 :'resurrect_state'='23514' AND :'recovery_state'='23514'
 AND :'finding_state'='23514' AND :'snapshot_state'='23514',
 'immutable hold, review, or evidence guard was bypassed');

COMMIT;
REVOKE w2cpay_reconciler FROM w2cpay_reconciler_test_login;
DROP ROLE w2cpay_reconciler_test_login;
SELECT 'v29 paid payment reconciliation security passed' AS result;
