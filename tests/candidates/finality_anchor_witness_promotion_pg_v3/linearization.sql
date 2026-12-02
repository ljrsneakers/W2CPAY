\set ON_ERROR_STOP on

-- Real two-session authorization-linearization proof. This deliberately tests
-- the generation gate, not a synthetic replacement for the exact-ledger
-- Record publication tests.
CREATE EXTENSION IF NOT EXISTS dblink;

CREATE TEMP TABLE promotion_linearization_pids_v3(
  name text PRIMARY KEY,
  backend_pid integer NOT NULL
);

SELECT public.dblink_connect(
  'old_mutation_v3',
  'host=127.0.0.1 dbname=promotion_pg_v3 user=w2cpay_fa_exact_pg_v2_mutator password=candidate-mutator-only application_name=old_mutation_v3'
);
SELECT public.dblink_connect(
  'promotion_v3',
  'host=127.0.0.1 dbname=promotion_pg_v3 user=w2cpay_fa_promotion_v3_runtime password=candidate-promotion-only application_name=promotion_v3'
);

INSERT INTO promotion_linearization_pids_v3
SELECT 'old_mutation',backend_pid
FROM public.dblink('old_mutation_v3','SELECT pg_backend_pid()') AS t(backend_pid integer);
INSERT INTO promotion_linearization_pids_v3
SELECT 'promotion',backend_pid
FROM public.dblink('promotion_v3','SELECT pg_backend_pid()') AS t(backend_pid integer);

-- Branch A: the old-generation mutation gate linearizes first. Promotion must
-- wait for that transaction, then may advance only after it terminates.
SELECT public.dblink_exec('old_mutation_v3','BEGIN');
SELECT * FROM public.dblink(
  'old_mutation_v3',
  $$SELECT w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
      'principal.candidate','idem.linearization.old-first','MUTATOR',
      'deployment.witness.primary',1,3,'prepare',repeat('1',64))$$
) AS t(accepted boolean);

SELECT public.dblink_exec('promotion_v3','BEGIN');
SELECT public.dblink_send_query(
  'promotion_v3',
  $$SELECT deployment_root_id,current_cluster_epoch,current_authorization_generation,
           witness_key_id,ed25519_public_key,database_now_unix_micros
      FROM w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3(
        'deployment.witness.primary','principal.candidate',12,1,2,3,4,
        repeat('a',64),
        convert_to('{"schema":"w2cpay.finality-anchor-witness-generation-advance.v3","deployment_root_id":"deployment.witness.primary","principal_id":"principal.candidate","external_incarnation":12,"previous_cluster_epoch":1,"new_cluster_epoch":2,"previous_authorization_generation":3,"new_authorization_generation":4,"restore_manifest_sha256":"'||repeat('a',64)||'"}','UTF8'))$$
);
SELECT pg_catalog.pg_sleep(0.15);

DO $do$
DECLARE promotion_pid integer;
DECLARE old_pid integer;
BEGIN
  SELECT backend_pid INTO STRICT promotion_pid FROM promotion_linearization_pids_v3 WHERE name='promotion';
  SELECT backend_pid INTO STRICT old_pid FROM promotion_linearization_pids_v3 WHERE name='old_mutation';
  IF public.dblink_is_busy('promotion_v3')<>1 OR
     NOT old_pid=ANY(pg_catalog.pg_blocking_pids(promotion_pid)) THEN
    RAISE EXCEPTION 'old-first branch did not block promotion on the exact old-generation transaction';
  END IF;
END $do$;

SELECT public.dblink_exec('old_mutation_v3','COMMIT');
SELECT * FROM public.dblink_get_result('promotion_v3') AS t(
  deployment_root_id text,current_cluster_epoch bigint,current_authorization_generation bigint,
  witness_key_id text,ed25519_public_key bytea,database_now_unix_micros bigint
);
-- libpq exposes a final empty result after an asynchronous query. Drain it
-- before issuing another command on the same session.
SELECT * FROM public.dblink_get_result('promotion_v3') AS t(
  deployment_root_id text,current_cluster_epoch bigint,current_authorization_generation bigint,
  witness_key_id text,ed25519_public_key bytea,database_now_unix_micros bigint
);
SELECT public.dblink_exec('promotion_v3','ROLLBACK');

-- Branch B: promotion holds the generation rows first. The old mutation gate
-- must wait, and after the advance commits it must resolve to the stale error.
SELECT public.dblink_exec('promotion_v3','BEGIN');
SELECT * FROM public.dblink(
  'promotion_v3',
  $$SELECT deployment_root_id,current_cluster_epoch,current_authorization_generation,
           witness_key_id,ed25519_public_key,database_now_unix_micros
      FROM w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3(
        'deployment.witness.primary','principal.candidate',12,1,2,3,4,
        repeat('a',64),
        convert_to('{"schema":"w2cpay.finality-anchor-witness-generation-advance.v3","deployment_root_id":"deployment.witness.primary","principal_id":"principal.candidate","external_incarnation":12,"previous_cluster_epoch":1,"new_cluster_epoch":2,"previous_authorization_generation":3,"new_authorization_generation":4,"restore_manifest_sha256":"'||repeat('a',64)||'"}','UTF8'))$$
) AS t(
  deployment_root_id text,current_cluster_epoch bigint,current_authorization_generation bigint,
  witness_key_id text,ed25519_public_key bytea,database_now_unix_micros bigint
);

SELECT public.dblink_send_query(
  'old_mutation_v3',
  $$SELECT w2cpay_finality_anchor_exact_ledger_pg_v2.begin_fenced_key_v3(
      'principal.candidate','idem.linearization.promotion-first','MUTATOR',
      'deployment.witness.primary',1,3,'prepare',repeat('2',64))$$
);
SELECT pg_catalog.pg_sleep(0.15);

DO $do$
DECLARE promotion_pid integer;
DECLARE old_pid integer;
BEGIN
  SELECT backend_pid INTO STRICT promotion_pid FROM promotion_linearization_pids_v3 WHERE name='promotion';
  SELECT backend_pid INTO STRICT old_pid FROM promotion_linearization_pids_v3 WHERE name='old_mutation';
  IF public.dblink_is_busy('old_mutation_v3')<>1 OR
     NOT promotion_pid=ANY(pg_catalog.pg_blocking_pids(old_pid)) THEN
    RAISE EXCEPTION 'promotion-first branch did not block the exact old-generation transaction';
  END IF;
END $do$;

SELECT * FROM public.dblink(
  'promotion_v3',
  $$SELECT w2cpay_finality_anchor_exact_ledger_pg_v2.persist_generation_advance_receipt_v3(
      'deployment.witness.primary','principal.candidate',12,1,2,3,4,
      encode(public.digest(convert_to('W2CPAY_WITNESS_GENERATION_ADVANCE_REQUEST_V3','UTF8')||
        convert_to('{"schema":"w2cpay.finality-anchor-witness-generation-advance.v3","deployment_root_id":"deployment.witness.primary","principal_id":"principal.candidate","external_incarnation":12,"previous_cluster_epoch":1,"new_cluster_epoch":2,"previous_authorization_generation":3,"new_authorization_generation":4,"restore_manifest_sha256":"'||repeat('a',64)||'"}','UTF8'),'sha256'),'hex'),
      convert_to('{"schema":"w2cpay.finality-anchor-witness-generation-advance.v3","deployment_root_id":"deployment.witness.primary","principal_id":"principal.candidate","external_incarnation":12,"previous_cluster_epoch":1,"new_cluster_epoch":2,"previous_authorization_generation":3,"new_authorization_generation":4,"restore_manifest_sha256":"'||repeat('a',64)||'"}','UTF8'),
      'witness.key.1',
      convert_to('{"schema":"w2cpay.finality-anchor-witness-generation-advance-receipt.v3","witness_key_id":"witness.key.1","advance_request_sha256":"'||
        encode(public.digest(convert_to('W2CPAY_WITNESS_GENERATION_ADVANCE_REQUEST_V3','UTF8')||
          convert_to('{"schema":"w2cpay.finality-anchor-witness-generation-advance.v3","deployment_root_id":"deployment.witness.primary","principal_id":"principal.candidate","external_incarnation":12,"previous_cluster_epoch":1,"new_cluster_epoch":2,"previous_authorization_generation":3,"new_authorization_generation":4,"restore_manifest_sha256":"'||repeat('a',64)||'"}','UTF8'),'sha256'),'hex')||'"}','UTF8'))$$
) AS t(accepted boolean);
SELECT public.dblink_exec('promotion_v3','COMMIT');

-- The asynchronous old-generation query must now finish only as P3001.
SELECT * FROM public.dblink_get_result('old_mutation_v3',false) AS t(accepted boolean);
SELECT * FROM public.dblink_get_result('old_mutation_v3',false) AS t(accepted boolean);
DO $do$
BEGIN
  IF public.dblink_error_message('old_mutation_v3') NOT LIKE '%fenced mutation generation is stale%' THEN
    RAISE EXCEPTION 'promotion-first branch did not reject the old generation: %',
      public.dblink_error_message('old_mutation_v3');
  END IF;
END $do$;

-- Restore the disposable fixture so the existing promotion contract remains
-- independent and proves the full signed receipt path afterward.
BEGIN;
DELETE FROM w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3;
SELECT pg_catalog.set_config('w2cpay.ha_fence_advance_v3','on',true);
UPDATE w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3
SET deployment_root_id='deployment.witness.primary',cluster_epoch=1,
    authorization_generation=3,changed_at=clock_timestamp()
WHERE singleton;
UPDATE w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
SET authorization_generation=3 WHERE principal_id='principal.candidate';
COMMIT;

SELECT public.dblink_disconnect('old_mutation_v3');
SELECT public.dblink_disconnect('promotion_v3');
SELECT 'FINALITY_ANCHOR_WITNESS_PROMOTION_PG_V3_LINEARIZATION_OK|1';
