\set ON_ERROR_STOP on

DO $do$
DECLARE runtime oid := (SELECT oid FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_promotion_v3_runtime');
BEGIN
 IF runtime IS NULL THEN RAISE EXCEPTION 'promotion runtime missing'; END IF;
 IF pg_catalog.has_table_privilege(runtime,'w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') THEN RAISE EXCEPTION 'runtime has receipt table authority'; END IF;
 IF NOT pg_catalog.has_function_privilege(runtime,'w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3(text,text,bigint,bigint,bigint,bigint,bigint,text,bytea)','EXECUTE') OR NOT pg_catalog.has_function_privilege(runtime,'w2cpay_finality_anchor_exact_ledger_pg_v2.persist_generation_advance_receipt_v3(text,text,bigint,bigint,bigint,bigint,bigint,text,bytea,text,bytea)','EXECUTE') THEN RAISE EXCEPTION 'runtime fixed entry missing'; END IF;
 IF pg_catalog.has_function_privilege(runtime,'w2cpay_finality_anchor_exact_ledger_pg_v2.advance_ha_fence_v3(text,bigint,bigint,text,bigint,bigint,text)','EXECUTE') THEN RAISE EXCEPTION 'runtime can bypass signed promotion'; END IF;
END $do$;

SET SESSION AUTHORIZATION w2cpay_fa_promotion_v3_runtime;
DO $do$
DECLARE request_raw bytea;
DECLARE receipt_raw bytea;
DECLARE request_sha text;
DECLARE loaded record;
DECLARE accepted boolean;
BEGIN
 request_raw:=convert_to('{"schema":"w2cpay.finality-anchor-witness-generation-advance.v3","deployment_root_id":"deployment.witness.primary","principal_id":"principal.candidate","external_incarnation":12,"previous_cluster_epoch":1,"new_cluster_epoch":2,"previous_authorization_generation":3,"new_authorization_generation":4,"restore_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","nonce_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}','UTF8');
 request_sha:=encode(public.digest(convert_to('W2CPAY_WITNESS_GENERATION_ADVANCE_REQUEST_V3','UTF8')||request_raw,'sha256'),'hex');
 receipt_raw:=convert_to(format('{"schema":"w2cpay.finality-anchor-witness-generation-advance-receipt.v3","witness_key_id":"witness.key.1","advance_request_sha256":"%s","advance_request_base64":"candidate","witness_applied_at_unix_micros":100,"evidence_valid_through_unix_micros":200,"signature_base64":"candidate"}',request_sha),'UTF8');
 SELECT * INTO STRICT loaded FROM w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3('deployment.witness.primary','principal.candidate',12,1,2,3,4,repeat('a',64),request_raw);
 IF loaded.current_cluster_epoch<>1 OR loaded.current_authorization_generation<>3 OR loaded.witness_key_id<>'witness.key.1' THEN RAISE EXCEPTION 'loaded authority mismatch'; END IF;
 SELECT w2cpay_finality_anchor_exact_ledger_pg_v2.persist_generation_advance_receipt_v3('deployment.witness.primary','principal.candidate',12,1,2,3,4,request_sha,request_raw,'witness.key.1',receipt_raw) INTO STRICT accepted;
 IF NOT accepted THEN RAISE EXCEPTION 'promotion was not accepted'; END IF;
END $do$;
RESET SESSION AUTHORIZATION;

DO $do$ DECLARE fence record; DECLARE receipts bigint; BEGIN
 SELECT cluster_epoch,authorization_generation INTO STRICT fence FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3 WHERE singleton;
 SELECT count(*) INTO receipts FROM w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3;
 IF fence.cluster_epoch<>2 OR fence.authorization_generation<>4 OR receipts<>1 THEN RAISE EXCEPTION 'promotion terminal state mismatch'; END IF;
END $do$;

SET SESSION AUTHORIZATION w2cpay_fa_promotion_v3_resolver;
DO $do$ DECLARE request_raw bytea; DECLARE request_sha text; DECLARE resolved record; BEGIN
 request_raw:=convert_to('{"schema":"w2cpay.finality-anchor-witness-generation-advance.v3","deployment_root_id":"deployment.witness.primary","principal_id":"principal.candidate","external_incarnation":12,"previous_cluster_epoch":1,"new_cluster_epoch":2,"previous_authorization_generation":3,"new_authorization_generation":4,"restore_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","nonce_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}','UTF8');
 request_sha:=encode(public.digest(convert_to('W2CPAY_WITNESS_GENERATION_ADVANCE_REQUEST_V3','UTF8')||request_raw,'sha256'),'hex');
 SELECT * INTO STRICT resolved FROM w2cpay_finality_anchor_exact_ledger_pg_v2.resolve_generation_advance_v3('deployment.witness.primary',request_sha,request_raw);
 IF resolved.disposition<>'EXACT' OR resolved.witness_key_id<>'witness.key.1' OR octet_length(resolved.ed25519_public_key)<>32 OR resolved.receipt_raw IS NULL THEN RAISE EXCEPTION 'exact resolution mismatch'; END IF;
END $do$;
RESET SESSION AUTHORIZATION;

\set ON_ERROR_STOP off
SET SESSION AUTHORIZATION w2cpay_fa_promotion_v3_runtime;
SELECT w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3('deployment.witness.primary','principal.candidate',12,1,2,3,4,repeat('a',64),convert_to('{}','UTF8'));
\if :ERROR = false
  \echo 'stale promotion unexpectedly succeeded'
  \quit 1
\endif
RESET SESSION AUTHORIZATION;
\set ON_ERROR_STOP on

\echo 'FINALITY_ANCHOR_WITNESS_PROMOTION_PG_V3_SQL_CONTRACT_OK|1'
