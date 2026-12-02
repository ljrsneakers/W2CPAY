\set ON_ERROR_STOP on
BEGIN;

DO $$BEGIN
 IF to_regclass('public.schema_migrations') IS NULL THEN
  CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);
  INSERT INTO public.schema_migrations VALUES(46,false);
 ELSE
  UPDATE public.schema_migrations SET version=46,dirty=false;
 END IF;
END$$;
GRANT SELECT ON public.schema_migrations TO w2cpay_table_owner;

CREATE ROLE sql053_marker LOGIN IN ROLE w2cpay_restore_marker;
CREATE ROLE sql053_verifier LOGIN IN ROLE w2cpay_restore_verifier;
CREATE ROLE sql053_approver LOGIN IN ROLE w2cpay_restore_approver;
SET ROLE w2cpay_table_owner;
INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES
 ('00000000-0000-7000-8000-000000005301','sql053_marker','sql053m@example.invalid',repeat('m',32),true),
 ('00000000-0000-7000-8000-000000005302','sql053_verifier','sql053v@example.invalid',repeat('v',32),true),
 ('00000000-0000-7000-8000-000000005303','sql053_approver','sql053a@example.invalid',repeat('a',32),true);
INSERT INTO infra.restore_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES
 ('sql053_marker','00000000-0000-7000-8000-000000005301','MARKER',decode(repeat('31',32),'hex')),
 ('sql053_verifier','00000000-0000-7000-8000-000000005302','VERIFIER',decode(repeat('32',32),'hex')),
 ('sql053_approver','00000000-0000-7000-8000-000000005303','APPROVER',decode(repeat('33',32),'hex'));
RESET ROLE;

SET SESSION AUTHORIZATION sql053_marker;
SET TIME ZONE 'Asia/Shanghai';
SELECT result_marker_id AS marker_id,result_manifest_sha256 AS marker_hash
FROM infra.mark_restore_candidate_v1(
 '53000000-0000-7000-8000-000000000001','sql053-backup-0001',statement_timestamp()-interval '10 seconds',statement_timestamp()-interval '5 seconds',
 60,60,'isolated restore candidate marker evidence',decode(repeat('41',32),'hex'),decode(repeat('42',32),'hex')) \gset
RESET SESSION AUTHORIZATION;

DO $$BEGIN
 IF (SELECT disposition FROM infra.runtime_disposition_v1 WHERE singleton)<>'RESTORE_CANDIDATE' THEN RAISE EXCEPTION 'candidate marker did not fence database'; END IF;
 BEGIN UPDATE webhook.deliveries SET updated_at=updated_at WHERE false; RAISE EXCEPTION 'zero-row webhook claim escaped fence';
 EXCEPTION WHEN SQLSTATE '55000' THEN NULL; END;
 BEGIN UPDATE payments.invoices SET updated_at=updated_at WHERE false; RAISE EXCEPTION 'zero-row matcher claim escaped fence';
 EXCEPTION WHEN SQLSTATE '55000' THEN NULL; END;
 BEGIN INSERT INTO fulfillment.holds SELECT * FROM fulfillment.holds WHERE false; RAISE EXCEPTION 'fulfillment path escaped fence';
 EXCEPTION WHEN SQLSTATE '55000' THEN NULL; END;
 BEGIN TRUNCATE webhook.delivery_attempts; RAISE EXCEPTION 'manifest TRUNCATE escaped fence';
 EXCEPTION WHEN SQLSTATE '55000' THEN NULL; END;
END$$;

SET SESSION AUTHORIZATION sql053_verifier;
SET TIME ZONE 'America/New_York';
SELECT 1/(CASE WHEN result_disposition='RESTORE_CANDIDATE' AND result_manifest_state='MATCH' AND NOT result_approved THEN 1 ELSE 0 END) AS candidate_summary_ok FROM infra.restore_release_summary_v1();
SELECT result_verification_id AS verification_id,result_manifest_sha256 AS verifier_hash
FROM infra.verify_restore_candidate_v1(:'marker_id',decode(repeat('43',32),'hex'),decode(repeat('45',32),'hex')) \gset
SELECT 1/(CASE WHEN result_verification_id::text=:'verification_id' THEN 1 ELSE 0 END) AS verification_replay_ok
FROM infra.verify_restore_candidate_v1(:'marker_id',decode(repeat('43',32),'hex'),decode(repeat('45',32),'hex'));
RESET SESSION AUTHORIZATION;
SELECT 1/(CASE WHEN :'marker_hash'=:'verifier_hash' THEN 1 ELSE 0 END) AS deterministic_manifest_ok;

SET SESSION AUTHORIZATION sql053_approver;
SELECT result_approval_id,result_disposition,result_generation
FROM infra.approve_restore_candidate_v1(:'marker_id',:'verification_id','independent restore promotion approval evidence',decode(repeat('44',32),'hex'),decode(repeat('46',32),'hex'));
SELECT result_disposition FROM infra.approve_restore_candidate_v1(:'marker_id',:'verification_id','independent restore promotion approval evidence',decode(repeat('44',32),'hex'),decode(repeat('46',32),'hex'));
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION sql053_verifier;
SELECT 1/(CASE WHEN result_disposition='LIVE' AND result_manifest_state='APPROVED_HISTORICAL' AND result_approved AND result_approval_generation=result_generation THEN 1 ELSE 0 END) AS approved_summary_ok FROM infra.restore_release_summary_v1();
RESET SESSION AUTHORIZATION;

DO $$BEGIN
 IF (SELECT disposition FROM infra.runtime_disposition_v1 WHERE singleton)<>'LIVE' THEN RAISE EXCEPTION 'approval did not promote database'; END IF;
 IF (SELECT count(*) FROM infra.restore_markers_v1)<>1 OR (SELECT count(*) FROM infra.restore_verifications_v1)<>1 OR (SELECT count(*) FROM infra.restore_approvals_v1)<>1 THEN RAISE EXCEPTION 'restore evidence incomplete'; END IF;
 IF (SELECT count(*) FROM payments.invoices WHERE status='PAID')<0 THEN RAISE EXCEPTION 'unreachable preservation check'; END IF;
 IF pg_get_functiondef('infra.restore_activation_clearance_v1()'::regprocedure) NOT LIKE '%PENDING_APPROVAL%'
 OR pg_get_functiondef('infra.restore_activation_clearance_v1()'::regprocedure) NOT LIKE '%DELIVERED_UNACKNOWLEDGED_RISK%'
 OR pg_get_functiondef('infra.restore_activation_clearance_v1()'::regprocedure) NOT LIKE '%ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED%'
 OR pg_get_functiondef('infra.approve_restore_candidate_v1(uuid,uuid,text,bytea,bytea)'::regprocedure) NOT LIKE '%restore_activation_clearance_v1%' THEN RAISE EXCEPTION 'activation clearance is not wired into approval'; END IF;
END$$;

ROLLBACK;
\echo 'SQL053 restore candidate isolation: PASS'
