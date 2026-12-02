\set ON_ERROR_STOP on
BEGIN;
DO $$BEGIN IF to_regclass('public.schema_migrations') IS NULL THEN CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(47,false);ELSE UPDATE public.schema_migrations SET version=47,dirty=false;END IF;END$$;
GRANT SELECT ON public.schema_migrations TO w2cpay_table_owner;
CREATE ROLE sql055_marker LOGIN IN ROLE w2cpay_restore_marker;
CREATE ROLE sql055_verifier LOGIN IN ROLE w2cpay_restore_verifier;
CREATE ROLE sql055_approver LOGIN IN ROLE w2cpay_restore_approver;
CREATE ROLE sql055_exporter LOGIN IN ROLE w2cpay_restore_exporter;
SET ROLE w2cpay_table_owner;
INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES
('00000000-0000-7000-8000-000000005501','sql055_marker','sql055m@example.invalid',repeat('m',32),true),
('00000000-0000-7000-8000-000000005502','sql055_verifier','sql055v@example.invalid',repeat('v',32),true),
('00000000-0000-7000-8000-000000005503','sql055_approver','sql055a@example.invalid',repeat('a',32),true);
INSERT INTO infra.restore_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES
('sql055_marker','00000000-0000-7000-8000-000000005501','MARKER',decode(repeat('71',32),'hex')),
('sql055_verifier','00000000-0000-7000-8000-000000005502','VERIFIER',decode(repeat('72',32),'hex')),
('sql055_approver','00000000-0000-7000-8000-000000005503','APPROVER',decode(repeat('73',32),'hex'));
RESET ROLE;

SET SESSION AUTHORIZATION sql055_marker;
SET TIME ZONE 'Asia/Shanghai';
SELECT (statement_timestamp()-interval '10 seconds')::text AS backup_time,(statement_timestamp()-interval '5 seconds')::text AS restore_time \gset
SELECT * FROM infra.mark_restore_candidate_v2('55000000-0000-7000-8000-000000000001','PRODUCTION_RESTORE','sql055-backup-0001',:'backup_time'::timestamptz,:'restore_time'::timestamptz,60,60,2,'streaming manifest v2 marker evidence',decode(repeat('74',32),'hex'),decode(repeat('75',32),'hex'));
SET TIME ZONE 'UTC';
SELECT 1/(CASE WHEN result_run_id='55000000-0000-7000-8000-000000000001' THEN 1 ELSE 0 END) AS marker_timezone_replay_ok FROM infra.mark_restore_candidate_v2('55000000-0000-7000-8000-000000000001','PRODUCTION_RESTORE','sql055-backup-0001',:'backup_time'::timestamptz,:'restore_time'::timestamptz,60,60,2,'streaming manifest v2 marker evidence',decode(repeat('74',32),'hex'),decode(repeat('75',32),'hex'));
DO $$BEGIN BEGIN PERFORM * FROM infra.finalize_restore_manifest_v2_v1('55000000-0000-7000-8000-000000000001');RAISE EXCEPTION 'incomplete chunks finalized';EXCEPTION WHEN SQLSTATE '55000' THEN NULL;END;END$$;
DO $$DECLARE remaining bigint:=1;built integer;BEGIN WHILE remaining>0 LOOP SELECT result_staged_domains,result_remaining_domains INTO built,remaining FROM infra.stage_restore_manifest_v2_next_v1('55000000-0000-7000-8000-000000000001',3);IF built=0 AND remaining>0 THEN RAISE EXCEPTION 'resumable staging stalled';END IF;END LOOP;END$$;
DO $$DECLARE remaining bigint:=1;built integer;BEGIN WHILE remaining>0 LOOP SELECT result_built,result_remaining INTO built,remaining FROM infra.build_restore_manifest_v2_next_v1('55000000-0000-7000-8000-000000000001',3);IF built=0 AND remaining>0 THEN RAISE EXCEPTION 'resumable builder stalled';END IF;END LOOP;END$$;
SELECT result_root_id AS root_id,encode(result_root_sha256,'hex') AS root_hex FROM infra.finalize_restore_manifest_v2_v1('55000000-0000-7000-8000-000000000001') \gset
RESET SESSION AUTHORIZATION;

DO $$BEGIN
 BEGIN UPDATE payments.invoices SET updated_at=updated_at WHERE false;RAISE EXCEPTION 'candidate row tamper escaped';EXCEPTION WHEN SQLSTATE '55000' THEN NULL;END;
 BEGIN UPDATE infra.restore_manifest_v2_chunks SET chunk_number=chunk_number+1;RAISE EXCEPTION 'chunk reorder escaped';EXCEPTION WHEN SQLSTATE '42501' THEN NULL;END;
 BEGIN DELETE FROM infra.restore_manifest_v2_chunks;RAISE EXCEPTION 'chunk deletion escaped';EXCEPTION WHEN SQLSTATE '42501' THEN NULL;END;
END$$;

SET SESSION AUTHORIZATION sql055_verifier;
SET TIME ZONE 'America/New_York';
SELECT result_verification_id AS verification_id,encode(result_root_sha256,'hex') AS verify_root_hex FROM infra.verify_restore_manifest_v2_v1('55000000-0000-7000-8000-000000000001',decode(repeat('76',32),'hex'),decode(repeat('78',32),'hex')) \gset
SELECT result_verification_id FROM infra.verify_restore_manifest_v2_v1('55000000-0000-7000-8000-000000000001',decode(repeat('76',32),'hex'),decode(repeat('78',32),'hex'));
RESET SESSION AUTHORIZATION;
SELECT 1/(CASE WHEN :'root_hex'=:'verify_root_hex' THEN 1 ELSE 0 END) AS timezone_root_stability_ok;

DO $$DECLARE n bigint;e bigint;BEGIN
 SELECT row_count,expected_chunk_count INTO n,e FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id='55000000-0000-7000-8000-000000000001' AND domain_ordinal=1;
 IF n>2 AND e<=1 THEN RAISE EXCEPTION 'small threshold did not create multiple chunks';END IF;
 IF EXISTS(SELECT 1 FROM infra.restore_manifest_v2_domain_snapshots s WHERE s.run_id='55000000-0000-7000-8000-000000000001' AND ((SELECT count(*) FROM infra.restore_manifest_v2_chunks c WHERE c.run_id=s.run_id AND c.domain_ordinal=s.domain_ordinal)<>s.expected_chunk_count)) THEN RAISE EXCEPTION 'chunk coverage incomplete';END IF;
END$$;

SET SESSION AUTHORIZATION sql055_approver;
SELECT * FROM infra.approve_restore_manifest_v2_v1('55000000-0000-7000-8000-000000000001',:'verification_id','independent streaming manifest approval',decode(repeat('77',32),'hex'),decode(repeat('79',32),'hex'));
SELECT result_approval_id FROM infra.approve_restore_manifest_v2_v1('55000000-0000-7000-8000-000000000001',:'verification_id','independent streaming manifest approval',decode(repeat('77',32),'hex'),decode(repeat('79',32),'hex'));
RESET SESSION AUTHORIZATION;
DO $$BEGIN IF (SELECT disposition FROM infra.runtime_disposition_v1 WHERE singleton)<>'LIVE' THEN RAISE EXCEPTION 'v2 approval did not promote';END IF;END$$;
SET SESSION AUTHORIZATION sql055_exporter;
SELECT 1/(CASE WHEN result_manifest_state='APPROVED' AND result_approved AND result_disposition='LIVE' AND result_approval_generation=result_generation THEN 1 ELSE 0 END) AS production_exporter_status_ok FROM infra.restore_manifest_v2_status_v1('55000000-0000-7000-8000-000000000001');
DO $$BEGIN
 BEGIN PERFORM count(*) FROM infra.restore_manifest_v2_chunks;RAISE EXCEPTION 'production exporter read V2 table';EXCEPTION WHEN insufficient_privilege THEN NULL;END;
 BEGIN UPDATE infra.restore_manifest_v2_chunks SET chunk_number=chunk_number;RAISE EXCEPTION 'production exporter mutated V2 table';EXCEPTION WHEN insufficient_privilege THEN NULL;END;
END$$;
RESET SESSION AUTHORIZATION;

-- A drill uses the complete manifest path but is cryptographically and
-- operationally incapable of promoting the database.
SET SESSION AUTHORIZATION sql055_marker;
SELECT * FROM infra.mark_restore_candidate_v2('55000000-0000-7000-8000-000000000002','ISOLATED_DR_DRILL','sql055-backup-drill',statement_timestamp()-interval '10 seconds',statement_timestamp()-interval '5 seconds',60,60,2,'isolated drill manifest evidence',decode(repeat('81',32),'hex'),decode(repeat('82',32),'hex'));
DO $$DECLARE rem bigint:=1;b integer;BEGIN WHILE rem>0 LOOP SELECT result_staged_domains,result_remaining_domains INTO b,rem FROM infra.stage_restore_manifest_v2_next_v1('55000000-0000-7000-8000-000000000002',24);END LOOP;rem:=1;WHILE rem>0 LOOP SELECT result_built,result_remaining INTO b,rem FROM infra.build_restore_manifest_v2_next_v1('55000000-0000-7000-8000-000000000002',1000);END LOOP;END$$;
SELECT * FROM infra.finalize_restore_manifest_v2_v1('55000000-0000-7000-8000-000000000002');
SELECT 1/(CASE WHEN result_manifest_state='COMPLETE' AND result_remaining_chunks=0 AND result_purpose='ISOLATED_DR_DRILL' AND result_approval_generation IS NULL THEN 1 ELSE 0 END) AS drill_status_ok FROM infra.restore_manifest_v2_status_v1('55000000-0000-7000-8000-000000000002');
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql055_verifier;
SELECT result_verification_id AS drill_verification FROM infra.verify_restore_manifest_v2_v1('55000000-0000-7000-8000-000000000002',decode(repeat('83',32),'hex'),decode(repeat('84',32),'hex')) \gset
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION sql055_approver;
SELECT format($fmt$DO $do$BEGIN BEGIN PERFORM * FROM infra.approve_restore_manifest_v2_v1('55000000-0000-7000-8000-000000000002','%s','drill approval must be rejected',decode(repeat('85',32),'hex'),decode(repeat('86',32),'hex'));RAISE EXCEPTION 'DR drill promotion accepted';EXCEPTION WHEN SQLSTATE '55000' THEN NULL;END;END$do$;$fmt$,:'drill_verification') \gexec
RESET SESSION AUTHORIZATION;
DO $$BEGIN IF (SELECT disposition FROM infra.runtime_disposition_v1 WHERE singleton)<>'RESTORE_CANDIDATE' THEN RAISE EXCEPTION 'DR rejection changed disposition';END IF;END$$;
ROLLBACK;
\echo 'SQL055 restore manifest v2: PASS'
