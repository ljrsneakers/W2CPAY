\set ON_ERROR_STOP on
BEGIN;
DO $$BEGIN IF to_regclass('public.schema_migrations') IS NULL THEN CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);INSERT INTO public.schema_migrations VALUES(50,false);ELSE UPDATE public.schema_migrations SET version=50,dirty=false;END IF;END$$;
GRANT SELECT ON public.schema_migrations TO w2cpay_table_owner;
CREATE ROLE sql060_marker LOGIN IN ROLE w2cpay_restore_marker;
CREATE ROLE sql060_verifier LOGIN IN ROLE w2cpay_restore_verifier;
SET ROLE w2cpay_table_owner;
INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES
 ('00000000-0000-7000-8000-000000006001','sql060_marker','sql060m@example.invalid',repeat('m',32),true),
 ('00000000-0000-7000-8000-000000006002','sql060_verifier','sql060v@example.invalid',repeat('v',32),true),
 ('00000000-0000-7000-8000-000000006003','sql060_recovery','sql060r@example.invalid',repeat('r',32),true);
INSERT INTO infra.restore_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES
 ('sql060_marker','00000000-0000-7000-8000-000000006001','MARKER',decode(repeat('91',32),'hex')),
 ('sql060_verifier','00000000-0000-7000-8000-000000006002','VERIFIER',decode(repeat('92',32),'hex'));
INSERT INTO chain.chain_discovery_recovery_principals_v2(login_role_name,user_id,duty,actor_identity_sha256,operator_identity_sha256)
 VALUES('sql060_recovery','00000000-0000-7000-8000-000000006003','REQUESTER',decode(repeat('93',32),'hex'),decode(repeat('94',32),'hex'));
RESET ROLE;

SELECT 1/(CASE WHEN count(*)=29 AND count(*) FILTER(WHERE included_from_schema_version=47)=24 AND count(*) FILTER(WHERE included_from_schema_version=50)=5 THEN 1 ELSE 0 END) AS versioned_domains_ok FROM infra.restore_manifest_v2_domains;
SELECT 1/(CASE WHEN has_table_privilege('w2cpay_backup','chain.chain_discovery_recovery_principals_v2','SELECT') THEN 1 ELSE 0 END) AS backup_principals_ok;

SET SESSION AUTHORIZATION sql060_marker;
SELECT (statement_timestamp()-interval '10 seconds')::text AS backup_time,(statement_timestamp()-interval '5 seconds')::text AS restore_time \gset
SELECT * FROM infra.mark_restore_candidate_v2('60000000-0000-7000-8000-000000000001','ISOLATED_DR_DRILL','sql060-backup-0001',:'backup_time'::timestamptz,:'restore_time'::timestamptz,60,60,2,'schema fifty recovery-domain manifest test',decode(repeat('95',32),'hex'),decode(repeat('96',32),'hex'));
RESET SESSION AUTHORIZATION;
SELECT 1/(CASE WHEN count(*)=29 AND min(domain_ordinal)=1 AND max(domain_ordinal)=29 THEN 1 ELSE 0 END) AS snapshot_29_ok FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id='60000000-0000-7000-8000-000000000001';
SELECT 1/(CASE WHEN row_count=1 THEN 1 ELSE 0 END) AS principal_row_bound_ok FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id='60000000-0000-7000-8000-000000000001' AND domain_ordinal=25;
SET SESSION AUTHORIZATION sql060_marker;
DO $$DECLARE rem bigint:=1;n integer;BEGIN WHILE rem>0 LOOP SELECT result_staged_domains,result_remaining_domains INTO n,rem FROM infra.stage_restore_manifest_v2_next_v1('60000000-0000-7000-8000-000000000001',1);IF n=0 AND rem>0 THEN RAISE EXCEPTION 'staging stalled';END IF;END LOOP;END$$;
DO $$DECLARE rem bigint:=1;n integer;BEGIN WHILE rem>0 LOOP SELECT result_built,result_remaining INTO n,rem FROM infra.build_restore_manifest_v2_next_v1('60000000-0000-7000-8000-000000000001',1000);IF n=0 AND rem>0 THEN RAISE EXCEPTION 'builder stalled';END IF;END LOOP;END$$;
SELECT * FROM infra.finalize_restore_manifest_v2_v1('60000000-0000-7000-8000-000000000001');
RESET SESSION AUTHORIZATION;
SELECT 1/(CASE WHEN domain_count=29 THEN 1 ELSE 0 END) AS root_29_ok FROM infra.restore_manifest_v2_roots WHERE run_id='60000000-0000-7000-8000-000000000001';

SELECT 1/(CASE WHEN EXISTS(SELECT 1 FROM infra.restore_manifest_v2_row_hashes WHERE run_id='60000000-0000-7000-8000-000000000001' AND domain_ordinal=25) THEN 1 ELSE 0 END) AS recovery_principal_hash_staged_ok;
SELECT 1/(CASE WHEN pg_get_functiondef('infra.verify_restore_manifest_v2_v1(uuid,bytea,bytea)'::regprocedure) LIKE '%included_from_schema_version<=r.schema_version%' THEN 1 ELSE 0 END) AS verifier_version_scope_ok;
SET SESSION AUTHORIZATION sql060_verifier;
SELECT * FROM infra.verify_restore_manifest_v2_v1('60000000-0000-7000-8000-000000000001',decode(repeat('97',32),'hex'),decode(repeat('98',32),'hex'));
RESET SESSION AUTHORIZATION;

-- Historical evidence versions remain accepted by the table constraint and
-- are scoped to the original 24 domains through included_from_schema_version.
SELECT 1/(CASE WHEN pg_get_constraintdef(oid) LIKE '%47%' AND pg_get_constraintdef(oid) LIKE '%48%' AND pg_get_constraintdef(oid) LIKE '%49%' AND pg_get_constraintdef(oid) LIKE '%50%' THEN 1 ELSE 0 END) AS historical_versions_ok FROM pg_constraint WHERE conname='restore_manifest_v2_runs_schema_version_check';
ROLLBACK;
\echo 'SQL060 restore manifest recovery domains PASS'
