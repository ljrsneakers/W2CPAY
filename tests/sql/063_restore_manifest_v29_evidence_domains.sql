\set ON_ERROR_STOP on
BEGIN;
DO $$BEGIN
 IF to_regclass('public.schema_migrations') IS NULL THEN
  CREATE TABLE public.schema_migrations(version bigint NOT NULL,dirty boolean NOT NULL);
  INSERT INTO public.schema_migrations VALUES(51,false);
 ELSE UPDATE public.schema_migrations SET version=51,dirty=false; END IF;
END$$;
GRANT SELECT ON public.schema_migrations TO w2cpay_table_owner;
CREATE ROLE sql063_marker LOGIN IN ROLE w2cpay_restore_marker;
CREATE ROLE sql063_verifier LOGIN IN ROLE w2cpay_restore_verifier;
SET ROLE w2cpay_table_owner;
INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES
 ('00000000-0000-7000-8000-000000006301','sql063_marker','sql063m@example.invalid',repeat('m',32),true),
 ('00000000-0000-7000-8000-000000006302','sql063_verifier','sql063v@example.invalid',repeat('v',32),true);
INSERT INTO infra.restore_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES
 ('sql063_marker','00000000-0000-7000-8000-000000006301','MARKER',decode(repeat('a1',32),'hex')),
 ('sql063_verifier','00000000-0000-7000-8000-000000006302','VERIFIER',decode(repeat('a2',32),'hex'));
RESET ROLE;

SELECT 1/(CASE WHEN count(*)=32
 AND count(*) FILTER(WHERE included_from_schema_version=47)=24
 AND count(*) FILTER(WHERE included_from_schema_version=50)=5
 AND count(*) FILTER(WHERE included_from_schema_version=51)=3
 THEN 1 ELSE 0 END) AS versioned_domains_ok
FROM infra.restore_manifest_v2_domains;
SELECT 1/(CASE WHEN array_agg(relation_name ORDER BY ordinal)=ARRAY[
 'chain.chain_finality_decision_policy_snapshots',
 'payments.paid_reconciliation_scan_state',
 'payments.payment_reconciliation_findings']::text[] THEN 1 ELSE 0 END)
AS exact_v29_domains_ok FROM infra.restore_manifest_v2_domains WHERE ordinal BETWEEN 30 AND 32;
SELECT 1/(CASE WHEN has_table_privilege('w2cpay_backup','chain.chain_finality_decision_policy_snapshots','SELECT')
 AND has_table_privilege('w2cpay_backup','payments.paid_reconciliation_scan_state','SELECT')
 AND has_table_privilege('w2cpay_backup','payments.payment_reconciliation_findings','SELECT')
 AND NOT has_table_privilege('w2cpay_backup','payments.payment_reconciliation_findings','INSERT,UPDATE,DELETE')
 THEN 1 ELSE 0 END) AS backup_read_only_ok;

DO $$BEGIN
 BEGIN UPDATE infra.restore_manifest_v2_domains SET domain_name='tampered' WHERE ordinal=30;
  RAISE EXCEPTION 'domain mutation unexpectedly succeeded';
 EXCEPTION WHEN SQLSTATE '42501' OR SQLSTATE '0A000' THEN NULL; END;
 BEGIN TRUNCATE infra.restore_manifest_v2_domains;
  RAISE EXCEPTION 'domain truncate unexpectedly succeeded';
 EXCEPTION WHEN SQLSTATE '42501' OR SQLSTATE '0A000' THEN NULL; END;
END$$;

SET SESSION AUTHORIZATION sql063_marker;
SELECT (statement_timestamp()-interval '10 seconds')::text AS backup_time,
       (statement_timestamp()-interval '5 seconds')::text AS restore_time \gset
SELECT * FROM infra.mark_restore_candidate_v2(
 '63000000-0000-7000-8000-000000000001','ISOLATED_DR_DRILL',
 'sql063-backup-0001',:'backup_time'::timestamptz,:'restore_time'::timestamptz,
 60,60,2,'schema fifty-one V29 evidence manifest test',
 decode(repeat('a3',32),'hex'),decode(repeat('a4',32),'hex'));
RESET SESSION AUTHORIZATION;
SELECT 1/(CASE WHEN count(*)=32 AND min(domain_ordinal)=1 AND max(domain_ordinal)=32
 THEN 1 ELSE 0 END) AS snapshot_32_ok
FROM infra.restore_manifest_v2_domain_snapshots
WHERE run_id='63000000-0000-7000-8000-000000000001';

SET SESSION AUTHORIZATION sql063_marker;
DO $$DECLARE rem bigint:=1;n integer;BEGIN WHILE rem>0 LOOP
 SELECT result_staged_domains,result_remaining_domains INTO n,rem
 FROM infra.stage_restore_manifest_v2_next_v1('63000000-0000-7000-8000-000000000001',1);
 IF n=0 AND rem>0 THEN RAISE EXCEPTION 'staging stalled';END IF;
END LOOP;END$$;
DO $$DECLARE rem bigint:=1;n integer;BEGIN WHILE rem>0 LOOP
 SELECT result_built,result_remaining INTO n,rem
 FROM infra.build_restore_manifest_v2_next_v1('63000000-0000-7000-8000-000000000001',1000);
 IF n=0 AND rem>0 THEN RAISE EXCEPTION 'builder stalled';END IF;
END LOOP;END$$;
SELECT * FROM infra.finalize_restore_manifest_v2_v1('63000000-0000-7000-8000-000000000001');
RESET SESSION AUTHORIZATION;
SELECT 1/(CASE WHEN domain_count=32 THEN 1 ELSE 0 END) AS root_32_ok
FROM infra.restore_manifest_v2_roots WHERE run_id='63000000-0000-7000-8000-000000000001';
SELECT 1/(CASE WHEN count(*)=3 THEN 1 ELSE 0 END) AS v29_domains_staged_ok
FROM infra.restore_manifest_v2_staged_domains
WHERE run_id='63000000-0000-7000-8000-000000000001' AND domain_ordinal BETWEEN 30 AND 32;

SET SESSION AUTHORIZATION sql063_verifier;
SELECT * FROM infra.verify_restore_manifest_v2_v1(
 '63000000-0000-7000-8000-000000000001',decode(repeat('a5',32),'hex'),decode(repeat('a6',32),'hex'));
RESET SESSION AUTHORIZATION;
SELECT 1/(CASE WHEN EXISTS(SELECT 1 FROM infra.restore_manifest_v2_verifications
 WHERE run_id='63000000-0000-7000-8000-000000000001') THEN 1 ELSE 0 END) AS verified_ok;

-- Historical schema versions/domain counts remain legal evidence shapes.
SELECT 1/(CASE WHEN pg_get_constraintdef(oid) LIKE '%47%' AND pg_get_constraintdef(oid) LIKE '%50%'
 AND pg_get_constraintdef(oid) LIKE '%51%' THEN 1 ELSE 0 END) AS historical_versions_ok
FROM pg_constraint WHERE conname='restore_manifest_v2_runs_schema_version_check';
SELECT 1/(CASE WHEN pg_get_constraintdef(oid) LIKE '%24%' AND pg_get_constraintdef(oid) LIKE '%29%'
 AND pg_get_constraintdef(oid) LIKE '%32%' THEN 1 ELSE 0 END) AS historical_counts_ok
FROM pg_constraint WHERE conname='restore_manifest_v2_roots_domain_count_check';
ROLLBACK;
\echo 'SQL063 restore manifest V29 evidence domains PASS'
