BEGIN;
DO $$BEGIN
 IF EXISTS(SELECT 1 FROM infra.runtime_disposition_v1 WHERE disposition<>'LIVE') OR EXISTS(SELECT 1 FROM infra.restore_markers_v1) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='cannot remove restore isolation after it has been used';
 END IF;
END$$;
SET ROLE w2cpay_table_owner;
DO $do$ DECLARE r record; BEGIN FOR r IN SELECT ns.nspname s,c.relname t,g.tgname n FROM pg_trigger g JOIN pg_class c ON c.oid=g.tgrelid JOIN pg_namespace ns ON ns.oid=c.relnamespace WHERE NOT g.tgisinternal AND g.tgname IN('runtime_disposition_fence','runtime_disposition_truncate_fence','activation_principal_restore_separation','impact_principal_restore_separation','revoker_restore_separation') LOOP EXECUTE format('DROP TRIGGER %I ON %I.%I',r.n,r.s,r.t); END LOOP; END$do$;
DROP FUNCTION IF EXISTS infra.mark_restore_candidate_v1(uuid,varchar,timestamptz,timestamptz,bigint,bigint,text,bytea,bytea),infra.verify_restore_candidate_v1(uuid,bytea,bytea),infra.approve_restore_candidate_v1(uuid,uuid,text,bytea,bytea),infra.mark_restore_candidate_v1(varchar,timestamptz,timestamptz,bigint,bigint,text,bytea,bytea),infra.verify_restore_candidate_v1(uuid,bytea),infra.approve_restore_candidate_v1(uuid,uuid,text,bytea),infra.restore_release_summary_v1();
DROP TABLE IF EXISTS infra.restore_approvals_v1,infra.restore_verifications_v1,infra.restore_markers_v1,infra.restore_principals_v1,infra.runtime_disposition_v1 CASCADE;
DROP FUNCTION IF EXISTS infra.guard_money_path_disposition_v1(),infra.assert_runtime_live_v1(),infra.restore_table_fingerprint_v1(regclass),infra.current_schema_version_v1(),infra.compute_restore_manifest_v1(),infra.require_restore_principal_v1(text),infra.restore_activation_clearance_v1(),infra.reject_restore_fact_mutation_v1(),infra.guard_restore_principal_v1(),infra.guard_security_duty_against_restore_v1();
RESET ROLE;
COMMIT;
