BEGIN;
DO $$BEGIN IF EXISTS(SELECT 1 FROM infra.restore_manifest_v2_runs) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='cannot remove used restore manifest v2';END IF;END$$;
SET ROLE w2cpay_table_owner;
DROP FUNCTION IF EXISTS infra.mark_restore_candidate_v2(uuid,text,varchar,timestamptz,timestamptz,bigint,bigint,integer,text,bytea,bytea),infra.stage_restore_manifest_v2_domain_v1(uuid,smallint),infra.stage_restore_manifest_v2_next_v1(uuid,integer),infra.build_restore_manifest_v2_chunk_v1(uuid,smallint,bigint),infra.build_restore_manifest_v2_next_v1(uuid,integer),infra.finalize_restore_manifest_v2_v1(uuid),infra.verify_restore_manifest_v2_v1(uuid,bytea,bytea),infra.approve_restore_manifest_v2_v1(uuid,uuid,text,bytea,bytea),infra.restore_manifest_v2_status_v1(uuid);
DROP TABLE infra.restore_manifest_v2_approvals,infra.restore_manifest_v2_verifications,infra.restore_manifest_v2_roots,infra.restore_manifest_v2_chunks,infra.restore_manifest_v2_staged_domains,infra.restore_manifest_v2_row_hashes,infra.restore_manifest_v2_domain_snapshots,infra.restore_manifest_v2_runs,infra.restore_manifest_v2_domains CASCADE;
DROP FUNCTION IF EXISTS infra.reject_restore_manifest_v2_mutation(),infra.compute_restore_manifest_v2_chunk_v1(uuid,smallint,bigint,integer),infra.compute_restore_manifest_v2_root_v1(uuid);
RESET ROLE;COMMIT;
