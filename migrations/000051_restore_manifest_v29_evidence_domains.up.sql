-- Manifest-only integrity upgrade: include the three immutable V29 evidence
-- relations omitted from schema-50 restore roots. No payment matching changes.
BEGIN;
SET ROLE w2cpay_table_owner;

DROP TRIGGER restore_manifest_v2_domains_immutable ON infra.restore_manifest_v2_domains;
DROP TRIGGER restore_manifest_v2_domains_no_truncate ON infra.restore_manifest_v2_domains;

INSERT INTO infra.restore_manifest_v2_domains
    (ordinal, domain_name, relation_name, included_from_schema_version)
VALUES
    (30, 'finality_policy_snapshots',
     'chain.chain_finality_decision_policy_snapshots', 51),
    (31, 'paid_reconciliation_scan_state',
     'payments.paid_reconciliation_scan_state', 51),
    (32, 'payment_reconciliation_findings',
     'payments.payment_reconciliation_findings', 51);

CREATE TRIGGER restore_manifest_v2_domains_immutable
BEFORE UPDATE OR DELETE ON infra.restore_manifest_v2_domains
FOR EACH ROW EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation();
CREATE TRIGGER restore_manifest_v2_domains_no_truncate
BEFORE TRUNCATE ON infra.restore_manifest_v2_domains
EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation();

ALTER TABLE infra.restore_manifest_v2_runs
    DROP CONSTRAINT restore_manifest_v2_runs_schema_version_check;
ALTER TABLE infra.restore_manifest_v2_runs
    ADD CONSTRAINT restore_manifest_v2_runs_schema_version_check
    CHECK (schema_version IN (47, 48, 49, 50, 51));

ALTER TABLE infra.restore_manifest_v2_roots
    DROP CONSTRAINT restore_manifest_v2_roots_domain_count_check;
ALTER TABLE infra.restore_manifest_v2_roots
    ADD CONSTRAINT restore_manifest_v2_roots_domain_count_check
    CHECK (domain_count IN (24, 29, 32));

CREATE OR REPLACE FUNCTION infra.stage_restore_manifest_v2_next_v1(
    p_run uuid,
    p_limit integer
)
RETURNS TABLE(result_staged_domains integer, result_remaining_domains bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, infra, pg_temp
AS $function$
DECLARE
    x record;
    n bigint;
    replay boolean;
    built integer := 0;
    eligible_domains integer;
BEGIN
    SELECT count(*)::integer INTO eligible_domains
    FROM infra.restore_manifest_v2_domain_snapshots
    WHERE run_id = p_run;

    IF eligible_domains = 0 OR p_limit NOT BETWEEN 1 AND eligible_domains THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'stage limit must be within this run eligible domain count';
    END IF;

    FOR x IN
        SELECT domain_ordinal
        FROM infra.restore_manifest_v2_domain_snapshots s
        WHERE run_id = p_run
          AND NOT EXISTS (
              SELECT 1 FROM infra.restore_manifest_v2_staged_domains d
              WHERE d.run_id = s.run_id
                AND d.domain_ordinal = s.domain_ordinal
          )
        ORDER BY domain_ordinal
        LIMIT p_limit
    LOOP
        SELECT result_staged_rows, result_replayed INTO n, replay
        FROM infra.stage_restore_manifest_v2_domain_v1(p_run, x.domain_ordinal);
        built := built + 1;
    END LOOP;

    RETURN QUERY SELECT built, (
        SELECT count(*)
        FROM infra.restore_manifest_v2_domain_snapshots s
        WHERE s.run_id = p_run
          AND NOT EXISTS (
              SELECT 1 FROM infra.restore_manifest_v2_staged_domains d
              WHERE d.run_id = s.run_id
                AND d.domain_ordinal = s.domain_ordinal
          )
    );
END
$function$;

CREATE OR REPLACE FUNCTION infra.mark_restore_candidate_v2(
    p_restore_run uuid, p_purpose text, p_backup_id varchar,
    p_backup_completed timestamptz, p_restore_started timestamptz,
    p_max_rpo bigint, p_max_rto bigint, p_chunk_size integer,
    p_reason text, p_evidence bytea, p_idempotency bytea
)
RETURNS TABLE(result_run_id uuid, result_disposition text,
              result_generation bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, infra, pg_temp
SET timezone = 'UTC' SET datestyle = 'ISO, YMD'
AS $function$
DECLARE
    u uuid; r infra.restore_manifest_v2_runs%ROWTYPE;
    d infra.runtime_disposition_v1%ROWTYPE; rpo bigint; rto bigint;
    dom record; cnt bigint; fp bytea;
BEGIN
    u := infra.require_restore_principal_v1('MARKER');
    SELECT * INTO d FROM infra.runtime_disposition_v1 WHERE singleton FOR UPDATE;
    fp := public.digest(convert_to(concat_ws('|', p_restore_run, p_purpose,
        p_backup_id, p_backup_completed, p_restore_started, p_max_rpo,
        p_max_rto, p_chunk_size, p_reason), 'UTF8') || p_evidence, 'sha256');
    SELECT * INTO r FROM infra.restore_manifest_v2_runs
    WHERE marker_user_id = u AND idempotency_key_sha256 = p_idempotency;
    IF FOUND THEN
        IF r.request_fingerprint_sha256 <> fp THEN
            RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='restore manifest v2 marker idempotency conflict';
        END IF;
        RETURN QUERY SELECT r.id, 'RESTORE_CANDIDATE'::text, r.resulting_generation;
        RETURN;
    END IF;
    IF d.disposition <> 'LIVE'
       OR p_purpose NOT IN ('PRODUCTION_RESTORE', 'ISOLATED_DR_DRILL')
       OR p_chunk_size NOT BETWEEN 2 AND 10000
       OR octet_length(p_evidence) <> 32
       OR octet_length(p_idempotency) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE='55000';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM infra.current_schema_version_v1()
        WHERE result_version = 51 AND NOT result_dirty
    ) THEN
        RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='clean schema 51 required';
    END IF;
    rpo := floor(extract(epoch FROM statement_timestamp() - p_backup_completed));
    rto := floor(extract(epoch FROM statement_timestamp() - p_restore_started));
    IF rpo < 0 OR rto < 0 OR p_restore_started < p_backup_completed
       OR rpo > p_max_rpo OR rto > p_max_rto
       OR char_length(p_reason) NOT BETWEEN 16 AND 512 THEN
        RAISE EXCEPTION USING ERRCODE='55000';
    END IF;
    UPDATE infra.runtime_disposition_v1
       SET disposition='RESTORE_CANDIDATE', generation=generation+1,
           changed_at=statement_timestamp()
     WHERE singleton RETURNING generation INTO d.generation;
    INSERT INTO infra.restore_manifest_v2_runs(
        id, restore_run_id, purpose, backup_id, marker_user_id,
        marker_login_role, backup_completed_at, restore_started_at,
        observed_rpo_seconds, observed_rto_seconds, maximum_rpo_seconds,
        maximum_rto_seconds, schema_version, chunk_size, reason,
        evidence_sha256, idempotency_key_sha256,
        request_fingerprint_sha256, resulting_generation)
    VALUES (p_restore_run, p_restore_run, p_purpose, p_backup_id, u,
        session_user, p_backup_completed, p_restore_started, rpo, rto,
        p_max_rpo, p_max_rto, 51, p_chunk_size, p_reason, p_evidence,
        p_idempotency, fp, d.generation) RETURNING * INTO r;
    FOR dom IN
        SELECT * FROM infra.restore_manifest_v2_domains
        WHERE included_from_schema_version <= r.schema_version ORDER BY ordinal
    LOOP
        EXECUTE format('SELECT count(*) FROM %s', dom.relation_name) INTO cnt;
        INSERT INTO infra.restore_manifest_v2_domain_snapshots
        VALUES (r.id, dom.ordinal, cnt,
            CASE WHEN cnt=0 THEN 0 ELSE (cnt+p_chunk_size-1)/p_chunk_size END,
            statement_timestamp());
    END LOOP;
    RETURN QUERY SELECT r.id, 'RESTORE_CANDIDATE'::text, d.generation;
END
$function$;

-- Backup owns no mutation capability, but must be able to include every new
-- manifest source relation in a physical/logical evidence capture.
GRANT SELECT ON TABLE
    chain.chain_finality_decision_policy_snapshots,
    payments.paid_reconciliation_scan_state,
    payments.payment_reconciliation_findings
TO w2cpay_backup;

RESET ROLE;
COMMIT;
