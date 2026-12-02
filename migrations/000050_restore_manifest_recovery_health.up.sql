-- V53: schema-versioned restore manifest domains and recovery health gates.
BEGIN;
SET ROLE w2cpay_table_owner;

ALTER TABLE infra.restore_manifest_v2_domains
  ADD COLUMN included_from_schema_version bigint NOT NULL DEFAULT 47
  CHECK (included_from_schema_version >= 47);

DROP TRIGGER restore_manifest_v2_domains_immutable ON infra.restore_manifest_v2_domains;
DROP TRIGGER restore_manifest_v2_domains_no_truncate ON infra.restore_manifest_v2_domains;
INSERT INTO infra.restore_manifest_v2_domains(ordinal,domain_name,relation_name,included_from_schema_version) VALUES
 (25,'discovery_recovery_principals','chain.chain_discovery_recovery_principals_v2',50),
 (26,'discovery_recovery_requests','chain.chain_discovery_recovery_requests_v2',50),
 (27,'discovery_recovery_decisions','chain.chain_discovery_recovery_decisions_v2',50),
 (28,'discovery_recovery_executions','chain.chain_discovery_recovery_executions_v2',50),
 (29,'discovery_recovery_audit','chain.chain_discovery_recovery_audit_v2',50);
CREATE TRIGGER restore_manifest_v2_domains_immutable BEFORE UPDATE OR DELETE ON infra.restore_manifest_v2_domains FOR EACH ROW EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation();
CREATE TRIGGER restore_manifest_v2_domains_no_truncate BEFORE TRUNCATE ON infra.restore_manifest_v2_domains EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation();

ALTER TABLE infra.restore_manifest_v2_runs DROP CONSTRAINT restore_manifest_v2_runs_schema_version_check;
ALTER TABLE infra.restore_manifest_v2_runs ADD CONSTRAINT restore_manifest_v2_runs_schema_version_check CHECK(schema_version IN(47,48,49,50));
ALTER TABLE infra.restore_manifest_v2_roots DROP CONSTRAINT restore_manifest_v2_roots_domain_count_check;
ALTER TABLE infra.restore_manifest_v2_roots ADD CONSTRAINT restore_manifest_v2_roots_domain_count_check CHECK(domain_count IN(24,29));

CREATE OR REPLACE FUNCTION infra.restore_manifest_v2_status_v1(p_run uuid)
RETURNS TABLE(result_run_id uuid,result_purpose text,result_disposition text,result_generation bigint,result_schema_version bigint,result_schema_dirty boolean,result_total_rows bigint,result_expected_chunks bigint,result_staged_domains bigint,result_built_chunks bigint,result_remaining_chunks bigint,result_root_sha256 bytea,result_verified boolean,result_approved boolean,result_manifest_state text,result_unresolved_activation_impacts bigint,result_unassessed_revocations bigint,result_approval_generation bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$DECLARE r infra.restore_manifest_v2_runs%ROWTYPE;sd bigint;dc bigint;bc bigint;er bigint;tr bigint;rh bytea;vf boolean;ap boolean;ag bigint;st text;uc bigint;rc bigint;d infra.runtime_disposition_v1%ROWTYPE;sv bigint;dirty boolean;BEGIN
 IF NOT (pg_has_role(session_user,'w2cpay_restore_marker','MEMBER') OR pg_has_role(session_user,'w2cpay_restore_verifier','MEMBER') OR pg_has_role(session_user,'w2cpay_restore_approver','MEMBER') OR pg_has_role(session_user,'w2cpay_restore_exporter','MEMBER') OR pg_has_role(session_user,'w2cpay_restore_drill_exporter','MEMBER')) THEN RAISE EXCEPTION USING ERRCODE='42501';END IF;
 SELECT * INTO STRICT r FROM infra.restore_manifest_v2_runs WHERE id=p_run;SELECT * INTO STRICT d FROM infra.runtime_disposition_v1 WHERE singleton;SELECT result_version,result_dirty INTO sv,dirty FROM infra.current_schema_version_v1();
 SELECT coalesce(sum(row_count),0),coalesce(sum(expected_chunk_count),0),count(*) INTO tr,er,dc FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id=p_run;SELECT count(*) INTO sd FROM infra.restore_manifest_v2_staged_domains WHERE run_id=p_run;SELECT count(*) INTO bc FROM infra.restore_manifest_v2_chunks WHERE run_id=p_run;SELECT root_sha256 INTO rh FROM infra.restore_manifest_v2_roots WHERE run_id=p_run;vf:=EXISTS(SELECT 1 FROM infra.restore_manifest_v2_verifications WHERE run_id=p_run);SELECT resulting_generation INTO ag FROM infra.restore_manifest_v2_approvals WHERE run_id=p_run;ap:=ag IS NOT NULL;
 st:=CASE WHEN ap THEN 'APPROVED' WHEN vf AND r.purpose='ISOLATED_DR_DRILL' THEN 'DRILL_VERIFIED' WHEN vf THEN 'VERIFIED' WHEN rh IS NOT NULL THEN 'COMPLETE' WHEN sd<dc OR bc<er THEN 'BUILDING' ELSE 'READY_TO_FINALIZE' END;
 SELECT c.result_unresolved_activation_impacts,c.result_unassessed_revocations INTO uc,rc FROM infra.restore_activation_clearance_v1() c;
 RETURN QUERY SELECT r.id,r.purpose::text,d.disposition::text,d.generation,sv,dirty,tr,er,sd,bc,greatest(0,er-bc),rh,vf,ap,st,uc,rc,ag;
END$$;

CREATE OR REPLACE FUNCTION infra.stage_restore_manifest_v2_next_v1(p_run uuid,p_limit integer)
RETURNS TABLE(result_staged_domains integer,result_remaining_domains bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$DECLARE x record;n bigint;replay boolean;built integer:=0;BEGIN
 IF p_limit NOT BETWEEN 1 AND 29 THEN RAISE EXCEPTION USING ERRCODE='22023';END IF;
 FOR x IN SELECT domain_ordinal FROM infra.restore_manifest_v2_domain_snapshots s WHERE run_id=p_run AND NOT EXISTS(SELECT 1 FROM infra.restore_manifest_v2_staged_domains d WHERE d.run_id=s.run_id AND d.domain_ordinal=s.domain_ordinal) ORDER BY domain_ordinal LIMIT p_limit LOOP SELECT result_staged_rows,result_replayed INTO n,replay FROM infra.stage_restore_manifest_v2_domain_v1(p_run,x.domain_ordinal);built:=built+1;END LOOP;
 RETURN QUERY SELECT built,(SELECT count(*) FROM infra.restore_manifest_v2_domain_snapshots s WHERE s.run_id=p_run)-(SELECT count(*) FROM infra.restore_manifest_v2_staged_domains d WHERE d.run_id=p_run);
END$$;

CREATE OR REPLACE FUNCTION infra.mark_restore_candidate_v2(p_restore_run uuid,p_purpose text,p_backup_id varchar,p_backup_completed timestamptz,p_restore_started timestamptz,p_max_rpo bigint,p_max_rto bigint,p_chunk_size integer,p_reason text,p_evidence bytea,p_idempotency bytea)
RETURNS TABLE(result_run_id uuid,result_disposition text,result_generation bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp SET timezone='UTC' SET datestyle='ISO, YMD' AS $$
DECLARE u uuid;r infra.restore_manifest_v2_runs%ROWTYPE;d infra.runtime_disposition_v1%ROWTYPE;rpo bigint;rto bigint;dom record;cnt bigint;fp bytea;BEGIN
 u:=infra.require_restore_principal_v1('MARKER');SELECT * INTO d FROM infra.runtime_disposition_v1 WHERE singleton FOR UPDATE;
 fp:=public.digest(convert_to(concat_ws('|',p_restore_run,p_purpose,p_backup_id,p_backup_completed,p_restore_started,p_max_rpo,p_max_rto,p_chunk_size,p_reason),'UTF8')||p_evidence,'sha256');
 SELECT * INTO r FROM infra.restore_manifest_v2_runs WHERE marker_user_id=u AND idempotency_key_sha256=p_idempotency;
 IF FOUND THEN IF r.request_fingerprint_sha256<>fp THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='restore manifest v2 marker idempotency conflict';END IF;RETURN QUERY SELECT r.id,'RESTORE_CANDIDATE'::text,r.resulting_generation;RETURN;END IF;
 IF d.disposition<>'LIVE' OR p_purpose NOT IN('PRODUCTION_RESTORE','ISOLATED_DR_DRILL') OR p_chunk_size NOT BETWEEN 2 AND 10000 OR octet_length(p_evidence)<>32 OR octet_length(p_idempotency)<>32 THEN RAISE EXCEPTION USING ERRCODE='55000';END IF;
 IF NOT EXISTS(SELECT 1 FROM infra.current_schema_version_v1() WHERE result_version=50 AND NOT result_dirty) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='clean schema 50 required';END IF;
 rpo:=floor(extract(epoch FROM statement_timestamp()-p_backup_completed));rto:=floor(extract(epoch FROM statement_timestamp()-p_restore_started));
 IF rpo<0 OR rto<0 OR p_restore_started<p_backup_completed OR rpo>p_max_rpo OR rto>p_max_rto OR char_length(p_reason) NOT BETWEEN 16 AND 512 THEN RAISE EXCEPTION USING ERRCODE='55000';END IF;
 UPDATE infra.runtime_disposition_v1 SET disposition='RESTORE_CANDIDATE',generation=generation+1,changed_at=statement_timestamp() WHERE singleton RETURNING generation INTO d.generation;
 INSERT INTO infra.restore_manifest_v2_runs(id,restore_run_id,purpose,backup_id,marker_user_id,marker_login_role,backup_completed_at,restore_started_at,observed_rpo_seconds,observed_rto_seconds,maximum_rpo_seconds,maximum_rto_seconds,schema_version,chunk_size,reason,evidence_sha256,idempotency_key_sha256,request_fingerprint_sha256,resulting_generation)
 VALUES(p_restore_run,p_restore_run,p_purpose,p_backup_id,u,session_user,p_backup_completed,p_restore_started,rpo,rto,p_max_rpo,p_max_rto,50,p_chunk_size,p_reason,p_evidence,p_idempotency,fp,d.generation) RETURNING * INTO r;
 FOR dom IN SELECT * FROM infra.restore_manifest_v2_domains WHERE included_from_schema_version<=r.schema_version ORDER BY ordinal LOOP EXECUTE format('SELECT count(*) FROM %s',dom.relation_name) INTO cnt;INSERT INTO infra.restore_manifest_v2_domain_snapshots VALUES(r.id,dom.ordinal,cnt,CASE WHEN cnt=0 THEN 0 ELSE (cnt+p_chunk_size-1)/p_chunk_size END,statement_timestamp());END LOOP;
 RETURN QUERY SELECT r.id,'RESTORE_CANDIDATE'::text,d.generation;
END$$;

CREATE OR REPLACE FUNCTION infra.finalize_restore_manifest_v2_v1(p_run uuid) RETURNS TABLE(result_root_id uuid,result_root_sha256 bytea,result_replayed boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$DECLARE u uuid;r infra.restore_manifest_v2_runs%ROWTYPE;rt infra.restore_manifest_v2_roots%ROWTYPE;missing bigint;rows bigint;chunks bigint;h bytea;eligible bigint;BEGIN
 u:=infra.require_restore_principal_v1('MARKER');SELECT * INTO STRICT r FROM infra.restore_manifest_v2_runs WHERE id=p_run;IF u<>r.marker_user_id OR session_user<>r.marker_login_role THEN RAISE EXCEPTION USING ERRCODE='42501';END IF;
 SELECT * INTO rt FROM infra.restore_manifest_v2_roots WHERE run_id=p_run;IF FOUND THEN RETURN QUERY SELECT rt.id,rt.root_sha256,true;RETURN;END IF;
 SELECT count(*) INTO eligible FROM infra.restore_manifest_v2_domains WHERE included_from_schema_version<=r.schema_version;
 SELECT count(*) INTO missing FROM infra.restore_manifest_v2_domain_snapshots s WHERE s.run_id=p_run AND (NOT EXISTS(SELECT 1 FROM infra.restore_manifest_v2_staged_domains d WHERE d.run_id=s.run_id AND d.domain_ordinal=s.domain_ordinal AND d.staged_row_count=s.row_count) OR (SELECT count(*) FROM infra.restore_manifest_v2_chunks c WHERE c.run_id=s.run_id AND c.domain_ordinal=s.domain_ordinal)<>s.expected_chunk_count OR (SELECT coalesce(sum(row_count),0) FROM infra.restore_manifest_v2_chunks c WHERE c.run_id=s.run_id AND c.domain_ordinal=s.domain_ordinal)<>s.row_count);IF missing<>0 OR (SELECT count(*) FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id=p_run)<>eligible THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='manifest v2 chunks incomplete';END IF;
 SELECT coalesce(sum(row_count),0),coalesce(sum(expected_chunk_count),0) INTO rows,chunks FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id=p_run;h:=infra.compute_restore_manifest_v2_root_v1(p_run);
 INSERT INTO infra.restore_manifest_v2_roots(run_id,domain_count,total_row_count,total_chunk_count,root_sha256) VALUES(p_run,eligible,rows,chunks,h) RETURNING * INTO rt;RETURN QUERY SELECT rt.id,h,false;
END$$;

CREATE OR REPLACE FUNCTION infra.verify_restore_manifest_v2_v1(p_run uuid,p_evidence bytea,p_idempotency bytea) RETURNS TABLE(result_verification_id uuid,result_root_sha256 bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp SET timezone='UTC' SET datestyle='ISO, YMD' AS $$DECLARE u uuid;r infra.restore_manifest_v2_runs%ROWTYPE;rt infra.restore_manifest_v2_roots%ROWTYPE;dom record;bad bigint;v infra.restore_manifest_v2_verifications%ROWTYPE;fp bytea;BEGIN
 u:=infra.require_restore_principal_v1('VERIFIER');SELECT * INTO STRICT r FROM infra.restore_manifest_v2_runs WHERE id=p_run;IF u=r.marker_user_id OR session_user=r.marker_login_role OR octet_length(p_evidence)<>32 OR octet_length(p_idempotency)<>32 THEN RAISE EXCEPTION USING ERRCODE='42501';END IF;SELECT * INTO STRICT rt FROM infra.restore_manifest_v2_roots WHERE run_id=p_run;fp:=public.digest(p_run::text::bytea||p_evidence,'sha256');
 SELECT * INTO v FROM infra.restore_manifest_v2_verifications WHERE verifier_user_id=u AND idempotency_key_sha256=p_idempotency;IF FOUND THEN IF v.request_fingerprint_sha256<>fp THEN RAISE EXCEPTION USING ERRCODE='23505';END IF;RETURN QUERY SELECT v.id,v.root_sha256;RETURN;END IF;
 FOR dom IN SELECT * FROM infra.restore_manifest_v2_domains WHERE included_from_schema_version<=r.schema_version ORDER BY ordinal LOOP
  EXECUTE format($q$WITH h AS(SELECT encode(public.digest(convert_to(to_jsonb(x)::text,'UTF8'),'sha256'),'hex')rh FROM %s x),n AS(SELECT row_number()OVER(ORDER BY rh)rn,decode(rh,'hex')sha FROM h),s AS(SELECT row_number rn,row_sha256 sha FROM infra.restore_manifest_v2_row_hashes WHERE run_id=$1 AND domain_ordinal=$2) SELECT count(*) FROM n FULL JOIN s USING(rn,sha) WHERE n.rn IS NULL OR s.rn IS NULL$q$,dom.relation_name) INTO bad USING p_run,dom.ordinal;
  IF bad<>0 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='manifest v2 staged rows differ from source';END IF;
 END LOOP;
 IF infra.compute_restore_manifest_v2_root_v1(p_run)<>rt.root_sha256 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='manifest v2 root mismatch';END IF;
 INSERT INTO infra.restore_manifest_v2_verifications(run_id,root_id,verifier_user_id,verifier_login_role,root_sha256,evidence_sha256,idempotency_key_sha256,request_fingerprint_sha256) VALUES(p_run,rt.id,u,session_user,rt.root_sha256,p_evidence,p_idempotency,fp) RETURNING * INTO v;RETURN QUERY SELECT v.id,rt.root_sha256;
END$$;

GRANT SELECT ON chain.chain_discovery_recovery_principals_v2 TO w2cpay_backup;

-- The release-health portion and COMMIT are appended by the coordinating task.
CREATE FUNCTION chain.production_recovery_health_v1()
RETURNS TABLE(result_status text,result_blocked_promotions bigint,result_active_requests bigint,result_approved_unexecuted bigint,result_expired_nonterminal bigint,result_abandoned_unprogressed bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$
DECLARE blocked bigint;active bigint;approved bigint;expired bigint;abandoned bigint;
BEGIN
 IF NOT pg_has_role(session_user,'w2cpay_restore_exporter','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='restore exporter capability required';END IF;
 SELECT count(*) INTO blocked FROM chain.chain_discovery_promotions_v1 WHERE status='BLOCKED';
 SELECT count(*) FILTER(WHERE expires_at>statement_timestamp()),count(*) FILTER(WHERE status='APPROVED' AND expires_at>statement_timestamp() AND NOT EXISTS(SELECT 1 FROM chain.chain_discovery_recovery_executions_v2 e WHERE e.request_id=r.id AND e.generation=r.generation)),count(*) FILTER(WHERE expires_at<=statement_timestamp()) INTO active,approved,expired FROM chain.chain_discovery_recovery_requests_v2 r WHERE status IN('PENDING_APPROVALS','APPROVED');
 SELECT count(*) INTO abandoned FROM chain.chain_discovery_recovery_requests_v2 r JOIN chain.chain_discovery_promotions_v1 oldp ON oldp.id=r.blocked_promotion_id WHERE r.status='EXECUTED' AND oldp.status='ABANDONED' AND NOT EXISTS(SELECT 1 FROM chain.chain_discovery_promotions_v1 fresh WHERE fresh.aggregation_id=r.replay_aggregation_id AND fresh.status='PROMOTED');
 RETURN QUERY SELECT CASE WHEN blocked=0 AND active=0 AND approved=0 AND expired=0 AND abandoned=0 THEN 'READY' ELSE 'BLOCKED' END,blocked,active,approved,expired,abandoned;
END$$;
REVOKE ALL ON FUNCTION chain.production_recovery_health_v1() FROM PUBLIC;
GRANT USAGE ON SCHEMA chain TO w2cpay_restore_exporter;
GRANT EXECUTE ON FUNCTION chain.production_recovery_health_v1() TO w2cpay_restore_exporter;
RESET ROLE;
COMMIT;
