-- Streaming/resumable restore manifest. V46/V1 evidence remains untouched.
BEGIN;
DO $$BEGIN IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='w2cpay_restore_drill_exporter') THEN CREATE ROLE w2cpay_restore_drill_exporter NOLOGIN;END IF;END$$;
SET ROLE w2cpay_table_owner;

CREATE TABLE infra.restore_manifest_v2_domains(
 ordinal smallint PRIMARY KEY CHECK(ordinal>0), domain_name varchar(64) NOT NULL UNIQUE,
 relation_name text NOT NULL UNIQUE CHECK(relation_name ~ '^[a-z_]+\.[a-z0-9_]+$')
);
INSERT INTO infra.restore_manifest_v2_domains VALUES
(1,'invoices','payments.invoices'),(2,'transactions','chain.blockchain_transactions'),(3,'scan_cursors','chain.chain_scan_cursors'),
(4,'discovery_windows','chain.chain_discovery_windows_v3'),(5,'discovery_observations','chain.chain_discovery_observations_v3'),
(6,'discovery_aggregations','chain.chain_discovery_aggregations_v3'),(7,'discovery_promotions','chain.chain_discovery_promotions_v1'),
(8,'transaction_provenance','chain.chain_discovery_transaction_provenance_v1'),(9,'finality_probes','chain.chain_finality_probe_states'),
(10,'finality_attestations','chain.chain_finality_attestations'),(11,'finality_decisions','chain.chain_finality_decisions'),
(12,'finality_evidence','chain.chain_finality_decision_evidence'),(13,'allocations','payments.payment_allocations'),
(14,'invoice_history','payments.invoice_status_history'),(15,'outbox','infra.outbox_events'),(16,'webhook_events','webhook.events'),
(17,'webhook_deliveries','webhook.deliveries'),(18,'webhook_attempts','webhook.delivery_attempts'),(19,'fulfillment_holds_and_acks','fulfillment.holds'),
(20,'activation_attestations','chain.chain_production_activation_attestations_v1'),(21,'activation_revocations','chain.chain_production_activation_revocations_v1'),
(22,'activation_impact_assessments','chain.chain_activation_impact_assessments_v1'),(23,'activation_impacted_transactions','chain.chain_activation_impacted_transactions_v1'),
(24,'activation_impacted_invoices','chain.chain_activation_impacted_invoices_v1');

CREATE TABLE infra.restore_manifest_v2_runs(
 id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),restore_run_id uuid NOT NULL UNIQUE,backup_id varchar(128) NOT NULL,
 purpose varchar(24) NOT NULL CHECK(purpose IN('PRODUCTION_RESTORE','ISOLATED_DR_DRILL')),
 marker_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,marker_login_role name NOT NULL,
 backup_completed_at timestamptz NOT NULL,restore_started_at timestamptz NOT NULL,marked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 observed_rpo_seconds bigint NOT NULL,observed_rto_seconds bigint NOT NULL,maximum_rpo_seconds bigint NOT NULL,maximum_rto_seconds bigint NOT NULL,
 schema_version bigint NOT NULL CHECK(schema_version=47),chunk_size integer NOT NULL CHECK(chunk_size BETWEEN 2 AND 10000),
 reason varchar(512) NOT NULL CHECK(char_length(reason) BETWEEN 16 AND 512),evidence_sha256 bytea NOT NULL CHECK(octet_length(evidence_sha256)=32),
 idempotency_key_sha256 bytea NOT NULL CHECK(octet_length(idempotency_key_sha256)=32),request_fingerprint_sha256 bytea NOT NULL CHECK(octet_length(request_fingerprint_sha256)=32),resulting_generation bigint NOT NULL,
 UNIQUE(marker_user_id,idempotency_key_sha256),CHECK(restore_started_at>=backup_completed_at),
 CHECK(observed_rpo_seconds BETWEEN 0 AND maximum_rpo_seconds),CHECK(observed_rto_seconds BETWEEN 0 AND maximum_rto_seconds)
);
CREATE TABLE infra.restore_manifest_v2_domain_snapshots(
 run_id uuid NOT NULL REFERENCES infra.restore_manifest_v2_runs(id) ON DELETE RESTRICT,domain_ordinal smallint NOT NULL REFERENCES infra.restore_manifest_v2_domains(ordinal),
 row_count bigint NOT NULL CHECK(row_count>=0),expected_chunk_count bigint NOT NULL CHECK(expected_chunk_count>=0),created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(run_id,domain_ordinal)
);
CREATE TABLE infra.restore_manifest_v2_row_hashes(
 run_id uuid NOT NULL,domain_ordinal smallint NOT NULL,row_number bigint NOT NULL CHECK(row_number>=1),row_sha256 bytea NOT NULL CHECK(octet_length(row_sha256)=32),
 PRIMARY KEY(run_id,domain_ordinal,row_number),FOREIGN KEY(run_id,domain_ordinal) REFERENCES infra.restore_manifest_v2_domain_snapshots(run_id,domain_ordinal) ON DELETE RESTRICT
);
CREATE TABLE infra.restore_manifest_v2_staged_domains(
 run_id uuid NOT NULL,domain_ordinal smallint NOT NULL,staged_row_count bigint NOT NULL CHECK(staged_row_count>=0),staged_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(run_id,domain_ordinal),FOREIGN KEY(run_id,domain_ordinal) REFERENCES infra.restore_manifest_v2_domain_snapshots(run_id,domain_ordinal) ON DELETE RESTRICT
);
CREATE TABLE infra.restore_manifest_v2_chunks(
 run_id uuid NOT NULL,domain_ordinal smallint NOT NULL,chunk_number bigint NOT NULL CHECK(chunk_number>=0),first_row_number bigint NOT NULL,
 last_row_number bigint NOT NULL,row_count integer NOT NULL CHECK(row_count>0),chunk_sha256 bytea NOT NULL CHECK(octet_length(chunk_sha256)=32),created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(run_id,domain_ordinal,chunk_number),FOREIGN KEY(run_id,domain_ordinal) REFERENCES infra.restore_manifest_v2_domain_snapshots(run_id,domain_ordinal) ON DELETE RESTRICT,
 CHECK(first_row_number>=1 AND last_row_number>=first_row_number AND last_row_number-first_row_number+1=row_count)
);
CREATE TABLE infra.restore_manifest_v2_roots(
 id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),run_id uuid NOT NULL UNIQUE REFERENCES infra.restore_manifest_v2_runs(id) ON DELETE RESTRICT,
 domain_count integer NOT NULL CHECK(domain_count=24),total_row_count bigint NOT NULL CHECK(total_row_count>=0),total_chunk_count bigint NOT NULL CHECK(total_chunk_count>=0),
 root_sha256 bytea NOT NULL CHECK(octet_length(root_sha256)=32),finalized_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
CREATE TABLE infra.restore_manifest_v2_verifications(
 id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),run_id uuid NOT NULL UNIQUE REFERENCES infra.restore_manifest_v2_runs(id) ON DELETE RESTRICT,
 root_id uuid NOT NULL UNIQUE REFERENCES infra.restore_manifest_v2_roots(id) ON DELETE RESTRICT,verifier_user_id uuid NOT NULL REFERENCES auth.users(id),verifier_login_role name NOT NULL,
 root_sha256 bytea NOT NULL CHECK(octet_length(root_sha256)=32),evidence_sha256 bytea NOT NULL CHECK(octet_length(evidence_sha256)=32),
 idempotency_key_sha256 bytea NOT NULL CHECK(octet_length(idempotency_key_sha256)=32),request_fingerprint_sha256 bytea NOT NULL CHECK(octet_length(request_fingerprint_sha256)=32),verified_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 UNIQUE(verifier_user_id,idempotency_key_sha256)
);
CREATE TABLE infra.restore_manifest_v2_approvals(
 id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),run_id uuid NOT NULL UNIQUE REFERENCES infra.restore_manifest_v2_runs(id) ON DELETE RESTRICT,
 verification_id uuid NOT NULL UNIQUE REFERENCES infra.restore_manifest_v2_verifications(id),approver_user_id uuid NOT NULL REFERENCES auth.users(id),approver_login_role name NOT NULL,
 reason varchar(512) NOT NULL CHECK(char_length(reason) BETWEEN 16 AND 512),evidence_sha256 bytea NOT NULL CHECK(octet_length(evidence_sha256)=32),
 idempotency_key_sha256 bytea NOT NULL CHECK(octet_length(idempotency_key_sha256)=32),request_fingerprint_sha256 bytea NOT NULL CHECK(octet_length(request_fingerprint_sha256)=32),
 resulting_generation bigint NOT NULL,approved_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE FUNCTION infra.reject_restore_manifest_v2_mutation() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$BEGIN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='restore manifest v2 evidence is append-only';END$$;
DO $do$ DECLARE n text;BEGIN FOREACH n IN ARRAY ARRAY['restore_manifest_v2_runs','restore_manifest_v2_domain_snapshots','restore_manifest_v2_row_hashes','restore_manifest_v2_staged_domains','restore_manifest_v2_chunks','restore_manifest_v2_roots','restore_manifest_v2_verifications','restore_manifest_v2_approvals'] LOOP
 EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON infra.%I FOR EACH ROW EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation()',n||'_immutable',n);
 EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON infra.%I EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation()',n||'_no_truncate',n);END LOOP;END$do$;
CREATE TRIGGER restore_manifest_v2_domains_immutable BEFORE UPDATE OR DELETE ON infra.restore_manifest_v2_domains FOR EACH ROW EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation();
CREATE TRIGGER restore_manifest_v2_domains_no_truncate BEFORE TRUNCATE ON infra.restore_manifest_v2_domains EXECUTE FUNCTION infra.reject_restore_manifest_v2_mutation();

CREATE FUNCTION infra.compute_restore_manifest_v2_chunk_v1(p_run uuid,p_domain smallint,p_chunk bigint,p_chunk_size integer)
RETURNS TABLE(result_first_row bigint,result_last_row bigint,result_row_count integer,result_chunk_sha256 bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp SET timezone='UTC' SET datestyle='ISO, YMD' AS $$
DECLARE lo bigint;hi bigint;n integer;h bytea;BEGIN
 IF p_chunk<0 OR p_chunk_size NOT BETWEEN 2 AND 10000 THEN RAISE EXCEPTION USING ERRCODE='22023';END IF;
 lo:=p_chunk*p_chunk_size+1;hi:=lo+p_chunk_size-1;
 SELECT min(row_number),max(row_number),count(*)::int,public.digest(convert_to(p_domain||':'||p_chunk||':'||coalesce(min(row_number),0)||':'||coalesce(max(row_number),0)||':'||count(*)||':'||coalesce(string_agg(encode(row_sha256,'hex'),'' ORDER BY row_number),''),'UTF8'),'sha256')
 INTO lo,hi,n,h FROM infra.restore_manifest_v2_row_hashes WHERE run_id=p_run AND domain_ordinal=p_domain AND row_number BETWEEN lo AND hi;
 RETURN QUERY SELECT lo,hi,n,h;
END$$;

CREATE FUNCTION infra.restore_manifest_v2_status_v1(p_run uuid)
RETURNS TABLE(result_run_id uuid,result_purpose text,result_disposition text,result_generation bigint,result_schema_version bigint,result_schema_dirty boolean,result_total_rows bigint,result_expected_chunks bigint,result_staged_domains bigint,result_built_chunks bigint,result_remaining_chunks bigint,result_root_sha256 bytea,result_verified boolean,result_approved boolean,result_manifest_state text,result_unresolved_activation_impacts bigint,result_unassessed_revocations bigint,result_approval_generation bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$DECLARE r infra.restore_manifest_v2_runs%ROWTYPE;sd bigint;bc bigint;er bigint;tr bigint;rh bytea;vf boolean;ap boolean;ag bigint;st text;uc bigint;rc bigint;d infra.runtime_disposition_v1%ROWTYPE;sv bigint;dirty boolean;BEGIN
 IF NOT (pg_has_role(session_user,'w2cpay_restore_marker','MEMBER') OR pg_has_role(session_user,'w2cpay_restore_verifier','MEMBER') OR pg_has_role(session_user,'w2cpay_restore_approver','MEMBER') OR pg_has_role(session_user,'w2cpay_restore_exporter','MEMBER') OR pg_has_role(session_user,'w2cpay_restore_drill_exporter','MEMBER')) THEN RAISE EXCEPTION USING ERRCODE='42501';END IF;
 SELECT * INTO STRICT r FROM infra.restore_manifest_v2_runs WHERE id=p_run;SELECT * INTO STRICT d FROM infra.runtime_disposition_v1 WHERE singleton;SELECT result_version,result_dirty INTO sv,dirty FROM infra.current_schema_version_v1();
 SELECT coalesce(sum(row_count),0),coalesce(sum(expected_chunk_count),0) INTO tr,er FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id=p_run;SELECT count(*) INTO sd FROM infra.restore_manifest_v2_staged_domains WHERE run_id=p_run;SELECT count(*) INTO bc FROM infra.restore_manifest_v2_chunks WHERE run_id=p_run;SELECT root_sha256 INTO rh FROM infra.restore_manifest_v2_roots WHERE run_id=p_run;vf:=EXISTS(SELECT 1 FROM infra.restore_manifest_v2_verifications WHERE run_id=p_run);SELECT resulting_generation INTO ag FROM infra.restore_manifest_v2_approvals WHERE run_id=p_run;ap:=ag IS NOT NULL;
 st:=CASE WHEN ap THEN 'APPROVED' WHEN vf AND r.purpose='ISOLATED_DR_DRILL' THEN 'DRILL_VERIFIED' WHEN vf THEN 'VERIFIED' WHEN rh IS NOT NULL THEN 'COMPLETE' WHEN sd<24 OR bc<er THEN 'BUILDING' ELSE 'READY_TO_FINALIZE' END;
 SELECT c.result_unresolved_activation_impacts,c.result_unassessed_revocations INTO uc,rc FROM infra.restore_activation_clearance_v1() c;
 RETURN QUERY SELECT r.id,r.purpose::text,d.disposition::text,d.generation,sv,dirty,tr,er,sd,bc,greatest(0,er-bc),rh,vf,ap,st,uc,rc,ag;
END$$;

CREATE FUNCTION infra.stage_restore_manifest_v2_domain_v1(p_run uuid,p_domain smallint)
RETURNS TABLE(result_staged_rows bigint,result_replayed boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp SET timezone='UTC' SET datestyle='ISO, YMD' AS $$
DECLARE u uuid;r infra.restore_manifest_v2_runs%ROWTYPE;s infra.restore_manifest_v2_domain_snapshots%ROWTYPE;rel text;n bigint;BEGIN
 u:=infra.require_restore_principal_v1('MARKER');SELECT * INTO STRICT r FROM infra.restore_manifest_v2_runs WHERE id=p_run;IF u<>r.marker_user_id OR session_user<>r.marker_login_role THEN RAISE EXCEPTION USING ERRCODE='42501';END IF;
 PERFORM 1 FROM infra.runtime_disposition_v1 WHERE singleton AND disposition='RESTORE_CANDIDATE' FOR SHARE;IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000';END IF;
 SELECT * INTO STRICT s FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id=p_run AND domain_ordinal=p_domain;
 SELECT staged_row_count INTO n FROM infra.restore_manifest_v2_staged_domains WHERE run_id=p_run AND domain_ordinal=p_domain;IF FOUND THEN RETURN QUERY SELECT n,true;RETURN;END IF;
 SELECT relation_name INTO STRICT rel FROM infra.restore_manifest_v2_domains WHERE ordinal=p_domain;
 EXECUTE format($q$INSERT INTO infra.restore_manifest_v2_row_hashes(run_id,domain_ordinal,row_number,row_sha256) SELECT $1,$2,row_number()OVER(ORDER BY rh),decode(rh,'hex') FROM(SELECT encode(public.digest(convert_to(to_jsonb(x)::text,'UTF8'),'sha256'),'hex')rh FROM %s x)q$q$,rel) USING p_run,p_domain;
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>s.row_count THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='source row count changed while staging';END IF;
 INSERT INTO infra.restore_manifest_v2_staged_domains VALUES(p_run,p_domain,n,statement_timestamp());RETURN QUERY SELECT n,false;
END$$;

CREATE FUNCTION infra.stage_restore_manifest_v2_next_v1(p_run uuid,p_limit integer)
RETURNS TABLE(result_staged_domains integer,result_remaining_domains bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$DECLARE x record;n bigint;replay boolean;built integer:=0;BEGIN
 IF p_limit NOT BETWEEN 1 AND 24 THEN RAISE EXCEPTION USING ERRCODE='22023';END IF;
 FOR x IN SELECT domain_ordinal FROM infra.restore_manifest_v2_domain_snapshots s WHERE run_id=p_run AND NOT EXISTS(SELECT 1 FROM infra.restore_manifest_v2_staged_domains d WHERE d.run_id=s.run_id AND d.domain_ordinal=s.domain_ordinal) ORDER BY domain_ordinal LIMIT p_limit LOOP SELECT result_staged_rows,result_replayed INTO n,replay FROM infra.stage_restore_manifest_v2_domain_v1(p_run,x.domain_ordinal);built:=built+1;END LOOP;
 RETURN QUERY SELECT built,24-(SELECT count(*) FROM infra.restore_manifest_v2_staged_domains WHERE run_id=p_run);
END$$;

CREATE FUNCTION infra.mark_restore_candidate_v2(p_restore_run uuid,p_purpose text,p_backup_id varchar,p_backup_completed timestamptz,p_restore_started timestamptz,p_max_rpo bigint,p_max_rto bigint,p_chunk_size integer,p_reason text,p_evidence bytea,p_idempotency bytea)
RETURNS TABLE(result_run_id uuid,result_disposition text,result_generation bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp SET timezone='UTC' SET datestyle='ISO, YMD' AS $$
DECLARE u uuid;r infra.restore_manifest_v2_runs%ROWTYPE;d infra.runtime_disposition_v1%ROWTYPE;rpo bigint;rto bigint;dom record;cnt bigint;fp bytea;BEGIN
 u:=infra.require_restore_principal_v1('MARKER');SELECT * INTO d FROM infra.runtime_disposition_v1 WHERE singleton FOR UPDATE;
 fp:=public.digest(convert_to(concat_ws('|',p_restore_run,p_purpose,p_backup_id,p_backup_completed,p_restore_started,p_max_rpo,p_max_rto,p_chunk_size,p_reason),'UTF8')||p_evidence,'sha256');
 SELECT * INTO r FROM infra.restore_manifest_v2_runs WHERE marker_user_id=u AND idempotency_key_sha256=p_idempotency;
 IF FOUND THEN IF r.request_fingerprint_sha256<>fp THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='restore manifest v2 marker idempotency conflict';END IF;RETURN QUERY SELECT r.id,'RESTORE_CANDIDATE'::text,r.resulting_generation;RETURN;END IF;
 IF d.disposition<>'LIVE' OR p_purpose NOT IN('PRODUCTION_RESTORE','ISOLATED_DR_DRILL') OR p_chunk_size NOT BETWEEN 2 AND 10000 OR octet_length(p_evidence)<>32 OR octet_length(p_idempotency)<>32 THEN RAISE EXCEPTION USING ERRCODE='55000';END IF;
 IF NOT EXISTS(SELECT 1 FROM infra.current_schema_version_v1() WHERE result_version=47 AND NOT result_dirty) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='clean schema 47 required';END IF;
 rpo:=floor(extract(epoch FROM statement_timestamp()-p_backup_completed));rto:=floor(extract(epoch FROM statement_timestamp()-p_restore_started));
 IF rpo<0 OR rto<0 OR p_restore_started<p_backup_completed OR rpo>p_max_rpo OR rto>p_max_rto OR char_length(p_reason) NOT BETWEEN 16 AND 512 THEN RAISE EXCEPTION USING ERRCODE='55000';END IF;
 UPDATE infra.runtime_disposition_v1 SET disposition='RESTORE_CANDIDATE',generation=generation+1,changed_at=statement_timestamp() WHERE singleton RETURNING generation INTO d.generation;
 INSERT INTO infra.restore_manifest_v2_runs(id,restore_run_id,purpose,backup_id,marker_user_id,marker_login_role,backup_completed_at,restore_started_at,observed_rpo_seconds,observed_rto_seconds,maximum_rpo_seconds,maximum_rto_seconds,schema_version,chunk_size,reason,evidence_sha256,idempotency_key_sha256,request_fingerprint_sha256,resulting_generation)
 VALUES(p_restore_run,p_restore_run,p_purpose,p_backup_id,u,session_user,p_backup_completed,p_restore_started,rpo,rto,p_max_rpo,p_max_rto,47,p_chunk_size,p_reason,p_evidence,p_idempotency,fp,d.generation) RETURNING * INTO r;
 FOR dom IN SELECT * FROM infra.restore_manifest_v2_domains ORDER BY ordinal LOOP EXECUTE format('SELECT count(*) FROM %s',dom.relation_name) INTO cnt;INSERT INTO infra.restore_manifest_v2_domain_snapshots VALUES(r.id,dom.ordinal,cnt,CASE WHEN cnt=0 THEN 0 ELSE (cnt+p_chunk_size-1)/p_chunk_size END,statement_timestamp());END LOOP;
 RETURN QUERY SELECT r.id,'RESTORE_CANDIDATE'::text,d.generation;
END$$;

CREATE FUNCTION infra.build_restore_manifest_v2_next_v1(p_run uuid,p_limit integer)
RETURNS TABLE(result_built integer,result_remaining bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$
DECLARE x record;built integer:=0;dummy bytea;replay boolean;BEGIN
 IF p_limit NOT BETWEEN 1 AND 1000 THEN RAISE EXCEPTION USING ERRCODE='22023';END IF;
 FOR x IN SELECT s.domain_ordinal,g.n chunk_number FROM infra.restore_manifest_v2_domain_snapshots s CROSS JOIN LATERAL generate_series(0,s.expected_chunk_count-1) g(n) WHERE s.run_id=p_run AND NOT EXISTS(SELECT 1 FROM infra.restore_manifest_v2_chunks c WHERE c.run_id=s.run_id AND c.domain_ordinal=s.domain_ordinal AND c.chunk_number=g.n) ORDER BY s.domain_ordinal,g.n LIMIT p_limit LOOP
  SELECT result_chunk_sha256,result_replayed INTO dummy,replay FROM infra.build_restore_manifest_v2_chunk_v1(p_run,x.domain_ordinal,x.chunk_number);built:=built+1;
 END LOOP;
 RETURN QUERY SELECT built,((SELECT coalesce(sum(s.expected_chunk_count),0) FROM infra.restore_manifest_v2_domain_snapshots s WHERE s.run_id=p_run)-(SELECT count(*) FROM infra.restore_manifest_v2_chunks c WHERE c.run_id=p_run))::bigint;
END$$;

CREATE FUNCTION infra.build_restore_manifest_v2_chunk_v1(p_run uuid,p_domain smallint,p_chunk bigint)
RETURNS TABLE(result_chunk_sha256 bytea,result_replayed boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$
DECLARE u uuid;r infra.restore_manifest_v2_runs%ROWTYPE;s infra.restore_manifest_v2_domain_snapshots%ROWTYPE;c infra.restore_manifest_v2_chunks%ROWTYPE;f bigint;l bigint;n integer;h bytea;BEGIN
 u:=infra.require_restore_principal_v1('MARKER');SELECT * INTO STRICT r FROM infra.restore_manifest_v2_runs WHERE id=p_run;IF u<>r.marker_user_id OR session_user<>r.marker_login_role THEN RAISE EXCEPTION USING ERRCODE='42501';END IF;
 PERFORM 1 FROM infra.runtime_disposition_v1 WHERE singleton AND disposition='RESTORE_CANDIDATE' FOR SHARE;IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000';END IF;
 SELECT * INTO STRICT s FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id=p_run AND domain_ordinal=p_domain;IF p_chunk<0 OR p_chunk>=s.expected_chunk_count THEN RAISE EXCEPTION USING ERRCODE='22023';END IF;
 SELECT * INTO c FROM infra.restore_manifest_v2_chunks WHERE run_id=p_run AND domain_ordinal=p_domain AND chunk_number=p_chunk;IF FOUND THEN RETURN QUERY SELECT c.chunk_sha256,true;RETURN;END IF;
 IF NOT EXISTS(SELECT 1 FROM infra.restore_manifest_v2_staged_domains WHERE run_id=p_run AND domain_ordinal=p_domain) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='domain not staged';END IF;
 SELECT * INTO f,l,n,h FROM infra.compute_restore_manifest_v2_chunk_v1(p_run,p_domain,p_chunk,r.chunk_size);IF n=0 THEN RAISE EXCEPTION USING ERRCODE='55000';END IF;
 INSERT INTO infra.restore_manifest_v2_chunks VALUES(p_run,p_domain,p_chunk,f,l,n,h,statement_timestamp());RETURN QUERY SELECT h,false;
END$$;

CREATE FUNCTION infra.compute_restore_manifest_v2_root_v1(p_run uuid) RETURNS bytea LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$
DECLARE h bytea:=public.digest(convert_to('W2CPAY-RESTORE-MANIFEST-V2','UTF8'),'sha256');s record;c record;BEGIN
 FOR s IN SELECT domain_ordinal,row_count,expected_chunk_count FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id=p_run ORDER BY domain_ordinal LOOP
  h:=public.digest(h||convert_to('DOMAIN','UTF8')||int2send(s.domain_ordinal)||int8send(s.row_count)||int8send(s.expected_chunk_count),'sha256');
  FOR c IN SELECT chunk_number,row_count,chunk_sha256 FROM infra.restore_manifest_v2_chunks WHERE run_id=p_run AND domain_ordinal=s.domain_ordinal ORDER BY chunk_number LOOP h:=public.digest(h||convert_to('CHUNK','UTF8')||int8send(c.chunk_number)||int4send(c.row_count)||c.chunk_sha256,'sha256');END LOOP;
 END LOOP;RETURN h;END$$;

CREATE FUNCTION infra.finalize_restore_manifest_v2_v1(p_run uuid) RETURNS TABLE(result_root_id uuid,result_root_sha256 bytea,result_replayed boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$DECLARE u uuid;r infra.restore_manifest_v2_runs%ROWTYPE;rt infra.restore_manifest_v2_roots%ROWTYPE;missing bigint;rows bigint;chunks bigint;h bytea;BEGIN
 u:=infra.require_restore_principal_v1('MARKER');SELECT * INTO STRICT r FROM infra.restore_manifest_v2_runs WHERE id=p_run;IF u<>r.marker_user_id OR session_user<>r.marker_login_role THEN RAISE EXCEPTION USING ERRCODE='42501';END IF;
 SELECT * INTO rt FROM infra.restore_manifest_v2_roots WHERE run_id=p_run;IF FOUND THEN RETURN QUERY SELECT rt.id,rt.root_sha256,true;RETURN;END IF;
 SELECT count(*) INTO missing FROM infra.restore_manifest_v2_domain_snapshots s WHERE s.run_id=p_run AND (NOT EXISTS(SELECT 1 FROM infra.restore_manifest_v2_staged_domains d WHERE d.run_id=s.run_id AND d.domain_ordinal=s.domain_ordinal AND d.staged_row_count=s.row_count) OR (SELECT count(*) FROM infra.restore_manifest_v2_chunks c WHERE c.run_id=s.run_id AND c.domain_ordinal=s.domain_ordinal)<>s.expected_chunk_count OR (SELECT coalesce(sum(row_count),0) FROM infra.restore_manifest_v2_chunks c WHERE c.run_id=s.run_id AND c.domain_ordinal=s.domain_ordinal)<>s.row_count);IF missing<>0 OR (SELECT count(*) FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id=p_run)<>24 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='manifest v2 chunks incomplete';END IF;
 SELECT sum(row_count),sum(expected_chunk_count) INTO rows,chunks FROM infra.restore_manifest_v2_domain_snapshots WHERE run_id=p_run;h:=infra.compute_restore_manifest_v2_root_v1(p_run);
 INSERT INTO infra.restore_manifest_v2_roots(run_id,domain_count,total_row_count,total_chunk_count,root_sha256) VALUES(p_run,24,rows,chunks,h) RETURNING * INTO rt;RETURN QUERY SELECT rt.id,h,false;
END$$;

CREATE FUNCTION infra.verify_restore_manifest_v2_v1(p_run uuid,p_evidence bytea,p_idempotency bytea) RETURNS TABLE(result_verification_id uuid,result_root_sha256 bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp SET timezone='UTC' SET datestyle='ISO, YMD' AS $$DECLARE u uuid;r infra.restore_manifest_v2_runs%ROWTYPE;rt infra.restore_manifest_v2_roots%ROWTYPE;dom record;bad bigint;v infra.restore_manifest_v2_verifications%ROWTYPE;fp bytea;BEGIN
 u:=infra.require_restore_principal_v1('VERIFIER');SELECT * INTO STRICT r FROM infra.restore_manifest_v2_runs WHERE id=p_run;IF u=r.marker_user_id OR session_user=r.marker_login_role OR octet_length(p_evidence)<>32 OR octet_length(p_idempotency)<>32 THEN RAISE EXCEPTION USING ERRCODE='42501';END IF;SELECT * INTO STRICT rt FROM infra.restore_manifest_v2_roots WHERE run_id=p_run;fp:=public.digest(p_run::text::bytea||p_evidence,'sha256');
 SELECT * INTO v FROM infra.restore_manifest_v2_verifications WHERE verifier_user_id=u AND idempotency_key_sha256=p_idempotency;IF FOUND THEN IF v.request_fingerprint_sha256<>fp THEN RAISE EXCEPTION USING ERRCODE='23505';END IF;RETURN QUERY SELECT v.id,v.root_sha256;RETURN;END IF;
 FOR dom IN SELECT * FROM infra.restore_manifest_v2_domains ORDER BY ordinal LOOP
  EXECUTE format($q$WITH h AS(SELECT encode(public.digest(convert_to(to_jsonb(x)::text,'UTF8'),'sha256'),'hex')rh FROM %s x),n AS(SELECT row_number()OVER(ORDER BY rh)rn,decode(rh,'hex')sha FROM h),s AS(SELECT row_number rn,row_sha256 sha FROM infra.restore_manifest_v2_row_hashes WHERE run_id=$1 AND domain_ordinal=$2) SELECT count(*) FROM n FULL JOIN s USING(rn,sha) WHERE n.rn IS NULL OR s.rn IS NULL$q$,dom.relation_name) INTO bad USING p_run,dom.ordinal;
  IF bad<>0 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='manifest v2 staged rows differ from source';END IF;
 END LOOP;
 IF infra.compute_restore_manifest_v2_root_v1(p_run)<>rt.root_sha256 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='manifest v2 root mismatch';END IF;
 INSERT INTO infra.restore_manifest_v2_verifications(run_id,root_id,verifier_user_id,verifier_login_role,root_sha256,evidence_sha256,idempotency_key_sha256,request_fingerprint_sha256) VALUES(p_run,rt.id,u,session_user,rt.root_sha256,p_evidence,p_idempotency,fp) RETURNING * INTO v;RETURN QUERY SELECT v.id,rt.root_sha256;
END$$;

CREATE FUNCTION infra.approve_restore_manifest_v2_v1(p_run uuid,p_verification uuid,p_reason text,p_evidence bytea,p_idempotency bytea) RETURNS TABLE(result_approval_id uuid,result_disposition text,result_generation bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$DECLARE u uuid;r infra.restore_manifest_v2_runs%ROWTYPE;v infra.restore_manifest_v2_verifications%ROWTYPE;uc bigint;rc bigint;g bigint;a infra.restore_manifest_v2_approvals%ROWTYPE;fp bytea;BEGIN
 u:=infra.require_restore_principal_v1('APPROVER');SELECT * INTO STRICT r FROM infra.restore_manifest_v2_runs WHERE id=p_run;SELECT * INTO STRICT v FROM infra.restore_manifest_v2_verifications WHERE id=p_verification AND run_id=p_run;IF u IN(r.marker_user_id,v.verifier_user_id) OR session_user IN(r.marker_login_role,v.verifier_login_role) OR char_length(p_reason) NOT BETWEEN 16 AND 512 OR octet_length(p_evidence)<>32 THEN RAISE EXCEPTION USING ERRCODE='42501';END IF;
 IF r.purpose<>'PRODUCTION_RESTORE' OR octet_length(p_idempotency)<>32 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='DR drill manifests cannot be promoted';END IF;fp:=public.digest(convert_to(p_run::text||p_verification::text||p_reason,'UTF8')||p_evidence,'sha256');
 SELECT * INTO a FROM infra.restore_manifest_v2_approvals WHERE approver_user_id=u AND idempotency_key_sha256=p_idempotency;IF FOUND THEN IF a.request_fingerprint_sha256<>fp THEN RAISE EXCEPTION USING ERRCODE='23505';END IF;RETURN QUERY SELECT a.id,'LIVE'::text,a.resulting_generation;RETURN;END IF;
 PERFORM 1 FROM infra.runtime_disposition_v1 WHERE singleton AND disposition='RESTORE_CANDIDATE' FOR UPDATE;IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM infra.current_schema_version_v1() WHERE result_version=47 AND NOT result_dirty) THEN RAISE EXCEPTION USING ERRCODE='55000';END IF;
 SELECT result_unresolved_activation_impacts,result_unassessed_revocations INTO uc,rc FROM infra.restore_activation_clearance_v1();IF uc<>0 OR rc<>0 THEN RAISE EXCEPTION USING ERRCODE='55000';END IF;
 IF infra.compute_restore_manifest_v2_root_v1(p_run)<>v.root_sha256 THEN RAISE EXCEPTION USING ERRCODE='55000';END IF;
 UPDATE infra.runtime_disposition_v1 SET disposition='LIVE',generation=generation+1,changed_at=statement_timestamp() WHERE singleton RETURNING generation INTO g;
 INSERT INTO infra.restore_manifest_v2_approvals(run_id,verification_id,approver_user_id,approver_login_role,reason,evidence_sha256,idempotency_key_sha256,request_fingerprint_sha256,resulting_generation) VALUES(p_run,p_verification,u,session_user,p_reason,p_evidence,p_idempotency,fp,g) RETURNING * INTO a;RETURN QUERY SELECT a.id,'LIVE'::text,g;
END$$;

REVOKE ALL ON infra.restore_manifest_v2_domains,infra.restore_manifest_v2_runs,infra.restore_manifest_v2_domain_snapshots,infra.restore_manifest_v2_row_hashes,infra.restore_manifest_v2_staged_domains,infra.restore_manifest_v2_chunks,infra.restore_manifest_v2_roots,infra.restore_manifest_v2_verifications,infra.restore_manifest_v2_approvals FROM PUBLIC;
REVOKE ALL ON FUNCTION infra.compute_restore_manifest_v2_chunk_v1(uuid,smallint,bigint,integer),infra.mark_restore_candidate_v2(uuid,text,varchar,timestamptz,timestamptz,bigint,bigint,integer,text,bytea,bytea),infra.stage_restore_manifest_v2_domain_v1(uuid,smallint),infra.stage_restore_manifest_v2_next_v1(uuid,integer),infra.build_restore_manifest_v2_chunk_v1(uuid,smallint,bigint),infra.build_restore_manifest_v2_next_v1(uuid,integer),infra.compute_restore_manifest_v2_root_v1(uuid),infra.finalize_restore_manifest_v2_v1(uuid),infra.verify_restore_manifest_v2_v1(uuid,bytea,bytea),infra.approve_restore_manifest_v2_v1(uuid,uuid,text,bytea,bytea),infra.restore_manifest_v2_status_v1(uuid) FROM PUBLIC;
GRANT USAGE ON SCHEMA infra TO w2cpay_restore_drill_exporter;
GRANT EXECUTE ON FUNCTION infra.mark_restore_candidate_v2(uuid,text,varchar,timestamptz,timestamptz,bigint,bigint,integer,text,bytea,bytea),infra.stage_restore_manifest_v2_domain_v1(uuid,smallint),infra.stage_restore_manifest_v2_next_v1(uuid,integer),infra.build_restore_manifest_v2_chunk_v1(uuid,smallint,bigint),infra.build_restore_manifest_v2_next_v1(uuid,integer),infra.finalize_restore_manifest_v2_v1(uuid),infra.restore_manifest_v2_status_v1(uuid) TO w2cpay_restore_marker;
GRANT EXECUTE ON FUNCTION infra.verify_restore_manifest_v2_v1(uuid,bytea,bytea),infra.restore_manifest_v2_status_v1(uuid) TO w2cpay_restore_verifier;
GRANT EXECUTE ON FUNCTION infra.approve_restore_manifest_v2_v1(uuid,uuid,text,bytea,bytea),infra.restore_manifest_v2_status_v1(uuid) TO w2cpay_restore_approver;
GRANT EXECUTE ON FUNCTION infra.restore_manifest_v2_status_v1(uuid) TO w2cpay_restore_exporter;
GRANT EXECUTE ON FUNCTION infra.restore_manifest_v2_status_v1(uuid) TO w2cpay_restore_drill_exporter;
RESET ROLE;COMMIT;
