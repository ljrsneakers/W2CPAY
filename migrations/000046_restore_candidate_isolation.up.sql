-- A restored database is evidence, not a production runtime.  Restores must be
-- explicitly marked, independently verified, and independently approved before
-- any money-path mutation can resume.
BEGIN;

DO $do$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_restore_marker') THEN CREATE ROLE w2cpay_restore_marker NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_restore_verifier') THEN CREATE ROLE w2cpay_restore_verifier NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_restore_approver') THEN CREATE ROLE w2cpay_restore_approver NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_restore_exporter') THEN CREATE ROLE w2cpay_restore_exporter NOLOGIN; END IF;
END $do$;

DO $do$ BEGIN
 IF to_regclass('public.schema_migrations') IS NOT NULL THEN GRANT SELECT ON public.schema_migrations TO w2cpay_table_owner; END IF;
END $do$;

SET ROLE w2cpay_table_owner;

CREATE TABLE infra.runtime_disposition_v1(
  singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
  disposition varchar(24) NOT NULL CHECK(disposition IN('LIVE','RESTORE_CANDIDATE')),
  generation bigint NOT NULL CHECK(generation>=1),
  changed_at timestamptz NOT NULL,
  CHECK(disposition<>'LIVE' OR generation>=1)
);
INSERT INTO infra.runtime_disposition_v1(singleton,disposition,generation,changed_at)
VALUES(true,'LIVE',1,statement_timestamp());

CREATE TABLE infra.restore_principals_v1(
  login_role_name name PRIMARY KEY,
  user_id uuid NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE RESTRICT,
  duty varchar(16) NOT NULL CHECK(duty IN('MARKER','VERIFIER','APPROVER')),
  identity_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(identity_sha256)=32),
  status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK(status IN('ACTIVE','DISABLED','REVOKED')),
  created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
  CHECK(updated_at>=created_at), UNIQUE(user_id,duty), UNIQUE(login_role_name,duty)
);

CREATE TABLE infra.restore_markers_v1(
  id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
  restore_run_id uuid NOT NULL UNIQUE,
  backup_id varchar(128) NOT NULL CHECK(backup_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{7,127}$'),
  marker_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  marker_login_role name NOT NULL,
  backup_completed_at timestamptz NOT NULL,
  restore_started_at timestamptz NOT NULL,
  marked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
  observed_rpo_seconds bigint NOT NULL CHECK(observed_rpo_seconds>=0),
  observed_rto_seconds bigint NOT NULL CHECK(observed_rto_seconds>=0),
  maximum_rpo_seconds bigint NOT NULL CHECK(maximum_rpo_seconds BETWEEN 1 AND 604800),
  maximum_rto_seconds bigint NOT NULL CHECK(maximum_rto_seconds BETWEEN 1 AND 604800),
  schema_version bigint NOT NULL,
  manifest jsonb NOT NULL,
  manifest_sha256 bytea NOT NULL CHECK(octet_length(manifest_sha256)=32),
  reason varchar(512) NOT NULL CHECK(char_length(reason) BETWEEN 16 AND 512),
  evidence_sha256 bytea NOT NULL CHECK(octet_length(evidence_sha256)=32),
  idempotency_key_sha256 bytea NOT NULL CHECK(octet_length(idempotency_key_sha256)=32),
  resulting_generation bigint NOT NULL CHECK(resulting_generation>=2),
  UNIQUE(marker_user_id,idempotency_key_sha256),
  CHECK(restore_started_at>=backup_completed_at AND marked_at>=restore_started_at),
  CHECK(observed_rpo_seconds<=maximum_rpo_seconds AND observed_rto_seconds<=maximum_rto_seconds)
);

CREATE TABLE infra.restore_verifications_v1(
  id uuid PRIMARY KEY DEFAULT infra.uuid_v7(), marker_id uuid NOT NULL UNIQUE REFERENCES infra.restore_markers_v1(id) ON DELETE RESTRICT,
  verifier_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT, verifier_login_role name NOT NULL,
  schema_version bigint NOT NULL, manifest jsonb NOT NULL, manifest_sha256 bytea NOT NULL CHECK(octet_length(manifest_sha256)=32),
  evidence_sha256 bytea NOT NULL CHECK(octet_length(evidence_sha256)=32), idempotency_key_sha256 bytea NOT NULL CHECK(octet_length(idempotency_key_sha256)=32),
  request_fingerprint_sha256 bytea NOT NULL CHECK(octet_length(request_fingerprint_sha256)=32), verified_at timestamptz NOT NULL DEFAULT statement_timestamp(),
  UNIQUE(verifier_user_id,idempotency_key_sha256)
);
CREATE TABLE infra.restore_approvals_v1(
  id uuid PRIMARY KEY DEFAULT infra.uuid_v7(), marker_id uuid NOT NULL UNIQUE REFERENCES infra.restore_markers_v1(id) ON DELETE RESTRICT,
  verification_id uuid NOT NULL UNIQUE REFERENCES infra.restore_verifications_v1(id) ON DELETE RESTRICT,
  approver_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT, approver_login_role name NOT NULL,
  reason varchar(512) NOT NULL CHECK(char_length(reason) BETWEEN 16 AND 512), evidence_sha256 bytea NOT NULL CHECK(octet_length(evidence_sha256)=32),
  idempotency_key_sha256 bytea NOT NULL CHECK(octet_length(idempotency_key_sha256)=32), request_fingerprint_sha256 bytea NOT NULL CHECK(octet_length(request_fingerprint_sha256)=32),
  approved_at timestamptz NOT NULL DEFAULT statement_timestamp(), resulting_generation bigint NOT NULL CHECK(resulting_generation>=2),
  UNIQUE(approver_user_id,idempotency_key_sha256)
);

CREATE FUNCTION infra.reject_restore_fact_mutation_v1() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='restore evidence is append-only'; END$$;
CREATE TRIGGER restore_markers_immutable BEFORE UPDATE OR DELETE ON infra.restore_markers_v1 FOR EACH ROW EXECUTE FUNCTION infra.reject_restore_fact_mutation_v1();
CREATE TRIGGER restore_verifications_immutable BEFORE UPDATE OR DELETE ON infra.restore_verifications_v1 FOR EACH ROW EXECUTE FUNCTION infra.reject_restore_fact_mutation_v1();
CREATE TRIGGER restore_approvals_immutable BEFORE UPDATE OR DELETE ON infra.restore_approvals_v1 FOR EACH ROW EXECUTE FUNCTION infra.reject_restore_fact_mutation_v1();
CREATE TRIGGER restore_markers_no_truncate BEFORE TRUNCATE ON infra.restore_markers_v1 EXECUTE FUNCTION infra.reject_restore_fact_mutation_v1();
CREATE TRIGGER restore_verifications_no_truncate BEFORE TRUNCATE ON infra.restore_verifications_v1 EXECUTE FUNCTION infra.reject_restore_fact_mutation_v1();
CREATE TRIGGER restore_approvals_no_truncate BEFORE TRUNCATE ON infra.restore_approvals_v1 EXECUTE FUNCTION infra.reject_restore_fact_mutation_v1();

CREATE FUNCTION infra.guard_restore_principal_v1() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$
BEGIN
 IF TG_OP IN('DELETE','TRUNCATE') THEN RAISE EXCEPTION USING ERRCODE='42501'; END IF;
 IF TG_OP='INSERT' AND (EXISTS(SELECT 1 FROM infra.restore_principals_v1 p WHERE p.login_role_name=NEW.login_role_name OR p.user_id=NEW.user_id)
   OR EXISTS(SELECT 1 FROM chain.chain_activation_principals_v1 p WHERE p.login_role_name=NEW.login_role_name OR p.user_id=NEW.user_id)
   OR EXISTS(SELECT 1 FROM chain.chain_activation_impact_principals_v1 p WHERE p.login_role_name=NEW.login_role_name OR p.user_id=NEW.user_id)
   OR EXISTS(SELECT 1 FROM chain.chain_activation_revoker_bindings_v1 p WHERE p.login_role_name=NEW.login_role_name OR p.user_id=NEW.user_id)) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='restore duty conflicts with an existing security duty'; END IF;
 IF TG_OP='UPDATE' AND (ROW(NEW.login_role_name,NEW.user_id,NEW.duty,NEW.identity_sha256,NEW.created_at) IS DISTINCT FROM ROW(OLD.login_role_name,OLD.user_id,OLD.duty,OLD.identity_sha256,OLD.created_at) OR NEW.status=OLD.status OR NOT((OLD.status='ACTIVE' AND NEW.status IN('DISABLED','REVOKED')) OR (OLD.status='DISABLED' AND NEW.status='REVOKED'))) THEN RAISE EXCEPTION USING ERRCODE='42501'; END IF;
 RETURN NEW;
END$$;
CREATE TRIGGER restore_principal_guard BEFORE INSERT OR UPDATE OR DELETE ON infra.restore_principals_v1 FOR EACH ROW EXECUTE FUNCTION infra.guard_restore_principal_v1();

CREATE FUNCTION infra.guard_security_duty_against_restore_v1() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$
DECLARE j jsonb:=to_jsonb(NEW); l name; u uuid; BEGIN
 l:=coalesce(j->>'login_role_name',j->>'assessor_login_role',j->>'approver_login_role');
 u:=coalesce((j->>'user_id')::uuid,(j->>'assessor_user_id')::uuid,(j->>'approver_user_id')::uuid,(j->>'revoker_user_id')::uuid);
 IF EXISTS(SELECT 1 FROM infra.restore_principals_v1 p WHERE (l IS NOT NULL AND p.login_role_name=l) OR (u IS NOT NULL AND p.user_id=u)) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='security duty conflicts with restore principal'; END IF; RETURN NEW;
END$$;
CREATE TRIGGER activation_principal_restore_separation BEFORE INSERT OR UPDATE ON chain.chain_activation_principals_v1 FOR EACH ROW EXECUTE FUNCTION infra.guard_security_duty_against_restore_v1();
CREATE TRIGGER impact_principal_restore_separation BEFORE INSERT OR UPDATE ON chain.chain_activation_impact_principals_v1 FOR EACH ROW EXECUTE FUNCTION infra.guard_security_duty_against_restore_v1();
CREATE TRIGGER revoker_restore_separation BEFORE INSERT OR UPDATE ON chain.chain_activation_revoker_bindings_v1 FOR EACH ROW EXECUTE FUNCTION infra.guard_security_duty_against_restore_v1();

CREATE FUNCTION infra.assert_runtime_live_v1() RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$
DECLARE d text; BEGIN
 -- The share lock lasts until transaction end.  Marker/promotion take UPDATE,
 -- forming a real serialization fence against already-running workers.
 SELECT disposition INTO STRICT d FROM infra.runtime_disposition_v1 WHERE singleton FOR SHARE;
 IF d<>'LIVE' THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='database is a restore candidate; money path is fenced'; END IF;
END$$;

CREATE FUNCTION infra.guard_money_path_disposition_v1() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$
BEGIN PERFORM infra.assert_runtime_live_v1(); RETURN NULL; END$$;

CREATE FUNCTION infra.restore_table_fingerprint_v1(p_table regclass) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' SET datestyle='ISO, YMD' AS $$
DECLARE n bigint; h text; BEGIN
 EXECUTE format('SELECT count(*) FROM %s',p_table) INTO n;
 IF n>1000000 THEN RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='restore manifest domain exceeds v1 one-million-row bound'; END IF;
 EXECUTE format('SELECT count(*), encode(public.digest(convert_to(coalesce(string_agg(encode(public.digest(convert_to(to_jsonb(x)::text,''UTF8''),''sha256''),''hex''),'''' ORDER BY encode(public.digest(convert_to(to_jsonb(x)::text,''UTF8''),''sha256''),''hex'')),''''),''UTF8''),''sha256''),''hex'') FROM %s x',p_table) INTO n,h;
 RETURN jsonb_build_object('rows',n,'sha256',h);
END$$;

CREATE FUNCTION infra.current_schema_version_v1() RETURNS TABLE(result_version bigint,result_dirty boolean) LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n bigint;v bigint;d boolean;
BEGIN
 IF to_regclass('public.schema_migrations') IS NULL THEN RETURN QUERY SELECT NULL::bigint,true; RETURN; END IF;
 EXECUTE 'SELECT count(*),min(version)::bigint,bool_or(dirty)::boolean FROM public.schema_migrations' INTO n,v,d;
 IF n<>1 THEN RETURN QUERY SELECT NULL::bigint,true; ELSE RETURN QUERY SELECT v,d; END IF;
END$$;

CREATE FUNCTION infra.compute_restore_manifest_v1() RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp SET timezone='UTC' SET datestyle='ISO, YMD' AS $$
 SELECT jsonb_build_object(
  'format','w2cpay-restore-manifest-v1','schema_version',(SELECT result_version FROM infra.current_schema_version_v1() WHERE result_dirty=false),
  'invoices',infra.restore_table_fingerprint_v1('payments.invoices'),
  'transactions',infra.restore_table_fingerprint_v1('chain.blockchain_transactions'),
  'scan_cursors',infra.restore_table_fingerprint_v1('chain.chain_scan_cursors'),
  'discovery_windows',infra.restore_table_fingerprint_v1('chain.chain_discovery_windows_v3'),
  'discovery_observations',infra.restore_table_fingerprint_v1('chain.chain_discovery_observations_v3'),
  'discovery_aggregations',infra.restore_table_fingerprint_v1('chain.chain_discovery_aggregations_v3'),
  'discovery_promotions',infra.restore_table_fingerprint_v1('chain.chain_discovery_promotions_v1'),
  'transaction_provenance',infra.restore_table_fingerprint_v1('chain.chain_discovery_transaction_provenance_v1'),
  'finality_probes',infra.restore_table_fingerprint_v1('chain.chain_finality_probe_states'),
  'finality_attestations',infra.restore_table_fingerprint_v1('chain.chain_finality_attestations'),
  'finality_decisions',infra.restore_table_fingerprint_v1('chain.chain_finality_decisions'),
  'finality_evidence',infra.restore_table_fingerprint_v1('chain.chain_finality_decision_evidence'),
  'allocations',infra.restore_table_fingerprint_v1('payments.payment_allocations'),
  'invoice_history',infra.restore_table_fingerprint_v1('payments.invoice_status_history'),
  'outbox',infra.restore_table_fingerprint_v1('infra.outbox_events'),
  'webhook_events',infra.restore_table_fingerprint_v1('webhook.events'),
  'webhook_deliveries',infra.restore_table_fingerprint_v1('webhook.deliveries'),
  'webhook_attempts',infra.restore_table_fingerprint_v1('webhook.delivery_attempts'),
  'fulfillment_holds_and_acks',infra.restore_table_fingerprint_v1('fulfillment.holds'),
  'activation_attestations',infra.restore_table_fingerprint_v1('chain.chain_production_activation_attestations_v1'),
  'activation_revocations',infra.restore_table_fingerprint_v1('chain.chain_production_activation_revocations_v1'),
  'activation_impact_assessments',infra.restore_table_fingerprint_v1('chain.chain_activation_impact_assessments_v1'),
  'activation_impacted_transactions',infra.restore_table_fingerprint_v1('chain.chain_activation_impacted_transactions_v1'),
  'activation_impacted_invoices',infra.restore_table_fingerprint_v1('chain.chain_activation_impacted_invoices_v1'))
$$;

CREATE FUNCTION infra.require_restore_principal_v1(p_duty text) RETURNS uuid LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$
DECLARE u uuid; r name; BEGIN
 r:=CASE p_duty WHEN 'MARKER' THEN 'w2cpay_restore_marker' WHEN 'VERIFIER' THEN 'w2cpay_restore_verifier' WHEN 'APPROVER' THEN 'w2cpay_restore_approver' ELSE NULL END;
 IF r IS NULL OR NOT pg_has_role(session_user,r,'MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501'; END IF;
 SELECT user_id INTO STRICT u FROM infra.restore_principals_v1 WHERE login_role_name=session_user AND duty=p_duty AND status='ACTIVE'; RETURN u;
END$$;

CREATE FUNCTION infra.restore_activation_clearance_v1()
RETURNS TABLE(result_unresolved_activation_impacts bigint,result_unassessed_revocations bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$
 SELECT
  (SELECT count(*) FROM chain.chain_activation_impact_assessments_v1 x WHERE x.status='PENDING_APPROVAL')
   +(SELECT count(*) FROM chain.chain_activation_impacted_invoices_v1 i JOIN chain.chain_activation_impact_assessments_v1 x ON x.id=i.assessment_id AND x.status='CONTAINED' WHERE i.containment_action IN('DELIVERED_UNACKNOWLEDGED_RISK','ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED')),
  (SELECT count(*) FROM chain.chain_production_activation_revocations_v1 r WHERE NOT EXISTS(SELECT 1 FROM chain.chain_activation_impact_assessments_v1 x WHERE x.revocation_id=r.id AND x.status='CONTAINED'))
$$;

CREATE FUNCTION infra.mark_restore_candidate_v1(p_restore_run_id uuid,p_backup_id varchar,p_backup_completed_at timestamptz,p_restore_started_at timestamptz,p_max_rpo_seconds bigint,p_max_rto_seconds bigint,p_reason text,p_evidence bytea,p_idempotency bytea)
RETURNS TABLE(result_marker_id uuid,result_disposition text,result_generation bigint,result_manifest_sha256 bytea) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$
DECLARE u uuid; m jsonb; mh bytea; sv bigint; rid uuid; d infra.runtime_disposition_v1%ROWTYPE; rpo bigint; rto bigint; BEGIN
 u:=infra.require_restore_principal_v1('MARKER');
 IF p_reason IS NULL OR char_length(p_reason) NOT BETWEEN 16 AND 512 OR octet_length(p_evidence)<>32 OR octet_length(p_idempotency)<>32 THEN RAISE EXCEPTION USING ERRCODE='22023'; END IF;
 SELECT * INTO d FROM infra.runtime_disposition_v1 WHERE singleton FOR UPDATE;
 SELECT id INTO rid FROM infra.restore_markers_v1 WHERE marker_user_id=u AND idempotency_key_sha256=p_idempotency;
 IF rid IS NOT NULL THEN
  IF NOT EXISTS(SELECT 1 FROM infra.restore_markers_v1 x WHERE x.id=rid AND x.restore_run_id=p_restore_run_id AND x.backup_id=p_backup_id AND x.backup_completed_at=p_backup_completed_at AND x.restore_started_at=p_restore_started_at AND x.maximum_rpo_seconds=p_max_rpo_seconds AND x.maximum_rto_seconds=p_max_rto_seconds AND x.reason=p_reason AND x.evidence_sha256=p_evidence) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='restore marker idempotency conflict'; END IF;
  RETURN QUERY SELECT x.id,'RESTORE_CANDIDATE'::text,x.resulting_generation,x.manifest_sha256 FROM infra.restore_markers_v1 x WHERE x.id=rid; RETURN;
 END IF;
 IF d.disposition<>'LIVE' THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='database is already a restore candidate'; END IF;
 SELECT result_version INTO sv FROM infra.current_schema_version_v1() WHERE result_dirty=false; IF sv IS DISTINCT FROM 46 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='restore marker requires clean schema 46'; END IF;
 rpo:=floor(extract(epoch FROM statement_timestamp()-p_backup_completed_at)); rto:=floor(extract(epoch FROM statement_timestamp()-p_restore_started_at));
 IF rpo<0 OR rto<0 OR p_restore_started_at<p_backup_completed_at OR rpo>p_max_rpo_seconds OR rto>p_max_rto_seconds THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='restore RPO/RTO objective not satisfied'; END IF;
 m:=infra.compute_restore_manifest_v1(); mh:=public.digest(convert_to(m::text,'UTF8'),'sha256');
 UPDATE infra.runtime_disposition_v1 SET disposition='RESTORE_CANDIDATE',generation=generation+1,changed_at=statement_timestamp() WHERE singleton RETURNING generation INTO d.generation;
 INSERT INTO infra.restore_markers_v1(restore_run_id,backup_id,marker_user_id,marker_login_role,backup_completed_at,restore_started_at,observed_rpo_seconds,observed_rto_seconds,maximum_rpo_seconds,maximum_rto_seconds,schema_version,manifest,manifest_sha256,reason,evidence_sha256,idempotency_key_sha256,resulting_generation)
 VALUES(p_restore_run_id,p_backup_id,u,session_user,p_backup_completed_at,p_restore_started_at,rpo,rto,p_max_rpo_seconds,p_max_rto_seconds,sv,m,mh,p_reason,p_evidence,p_idempotency,d.generation) RETURNING id INTO rid;
 RETURN QUERY SELECT rid,'RESTORE_CANDIDATE'::text,d.generation,mh;
END$$;

CREATE FUNCTION infra.verify_restore_candidate_v1(p_marker uuid,p_evidence bytea,p_idempotency bytea)
RETURNS TABLE(result_verification_id uuid,result_manifest_sha256 bytea,result_schema_version bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$
DECLARE u uuid; mk infra.restore_markers_v1%ROWTYPE; m jsonb; mh bytea; sv bigint; vid uuid; fp bytea; oldfp bytea; BEGIN
 u:=infra.require_restore_principal_v1('VERIFIER'); SELECT * INTO STRICT mk FROM infra.restore_markers_v1 WHERE id=p_marker;
 IF u=mk.marker_user_id OR session_user=mk.marker_login_role OR octet_length(p_evidence)<>32 OR octet_length(p_idempotency)<>32 THEN RAISE EXCEPTION USING ERRCODE='42501'; END IF;
 fp:=public.digest(convert_to(p_marker::text||encode(p_evidence,'hex'),'UTF8'),'sha256'); SELECT id,request_fingerprint_sha256 INTO vid,oldfp FROM infra.restore_verifications_v1 WHERE verifier_user_id=u AND idempotency_key_sha256=p_idempotency;
 IF vid IS NOT NULL THEN IF oldfp<>fp THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='restore verification idempotency conflict'; END IF; RETURN QUERY SELECT x.id,x.manifest_sha256,x.schema_version FROM infra.restore_verifications_v1 x WHERE x.id=vid; RETURN; END IF;
 PERFORM 1 FROM infra.runtime_disposition_v1 WHERE singleton AND disposition='RESTORE_CANDIDATE' FOR UPDATE; IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000'; END IF;
 SELECT result_version INTO sv FROM infra.current_schema_version_v1() WHERE result_dirty=false; IF sv IS DISTINCT FROM 46 OR mk.schema_version<>46 THEN RAISE EXCEPTION USING ERRCODE='55000'; END IF;
 m:=infra.compute_restore_manifest_v1(); mh:=public.digest(convert_to(m::text,'UTF8'),'sha256');
 IF mh<>mk.manifest_sha256 OR m<>mk.manifest THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='restored facts changed after marker'; END IF;
 INSERT INTO infra.restore_verifications_v1(marker_id,verifier_user_id,verifier_login_role,schema_version,manifest,manifest_sha256,evidence_sha256,idempotency_key_sha256,request_fingerprint_sha256) VALUES(p_marker,u,session_user,sv,m,mh,p_evidence,p_idempotency,fp) RETURNING id INTO vid;
 RETURN QUERY SELECT vid,mh,sv;
END$$;

CREATE FUNCTION infra.approve_restore_candidate_v1(p_marker uuid,p_verification uuid,p_reason text,p_evidence bytea,p_idempotency bytea)
RETURNS TABLE(result_approval_id uuid,result_disposition text,result_generation bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra,pg_temp AS $$
DECLARE u uuid; mk infra.restore_markers_v1%ROWTYPE; v infra.restore_verifications_v1%ROWTYPE; m jsonb; mh bytea; aid uuid; gen bigint; fp bytea; oldfp bytea; uc bigint; rc bigint; BEGIN
 u:=infra.require_restore_principal_v1('APPROVER'); SELECT * INTO STRICT mk FROM infra.restore_markers_v1 WHERE id=p_marker; SELECT * INTO STRICT v FROM infra.restore_verifications_v1 WHERE id=p_verification AND marker_id=p_marker;
 IF u IN(mk.marker_user_id,v.verifier_user_id) OR session_user IN(mk.marker_login_role,v.verifier_login_role) OR p_reason IS NULL OR char_length(p_reason) NOT BETWEEN 16 AND 512 OR octet_length(p_evidence)<>32 OR octet_length(p_idempotency)<>32 THEN RAISE EXCEPTION USING ERRCODE='42501'; END IF;
 fp:=public.digest(convert_to(p_marker::text||p_verification::text||p_reason||encode(p_evidence,'hex'),'UTF8'),'sha256'); SELECT id,request_fingerprint_sha256,resulting_generation INTO aid,oldfp,gen FROM infra.restore_approvals_v1 WHERE approver_user_id=u AND idempotency_key_sha256=p_idempotency;
 IF aid IS NOT NULL THEN IF oldfp<>fp THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='restore approval idempotency conflict'; END IF; RETURN QUERY SELECT aid,'LIVE'::text,gen; RETURN; END IF;
 PERFORM 1 FROM infra.runtime_disposition_v1 WHERE singleton AND disposition='RESTORE_CANDIDATE' FOR UPDATE; IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000'; END IF;
 IF NOT EXISTS(SELECT 1 FROM infra.current_schema_version_v1() WHERE result_version=46 AND result_dirty=false) OR mk.observed_rpo_seconds>mk.maximum_rpo_seconds OR mk.observed_rto_seconds>mk.maximum_rto_seconds THEN RAISE EXCEPTION USING ERRCODE='55000'; END IF;
 m:=infra.compute_restore_manifest_v1(); mh:=public.digest(convert_to(m::text,'UTF8'),'sha256'); IF mh<>v.manifest_sha256 OR m<>v.manifest THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='verified facts changed before approval'; END IF;
 SELECT result_unresolved_activation_impacts,result_unassessed_revocations INTO uc,rc FROM infra.restore_activation_clearance_v1();
 IF uc<>0 OR rc<>0 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='activation revocation or impact clearance is incomplete'; END IF;
 UPDATE infra.runtime_disposition_v1 SET disposition='LIVE',generation=generation+1,changed_at=statement_timestamp() WHERE singleton RETURNING generation INTO gen;
 INSERT INTO infra.restore_approvals_v1(marker_id,verification_id,approver_user_id,approver_login_role,reason,evidence_sha256,idempotency_key_sha256,request_fingerprint_sha256,resulting_generation) VALUES(p_marker,p_verification,u,session_user,p_reason,p_evidence,p_idempotency,fp,gen) RETURNING id INTO aid;
 RETURN QUERY SELECT aid,'LIVE'::text,gen;
END$$;

CREATE FUNCTION infra.restore_release_summary_v1()
RETURNS TABLE(result_disposition text,result_generation bigint,result_changed_at timestamptz,result_schema_version bigint,result_schema_dirty boolean,result_marker_id uuid,result_restore_run_id uuid,result_backup_id text,result_observed_rpo_seconds bigint,result_observed_rto_seconds bigint,result_manifest_state text,result_manifest_sha256 bytea,result_verified boolean,result_approved boolean,result_approval_generation bigint,result_unresolved_activation_impacts bigint,result_unassessed_revocations bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,infra,chain,pg_temp AS $$DECLARE d0 infra.runtime_disposition_v1%ROWTYPE;m0 infra.restore_markers_v1%ROWTYPE;a0 infra.restore_approvals_v1%ROWTYPE;current_hash bytea;ms text;BEGIN
 IF NOT (pg_has_role(session_user,'w2cpay_restore_verifier','MEMBER') OR pg_has_role(session_user,'w2cpay_restore_exporter','MEMBER')) THEN RAISE EXCEPTION USING ERRCODE='42501'; END IF;
 SELECT * INTO STRICT d0 FROM infra.runtime_disposition_v1 WHERE singleton;
 SELECT * INTO m0 FROM infra.restore_markers_v1 ORDER BY marked_at DESC,id DESC LIMIT 1;
 IF d0.disposition='RESTORE_CANDIDATE' THEN
  IF m0.id IS NULL OR m0.manifest_sha256 IS NULL THEN ms:='MISSING'; ELSE current_hash:=public.digest(convert_to(infra.compute_restore_manifest_v1()::text,'UTF8'),'sha256');ms:=CASE WHEN current_hash=m0.manifest_sha256 THEN 'MATCH' ELSE 'MISMATCH' END;END IF;
 ELSIF d0.generation=1 AND m0.id IS NULL THEN ms:='NOT_APPLICABLE';
 ELSE SELECT * INTO a0 FROM infra.restore_approvals_v1 WHERE resulting_generation=d0.generation ORDER BY approved_at DESC,id DESC LIMIT 1;ms:=CASE WHEN a0.id IS NOT NULL THEN 'APPROVED_HISTORICAL' ELSE 'MISSING' END;
 END IF;
 RETURN QUERY SELECT d.disposition::text,d.generation,d.changed_at,sv.result_version,sv.result_dirty,m.id,m.restore_run_id,m.backup_id::text,m.observed_rpo_seconds,m.observed_rto_seconds,
  ms,m.manifest_sha256,(v.id IS NOT NULL),(a.id IS NOT NULL),a.resulting_generation,
  c.result_unresolved_activation_impacts,c.result_unassessed_revocations
 FROM infra.runtime_disposition_v1 d CROSS JOIN LATERAL infra.current_schema_version_v1() sv CROSS JOIN LATERAL infra.restore_activation_clearance_v1() c LEFT JOIN LATERAL(SELECT * FROM infra.restore_markers_v1 ORDER BY marked_at DESC,id DESC LIMIT 1)m ON true LEFT JOIN infra.restore_verifications_v1 v ON v.marker_id=m.id LEFT JOIN infra.restore_approvals_v1 a ON a.marker_id=m.id WHERE d.singleton;
END$$;

-- Every runtime money-path claim/commit changes at least one of these tables.
-- Statement triggers make the fence apply even to zero-row claims and prevent a
-- stale worker from committing after the restore marker obtains its row lock.
DO $do$ DECLARE t regclass; n text; BEGIN
 FOREACH n IN ARRAY ARRAY[
 'chain.chain_finality_probe_states','chain.chain_finality_attestations','chain.chain_finality_decisions','chain.chain_finality_decision_evidence',
 'chain.chain_scan_cursors','chain.chain_discovery_windows_v3','chain.chain_discovery_observations_v3','chain.chain_discovery_aggregations_v3','chain.chain_discovery_promotions_v1','chain.chain_discovery_transaction_provenance_v1','chain.blockchain_transactions',
 'chain.chain_production_activation_attestations_v1','chain.chain_production_activation_revocations_v1','chain.chain_activation_impact_assessments_v1','chain.chain_activation_impacted_transactions_v1','chain.chain_activation_impacted_invoices_v1',
 'payments.invoices','payments.payment_allocations','payments.manual_review_cases','payments.invoice_status_history','payments.payment_reconciliation_findings','payments.paid_reconciliation_scan_state',
 'infra.outbox_events','webhook.events','webhook.deliveries','webhook.delivery_attempts','fulfillment.holds']
 LOOP t:=to_regclass(n); IF t IS NULL THEN RAISE EXCEPTION 'missing money-path table %',n; END IF;
  EXECUTE format('CREATE TRIGGER runtime_disposition_fence BEFORE INSERT OR UPDATE OR DELETE ON %s FOR EACH STATEMENT EXECUTE FUNCTION infra.guard_money_path_disposition_v1()',t);
  EXECUTE format('CREATE TRIGGER runtime_disposition_truncate_fence BEFORE TRUNCATE ON %s FOR EACH STATEMENT EXECUTE FUNCTION infra.guard_money_path_disposition_v1()',t);
 END LOOP;
END$do$;

REVOKE ALL ON infra.runtime_disposition_v1,infra.restore_principals_v1,infra.restore_markers_v1,infra.restore_verifications_v1,infra.restore_approvals_v1 FROM PUBLIC;
REVOKE ALL ON FUNCTION infra.restore_table_fingerprint_v1(regclass),infra.current_schema_version_v1(),infra.compute_restore_manifest_v1(),infra.require_restore_principal_v1(text),infra.restore_activation_clearance_v1(),infra.mark_restore_candidate_v1(uuid,varchar,timestamptz,timestamptz,bigint,bigint,text,bytea,bytea),infra.verify_restore_candidate_v1(uuid,bytea,bytea),infra.approve_restore_candidate_v1(uuid,uuid,text,bytea,bytea),infra.restore_release_summary_v1(),infra.assert_runtime_live_v1() FROM PUBLIC;
GRANT USAGE ON SCHEMA infra TO w2cpay_restore_marker,w2cpay_restore_verifier,w2cpay_restore_approver,w2cpay_restore_exporter;
GRANT EXECUTE ON FUNCTION infra.mark_restore_candidate_v1(uuid,varchar,timestamptz,timestamptz,bigint,bigint,text,bytea,bytea) TO w2cpay_restore_marker;
GRANT EXECUTE ON FUNCTION infra.verify_restore_candidate_v1(uuid,bytea,bytea),infra.restore_release_summary_v1() TO w2cpay_restore_verifier;
GRANT EXECUTE ON FUNCTION infra.approve_restore_candidate_v1(uuid,uuid,text,bytea,bytea) TO w2cpay_restore_approver;
GRANT EXECUTE ON FUNCTION infra.restore_release_summary_v1() TO w2cpay_restore_exporter;

RESET ROLE;
COMMIT;
