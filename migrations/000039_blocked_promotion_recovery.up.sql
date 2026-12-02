BEGIN;
DO $do$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='w2cpay_discovery_recovery_requester') THEN CREATE ROLE w2cpay_discovery_recovery_requester NOLOGIN; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='w2cpay_discovery_recovery_approver') THEN CREATE ROLE w2cpay_discovery_recovery_approver NOLOGIN; END IF;
END $do$;
SET ROLE w2cpay_table_owner;

CREATE TABLE chain.chain_discovery_recovery_principals_v1(
 login_role_name name PRIMARY KEY,user_id uuid NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE RESTRICT,
 duty varchar(16) NOT NULL CHECK(duty IN('REQUESTER','APPROVER')),
 identity_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(identity_sha256)=32),
 status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK(status IN('ACTIVE','DISABLED','REVOKED')),
 created_at timestamptz NOT NULL DEFAULT statement_timestamp(),updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),CHECK(updated_at>=created_at)
);
CREATE TABLE chain.chain_discovery_recovery_requests_v1(
 id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),promotion_id uuid NOT NULL REFERENCES chain.chain_discovery_promotions_v1(id) ON DELETE RESTRICT,
 action varchar(16) NOT NULL CHECK(action IN('RETRY','ABANDON')),
 reason varchar(512) NOT NULL CHECK(char_length(reason) BETWEEN 16 AND 512),
 evidence_reference varchar(512) NOT NULL CHECK(char_length(evidence_reference) BETWEEN 13 AND 512 AND evidence_reference ~ '^(case|ticket|sha256):[A-Za-z0-9._:/-]+$'),
 evidence_sha256 bytea NOT NULL CHECK(octet_length(evidence_sha256)=32),
 blocked_evidence_snapshot_sha256 bytea NOT NULL CHECK(octet_length(blocked_evidence_snapshot_sha256)=32),
 aggregation_result_snapshot_sha256 bytea NOT NULL CHECK(octet_length(aggregation_result_snapshot_sha256)=32),
 promotion_lease_generation_snapshot bigint NOT NULL CHECK(promotion_lease_generation_snapshot>=1),
 requester_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
 requester_login_role name NOT NULL,idempotency_key_sha256 bytea NOT NULL CHECK(octet_length(idempotency_key_sha256)=32),
 request_fingerprint_sha256 bytea NOT NULL CHECK(octet_length(request_fingerprint_sha256)=32),
 status varchar(16) NOT NULL CHECK(status IN('PENDING','EXECUTED','EXPIRED','CANCELLED')),
 expires_at timestamptz NOT NULL,created_at timestamptz NOT NULL DEFAULT statement_timestamp(),executed_at timestamptz,
 UNIQUE(requester_user_id,idempotency_key_sha256),
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '24 hours'),
 CHECK((status='PENDING' AND executed_at IS NULL) OR (status='EXECUTED' AND executed_at IS NOT NULL) OR status IN('EXPIRED','CANCELLED'))
);
CREATE UNIQUE INDEX uq_pending_discovery_recovery ON chain.chain_discovery_recovery_requests_v1(promotion_id) WHERE status='PENDING';
CREATE TABLE chain.chain_discovery_recovery_approvals_v1(
 id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),request_id uuid NOT NULL UNIQUE REFERENCES chain.chain_discovery_recovery_requests_v1(id) ON DELETE RESTRICT,
 approver_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,approver_login_role name NOT NULL,
 decision varchar(16) NOT NULL CHECK(decision IN('APPROVE','REJECT')),
 reason varchar(512) NOT NULL CHECK(char_length(reason) BETWEEN 16 AND 512),
 evidence_sha256 bytea NOT NULL CHECK(octet_length(evidence_sha256)=32),created_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
CREATE TABLE chain.chain_discovery_recovery_audit_v1(
 id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),request_id uuid NOT NULL REFERENCES chain.chain_discovery_recovery_requests_v1(id) ON DELETE RESTRICT,
 event_type varchar(32) NOT NULL CHECK(event_type IN('REQUESTED','APPROVED_EXECUTED','REJECTED','EXPIRED')),
 actor_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,actor_login_role name NOT NULL,
 snapshot jsonb NOT NULL CHECK(jsonb_typeof(snapshot)='object' AND pg_column_size(snapshot)<=16384),created_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

ALTER TABLE chain.chain_discovery_promotions_v1 DROP CONSTRAINT ck_chain_discovery_promotion_state_v1,
 ADD COLUMN abandoned_at timestamptz,ADD COLUMN recovery_request_id uuid REFERENCES chain.chain_discovery_recovery_requests_v1(id) ON DELETE RESTRICT,
 ADD CONSTRAINT ck_chain_discovery_promotion_state_v2 CHECK(
  (status='LEASED' AND promoted_count IS NULL AND promoted_through_block IS NULL AND first_block_hash IS NULL AND last_block_hash IS NULL AND result_sha256 IS NULL AND promoted_at IS NULL AND blocked_reason_code IS NULL AND blocked_evidence_sha256 IS NULL AND abandoned_at IS NULL AND recovery_request_id IS NULL)
  OR (status='PROMOTED' AND promoted_count IS NOT NULL AND promoted_through_block IS NOT NULL AND first_block_hash~'^[0-9a-f]{64}$' AND last_block_hash~'^[0-9a-f]{64}$' AND result_sha256 IS NOT NULL AND promoted_at IS NOT NULL AND blocked_reason_code IS NULL AND blocked_evidence_sha256 IS NULL AND abandoned_at IS NULL AND recovery_request_id IS NULL)
  OR (status='BLOCKED' AND promoted_count IS NULL AND promoted_through_block IS NULL AND first_block_hash IS NULL AND last_block_hash IS NULL AND result_sha256 IS NULL AND promoted_at IS NULL AND blocked_reason_code~'^[A-Z0-9_]{1,32}$' AND blocked_evidence_sha256 IS NOT NULL AND abandoned_at IS NULL AND recovery_request_id IS NULL)
  OR (status='ABANDONED' AND promoted_count IS NULL AND promoted_through_block IS NULL AND first_block_hash IS NULL AND last_block_hash IS NULL AND result_sha256 IS NULL AND promoted_at IS NULL AND blocked_reason_code~'^[A-Z0-9_]{1,32}$' AND blocked_evidence_sha256 IS NOT NULL AND abandoned_at IS NOT NULL AND recovery_request_id IS NOT NULL)
 );
ALTER TABLE chain.chain_discovery_promotions_v1 DROP CONSTRAINT chain_discovery_promotions_v1_status_check,
 ADD CONSTRAINT chain_discovery_promotions_v1_status_check CHECK(status IN('LEASED','PROMOTED','BLOCKED','ABANDONED'));
ALTER TABLE chain.chain_discovery_aggregations_v3 DROP CONSTRAINT chain_discovery_aggregations_v3_status_check,
 ADD CONSTRAINT chain_discovery_aggregations_v3_status_check CHECK(status IN('LEASED','COMMITTED','CONFLICT','INVALIDATED'));

CREATE FUNCTION chain.reject_discovery_recovery_fact_mutation_v1() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ BEGIN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery recovery audit is immutable';END $$;
CREATE FUNCTION chain.guard_discovery_recovery_principal_v1() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$BEGIN
 IF TG_OP IN('DELETE','TRUNCATE') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery principal history is immutable';END IF;
 IF NEW.login_role_name<>OLD.login_role_name OR NEW.user_id<>OLD.user_id OR NEW.duty<>OLD.duty OR NEW.identity_sha256<>OLD.identity_sha256 OR NEW.created_at<>OLD.created_at THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery principal identity cannot be rebound';END IF;
 IF NEW.status=OLD.status OR NOT ((OLD.status='ACTIVE' AND NEW.status IN('DISABLED','REVOKED')) OR (OLD.status='DISABLED' AND NEW.status='REVOKED')) OR NEW.updated_at<=OLD.updated_at THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid recovery principal status transition';END IF;RETURN NEW;
END$$;
CREATE TRIGGER recovery_principal_immutable BEFORE UPDATE OR DELETE ON chain.chain_discovery_recovery_principals_v1 FOR EACH ROW EXECUTE FUNCTION chain.guard_discovery_recovery_principal_v1();
CREATE TRIGGER recovery_principal_no_truncate BEFORE TRUNCATE ON chain.chain_discovery_recovery_principals_v1 FOR EACH STATEMENT EXECUTE FUNCTION chain.guard_discovery_recovery_principal_v1();
CREATE TRIGGER recovery_approval_immutable BEFORE UPDATE OR DELETE ON chain.chain_discovery_recovery_approvals_v1 FOR EACH ROW EXECUTE FUNCTION chain.reject_discovery_recovery_fact_mutation_v1();
CREATE TRIGGER recovery_audit_immutable BEFORE UPDATE OR DELETE ON chain.chain_discovery_recovery_audit_v1 FOR EACH ROW EXECUTE FUNCTION chain.reject_discovery_recovery_fact_mutation_v1();
CREATE TRIGGER recovery_audit_no_truncate BEFORE TRUNCATE ON chain.chain_discovery_recovery_audit_v1 FOR EACH STATEMENT EXECUTE FUNCTION chain.reject_discovery_recovery_fact_mutation_v1();

CREATE FUNCTION chain.request_blocked_promotion_recovery_v1(p_promotion uuid,p_action varchar,p_reason text,p_evidence_reference varchar,p_evidence_sha256 bytea,p_idempotency_sha256 bytea,p_ttl_seconds integer)
RETURNS TABLE(result_request_id uuid,result_status text,result_expires_at timestamptz) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,auth,pg_temp AS $$
DECLARE principal chain.chain_discovery_recovery_principals_v1%ROWTYPE;r chain.chain_discovery_recovery_requests_v1%ROWTYPE;p chain.chain_discovery_promotions_v1%ROWTYPE;ag chain.chain_discovery_aggregations_v3%ROWTYPE;fp bytea;
BEGIN
 IF NOT pg_has_role(session_user,'w2cpay_discovery_recovery_requester','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501';END IF;
 SELECT * INTO STRICT principal FROM chain.chain_discovery_recovery_principals_v1 WHERE login_role_name=session_user AND duty='REQUESTER' AND status='ACTIVE';
 IF p_action NOT IN('RETRY','ABANDON') OR char_length(p_reason) NOT BETWEEN 16 AND 512 OR char_length(p_evidence_reference) NOT BETWEEN 13 AND 512 OR p_evidence_reference!~'^(case|ticket|sha256):[A-Za-z0-9._:/-]+$' OR octet_length(p_evidence_sha256)<>32 OR octet_length(p_idempotency_sha256)<>32 OR p_ttl_seconds NOT BETWEEN 300 AND 86400 THEN RAISE EXCEPTION USING ERRCODE='22023';END IF;
 SELECT * INTO STRICT p FROM chain.chain_discovery_promotions_v1 WHERE id=p_promotion AND status='BLOCKED' FOR SHARE;
 SELECT * INTO STRICT ag FROM chain.chain_discovery_aggregations_v3 WHERE id=p.aggregation_id AND status='COMMITTED' AND result_sha256 IS NOT NULL FOR SHARE;
 fp:=public.digest(convert_to(p_promotion::text||':'||p_action||':'||p_reason||':'||p_evidence_reference||':'||p.lease_generation::text,'UTF8')||p_evidence_sha256||p.blocked_evidence_sha256||ag.result_sha256,'sha256');
 SELECT * INTO r FROM chain.chain_discovery_recovery_requests_v1 WHERE requester_user_id=principal.user_id AND idempotency_key_sha256=p_idempotency_sha256;
 IF FOUND THEN IF r.request_fingerprint_sha256<>fp THEN RAISE EXCEPTION USING ERRCODE='W2E01',MESSAGE='recovery idempotency conflict';END IF; RETURN QUERY SELECT r.id,r.status::text,r.expires_at;RETURN;END IF;
 INSERT INTO chain.chain_discovery_recovery_requests_v1(promotion_id,action,reason,evidence_reference,evidence_sha256,blocked_evidence_snapshot_sha256,aggregation_result_snapshot_sha256,promotion_lease_generation_snapshot,requester_user_id,requester_login_role,idempotency_key_sha256,request_fingerprint_sha256,status,expires_at) VALUES(p_promotion,p_action,p_reason,p_evidence_reference,p_evidence_sha256,p.blocked_evidence_sha256,ag.result_sha256,p.lease_generation,principal.user_id,session_user,p_idempotency_sha256,fp,'PENDING',statement_timestamp()+make_interval(secs=>p_ttl_seconds)) RETURNING * INTO r;
 INSERT INTO chain.chain_discovery_recovery_audit_v1(request_id,event_type,actor_user_id,actor_login_role,snapshot) VALUES(r.id,'REQUESTED',principal.user_id,session_user,jsonb_build_object('promotion_id',p_promotion,'action',p_action,'evidence_reference',p_evidence_reference,'evidence_sha256',encode(p_evidence_sha256,'hex'),'expires_at',r.expires_at));
 RETURN QUERY SELECT r.id,r.status::text,r.expires_at;
END $$;

CREATE FUNCTION chain.decide_blocked_promotion_recovery_v1(p_request uuid,p_decision varchar,p_reason text,p_evidence_sha256 bytea)
RETURNS TABLE(result_status text,result_promotion_status text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,auth,pg_temp AS $$
DECLARE principal chain.chain_discovery_recovery_principals_v1%ROWTYPE;r chain.chain_discovery_recovery_requests_v1%ROWTYPE;p chain.chain_discovery_promotions_v1%ROWTYPE;ag chain.chain_discovery_aggregations_v3%ROWTYPE;
BEGIN
 IF NOT pg_has_role(session_user,'w2cpay_discovery_recovery_approver','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501';END IF;
 SELECT * INTO STRICT principal FROM chain.chain_discovery_recovery_principals_v1 WHERE login_role_name=session_user AND duty='APPROVER' AND status='ACTIVE';
 SELECT * INTO STRICT r FROM chain.chain_discovery_recovery_requests_v1 WHERE id=p_request FOR UPDATE;
 IF r.requester_user_id=principal.user_id OR r.requester_login_role=session_user THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='requester cannot approve own recovery';END IF;
 IF r.status<>'PENDING' THEN RETURN QUERY SELECT r.status,(SELECT status::text FROM chain.chain_discovery_promotions_v1 WHERE id=r.promotion_id);RETURN;END IF;
 IF r.expires_at<=statement_timestamp() THEN UPDATE chain.chain_discovery_recovery_requests_v1 SET status='EXPIRED' WHERE id=r.id; INSERT INTO chain.chain_discovery_recovery_audit_v1(request_id,event_type,actor_user_id,actor_login_role,snapshot) VALUES(r.id,'EXPIRED',principal.user_id,session_user,jsonb_build_object('expired_at',statement_timestamp())); RETURN QUERY SELECT 'EXPIRED',(SELECT status::text FROM chain.chain_discovery_promotions_v1 WHERE id=r.promotion_id);RETURN;END IF;
 IF p_decision NOT IN('APPROVE','REJECT') OR char_length(p_reason) NOT BETWEEN 16 AND 512 OR octet_length(p_evidence_sha256)<>32 THEN RAISE EXCEPTION USING ERRCODE='22023';END IF;
 SELECT * INTO STRICT p FROM chain.chain_discovery_promotions_v1 WHERE id=r.promotion_id AND status='BLOCKED' FOR UPDATE;
 SELECT * INTO STRICT ag FROM chain.chain_discovery_aggregations_v3 WHERE id=p.aggregation_id AND status='COMMITTED' FOR UPDATE;
 IF p.blocked_evidence_sha256<>r.blocked_evidence_snapshot_sha256 OR p.lease_generation<>r.promotion_lease_generation_snapshot OR ag.result_sha256<>r.aggregation_result_snapshot_sha256 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='recovery evidence snapshot changed';END IF;
 IF p_decision='APPROVE' AND p_evidence_sha256=r.evidence_sha256 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='approval requires independent evidence digest';END IF;
 INSERT INTO chain.chain_discovery_recovery_approvals_v1(request_id,approver_user_id,approver_login_role,decision,reason,evidence_sha256) VALUES(r.id,principal.user_id,session_user,p_decision,p_reason,p_evidence_sha256);
 IF p_decision='REJECT' THEN UPDATE chain.chain_discovery_recovery_requests_v1 SET status='CANCELLED' WHERE id=r.id; INSERT INTO chain.chain_discovery_recovery_audit_v1 VALUES(DEFAULT,r.id,'REJECTED',principal.user_id,session_user,jsonb_build_object('reason',p_reason,'evidence_sha256',encode(p_evidence_sha256,'hex')),DEFAULT); RETURN QUERY SELECT 'CANCELLED','BLOCKED';RETURN;END IF;
 IF r.action='RETRY' THEN UPDATE chain.chain_discovery_promotions_v1 SET status='LEASED',lease_generation=lease_generation+1,lease_owner=infra.uuid_v7(),lease_expires_at=clock_timestamp(),blocked_reason_code=NULL,blocked_evidence_sha256=NULL WHERE id=p.id;
 ELSE UPDATE chain.chain_discovery_promotions_v1 SET status='ABANDONED',abandoned_at=statement_timestamp(),recovery_request_id=r.id WHERE id=p.id; UPDATE chain.chain_discovery_aggregations_v3 SET status='INVALIDATED' WHERE id=p.aggregation_id AND status='COMMITTED'; UPDATE chain.chain_discovery_windows_v3 SET status='QUARANTINED',updated_at=clock_timestamp() WHERE id IN(SELECT window_id FROM chain.chain_discovery_observations_v3 WHERE id IN(SELECT source_a_observation_id FROM chain.chain_discovery_aggregations_v3 WHERE id=p.aggregation_id UNION SELECT source_b_observation_id FROM chain.chain_discovery_aggregations_v3 WHERE id=p.aggregation_id)); END IF;
 UPDATE chain.chain_discovery_recovery_requests_v1 SET status='EXECUTED',executed_at=statement_timestamp() WHERE id=r.id;
 INSERT INTO chain.chain_discovery_recovery_audit_v1(request_id,event_type,actor_user_id,actor_login_role,snapshot) VALUES(r.id,'APPROVED_EXECUTED',principal.user_id,session_user,jsonb_build_object('action',r.action,'reason',p_reason,'evidence_sha256',encode(p_evidence_sha256,'hex')));
 RETURN QUERY SELECT 'EXECUTED',(SELECT status::text FROM chain.chain_discovery_promotions_v1 WHERE id=p.id);
END $$;

REVOKE ALL ON chain.chain_discovery_recovery_principals_v1,chain.chain_discovery_recovery_requests_v1,chain.chain_discovery_recovery_approvals_v1,chain.chain_discovery_recovery_audit_v1 FROM PUBLIC,w2cpay_api,w2cpay_worker,w2cpay_discovery_promoter,w2cpay_discovery_recovery_requester,w2cpay_discovery_recovery_approver;
GRANT SELECT ON chain.chain_discovery_recovery_requests_v1,chain.chain_discovery_recovery_approvals_v1,chain.chain_discovery_recovery_audit_v1 TO w2cpay_backup;
GRANT USAGE ON SCHEMA chain TO w2cpay_discovery_recovery_requester,w2cpay_discovery_recovery_approver;
GRANT EXECUTE ON FUNCTION chain.request_blocked_promotion_recovery_v1(uuid,varchar,text,varchar,bytea,bytea,integer) TO w2cpay_discovery_recovery_requester;
GRANT EXECUTE ON FUNCTION chain.decide_blocked_promotion_recovery_v1(uuid,varchar,text,bytea) TO w2cpay_discovery_recovery_approver;
REVOKE ALL ON FUNCTION chain.reject_discovery_recovery_fact_mutation_v1(),chain.guard_discovery_recovery_principal_v1() FROM PUBLIC;
RESET ROLE;
COMMIT;
