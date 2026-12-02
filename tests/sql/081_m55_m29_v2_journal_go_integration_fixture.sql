\set ON_ERROR_STOP on
-- DISPOSABLE TRANSPORT/CODEC FIXTURE ONLY. This is not the production journal,
-- not a migration and not evidence that production state-machine/ACL behavior
-- is implemented. Its sole purpose is real PostgreSQL 16 Go ABI/codec testing.
DO $guard$
BEGIN
  IF current_setting('server_version_num')::integer / 10000 <> 16
     OR current_database() <> 'w2cpay_m55_journal_fixture'
     OR current_setting('w2cpay.fixture_mode', true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'refusing journal fixture outside guarded disposable PostgreSQL 16 database';
  END IF;
END $guard$;

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE SCHEMA infra;
CREATE TABLE infra.journal_fixture(
 request_id uuid PRIMARY KEY, request_limit integer NOT NULL, journal_state text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), lease_owner uuid,
 lease_generation bigint NOT NULL DEFAULT 0,
 lease_token_digest bytea CHECK (lease_token_digest IS NULL OR octet_length(lease_token_digest)=32),
 cluster_epoch bigint NOT NULL DEFAULT 1,
 lease_expires_at timestamptz, next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(), attempt_count integer NOT NULL DEFAULT 0
);

CREATE FUNCTION infra.enqueue_paid_reconciliation_request_v2(p_id uuid,p_limit integer)
RETURNS TABLE(request_id uuid,request_limit integer,journal_state text,enqueue_status text,created_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra AS $$
DECLARE inserted_count integer;
BEGIN
 INSERT INTO infra.journal_fixture(request_id,request_limit,journal_state) VALUES(p_id,p_limit,'PENDING') ON CONFLICT DO NOTHING;
 GET DIAGNOSTICS inserted_count = ROW_COUNT;
 IF EXISTS(SELECT 1 FROM infra.journal_fixture j WHERE j.request_id=p_id AND j.request_limit<>p_limit) THEN RAISE EXCEPTION USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT j.request_id,j.request_limit,j.journal_state,CASE WHEN inserted_count=1 THEN 'ENQUEUED' ELSE 'REPLAY' END,j.created_at FROM infra.journal_fixture j WHERE j.request_id=p_id;
END$$;

CREATE FUNCTION infra.claim_paid_reconciliation_requests_v2(p_batch integer,p_owner uuid,p_lease interval)
RETURNS TABLE(request_id uuid,request_limit integer,journal_state text,lease_owner uuid,lease_generation bigint,lease_token bytea,cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz,attempt_count integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra AS $$
DECLARE picked record; raw_token bytea;
BEGIN
 FOR picked IN SELECT j.request_id FROM infra.journal_fixture j
   WHERE j.journal_state='PENDING' OR (j.journal_state='LEASED' AND j.lease_expires_at<=clock_timestamp())
   ORDER BY j.next_attempt_at,j.created_at,j.request_id LIMIT p_batch FOR UPDATE SKIP LOCKED LOOP
   raw_token := public.gen_random_bytes(32);
   UPDATE infra.journal_fixture j SET journal_state='LEASED',lease_owner=p_owner,lease_generation=j.lease_generation+1,
     lease_token_digest=public.digest(raw_token,'sha256'),lease_expires_at=clock_timestamp()+p_lease,attempt_count=j.attempt_count+1
     WHERE j.request_id=picked.request_id
     RETURNING j.request_id,j.request_limit,j.journal_state,j.lease_owner,j.lease_generation,j.cluster_epoch,j.lease_expires_at,j.next_attempt_at,j.attempt_count
     INTO request_id,request_limit,journal_state,lease_owner,lease_generation,cluster_epoch,lease_expires_at,next_attempt_at,attempt_count;
   lease_token := raw_token;
   RETURN NEXT;
 END LOOP;
END
$$;

CREATE FUNCTION infra.heartbeat_paid_reconciliation_request_v2(p_id uuid,p_gen bigint,p_token bytea,p_epoch bigint,p_extension interval)
RETURNS TABLE(request_id uuid,mutation_status text,journal_state text,lease_generation bigint,cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,infra AS $$
BEGIN
 UPDATE infra.journal_fixture j SET lease_expires_at=clock_timestamp()+p_extension WHERE j.request_id=p_id AND j.lease_generation=p_gen AND j.lease_token_digest=public.digest(p_token,'sha256') AND j.cluster_epoch=p_epoch AND j.lease_expires_at>clock_timestamp();
 IF FOUND THEN RETURN QUERY SELECT j.request_id,'EXTENDED',j.journal_state,j.lease_generation,j.cluster_epoch,j.lease_expires_at,NULL::timestamptz FROM infra.journal_fixture j WHERE j.request_id=p_id;
 ELSE RETURN QUERY SELECT p_id,'LOST_FENCE',NULL::text,NULL::bigint,NULL::bigint,NULL::timestamptz,NULL::timestamptz; END IF;
END$$;

CREATE FUNCTION infra.fixture_mutation(p_id uuid,p_gen bigint,p_token bytea,p_epoch bigint,p_status text,p_state text)
RETURNS TABLE(request_id uuid,mutation_status text,journal_state text,lease_generation bigint,cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz)
LANGUAGE sql AS $$SELECT p_id,'LOST_FENCE',NULL::text,NULL::bigint,NULL::bigint,NULL::timestamptz,NULL::timestamptz$$;
CREATE FUNCTION infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint) RETURNS TABLE(request_id uuid,mutation_status text,journal_state text,lease_generation bigint,cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz) LANGUAGE sql SECURITY DEFINER AS $$SELECT * FROM infra.fixture_mutation($1,$2,$3,$4,'MARKED_RESOLVING','RESOLVING')$$;
CREATE FUNCTION infra.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint) RETURNS TABLE(request_id uuid,mutation_status text,journal_state text,lease_generation bigint,cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz) LANGUAGE sql SECURITY DEFINER AS $$SELECT * FROM infra.fixture_mutation($1,$2,$3,$4,'REQUEUED','PENDING')$$;
CREATE FUNCTION infra.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint) RETURNS TABLE(request_id uuid,mutation_status text,journal_state text,lease_generation bigint,cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz) LANGUAGE sql SECURITY DEFINER AS $$SELECT * FROM infra.fixture_mutation($1,$2,$3,$4,'COMPLETED','COMPLETED')$$;
CREATE FUNCTION infra.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text) RETURNS TABLE(request_id uuid,mutation_status text,journal_state text,lease_generation bigint,cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz) LANGUAGE sql SECURITY DEFINER AS $$SELECT * FROM infra.fixture_mutation($1,$2,$3,$4,'TERMINALIZED','TERMINAL')$$;
CREATE FUNCTION infra.advance_paid_reconciliation_primary_epoch_v2(p_expected bigint,p_reason text) RETURNS TABLE(previous_epoch bigint,cluster_epoch bigint,advanced_at timestamptz) LANGUAGE sql SECURITY DEFINER AS $$SELECT p_expected,p_expected+1,clock_timestamp()$$;
