\set ON_ERROR_STOP on
-- Executable PG16 model only: every object is pg_temp and the transaction rolls back.
BEGIN;

CREATE TEMP TABLE model_epoch(epoch bigint PRIMARY KEY CHECK(epoch>0));
INSERT INTO model_epoch VALUES(1);
CREATE FUNCTION pg_temp.paid_reconciliation_request_key_v2(uuid) RETURNS bigint
LANGUAGE sql IMMUTABLE STRICT AS $$
 SELECT ('x'||encode(substring(public.digest(
  convert_to('W2CPAY_M29_V2_INVOCATION','UTF8')||pg_catalog.uuid_send($1),'sha256') FROM 1 FOR 8
 ),'hex'))::bit(64)::bigint
$$;
CREATE FUNCTION pg_temp.model_proof_digest(uuid,integer,bigint,bigint,bigint,bigint,bigint,bigint,integer,integer,bytea)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT AS $$
 WITH fields(ord,payload) AS (VALUES
  (1,convert_to('W2CPAY_M29_V2_PROOF','UTF8')||decode('00','hex')),
  (2,pg_catalog.uuid_send($1)),(3,pg_catalog.int4send($2)),
  (4,pg_catalog.int8send($3)),(5,pg_catalog.int8send($4)),
  (6,pg_catalog.int8send($5)),(7,pg_catalog.int8send($6)),
  (8,pg_catalog.int8send($7)),(9,pg_catalog.int8send($8)),
  (10,pg_catalog.int4send($9)),(11,pg_catalog.int4send($10)),(12,$11)
 ) SELECT public.digest(string_agg(pg_catalog.int4send(octet_length(payload))||payload,''::bytea ORDER BY ord),'sha256') FROM fields
$$;
CREATE TEMP TABLE model_ledger(
 request_id uuid PRIMARY KEY, request_limit integer NOT NULL CHECK(request_limit BETWEEN 1 AND 100),
 examined bigint NOT NULL, reconciled bigint NOT NULL, escalated bigint NOT NULL,
 appended bigint NOT NULL, incidents bigint NOT NULL, skipped bigint NOT NULL,
 abi_version integer NOT NULL, evidence_version integer NOT NULL,
 effects_digest bytea NOT NULL CHECK(octet_length(effects_digest)=32 AND effects_digest<>decode(repeat('00',32),'hex')),
 proof_digest bytea NOT NULL CHECK(octet_length(proof_digest)=32),
 committed_at timestamptz NOT NULL,
 UNIQUE(request_id,request_limit,proof_digest));
CREATE TEMP TABLE model_journal(
 request_id uuid PRIMARY KEY, request_limit integer NOT NULL CHECK(request_limit BETWEEN 1 AND 100),
 journal_state text NOT NULL CHECK(journal_state IN('PENDING','LEASED','RESOLVING','COMPLETED','TERMINAL')),
 created_at timestamptz NOT NULL, next_attempt_at timestamptz NOT NULL,
 attempt_count integer NOT NULL DEFAULT 0, lease_owner uuid,
 lease_generation bigint NOT NULL DEFAULT 0, lease_token_digest bytea CHECK(lease_token_digest IS NULL OR octet_length(lease_token_digest)=32),
 cluster_epoch bigint, lease_expires_at timestamptz,
 completion_examined bigint,completion_reconciled bigint,completion_escalated bigint,
 completion_appended bigint,completion_incidents bigint,completion_skipped bigint,
 completion_abi_version integer,completion_evidence_version integer,
 completion_effects_digest bytea,completion_proof_digest bytea,completion_committed_at timestamptz,
 FOREIGN KEY(request_id,request_limit,completion_proof_digest)
  REFERENCES model_ledger(request_id,request_limit,proof_digest) DEFERRABLE INITIALLY DEFERRED);

CREATE FUNCTION pg_temp.reject_ledger_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='model ledger immutable';END$$;
CREATE FUNCTION pg_temp.fence_ledger_insert() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 PERFORM pg_advisory_xact_lock(pg_temp.paid_reconciliation_request_key_v2(NEW.request_id));
 RETURN NEW;END$$;
CREATE TRIGGER model_ledger_insert_fence BEFORE INSERT ON model_ledger
 FOR EACH ROW EXECUTE FUNCTION pg_temp.fence_ledger_insert();
CREATE TRIGGER model_ledger_immutable BEFORE UPDATE OR DELETE ON model_ledger
 FOR EACH ROW EXECUTE FUNCTION pg_temp.reject_ledger_change();
CREATE FUNCTION pg_temp.insert_model_ledger(model_ledger) RETURNS void LANGUAGE plpgsql AS $$BEGIN
 PERFORM pg_advisory_xact_lock(pg_temp.paid_reconciliation_request_key_v2($1.request_id));
 INSERT INTO model_ledger SELECT ($1).*;
END$$;
CREATE FUNCTION pg_temp.assert_completion_bind() RETURNS trigger LANGUAGE plpgsql AS $$DECLARE l model_ledger%ROWTYPE;BEGIN
 IF NEW.journal_state='COMPLETED' THEN
  SELECT * INTO STRICT l FROM model_ledger WHERE request_id=NEW.request_id;
  IF ROW(NEW.request_limit,NEW.completion_examined,NEW.completion_reconciled,NEW.completion_escalated,
   NEW.completion_appended,NEW.completion_incidents,NEW.completion_skipped,NEW.completion_abi_version,
   NEW.completion_evidence_version,NEW.completion_effects_digest,NEW.completion_proof_digest,NEW.completion_committed_at)
   IS DISTINCT FROM ROW(l.request_limit,l.examined,l.reconciled,l.escalated,l.appended,l.incidents,l.skipped,
   l.abi_version,l.evidence_version,l.effects_digest,l.proof_digest,l.committed_at) THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='completion proof mismatch';END IF;
  IF l.request_limit<1 OR l.request_limit>100 OR l.examined>l.request_limit OR
   l.abi_version<>2 OR l.evidence_version<>1 OR octet_length(l.effects_digest)<>32 OR l.effects_digest=decode(repeat('00',32),'hex') OR
   l.examined<0 OR l.reconciled<0 OR l.escalated<0 OR l.appended<0 OR l.incidents<0 OR l.skipped<0 OR
   l.reconciled>l.examined OR l.escalated>l.examined OR l.appended>l.examined OR l.incidents>l.examined OR l.skipped>l.examined OR
   l.appended>l.reconciled OR l.escalated<>l.reconciled-l.appended OR
   l.incidents>l.examined OR l.skipped>l.examined-l.incidents OR l.reconciled<>l.examined-l.incidents-l.skipped OR
   l.proof_digest<>pg_temp.model_proof_digest(l.request_id,l.request_limit,l.examined,l.reconciled,l.escalated,l.appended,l.incidents,l.skipped,l.abi_version,l.evidence_version,l.effects_digest)
  THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='invalid invocation proof';END IF;
 ELSE
  IF ROW(NEW.completion_examined,NEW.completion_reconciled,NEW.completion_escalated,NEW.completion_appended,
   NEW.completion_incidents,NEW.completion_skipped,NEW.completion_abi_version,NEW.completion_evidence_version,
   NEW.completion_effects_digest,NEW.completion_proof_digest,NEW.completion_committed_at) IS DISTINCT FROM
   ROW(NULL::bigint,NULL::bigint,NULL::bigint,NULL::bigint,NULL::bigint,NULL::bigint,NULL::integer,NULL::integer,
    NULL::bytea,NULL::bytea,NULL::timestamptz) THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='proof on non-completed row';END IF;
 END IF;RETURN NULL;END$$;
CREATE CONSTRAINT TRIGGER model_completion_bind AFTER INSERT OR UPDATE ON model_journal
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION pg_temp.assert_completion_bind();

CREATE FUNCTION pg_temp.enqueue_paid_reconciliation_request_v2(uuid,integer)
RETURNS TABLE(request_id uuid,request_limit integer,journal_state text,enqueue_status text,created_at timestamptz)
LANGUAGE plpgsql AS $$DECLARE r model_journal%ROWTYPE; n timestamptz:=clock_timestamp();BEGIN
 IF $1 IS NULL OR $2 IS NULL OR $2<1 OR $2>100 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid enqueue input';END IF;
 SELECT * INTO r FROM model_journal j WHERE j.request_id=$1 FOR UPDATE;
 IF FOUND THEN
  IF r.request_limit<>$2 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='request limit conflict';END IF;
  RETURN QUERY SELECT r.request_id,r.request_limit,r.journal_state,'REPLAY'::text,r.created_at;RETURN;
 END IF;
 INSERT INTO model_journal(request_id,request_limit,journal_state,created_at,next_attempt_at)
 VALUES($1,$2,'PENDING',n,n) RETURNING * INTO r;
 RETURN QUERY SELECT r.request_id,r.request_limit,r.journal_state,'ENQUEUED'::text,r.created_at;
END$$;

CREATE FUNCTION pg_temp.claim_paid_reconciliation_requests_v2(integer,uuid,interval)
RETURNS TABLE(request_id uuid,request_limit integer,journal_state text,lease_owner uuid,
 lease_generation bigint,lease_token bytea,cluster_epoch bigint,
 lease_expires_at timestamptz,next_attempt_at timestamptz,attempt_count integer)
LANGUAGE plpgsql AS $$DECLARE r model_journal%ROWTYPE;tok bytea;n timestamptz:=clock_timestamp();ep bigint;BEGIN
 IF $1 IS NULL OR $1<1 OR $1>100 OR $2 IS NULL OR $3 IS NULL OR $3<interval '1 second' OR $3>interval '5 minutes' THEN RAISE EXCEPTION USING ERRCODE='22023';END IF;
 SELECT epoch INTO STRICT ep FROM model_epoch;
 FOR r IN SELECT * FROM model_journal j
  WHERE j.journal_state IN('PENDING','LEASED','RESOLVING') AND j.next_attempt_at<=n
   AND (j.journal_state='PENDING' OR j.lease_expires_at<n)
  ORDER BY j.next_attempt_at,CASE WHEN j.journal_state='RESOLVING' THEN 0 ELSE 1 END,j.created_at,j.request_id FOR UPDATE SKIP LOCKED LIMIT $1
 LOOP
  tok:=public.gen_random_bytes(32);
  UPDATE model_journal j SET
   journal_state=CASE WHEN r.journal_state='RESOLVING' THEN 'RESOLVING' ELSE 'LEASED' END,
   lease_owner=$2,lease_generation=j.lease_generation+1,
   lease_token_digest=public.digest(tok,'sha256'),cluster_epoch=ep,
   lease_expires_at=n+$3,attempt_count=j.attempt_count+1
  WHERE j.request_id=r.request_id RETURNING * INTO r;
  RETURN QUERY SELECT r.request_id,r.request_limit,r.journal_state,r.lease_owner,
   r.lease_generation,tok,r.cluster_epoch,r.lease_expires_at,r.next_attempt_at,r.attempt_count;
 END LOOP;
END$$;

CREATE FUNCTION pg_temp.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval)
RETURNS TABLE(request_id uuid,mutation_status text,journal_state text,lease_generation bigint,
 cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz)
LANGUAGE plpgsql AS $$DECLARE r model_journal%ROWTYPE;n timestamptz:=clock_timestamp();BEGIN
 IF $1 IS NULL OR $2 IS NULL OR $2<1 OR $3 IS NULL OR octet_length($3)<>32 OR $4 IS NULL OR $4<1 OR $5 IS NULL OR $5<interval '1 second' OR $5>interval '5 minutes' THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid heartbeat input';END IF;
 UPDATE model_journal j SET lease_expires_at=n+$5 WHERE j.request_id=$1 AND j.lease_generation=$2
  AND j.lease_token_digest=public.digest($3,'sha256') AND j.cluster_epoch=$4
  AND j.cluster_epoch=(SELECT epoch FROM model_epoch) AND j.lease_expires_at>=n
 RETURNING * INTO r;
 IF NOT FOUND THEN RETURN QUERY SELECT $1,'LOST_FENCE'::text,NULL::text,NULL::bigint,NULL::bigint,NULL::timestamptz,NULL::timestamptz;RETURN;END IF;
 RETURN QUERY SELECT r.request_id,'EXTENDED'::text,r.journal_state,r.lease_generation,r.cluster_epoch,r.lease_expires_at,NULL::timestamptz;
END$$;

CREATE FUNCTION pg_temp.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint)
RETURNS TABLE(request_id uuid,mutation_status text,journal_state text,lease_generation bigint,
 cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz)
LANGUAGE plpgsql AS $$DECLARE r model_journal%ROWTYPE;n timestamptz:=clock_timestamp();prior text;BEGIN
 IF $1 IS NULL OR $2 IS NULL OR $2<1 OR $3 IS NULL OR octet_length($3)<>32 OR $4 IS NULL OR $4<1 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid resolving input';END IF;
 SELECT * INTO r FROM model_journal j WHERE j.request_id=$1 AND j.lease_generation=$2
  AND j.lease_token_digest=public.digest($3,'sha256') AND j.cluster_epoch=$4
  AND j.cluster_epoch=(SELECT epoch FROM model_epoch) AND j.lease_expires_at>=n
  AND j.journal_state IN('LEASED','RESOLVING') FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT $1,'LOST_FENCE'::text,NULL::text,NULL::bigint,NULL::bigint,NULL::timestamptz,NULL::timestamptz;RETURN;END IF;
 prior:=r.journal_state;
 IF prior='LEASED' THEN
  UPDATE model_journal j SET journal_state='RESOLVING' WHERE j.request_id=$1 RETURNING * INTO r;
 END IF;
 RETURN QUERY SELECT r.request_id,CASE WHEN prior='RESOLVING' THEN 'ALREADY_RESOLVING' ELSE 'MARKED_RESOLVING' END,
  r.journal_state,r.lease_generation,r.cluster_epoch,r.lease_expires_at,NULL::timestamptz;
END$$;

CREATE FUNCTION pg_temp.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)
RETURNS TABLE(request_id uuid,mutation_status text,journal_state text,lease_generation bigint,
 cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz)
LANGUAGE plpgsql AS $$DECLARE r model_journal%ROWTYPE;n timestamptz:=clock_timestamp();BEGIN
 IF $1 IS NULL OR $2 IS NULL OR $2<1 OR $3 IS NULL OR octet_length($3)<>32 OR $4 IS NULL OR $4<1 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid requeue input';END IF;
 SELECT * INTO r FROM model_journal j WHERE j.request_id=$1 AND j.journal_state='RESOLVING'
  AND j.lease_generation=$2 AND j.lease_token_digest=public.digest($3,'sha256')
 AND j.cluster_epoch=$4 AND j.cluster_epoch=(SELECT epoch FROM model_epoch)
  AND j.lease_expires_at>=n FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT $1,'LOST_FENCE'::text,NULL::text,NULL::bigint,NULL::bigint,NULL::timestamptz,NULL::timestamptz;RETURN;END IF;
 PERFORM pg_advisory_xact_lock(pg_temp.paid_reconciliation_request_key_v2($1));
 IF EXISTS(SELECT 1 FROM model_ledger l WHERE l.request_id=$1) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='ledger exists';END IF;
 UPDATE model_journal j SET journal_state='PENDING',next_attempt_at=n+interval '1 second',
  lease_owner=NULL,lease_token_digest=NULL,lease_expires_at=NULL
 WHERE j.request_id=$1 AND j.journal_state='RESOLVING' AND j.lease_generation=$2
  AND j.lease_token_digest=public.digest($3,'sha256') AND j.cluster_epoch=$4
  AND j.cluster_epoch=(SELECT epoch FROM model_epoch) AND j.lease_expires_at>=n RETURNING * INTO r;
 IF NOT FOUND THEN RETURN QUERY SELECT $1,'LOST_FENCE'::text,NULL::text,NULL::bigint,NULL::bigint,NULL::timestamptz,NULL::timestamptz;RETURN;END IF;
 RETURN QUERY SELECT r.request_id,'REQUEUED'::text,r.journal_state,r.lease_generation,r.cluster_epoch,NULL::timestamptz,r.next_attempt_at;
END$$;

CREATE FUNCTION pg_temp.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)
RETURNS TABLE(request_id uuid,mutation_status text,journal_state text,lease_generation bigint,
 cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz)
LANGUAGE plpgsql AS $$DECLARE r model_journal%ROWTYPE;l model_ledger%ROWTYPE;n timestamptz:=clock_timestamp();BEGIN
 IF $1 IS NULL OR $2 IS NULL OR $2<1 OR $3 IS NULL OR octet_length($3)<>32 OR $4 IS NULL OR $4<1 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid complete input';END IF;
 SELECT * INTO r FROM model_journal j WHERE j.request_id=$1 AND j.journal_state='RESOLVING'
  AND j.lease_generation=$2 AND j.lease_token_digest=public.digest($3,'sha256')
 AND j.cluster_epoch=$4 AND j.cluster_epoch=(SELECT epoch FROM model_epoch)
  AND j.lease_expires_at>=n FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT $1,'LOST_FENCE'::text,NULL::text,NULL::bigint,NULL::bigint,NULL::timestamptz,NULL::timestamptz;RETURN;END IF;
 PERFORM pg_advisory_xact_lock(pg_temp.paid_reconciliation_request_key_v2($1));
 SELECT * INTO l FROM model_ledger x WHERE x.request_id=$1;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='ledger proof required';END IF;
 UPDATE model_journal j SET journal_state='COMPLETED',
  completion_examined=l.examined,completion_reconciled=l.reconciled,
  completion_escalated=l.escalated,completion_appended=l.appended,
  completion_incidents=l.incidents,completion_skipped=l.skipped,
  completion_abi_version=l.abi_version,completion_evidence_version=l.evidence_version,
  completion_effects_digest=l.effects_digest,completion_proof_digest=l.proof_digest,
  completion_committed_at=l.committed_at,
  lease_owner=NULL,lease_token_digest=NULL,lease_expires_at=NULL
 WHERE j.request_id=$1 AND j.journal_state='RESOLVING' AND j.lease_generation=$2
  AND j.lease_token_digest=public.digest($3,'sha256') AND j.cluster_epoch=$4
  AND j.cluster_epoch=(SELECT epoch FROM model_epoch) AND j.lease_expires_at>=n RETURNING * INTO r;
 IF NOT FOUND THEN RETURN QUERY SELECT $1,'LOST_FENCE'::text,NULL::text,NULL::bigint,NULL::bigint,NULL::timestamptz,NULL::timestamptz;RETURN;END IF;
 RETURN QUERY SELECT r.request_id,'COMPLETED'::text,r.journal_state,r.lease_generation,r.cluster_epoch,NULL::timestamptz,NULL::timestamptz;
END$$;

CREATE FUNCTION pg_temp.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text)
RETURNS TABLE(request_id uuid,mutation_status text,journal_state text,lease_generation bigint,
 cluster_epoch bigint,lease_expires_at timestamptz,next_attempt_at timestamptz)
LANGUAGE plpgsql AS $$DECLARE r model_journal%ROWTYPE;n timestamptz:=clock_timestamp();BEGIN
 IF $1 IS NULL OR $2 IS NULL OR $2<1 OR $3 IS NULL OR octet_length($3)<>32 OR $4 IS NULL OR $4<1 OR $5 IS NULL OR length(btrim($5))<1 OR length($5)>64 OR $5 NOT IN('INVALID_REQUEST','CONFIGURATION_BLOCKED','MAX_ATTEMPT_QUARANTINE') THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid terminal input';END IF;
 SELECT * INTO r FROM model_journal j WHERE j.request_id=$1 AND j.lease_generation=$2
  AND j.lease_token_digest=public.digest($3,'sha256') AND j.cluster_epoch=$4
  AND j.cluster_epoch=(SELECT epoch FROM model_epoch) AND j.lease_expires_at>=n
  AND (($5='MAX_ATTEMPT_QUARANTINE' AND j.journal_state='RESOLVING') OR
       ($5 IN('INVALID_REQUEST','CONFIGURATION_BLOCKED') AND j.journal_state='LEASED')) FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT $1,'LOST_FENCE'::text,NULL::text,NULL::bigint,NULL::bigint,NULL::timestamptz,NULL::timestamptz;RETURN;END IF;
 PERFORM pg_advisory_xact_lock(pg_temp.paid_reconciliation_request_key_v2($1));
 IF EXISTS(SELECT 1 FROM model_ledger l WHERE l.request_id=$1) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='ledger exists';END IF;
 UPDATE model_journal j SET journal_state='TERMINAL',lease_owner=NULL,lease_token_digest=NULL,lease_expires_at=NULL
  WHERE j.request_id=$1 RETURNING * INTO r;
 RETURN QUERY SELECT r.request_id,'TERMINALIZED'::text,r.journal_state,r.lease_generation,r.cluster_epoch,NULL::timestamptz,NULL::timestamptz;
END$$;

CREATE FUNCTION pg_temp.advance_paid_reconciliation_primary_epoch_v2(bigint,text)
RETURNS TABLE(previous_epoch bigint,cluster_epoch bigint,advanced_at timestamptz)
LANGUAGE plpgsql AS $$DECLARE olde bigint;n timestamptz:=clock_timestamp();BEGIN
 IF $1 IS NULL OR $1<1 OR $1=9223372036854775807 OR $2 IS NULL OR length(btrim($2))<1 OR length($2)>256 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid epoch input';END IF;
 SELECT epoch INTO olde FROM model_epoch FOR UPDATE;
 IF olde<>$1 THEN RAISE EXCEPTION USING ERRCODE='40001';END IF;
 UPDATE model_epoch SET epoch=olde+1;
 UPDATE model_journal SET lease_expires_at=n WHERE journal_state IN('LEASED','RESOLVING');
 RETURN QUERY SELECT olde,olde+1,n;
END$$;

DO $test$
DECLARE q uuid:='80000000-0000-7000-8000-000000000001';qt uuid:='80000000-0000-7000-8000-000000000010';qr uuid:='80000000-0000-7000-8000-000000000011';qre uuid:='80000000-0000-7000-8000-000000000012';qbp uuid:='80000000-0000-7000-8000-000000000013';qbc uuid:='80000000-0000-7000-8000-000000000014';qbl uuid:='80000000-0000-7000-8000-000000000015';qzero uuid:='80000000-0000-7000-8000-000000000016';r record;c record;tok bytea;tok2 bytea;tok3 bytea;tokt bytea;tokr bytea;tokre bytea;tokbp bytea;tokbc bytea;tokbl bytea;t0 timestamptz;base timestamptz;arr uuid[];invalids integer:=0;conflict boolean:=false;immut boolean:=false;digest_guard boolean:=false;badproof boolean:=false;badcounter boolean:=false;badlimit boolean:=false;badzero boolean:=false;
BEGIN
 IF pg_temp.paid_reconciliation_request_key_v2('018f1234-5678-7abc-8def-0123456789ab')<>-3678148999691572584 THEN RAISE EXCEPTION 'request key network-order golden changed';END IF;
 IF pg_temp.model_proof_digest('018f1234-5678-7abc-8def-0123456789ab',100,7,4,1,3,2,1,2,1,
  decode('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f','hex'))<>
  decode('94d73e38039906eb8f3464c6d9a2a04baee2434729511cb012f04f99d5948523','hex') THEN RAISE EXCEPTION 'SQL078 proof golden changed';END IF;
 BEGIN
  INSERT INTO model_journal(request_id,request_limit,journal_state,created_at,next_attempt_at,lease_token_digest)
   VALUES('80000000-0000-7000-8000-000000000099',10,'LEASED',clock_timestamp(),clock_timestamp(),decode('00','hex'));
 EXCEPTION WHEN check_violation THEN digest_guard:=true;END;
 IF NOT digest_guard THEN RAISE EXCEPTION 'token digest length constraint absent';END IF;
 BEGIN PERFORM * FROM pg_temp.enqueue_paid_reconciliation_request_v2(NULL::uuid,10);EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.enqueue_paid_reconciliation_request_v2(gen_random_uuid(),0);EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.enqueue_paid_reconciliation_request_v2(gen_random_uuid(),101);EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.enqueue_paid_reconciliation_request_v2(gen_random_uuid(),NULL::integer);EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.claim_paid_reconciliation_requests_v2(NULL::integer,gen_random_uuid(),interval '1 sec');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.claim_paid_reconciliation_requests_v2(1,NULL::uuid,interval '1 sec');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),NULL::interval);EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '0.5 sec');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '301 sec');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.claim_paid_reconciliation_requests_v2(0,gen_random_uuid(),interval '1 sec');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.claim_paid_reconciliation_requests_v2(101,gen_random_uuid(),interval '1 sec');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.heartbeat_paid_reconciliation_request_v2(q,0,decode(repeat('00',32),'hex'),1,interval '1 sec');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.heartbeat_paid_reconciliation_request_v2(q,1,decode('00','hex'),1,interval '1 sec');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.heartbeat_paid_reconciliation_request_v2(q,1,decode(repeat('00',32),'hex'),0,interval '1 sec');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.heartbeat_paid_reconciliation_request_v2(q,1,decode(repeat('00',32),'hex'),1,interval '0.5 sec');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.heartbeat_paid_reconciliation_request_v2(q,1,decode(repeat('00',32),'hex'),1,NULL::interval);EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.advance_paid_reconciliation_primary_epoch_v2(NULL::bigint,'x');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.advance_paid_reconciliation_primary_epoch_v2(1,'');EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 BEGIN PERFORM * FROM pg_temp.advance_paid_reconciliation_primary_epoch_v2(1,repeat('x',257));EXCEPTION WHEN SQLSTATE '22023' THEN invalids:=invalids+1;END;
 IF invalids<>19 THEN RAISE EXCEPTION 'input boundary failures: %',invalids;END IF;

 SELECT * INTO STRICT r FROM pg_temp.enqueue_paid_reconciliation_request_v2(q,10);
 IF r.enqueue_status<>'ENQUEUED' THEN RAISE EXCEPTION 'enqueue';END IF;
 SELECT * INTO STRICT r FROM pg_temp.enqueue_paid_reconciliation_request_v2(q,10);
 IF r.enqueue_status<>'REPLAY' OR r.request_limit<>10 THEN RAISE EXCEPTION 'replay';END IF;
 BEGIN PERFORM * FROM pg_temp.enqueue_paid_reconciliation_request_v2(q,11);EXCEPTION WHEN SQLSTATE '22023' THEN conflict:=true;END;
 IF NOT conflict THEN RAISE EXCEPTION 'limit conflict accepted';END IF;

 t0:=clock_timestamp(); SELECT * INTO STRICT c FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '30 sec');tok:=c.lease_token;
 IF octet_length(tok)<>32 OR c.lease_generation<>1 OR c.cluster_epoch<>1 OR c.journal_state<>'LEASED'
  OR c.lease_expires_at<t0+interval '29 sec' OR c.lease_expires_at>clock_timestamp()+interval '31 sec' THEN RAISE EXCEPTION 'claim shape/DB clock';END IF;
 SELECT * INTO STRICT r FROM model_journal WHERE request_id=q;
 IF r.lease_token_digest<>public.digest(tok,'sha256') OR r.lease_token_digest=tok THEN RAISE EXCEPTION 'raw token persisted';END IF;

 SELECT * INTO STRICT r FROM pg_temp.heartbeat_paid_reconciliation_request_v2(q,2,tok,1,interval '30 sec');
 IF r.mutation_status<>'LOST_FENCE' OR r.journal_state IS NOT NULL OR r.lease_generation IS NOT NULL OR r.cluster_epoch IS NOT NULL OR r.lease_expires_at IS NOT NULL OR r.next_attempt_at IS NOT NULL THEN RAISE EXCEPTION 'lost fence null ABI';END IF;
 SELECT * INTO STRICT r FROM pg_temp.heartbeat_paid_reconciliation_request_v2(q,1,tok,1,interval '30 sec');
 IF r.mutation_status<>'EXTENDED' OR r.journal_state<>'LEASED' OR r.lease_generation<>1 OR r.cluster_epoch<>1 OR r.lease_expires_at IS NULL OR r.next_attempt_at IS NOT NULL THEN RAISE EXCEPTION 'heartbeat success ABI';END IF;
 SELECT * INTO STRICT r FROM pg_temp.mark_paid_reconciliation_resolving_v2(q,1,tok,1);
 IF r.mutation_status<>'MARKED_RESOLVING' OR r.journal_state<>'RESOLVING' THEN RAISE EXCEPTION 'resolving';END IF;
 SELECT * INTO STRICT r FROM pg_temp.mark_paid_reconciliation_resolving_v2(q,1,tok,1);
 IF r.mutation_status<>'ALREADY_RESOLVING' OR r.journal_state<>'RESOLVING' OR r.lease_generation<>1 OR r.cluster_epoch<>1 THEN RAISE EXCEPTION 'already resolving';END IF;

 UPDATE model_journal SET lease_expires_at=clock_timestamp()-interval '1 sec' WHERE request_id=q;
 SELECT * INTO STRICT c FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '30 sec');tok2:=c.lease_token;
 IF c.journal_state<>'RESOLVING' OR c.lease_generation<>2 OR tok2=tok THEN RAISE EXCEPTION 'resolving recovery/token rotation';END IF;
 SELECT * INTO STRICT r FROM pg_temp.heartbeat_paid_reconciliation_request_v2(q,1,tok,1,interval '30 sec');
 IF r.mutation_status<>'LOST_FENCE' THEN RAISE EXCEPTION 'old generation/token survived';END IF;

 SELECT * INTO STRICT r FROM pg_temp.advance_paid_reconciliation_primary_epoch_v2(1,'failover test');
 IF r.previous_epoch<>1 OR r.cluster_epoch<>2 THEN RAISE EXCEPTION 'epoch advance';END IF;
 SELECT * INTO STRICT r FROM pg_temp.heartbeat_paid_reconciliation_request_v2(q,2,tok2,1,interval '30 sec');
 IF r.mutation_status<>'LOST_FENCE' THEN RAISE EXCEPTION 'stale epoch survived';END IF;
 SELECT * INTO STRICT c FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '30 sec');tok3:=c.lease_token;
 IF c.journal_state<>'RESOLVING' OR c.lease_generation<>3 OR c.cluster_epoch<>2 OR tok3=tok2 THEN RAISE EXCEPTION 'epoch reclaim fence';END IF;

 BEGIN PERFORM * FROM pg_temp.complete_paid_reconciliation_request_v2(q,3,tok3,2); RAISE EXCEPTION 'missing ledger completed';EXCEPTION WHEN SQLSTATE '55000' THEN NULL;END;
 PERFORM pg_temp.insert_model_ledger(ROW(q,10,0,0,0,0,0,0,2,1,
  public.digest('e','sha256'),pg_temp.model_proof_digest(q,10,0,0,0,0,0,0,2,1,public.digest('e','sha256')),clock_timestamp())::model_ledger);
 SELECT * INTO STRICT r FROM pg_temp.complete_paid_reconciliation_request_v2(q,3,tok3,2);
 IF r.mutation_status<>'COMPLETED' OR r.journal_state<>'COMPLETED' THEN RAISE EXCEPTION 'complete binding';END IF;
 SET CONSTRAINTS model_completion_bind IMMEDIATE;
 SELECT * INTO STRICT r FROM model_journal WHERE request_id=q;
 IF ROW(r.completion_examined,r.completion_reconciled,r.completion_escalated,r.completion_appended,
   r.completion_incidents,r.completion_skipped,r.completion_abi_version,r.completion_evidence_version,
   r.completion_effects_digest,r.completion_proof_digest,r.completion_committed_at) IS DISTINCT FROM
  (SELECT ROW(l.examined,l.reconciled,l.escalated,l.appended,l.incidents,l.skipped,l.abi_version,
   l.evidence_version,l.effects_digest,l.proof_digest,l.committed_at) FROM model_ledger l WHERE l.request_id=q)
  THEN RAISE EXCEPTION 'full completion projection mismatch';END IF;
 SELECT * INTO STRICT r FROM pg_temp.requeue_paid_reconciliation_request_v2(q,2,tok2,1);
 IF r.mutation_status<>'LOST_FENCE' THEN RAISE EXCEPTION 'stale requeue probed ledger';END IF;
 SELECT * INTO STRICT r FROM pg_temp.complete_paid_reconciliation_request_v2(q,2,tok2,1);
 IF r.mutation_status<>'LOST_FENCE' THEN RAISE EXCEPTION 'stale complete probed ledger';END IF;
 BEGIN UPDATE model_ledger SET examined=1 WHERE request_id=q;EXCEPTION WHEN SQLSTATE '55000' THEN immut:=true;END;
 IF NOT immut THEN RAISE EXCEPTION 'ledger mutable';END IF;

 PERFORM * FROM pg_temp.enqueue_paid_reconciliation_request_v2(qt,10);
 SELECT * INTO STRICT c FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '30 sec');tokt:=c.lease_token;
 BEGIN PERFORM * FROM pg_temp.terminalize_paid_reconciliation_request_v2(qt,c.lease_generation,tokt,c.cluster_epoch,'NOT_ALLOWLISTED');RAISE EXCEPTION 'terminal allowlist bypass';EXCEPTION WHEN SQLSTATE '22023' THEN NULL;END;
 SELECT * INTO STRICT r FROM pg_temp.terminalize_paid_reconciliation_request_v2(qt,c.lease_generation,tokt,c.cluster_epoch,'INVALID_REQUEST');
 IF r.mutation_status<>'TERMINALIZED' OR r.journal_state<>'TERMINAL' THEN RAISE EXCEPTION 'terminal success';END IF;

 PERFORM * FROM pg_temp.enqueue_paid_reconciliation_request_v2(qr,10);
 SELECT * INTO STRICT c FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '30 sec');tokr:=c.lease_token;
 PERFORM pg_temp.insert_model_ledger(ROW(qr,10,0,0,0,0,0,0,2,1,
  public.digest('er','sha256'),pg_temp.model_proof_digest(qr,10,0,0,0,0,0,0,2,1,public.digest('er','sha256')),clock_timestamp())::model_ledger);
 BEGIN PERFORM * FROM pg_temp.terminalize_paid_reconciliation_request_v2(qr,c.lease_generation,tokr,c.cluster_epoch,'INVALID_REQUEST');RAISE EXCEPTION 'terminal ignored ledger';EXCEPTION WHEN SQLSTATE '55000' THEN NULL;END;

 PERFORM * FROM pg_temp.enqueue_paid_reconciliation_request_v2(qre,10);
 SELECT * INTO STRICT c FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '30 sec');tokre:=c.lease_token;
 SELECT * INTO STRICT r FROM pg_temp.mark_paid_reconciliation_resolving_v2(qre,c.lease_generation,tokre,c.cluster_epoch);
 IF r.mutation_status<>'MARKED_RESOLVING' THEN RAISE EXCEPTION 'requeue setup';END IF;
 SELECT * INTO STRICT r FROM pg_temp.requeue_paid_reconciliation_request_v2(qre,c.lease_generation,tokre,c.cluster_epoch);
 IF r.mutation_status<>'REQUEUED' OR r.journal_state<>'PENDING' OR r.lease_expires_at IS NOT NULL OR r.next_attempt_at IS NULL THEN RAISE EXCEPTION 'requeue success ABI';END IF;
 SELECT * INTO STRICT r FROM model_journal WHERE request_id=qre;
 IF r.journal_state<>'PENDING' OR r.lease_token_digest IS NOT NULL OR r.lease_owner IS NOT NULL OR r.lease_expires_at IS NOT NULL OR r.next_attempt_at IS NULL THEN RAISE EXCEPTION 'requeue did not clear raw lease authority';END IF;

 PERFORM * FROM pg_temp.enqueue_paid_reconciliation_request_v2(qbp,10);
 SELECT * INTO STRICT c FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '30 sec');tokbp:=c.lease_token;
 PERFORM * FROM pg_temp.mark_paid_reconciliation_resolving_v2(qbp,c.lease_generation,tokbp,c.cluster_epoch);
 PERFORM pg_temp.insert_model_ledger(ROW(qbp,10,0,0,0,0,0,0,2,1,public.digest('bp','sha256'),public.digest('forged','sha256'),clock_timestamp())::model_ledger);
 BEGIN PERFORM * FROM pg_temp.complete_paid_reconciliation_request_v2(qbp,c.lease_generation,tokbp,c.cluster_epoch);EXCEPTION WHEN check_violation THEN badproof:=true;END;
 IF NOT badproof THEN RAISE EXCEPTION 'forged proof accepted';END IF;

 PERFORM * FROM pg_temp.enqueue_paid_reconciliation_request_v2(qbc,10);
 SELECT * INTO STRICT c FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '30 sec');tokbc:=c.lease_token;
 PERFORM * FROM pg_temp.mark_paid_reconciliation_resolving_v2(qbc,c.lease_generation,tokbc,c.cluster_epoch);
 PERFORM pg_temp.insert_model_ledger(ROW(qbc,10,1,1,1,1,0,0,2,1,public.digest('bc','sha256'),
  pg_temp.model_proof_digest(qbc,10,1,1,1,1,0,0,2,1,public.digest('bc','sha256')),clock_timestamp())::model_ledger);
 BEGIN PERFORM * FROM pg_temp.complete_paid_reconciliation_request_v2(qbc,c.lease_generation,tokbc,c.cluster_epoch);EXCEPTION WHEN check_violation THEN badcounter:=true;END;
 IF NOT badcounter THEN RAISE EXCEPTION 'invalid counter partition accepted';END IF;

 PERFORM * FROM pg_temp.enqueue_paid_reconciliation_request_v2(qbl,10);
 SELECT * INTO STRICT c FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '30 sec');tokbl:=c.lease_token;
 PERFORM * FROM pg_temp.mark_paid_reconciliation_resolving_v2(qbl,c.lease_generation,tokbl,c.cluster_epoch);
 PERFORM pg_temp.insert_model_ledger(ROW(qbl,10,11,0,0,0,11,0,2,1,public.digest('bl','sha256'),
  pg_temp.model_proof_digest(qbl,10,11,0,0,0,11,0,2,1,public.digest('bl','sha256')),clock_timestamp())::model_ledger);
 BEGIN PERFORM * FROM pg_temp.complete_paid_reconciliation_request_v2(qbl,c.lease_generation,tokbl,c.cluster_epoch);EXCEPTION WHEN check_violation THEN badlimit:=true;END;
 IF NOT badlimit THEN RAISE EXCEPTION 'examined above request limit accepted';END IF;

 BEGIN
  PERFORM pg_temp.insert_model_ledger(ROW(qzero,10,0,0,0,0,0,0,2,1,decode(repeat('00',32),'hex'),
   pg_temp.model_proof_digest(qzero,10,0,0,0,0,0,0,2,1,decode(repeat('00',32),'hex')),clock_timestamp())::model_ledger);
 EXCEPTION WHEN check_violation THEN badzero:=true;END;
 IF NOT badzero THEN RAISE EXCEPTION 'zero effects digest accepted';END IF;

 SELECT count(*) INTO r FROM pg_temp.claim_paid_reconciliation_requests_v2(1,gen_random_uuid(),interval '30 sec');
 IF r.count<>0 THEN RAISE EXCEPTION 'no-work cardinality';END IF;

 base:=clock_timestamp()-interval '1 minute';
 INSERT INTO model_journal(request_id,request_limit,journal_state,created_at,next_attempt_at,lease_generation,lease_token_digest,cluster_epoch,lease_expires_at) VALUES
 ('80000000-0000-7000-8000-000000000002',10,'PENDING',base,base,0,NULL,NULL,NULL),
 ('80000000-0000-7000-8000-000000000003',10,'RESOLVING',base+interval '1 sec',base,4,public.digest(gen_random_bytes(32),'sha256'),2,base),
 ('80000000-0000-7000-8000-000000000004',10,'PENDING',base,base,0,NULL,NULL,NULL);
 SELECT array_agg(x.request_id ORDER BY x.ordinality) INTO arr
 FROM pg_temp.claim_paid_reconciliation_requests_v2(3,gen_random_uuid(),interval '30 sec') WITH ORDINALITY AS x;
 IF cardinality(arr)<>3 OR arr[1]<>'80000000-0000-7000-8000-000000000003'::uuid THEN RAISE EXCEPTION 'RESOLVING tie priority: %',arr;END IF;
 IF arr[2]<>'80000000-0000-7000-8000-000000000002'::uuid OR arr[3]<>'80000000-0000-7000-8000-000000000004'::uuid THEN RAISE EXCEPTION 'created/request tie order: %',arr;END IF;
END $test$;

DO $abi$
DECLARE x record;sig text;common constant text:='TABLE(request_id uuid, mutation_status text, journal_state text, lease_generation bigint, cluster_epoch bigint, lease_expires_at timestamp with time zone, next_attempt_at timestamp with time zone)';
BEGIN
 SELECT pg_get_function_result('pg_temp.enqueue_paid_reconciliation_request_v2(uuid,integer)'::regprocedure) r INTO x;
 IF x.r<>'TABLE(request_id uuid, request_limit integer, journal_state text, enqueue_status text, created_at timestamp with time zone)' THEN RAISE EXCEPTION 'enqueue ABI %',x.r;END IF;
 SELECT pg_get_function_result('pg_temp.claim_paid_reconciliation_requests_v2(integer,uuid,interval)'::regprocedure) r INTO x;
 IF x.r<>'TABLE(request_id uuid, request_limit integer, journal_state text, lease_owner uuid, lease_generation bigint, lease_token bytea, cluster_epoch bigint, lease_expires_at timestamp with time zone, next_attempt_at timestamp with time zone, attempt_count integer)' THEN RAISE EXCEPTION 'claim ABI %',x.r;END IF;
 FOREACH sig IN ARRAY ARRAY[
  'pg_temp.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval)',
  'pg_temp.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint)',
  'pg_temp.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)',
  'pg_temp.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)',
  'pg_temp.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text)'
 ] LOOP
  SELECT pg_get_function_result(to_regprocedure(sig)) r INTO x;
  IF x.r<>common THEN RAISE EXCEPTION 'mutator ABI %: %',sig,x.r;END IF;
 END LOOP;
 SELECT pg_get_function_result('pg_temp.advance_paid_reconciliation_primary_epoch_v2(bigint,text)'::regprocedure) r INTO x;
 IF x.r<>'TABLE(previous_epoch bigint, cluster_epoch bigint, advanced_at timestamp with time zone)' THEN RAISE EXCEPTION 'epoch ABI %',x.r;END IF;
 IF EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='model_journal'::regclass AND attname='lease_token' AND NOT attisdropped) THEN RAISE EXCEPTION 'raw token column exists';END IF;
END $abi$;

ROLLBACK;
\echo 'SQL080 M29 V2 pg_temp journal exact-ABI behavior baseline: PASS'
