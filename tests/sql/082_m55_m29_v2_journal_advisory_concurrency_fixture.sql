\set ON_ERROR_STOP on
-- MODEL ONLY. Persistent solely inside the disposable database named below.
-- Required launch: PGOPTIONS='-c w2cpay.fixture_mode=advisory_concurrency'
-- Never run against development, staging or production databases.
--
-- PRIMARY EVIDENCE API: atomic_requeue_v1 / atomic_terminal_v1 are the intended
-- single-call owner-command model. A two-session test must use these for the
-- four main scenarios. If writer COMMIT is not visible after the advisory wait
-- and an atomic call mutates, the frozen single-call contract is unsafe.
--
-- DIAGNOSTIC CONTROL protocol (one READ COMMITTED transaction/connection):
--   SELECT status FROM m55_journal_concurrency_fixture.prepare_requeue_v1(...);
--   SELECT status FROM m55_journal_concurrency_fixture.finish_requeue_v1(...);
-- terminal uses prepare_terminal_v1/finish_terminal_v1 identically.
-- prepare blocks behind the writer's transaction advisory lock. finish is a
-- distinct statement and therefore observes writer COMMIT or ROLLBACK.
--
-- Stable scenarios, generation=1, epoch=1:
--   ...0201 writer COMMIT   then requeue  -> 55000
--   ...0202 writer ROLLBACK then requeue  -> REQUEUED
--   ...0203 writer COMMIT   then terminal -> 55000
--   ...0204 writer ROLLBACK then terminal -> TERMINALIZED
--   ...0205 writer holds lock, wrong token -> immediate LOST_FENCE, zero audit
-- Raw test token is SHA256(UTF8('W2CPAY_M55_FIXTURE_TOKEN|' || canonical UUID)).
-- It is computed by the Go fixture client; PostgreSQL persists only SHA256(raw).

DO $guard$
BEGIN
 IF current_setting('server_version_num')::integer NOT BETWEEN 160000 AND 169999 THEN
  RAISE EXCEPTION 'SQL082 requires PostgreSQL 16';END IF;
 IF current_database()<>'w2cpay_m55_journal_concurrency_fixture' THEN
  RAISE EXCEPTION 'SQL082 disposable database guard failed: %',current_database();END IF;
 IF current_setting('w2cpay.fixture_mode',true) IS DISTINCT FROM 'advisory_concurrency' THEN
  RAISE EXCEPTION 'SQL082 fixture GUC guard failed';END IF;
END $guard$;

DROP SCHEMA IF EXISTS m55_journal_concurrency_fixture CASCADE;
CREATE SCHEMA m55_journal_concurrency_fixture;
COMMENT ON SCHEMA m55_journal_concurrency_fixture IS
 'MODEL ONLY disposable two-session M55 journal advisory fixture; never production';
SET search_path=m55_journal_concurrency_fixture,pg_catalog;

CREATE FUNCTION request_key_v1(uuid) RETURNS bigint
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$
 SELECT ('x'||encode(substring(public.digest(
  convert_to('W2CPAY_M29_V2_INVOCATION','UTF8')||pg_catalog.uuid_send($1),'sha256')
  FROM 1 FOR 8),'hex'))::bit(64)::bigint
$$;

CREATE TABLE journal_model(
 request_id uuid PRIMARY KEY,
 journal_state text NOT NULL CHECK(journal_state IN('RESOLVING','PENDING','TERMINAL')),
 lease_generation bigint NOT NULL CHECK(lease_generation>0),
 lease_token_digest bytea CHECK(lease_token_digest IS NULL OR octet_length(lease_token_digest)=32),
 cluster_epoch bigint NOT NULL CHECK(cluster_epoch>0),
 lease_expires_at timestamptz,
 next_attempt_at timestamptz,
 CHECK((journal_state='RESOLVING' AND lease_expires_at IS NOT NULL AND lease_token_digest IS NOT NULL) OR
       (journal_state IN('PENDING','TERMINAL') AND lease_expires_at IS NULL AND lease_token_digest IS NULL)));
CREATE TABLE invocation_ledger_model(
 request_id uuid PRIMARY KEY,
 writer_marker text NOT NULL,
 inserted_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE prepared_operation_model(
 backend_pid integer NOT NULL,
 transaction_id bigint NOT NULL,
 request_id uuid NOT NULL,
 operation text NOT NULL CHECK(operation IN('REQUEUE','TERMINAL')),
 prepared_statement_at timestamptz NOT NULL,
 PRIMARY KEY(backend_pid,transaction_id,request_id,operation));
CREATE TABLE transition_audit_model(
 audit_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 request_id uuid NOT NULL,
 action text NOT NULL CHECK(action IN('REQUEUED','TERMINALIZED')),
 prior_state text NOT NULL CHECK(prior_state='RESOLVING'),
 new_state text NOT NULL CHECK(new_state IN('PENDING','TERMINAL')),
 lease_generation bigint NOT NULL,
 cluster_epoch bigint NOT NULL,
 created_at timestamptz NOT NULL);
CREATE FUNCTION reject_audit_change() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$BEGIN
 RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='fixture transition audit append-only';END$$;
CREATE TRIGGER transition_audit_append_only BEFORE UPDATE OR DELETE ON transition_audit_model
 FOR EACH ROW EXECUTE FUNCTION reject_audit_change();

CREATE FUNCTION fixture_raw_token(uuid) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$
 SELECT public.digest(convert_to('W2CPAY_M55_FIXTURE_TOKEN|'||lower($1::text),'UTF8'),'sha256')
$$;
REVOKE ALL ON FUNCTION fixture_raw_token(uuid) FROM PUBLIC;

CREATE FUNCTION reset_v1() RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$
DECLARE u uuid;
BEGIN
 TRUNCATE invocation_ledger_model,prepared_operation_model,transition_audit_model,journal_model RESTART IDENTITY;
 FOREACH u IN ARRAY ARRAY[
  '82000000-0000-7000-8000-000000000201'::uuid,
  '82000000-0000-7000-8000-000000000202'::uuid,
  '82000000-0000-7000-8000-000000000203'::uuid,
  '82000000-0000-7000-8000-000000000204'::uuid,
  '82000000-0000-7000-8000-000000000205'::uuid] LOOP
  INSERT INTO journal_model VALUES(u,'RESOLVING',1,
   public.digest(fixture_raw_token(u),'sha256'),1,clock_timestamp()+interval '1 hour',NULL);
 END LOOP;
END$$;

CREATE FUNCTION writer_insert_ledger_v1(uuid,text) RETURNS bigint
LANGUAGE plpgsql SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$DECLARE k bigint;BEGIN
 IF $1 IS NULL OR $2 IS NULL OR length(btrim($2))<1 OR length($2)>128 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid writer input';END IF;
 k:=request_key_v1($1);PERFORM pg_advisory_xact_lock(k);
 INSERT INTO invocation_ledger_model(request_id,writer_marker) VALUES($1,$2);
 RETURN k;
END$$;

CREATE FUNCTION atomic_operation_v1(uuid,bigint,bytea,bigint,text)
RETURNS TABLE(request_id uuid,status text,journal_state text)
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$DECLARE r journal_model%ROWTYPE;n timestamptz:=clock_timestamp();BEGIN
 IF $1 IS NULL OR $2 IS NULL OR $2<1 OR $3 IS NULL OR octet_length($3)<>32 OR
  $4 IS NULL OR $4<1 OR $5 IS NULL OR $5 NOT IN('REQUEUE','TERMINAL') THEN
  RAISE EXCEPTION USING ERRCODE='22023';END IF;
 SELECT * INTO r FROM journal_model j WHERE j.request_id=$1 AND j.journal_state='RESOLVING'
  AND j.lease_generation=$2 AND j.lease_token_digest=public.digest($3,'sha256')
  AND j.cluster_epoch=$4 AND j.lease_expires_at>=n FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT $1,'LOST_FENCE'::text,NULL::text;RETURN;END IF;
 PERFORM pg_advisory_xact_lock(request_key_v1($1));
 -- Deliberately inside the same function call. The concurrency runner must
 -- prove whether PG16 SPI observes a writer commit that released the lock.
 IF EXISTS(SELECT 1 FROM invocation_ledger_model l WHERE l.request_id=$1) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='committed invocation ledger exists';END IF;
 IF $5='REQUEUE' THEN
  UPDATE journal_model SET journal_state='PENDING',lease_expires_at=NULL,
   next_attempt_at=clock_timestamp()+interval '1 second',lease_token_digest=NULL
   WHERE journal_model.request_id=$1 RETURNING * INTO r;
  INSERT INTO transition_audit_model(request_id,action,prior_state,new_state,lease_generation,cluster_epoch,created_at)
   VALUES($1,'REQUEUED','RESOLVING','PENDING',$2,$4,clock_timestamp());
  RETURN QUERY SELECT $1,'REQUEUED'::text,r.journal_state;
 ELSE
  UPDATE journal_model SET journal_state='TERMINAL',lease_expires_at=NULL,
   next_attempt_at=NULL,lease_token_digest=NULL
   WHERE journal_model.request_id=$1 RETURNING * INTO r;
  INSERT INTO transition_audit_model(request_id,action,prior_state,new_state,lease_generation,cluster_epoch,created_at)
   VALUES($1,'TERMINALIZED','RESOLVING','TERMINAL',$2,$4,clock_timestamp());
  RETURN QUERY SELECT $1,'TERMINALIZED'::text,r.journal_state;
 END IF;
END$$;
CREATE FUNCTION atomic_requeue_v1(uuid,bigint,bytea,bigint)
RETURNS TABLE(request_id uuid,status text,journal_state text)
LANGUAGE sql VOLATILE SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$SELECT * FROM atomic_operation_v1($1,$2,$3,$4,'REQUEUE')$$;
CREATE FUNCTION atomic_terminal_v1(uuid,bigint,bytea,bigint)
RETURNS TABLE(request_id uuid,status text,journal_state text)
LANGUAGE sql VOLATILE SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$SELECT * FROM atomic_operation_v1($1,$2,$3,$4,'TERMINAL')$$;

CREATE FUNCTION prepare_operation_v1(uuid,bigint,bytea,bigint,text)
RETURNS TABLE(request_id uuid,status text,request_key bigint)
LANGUAGE plpgsql SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$DECLARE r journal_model%ROWTYPE;k bigint;n timestamptz:=clock_timestamp();BEGIN
 IF $1 IS NULL OR $2 IS NULL OR $2<1 OR $3 IS NULL OR octet_length($3)<>32 OR
  $4 IS NULL OR $4<1 OR $5 IS NULL OR $5 NOT IN('REQUEUE','TERMINAL') THEN
  RAISE EXCEPTION USING ERRCODE='22023';END IF;
 SELECT * INTO r FROM journal_model j WHERE j.request_id=$1 AND j.journal_state='RESOLVING'
  AND j.lease_generation=$2 AND j.lease_token_digest=public.digest($3,'sha256')
  AND j.cluster_epoch=$4 AND j.lease_expires_at>=n FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT $1,'LOST_FENCE'::text,NULL::bigint;RETURN;END IF;
 k:=request_key_v1($1);PERFORM pg_advisory_xact_lock(k);
 INSERT INTO prepared_operation_model VALUES(pg_backend_pid(),txid_current(),$1,$5,statement_timestamp());
 RETURN QUERY SELECT $1,'FENCED'::text,k;
END$$;
CREATE FUNCTION prepare_requeue_v1(uuid,bigint,bytea,bigint)
RETURNS TABLE(request_id uuid,status text,request_key bigint)
LANGUAGE sql SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$SELECT * FROM prepare_operation_v1($1,$2,$3,$4,'REQUEUE')$$;
CREATE FUNCTION prepare_terminal_v1(uuid,bigint,bytea,bigint)
RETURNS TABLE(request_id uuid,status text,request_key bigint)
LANGUAGE sql SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$SELECT * FROM prepare_operation_v1($1,$2,$3,$4,'TERMINAL')$$;

CREATE FUNCTION finish_operation_v1(uuid,bigint,bytea,bigint,text)
RETURNS TABLE(request_id uuid,status text,journal_state text)
LANGUAGE plpgsql SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$DECLARE r journal_model%ROWTYPE;p timestamptz;n timestamptz:=clock_timestamp();BEGIN
 IF $1 IS NULL OR $2 IS NULL OR $2<1 OR $3 IS NULL OR octet_length($3)<>32 OR
  $4 IS NULL OR $4<1 OR $5 IS NULL OR $5 NOT IN('REQUEUE','TERMINAL') THEN
  RAISE EXCEPTION USING ERRCODE='22023';END IF;
 SELECT prepared_statement_at INTO p FROM prepared_operation_model WHERE
  backend_pid=pg_backend_pid() AND transaction_id=txid_current() AND request_id=$1 AND operation=$5;
 IF NOT FOUND OR statement_timestamp()<=p THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='separate prepared statement required';END IF;
 SELECT * INTO STRICT r FROM journal_model j WHERE j.request_id=$1 AND j.journal_state='RESOLVING'
  AND j.lease_generation=$2 AND j.lease_token_digest=public.digest($3,'sha256')
  AND j.cluster_epoch=$4 AND j.lease_expires_at>=n FOR UPDATE;
 IF EXISTS(SELECT 1 FROM invocation_ledger_model l WHERE l.request_id=$1) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='committed invocation ledger exists';END IF;
 IF $5='REQUEUE' THEN
  UPDATE journal_model SET journal_state='PENDING',lease_expires_at=NULL,
   next_attempt_at=n+interval '1 second',lease_token_digest=NULL WHERE journal_model.request_id=$1
   RETURNING * INTO r;
  INSERT INTO transition_audit_model(request_id,action,prior_state,new_state,lease_generation,cluster_epoch,created_at)
   VALUES($1,'REQUEUED','RESOLVING','PENDING',$2,$4,clock_timestamp());
  RETURN QUERY SELECT $1,'REQUEUED'::text,r.journal_state;
 ELSE
  UPDATE journal_model SET journal_state='TERMINAL',lease_expires_at=NULL,
   next_attempt_at=NULL,lease_token_digest=NULL WHERE journal_model.request_id=$1
   RETURNING * INTO r;
  INSERT INTO transition_audit_model(request_id,action,prior_state,new_state,lease_generation,cluster_epoch,created_at)
   VALUES($1,'TERMINALIZED','RESOLVING','TERMINAL',$2,$4,clock_timestamp());
  RETURN QUERY SELECT $1,'TERMINALIZED'::text,r.journal_state;
 END IF;
 DELETE FROM prepared_operation_model WHERE backend_pid=pg_backend_pid() AND transaction_id=txid_current()
  AND request_id=$1 AND operation=$5;
END$$;
CREATE FUNCTION finish_requeue_v1(uuid,bigint,bytea,bigint)
RETURNS TABLE(request_id uuid,status text,journal_state text)
LANGUAGE sql SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$SELECT * FROM finish_operation_v1($1,$2,$3,$4,'REQUEUE')$$;
CREATE FUNCTION finish_terminal_v1(uuid,bigint,bytea,bigint)
RETURNS TABLE(request_id uuid,status text,journal_state text)
LANGUAGE sql SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$SELECT * FROM finish_operation_v1($1,$2,$3,$4,'TERMINAL')$$;

CREATE FUNCTION read_state_v1(uuid)
RETURNS TABLE(request_id uuid,journal_state text,lease_generation bigint,
 cluster_epoch bigint,has_ledger boolean,token_digest_length integer,audit_count bigint)
LANGUAGE sql STABLE SET search_path=pg_catalog,m55_journal_concurrency_fixture AS $$SELECT j.request_id,j.journal_state,j.lease_generation,j.cluster_epoch,
 EXISTS(SELECT 1 FROM invocation_ledger_model l WHERE l.request_id=j.request_id),
 octet_length(j.lease_token_digest),
 (SELECT count(*) FROM transition_audit_model a WHERE a.request_id=j.request_id)
 FROM journal_model j WHERE j.request_id=$1$$;

SELECT reset_v1();
DO $smoke$
DECLARE n integer;k bigint;
BEGIN
 SELECT count(*) INTO n FROM journal_model;
 IF n<>5 OR EXISTS(SELECT 1 FROM journal_model WHERE octet_length(lease_token_digest)<>32) OR
  EXISTS(SELECT 1 FROM transition_audit_model) THEN
  RAISE EXCEPTION 'SQL082 seed failed';END IF;
 k:=request_key_v1('018f1234-5678-7abc-8def-0123456789ab');
 IF k<>-3678148999691572584 THEN RAISE EXCEPTION 'request key golden changed: %',k;END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
  WHERE p.oid='m55_journal_concurrency_fixture.fixture_raw_token(uuid)'::regprocedure
   AND a.grantee=0 AND a.privilege_type='EXECUTE') THEN
  RAISE EXCEPTION 'raw token helper exposed to PUBLIC';END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='m55_journal_concurrency_fixture'
   AND p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, m55_journal_concurrency_fixture']::text[]) THEN
  RAISE EXCEPTION 'fixture function search_path is not exact';END IF;
END $smoke$;
RESET search_path;
\echo 'SQL082 disposable M55 journal advisory concurrency fixture: COMPILE/SEED PASS'
