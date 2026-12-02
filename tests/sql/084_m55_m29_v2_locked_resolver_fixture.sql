\set ON_ERROR_STOP on
-- MODEL ONLY. Disposable PG16 locked-resolver fixture; never production.
-- Stable writer requests: ...8401 COMMIT race, ...8402 ROLLBACK race;
-- ...8403 seeded COMMITTED smoke, ...8404 ABSENT smoke. Go protocol:
-- BEGIN READ COMMITTED READ ONLY; statement 1 lock_paid...($1); statement 2
-- resolve...($1); COMMIT. set_fault_v1 is test-admin only and defaults NONE.
DO $guard$ BEGIN
 IF pg_catalog.current_setting('server_version_num')::int NOT BETWEEN 160000 AND 169999 THEN RAISE EXCEPTION 'PG16 required';END IF;
 IF pg_catalog.current_database()<>'w2cpay_m55_locked_resolver_fixture' THEN RAISE EXCEPTION 'wrong disposable DB';END IF;
 IF pg_catalog.current_setting('w2cpay.fixture_mode',true) IS DISTINCT FROM 'locked_resolver' THEN RAISE EXCEPTION 'fixture GUC missing';END IF;
END $guard$;
DROP SCHEMA IF EXISTS m55_locked_resolver_fixture CASCADE;
CREATE SCHEMA m55_locked_resolver_fixture;
REVOKE ALL ON SCHEMA m55_locked_resolver_fixture FROM PUBLIC;

CREATE TABLE m55_locked_resolver_fixture.invocation_ledger_model(
 request_id uuid PRIMARY KEY,request_limit integer NOT NULL CHECK(request_limit BETWEEN 1 AND 100),
 examined bigint NOT NULL,reconciled bigint NOT NULL,escalated bigint NOT NULL,appended bigint NOT NULL,
 incidents bigint NOT NULL,skipped bigint NOT NULL,abi_version integer NOT NULL,evidence_version integer NOT NULL,
 effects_digest bytea NOT NULL CHECK(pg_catalog.octet_length(effects_digest)=32 AND effects_digest<>pg_catalog.decode(pg_catalog.repeat('00',32),'hex')),
 proof_digest bytea NOT NULL CHECK(pg_catalog.octet_length(proof_digest)=32),committed_at timestamptz NOT NULL);
CREATE TABLE m55_locked_resolver_fixture.fault_control_model(
 singleton boolean PRIMARY KEY CHECK(singleton),mode text NOT NULL CHECK(mode IN('NONE','TAMPER_PROOF','BAD_ABSENT_NULL','DUPLICATE_ROW')));
INSERT INTO m55_locked_resolver_fixture.fault_control_model VALUES(true,'NONE');

CREATE FUNCTION m55_locked_resolver_fixture.request_key_v1(uuid) RETURNS bigint
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path=pg_catalog,m55_locked_resolver_fixture AS $$
 SELECT ('x'||pg_catalog.encode(pg_catalog.substring(public.digest(pg_catalog.convert_to('W2CPAY_M29_V2_INVOCATION','UTF8')||pg_catalog.uuid_send($1),'sha256'),1,8),'hex'))::bit(64)::bigint$$;
CREATE FUNCTION m55_locked_resolver_fixture.proof_digest_v1(uuid,integer,bigint,bigint,bigint,bigint,bigint,bigint,integer,integer,bytea)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,m55_locked_resolver_fixture AS $$
 WITH f(o,b) AS (VALUES
 (1,pg_catalog.convert_to('W2CPAY_M29_V2_PROOF','UTF8')||pg_catalog.decode('00','hex')),(2,pg_catalog.uuid_send($1)),(3,pg_catalog.int4send($2)),
 (4,pg_catalog.int8send($3)),(5,pg_catalog.int8send($4)),(6,pg_catalog.int8send($5)),(7,pg_catalog.int8send($6)),(8,pg_catalog.int8send($7)),(9,pg_catalog.int8send($8)),
 (10,pg_catalog.int4send($9)),(11,pg_catalog.int4send($10)),(12,$11))
 SELECT public.digest(pg_catalog.string_agg(pg_catalog.int4send(pg_catalog.octet_length(b))||b,''::bytea ORDER BY o),'sha256') FROM f$$;
CREATE FUNCTION m55_locked_resolver_fixture.reject_ledger_change_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,m55_locked_resolver_fixture AS $$BEGIN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='ledger append-only';END$$;
CREATE TRIGGER ledger_no_update_delete BEFORE UPDATE OR DELETE ON m55_locked_resolver_fixture.invocation_ledger_model
 FOR EACH ROW EXECUTE FUNCTION m55_locked_resolver_fixture.reject_ledger_change_v1();
CREATE TRIGGER ledger_no_truncate BEFORE TRUNCATE ON m55_locked_resolver_fixture.invocation_ledger_model
 FOR EACH STATEMENT EXECUTE FUNCTION m55_locked_resolver_fixture.reject_ledger_change_v1();

CREATE FUNCTION m55_locked_resolver_fixture.writer_insert_ledger_v1(uuid) RETURNS bigint
LANGUAGE plpgsql SET search_path=pg_catalog,m55_locked_resolver_fixture AS $$DECLARE k bigint;e bytea;BEGIN
 IF $1 IS NULL THEN RAISE EXCEPTION USING ERRCODE='22023';END IF;k:=m55_locked_resolver_fixture.request_key_v1($1);
 PERFORM pg_catalog.pg_advisory_xact_lock(k);e:=public.digest(pg_catalog.convert_to('effects|'||pg_catalog.lower($1::text),'UTF8'),'sha256');
 INSERT INTO m55_locked_resolver_fixture.invocation_ledger_model VALUES($1,10,7,4,1,3,2,1,2,1,e,
  m55_locked_resolver_fixture.proof_digest_v1($1,10,7,4,1,3,2,1,2,1,e),pg_catalog.clock_timestamp());RETURN k;END$$;
CREATE FUNCTION m55_locked_resolver_fixture.lock_paid_reconciliation_request_v2(uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,m55_locked_resolver_fixture AS $$BEGIN
 IF $1 IS NULL THEN RAISE EXCEPTION USING ERRCODE='22023';END IF;
 IF pg_catalog.current_database()<>'w2cpay_m55_locked_resolver_fixture'
  OR pg_catalog.current_setting('transaction_isolation')<>'read committed'
  OR pg_catalog.current_setting('transaction_read_only')<>'on'
  OR pg_catalog.pg_is_in_recovery() THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='locked resolver transaction boundary required';END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(m55_locked_resolver_fixture.request_key_v1($1));END$$;
-- Negative control only: the statement snapshot is fixed before this CTE waits.
-- A concurrent writer COMMIT therefore remains invisible to the ledger EXISTS.
CREATE FUNCTION m55_locked_resolver_fixture.one_statement_lock_and_resolve_negative_v1(uuid) RETURNS boolean
LANGUAGE sql VOLATILE STRICT SET search_path=pg_catalog,m55_locked_resolver_fixture AS $$
 WITH locked AS MATERIALIZED (
  SELECT m55_locked_resolver_fixture.lock_paid_reconciliation_request_v2($1) AS token
 )
 SELECT EXISTS(SELECT 1 FROM m55_locked_resolver_fixture.invocation_ledger_model l WHERE l.request_id=$1)
 FROM locked$$;
CREATE FUNCTION m55_locked_resolver_fixture.holds_request_lock_v1(uuid) RETURNS boolean
LANGUAGE sql VOLATILE STRICT SET search_path=pg_catalog,m55_locked_resolver_fixture AS $$
 WITH k AS (SELECT m55_locked_resolver_fixture.request_key_v1($1)::bit(64) b)
 SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks l,k WHERE l.locktype='advisory' AND l.pid=pg_catalog.pg_backend_pid() AND l.granted
  AND l.mode='ExclusiveLock' AND l.objsubid=1
 AND l.classid::bigint=(pg_catalog.substring(k.b,1,32)::bit(32)::bigint)
 AND l.objid::bigint=(pg_catalog.substring(k.b,33,32)::bit(32)::bigint))$$;

CREATE FUNCTION m55_locked_resolver_fixture.resolve_paid_reconciliation_v2(uuid)
RETURNS TABLE(resolution_status text,request_id uuid,request_limit integer,
 examined bigint,reconciled bigint,escalated bigint,appended bigint,incidents bigint,skipped bigint,
 abi_version integer,evidence_version integer,effects_digest bytea,proof_digest bytea,committed_at timestamptz)
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,m55_locked_resolver_fixture AS $$
DECLARE l m55_locked_resolver_fixture.invocation_ledger_model%ROWTYPE;m text;BEGIN
 IF $1 IS NULL THEN RAISE EXCEPTION USING ERRCODE='22023';END IF;
 IF NOT m55_locked_resolver_fixture.holds_request_lock_v1($1) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='request lock required';END IF;
 SELECT mode INTO STRICT m FROM m55_locked_resolver_fixture.fault_control_model WHERE singleton;
 SELECT * INTO l FROM m55_locked_resolver_fixture.invocation_ledger_model x WHERE x.request_id=$1;
 IF FOUND THEN
  RETURN QUERY SELECT 'COMMITTED'::text,l.request_id,l.request_limit,l.examined,l.reconciled,l.escalated,l.appended,l.incidents,l.skipped,
   l.abi_version,l.evidence_version,l.effects_digest,CASE WHEN m='TAMPER_PROOF' THEN public.digest(l.proof_digest,'sha256') ELSE l.proof_digest END,l.committed_at;
  IF m='DUPLICATE_ROW' THEN RETURN QUERY SELECT 'COMMITTED'::text,l.request_id,l.request_limit,l.examined,l.reconciled,l.escalated,l.appended,l.incidents,l.skipped,l.abi_version,l.evidence_version,l.effects_digest,l.proof_digest,l.committed_at;END IF;
 ELSE
  RETURN QUERY SELECT 'ABSENT'::text,$1,CASE WHEN m='BAD_ABSENT_NULL' THEN 0 ELSE NULL END::integer,
   NULL::bigint,NULL::bigint,NULL::bigint,NULL::bigint,NULL::bigint,NULL::bigint,NULL::integer,NULL::integer,NULL::bytea,NULL::bytea,NULL::timestamptz;
 END IF;END$$;
CREATE FUNCTION m55_locked_resolver_fixture.set_fault_v1(text) RETURNS void
LANGUAGE sql VOLATILE SET search_path=pg_catalog,m55_locked_resolver_fixture AS $$
 UPDATE m55_locked_resolver_fixture.fault_control_model SET mode=$1 WHERE singleton$$;
CREATE FUNCTION m55_locked_resolver_fixture.read_evidence_v1(uuid)
RETURNS TABLE(has_ledger boolean,fault_mode text) LANGUAGE sql STABLE
 SET search_path=pg_catalog,m55_locked_resolver_fixture AS $$SELECT EXISTS(SELECT 1 FROM m55_locked_resolver_fixture.invocation_ledger_model WHERE request_id=$1),mode FROM m55_locked_resolver_fixture.fault_control_model WHERE singleton$$;

REVOKE ALL ON ALL TABLES IN SCHEMA m55_locked_resolver_fixture FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA m55_locked_resolver_fixture FROM PUBLIC;
-- Disposable runner uses the database owner; no production/capability grant exists.
GRANT USAGE ON SCHEMA m55_locked_resolver_fixture TO CURRENT_USER;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA m55_locked_resolver_fixture TO CURRENT_USER;

BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
DO $catalog$ DECLARE got text;unlocked boolean:=false;proc_row record;BEGIN
 SELECT pg_catalog.pg_get_function_result('m55_locked_resolver_fixture.resolve_paid_reconciliation_v2(uuid)'::regprocedure) INTO got;
 IF got<>'TABLE(resolution_status text, request_id uuid, request_limit integer, examined bigint, reconciled bigint, escalated bigint, appended bigint, incidents bigint, skipped bigint, abi_version integer, evidence_version integer, effects_digest bytea, proof_digest bytea, committed_at timestamp with time zone)' THEN RAISE EXCEPTION 'resolver ABI changed: %',got;END IF;
 IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_proc p CROSS JOIN LATERAL pg_catalog.unnest(p.proargmodes) m(mode)
  WHERE p.oid='m55_locked_resolver_fixture.resolve_paid_reconciliation_v2(uuid)'::regprocedure AND m.mode='t')<>14 THEN RAISE EXCEPTION 'resolver result column count is not 14';END IF;
 SELECT p.pronargs,p.proargtypes,p.proallargtypes,p.proargmodes,p.proargnames INTO STRICT proc_row
 FROM pg_catalog.pg_proc p WHERE p.oid='m55_locked_resolver_fixture.resolve_paid_reconciliation_v2(uuid)'::regprocedure;
 IF proc_row.pronargs<>1 OR proc_row.proargtypes<>'2950'::pg_catalog.oidvector
  OR proc_row.proallargtypes IS DISTINCT FROM ARRAY[2950,25,2950,23,20,20,20,20,20,20,23,23,17,17,1184]::oid[]
  OR proc_row.proargmodes IS DISTINCT FROM ARRAY['i','t','t','t','t','t','t','t','t','t','t','t','t','t','t']::pg_catalog."char"[]
  OR proc_row.proargnames IS DISTINCT FROM ARRAY['','resolution_status','request_id','request_limit','examined','reconciled','escalated','appended','incidents','skipped','abi_version','evidence_version','effects_digest','proof_digest','committed_at']::text[] THEN
  RAISE EXCEPTION 'resolver exact catalog ABI changed';END IF;
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='m55_locked_resolver_fixture'
  AND p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, m55_locked_resolver_fixture']::text[]) THEN RAISE EXCEPTION 'function search_path mismatch';END IF;
 BEGIN PERFORM * FROM m55_locked_resolver_fixture.resolve_paid_reconciliation_v2('84000000-0000-7000-8000-000000000004');EXCEPTION WHEN SQLSTATE '55000' THEN unlocked:=true;END;
 IF NOT unlocked THEN RAISE EXCEPTION 'unlocked resolver succeeded';END IF;
END $catalog$;

DO $golden$ DECLARE k bigint;BEGIN
 IF m55_locked_resolver_fixture.proof_digest_v1('018f1234-5678-7abc-8def-0123456789ab',100,7,4,1,3,2,1,2,1,
  pg_catalog.decode('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f','hex'))
  IS DISTINCT FROM pg_catalog.decode('94d73e38039906eb8f3464c6d9a2a04baee2434729511cb012f04f99d5948523','hex') THEN
  RAISE EXCEPTION 'proof digest golden changed';END IF;
 k:=m55_locked_resolver_fixture.request_key_v1('018f1234-5678-7abc-8def-0123456789ab');
 IF k<>-3678148999691572584 THEN RAISE EXCEPTION 'negative request key golden changed: %',k;END IF;
 PERFORM m55_locked_resolver_fixture.lock_paid_reconciliation_request_v2('018f1234-5678-7abc-8def-0123456789ab');
 IF NOT m55_locked_resolver_fixture.holds_request_lock_v1('018f1234-5678-7abc-8def-0123456789ab')
  OR m55_locked_resolver_fixture.holds_request_lock_v1('018f1234-5678-7abc-8def-0123456789ac')
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_locks l WHERE l.pid=pg_catalog.pg_backend_pid() AND l.locktype='advisory'
   AND l.granted AND l.mode='ExclusiveLock' AND l.objsubid=1 AND l.classid::bigint=3438581496 AND l.objid::bigint=4067224216) THEN
  RAISE EXCEPTION 'signed advisory key split or different-key isolation failed';END IF;
END $golden$;
ROLLBACK;

BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
DO $wrong_boundary$ DECLARE rejected boolean:=false;BEGIN
 BEGIN PERFORM m55_locked_resolver_fixture.lock_paid_reconciliation_request_v2('84000000-0000-7000-8000-000000000004');
 EXCEPTION WHEN SQLSTATE '55000' THEN rejected:=true;END;
 IF NOT rejected THEN RAISE EXCEPTION 'READ WRITE lock helper call was accepted';END IF;
END $wrong_boundary$;
ROLLBACK;
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
DO $wrong_boundary$ DECLARE rejected boolean:=false;BEGIN
 BEGIN PERFORM m55_locked_resolver_fixture.lock_paid_reconciliation_request_v2('84000000-0000-7000-8000-000000000004');
 EXCEPTION WHEN SQLSTATE '55000' THEN rejected:=true;END;
 IF NOT rejected THEN RAISE EXCEPTION 'REPEATABLE READ lock helper call was accepted';END IF;
END $wrong_boundary$;
ROLLBACK;

SELECT m55_locked_resolver_fixture.writer_insert_ledger_v1('84000000-0000-7000-8000-000000000003');
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SELECT m55_locked_resolver_fixture.lock_paid_reconciliation_request_v2('84000000-0000-7000-8000-000000000003');
DO $smoke$ DECLARE r record;n int;BEGIN
 SELECT * INTO STRICT r FROM m55_locked_resolver_fixture.resolve_paid_reconciliation_v2('84000000-0000-7000-8000-000000000003');
 IF r.resolution_status<>'COMMITTED' OR r.request_limit<>10 OR r.proof_digest IS NULL THEN RAISE EXCEPTION 'committed ABI';END IF;
END $smoke$;
ROLLBACK;
BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;
SELECT m55_locked_resolver_fixture.lock_paid_reconciliation_request_v2('84000000-0000-7000-8000-000000000004');
DO $smoke$ DECLARE r record;BEGIN
 SELECT * INTO STRICT r FROM m55_locked_resolver_fixture.resolve_paid_reconciliation_v2('84000000-0000-7000-8000-000000000004');
 IF r.resolution_status<>'ABSENT' OR r.request_id IS NULL OR r.request_limit IS NOT NULL OR r.effects_digest IS NOT NULL OR r.committed_at IS NOT NULL THEN RAISE EXCEPTION 'absent ABI';END IF;
END $smoke$;
ROLLBACK;
\echo 'SQL084 disposable locked resolver fixture: COMPILE/SMOKE PASS'
