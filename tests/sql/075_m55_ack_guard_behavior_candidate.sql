\set ON_ERROR_STOP on
-- Test-only PG16 behavior model plus read-only audit of Schema-54 writers.
BEGIN;
CREATE TEMP TABLE ack_guard_model(
 id uuid PRIMARY KEY,state text NOT NULL,version bigint NOT NULL,
 binding text,evidence bytea,updated_at timestamptz NOT NULL
);
CREATE FUNCTION pg_temp.guard_ack_row() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF TG_OP='DELETE' AND OLD.state='ACKNOWLEDGED' THEN RAISE EXCEPTION USING ERRCODE='23514';END IF;
 IF TG_OP='UPDATE' AND OLD.state='ACKNOWLEDGED' AND NEW IS DISTINCT FROM OLD THEN RAISE EXCEPTION USING ERRCODE='23514';END IF;
 RETURN CASE WHEN TG_OP='DELETE' THEN OLD ELSE NEW END;
END$$;
CREATE FUNCTION pg_temp.guard_ack_truncate() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF EXISTS(SELECT 1 FROM ack_guard_model WHERE state='ACKNOWLEDGED') THEN RAISE EXCEPTION USING ERRCODE='23514';END IF;RETURN NULL;
END$$;
CREATE TRIGGER ack_row BEFORE UPDATE OR DELETE ON ack_guard_model FOR EACH ROW EXECUTE FUNCTION pg_temp.guard_ack_row();
CREATE TRIGGER ack_truncate BEFORE TRUNCATE ON ack_guard_model EXECUTE FUNCTION pg_temp.guard_ack_truncate();
INSERT INTO ack_guard_model VALUES('75000000-0000-7000-8000-000000000001','ACKNOWLEDGED',2,'delivery',decode(repeat('75',32),'hex'),statement_timestamp());

DO $behavior$
DECLARE before_row ack_guard_model%ROWTYPE;after_row ack_guard_model%ROWTYPE;ack_def text;timeout_def text;m45_def text;
BEGIN
 SELECT * INTO STRICT before_row FROM ack_guard_model;
 UPDATE ack_guard_model SET state=state WHERE id=before_row.id;
 SELECT * INTO STRICT after_row FROM ack_guard_model;
 IF after_row IS DISTINCT FROM before_row THEN RAISE EXCEPTION 'byte-identical ACK update drifted';END IF;
 BEGIN UPDATE ack_guard_model SET updated_at=clock_timestamp() WHERE id=before_row.id;RAISE EXCEPTION 'ACK timestamp mutation accepted';EXCEPTION WHEN check_violation THEN NULL;END;
 BEGIN UPDATE ack_guard_model SET state='MANUAL_REVIEW' WHERE id=before_row.id;RAISE EXCEPTION 'ACK downgrade accepted';EXCEPTION WHEN check_violation THEN NULL;END;
 BEGIN DELETE FROM ack_guard_model WHERE id=before_row.id;RAISE EXCEPTION 'ACK delete accepted';EXCEPTION WHEN check_violation THEN NULL;END;
 BEGIN EXECUTE 'TRUNCATE ack_guard_model';RAISE EXCEPTION 'ACK truncate accepted';EXCEPTION WHEN check_violation THEN NULL;END;

 ack_def:=pg_get_functiondef('fulfillment.acknowledge_v1(uuid,uuid,uuid,bigint,bigint,bigint,bytea,bytea,character varying,character varying,character varying,bigint,character varying,character varying,inet)'::regprocedure);
 timeout_def:=pg_get_functiondef('fulfillment.process_hold_timeouts_v1(integer)'::regprocedure);
 m45_def:=pg_get_functiondef('chain.approve_revoked_activation_impact_v1(uuid,text,text,bytea,bytea)'::regprocedure);
 IF ack_def NOT LIKE '%IF h.state IN(''ACKNOWLEDGED'',''MANUAL_REVIEW'')%RETURN QUERY SELECT ''REPLAYED''%'
  OR ack_def NOT LIKE '%IF h.state<>''HOLD_PENDING''%' THEN RAISE EXCEPTION 'acknowledge post-ACK audit drift';END IF;
 IF timeout_def NOT LIKE '%WHERE state=''HOLD_PENDING''%' THEN RAISE EXCEPTION 'timeout touches non-pending hold';END IF;
 IF m45_def NOT LIKE '%WHERE h.invoice_id=q.invoice_id AND h.state=''HOLD_PENDING''%' THEN RAISE EXCEPTION 'M45 touches non-pending hold';END IF;
 IF pg_get_functiondef('fulfillment.sync_invoice_manual_review_v1()'::regprocedure)
  NOT LIKE '%state IN(''HOLD_PENDING'',''ACKNOWLEDGED'')%' THEN RAISE EXCEPTION 'expected M34 ACK blocker absent';END IF;
END $behavior$;
ROLLBACK;
\echo 'SQL075 ACK whole-row guard candidate behavior and Schema54 writer audit: PASS'
