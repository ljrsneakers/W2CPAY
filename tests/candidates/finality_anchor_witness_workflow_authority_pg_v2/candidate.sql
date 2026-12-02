\set ON_ERROR_STOP on

DO $do$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_fa_witness_workflow_authority_pg_v2_owner') THEN
    CREATE ROLE w2cpay_fa_witness_workflow_authority_pg_v2_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a') THEN
    CREATE ROLE w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'workflow-authority-candidate-runtime-a';
  END IF;
END $do$;
ALTER ROLE w2cpay_fa_witness_workflow_authority_pg_v2_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
DO $do$ BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members membership
    JOIN pg_catalog.pg_roles member_role ON member_role.oid=membership.member
    JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=membership.roleid
    WHERE member_role.rolname IN ('w2cpay_fa_witness_workflow_authority_pg_v2_owner','w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a') OR
          granted_role.rolname IN ('w2cpay_fa_witness_workflow_authority_pg_v2_owner','w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a')
  ) THEN RAISE EXCEPTION 'workflow authority role membership rejected'; END IF;
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM %I',current_database(),'w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a');
END $do$;

DROP SCHEMA IF EXISTS w2cpay_finality_anchor_witness_workflow_authority_pg_v2 CASCADE;
CREATE SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2 AUTHORIZATION w2cpay_fa_witness_workflow_authority_pg_v2_owner;
REVOKE ALL ON SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2 FROM PUBLIC;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2,
  w2cpay_finality_anchor_witness_admission_pg_v2,
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  TO w2cpay_fa_witness_workflow_authority_pg_v2_owner;
GRANT SELECT ON
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents,
  w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals,
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones,
  w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations,
  w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox,
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  TO w2cpay_fa_witness_workflow_authority_pg_v2_owner;

SET ROLE w2cpay_fa_witness_workflow_authority_pg_v2_owner;

CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings(
  database_role name PRIMARY KEY,
  business_root_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  runtime_mode text NOT NULL CHECK(runtime_mode='WORKFLOW_AUTHORITY'),
  active boolean NOT NULL DEFAULT true
);
CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections(
  business_root_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  aggregate_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  aggregate_version bigint NOT NULL CHECK(aggregate_version BETWEEN 1 AND 9223372036854775807),
  aggregate_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  PRIMARY KEY(business_root_id,aggregate_id)
);
CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts(
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  business_root_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  intent_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  durable_intent_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  mutation_request_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  payload_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  record_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  stored_consumption_outcome_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  consumed_fence_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  target_aggregate_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  previous_aggregate_version bigint NOT NULL,
  previous_aggregate_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  applied_aggregate_version bigint NOT NULL,
  applied_aggregate_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  applied_at timestamptz NOT NULL,
  receipt_raw bytea NOT NULL CHECK(octet_length(receipt_raw) BETWEEN 2 AND 32768),
  receipt_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  UNIQUE(business_root_id,target_aggregate_id,applied_aggregate_version),
  CHECK(applied_aggregate_version=previous_aggregate_version+1),
  CHECK(receipt_sha256=encode(sha256(receipt_raw),'hex'))
);
CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks(
  outbox_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE REFERENCES w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts(effect_id) ON DELETE RESTRICT,
  receipt_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  acknowledged_at timestamptz NOT NULL
);

CREATE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_change_v2() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='workflow authority fact is immutable'; END $fn$;
CREATE TRIGGER immutable_workflow_effect_receipts BEFORE UPDATE OR DELETE ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_change_v2();
CREATE TRIGGER immutable_consumer_outbox_acks BEFORE UPDATE OR DELETE ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_change_v2();

CREATE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v2(
  claimed_business_root text, claimed_effect_id text
) RETURNS TABLE(status text,receipt_raw bytea,commit_required boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE binding w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings%ROWTYPE;
DECLARE journal w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals%ROWTYPE;
DECLARE tombstone w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones%ROWTYPE;
DECLARE transition w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations%ROWTYPE;
DECLARE outbox w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox%ROWTYPE;
DECLARE intent w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE fence w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
DECLARE existing w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts%ROWTYPE;
DECLARE projection w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections%ROWTYPE;
DECLARE payload jsonb;
DECLARE target_id text; DECLARE operation_id text;
DECLARE expected_version bigint; DECLARE next_version bigint;
DECLARE expected_state text; DECLARE next_state text;
DECLARE apply_at timestamptz; DECLARE apply_text text; DECLARE canonical_receipt bytea; DECLARE receipt_digest text;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' OR current_setting('transaction_read_only') <> 'off' THEN
    RAISE EXCEPTION USING ERRCODE='25001',MESSAGE='invalid workflow transaction';
  END IF;
  IF NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles role
       WHERE role.rolname=session_user AND role.rolcanlogin AND NOT role.rolsuper AND
         NOT role.rolcreatedb AND NOT role.rolcreaterole AND NOT role.rolreplication AND NOT role.rolbypassrls
     ) OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles role
       WHERE role.rolname='w2cpay_fa_witness_workflow_authority_pg_v2_owner' AND NOT role.rolcanlogin AND
         NOT role.rolsuper AND NOT role.rolcreatedb AND NOT role.rolcreaterole AND
         NOT role.rolreplication AND NOT role.rolbypassrls
     ) OR pg_catalog.has_database_privilege(session_user,current_database(),'TEMP') OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_auth_members membership
       JOIN pg_catalog.pg_roles member_role ON member_role.oid=membership.member
       JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=membership.roleid
       WHERE member_role.rolname IN (session_user,'w2cpay_fa_witness_workflow_authority_pg_v2_owner') OR
             granted_role.rolname IN (session_user,'w2cpay_fa_witness_workflow_authority_pg_v2_owner')
     ) OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_namespace namespace
       WHERE namespace.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
         namespace.nspname<>'w2cpay_finality_anchor_witness_workflow_authority_pg_v2' AND
         pg_catalog.has_schema_privilege(session_user,namespace.oid,'USAGE')
     ) OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_proc procedure
       JOIN pg_catalog.pg_namespace namespace ON namespace.oid=procedure.pronamespace
       WHERE namespace.nspname='w2cpay_finality_anchor_witness_workflow_authority_pg_v2' AND
         procedure.oid<>'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v2(text,text)'::regprocedure AND
         pg_catalog.has_function_privilege(session_user,procedure.oid,'EXECUTE')
     ) OR pg_catalog.has_table_privilege(session_user,
       'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR
       pg_catalog.has_table_privilege(session_user,
       'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR
       pg_catalog.has_table_privilege(session_user,
       'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR
       pg_catalog.has_table_privilege(session_user,
       'w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR
       pg_catalog.has_table_privilege(session_user,
       'w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR
       pg_catalog.has_table_privilege(session_user,
       'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR
       pg_catalog.has_table_privilege(session_user,
       'w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='workflow runtime privilege drift rejected';
  END IF;
  SELECT * INTO STRICT binding FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE database_role=session_user FOR SHARE;
  IF NOT binding.active OR binding.runtime_mode<>'WORKFLOW_AUTHORITY' OR binding.business_root_id::text<>claimed_business_root THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='workflow runtime binding rejected';
  END IF;
  SELECT * INTO existing FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts WHERE effect_id=claimed_effect_id;
  IF existing.effect_id IS NULL THEN
    PERFORM pg_advisory_xact_lock(hashtextextended(
      'W2CPAY_WORKFLOW_EFFECT_V2:' || length(claimed_effect_id)::text || ':' || claimed_effect_id, 0
    ));
    SELECT * INTO existing FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts WHERE effect_id=claimed_effect_id;
  END IF;
  SELECT * INTO STRICT journal FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals WHERE effect_id=claimed_effect_id;
  SELECT * INTO STRICT tombstone FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones WHERE effect_id=claimed_effect_id;
  SELECT * INTO STRICT transition FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations WHERE intent_id=journal.intent_id;
  SELECT * INTO STRICT outbox FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox WHERE effect_id=claimed_effect_id;
  SELECT * INTO STRICT intent FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents WHERE intent_id=journal.intent_id;
  SELECT * INTO STRICT fence FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences WHERE effect_id=claimed_effect_id;
  IF tombstone.intent_id<>journal.intent_id OR tombstone.record_sha256<>journal.record_sha256 OR tombstone.outcome_sha256<>journal.outcome_sha256 OR
     transition.record_sha256<>journal.record_sha256 OR outbox.intent_id<>journal.intent_id OR outbox.record_sha256<>journal.record_sha256 OR
     outbox.before_state_sha256<>transition.before_state_sha256 OR outbox.after_state_sha256<>transition.after_state_sha256 OR
     intent.effect_id<>journal.effect_id OR intent.principal_id<>journal.principal_id OR intent.state_namespace<>journal.state_namespace OR
     intent.operation<>journal.operation OR intent.idempotency_key<>journal.idempotency_key OR
     intent.canonical_intent_sha256<>journal.durable_intent_sha256 OR intent.mutation_request_sha256<>journal.mutation_request_sha256 OR
     fence.phase<>'CONSUMED' OR fence.intent_id<>journal.intent_id OR fence.effect_id<>journal.effect_id OR
     fence.principal_id<>journal.principal_id OR fence.witness_namespace<>journal.state_namespace OR
     fence.operation<>journal.operation OR fence.idempotency_key<>journal.idempotency_key OR
     fence.durable_intent_sha256<>journal.durable_intent_sha256 OR fence.mutation_request_sha256<>journal.mutation_request_sha256 OR
     fence.current_witness_policy_sha256<>journal.endpoint_policy_sha256 OR fence.policy_revision<>journal.policy_revision OR
     fence.consumed_record_sha256<>journal.record_sha256 OR fence.stored_consumption_outcome_sha256<>journal.outcome_sha256 OR
     fence.consumed_fence_sha256 IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='authoritative workflow join mismatch';
  END IF;
  IF outbox.payload_sha256<>encode(sha256(outbox.payload_raw),'hex') THEN RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='payload digest mismatch'; END IF;
  payload:=convert_from(outbox.payload_raw,'UTF8')::jsonb;
  IF jsonb_typeof(payload)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(payload))<>13 OR
     payload->>'schema'<>'w2cpay.finality-anchor-witness-workflow-effect.v2' OR payload->>'business_root_id'<>claimed_business_root OR
     payload->>'effect_id'<>journal.effect_id OR payload->>'intent_id'<>journal.intent_id OR
     payload->>'durable_intent_sha256'<>journal.durable_intent_sha256 OR payload->>'mutation_request_sha256'<>journal.mutation_request_sha256 OR
     payload->>'operation_kind'<>'advance-finality-journal' THEN
    RAISE EXCEPTION USING ERRCODE='P2301',MESSAGE='workflow payload mismatch';
  END IF;
  operation_id:=payload->>'operation_id'; target_id:=payload->>'target_aggregate_id';
  expected_state:=payload->>'expected_aggregate_state_sha256'; next_state:=payload->>'next_aggregate_state_sha256';
  BEGIN expected_version:=(payload->>'expected_aggregate_version')::bigint; next_version:=(payload->>'next_aggregate_version')::bigint;
  EXCEPTION WHEN OTHERS THEN RAISE EXCEPTION USING ERRCODE='P2301',MESSAGE='workflow payload version invalid'; END;
  IF operation_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR target_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     expected_state !~ '^[0-9a-f]{64}$' OR next_state !~ '^[0-9a-f]{64}$' OR expected_state=next_state OR
     expected_version<1 OR next_version<>expected_version+1 THEN RAISE EXCEPTION USING ERRCODE='P2301',MESSAGE='workflow transition invalid'; END IF;
  IF existing.effect_id IS NOT NULL THEN
    IF existing.business_root_id::text<>claimed_business_root OR existing.intent_id<>journal.intent_id OR
       existing.durable_intent_sha256<>journal.durable_intent_sha256 OR existing.mutation_request_sha256<>journal.mutation_request_sha256 OR
       existing.payload_sha256<>outbox.payload_sha256 OR existing.record_sha256<>journal.record_sha256 OR
       existing.stored_consumption_outcome_sha256<>journal.outcome_sha256 OR existing.consumed_fence_sha256<>fence.consumed_fence_sha256 OR
       existing.target_aggregate_id<>target_id OR existing.previous_aggregate_version<>expected_version OR
       existing.previous_aggregate_state_sha256<>expected_state OR existing.applied_aggregate_version<>next_version OR
       existing.applied_aggregate_state_sha256<>next_state OR existing.receipt_sha256<>encode(sha256(existing.receipt_raw),'hex') OR
       NOT EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks a WHERE a.outbox_id=outbox.outbox_id AND a.effect_id=existing.effect_id AND a.receipt_sha256=existing.receipt_sha256) THEN
      RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='partial or conflicting workflow receipt';
    END IF;
    RETURN QUERY SELECT 'APPLIED_EXACT'::text,existing.receipt_raw,false; RETURN;
  END IF;
  SELECT * INTO STRICT projection FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections p WHERE p.business_root_id=claimed_business_root AND p.aggregate_id=target_id FOR UPDATE;
  IF projection.aggregate_version<>expected_version OR projection.aggregate_state_sha256<>expected_state THEN RAISE EXCEPTION USING ERRCODE='P2301',MESSAGE='workflow aggregate CAS conflict'; END IF;
  UPDATE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections p SET aggregate_version=next_version,aggregate_state_sha256=next_state WHERE p.business_root_id=claimed_business_root AND p.aggregate_id=target_id;
  apply_at:=clock_timestamp(); apply_text:=to_char(apply_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
  canonical_receipt:=convert_to('{"schema":'||to_json('w2cpay.finality-anchor-witness-workflow-receipt.v2'::text)::text||',"business_root_id":'||to_json(claimed_business_root)::text||',"effect_id":'||to_json(journal.effect_id::text)::text||',"intent_id":'||to_json(journal.intent_id::text)::text||',"durable_intent_sha256":'||to_json(journal.durable_intent_sha256::text)::text||',"mutation_request_sha256":'||to_json(journal.mutation_request_sha256::text)::text||',"payload_sha256":'||to_json(outbox.payload_sha256::text)::text||',"record_sha256":'||to_json(journal.record_sha256::text)::text||',"stored_consumption_outcome_sha256":'||to_json(journal.outcome_sha256::text)::text||',"consumed_fence_sha256":'||to_json(fence.consumed_fence_sha256::text)::text||',"target_aggregate_id":'||to_json(target_id)::text||',"previous_aggregate_version":'||expected_version::text||',"previous_aggregate_state_sha256":'||to_json(expected_state)::text||',"applied_aggregate_version":'||next_version::text||',"applied_aggregate_state_sha256":'||to_json(next_state)::text||',"applied_at":'||to_json(apply_text)::text||'}','UTF8');
  receipt_digest:=encode(sha256(canonical_receipt),'hex');
  INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts VALUES(journal.effect_id,claimed_business_root,journal.intent_id,journal.durable_intent_sha256,journal.mutation_request_sha256,outbox.payload_sha256,journal.record_sha256,journal.outcome_sha256,fence.consumed_fence_sha256,target_id,expected_version,expected_state,next_version,next_state,apply_at,canonical_receipt,receipt_digest);
  INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks VALUES(outbox.outbox_id,journal.effect_id,receipt_digest,apply_at);
  RETURN QUERY SELECT 'APPLIED_EXACT'::text,canonical_receipt,true;
END $fn$;

INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings VALUES('w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a','root.finality.primary','WORKFLOW_AUTHORITY',true);
REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2 FROM PUBLIC,w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2 FROM PUBLIC,w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2 TO w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v2(text,text) TO w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a;
RESET ROLE;
