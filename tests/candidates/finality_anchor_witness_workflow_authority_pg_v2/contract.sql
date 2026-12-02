\set ON_ERROR_STOP on

DO $contract$
DECLARE entry regprocedure :=
  'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v2(text,text)'::regprocedure;
DECLARE definition text;
DECLARE role_state record;
DECLARE relation record;
DECLARE receipt_lookup constant text := 'SELECT * INTO existing FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts WHERE effect_id=claimed_effect_id';
DECLARE first_receipt integer;
DECLARE lock_position integer;
DECLARE second_receipt integer;
DECLARE second_relative integer;
BEGIN
  SELECT pg_catalog.pg_get_functiondef(entry) INTO definition;
  IF NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_proc procedure
       WHERE procedure.oid=entry::oid AND
         procedure.proallargtypes=ARRAY['text'::regtype,'text'::regtype,'text'::regtype,'bytea'::regtype,'boolean'::regtype]::oid[] AND
         procedure.proargmodes=ARRAY['i','i','t','t','t']::"char"[] AND
         procedure.proargnames=ARRAY['claimed_business_root','claimed_effect_id','status','receipt_raw','commit_required']::text[]
     ) OR definition !~ E'existing\\.receipt_raw\\s*,\\s*false' OR
          definition !~ E'canonical_receipt\\s*,\\s*true' THEN
    RAISE EXCEPTION 'workflow commit-required result ABI drifted';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=procedure.proowner
    WHERE procedure.oid=entry::oid AND procedure.prosecdef AND procedure.provolatile='v' AND
      owner_role.rolname='w2cpay_fa_witness_workflow_authority_pg_v2_owner' AND
      procedure.proconfig @> ARRAY['search_path=pg_catalog']::text[]
  ) THEN RAISE EXCEPTION 'workflow entry owner/security/search_path drifted'; END IF;

  SELECT rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls
  INTO role_state FROM pg_catalog.pg_roles
  WHERE rolname='w2cpay_fa_witness_workflow_authority_pg_v2_owner';
  IF NOT FOUND OR role_state.rolcanlogin OR role_state.rolsuper OR role_state.rolcreatedb OR
     role_state.rolcreaterole OR role_state.rolreplication OR role_state.rolbypassrls THEN
    RAISE EXCEPTION 'workflow owner attributes drifted';
  END IF;
  SELECT rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls
  INTO role_state FROM pg_catalog.pg_roles
  WHERE rolname='w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a';
  IF NOT FOUND OR NOT role_state.rolcanlogin OR role_state.rolsuper OR role_state.rolcreatedb OR
     role_state.rolcreaterole OR role_state.rolreplication OR role_state.rolbypassrls OR
     pg_catalog.has_database_privilege('w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a',current_database(),'TEMP') THEN
    RAISE EXCEPTION 'workflow runtime attributes drifted';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members membership
    JOIN pg_catalog.pg_roles member_role ON member_role.oid=membership.member
    JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=membership.roleid
    WHERE member_role.rolname IN ('w2cpay_fa_witness_workflow_authority_pg_v2_owner','w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a') OR
          granted_role.rolname IN ('w2cpay_fa_witness_workflow_authority_pg_v2_owner','w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a')
  ) THEN RAISE EXCEPTION 'workflow role membership drifted'; END IF;

  IF NOT pg_catalog.has_function_privilege('w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a',entry,'EXECUTE') OR
     EXISTS (
       SELECT 1 FROM pg_catalog.pg_proc procedure
       CROSS JOIN LATERAL pg_catalog.aclexplode(
         coalesce(procedure.proacl,pg_catalog.acldefault('f',procedure.proowner))) privilege
       WHERE procedure.oid=entry::oid AND privilege.grantee=0 AND privilege.privilege_type='EXECUTE'
     ) THEN
    RAISE EXCEPTION 'workflow entry EXECUTE graph drifted';
  END IF;
  FOR relation IN
    SELECT class.oid FROM pg_catalog.pg_class class
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid=class.relnamespace
    WHERE namespace.nspname IN (
      'w2cpay_finality_anchor_witness_workflow_authority_pg_v2',
      'w2cpay_finality_anchor_witness_admission_pg_v2',
      'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2',
      'w2cpay_finality_anchor_witness_intent_pg_v2') AND class.relkind IN ('r','p','v','m','S')
  LOOP
    IF pg_catalog.has_table_privilege('w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a',relation.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') THEN
      RAISE EXCEPTION 'workflow runtime relation privilege leaked on %',relation.oid;
    END IF;
  END LOOP;

  IF position('pg_advisory_xact_lock' IN definition)=0 OR
     position('has_database_privilege' IN definition)=0 OR
     position('has_schema_privilege' IN definition)=0 OR
     position('has_function_privilege' IN definition)=0 OR
     position('w2cpay_fa_witness_workflow_authority_pg_v2_owner' IN definition)=0 OR
     position('pg_auth_members' IN definition)=0 OR
     position('has_table_privilege' IN definition)=0 OR
     position('consumption_journals' IN definition)=0 OR
     position('dispatch_fences' IN definition)=0 OR
     position('phase<>''CONSUMED''' IN definition)=0 OR
     position('UPDATE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections' IN definition)=0 OR
     position('INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts' IN definition)=0 OR
     position('INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks' IN definition)=0 THEN
    RAISE EXCEPTION 'workflow authoritative join/write shape drifted';
  END IF;
  first_receipt:=position(receipt_lookup IN definition);
  lock_position:=position('PERFORM pg_advisory_xact_lock' IN definition);
  second_relative:=position(receipt_lookup IN substring(definition FROM first_receipt+length(receipt_lookup)));
  second_receipt:=first_receipt+length(receipt_lookup)+second_relative-1;
  IF first_receipt=0 OR second_relative=0 OR NOT (first_receipt<lock_position AND lock_position<second_receipt) OR
     position(receipt_lookup IN substring(definition FROM second_receipt+length(receipt_lookup)))<>0 THEN
    RAISE EXCEPTION 'workflow terminal fast-path or lock recheck shape drifted';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger trigger WHERE
      trigger.tgrelid='w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts'::regclass AND
      trigger.tgname='immutable_workflow_effect_receipts' AND NOT trigger.tgisinternal
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger trigger WHERE
      trigger.tgrelid='w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks'::regclass AND
      trigger.tgname='immutable_consumer_outbox_acks' AND NOT trigger.tgisinternal
  ) THEN RAISE EXCEPTION 'workflow immutable trigger drifted'; END IF;
END
$contract$;

SELECT 'FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_SQL_CONTRACT_OK|1';
