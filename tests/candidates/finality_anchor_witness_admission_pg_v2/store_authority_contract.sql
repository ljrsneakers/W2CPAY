\set ON_ERROR_STOP on

DO $contract$
DECLARE definition text;
DECLARE consume_definition text;
BEGIN
  SELECT pg_get_functiondef(procedure.oid) INTO STRICT definition
  FROM pg_proc procedure JOIN pg_namespace namespace ON namespace.oid=procedure.pronamespace
  WHERE namespace.nspname='w2cpay_finality_anchor_exact_ledger_pg_v2'
    AND procedure.proname='_load_admission_authority_v2';
  IF definition !~ 'SECURITY DEFINER' OR definition !~ 'SET search_path TO ''pg_catalog''' OR
     definition ~* E'\n[[:space:]]*(INSERT[[:space:]]+INTO|UPDATE[[:space:]]+|DELETE[[:space:]]+FROM|MERGE[[:space:]]+INTO|TRUNCATE[[:space:]]+|COPY[[:space:]]+|CALL[[:space:]]+)' OR
     position('SELECT * INTO STRICT auth' in definition) > position('SELECT * INTO STRICT policy' in definition) OR
     position('SELECT * INTO STRICT policy' in definition) > position('PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces' in definition) OR
     position('PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces' in definition) > position('SELECT * INTO STRICT current_state' in definition) THEN
    RAISE EXCEPTION 'admission authority helper shape drifted';
  END IF;
  IF has_function_privilege('public',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(text,text)','EXECUTE') OR
     NOT has_function_privilege('w2cpay_fa_witness_admission_pg_v2_owner',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(text,text)','EXECUTE') OR
     has_function_privilege('w2cpay_fa_exact_pg_v2_mutator',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(text,text)','EXECUTE') OR
     has_function_privilege('w2cpay_fa_exact_pg_v2_resolver',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(text,text)','EXECUTE') THEN
    RAISE EXCEPTION 'admission authority helper ACL drifted';
  END IF;
  IF has_function_privilege('public',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(text,text,text,text,text,bigint,text,bytea,bigint,text,bytea,text,bytea)','EXECUTE') OR
     NOT has_function_privilege('w2cpay_fa_witness_admission_pg_v2_owner',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(text,text,text,text,text,bigint,text,bytea,bigint,text,bytea,text,bytea)','EXECUTE') OR
     has_function_privilege('w2cpay_fa_exact_pg_v2_mutator',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(text,text,text,text,text,bigint,text,bytea,bigint,text,bytea,text,bytea)','EXECUTE') OR
     has_function_privilege('w2cpay_fa_exact_pg_v2_resolver',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(text,text,text,text,text,bigint,text,bytea,bigint,text,bytea,text,bytea)','EXECUTE') THEN
    RAISE EXCEPTION 'owner-only exact State CAS bridge ACL drifted';
  END IF;
  SELECT pg_get_functiondef(procedure.oid) INTO STRICT consume_definition
  FROM pg_proc procedure JOIN pg_namespace namespace ON namespace.oid=procedure.pronamespace
  WHERE namespace.nspname='w2cpay_finality_anchor_witness_admission_pg_v2'
    AND procedure.proname='_consume_verified_with_state_v2';
  IF consume_definition !~ 'SECURITY DEFINER' OR consume_definition !~ 'SET search_path TO ''pg_catalog''' OR
     position('_publish_core_v2' in consume_definition) > position('_consume_verified_v2' in consume_definition) OR
     has_function_privilege('public',
       'w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(text,text,text,text,text,text,text,text,text,text,bigint,bytea,text,bytea,text,bytea,text,timestamptz,timestamptz)',
       'EXECUTE') THEN
    RAISE EXCEPTION 'atomic exact-State admission wrapper drifted';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_STORE_AUTHORITY_CONTRACT_OK|1';
END
$contract$;
