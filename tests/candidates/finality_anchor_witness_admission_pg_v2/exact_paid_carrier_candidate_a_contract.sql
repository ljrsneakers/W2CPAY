\set ON_ERROR_STOP on

-- Candidate A is a physical-binding review only. It reuses the already
-- isolated immutable protected-effect row and does not install an exact-paid
-- provisioner, facade, role, grant, migration or command.
DO $contract$
DECLARE
  carrier regclass := to_regclass(
    'w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities'
  );
  carrier_owner oid;
  carrier_owner_name text;
  columns text;
  function_source text;
  runtime_role text;
  privilege_name text;
BEGIN
  IF carrier IS NULL THEN
    RAISE EXCEPTION 'candidate A carrier relation is absent';
  END IF;

  SELECT c.relowner, pg_get_userbyid(c.relowner)
    INTO STRICT carrier_owner, carrier_owner_name
  FROM pg_class c
  WHERE c.oid = carrier AND c.relkind = 'r' AND c.relpersistence = 'p';
  IF carrier_owner_name <> 'w2cpay_fa_witness_admission_pg_v2_owner' THEN
    RAISE EXCEPTION 'candidate A carrier owner drifted: %', carrier_owner_name;
  END IF;

  SELECT string_agg(a.attname, ',' ORDER BY a.attnum)
    INTO columns
  FROM pg_attribute a
  WHERE a.attrelid = carrier AND a.attnum > 0 AND NOT a.attisdropped;
  IF columns <> 'effect_id,intent_id,outbox_id,payload_raw,payload_sha256' THEN
    RAISE EXCEPTION 'candidate A carrier columns drifted: %', columns;
  END IF;
  IF EXISTS (
    SELECT 1
    FROM pg_attribute a
    LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
    WHERE a.attrelid = carrier AND a.attnum > 0 AND NOT a.attisdropped AND
          (a.attgenerated <> '' OR a.attidentity <> '' OR
           pg_get_expr(d.adbin, d.adrelid) IS NOT NULL)
  ) THEN
    RAISE EXCEPTION 'candidate A carrier gained a generated, identity or default value';
  END IF;

  IF (SELECT count(*) FROM pg_constraint WHERE conrelid = carrier) <> 7 OR
     (SELECT count(*) FROM pg_constraint WHERE conrelid = carrier AND contype = 'p') <> 1 OR
     (SELECT count(*) FROM pg_constraint WHERE conrelid = carrier AND contype = 'u') <> 2 OR
     (SELECT count(*) FROM pg_constraint WHERE conrelid = carrier AND contype = 'f') <> 2 OR
     (SELECT count(*) FROM pg_constraint WHERE conrelid = carrier AND contype = 'c') <> 2 THEN
    RAISE EXCEPTION 'candidate A carrier constraint cardinality drifted';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint c
    WHERE c.conrelid = carrier AND c.contype = 'p' AND
          c.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=carrier AND attname='effect_id')]::smallint[]
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_constraint c
    WHERE c.conrelid = carrier AND c.contype = 'u' AND
          c.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=carrier AND attname='intent_id')]::smallint[]
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_constraint c
    WHERE c.conrelid = carrier AND c.contype = 'u' AND
          c.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=carrier AND attname='outbox_id')]::smallint[]
  ) THEN
    RAISE EXCEPTION 'candidate A carrier exact-one keys drifted';
  END IF;
  IF (SELECT count(*) FROM pg_constraint c
      WHERE c.conrelid=carrier AND c.contype='c' AND
            pg_get_constraintdef(c.oid) LIKE '%octet_length(payload_raw)%') <> 1 OR
     (SELECT count(*) FROM pg_constraint c
      WHERE c.conrelid=carrier AND c.contype='c' AND
            pg_get_constraintdef(c.oid) LIKE '%payload_sha256%sha256(payload_raw)%') <> 1 THEN
    RAISE EXCEPTION 'candidate A carrier payload bounds or digest constraint drifted';
  END IF;

  IF (SELECT count(*) FROM pg_trigger t
      WHERE t.tgrelid=carrier AND NOT t.tgisinternal) <> 1 OR
     NOT EXISTS (
       SELECT 1
       FROM pg_trigger t
       JOIN pg_proc p ON p.oid=t.tgfoid
       JOIN pg_namespace n ON n.oid=p.pronamespace
       WHERE t.tgrelid=carrier AND NOT t.tgisinternal AND t.tgenabled='O' AND
             t.tgname='immutable_effect_consumer_authorities' AND
             n.nspname='w2cpay_finality_anchor_witness_admission_pg_v2' AND
             p.proname='_deny_fact_change_v2' AND
             (pg_get_triggerdef(t.oid) LIKE '%BEFORE DELETE OR UPDATE%' OR
              pg_get_triggerdef(t.oid) LIKE '%BEFORE UPDATE OR DELETE%')
     ) THEN
    RAISE EXCEPTION 'candidate A carrier immutable trigger drifted';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM pg_class c
    CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) acl
    WHERE c.oid=carrier AND acl.grantee <> carrier_owner
  ) THEN
    RAISE EXCEPTION 'candidate A carrier has a non-owner relation ACL';
  END IF;
  FOREACH runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_witness_admission_pg_v2_runtime_a',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b',
    'w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a'
  ] LOOP
    FOREACH privilege_name IN ARRAY ARRAY[
      'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
    ] LOOP
      IF has_table_privilege(runtime_role, carrier, privilege_name) THEN
        RAISE EXCEPTION 'candidate A runtime relation authority escaped: role=% privilege=%',
          runtime_role, privilege_name;
      END IF;
      IF privilege_name IN ('SELECT','INSERT','UPDATE','REFERENCES') AND
         has_any_column_privilege(runtime_role, carrier, privilege_name) THEN
        RAISE EXCEPTION 'candidate A runtime column authority escaped: role=% privilege=%',
          runtime_role, privilege_name;
      END IF;
    END LOOP;
  END LOOP;

  SELECT lower(pg_get_functiondef(
    'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v2(text,text)'::regprocedure
  )) INTO STRICT function_source;
  IF position('convert_from(outbox.payload_raw' IN function_source) = 0 OR
     position('::jsonb' IN function_source) = 0 OR
     position('w2cpay.finality-anchor-witness-workflow-effect.v2' IN function_source) = 0 OR
     position('advance-finality-journal' IN function_source) = 0 THEN
    RAISE EXCEPTION 'generic Workflow route no longer requires its exact JSON payload';
  END IF;
  IF position('w2cpay_v28_exact_paid_protected_effect_envelope_v1' IN function_source) > 0 OR
     position('apply_or_resolve_v28_exact_paid_v1' IN function_source) > 0 THEN
    RAISE EXCEPTION 'generic Workflow route gained an exact-paid parser or fallback';
  END IF;

  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_EXACT_PAID_PHYSICAL_CARRIER_CANDIDATE_A_SQL_CONTRACT_OK|1';
END
$contract$;
