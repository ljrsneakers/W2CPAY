\set ON_ERROR_STOP on

-- Run after the intent PG v2 base candidate and this dispatch add-on.
DO $contract$
DECLARE dispatch_function regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_pg_v2.begin_current_endpoint_dispatch_v2(text,text,text,text,text,text,text,text,text,text,text,bigint)'::regprocedure;
DECLARE authority_lock_function regprocedure :=
  'w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_authority_rows_v2(text,text,text)'::regprocedure;
DECLARE durable_lock_function regprocedure :=
  'w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(text,text,text,text)'::regprocedure;
DECLARE definition text;
DECLARE authority_definition text;
DECLARE durable_definition text;
DECLARE runtime_position integer;
DECLARE barrier_position integer;
DECLARE authority_lock_position integer;
DECLARE root_position integer;
DECLARE effect_position integer;
DECLARE manifest_position integer;
DECLARE ca_position integer;
DECLARE mapping_position integer;
DECLARE durable_lock_position integer;
DECLARE durable_position integer;
DECLARE candidate record;
DECLARE base_relation regclass;
DECLARE runtime_role text;
BEGIN
  SELECT pg_catalog.pg_get_functiondef(dispatch_function) INTO definition;
  SELECT pg_catalog.pg_get_functiondef(authority_lock_function) INTO authority_definition;
  SELECT pg_catalog.pg_get_functiondef(durable_lock_function) INTO durable_definition;
  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_roles owner_role ON owner_role.oid = procedure.proowner
    WHERE procedure.oid = dispatch_function AND
      owner_role.rolname = 'w2cpay_fa_witness_dispatch_pg_v2_owner' AND
      procedure.prosecdef AND
      procedure.provolatile = 'v' AND
      procedure.proconfig @> ARRAY['search_path=pg_catalog']::text[]
  ) THEN
    RAISE EXCEPTION 'dispatch primitive must be volatile SECURITY DEFINER with fixed pg_catalog search_path';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM unnest(ARRAY[authority_lock_function, durable_lock_function]) helper(oid)
    LEFT JOIN pg_catalog.pg_proc procedure ON procedure.oid = helper.oid
    LEFT JOIN pg_catalog.pg_roles owner_role ON owner_role.oid = procedure.proowner
    WHERE procedure.oid IS NULL OR NOT procedure.prosecdef OR procedure.provolatile <> 'v' OR
      owner_role.rolname IS DISTINCT FROM 'w2cpay_fa_witness_intent_pg_v2_owner' OR
      NOT (procedure.proconfig @> ARRAY['search_path=pg_catalog']::text[])
  ) THEN
    RAISE EXCEPTION 'base lock helpers lost owner/security/search-path contract';
  END IF;
  IF position('WHERE policy_roots.principal_id' IN authority_definition) = 0 OR
     position('WHERE effect_authorizations.effect_id' IN authority_definition) <=
       position('WHERE policy_roots.principal_id' IN authority_definition) OR
     position('WHERE endpoint_manifests.manifest_sha256' IN authority_definition) <=
       position('WHERE effect_authorizations.effect_id' IN authority_definition) OR
     position('WHERE server_ca_generations.server_ca_generation' IN authority_definition) <=
       position('WHERE endpoint_manifests.manifest_sha256' IN authority_definition) OR
     (length(upper(authority_definition)) -
       length(replace(upper(authority_definition), 'FOR SHARE', ''))) /
       length('FOR SHARE') <> 4 THEN
    RAISE EXCEPTION 'authority helper lock order/strength drifted';
  END IF;
  IF position('WHERE durable_intents.intent_id' IN durable_definition) = 0 OR
     position('WHERE durable_intents.effect_id' IN durable_definition) <=
       position('WHERE durable_intents.intent_id' IN durable_definition) OR
     position('durable_intents.principal_id' IN durable_definition) <=
       position('WHERE durable_intents.effect_id' IN durable_definition) OR
     (length(upper(durable_definition)) -
       length(replace(upper(durable_definition), 'FOR SHARE', ''))) /
       length('FOR SHARE') <> 3 THEN
    RAISE EXCEPTION 'durable helper three-path lock contract drifted';
  END IF;
  IF (authority_definition || durable_definition) ~*
      '\m(INSERT|UPDATE|DELETE|MERGE|TRUNCATE|COPY|CALL)\M' THEN
    RAISE EXCEPTION 'base lock helper gained persistent DML';
  END IF;

  IF definition !~ 'set_config\(''lock_timeout'', ''3s'', true\)' OR
     definition !~ 'set_config\(''statement_timeout'', ''4s'', true\)' OR
     definition !~ 'set_config\(''idle_in_transaction_session_timeout'', ''70s'', true\)' OR
     definition !~ 'set_config\(''synchronous_commit'', ''on'', true\)' THEN
    RAISE EXCEPTION 'dispatch timeout/session configuration drifted';
  END IF;

  runtime_position := position('_assert_dispatch_runtime_v2' IN definition);
  barrier_position := position('_lock_creation_v2' IN definition);
  authority_lock_position := position('_lock_dispatch_authority_rows_v2' IN definition);
  root_position := position('SELECT * INTO root' IN definition);
  effect_position := position('SELECT * INTO effect' IN definition);
  manifest_position := position('SELECT * INTO manifest' IN definition);
  ca_position := position('SELECT * INTO ca_generation' IN definition);
  mapping_position := position('SELECT * INTO current_mapping' IN definition);
  durable_lock_position := position('_lock_dispatch_durable_rows_v2' IN definition);
  durable_position := position('SELECT * INTO by_intent' IN definition);
  IF runtime_position = 0 OR barrier_position <= runtime_position OR
     authority_lock_position <= barrier_position OR root_position <= authority_lock_position OR
     effect_position <= root_position OR
     manifest_position <= effect_position OR ca_position <= manifest_position OR
     mapping_position <= ca_position OR durable_lock_position <= mapping_position OR
     durable_position <= durable_lock_position THEN
    RAISE EXCEPTION 'global dispatch lock order drifted';
  END IF;

  IF NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_dispatch_pg_v2_owner', authority_lock_function, 'EXECUTE'
     ) OR NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_dispatch_pg_v2_owner', durable_lock_function, 'EXECUTE'
     ) OR EXISTS (
       SELECT 1
       FROM pg_catalog.pg_proc procedure
       CROSS JOIN LATERAL pg_catalog.aclexplode(
         coalesce(procedure.proacl, pg_catalog.acldefault('f', procedure.proowner))
       ) privilege
       WHERE procedure.oid IN (authority_lock_function::oid, durable_lock_function::oid) AND
         privilege.grantee = 0 AND privilege.privilege_type = 'EXECUTE'
     ) OR
     pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', authority_lock_function, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', durable_lock_function, 'EXECUTE'
     ) THEN
    RAISE EXCEPTION 'base lock helper EXECUTE authority leaked or missing';
  END IF;

  IF definition ~* '\mINSERT\s+INTO\M' OR
     definition ~* '\mUPDATE\s+w2cpay_' OR
     definition ~* '\mDELETE\s+FROM\M' THEN
    RAISE EXCEPTION 'read/lock dispatch primitive gained persistent DML';
  END IF;

  IF NOT pg_catalog.has_schema_privilege(
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a',
      'w2cpay_finality_anchor_witness_dispatch_pg_v2',
      'USAGE'
    ) OR NOT pg_catalog.has_function_privilege(
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', dispatch_function, 'EXECUTE'
    ) THEN
    RAISE EXCEPTION 'dispatcher lacks sole entry-point privilege';
  END IF;
  IF EXISTS (
       SELECT 1
       FROM pg_catalog.pg_proc procedure
       CROSS JOIN LATERAL pg_catalog.aclexplode(
         coalesce(procedure.proacl, pg_catalog.acldefault('f', procedure.proowner))
       ) privilege
       WHERE procedure.oid = dispatch_function::oid AND privilege.grantee = 0 AND
         privilege.privilege_type = 'EXECUTE'
     ) OR
     pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_intent_pg_v2_creator_a', dispatch_function, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_intent_pg_v2_creator_b', dispatch_function, 'EXECUTE'
     ) THEN
    RAISE EXCEPTION 'dispatch primitive leaked to PUBLIC or creator';
  END IF;

  IF pg_catalog.has_schema_privilege(
    'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a',
    'w2cpay_finality_anchor_witness_intent_pg_v2', 'USAGE'
  ) THEN
    RAISE EXCEPTION 'runtime gained base intent schema usage';
  END IF;

  FOR candidate IN
    SELECT relation.oid
    FROM pg_catalog.pg_class relation
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid = relation.relnamespace
    WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_dispatch_pg_v2' AND
      relation.relkind IN ('r', 'p', 'v', 'm', 'S')
  LOOP
    IF pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', candidate.oid, 'SELECT'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', candidate.oid, 'INSERT'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', candidate.oid, 'UPDATE'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', candidate.oid, 'DELETE'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', candidate.oid, 'TRUNCATE'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', candidate.oid, 'REFERENCES'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', candidate.oid, 'TRIGGER'
       ) THEN
      RAISE EXCEPTION 'runtime relation privilege leaked on oid %', candidate.oid;
    END IF;
  END LOOP;

  FOR candidate IN
    SELECT procedure.oid
    FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
    WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_dispatch_pg_v2'
  LOOP
    IF candidate.oid <> dispatch_function::oid AND pg_catalog.has_function_privilege(
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', candidate.oid, 'EXECUTE'
    ) THEN
      RAISE EXCEPTION 'runtime helper EXECUTE privilege leaked on oid %', candidate.oid;
    END IF;
  END LOOP;

  FOREACH base_relation IN ARRAY ARRAY[
    'w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations'::regclass,
    'w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests'::regclass,
    'w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots'::regclass,
    'w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations'::regclass,
    'w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents'::regclass
  ] LOOP
    IF NOT pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_owner', base_relation, 'SELECT'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_owner', base_relation, 'INSERT'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_owner', base_relation, 'UPDATE'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_owner', base_relation, 'DELETE'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_dispatch_pg_v2_owner', base_relation, 'TRUNCATE'
       ) THEN
      RAISE EXCEPTION 'dispatch owner base-table privilege drift on %', base_relation;
    END IF;
  END LOOP;

  IF pg_catalog.has_database_privilege(
    'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', current_database(), 'TEMP'
  ) THEN
    RAISE EXCEPTION 'dispatcher or PUBLIC retains database TEMP privilege';
  END IF;

  FOREACH runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a',
    'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b'
  ] LOOP
    IF NOT pg_catalog.has_schema_privilege(
         runtime_role, 'w2cpay_finality_anchor_witness_dispatch_pg_v2', 'USAGE'
       ) OR NOT pg_catalog.has_function_privilege(
         runtime_role, dispatch_function, 'EXECUTE'
       ) OR pg_catalog.has_schema_privilege(
         runtime_role, 'w2cpay_finality_anchor_witness_intent_pg_v2', 'USAGE'
       ) OR pg_catalog.has_function_privilege(
         runtime_role, authority_lock_function, 'EXECUTE'
       ) OR pg_catalog.has_function_privilege(
         runtime_role, durable_lock_function, 'EXECUTE'
       ) OR pg_catalog.has_database_privilege(runtime_role, current_database(), 'TEMP') THEN
      RAISE EXCEPTION 'runtime % authority drifted', runtime_role;
    END IF;
    FOR candidate IN
      SELECT relation.oid
      FROM pg_catalog.pg_class relation
      JOIN pg_catalog.pg_namespace namespace ON namespace.oid = relation.relnamespace
      WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_dispatch_pg_v2' AND
        relation.relkind IN ('r', 'p', 'v', 'm', 'S')
    LOOP
      IF pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'SELECT') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'INSERT') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'UPDATE') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'DELETE') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'TRUNCATE') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'REFERENCES') OR
         pg_catalog.has_table_privilege(runtime_role, candidate.oid, 'TRIGGER') THEN
        RAISE EXCEPTION 'runtime % relation privilege leaked on oid %', runtime_role, candidate.oid;
      END IF;
    END LOOP;
    FOR candidate IN
      SELECT procedure.oid
      FROM pg_catalog.pg_proc procedure
      JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
      WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_dispatch_pg_v2'
    LOOP
      IF candidate.oid <> dispatch_function::oid AND
         pg_catalog.has_function_privilege(runtime_role, candidate.oid, 'EXECUTE') THEN
        RAISE EXCEPTION 'runtime % helper privilege leaked on oid %', runtime_role, candidate.oid;
      END IF;
    END LOOP;
  END LOOP;

  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles role
    WHERE role.rolname IN (
      'w2cpay_fa_witness_dispatch_pg_v2_owner',
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a',
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b'
    ) AND (
      role.rolsuper OR role.rolcreatedb OR role.rolcreaterole OR
      role.rolreplication OR role.rolbypassrls OR
      (role.rolname = 'w2cpay_fa_witness_dispatch_pg_v2_owner' AND role.rolcanlogin) OR
      (role.rolname <> 'w2cpay_fa_witness_dispatch_pg_v2_owner' AND NOT role.rolcanlogin)
    )
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_auth_members membership
    JOIN pg_catalog.pg_roles member_role ON member_role.oid = membership.member
    JOIN pg_catalog.pg_roles granted_role ON granted_role.oid = membership.roleid
    WHERE member_role.rolname IN (
      'w2cpay_fa_witness_dispatch_pg_v2_owner',
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a',
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b'
    ) OR granted_role.rolname IN (
      'w2cpay_fa_witness_dispatch_pg_v2_owner',
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a',
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b'
    )
  ) THEN
    RAISE EXCEPTION 'dispatcher role attributes or memberships are unsafe';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_trigger trigger
    JOIN pg_catalog.pg_class relation ON relation.oid = trigger.tgrelid
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid = relation.relnamespace
    WHERE namespace.nspname = 'w2cpay_finality_anchor_witness_dispatch_pg_v2' AND
      relation.relname = 'current_client_spki_mappings' AND
      trigger.tgname = 'immutable_current_client_spki_mappings' AND
      NOT trigger.tgisinternal
  ) THEN
    RAISE EXCEPTION 'current client mapping immutability gate missing';
  END IF;
END
$contract$;
