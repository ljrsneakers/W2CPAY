\set ON_ERROR_STOP on

-- Restore/promotion boundary for the network-enabled rate-ingestor LOGIN.
-- It verifies both effective application privileges and every direct ACL
-- granted to the capability, so a polluted backup cannot widen authority.
DO $rate_ingestor_capability_boundary$
DECLARE
    v_role_oid oid;
    v_pricing_oid oid;
    v_expected_functions oid[];
BEGIN
    SELECT oid
    INTO v_role_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_rate_ingestor'
      AND NOT rolcanlogin
      AND NOT rolinherit
      AND NOT rolsuper
      AND NOT rolcreatedb
      AND NOT rolcreaterole
      AND NOT rolreplication
      AND NOT rolbypassrls;

    SELECT oid
    INTO v_pricing_oid
    FROM pg_catalog.pg_namespace
    WHERE nspname = 'pricing';

    v_expected_functions := ARRAY[
        to_regprocedure(
            'pricing.claim_due_rate_provider_pairs_v1(uuid,integer,integer)'
        )::oid,
        to_regprocedure(
            'pricing.complete_rate_provider_poll_v1(uuid,integer,uuid,bigint,character varying,character varying,integer,integer)'
        )::oid,
        to_regprocedure(
            'pricing.ingest_exchange_rate_observation_v1(uuid,integer,uuid,integer,uuid,integer,uuid,bigint,character varying,numeric,timestamp with time zone,timestamp with time zone,jsonb)'
        )::oid
    ];

    IF v_role_oid IS NULL
       OR v_pricing_oid IS NULL
       OR array_position(v_expected_functions, NULL::oid) IS NOT NULL
       OR (
           SELECT rolconfig IS DISTINCT FROM
                  ARRAY['search_path=pg_catalog, pricing']::text[]
           FROM pg_catalog.pg_roles
           WHERE oid = v_role_oid
       )
    THEN
        RAISE EXCEPTION
            'rate-ingestor capability identity or required object is unsafe';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_database AS database_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            database_state.datacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_role_oid
    ) <> 1
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_database AS database_state
           CROSS JOIN LATERAL pg_catalog.aclexplode(
               database_state.datacl
           ) AS privilege_state
           WHERE database_state.datname = current_database()
             AND privilege_state.grantee = v_role_oid
             AND privilege_state.privilege_type = 'CONNECT'
             AND NOT privilege_state.is_grantable
       )
       OR NOT has_database_privilege(
           v_role_oid,
           current_database(),
           'CONNECT'
       )
       OR has_database_privilege(
           v_role_oid,
           current_database(),
           'CREATE'
       )
    THEN
        RAISE EXCEPTION
            'rate-ingestor database privilege boundary is not exact';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_namespace AS namespace_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            namespace_state.nspacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_role_oid
    ) <> 1
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_namespace AS namespace_state
           CROSS JOIN LATERAL pg_catalog.aclexplode(
               namespace_state.nspacl
           ) AS privilege_state
           WHERE namespace_state.oid = v_pricing_oid
             AND privilege_state.grantee = v_role_oid
             AND privilege_state.privilege_type = 'USAGE'
             AND NOT privilege_state.is_grantable
       )
       OR NOT has_schema_privilege(v_role_oid, v_pricing_oid, 'USAGE')
       OR has_schema_privilege(v_role_oid, v_pricing_oid, 'CREATE')
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_namespace AS namespace_state
           WHERE namespace_state.nspname !~ '^pg_'
             AND namespace_state.nspname <> 'information_schema'
             AND namespace_state.nspname NOT IN ('pricing', 'public')
             AND (
                 has_schema_privilege(
                     v_role_oid,
                     namespace_state.oid,
                     'USAGE'
                 )
                 OR has_schema_privilege(
                     v_role_oid,
                     namespace_state.oid,
                     'CREATE'
                 )
             )
       )
       OR has_schema_privilege(v_role_oid, 'public', 'CREATE')
    THEN
        RAISE EXCEPTION
            'rate-ingestor schema privilege boundary is not exact';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_proc AS procedure_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            procedure_state.proacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_role_oid
    ) <> 3
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_proc AS procedure_state
           CROSS JOIN LATERAL pg_catalog.aclexplode(
               procedure_state.proacl
           ) AS privilege_state
           WHERE privilege_state.grantee = v_role_oid
             AND (
                 procedure_state.oid <> ALL(v_expected_functions)
                 OR privilege_state.privilege_type <> 'EXECUTE'
                 OR privilege_state.is_grantable
             )
       )
       OR EXISTS (
           SELECT 1
           FROM unnest(v_expected_functions) AS expected(function_oid)
           WHERE NOT has_function_privilege(
               v_role_oid,
               expected.function_oid,
               'EXECUTE'
           )
       )
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_proc AS procedure_state
           JOIN pg_catalog.pg_namespace AS namespace_state
             ON namespace_state.oid = procedure_state.pronamespace
           WHERE namespace_state.nspname !~ '^pg_'
             AND namespace_state.nspname <> 'information_schema'
             AND procedure_state.oid <> ALL(v_expected_functions)
             AND has_function_privilege(
                 v_role_oid,
                 procedure_state.oid,
                 'EXECUTE'
             )
             AND NOT EXISTS (
                 SELECT 1
                 FROM pg_catalog.pg_depend AS dependency
                 WHERE dependency.classid = 'pg_proc'::regclass
                   AND dependency.objid = procedure_state.oid
                   AND dependency.deptype = 'e'
             )
       )
    THEN
        RAISE EXCEPTION
            'rate-ingestor routine privilege boundary is not exact';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation_state
        JOIN pg_catalog.pg_namespace AS namespace_state
          ON namespace_state.oid = relation_state.relnamespace
        WHERE namespace_state.nspname !~ '^pg_'
          AND namespace_state.nspname <> 'information_schema'
          AND relation_state.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND (
              has_table_privilege(
                  v_role_oid,
                  relation_state.oid,
                  'SELECT'
              )
              OR has_table_privilege(
                  v_role_oid,
                  relation_state.oid,
                  'INSERT'
              )
              OR has_table_privilege(
                  v_role_oid,
                  relation_state.oid,
                  'UPDATE'
              )
              OR has_table_privilege(
                  v_role_oid,
                  relation_state.oid,
                  'DELETE'
              )
              OR has_table_privilege(
                  v_role_oid,
                  relation_state.oid,
                  'TRUNCATE'
              )
              OR has_table_privilege(
                  v_role_oid,
                  relation_state.oid,
                  'REFERENCES'
              )
              OR has_table_privilege(
                  v_role_oid,
                  relation_state.oid,
                  'TRIGGER'
              )
              OR has_any_column_privilege(
                  v_role_oid,
                  relation_state.oid,
                  'SELECT'
              )
              OR has_any_column_privilege(
                  v_role_oid,
                  relation_state.oid,
                  'INSERT'
              )
              OR has_any_column_privilege(
                  v_role_oid,
                  relation_state.oid,
                  'UPDATE'
              )
              OR has_any_column_privilege(
                  v_role_oid,
                  relation_state.oid,
                  'REFERENCES'
              )
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS sequence_state
        JOIN pg_catalog.pg_namespace AS namespace_state
          ON namespace_state.oid = sequence_state.relnamespace
        WHERE namespace_state.nspname !~ '^pg_'
          AND namespace_state.nspname <> 'information_schema'
          AND sequence_state.relkind = 'S'
          AND (
              has_sequence_privilege(
                  v_role_oid,
                  sequence_state.oid,
                  'USAGE'
              )
              OR has_sequence_privilege(
                  v_role_oid,
                  sequence_state.oid,
                  'SELECT'
              )
              OR has_sequence_privilege(
                  v_role_oid,
                  sequence_state.oid,
                  'UPDATE'
              )
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            relation_state.relacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_role_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            attribute_state.attacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_role_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_type AS type_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            type_state.typacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_role_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_largeobject_metadata AS object_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            object_state.lomacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_role_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_default_acl AS default_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            default_state.defaclacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_role_oid
    )
    THEN
        RAISE EXCEPTION
            'rate-ingestor retained relation, sequence, type, large-object, or default ACL';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database
        WHERE datdba = v_role_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace
        WHERE nspowner = v_role_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class
        WHERE relowner = v_role_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc
        WHERE proowner = v_role_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_type
        WHERE typowner = v_role_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_largeobject_metadata
        WHERE lomowner = v_role_oid
    )
    THEN
        RAISE EXCEPTION
            'rate-ingestor capability unexpectedly owns a database object';
    END IF;
END
$rate_ingestor_capability_boundary$;

\echo '023_rate_ingestor_capability_boundary.sql: PASS'
