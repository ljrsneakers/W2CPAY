\set ON_ERROR_STOP on

-- Restore/promotion verification for the v25 TRON finality boundary.
--
-- This test must be safe on a non-empty production restore.  Keep the
-- transaction read-only and inspect only catalogs and effective privileges;
-- never create fixtures or invoke a state-changing finality routine here.
-- Later schema versions may reuse this audit while the v25 capability remains
-- present.  The caller remains responsible for enforcing its exact target
-- schema version after all capability audits complete.
BEGIN;
SET TRANSACTION READ ONLY;

DO $tron_finality_cluster_boundary$
BEGIN
    IF pg_catalog.current_setting(
        'max_prepared_transactions'
    )::integer <> 0 THEN
        RAISE EXCEPTION
            'TRON finality restore gate requires max_prepared_transactions=0';
    END IF;
END
$tron_finality_cluster_boundary$;

DO $tron_finality_schema_boundary$
DECLARE
    v_checkpoint_constraint text;
    v_fingerprint_source text;
    v_quorum_constraint text;
    v_expected_tables text[] := ARRAY[
        'chain_provider_groups',
        'chain_providers',
        'chain_provider_endpoints',
        'chain_finality_policies',
        'chain_finality_attestor_principals',
        'chain_finality_probe_states',
        'chain_finality_attestations',
        'chain_finality_decisions',
        'chain_finality_decision_evidence'
    ];
    v_table_name text;
BEGIN
    IF (
        SELECT count(*) <> 1
            OR min(version) NOT BETWEEN 25 AND 29
            OR bool_or(dirty)
        FROM public.schema_migrations
    ) THEN
        RAISE EXCEPTION
            'restored schema does not contain a clean v25 finality boundary';
    END IF;

    FOREACH v_table_name IN ARRAY v_expected_tables
    LOOP
        IF to_regclass('chain.' || v_table_name) IS NULL
           OR NOT EXISTS (
               SELECT 1
               FROM pg_catalog.pg_class AS relation_state
               JOIN pg_catalog.pg_namespace AS namespace_state
                 ON namespace_state.oid = relation_state.relnamespace
               JOIN pg_catalog.pg_roles AS owner_state
                 ON owner_state.oid = relation_state.relowner
               WHERE namespace_state.nspname = 'chain'
                 AND relation_state.relname = v_table_name
                 AND relation_state.relkind = 'r'
                 AND relation_state.relpersistence = 'p'
                 AND owner_state.rolname = 'w2cpay_table_owner'
           )
        THEN
            RAISE EXCEPTION
                'required finality table is missing or unsafe: %',
                v_table_name;
        END IF;
    END LOOP;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute_state
        WHERE attribute_state.attrelid =
              'chain.blockchain_transactions'::regclass
          AND attribute_state.attname = 'finality_decision_id'
          AND attribute_state.atttypid = 'uuid'::regtype
          AND attribute_state.attnum > 0
          AND NOT attribute_state.attisdropped
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute_state
        WHERE attribute_state.attrelid =
              'payments.payment_allocations'::regclass
          AND attribute_state.attname = 'finality_decision_id'
          AND attribute_state.atttypid = 'uuid'::regtype
          AND attribute_state.attnum > 0
          AND NOT attribute_state.attisdropped
    ) THEN
        RAISE EXCEPTION
            'finality decision linkage columns are missing';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid = ANY (
            SELECT to_regclass('chain.' || expected.table_name)
            FROM unnest(v_expected_tables) AS expected(table_name)
        )
          AND NOT constraint_state.convalidated
    ) THEN
        RAISE EXCEPTION
            'a v25 finality table has an unvalidated constraint';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'chain.blockchain_transactions'::regclass
          AND constraint_state.conname =
              'fk_blockchain_transaction_finality_decision'
          AND constraint_state.contype = 'f'
          AND constraint_state.convalidated
          AND constraint_state.condeferrable
          AND constraint_state.condeferred
          AND constraint_state.confrelid =
              'chain.chain_finality_decisions'::regclass
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'payments.payment_allocations'::regclass
          AND constraint_state.conname =
              'fk_payment_allocation_finality_decision'
          AND constraint_state.contype = 'f'
          AND constraint_state.convalidated
          AND constraint_state.condeferrable
          AND constraint_state.condeferred
          AND constraint_state.confrelid =
              'chain.chain_finality_decisions'::regclass
    ) THEN
        RAISE EXCEPTION
            'finality decision linkage constraints are missing or unsafe';
    END IF;

    SELECT pg_catalog.pg_get_constraintdef(
        constraint_state.oid,
        true
    )
    INTO v_checkpoint_constraint
    FROM pg_catalog.pg_constraint AS constraint_state
    WHERE constraint_state.conrelid =
          'chain.chain_provider_groups'::regclass
      AND constraint_state.conname =
          'ck_chain_provider_group_v1'
      AND constraint_state.contype = 'c'
      AND constraint_state.convalidated;

    IF v_checkpoint_constraint IS NULL
       OR position('network' IN v_checkpoint_constraint) = 0
       OR position('''TRON''' IN v_checkpoint_constraint) = 0
       OR position('chain_id' IN v_checkpoint_constraint) = 0
       OR position('''mainnet''' IN v_checkpoint_constraint) = 0
       OR position(
           'expected_network_identity' IN v_checkpoint_constraint
       ) = 0
       OR position(
           'TRON/mainnet#7000000/' IN v_checkpoint_constraint
       ) = 0
       OR position(
           '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'
           IN v_checkpoint_constraint
       ) = 0
    THEN
        RAISE EXCEPTION
            'fixed TRON Mainnet checkpoint identity constraint is absent';
    END IF;

    SELECT pg_catalog.pg_get_constraintdef(
        constraint_state.oid,
        true
    )
    INTO v_quorum_constraint
    FROM pg_catalog.pg_constraint AS constraint_state
    WHERE constraint_state.conrelid =
          'chain.chain_finality_policies'::regclass
      AND constraint_state.conname =
          'ck_chain_finality_policy_quorum'
      AND constraint_state.contype = 'c'
      AND constraint_state.convalidated;

    IF v_quorum_constraint IS NULL
       OR position(
           'required_independent_groups' IN v_quorum_constraint
       ) = 0
       OR position(
           'required_independent_groups >= 2'
           IN v_quorum_constraint
       ) = 0
       OR position(
           'required_independent_groups <= 5'
           IN v_quorum_constraint
       ) = 0
    THEN
        RAISE EXCEPTION
            'two-source minimum finality policy constraint is absent';
    END IF;

    SELECT procedure_state.prosrc
    INTO v_fingerprint_source
    FROM pg_catalog.pg_proc AS procedure_state
    WHERE procedure_state.oid = to_regprocedure(
        'chain.compute_tron_usdt_transfer_event_fingerprint_v1(character varying,integer,bigint,character varying,timestamp with time zone,bytea,bytea,bytea,numeric)'
    );

    IF v_fingerprint_source IS NULL
       OR position(
           '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'
           IN v_fingerprint_source
       ) = 0
    THEN
        RAISE EXCEPTION
            'TRON transfer fingerprint is not checkpoint-bound';
    END IF;
END
$tron_finality_schema_boundary$;

DO $tron_endpoint_independence_boundary$
DECLARE
    v_constraint record;
    v_actual_columns text[];
BEGIN
    FOR v_constraint IN
        SELECT *
        FROM (
            VALUES
                (
                    'uq_chain_provider_endpoint_authority'::text,
                    ARRAY['host', 'port']::text[]
                ),
                (
                    'uq_chain_provider_endpoint_secret_ref'::text,
                    ARRAY['credential_secret_ref']::text[]
                ),
                (
                    'uq_chain_provider_endpoint_credential_fingerprint'::text,
                    ARRAY[
                        'credential_fingerprint_sha256'
                    ]::text[]
                )
        ) AS expected(constraint_name, column_names)
    LOOP
        SELECT array_agg(
            attribute_state.attname::text
            ORDER BY constrained_column.ordinality
        )
        INTO v_actual_columns
        FROM pg_catalog.pg_constraint AS constraint_state
        JOIN pg_catalog.pg_index AS index_state
          ON index_state.indexrelid = constraint_state.conindid
        CROSS JOIN LATERAL unnest(
            constraint_state.conkey
        ) WITH ORDINALITY AS constrained_column(attnum, ordinality)
        JOIN pg_catalog.pg_attribute AS attribute_state
          ON attribute_state.attrelid = constraint_state.conrelid
         AND attribute_state.attnum = constrained_column.attnum
        WHERE constraint_state.conrelid =
              'chain.chain_provider_endpoints'::regclass
          AND constraint_state.conname =
              v_constraint.constraint_name
          AND constraint_state.contype = 'u'
          AND constraint_state.convalidated
          AND index_state.indisunique
          AND index_state.indisvalid
          AND index_state.indisready
          AND index_state.indpred IS NULL
          AND index_state.indexprs IS NULL;

        IF v_actual_columns IS DISTINCT FROM
           v_constraint.column_names
        THEN
            RAISE EXCEPTION
                'endpoint independence constraint is missing or unsafe: %',
                v_constraint.constraint_name;
        END IF;
    END LOOP;
END
$tron_endpoint_independence_boundary$;

DO $tron_finality_trigger_boundary$
DECLARE
    v_trigger record;
BEGIN
    FOR v_trigger IN
        SELECT *
        FROM (
            VALUES
                (
                    'chain.chain_provider_groups'::text,
                    'enforce_chain_provider_group_update'::text,
                    'chain.enforce_chain_finality_config_update_v1()'::text,
                    19::smallint,
                    false,
                    false
                ),
                (
                    'chain.chain_providers',
                    'enforce_chain_provider_update',
                    'chain.enforce_chain_finality_config_update_v1()',
                    19::smallint,
                    false,
                    false
                ),
                (
                    'chain.chain_provider_endpoints',
                    'enforce_chain_provider_endpoint_update',
                    'chain.enforce_chain_finality_config_update_v1()',
                    19::smallint,
                    false,
                    false
                ),
                (
                    'chain.chain_finality_policies',
                    'enforce_chain_finality_policy_update',
                    'chain.enforce_chain_finality_policy_update_v1()',
                    19::smallint,
                    false,
                    false
                ),
                (
                    'chain.chain_finality_attestations',
                    'reject_finality_attestation_update',
                    'chain.reject_chain_finality_evidence_mutation_v1()',
                    27::smallint,
                    false,
                    false
                ),
                (
                    'chain.chain_finality_attestations',
                    'reject_finality_attestation_truncate',
                    'chain.reject_chain_finality_evidence_mutation_v1()',
                    34::smallint,
                    false,
                    false
                ),
                (
                    'chain.chain_finality_decision_evidence',
                    'reject_finality_decision_evidence_update',
                    'chain.reject_chain_finality_evidence_mutation_v1()',
                    27::smallint,
                    false,
                    false
                ),
                (
                    'chain.chain_finality_decision_evidence',
                    'reject_finality_decision_evidence_truncate',
                    'chain.reject_chain_finality_evidence_mutation_v1()',
                    34::smallint,
                    false,
                    false
                ),
                (
                    'chain.chain_finality_attestor_principals',
                    'validate_finality_attestor_principal',
                    'chain.validate_finality_attestor_principal_v1()',
                    31::smallint,
                    false,
                    false
                ),
                (
                    'chain.chain_finality_attestor_principals',
                    'reject_finality_attestor_principal_truncate',
                    'chain.reject_chain_finality_evidence_mutation_v1()',
                    34::smallint,
                    false,
                    false
                ),
                (
                    'chain.chain_finality_decisions',
                    'assert_finality_decision_quorum',
                    'chain.assert_chain_finality_decision_v1()',
                    21::smallint,
                    true,
                    true
                ),
                (
                    'chain.chain_finality_decision_evidence',
                    'assert_finality_evidence_quorum',
                    'chain.assert_chain_finality_decision_v1()',
                    21::smallint,
                    true,
                    true
                ),
                (
                    'chain.blockchain_transactions',
                    'assert_transaction_finality_decision',
                    'chain.assert_chain_finality_decision_v1()',
                    21::smallint,
                    true,
                    true
                ),
                (
                    'payments.payment_allocations',
                    'assert_allocation_finality_decision',
                    'chain.assert_chain_finality_decision_v1()',
                    21::smallint,
                    true,
                    true
                )
        ) AS expected(
            relation_name,
            trigger_name,
            function_name,
            trigger_type,
            is_deferrable,
            is_initially_deferred
        )
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_trigger AS trigger_state
            LEFT JOIN pg_catalog.pg_constraint AS constraint_state
              ON constraint_state.oid = trigger_state.tgconstraint
            WHERE trigger_state.tgrelid =
                  to_regclass(v_trigger.relation_name)
              AND trigger_state.tgname = v_trigger.trigger_name
              AND trigger_state.tgfoid =
                  to_regprocedure(v_trigger.function_name)
              AND trigger_state.tgtype = v_trigger.trigger_type
              AND trigger_state.tgenabled = 'O'
              AND NOT trigger_state.tgisinternal
              AND (
                  (
                      NOT v_trigger.is_deferrable
                      AND trigger_state.tgconstraint = 0
                  )
                  OR (
                      v_trigger.is_deferrable
                      AND trigger_state.tgconstraint <> 0
                      AND constraint_state.contype = 't'
                      AND constraint_state.condeferrable
                      AND constraint_state.condeferred =
                          v_trigger.is_initially_deferred
                  )
              )
        ) THEN
            RAISE EXCEPTION
                'required finality trigger is missing or unsafe: %.%',
                v_trigger.relation_name,
                v_trigger.trigger_name;
        END IF;
    END LOOP;

    IF position(
        'chain finality evidence is append-only'
        IN (
            SELECT procedure_state.prosrc
            FROM pg_catalog.pg_proc AS procedure_state
            WHERE procedure_state.oid = to_regprocedure(
                'chain.reject_chain_finality_evidence_mutation_v1()'
            )
        )
    ) = 0 OR position(
        'finality attestor principal identity cannot be deleted'
        IN (
            SELECT procedure_state.prosrc
            FROM pg_catalog.pg_proc AS procedure_state
            WHERE procedure_state.oid = to_regprocedure(
                'chain.validate_finality_attestor_principal_v1()'
            )
        )
    ) = 0 OR position(
        'invalid finality attestor principal status transition'
        IN (
            SELECT procedure_state.prosrc
            FROM pg_catalog.pg_proc AS procedure_state
            WHERE procedure_state.oid = to_regprocedure(
                'chain.validate_finality_attestor_principal_v1()'
            )
        )
    ) = 0 THEN
        RAISE EXCEPTION
            'finality evidence or principal immutability guard is unsafe';
    END IF;
END
$tron_finality_trigger_boundary$;

DO $tron_finality_function_boundary$
DECLARE
    v_owner_oid oid;
    v_attestor_oid oid;
    v_watcher_oid oid;
    v_current_database_oid oid;
    v_chain_oid oid;
    v_claim_oid oid;
    v_ingest_oid oid;
    v_complete_oid oid;
    v_evaluate_oid oid;
    v_fingerprint_oid oid;
    v_attestor_functions oid[];
    v_all_runtime_functions oid[];
    v_schema_version bigint;
    v_function record;
BEGIN
    SELECT version
    INTO STRICT v_schema_version
    FROM public.schema_migrations;

    SELECT oid
    INTO v_owner_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_table_owner'
      AND NOT rolcanlogin
      AND NOT rolinherit
      AND NOT rolsuper
      AND NOT rolcreatedb
      AND NOT rolcreaterole
      AND NOT rolreplication
      AND NOT rolbypassrls;

    SELECT oid
    INTO v_attestor_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_finality_attestor'
      AND NOT rolcanlogin
      AND NOT rolinherit
      AND NOT rolsuper
      AND NOT rolcreatedb
      AND NOT rolcreaterole
      AND NOT rolreplication
      AND NOT rolbypassrls
      AND rolconnlimit = -1
      AND rolvaliduntil = 'infinity'::timestamptz
      AND rolconfig IS NOT DISTINCT FROM
          ARRAY['search_path=pg_catalog, chain']::text[];

    SELECT oid
    INTO v_watcher_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_watcher'
      AND NOT rolcanlogin
      AND NOT rolsuper
      AND NOT rolcreatedb
      AND NOT rolcreaterole
      AND NOT rolreplication
      AND NOT rolbypassrls;

    SELECT oid
    INTO v_chain_oid
    FROM pg_catalog.pg_namespace
    WHERE nspname = 'chain';

    SELECT oid
    INTO v_current_database_oid
    FROM pg_catalog.pg_database
    WHERE datname = current_database();

    v_claim_oid := to_regprocedure(
        'chain.claim_chain_finality_probes_v1(uuid,integer,integer)'
    )::oid;
    v_ingest_oid := to_regprocedure(
        'chain.ingest_chain_finality_attestation_v1(uuid,integer,uuid,bigint,character varying,character varying,character varying,bigint,character varying,bigint,character varying,bigint,character varying,timestamp with time zone,character varying,integer,boolean,bytea,character varying,bytea,bytea,bytea,numeric,bytea,bytea,timestamp with time zone)'
    )::oid;
    v_complete_oid := to_regprocedure(
        'chain.complete_chain_finality_probe_v1(uuid,integer,uuid,bigint,character varying,character varying,integer)'
    )::oid;
    v_evaluate_oid := to_regprocedure(
        'chain.evaluate_chain_finality_v1(uuid,bigint)'
    )::oid;
    v_fingerprint_oid := to_regprocedure(
        'chain.compute_tron_usdt_transfer_event_fingerprint_v1(character varying,integer,bigint,character varying,timestamp with time zone,bytea,bytea,bytea,numeric)'
    )::oid;

    v_attestor_functions := ARRAY[
        v_claim_oid,
        v_ingest_oid,
        v_complete_oid
    ];
    v_all_runtime_functions := v_attestor_functions ||
        ARRAY[v_evaluate_oid];

    IF v_owner_oid IS NULL
       OR v_attestor_oid IS NULL
       OR v_watcher_oid IS NULL
       OR v_current_database_oid IS NULL
       OR v_chain_oid IS NULL
       OR array_position(v_all_runtime_functions, NULL::oid)
          IS NOT NULL
       OR v_fingerprint_oid IS NULL
    THEN
        RAISE EXCEPTION
            'finality capability identity or required routine is unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        WHERE membership.member = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS member_role
          ON member_role.oid = membership.member
        WHERE membership.roleid = v_attestor_oid
          AND (
              member_role.rolname !~
                  '^w2cpay_finality_[a-z0-9_]{1,48}_login$'
              OR NOT member_role.rolcanlogin
              OR NOT member_role.rolinherit
              OR member_role.rolsuper
              OR member_role.rolcreatedb
              OR member_role.rolcreaterole
              OR member_role.rolreplication
              OR member_role.rolbypassrls
              OR membership.admin_option
              OR NOT membership.inherit_option
              OR membership.set_option
              OR EXISTS (
                  SELECT 1
                  FROM pg_catalog.pg_auth_members AS other_membership
                  WHERE other_membership.member = member_role.oid
                    AND other_membership.roleid <> v_attestor_oid
              )
          )
    ) THEN
        RAISE EXCEPTION
            'finality capability membership graph is unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM chain.chain_finality_attestor_principals AS principal
        LEFT JOIN pg_catalog.pg_roles AS login_role
          ON login_role.rolname = principal.login_role_name
        WHERE (
            principal.status = 'ACTIVE'
            AND (
                login_role.oid IS NULL
                OR NOT login_role.rolcanlogin
                OR NOT pg_catalog.pg_has_role(
                    login_role.oid,
                    v_attestor_oid,
                    'MEMBER'
                )
            )
        ) OR (
            principal.status <> 'ACTIVE'
            AND login_role.oid IS NOT NULL
            AND (
                login_role.rolcanlogin
                OR pg_catalog.pg_has_role(
                    login_role.oid,
                    v_attestor_oid,
                    'MEMBER'
                )
            )
        )
    ) THEN
        RAISE EXCEPTION
            'persisted finality attestor principal lifecycle is unsafe';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_namespace AS namespace_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            namespace_state.nspacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
    ) <> 1 OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace AS namespace_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            namespace_state.nspacl
        ) AS privilege_state
        WHERE namespace_state.oid = v_chain_oid
          AND privilege_state.grantee = v_attestor_oid
          AND privilege_state.privilege_type = 'USAGE'
          AND NOT privilege_state.is_grantable
    ) OR NOT has_schema_privilege(
        v_attestor_oid,
        v_chain_oid,
        'USAGE'
    ) OR has_schema_privilege(
        v_attestor_oid,
        v_chain_oid,
        'CREATE'
    ) OR has_schema_privilege(
        v_attestor_oid,
        'public',
        'CREATE'
    ) THEN
        RAISE EXCEPTION
            'finality attestor schema boundary is not exact';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database AS database_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            database_state.datacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
          AND (
              database_state.datname <> current_database()
              OR privilege_state.privilege_type <> 'CONNECT'
              OR privilege_state.is_grantable
          )
    ) OR has_database_privilege(
        v_attestor_oid,
        current_database(),
        'CREATE'
    ) THEN
        RAISE EXCEPTION
            'finality attestor database boundary is unsafe';
    END IF;

    -- pg_shdepend is the fail-closed inventory for shared and database-local
    -- objects.  Only a non-grantable ACL dependency for current-database
    -- CONNECT, chain-schema USAGE, or the three attestor runtime functions is
    -- permitted.  Ownership and every unenumerated ACL class (including
    -- parameter ACLs, FDWs, servers, and tablespaces) are rejected.
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        WHERE dependency.refclassid =
              'pg_catalog.pg_authid'::regclass
          AND dependency.refobjid = v_attestor_oid
          AND NOT (
              dependency.deptype = 'a'
              AND dependency.objsubid = 0
              AND (
                  (
                      dependency.dbid = 0
                      AND dependency.classid =
                          'pg_catalog.pg_database'::regclass
                      AND dependency.objid =
                          v_current_database_oid
                  )
                  OR (
                      dependency.dbid =
                          v_current_database_oid
                      AND dependency.classid =
                          'pg_catalog.pg_namespace'::regclass
                      AND dependency.objid = v_chain_oid
                  )
                  OR (
                      dependency.dbid =
                          v_current_database_oid
                      AND dependency.classid =
                          'pg_catalog.pg_proc'::regclass
                      AND dependency.objid =
                          ANY (v_attestor_functions)
                  )
              )
          )
    ) THEN
        RAISE EXCEPTION
            'finality attestor has an unexpected shared dependency';
    END IF;

    -- PUBLIC must not open any connectable database, including a database
    -- marked as a template.  The capability may optionally have
    -- current-database CONNECT (provisioning installs it), but it must have no
    -- effective path to another database.
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database AS database_state
        WHERE database_state.datallowconn
          AND pg_catalog.has_database_privilege(
              'public',
              database_state.oid,
              'CONNECT'
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database AS database_state
        WHERE database_state.datallowconn
          AND database_state.oid <>
              v_current_database_oid
          AND pg_catalog.has_database_privilege(
              v_attestor_oid,
              database_state.oid,
              'CONNECT'
          )
    ) THEN
        RAISE EXCEPTION
            'finality attestor cluster database isolation is unsafe';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_proc AS procedure_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            procedure_state.proacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
    ) <> 3 OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            procedure_state.proacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
          AND (
              procedure_state.oid <> ALL(v_attestor_functions)
              OR privilege_state.privilege_type <> 'EXECUTE'
              OR privilege_state.is_grantable
          )
    ) OR EXISTS (
        SELECT 1
        FROM unnest(v_attestor_functions) AS expected(function_oid)
        WHERE NOT has_function_privilege(
            v_attestor_oid,
            expected.function_oid,
            'EXECUTE'
        )
    ) OR has_function_privilege(
        v_attestor_oid,
        v_evaluate_oid,
        'EXECUTE'
    ) OR (
        v_schema_version < 28
        AND NOT has_function_privilege(
            v_watcher_oid,
            v_evaluate_oid,
            'EXECUTE'
        )
    ) OR (
        v_schema_version >= 28
        AND has_function_privilege(
            v_watcher_oid,
            v_evaluate_oid,
            'EXECUTE'
        )
    ) OR EXISTS (
        SELECT 1
        FROM unnest(v_attestor_functions) AS expected(function_oid)
        WHERE has_function_privilege(
            v_watcher_oid,
            expected.function_oid,
            'EXECUTE'
        )
    ) OR EXISTS (
        SELECT 1
        FROM unnest(v_all_runtime_functions)
             AS expected(function_oid)
        JOIN pg_catalog.pg_proc AS procedure_state
          ON procedure_state.oid = expected.function_oid
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            procedure_state.proacl
        ) AS privilege_state
        WHERE privilege_state.grantee = 0
          AND privilege_state.privilege_type = 'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'watcher/attestor finality function split is unsafe';
    END IF;

    FOR v_function IN
        SELECT *
        FROM (
            VALUES
                (
                    v_claim_oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, pricing, pg_temp',
                        'row_security=on'
                    ]::text[]
                ),
                (
                    v_ingest_oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, pricing, pg_temp',
                        'row_security=on',
                        'TimeZone=UTC'
                    ]::text[]
                ),
                (
                    v_complete_oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, pg_temp',
                        'row_security=on'
                    ]::text[]
                ),
                (
                    v_evaluate_oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, pg_temp',
                        'row_security=on'
                    ]::text[]
                )
        ) AS expected(function_oid, settings)
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_proc AS procedure_state
            JOIN pg_catalog.pg_language AS language_state
              ON language_state.oid = procedure_state.prolang
            WHERE procedure_state.oid = v_function.function_oid
              AND procedure_state.proowner = v_owner_oid
              AND procedure_state.prosecdef
              AND procedure_state.prokind = 'f'
              AND procedure_state.provolatile = 'v'
              AND procedure_state.proconfig IS NOT DISTINCT FROM
                  v_function.settings
              AND language_state.lanname = 'plpgsql'
        ) THEN
            RAISE EXCEPTION
                'finality runtime function posture is unsafe: %',
                v_function.function_oid::regprocedure;
        END IF;
    END LOOP;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure_state
        JOIN pg_catalog.pg_language AS language_state
          ON language_state.oid = procedure_state.prolang
        WHERE procedure_state.oid = v_fingerprint_oid
          AND procedure_state.proowner = v_owner_oid
          AND NOT procedure_state.prosecdef
          AND procedure_state.prokind = 'f'
          AND procedure_state.provolatile = 'i'
          AND procedure_state.proconfig IS NOT DISTINCT FROM
              ARRAY[
                  'search_path=pg_catalog, pg_temp',
                  'TimeZone=UTC'
              ]::text[]
          AND language_state.lanname = 'plpgsql'
    ) THEN
        RAISE EXCEPTION
            'TRON fingerprint function posture is unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM unnest(v_attestor_functions) AS expected(function_oid)
        JOIN pg_catalog.pg_proc AS procedure_state
          ON procedure_state.oid = expected.function_oid
        WHERE position('session_user' IN procedure_state.prosrc) = 0
           OR position(
               'w2cpay_finality_attestor' IN procedure_state.prosrc
           ) = 0
           OR position(
               'chain_finality_attestor_principals'
               IN procedure_state.prosrc
           ) = 0
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure_state
        WHERE procedure_state.oid = v_evaluate_oid
          AND (
              position('session_user' IN procedure_state.prosrc) = 0
              OR position(
                  'w2cpay_watcher' IN procedure_state.prosrc
              ) = 0
          )
    ) THEN
        RAISE EXCEPTION
            'finality runtime principal derivation is unsafe';
    END IF;

    FOR v_function IN
        SELECT *
        FROM (
            VALUES
                (
                    to_regprocedure(
                        'chain.enforce_chain_finality_config_update_v1()'
                    )::oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, pg_temp'
                    ]::text[]
                ),
                (
                    to_regprocedure(
                        'chain.enforce_chain_finality_policy_update_v1()'
                    )::oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, pg_temp'
                    ]::text[]
                ),
                (
                    to_regprocedure(
                        'chain.reject_chain_finality_evidence_mutation_v1()'
                    )::oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, pg_temp'
                    ]::text[]
                ),
                (
                    to_regprocedure(
                        'chain.validate_finality_attestor_principal_v1()'
                    )::oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, pg_temp'
                    ]::text[]
                ),
                (
                    to_regprocedure(
                        'chain.assert_chain_finality_decision_v1()'
                    )::oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, payments, pg_temp'
                    ]::text[]
                )
        ) AS expected(function_oid, settings)
    LOOP
        IF v_function.function_oid IS NULL OR NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_proc AS procedure_state
            JOIN pg_catalog.pg_language AS language_state
              ON language_state.oid = procedure_state.prolang
            WHERE procedure_state.oid = v_function.function_oid
              AND procedure_state.proowner = v_owner_oid
              AND procedure_state.prosecdef
              AND procedure_state.prokind = 'f'
              AND procedure_state.provolatile = 'v'
              AND procedure_state.proconfig IS NOT DISTINCT FROM
                  v_function.settings
              AND language_state.lanname = 'plpgsql'
        ) THEN
            RAISE EXCEPTION
                'finality guard function posture is unsafe: %',
                v_function.function_oid;
        END IF;
    END LOOP;
END
$tron_finality_function_boundary$;

DO $tron_finality_relation_acl_boundary$
DECLARE
    v_role_oid oid;
    v_role_name text;
    v_relation_name text;
    v_finality_relations text[] := ARRAY[
        'chain.chain_provider_groups',
        'chain.chain_providers',
        'chain.chain_provider_endpoints',
        'chain.chain_finality_policies',
        'chain.chain_finality_attestor_principals',
        'chain.chain_finality_probe_states',
        'chain.chain_finality_attestations',
        'chain.chain_finality_decisions',
        'chain.chain_finality_decision_evidence'
    ];
BEGIN
    FOREACH v_role_name IN ARRAY ARRAY[
        'w2cpay_finality_attestor',
        'w2cpay_watcher'
    ]::text[]
    LOOP
        SELECT oid
        INTO v_role_oid
        FROM pg_catalog.pg_roles
        WHERE rolname = v_role_name;

        IF v_role_oid IS NULL THEN
            RAISE EXCEPTION
                'required runtime capability is missing: %',
                v_role_name;
        END IF;

        FOREACH v_relation_name IN ARRAY v_finality_relations
        LOOP
            IF has_table_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'SELECT'
            ) OR has_table_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'INSERT'
            ) OR has_table_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'UPDATE'
            ) OR has_table_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'DELETE'
            ) OR has_table_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'TRUNCATE'
            ) OR has_any_column_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'SELECT'
            ) OR has_any_column_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'INSERT'
            ) OR has_any_column_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'UPDATE'
            ) THEN
                RAISE EXCEPTION
                    '% retained direct/effective finality table access on %',
                    v_role_name,
                    v_relation_name;
            END IF;
        END LOOP;

        FOREACH v_relation_name IN ARRAY ARRAY[
            'chain.blockchain_transactions',
            'payments.payment_allocations'
        ]::text[]
        LOOP
            IF has_table_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'INSERT'
            ) OR has_table_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'UPDATE'
            ) OR has_table_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'DELETE'
            ) OR has_table_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'TRUNCATE'
            ) OR has_any_column_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'INSERT'
            ) OR has_any_column_privilege(
                v_role_oid,
                to_regclass(v_relation_name),
                'UPDATE'
            ) THEN
                RAISE EXCEPTION
                    '% retained payment-state DML on %',
                    v_role_name,
                    v_relation_name;
            END IF;
        END LOOP;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            relation_state.relacl
        ) AS privilege_state
        WHERE privilege_state.grantee = (
            SELECT oid
            FROM pg_catalog.pg_roles
            WHERE rolname = 'w2cpay_finality_attestor'
        )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            attribute_state.attacl
        ) AS privilege_state
        WHERE privilege_state.grantee = (
            SELECT oid
            FROM pg_catalog.pg_roles
            WHERE rolname = 'w2cpay_finality_attestor'
        )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation_state
        WHERE relation_state.relowner = (
            SELECT oid
            FROM pg_catalog.pg_roles
            WHERE rolname = 'w2cpay_finality_attestor'
        )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_type AS type_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            type_state.typacl
        ) AS privilege_state
        WHERE privilege_state.grantee = (
            SELECT oid
            FROM pg_catalog.pg_roles
            WHERE rolname = 'w2cpay_finality_attestor'
        )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_type AS type_state
        WHERE type_state.typowner = (
            SELECT oid
            FROM pg_catalog.pg_roles
            WHERE rolname = 'w2cpay_finality_attestor'
        )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_largeobject_metadata AS object_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            object_state.lomacl
        ) AS privilege_state
        WHERE privilege_state.grantee = (
            SELECT oid
            FROM pg_catalog.pg_roles
            WHERE rolname = 'w2cpay_finality_attestor'
        )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_largeobject_metadata AS object_state
        WHERE object_state.lomowner = (
            SELECT oid
            FROM pg_catalog.pg_roles
            WHERE rolname = 'w2cpay_finality_attestor'
        )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database AS database_state
        WHERE database_state.datdba = (
            SELECT oid
            FROM pg_catalog.pg_roles
            WHERE rolname = 'w2cpay_finality_attestor'
        )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure_state
        WHERE procedure_state.proowner = (
            SELECT oid
            FROM pg_catalog.pg_roles
            WHERE rolname = 'w2cpay_finality_attestor'
        )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace AS namespace_state
        WHERE namespace_state.nspowner = (
            SELECT oid
            FROM pg_catalog.pg_roles
            WHERE rolname = 'w2cpay_finality_attestor'
        )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_default_acl AS default_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            default_state.defaclacl
        ) AS privilege_state
        WHERE privilege_state.grantee = (
            SELECT oid
            FROM pg_catalog.pg_roles
            WHERE rolname = 'w2cpay_finality_attestor'
        )
    ) THEN
        RAISE EXCEPTION
            'finality attestor retained relation ACL, ownership, or default ACL';
    END IF;
END
$tron_finality_relation_acl_boundary$;

COMMIT;

\echo '025_tron_finality_capability_boundary.sql: PASS'
