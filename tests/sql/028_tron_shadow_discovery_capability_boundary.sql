\set ON_ERROR_STOP on

-- Restore/promotion verification for the v26 TRON shadow-discovery boundary.
--
-- This audit is deliberately safe on a non-empty production restore.  It
-- enters a read-only transaction before inspecting catalogs, definitions and
-- effective privileges.  It must never claim a window, invoke a mutation
-- routine, create a persistent object, or depend on fixture row counts.
-- The down-migration file is not a database-catalog object: its exclusive-lock
-- and evidence-preservation source guards are inspected without execution by
-- tests/deploy/004_restore_v26_capability_gate.sh.  This SQL audit verifies the
-- immutable catalog objects and provenance columns protected by those guards.
BEGIN;
SET TRANSACTION READ ONLY;

DO $tron_discovery_cluster_and_version_boundary$
BEGIN
    IF pg_catalog.current_setting(
        'max_prepared_transactions'
    )::integer <> 0 THEN
        RAISE EXCEPTION
            'TRON discovery restore gate requires max_prepared_transactions=0';
    END IF;

    IF (
        SELECT count(*) <> 1
            OR min(version) <> 26
            OR bool_or(dirty)
        FROM public.schema_migrations
    ) THEN
        RAISE EXCEPTION
            'restored schema is not exactly v26 with dirty=false';
    END IF;
END
$tron_discovery_cluster_and_version_boundary$;

DO $tron_discovery_relation_shape_boundary$
DECLARE
    v_owner_oid oid;
    v_relation_name text;
    v_actual_columns text[];
    v_expected_columns text[];
    v_constraint_source text;
    v_trigger record;
BEGIN
    SELECT role_state.oid
    INTO v_owner_oid
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = 'w2cpay_table_owner'
      AND NOT role_state.rolcanlogin
      AND NOT role_state.rolinherit
      AND NOT role_state.rolsuper
      AND NOT role_state.rolcreatedb
      AND NOT role_state.rolcreaterole
      AND NOT role_state.rolreplication
      AND NOT role_state.rolbypassrls;

    IF v_owner_oid IS NULL THEN
        RAISE EXCEPTION
            'table-owner capability is missing or unsafe';
    END IF;

    FOREACH v_relation_name IN ARRAY ARRAY[
        'chain_scan_cursors',
        'chain_discovery_batches'
    ]::text[]
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_class AS relation_state
            JOIN pg_catalog.pg_namespace AS namespace_state
              ON namespace_state.oid = relation_state.relnamespace
            WHERE namespace_state.nspname = 'chain'
              AND relation_state.relname = v_relation_name
              AND relation_state.relkind = 'r'
              AND relation_state.relpersistence = 'p'
              AND relation_state.relowner = v_owner_oid
              AND NOT relation_state.relrowsecurity
              AND NOT relation_state.relforcerowsecurity
        ) THEN
            RAISE EXCEPTION
                'required discovery relation is missing or unsafe: %',
                v_relation_name;
        END IF;

        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_constraint AS constraint_state
            WHERE constraint_state.conrelid =
                  to_regclass('chain.' || v_relation_name)
              AND NOT constraint_state.convalidated
        ) THEN
            RAISE EXCEPTION
                'discovery relation has an unvalidated constraint: %',
                v_relation_name;
        END IF;
    END LOOP;

    SELECT array_agg(
               attribute_state.attname || ':' ||
               pg_catalog.format_type(
                   attribute_state.atttypid,
                   attribute_state.atttypmod
               ) || ':' ||
               CASE
                   WHEN attribute_state.attnotnull THEN 'required'
                   ELSE 'nullable'
               END
               ORDER BY attribute_state.attnum
           )
    INTO v_actual_columns
    FROM pg_catalog.pg_attribute AS attribute_state
    WHERE attribute_state.attrelid =
          'chain.chain_scan_cursors'::regclass
      AND attribute_state.attnum > 0
      AND NOT attribute_state.attisdropped;

    v_expected_columns := ARRAY[
        'id:uuid:required',
        'chain_asset_id:uuid:required',
        'scanner_name:character varying(64):required',
        'start_block_number:bigint:required',
        'next_block_number:bigint:required',
        'rewind_blocks:integer:required',
        'max_batch_blocks:integer:required',
        'next_claim_at:timestamp with time zone:required',
        'lease_owner:uuid:nullable',
        'lease_generation:bigint:required',
        'lease_expires_at:timestamp with time zone:nullable',
        'leased_at:timestamp with time zone:nullable',
        'leased_scan_from_block:bigint:nullable',
        'leased_scan_through_block:bigint:nullable',
        'leased_provider_group_id:uuid:nullable',
        'leased_provider_group_config_version:integer:nullable',
        'leased_provider_id:uuid:nullable',
        'leased_provider_config_version:integer:nullable',
        'leased_endpoint_id:uuid:nullable',
        'leased_endpoint_config_version:integer:nullable',
        'leased_target_count:bigint:nullable',
        'leased_target_fingerprint_sha256:bytea:nullable',
        'last_failed_endpoint_id:uuid:nullable',
        'last_batch_id:uuid:nullable',
        'last_batch_fingerprint_sha256:bytea:nullable',
        'last_committed_from_block:bigint:nullable',
        'last_committed_through_block:bigint:nullable',
        'last_committed_block_hash:character(64):nullable',
        'last_provider_latest_block:bigint:nullable',
        'last_provider_solidified_block:bigint:nullable',
        'last_event_count:integer:nullable',
        'last_success_at:timestamp with time zone:nullable',
        'consecutive_failures:integer:required',
        'last_error_at:timestamp with time zone:nullable',
        'last_error_code:character varying(64):nullable',
        'version:bigint:required',
        'created_at:timestamp with time zone:required',
        'updated_at:timestamp with time zone:required'
    ];

    IF v_actual_columns IS DISTINCT FROM v_expected_columns THEN
        RAISE EXCEPTION
            'chain_scan_cursors column contract drifted';
    END IF;

    SELECT array_agg(
               attribute_state.attname || ':' ||
               pg_catalog.format_type(
                   attribute_state.atttypid,
                   attribute_state.atttypmod
               ) || ':' ||
               CASE
                   WHEN attribute_state.attnotnull THEN 'required'
                   ELSE 'nullable'
               END
               ORDER BY attribute_state.attnum
           )
    INTO v_actual_columns
    FROM pg_catalog.pg_attribute AS attribute_state
    WHERE attribute_state.attrelid =
          'chain.chain_discovery_batches'::regclass
      AND attribute_state.attnum > 0
      AND NOT attribute_state.attisdropped;

    v_expected_columns := ARRAY[
        'batch_id:uuid:required',
        'cursor_id:uuid:required',
        'chain_asset_id:uuid:required',
        'provider_group_id:uuid:required',
        'provider_group_config_version:integer:required',
        'provider_id:uuid:required',
        'provider_config_version:integer:required',
        'endpoint_id:uuid:required',
        'endpoint_config_version:integer:required',
        'lease_generation:bigint:required',
        'network_identity:character varying(128):required',
        'scan_from_block:bigint:required',
        'scan_through_block:bigint:required',
        'provider_latest_block:bigint:required',
        'provider_solidified_block:bigint:required',
        'committed_next_block_number:bigint:required',
        'manifest_block_count:integer:required',
        'submitted_event_count:integer:required',
        'inserted_transaction_count:integer:required',
        'replayed_transaction_count:integer:required',
        'initialized_probe_count:integer:required',
        'batch_fingerprint_sha256:bytea:required',
        'committed_at:timestamp with time zone:required'
    ];

    IF v_actual_columns IS DISTINCT FROM v_expected_columns THEN
        RAISE EXCEPTION
            'chain_discovery_batches column contract drifted';
    END IF;

    SELECT array_agg(
               attribute_state.attname || ':' ||
               pg_catalog.format_type(
                   attribute_state.atttypid,
                   attribute_state.atttypmod
               ) || ':' ||
               CASE
                   WHEN attribute_state.attnotnull THEN 'required'
                   ELSE 'nullable'
               END
               ORDER BY attribute_state.attnum
           )
    INTO v_actual_columns
    FROM pg_catalog.pg_attribute AS attribute_state
    WHERE attribute_state.attrelid =
          'chain.blockchain_transactions'::regclass
      AND attribute_state.attname = ANY (ARRAY[
          'discovery_contract_version',
          'discovery_provider_group_id',
          'discovery_provider_group_config_version',
          'discovery_provider_id',
          'discovery_provider_config_version',
          'discovery_endpoint_id',
          'discovery_endpoint_config_version',
          'discovery_event_fingerprint_sha256',
          'raw_response_digest_sha256',
          'last_seen_at'
      ]::text[]);

    v_expected_columns := ARRAY[
        'discovery_contract_version:smallint:nullable',
        'discovery_provider_group_id:uuid:nullable',
        'discovery_provider_group_config_version:integer:nullable',
        'discovery_provider_id:uuid:nullable',
        'discovery_provider_config_version:integer:nullable',
        'discovery_endpoint_id:uuid:nullable',
        'discovery_endpoint_config_version:integer:nullable',
        'discovery_event_fingerprint_sha256:bytea:nullable',
        'raw_response_digest_sha256:bytea:nullable',
        'last_seen_at:timestamp with time zone:nullable'
    ];

    IF v_actual_columns IS DISTINCT FROM v_expected_columns THEN
        RAISE EXCEPTION
            'blockchain transaction discovery provenance columns drifted';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'chain.chain_scan_cursors'::regclass
          AND constraint_state.conname =
              'uq_chain_scan_cursor_asset_scanner'
          AND constraint_state.contype = 'u'
          AND constraint_state.convalidated
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'chain.chain_scan_cursors'::regclass
          AND constraint_state.conname =
              'fk_chain_scan_cursor_provider'
          AND constraint_state.contype = 'f'
          AND constraint_state.convalidated
          AND constraint_state.confrelid =
              'chain.chain_providers'::regclass
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'chain.chain_scan_cursors'::regclass
          AND constraint_state.conname =
              'fk_chain_scan_cursor_endpoint'
          AND constraint_state.contype = 'f'
          AND constraint_state.convalidated
          AND constraint_state.confrelid =
              'chain.chain_provider_endpoints'::regclass
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'chain.chain_discovery_batches'::regclass
          AND constraint_state.conname =
              'fk_chain_discovery_batch_provider'
          AND constraint_state.contype = 'f'
          AND constraint_state.convalidated
          AND constraint_state.confrelid =
              'chain.chain_providers'::regclass
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'chain.chain_discovery_batches'::regclass
          AND constraint_state.conname =
              'fk_chain_discovery_batch_endpoint'
          AND constraint_state.contype = 'f'
          AND constraint_state.convalidated
          AND constraint_state.confrelid =
              'chain.chain_provider_endpoints'::regclass
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'chain.blockchain_transactions'::regclass
          AND constraint_state.conname =
              'ck_blockchain_transaction_discovery_v1'
          AND constraint_state.contype = 'c'
          AND constraint_state.convalidated
    ) THEN
        RAISE EXCEPTION
            'discovery relational constraints are missing or unsafe';
    END IF;

    SELECT pg_catalog.pg_get_constraintdef(
               constraint_state.oid,
               true
           )
    INTO v_constraint_source
    FROM pg_catalog.pg_constraint AS constraint_state
    WHERE constraint_state.conrelid =
          'chain.chain_scan_cursors'::regclass
      AND constraint_state.conname =
          'ck_chain_scan_cursor_scanner'
      AND constraint_state.contype = 'c'
      AND constraint_state.convalidated;

    IF v_constraint_source IS NULL
       OR position(
           'TRON_USDT_RECEIPTS_V1'
           IN v_constraint_source
       ) = 0 THEN
        RAISE EXCEPTION
            'fixed scanner contract literal is absent';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_trigger AS trigger_state
        WHERE trigger_state.tgrelid =
              'chain.chain_discovery_batches'::regclass
          AND NOT trigger_state.tgisinternal
    ) <> 2 THEN
        RAISE EXCEPTION
            'discovery batch immutable-trigger set is not exact';
    END IF;

    FOR v_trigger IN
        SELECT *
        FROM (
            VALUES
                (
                    'reject_chain_discovery_batch_update'::text,
                    27::smallint
                ),
                (
                    'reject_chain_discovery_batch_truncate'::text,
                    34::smallint
                )
        ) AS expected(trigger_name, trigger_type)
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_trigger AS trigger_state
            WHERE trigger_state.tgrelid =
                  'chain.chain_discovery_batches'::regclass
              AND trigger_state.tgname = v_trigger.trigger_name
              AND trigger_state.tgenabled = 'O'
              AND trigger_state.tgtype = v_trigger.trigger_type
              AND trigger_state.tgfoid = to_regprocedure(
                  'chain.reject_chain_finality_evidence_mutation_v1()'
              )
        ) THEN
            RAISE EXCEPTION
                'discovery immutable trigger is missing or unsafe: %',
                v_trigger.trigger_name;
        END IF;
    END LOOP;

    IF to_regclass(
           'chain.ix_blockchain_transactions_discovery_block'
       ) IS NULL OR to_regclass(
           'chain.ix_blockchain_transactions_pending_finality'
       ) IS NULL THEN
        RAISE EXCEPTION
            'discovery transaction indexes are missing';
    END IF;
END
$tron_discovery_relation_shape_boundary$;

DO $tron_discovery_function_boundary$
DECLARE
    v_owner_oid oid;
    v_watcher_oid oid;
    v_role_oid oid;
    v_role_name text;
    v_function record;
    v_list_oid oid;
    v_claim_oid oid;
    v_commit_oid oid;
    v_fail_oid oid;
    v_parse_oid oid;
    v_snapshot_oid oid;
    v_runtime_functions oid[];
BEGIN
    SELECT oid
    INTO v_owner_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_table_owner';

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

    v_list_oid := to_regprocedure(
        'chain.list_tron_discovery_targets_v1(uuid)'
    )::oid;
    v_claim_oid := to_regprocedure(
        'chain.claim_tron_discovery_window_v1(character varying,uuid,integer,integer)'
    )::oid;
    v_commit_oid := to_regprocedure(
        'chain.commit_tron_discovery_window_v1(uuid,uuid,bigint,uuid,uuid,integer,uuid,integer,uuid,integer,character varying,bigint,bigint,bigint,bigint,jsonb,jsonb)'
    )::oid;
    v_fail_oid := to_regprocedure(
        'chain.fail_tron_discovery_window_v1(uuid,uuid,bigint,character varying,integer)'
    )::oid;
    v_parse_oid := to_regprocedure(
        'chain.parse_tron_discovery_timestamp_v1(text)'
    )::oid;
    v_snapshot_oid := to_regprocedure(
        'chain.compute_tron_discovery_target_snapshot_v1(uuid)'
    )::oid;
    v_runtime_functions := ARRAY[
        v_list_oid,
        v_claim_oid,
        v_commit_oid,
        v_fail_oid
    ];

    IF v_owner_oid IS NULL
       OR v_watcher_oid IS NULL
       OR array_position(v_runtime_functions, NULL::oid) IS NOT NULL
       OR v_parse_oid IS NULL
       OR v_snapshot_oid IS NULL THEN
        RAISE EXCEPTION
            'discovery capability identity or routine is missing';
    END IF;

    FOR v_function IN
        SELECT *
        FROM (
            VALUES
                (
                    v_list_oid,
                    's'::"char",
                    ARRAY[
                        'search_path=pg_catalog, chain, wallet, pg_temp',
                        'row_security=on'
                    ]::text[]
                ),
                (
                    v_claim_oid,
                    'v'::"char",
                    ARRAY[
                        'search_path=pg_catalog, chain, pg_temp',
                        'row_security=on'
                    ]::text[]
                ),
                (
                    v_commit_oid,
                    'v'::"char",
                    ARRAY[
                        'search_path=pg_catalog, chain, wallet, public, pg_temp',
                        'row_security=on',
                        'TimeZone=UTC'
                    ]::text[]
                ),
                (
                    v_fail_oid,
                    'v'::"char",
                    ARRAY[
                        'search_path=pg_catalog, chain, pg_temp',
                        'row_security=on'
                    ]::text[]
                )
        ) AS expected(function_oid, volatility, settings)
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
              AND procedure_state.provolatile =
                  v_function.volatility
              AND procedure_state.proconfig IS NOT DISTINCT FROM
                  v_function.settings
              AND language_state.lanname = 'plpgsql'
        ) THEN
            RAISE EXCEPTION
                'discovery runtime function posture is unsafe: %',
                v_function.function_oid::regprocedure;
        END IF;

        IF position(
               'session_user'
               IN (
                   SELECT procedure_state.prosrc
                   FROM pg_catalog.pg_proc AS procedure_state
                   WHERE procedure_state.oid =
                         v_function.function_oid
               )
           ) = 0 OR position(
               'w2cpay_watcher'
               IN (
                   SELECT procedure_state.prosrc
                   FROM pg_catalog.pg_proc AS procedure_state
                   WHERE procedure_state.oid =
                         v_function.function_oid
               )
           ) = 0 THEN
            RAISE EXCEPTION
                'discovery runtime function lacks a session-user guard: %',
                v_function.function_oid::regprocedure;
        END IF;

        IF NOT pg_catalog.has_function_privilege(
            v_watcher_oid,
            v_function.function_oid,
            'EXECUTE'
        ) OR EXISTS (
            SELECT 1
            FROM pg_catalog.pg_proc AS procedure_state
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                procedure_state.proacl
            ) AS privilege_state
            WHERE procedure_state.oid =
                  v_function.function_oid
              AND privilege_state.grantee <> v_owner_oid
              AND (
                  privilege_state.grantee <> v_watcher_oid
                  OR privilege_state.privilege_type <> 'EXECUTE'
                  OR privilege_state.is_grantable
              )
        ) OR (
            SELECT count(*)
            FROM pg_catalog.pg_proc AS procedure_state
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                procedure_state.proacl
            ) AS privilege_state
            WHERE procedure_state.oid =
                  v_function.function_oid
              AND privilege_state.grantee = v_watcher_oid
              AND privilege_state.privilege_type = 'EXECUTE'
              AND NOT privilege_state.is_grantable
        ) <> 1 THEN
            RAISE EXCEPTION
                'discovery runtime function ACL is not exact: %',
                v_function.function_oid::regprocedure;
        END IF;
    END LOOP;

    FOREACH v_role_name IN ARRAY ARRAY[
        'w2cpay_api',
        'w2cpay_worker',
        'w2cpay_finality_attestor',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_rate_ingestor',
        'w2cpay_state_owner',
        'w2cpay_readonly',
        'w2cpay_backup'
    ]::text[]
    LOOP
        SELECT oid
        INTO v_role_oid
        FROM pg_catalog.pg_roles
        WHERE rolname = v_role_name;

        IF v_role_oid IS NULL OR EXISTS (
            SELECT 1
            FROM unnest(v_runtime_functions)
                 AS expected(function_oid)
            WHERE pg_catalog.has_function_privilege(
                v_role_oid,
                expected.function_oid,
                'EXECUTE'
            )
        ) THEN
            RAISE EXCEPTION
                'non-watcher capability can execute discovery runtime function: %',
                v_role_name;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM unnest(ARRAY[v_parse_oid, v_snapshot_oid])
             AS expected(function_oid)
        JOIN pg_catalog.pg_proc AS procedure_state
          ON procedure_state.oid = expected.function_oid
        WHERE procedure_state.proowner <> v_owner_oid
           OR procedure_state.prosecdef
    ) OR EXISTS (
        SELECT 1
        FROM unnest(ARRAY[v_parse_oid, v_snapshot_oid])
             AS expected(function_oid)
        JOIN pg_catalog.pg_proc AS procedure_state
          ON procedure_state.oid = expected.function_oid
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            procedure_state.proacl
        ) AS privilege_state
        WHERE privilege_state.grantee <> v_owner_oid
    ) THEN
        RAISE EXCEPTION
            'private discovery helper posture or ACL is unsafe';
    END IF;

    IF position(
           'TRON_USDT_RECEIPTS_V1'
           IN (
               SELECT prosrc
               FROM pg_catalog.pg_proc
               WHERE oid = v_claim_oid
           )
       ) = 0 OR position(
           'last_failed_endpoint_id'
           IN (
               SELECT prosrc
               FROM pg_catalog.pg_proc
               WHERE oid = v_claim_oid
           )
       ) = 0 OR position(
           'leased_target_fingerprint_sha256'
           IN (
               SELECT prosrc
               FROM pg_catalog.pg_proc
               WHERE oid = v_claim_oid
           )
       ) = 0 OR position(
           'STALE_CONFIG'
           IN (
               SELECT prosrc
               FROM pg_catalog.pg_proc
               WHERE oid = v_commit_oid
           )
       ) = 0 OR position(
           'chain_finality_probe_states'
           IN (
               SELECT prosrc
               FROM pg_catalog.pg_proc
               WHERE oid = v_commit_oid
           )
       ) = 0 OR position(
           'HEAD_NOT_READY'
           IN (
               SELECT prosrc
               FROM pg_catalog.pg_proc
               WHERE oid = v_fail_oid
           )
       ) = 0 THEN
        RAISE EXCEPTION
            'discovery generation, target, failover, or idle contract drifted';
    END IF;
END
$tron_discovery_function_boundary$;

DO $tron_discovery_acl_boundary$
DECLARE
    v_watcher_oid oid;
    v_backup_oid oid;
    v_readonly_oid oid;
    v_owner_oid oid;
    v_role_oid oid;
    v_role_name text;
    v_relation_oid oid;
BEGIN
    SELECT oid INTO v_watcher_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_watcher';
    SELECT oid INTO v_backup_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_backup';
    SELECT oid INTO v_readonly_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_readonly';
    SELECT oid INTO v_owner_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_table_owner';

    IF v_watcher_oid IS NULL
       OR v_backup_oid IS NULL
       OR v_readonly_oid IS NULL
       OR v_owner_oid IS NULL THEN
        RAISE EXCEPTION
            'required discovery ACL role is missing';
    END IF;

    FOREACH v_relation_oid IN ARRAY ARRAY[
        'chain.chain_scan_cursors'::regclass::oid,
        'chain.chain_discovery_batches'::regclass::oid
    ]::oid[]
    LOOP
        IF NOT pg_catalog.has_table_privilege(
            v_backup_oid,
            v_relation_oid,
            'SELECT'
        ) OR pg_catalog.has_table_privilege(
            v_backup_oid,
            v_relation_oid,
            'INSERT'
        ) OR pg_catalog.has_table_privilege(
            v_backup_oid,
            v_relation_oid,
            'UPDATE'
        ) OR pg_catalog.has_table_privilege(
            v_backup_oid,
            v_relation_oid,
            'DELETE'
        ) OR pg_catalog.has_table_privilege(
            v_backup_oid,
            v_relation_oid,
            'TRUNCATE'
        ) OR pg_catalog.has_table_privilege(
            v_readonly_oid,
            v_relation_oid,
            'SELECT'
        ) OR pg_catalog.has_table_privilege(
            v_readonly_oid,
            v_relation_oid,
            'INSERT'
        ) OR pg_catalog.has_table_privilege(
            v_readonly_oid,
            v_relation_oid,
            'UPDATE'
        ) OR pg_catalog.has_table_privilege(
            v_readonly_oid,
            v_relation_oid,
            'DELETE'
        ) OR pg_catalog.has_table_privilege(
            v_readonly_oid,
            v_relation_oid,
            'TRUNCATE'
        ) OR pg_catalog.has_any_column_privilege(
            v_readonly_oid,
            v_relation_oid,
            'SELECT'
        ) OR pg_catalog.has_any_column_privilege(
            v_readonly_oid,
            v_relation_oid,
            'INSERT'
        ) OR pg_catalog.has_any_column_privilege(
            v_readonly_oid,
            v_relation_oid,
            'UPDATE'
        ) THEN
            RAISE EXCEPTION
                'backup/read-only discovery relation posture is unsafe: %',
                v_relation_oid::regclass;
        END IF;

        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_class AS relation_state
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                relation_state.relacl
            ) AS privilege_state
            WHERE relation_state.oid = v_relation_oid
              AND privilege_state.grantee <> v_owner_oid
              AND (
                  privilege_state.grantee <> v_backup_oid
                  OR privilege_state.privilege_type <> 'SELECT'
                  OR privilege_state.is_grantable
              )
        ) OR (
            SELECT count(*)
            FROM pg_catalog.pg_class AS relation_state
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                relation_state.relacl
            ) AS privilege_state
            WHERE relation_state.oid = v_relation_oid
              AND privilege_state.grantee = v_backup_oid
              AND privilege_state.privilege_type = 'SELECT'
              AND NOT privilege_state.is_grantable
        ) <> 1 OR EXISTS (
            SELECT 1
            FROM pg_catalog.pg_attribute AS attribute_state
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                attribute_state.attacl
            ) AS privilege_state
            WHERE attribute_state.attrelid = v_relation_oid
              AND privilege_state.grantee <> v_owner_oid
        ) THEN
            RAISE EXCEPTION
                'discovery relation ACL is not exact: %',
                v_relation_oid::regclass;
        END IF;
    END LOOP;

    FOREACH v_relation_oid IN ARRAY ARRAY[
        'wallet.wallets'::regclass::oid,
        'wallet.store_wallets'::regclass::oid,
        'wallet.wallet_compliance_checks'::regclass::oid
    ]::oid[]
    LOOP
        IF pg_catalog.has_table_privilege(
            v_watcher_oid,
            v_relation_oid,
            'SELECT'
        ) OR pg_catalog.has_any_column_privilege(
            v_watcher_oid,
            v_relation_oid,
            'SELECT'
        ) THEN
            RAISE EXCEPTION
                'watcher retained direct wallet visibility: %',
                v_relation_oid::regclass;
        END IF;
    END LOOP;

    FOR v_relation_oid IN
        SELECT relation_state.oid
        FROM pg_catalog.pg_class AS relation_state
        JOIN pg_catalog.pg_namespace AS namespace_state
          ON namespace_state.oid = relation_state.relnamespace
        WHERE namespace_state.nspname = 'chain'
          AND relation_state.relkind IN ('r', 'p')
    LOOP
        IF pg_catalog.has_table_privilege(
            v_watcher_oid,
            v_relation_oid,
            'INSERT'
        ) OR pg_catalog.has_table_privilege(
            v_watcher_oid,
            v_relation_oid,
            'UPDATE'
        ) OR pg_catalog.has_table_privilege(
            v_watcher_oid,
            v_relation_oid,
            'DELETE'
        ) OR pg_catalog.has_table_privilege(
            v_watcher_oid,
            v_relation_oid,
            'TRUNCATE'
        ) OR pg_catalog.has_any_column_privilege(
            v_watcher_oid,
            v_relation_oid,
            'INSERT'
        ) OR pg_catalog.has_any_column_privilege(
            v_watcher_oid,
            v_relation_oid,
            'UPDATE'
        ) THEN
            RAISE EXCEPTION
                'watcher retained direct chain DML: %',
                v_relation_oid::regclass;
        END IF;
    END LOOP;

    FOREACH v_relation_oid IN ARRAY ARRAY[
        'payments.invoices'::regclass::oid,
        'payments.payment_allocations'::regclass::oid
    ]::oid[]
    LOOP
        IF pg_catalog.has_table_privilege(
            v_watcher_oid,
            v_relation_oid,
            'INSERT'
        ) OR pg_catalog.has_table_privilege(
            v_watcher_oid,
            v_relation_oid,
            'UPDATE'
        ) OR pg_catalog.has_table_privilege(
            v_watcher_oid,
            v_relation_oid,
            'DELETE'
        ) OR pg_catalog.has_table_privilege(
            v_watcher_oid,
            v_relation_oid,
            'TRUNCATE'
        ) OR pg_catalog.has_any_column_privilege(
            v_watcher_oid,
            v_relation_oid,
            'INSERT'
        ) OR pg_catalog.has_any_column_privilege(
            v_watcher_oid,
            v_relation_oid,
            'UPDATE'
        ) THEN
            RAISE EXCEPTION
                'watcher retained direct invoice/allocation DML: %',
                v_relation_oid::regclass;
        END IF;
    END LOOP;

    -- No general application capability may directly read or mutate the
    -- discovery control/evidence ledger.  Backup SELECT above is the sole
    -- non-owner relation ACL.
    FOREACH v_role_name IN ARRAY ARRAY[
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_watcher',
        'w2cpay_worker',
        'w2cpay_rate_ingestor',
        'w2cpay_finality_attestor',
        'w2cpay_state_owner',
        'w2cpay_readonly'
    ]::text[]
    LOOP
        SELECT oid
        INTO v_role_oid
        FROM pg_catalog.pg_roles
        WHERE rolname = v_role_name;

        IF v_role_oid IS NULL THEN
            RAISE EXCEPTION
                'required ACL capability is missing: %',
                v_role_name;
        END IF;

        IF EXISTS (
            SELECT 1
            FROM unnest(ARRAY[
                'chain.chain_scan_cursors'::regclass::oid,
                'chain.chain_discovery_batches'::regclass::oid
            ]::oid[]) AS relation_list(relation_oid)
            WHERE pg_catalog.has_table_privilege(
                v_role_oid,
                relation_list.relation_oid,
                'SELECT'
            )
               OR pg_catalog.has_table_privilege(
                   v_role_oid,
                   relation_list.relation_oid,
                   'INSERT'
               )
               OR pg_catalog.has_table_privilege(
                   v_role_oid,
                   relation_list.relation_oid,
                   'UPDATE'
               )
               OR pg_catalog.has_table_privilege(
                   v_role_oid,
                   relation_list.relation_oid,
                   'DELETE'
               )
               OR pg_catalog.has_table_privilege(
                   v_role_oid,
                   relation_list.relation_oid,
                   'TRUNCATE'
            )
               OR pg_catalog.has_any_column_privilege(
                   v_role_oid,
                   relation_list.relation_oid,
                   'SELECT'
               )
               OR pg_catalog.has_any_column_privilege(
                   v_role_oid,
                   relation_list.relation_oid,
                   'INSERT'
               )
               OR pg_catalog.has_any_column_privilege(
                   v_role_oid,
                   relation_list.relation_oid,
                   'UPDATE'
               )
        ) THEN
            RAISE EXCEPTION
                'runtime capability retained direct discovery relation access: %',
                v_role_name;
        END IF;
    END LOOP;
END
$tron_discovery_acl_boundary$;

DO $tron_discovery_official_asset_and_finality_boundary$
DECLARE
    v_group_constraint text;
    v_policy_constraint text;
    v_list_source text;
    v_claim_source text;
    v_commit_source text;
BEGIN
    SELECT pg_catalog.pg_get_constraintdef(
               constraint_state.oid,
               true
           )
    INTO v_group_constraint
    FROM pg_catalog.pg_constraint AS constraint_state
    WHERE constraint_state.conrelid =
          'chain.chain_provider_groups'::regclass
      AND constraint_state.conname =
          'ck_chain_provider_group_v1'
      AND constraint_state.contype = 'c'
      AND constraint_state.convalidated;

    SELECT pg_catalog.pg_get_constraintdef(
               constraint_state.oid,
               true
           )
    INTO v_policy_constraint
    FROM pg_catalog.pg_constraint AS constraint_state
    WHERE constraint_state.conrelid =
          'chain.chain_finality_policies'::regclass
      AND constraint_state.conname =
          'ck_chain_finality_policy_quorum'
      AND constraint_state.contype = 'c'
      AND constraint_state.convalidated;

    SELECT prosrc INTO v_list_source
    FROM pg_catalog.pg_proc
    WHERE oid = to_regprocedure(
        'chain.list_tron_discovery_targets_v1(uuid)'
    );
    SELECT prosrc INTO v_claim_source
    FROM pg_catalog.pg_proc
    WHERE oid = to_regprocedure(
        'chain.claim_tron_discovery_window_v1(character varying,uuid,integer,integer)'
    );
    SELECT prosrc INTO v_commit_source
    FROM pg_catalog.pg_proc
    WHERE oid = to_regprocedure(
        'chain.commit_tron_discovery_window_v1(uuid,uuid,bigint,uuid,uuid,integer,uuid,integer,uuid,integer,character varying,bigint,bigint,bigint,bigint,jsonb,jsonb)'
    );

    IF v_group_constraint IS NULL
       OR position(
           'TRON/mainnet#7000000/'
           IN v_group_constraint
       ) = 0 OR position(
           '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'
           IN v_group_constraint
       ) = 0 THEN
        RAISE EXCEPTION
            'fixed TRON Mainnet checkpoint identity is absent';
    END IF;

    IF v_policy_constraint IS NULL
       OR position(
           'required_independent_groups >= 2'
           IN v_policy_constraint
       ) = 0 OR position(
           'required_independent_groups <= 5'
           IN v_policy_constraint
       ) = 0 THEN
        RAISE EXCEPTION
            'independent finality quorum boundary is absent';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM unnest(ARRAY[
            v_list_source,
            v_claim_source,
            v_commit_source
        ]) AS function_source(source_text)
        WHERE source_text IS NULL
           OR position(
               'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
               IN source_text
           ) = 0
           OR position(
               '41a614f803b6fd780986a42c78ec9c7f77e6ded13c'
               IN source_text
           ) = 0
           OR position('SOLIDIFIED' IN source_text) = 0
    ) OR position(
           'ddf252ad1be2c89b69c2b068fc378daa'
           IN v_commit_source
       ) = 0 THEN
        RAISE EXCEPTION
            'discovery runtime is not bound to official USDT/finality facts';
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
            'v25 finality decision linkage boundary is missing';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM chain.blockchain_transactions AS transaction_state
        WHERE transaction_state.discovery_contract_version IS NOT NULL
          AND (
              transaction_state.transaction_status <> 'SUCCESS'
              OR transaction_state.finality_status <> 'PENDING'
              OR transaction_state.match_status <> 'UNMATCHED'
              OR transaction_state.finality_decision_id IS NOT NULL
              OR pg_catalog.jsonb_typeof(
                     transaction_state.raw_payload
                 ) <> 'object'
              OR transaction_state.raw_payload ->> 'contract'
                 <> 'w2cpay-tron-discovery-event-v1'
              OR transaction_state.raw_payload - ARRAY[
                     'contract',
                     'provider_group_id',
                     'provider_group_config_version',
                     'provider_id',
                     'provider_config_version',
                     'endpoint_id',
                     'endpoint_config_version',
                     'event_fingerprint_sha256',
                     'raw_response_digest_sha256'
                 ]::text[] <> '{}'::jsonb
          )
    ) THEN
        RAISE EXCEPTION
            'persisted discovery fact escaped the shadow/finality boundary';
    END IF;
END
$tron_discovery_official_asset_and_finality_boundary$;

COMMIT;

\echo '028_tron_shadow_discovery_capability_boundary.sql: PASS'
