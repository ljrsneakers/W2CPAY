\set ON_ERROR_STOP on

-- Restore/promotion verification for the v27 TRON dual-source discovery
-- boundary.
--
-- This audit is deliberately safe on a non-empty restore. It enters a
-- read-only transaction before inspecting catalogs, effective privileges and
-- persisted evidence. It never claims a cursor, invokes a mutation routine,
-- creates a fixture or repairs evidence. The destructive SQL029 regression is
-- a separate disposable-database test and must never replace this file.
BEGIN;
SET TRANSACTION READ ONLY;

DO $tron_dual_discovery_cluster_and_version_boundary$
BEGIN
    IF pg_catalog.current_setting(
        'max_prepared_transactions'
    )::integer <> 0 THEN
        RAISE EXCEPTION
            'TRON dual discovery restore gate requires max_prepared_transactions=0';
    END IF;

    IF (
        SELECT count(*) <> 1
            OR min(version) <> 27
            OR bool_or(dirty)
        FROM public.schema_migrations
    ) THEN
        RAISE EXCEPTION
            'restored schema is not exactly v27 with dirty=false';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles AS role_state
        WHERE role_state.rolname ~
              '^w2cpay_discovery_[a-z0-9_]{1,48}_login$'
    ) THEN
        RAISE EXCEPTION
            'v27 restore unexpectedly contains a future discovery collector LOGIN';
    END IF;
END
$tron_dual_discovery_cluster_and_version_boundary$;

DO $tron_dual_discovery_relation_shape_boundary$
DECLARE
    v_owner_oid oid;
    v_relation_name text;
    v_expected record;
    v_constraint_source text;
    v_expected_trigger_names text[] := ARRAY[
        'enforce_chain_discovery_cohort_update',
        'enforce_dual_block_observation_snapshot',
        'enforce_dual_event_observation_snapshot',
        'enforce_dual_event_decision',
        'reject_dual_discovery_batch_mutation',
        'reject_dual_discovery_batch_truncate',
        'reject_dual_discovery_block_mutation',
        'reject_dual_discovery_block_truncate',
        'reject_dual_discovery_event_mutation',
        'reject_dual_discovery_event_truncate',
        'reject_dual_discovery_decision_mutation',
        'reject_dual_discovery_decision_truncate',
        'reject_dual_discovery_conflict_mutation',
        'reject_dual_discovery_conflict_truncate'
    ]::text[];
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
        'chain_discovery_cohorts',
        'chain_scan_cursors',
        'chain_discovery_batches',
        'chain_dual_discovery_batches',
        'chain_dual_discovery_block_observations',
        'chain_dual_discovery_event_observations',
        'chain_dual_discovery_event_decisions',
        'chain_dual_discovery_conflict_witnesses'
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
                'required v27 discovery relation is missing or unsafe: %',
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
                'v27 discovery relation has an unvalidated constraint: %',
                v_relation_name;
        END IF;
    END LOOP;

    FOR v_expected IN
        SELECT *
        FROM (
            VALUES
                ('chain_discovery_cohorts', 'chain_asset_id', 'uuid', true),
                ('chain_discovery_cohorts', 'scanner_name', 'varchar', true),
                ('chain_discovery_cohorts', 'source_a_provider_group_id', 'uuid', true),
                ('chain_discovery_cohorts', 'source_a_provider_group_config_version', 'int4', true),
                ('chain_discovery_cohorts', 'source_b_provider_group_id', 'uuid', true),
                ('chain_discovery_cohorts', 'source_b_provider_group_config_version', 'int4', true),
                ('chain_discovery_cohorts', 'independence_evidence_sha256', 'bytea', true),
                ('chain_discovery_cohorts', 'independence_checked_at', 'timestamptz', true),
                ('chain_discovery_cohorts', 'independence_valid_until', 'timestamptz', true),
                ('chain_discovery_cohorts', 'config_version', 'int4', true),
                ('chain_scan_cursors', 'discovery_cohort_id', 'uuid', false),
                ('chain_scan_cursors', 'discovery_cohort_config_version', 'int4', false),
                ('chain_scan_cursors', 'leased_discovery_cohort_id', 'uuid', false),
                ('chain_scan_cursors', 'leased_discovery_cohort_config_version', 'int4', false),
                ('chain_scan_cursors', 'leased_independence_evidence_sha256', 'bytea', false),
                ('chain_scan_cursors', 'leased_independence_valid_until', 'timestamptz', false),
                ('chain_scan_cursors', 'leased_secondary_provider_group_id', 'uuid', false),
                ('chain_scan_cursors', 'leased_secondary_provider_id', 'uuid', false),
                ('chain_scan_cursors', 'leased_secondary_endpoint_id', 'uuid', false),
                ('chain_dual_discovery_batches', 'discovery_cohort_id', 'uuid', true),
                ('chain_dual_discovery_batches', 'source_a_observation_fingerprint_sha256', 'bytea', true),
                ('chain_dual_discovery_batches', 'source_b_observation_fingerprint_sha256', 'bytea', true),
                ('chain_dual_discovery_batches', 'comparison_status', 'varchar', true),
                ('chain_dual_discovery_batches', 'outcome_status', 'varchar', true),
                ('chain_dual_discovery_batches', 'replay_scope_fingerprint_sha256', 'bytea', true),
                ('chain_dual_discovery_batches', 'comparison_fingerprint_sha256', 'bytea', true),
                ('chain_dual_discovery_batches', 'diverged_block_count', 'int4', true),
                ('chain_dual_discovery_block_observations', 'source_slot', 'bpchar', true),
                ('chain_dual_discovery_block_observations', 'event_set_fingerprint_sha256', 'bytea', true),
                ('chain_dual_discovery_block_observations', 'raw_response_digest_sha256', 'bytea', true),
                ('chain_dual_discovery_event_observations', 'source_slot', 'bpchar', true),
                ('chain_dual_discovery_event_observations', 'blockchain_transaction_id', 'uuid', false),
                ('chain_dual_discovery_event_observations', 'fact_fingerprint_sha256', 'bytea', true),
                ('chain_dual_discovery_event_decisions', 'blockchain_transaction_id', 'uuid', true),
                ('chain_dual_discovery_event_decisions', 'observation_status', 'varchar', true),
                ('chain_dual_discovery_conflict_witnesses', 'conflict_type', 'varchar', true),
                ('chain_dual_discovery_conflict_witnesses', 'witness_fingerprint_sha256', 'bytea', true)
        ) AS expected(
            relation_name,
            column_name,
            type_name,
            required
        )
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_attribute AS attribute_state
            WHERE attribute_state.attrelid =
                  to_regclass('chain.' || v_expected.relation_name)
              AND attribute_state.attname =
                  v_expected.column_name
              AND attribute_state.atttypid =
                  v_expected.type_name::regtype
              AND attribute_state.attnotnull =
                  v_expected.required
              AND attribute_state.attnum > 0
              AND NOT attribute_state.attisdropped
        ) THEN
            RAISE EXCEPTION
                'required v27 discovery column is missing or unsafe: %.%',
                v_expected.relation_name,
                v_expected.column_name;
        END IF;
    END LOOP;

    FOR v_expected IN
        SELECT *
        FROM (
            VALUES
                (
                    'uq_dual_discovery_committed_scope',
                    'replay_scope_fingerprint_sha256'
                ),
                (
                    'uq_dual_discovery_committed_comparison',
                    'comparison_fingerprint_sha256'
                )
        ) AS expected(index_name, column_name)
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_index AS index_state
            JOIN pg_catalog.pg_class AS index_relation
              ON index_relation.oid = index_state.indexrelid
            JOIN pg_catalog.pg_namespace AS namespace_state
              ON namespace_state.oid =
                 index_relation.relnamespace
            WHERE namespace_state.nspname = 'chain'
              AND index_relation.relname =
                  v_expected.index_name
              AND index_relation.relowner = v_owner_oid
              AND index_state.indrelid =
                  'chain.chain_dual_discovery_batches'::regclass
              AND index_state.indisunique
              AND index_state.indisvalid
              AND index_state.indisready
              AND index_state.indimmediate
              AND index_state.indnkeyatts = 1
              AND index_state.indnatts = 1
              AND index_state.indkey[0] = (
                  SELECT attribute_state.attnum
                  FROM pg_catalog.pg_attribute AS attribute_state
                  WHERE attribute_state.attrelid =
                        index_state.indrelid
                    AND attribute_state.attname =
                        v_expected.column_name
                    AND attribute_state.attnum > 0
                    AND NOT attribute_state.attisdropped
              )
              AND position(
                      'outcome_status'
                      IN pg_catalog.pg_get_expr(
                          index_state.indpred,
                          index_state.indrelid
                      )
                  ) > 0
              AND position(
                      'COMMITTED'
                      IN pg_catalog.pg_get_expr(
                          index_state.indpred,
                          index_state.indrelid
                      )
                  ) > 0
        ) THEN
            RAISE EXCEPTION
                'normal comparison replay index is missing or unsafe: %',
                v_expected.index_name;
        END IF;
    END LOOP;

    FOR v_expected IN
        SELECT *
        FROM (
            VALUES
                (
                    'ix_dual_discovery_committed_source_a_solidified',
                    'source_a_solidified_block',
                    'source_a_solidified_block_hash'
                ),
                (
                    'ix_dual_discovery_committed_source_b_solidified',
                    'source_b_solidified_block',
                    'source_b_solidified_block_hash'
                )
        ) AS expected(
            index_name,
            height_column_name,
            hash_column_name
        )
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_index AS index_state
            JOIN pg_catalog.pg_class AS index_relation
              ON index_relation.oid = index_state.indexrelid
            JOIN pg_catalog.pg_namespace AS namespace_state
              ON namespace_state.oid =
                 index_relation.relnamespace
            WHERE namespace_state.nspname = 'chain'
              AND index_relation.relname =
                  v_expected.index_name
              AND index_relation.relowner = v_owner_oid
              AND index_state.indrelid =
                  'chain.chain_dual_discovery_batches'::regclass
              AND NOT index_state.indisunique
              AND index_state.indisvalid
              AND index_state.indisready
              AND index_state.indimmediate
              AND index_state.indnkeyatts = 2
              AND index_state.indnatts = 2
              AND index_state.indkey[0] = (
                  SELECT attribute_state.attnum
                  FROM pg_catalog.pg_attribute AS attribute_state
                  WHERE attribute_state.attrelid =
                        index_state.indrelid
                    AND attribute_state.attname =
                        v_expected.height_column_name
                    AND attribute_state.attnum > 0
                    AND NOT attribute_state.attisdropped
              )
              AND index_state.indkey[1] = (
                  SELECT attribute_state.attnum
                  FROM pg_catalog.pg_attribute AS attribute_state
                  WHERE attribute_state.attrelid =
                        index_state.indrelid
                    AND attribute_state.attname =
                        v_expected.hash_column_name
                    AND attribute_state.attnum > 0
                    AND NOT attribute_state.attisdropped
              )
              AND position(
                      'outcome_status'
                      IN pg_catalog.pg_get_expr(
                          index_state.indpred,
                          index_state.indrelid
                      )
                  ) > 0
              AND position(
                      'COMMITTED'
                      IN pg_catalog.pg_get_expr(
                          index_state.indpred,
                          index_state.indrelid
                      )
                  ) > 0
        ) THEN
            RAISE EXCEPTION
                'committed solidified identity index is missing or unsafe: %',
                v_expected.index_name;
        END IF;
    END LOOP;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_index AS index_state
        JOIN pg_catalog.pg_class AS index_relation
          ON index_relation.oid = index_state.indexrelid
        JOIN pg_catalog.pg_namespace AS namespace_state
          ON namespace_state.oid = index_relation.relnamespace
        WHERE namespace_state.nspname = 'chain'
          AND index_relation.relname =
              'ix_dual_block_observation_height_hash'
          AND index_relation.relowner = v_owner_oid
          AND index_state.indrelid =
              'chain.chain_dual_discovery_block_observations'::regclass
          AND NOT index_state.indisunique
          AND index_state.indisvalid
          AND index_state.indisready
          AND index_state.indimmediate
          AND index_state.indpred IS NULL
          AND index_state.indnkeyatts = 3
          AND index_state.indnatts = 3
          AND index_state.indkey[0] = (
              SELECT attribute_state.attnum
              FROM pg_catalog.pg_attribute AS attribute_state
              WHERE attribute_state.attrelid = index_state.indrelid
                AND attribute_state.attname = 'block_number'
                AND attribute_state.attnum > 0
                AND NOT attribute_state.attisdropped
          )
          AND index_state.indkey[1] = (
              SELECT attribute_state.attnum
              FROM pg_catalog.pg_attribute AS attribute_state
              WHERE attribute_state.attrelid = index_state.indrelid
                AND attribute_state.attname = 'block_hash'
                AND attribute_state.attnum > 0
                AND NOT attribute_state.attisdropped
          )
          AND index_state.indkey[2] = (
              SELECT attribute_state.attnum
              FROM pg_catalog.pg_attribute AS attribute_state
              WHERE attribute_state.attrelid = index_state.indrelid
                AND attribute_state.attname = 'batch_id'
                AND attribute_state.attnum > 0
                AND NOT attribute_state.attisdropped
          )
    ) THEN
        RAISE EXCEPTION
            'chain-wide block identity lookup index is missing or unsafe';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'chain.chain_dual_discovery_event_observations'::regclass
          AND constraint_state.conname =
              'fk_dual_event_observation_block'
          AND constraint_state.contype = 'f'
          AND constraint_state.convalidated
          AND constraint_state.confrelid =
              'chain.chain_dual_discovery_block_observations'::regclass
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'chain.chain_dual_discovery_event_decisions'::regclass
          AND constraint_state.contype = 'f'
          AND constraint_state.confrelid =
              'chain.blockchain_transactions'::regclass
          AND constraint_state.convalidated
    ) THEN
        RAISE EXCEPTION
            'event observation/decision fact binding is missing';
    END IF;

    SELECT string_agg(
               pg_catalog.pg_get_constraintdef(
                   constraint_state.oid,
                   true
               ),
               E'\n'
           )
    INTO v_constraint_source
    FROM pg_catalog.pg_constraint AS constraint_state
    WHERE constraint_state.conrelid = ANY (ARRAY[
        'chain.chain_discovery_cohorts'::regclass::oid,
        'chain.chain_scan_cursors'::regclass::oid,
        'chain.chain_dual_discovery_batches'::regclass::oid,
        'chain.chain_dual_discovery_block_observations'::regclass::oid,
        'chain.chain_dual_discovery_event_observations'::regclass::oid,
        'chain.chain_dual_discovery_event_decisions'::regclass::oid,
        'chain.chain_dual_discovery_conflict_witnesses'::regclass::oid
    ]::oid[])
      AND constraint_state.convalidated;

    IF v_constraint_source IS NULL
       OR position(
           'TRON_USDT_DUAL_RECEIPTS_V2'
           IN v_constraint_source
       ) = 0
       OR position(
           'TRON/mainnet#7000000/'
           IN v_constraint_source
       ) = 0
       OR position(
           'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
           IN v_constraint_source
       ) = 0
       OR position(
           '41a614f803b6fd780986a42c78ec9c7f77e6ded13c'
           IN v_constraint_source
       ) = 0
       OR position('source_a_provider_group_id < source_b_provider_group_id'
           IN v_constraint_source) = 0
       OR position('RECORDED_CONFLICT' IN v_constraint_source) = 0
       OR position('DISPUTED' IN v_constraint_source) = 0
       OR position('SOURCE_A_ONLY' IN v_constraint_source) = 0
       OR position('SOURCE_B_ONLY' IN v_constraint_source) = 0
       OR position('replay_scope_fingerprint_sha256'
           IN v_constraint_source) = 0
       OR position('last_committed_through_block'
           IN v_constraint_source) = 0
       OR position('last_committed_block_hash'
           IN v_constraint_source) = 0
       OR position('last_batch_fingerprint_sha256 IS NOT NULL'
           IN v_constraint_source) = 0
       OR position('last_committed_from_block IS NOT NULL'
           IN v_constraint_source) = 0
       OR position('last_committed_through_block IS NOT NULL'
           IN v_constraint_source) = 0
       OR position('last_committed_block_hash IS NOT NULL'
           IN v_constraint_source) = 0
       OR position('last_provider_latest_block IS NOT NULL'
           IN v_constraint_source) = 0
       OR position('last_provider_solidified_block IS NOT NULL'
           IN v_constraint_source) = 0
       OR position('last_event_count IS NOT NULL'
           IN v_constraint_source) = 0
       OR position('last_success_at IS NOT NULL'
           IN v_constraint_source) = 0
       OR position('last_committed_through_block < next_block_number'
           IN v_constraint_source) = 0
       OR position(
              'last_provider_solidified_block >= last_committed_through_block'
              IN v_constraint_source
          ) = 0
       OR position('committed_next_block_number IS NOT NULL'
           IN v_constraint_source) = 0
       OR position('event_set_fingerprint_sha256' IN v_constraint_source) = 0
       OR position('int8send(block_number)' IN v_constraint_source) = 0
    THEN
        RAISE EXCEPTION
            'v27 cohort, identity, outcome or block witness constraints drifted';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_trigger AS trigger_state
        WHERE trigger_state.tgrelid = ANY (ARRAY[
            'chain.chain_discovery_cohorts'::regclass::oid,
            'chain.chain_dual_discovery_batches'::regclass::oid,
            'chain.chain_dual_discovery_block_observations'::regclass::oid,
            'chain.chain_dual_discovery_event_observations'::regclass::oid,
            'chain.chain_dual_discovery_event_decisions'::regclass::oid,
            'chain.chain_dual_discovery_conflict_witnesses'::regclass::oid
        ]::oid[])
          AND NOT trigger_state.tgisinternal
    ) <> cardinality(v_expected_trigger_names)
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_trigger AS trigger_state
           WHERE trigger_state.tgrelid = ANY (ARRAY[
               'chain.chain_discovery_cohorts'::regclass::oid,
               'chain.chain_dual_discovery_batches'::regclass::oid,
               'chain.chain_dual_discovery_block_observations'::regclass::oid,
               'chain.chain_dual_discovery_event_observations'::regclass::oid,
               'chain.chain_dual_discovery_event_decisions'::regclass::oid,
               'chain.chain_dual_discovery_conflict_witnesses'::regclass::oid
           ]::oid[])
             AND NOT trigger_state.tgisinternal
             AND (
                 trigger_state.tgname <>
                     ALL (v_expected_trigger_names)
                 OR trigger_state.tgenabled <> 'O'
             )
       )
       OR EXISTS (
           SELECT 1
           FROM unnest(v_expected_trigger_names)
                AS expected(trigger_name)
           WHERE NOT EXISTS (
               SELECT 1
               FROM pg_catalog.pg_trigger AS trigger_state
               WHERE trigger_state.tgname =
                     expected.trigger_name
                 AND NOT trigger_state.tgisinternal
                 AND trigger_state.tgenabled = 'O'
           )
       )
    THEN
        RAISE EXCEPTION
            'v27 append-only or snapshot trigger set is not exact';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger AS trigger_state
        WHERE trigger_state.tgrelid =
              'chain.chain_discovery_cohorts'::regclass
          AND trigger_state.tgname =
              'enforce_chain_discovery_cohort_update'
          AND trigger_state.tgfoid =
              'chain.enforce_chain_discovery_cohort_update_v2()'::regprocedure
          AND trigger_state.tgenabled = 'O'
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger AS trigger_state
        WHERE trigger_state.tgrelid =
              'chain.chain_dual_discovery_event_observations'::regclass
          AND trigger_state.tgname =
              'enforce_dual_event_observation_snapshot'
          AND trigger_state.tgfoid =
              'chain.enforce_dual_discovery_observation_snapshot_v2()'::regprocedure
          AND trigger_state.tgenabled = 'O'
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger AS trigger_state
        WHERE trigger_state.tgrelid =
              'chain.chain_dual_discovery_event_decisions'::regclass
          AND trigger_state.tgname =
              'enforce_dual_event_decision'
          AND trigger_state.tgfoid =
              'chain.enforce_dual_discovery_decision_v2()'::regprocedure
          AND trigger_state.tgenabled = 'O'
    ) THEN
        RAISE EXCEPTION
            'v27 cohort/observation/decision trigger binding drifted';
    END IF;

    FOR v_expected IN
        SELECT *
        FROM (
            VALUES
                (
                    'reject_dual_discovery_batch_mutation',
                    'chain.reject_chain_finality_evidence_mutation_v1()'
                ),
                (
                    'reject_dual_discovery_batch_truncate',
                    'chain.reject_chain_finality_evidence_mutation_v1()'
                ),
                (
                    'reject_dual_discovery_block_mutation',
                    'chain.reject_chain_finality_evidence_mutation_v1()'
                ),
                (
                    'reject_dual_discovery_block_truncate',
                    'chain.reject_chain_finality_evidence_mutation_v1()'
                ),
                (
                    'reject_dual_discovery_event_mutation',
                    'chain.reject_chain_finality_evidence_mutation_v1()'
                ),
                (
                    'reject_dual_discovery_event_truncate',
                    'chain.reject_chain_finality_evidence_mutation_v1()'
                ),
                (
                    'reject_dual_discovery_decision_mutation',
                    'chain.reject_chain_finality_evidence_mutation_v1()'
                ),
                (
                    'reject_dual_discovery_decision_truncate',
                    'chain.reject_chain_finality_evidence_mutation_v1()'
                ),
                (
                    'reject_dual_discovery_conflict_mutation',
                    'chain.reject_chain_finality_evidence_mutation_v1()'
                ),
                (
                    'reject_dual_discovery_conflict_truncate',
                    'chain.reject_chain_finality_evidence_mutation_v1()'
                ),
                (
                    'enforce_dual_block_observation_snapshot',
                    'chain.enforce_dual_discovery_observation_snapshot_v2()'
                ),
                (
                    'enforce_dual_event_observation_snapshot',
                    'chain.enforce_dual_discovery_observation_snapshot_v2()'
                ),
                (
                    'enforce_dual_event_decision',
                    'chain.enforce_dual_discovery_decision_v2()'
                ),
                (
                    'enforce_chain_discovery_cohort_update',
                    'chain.enforce_chain_discovery_cohort_update_v2()'
                )
        ) AS expected(trigger_name, function_name)
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_trigger AS trigger_state
            WHERE trigger_state.tgname =
                  v_expected.trigger_name
              AND trigger_state.tgfoid =
                  v_expected.function_name::regprocedure
              AND trigger_state.tgenabled = 'O'
              AND NOT trigger_state.tgisinternal
        ) THEN
            RAISE EXCEPTION
                'v27 discovery trigger function binding drifted: %',
                v_expected.trigger_name;
        END IF;
    END LOOP;
END
$tron_dual_discovery_relation_shape_boundary$;

DO $tron_dual_discovery_function_boundary$
DECLARE
    v_owner_oid oid;
    v_watcher_oid oid;
    v_finality_oid oid;
    v_role_oid oid;
    v_role_name text;
    v_function record;
    v_list_oid oid;
    v_claim_oid oid;
    v_commit_oid oid;
    v_fail_oid oid;
    v_runtime_functions oid[];
    v_private_functions oid[];
    v_list_source text;
    v_commit_source text;
    v_claim_source text;
    v_fail_source text;
    v_normal_replay_guard_position integer;
    v_normal_replay_position integer;
    v_provider_history_position integer;
    v_transaction_fence_position integer;
    v_conflict_latch_guard_position integer;
    v_conflict_latch_position integer;
    v_conflict_persist_position integer;
    v_first_batch_insert_position integer;
    v_normal_replay_tail text;
    v_conflict_latch_tail text;
BEGIN
    SELECT oid INTO v_owner_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_table_owner';

    SELECT oid INTO v_watcher_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_watcher'
      AND NOT rolcanlogin
      AND NOT rolsuper
      AND NOT rolcreatedb
      AND NOT rolcreaterole
      AND NOT rolreplication
      AND NOT rolbypassrls;

    SELECT oid INTO v_finality_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_finality_attestor'
      AND NOT rolcanlogin
      AND NOT rolsuper
      AND NOT rolcreatedb
      AND NOT rolcreaterole
      AND NOT rolreplication
      AND NOT rolbypassrls;

    v_list_oid := to_regprocedure(
        'chain.list_tron_discovery_targets_v2(uuid,uuid,bigint)'
    )::oid;
    v_claim_oid := to_regprocedure(
        'chain.claim_tron_discovery_window_v2(character varying,uuid,integer,integer)'
    )::oid;
    v_commit_oid := to_regprocedure(
        'chain.commit_tron_discovery_window_v2(uuid,uuid,bigint,uuid,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,character varying,bigint,bigint,bigint,character varying,bigint,character varying,jsonb,jsonb,bigint,character varying,bigint,character varying,jsonb,jsonb)'
    )::oid;
    v_fail_oid := to_regprocedure(
        'chain.fail_tron_discovery_window_v2(uuid,uuid,bigint,character varying,character varying,integer)'
    )::oid;
    v_runtime_functions := ARRAY[
        v_list_oid,
        v_claim_oid,
        v_commit_oid,
        v_fail_oid
    ];

    v_private_functions := ARRAY[
        to_regprocedure(
            'chain.enforce_chain_discovery_cohort_update_v2()'
        )::oid,
        to_regprocedure(
            'chain.enforce_dual_discovery_observation_snapshot_v2()'
        )::oid,
        to_regprocedure(
            'chain.enforce_dual_discovery_decision_v2()'
        )::oid,
        to_regprocedure(
            'chain.validate_tron_discovery_manifest_v2(jsonb,bigint,bigint,timestamp with time zone)'
        )::oid,
        to_regprocedure(
            'chain.validate_tron_discovery_events_v2(jsonb,jsonb,bigint,bigint)'
        )::oid,
        to_regprocedure(
            'chain.compute_tron_event_set_fingerprint_v2(jsonb,bigint)'
        )::oid,
        to_regprocedure(
            'chain.insert_tron_dual_source_observations_v2(uuid,character,uuid,integer,character varying,character varying,uuid,integer,uuid,integer,character varying,bigint,character varying,bigint,character varying,jsonb,jsonb,jsonb,jsonb,character varying,character varying)'
        )::oid
    ];

    IF v_owner_oid IS NULL
       OR v_watcher_oid IS NULL
       OR v_finality_oid IS NULL
       OR array_position(v_runtime_functions, NULL::oid) IS NOT NULL
       OR array_position(v_private_functions, NULL::oid) IS NOT NULL
    THEN
        RAISE EXCEPTION
            'v27 discovery capability identity or routine is missing';
    END IF;

    IF to_regprocedure(
           'chain.list_tron_discovery_targets_v2(uuid)'
       ) IS NOT NULL THEN
        RAISE EXCEPTION
            'unleased v27 target-list capability still exists';
    END IF;

    IF (
        SELECT count(*)
        FROM (
            SELECT
                row_number() OVER (
                    ORDER BY argument_type.ordinal
                ) AS result_position,
                argument_name.name_value AS result_name,
                argument_type.type_oid
            FROM pg_catalog.pg_proc AS procedure_state
            CROSS JOIN LATERAL unnest(
                procedure_state.proallargtypes
            ) WITH ORDINALITY AS argument_type(type_oid, ordinal)
            JOIN LATERAL unnest(
                procedure_state.proargmodes
            ) WITH ORDINALITY AS argument_mode(mode_value, ordinal)
              ON argument_mode.ordinal = argument_type.ordinal
            JOIN LATERAL unnest(
                procedure_state.proargnames
            ) WITH ORDINALITY AS argument_name(name_value, ordinal)
              ON argument_name.ordinal = argument_type.ordinal
            WHERE procedure_state.oid = v_claim_oid
              AND argument_mode.mode_value IN (
                  'o'::"char",
                  't'::"char"
              )
        ) AS actual
        JOIN (
            VALUES
                (
                    8::bigint,
                    'result_has_committed_history'::text,
                    'boolean'::regtype::oid
                ),
                (
                    9::bigint,
                    'result_last_committed_through_block'::text,
                    'bigint'::regtype::oid
                ),
                (
                    10::bigint,
                    'result_last_committed_block_hash'::text,
                    'character varying'::regtype::oid
                )
        ) AS expected(
            result_position,
            result_name,
            type_oid
        )
          ON expected.result_position = actual.result_position
         AND expected.result_name = actual.result_name
         AND expected.type_oid = actual.type_oid
    ) <> 3 THEN
        RAISE EXCEPTION
            'v27 claim does not expose the exact committed-history baseline';
    END IF;

    FOR v_function IN
        SELECT *
        FROM (
            VALUES
                (
                    v_list_oid,
                    'v'::"char",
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
                'v27 discovery runtime function posture is unsafe: %',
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
                'v27 discovery runtime function lacks a session-user guard: %',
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
                'v27 discovery runtime function ACL is not exact: %',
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
        SELECT oid INTO v_role_oid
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
                'non-watcher capability can execute v27 discovery function: %',
                v_role_name;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM unnest(v_private_functions)
             AS expected(function_oid)
        JOIN pg_catalog.pg_proc AS procedure_state
          ON procedure_state.oid = expected.function_oid
        WHERE procedure_state.proowner <> v_owner_oid
           OR procedure_state.prosecdef
    ) OR EXISTS (
        SELECT 1
        FROM unnest(v_private_functions)
             AS expected(function_oid)
        JOIN pg_catalog.pg_proc AS procedure_state
          ON procedure_state.oid = expected.function_oid
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            procedure_state.proacl
        ) AS privilege_state
        WHERE privilege_state.grantee <> v_owner_oid
    ) THEN
        RAISE EXCEPTION
            'private v27 discovery helper posture or ACL is unsafe';
    END IF;

    IF pg_catalog.has_function_privilege(
        v_watcher_oid,
        'chain.list_tron_discovery_targets_v1(uuid)'::regprocedure,
        'EXECUTE'
    ) OR pg_catalog.has_function_privilege(
        v_watcher_oid,
        'chain.claim_tron_discovery_window_v1(character varying,uuid,integer,integer)'::regprocedure,
        'EXECUTE'
    ) OR pg_catalog.has_function_privilege(
        v_watcher_oid,
        'chain.commit_tron_discovery_window_v1(uuid,uuid,bigint,uuid,uuid,integer,uuid,integer,uuid,integer,character varying,bigint,bigint,bigint,bigint,jsonb,jsonb)'::regprocedure,
        'EXECUTE'
    ) OR pg_catalog.has_function_privilege(
        v_watcher_oid,
        'chain.fail_tron_discovery_window_v1(uuid,uuid,bigint,character varying,integer)'::regprocedure,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'watcher retained a v1 discovery capability';
    END IF;

    IF pg_catalog.has_function_privilege(
        v_watcher_oid,
        'chain.claim_chain_finality_probes_v1(uuid,integer,integer)'::regprocedure,
        'EXECUTE'
    ) OR pg_catalog.has_function_privilege(
        v_watcher_oid,
        'chain.ingest_chain_finality_attestation_v1(uuid,integer,uuid,bigint,character varying,character varying,character varying,bigint,character varying,bigint,character varying,bigint,character varying,timestamp with time zone,character varying,integer,boolean,bytea,character varying,bytea,bytea,bytea,numeric,bytea,bytea,timestamp with time zone)'::regprocedure,
        'EXECUTE'
    ) OR pg_catalog.has_function_privilege(
        v_watcher_oid,
        'chain.complete_chain_finality_probe_v1(uuid,integer,uuid,bigint,character varying,character varying,integer)'::regprocedure,
        'EXECUTE'
    ) OR EXISTS (
        SELECT 1
        FROM unnest(v_runtime_functions)
             AS expected(function_oid)
        WHERE pg_catalog.has_function_privilege(
            v_finality_oid,
            expected.function_oid,
            'EXECUTE'
        )
    ) THEN
        RAISE EXCEPTION
            'discovery and finality collector capabilities are not separated';
    END IF;

    SELECT prosrc INTO v_list_source
    FROM pg_catalog.pg_proc
    WHERE oid = v_list_oid;
    SELECT prosrc INTO v_claim_source
    FROM pg_catalog.pg_proc
    WHERE oid = v_claim_oid;
    SELECT prosrc INTO v_commit_source
    FROM pg_catalog.pg_proc
    WHERE oid = v_commit_oid;
    SELECT prosrc INTO v_fail_source
    FROM pg_catalog.pg_proc
    WHERE oid = v_fail_oid;

    v_normal_replay_position := position(
        'A normal rewind replay is permitted only after every provider-height'
        IN v_commit_source
    );
    v_normal_replay_guard_position := position(
        'IF v_conflict_type IS NULL
       AND v_existing_committed_batch.batch_id IS NOT NULL
       AND v_existing_committed_batch.comparison_fingerprint_sha256 =
           v_comparison_fingerprint
    THEN
        -- A normal rewind replay is permitted'
        IN v_commit_source
    );
    v_provider_history_position := position(
        'Serialize every (provider group, height) historical comparison'
        IN v_commit_source
    );
    v_transaction_fence_position := position(
        'v_conflict_type := ''TX_FACT_MISMATCH'';'
        IN v_commit_source
    );
    v_conflict_latch_guard_position := position(
        'IF v_conflict_type IS NULL THEN
        SELECT conflict_batch.*
        INTO v_existing_batch'
        IN v_commit_source
    );
    v_conflict_latch_position := position(
        'A conflict is an unresolved safety latch for the exact audited'
        IN v_commit_source
    );
    v_conflict_persist_position := position(
        'IF v_conflict_type IS NOT NULL THEN'
        IN v_commit_source
    );
    v_first_batch_insert_position := position(
        'INSERT INTO chain.chain_dual_discovery_batches ('
        IN v_commit_source
    );
    v_normal_replay_tail := substring(
        v_commit_source
        FROM v_normal_replay_guard_position
    );
    v_conflict_latch_tail := substring(
        v_commit_source
        FROM v_conflict_latch_guard_position
        FOR
            v_normal_replay_guard_position -
            v_conflict_latch_guard_position
    );

    IF v_list_source IS NULL
       OR position('FOR UPDATE' IN v_list_source) = 0
       OR position('LOCK TABLE' IN v_list_source) = 0
       OR position('p_cursor_id' IN v_list_source) = 0
       OR position('p_lease_owner' IN v_list_source) = 0
       OR position('p_lease_generation' IN v_list_source) = 0
       OR position('lease_expires_at' IN v_list_source) = 0
       OR position('leased_discovery_cohort_id' IN v_list_source) = 0
       OR position('leased_independence_evidence_sha256'
           IN v_list_source) = 0
       OR position('leased_secondary_provider_group_id'
           IN v_list_source) = 0
       OR position('leased_secondary_endpoint_config_version'
           IN v_list_source) = 0
       OR position('leased_target_count' IN v_list_source) = 0
       OR position('leased_target_fingerprint_sha256'
           IN v_list_source) = 0
       OR position('compute_tron_discovery_target_snapshot_v1'
           IN v_list_source) = 0
       OR position('chain_discovery_cohorts' IN v_list_source) = 0
       OR position('chain_provider_groups' IN v_list_source) = 0
       OR position('chain_provider_endpoints' IN v_list_source) = 0
       OR position('chain_finality_policies' IN v_list_source) = 0
       OR position('chain_assets' IN v_list_source) = 0
       OR position('v_now := clock_timestamp();'
           IN v_list_source) <= position('FOR UPDATE' IN v_list_source)
       OR position(
              'IF clock_timestamp() >= v_cursor.lease_expires_at'
              IN v_list_source
          ) <= position(
              'compute_tron_discovery_target_snapshot_v1'
              IN v_list_source
          )
       OR v_claim_source IS NULL
       OR position('TRON_USDT_DUAL_RECEIPTS_V2' IN v_claim_source) = 0
       OR position('chain_discovery_cohorts' IN v_claim_source) = 0
       OR position('source_a_provider_group_id' IN v_claim_source) = 0
       OR position('source_b_provider_group_id' IN v_claim_source) = 0
       OR position('leased_independence_evidence_sha256' IN v_claim_source) = 0
       OR position('leased_secondary_provider_group_id' IN v_claim_source) = 0
       OR position('last_committed_through_block' IN v_claim_source) = 0
       OR position('last_committed_block_hash' IN v_claim_source) = 0
       OR position('v_now := clock_timestamp();'
           IN v_claim_source) <= position(
              'compute_tron_discovery_target_snapshot_v1'
              IN v_claim_source
          )
       OR position(
              'IF v_cursor.independence_valid_until < v_expiry'
              IN v_claim_source
          ) <= position(
              'v_now := clock_timestamp();'
              IN v_claim_source
          )
       OR position('UPDATE chain.chain_scan_cursors'
           IN v_claim_source) <= position(
              'IF v_cursor.independence_valid_until < v_expiry'
              IN v_claim_source
          )
       OR v_commit_source IS NULL
       OR position('TRON/mainnet#7000000/' IN v_commit_source) = 0
       OR position('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
           IN v_commit_source) = 0
       OR position('chain_dual_discovery_block_observations'
           IN v_commit_source) = 0
       OR position('chain_dual_discovery_event_decisions'
           IN v_commit_source) = 0
       OR position('chain_dual_discovery_conflict_witnesses'
           IN v_commit_source) = 0
       OR position('chain_finality_probe_states' IN v_commit_source) = 0
       OR position('LOCK TABLE' IN v_commit_source) = 0
       OR position('chain.chain_finality_policies'
           IN v_commit_source) = 0
       OR position('chain.chain_assets'
           IN v_commit_source) = 0
       OR position('DISPUTED' IN v_commit_source) = 0
       OR position('RECORDED_CONFLICT' IN v_commit_source) = 0
       OR position('SOURCE_A_ONLY' IN v_commit_source) = 0
       OR position('SOURCE_B_ONLY' IN v_commit_source) = 0
       OR position('replay_scope_fingerprint_sha256'
           IN v_commit_source) = 0
       OR position('w2cpay-tron-dual-semantic-comparison-v2'
           IN v_commit_source) = 0
       OR position('REPLAYED' IN v_commit_source) = 0
       OR position('last_committed_through_block'
           IN v_commit_source) = 0
       OR position('cursor_baseline_conflict'
           IN v_commit_source) = 0
       OR position('CURSOR_BASELINE_RELATION_MISMATCH'
           IN v_commit_source) = 0
       OR position('SOURCE_A_BASELINE_HASH_MISMATCH'
           IN v_commit_source) = 0
       OR position('SOURCE_A_PARENT_BASELINE_MISMATCH'
           IN v_commit_source) = 0
       OR position('UNVERIFIABLE_CURSOR_BASELINE_RANGE'
           IN v_commit_source) = 0
       OR position('source_finality_conflict'
           IN v_commit_source) = 0
       OR position('SOURCE_A_SOLIDIFIED_TERMINAL_MISMATCH'
           IN v_commit_source) = 0
       OR position('SOURCE_B_SOLIDIFIED_TERMINAL_MISMATCH'
           IN v_commit_source) = 0
       OR position('SOURCE_A_HISTORICAL_SOLIDIFIED_HASH_DRIFT'
           IN v_commit_source) = 0
       OR position('SOURCE_B_HISTORICAL_SOLIDIFIED_HASH_DRIFT'
           IN v_commit_source) = 0
       OR position('SOURCE_A_HISTORICAL_BLOCK_HASH_DRIFT'
           IN v_commit_source) = 0
       OR position('SOURCE_B_HISTORICAL_BLOCK_HASH_DRIFT'
           IN v_commit_source) = 0
       OR position('generate_series(' IN v_commit_source) = 0
       OR position('ORDER BY locked_height.block_number'
           IN v_commit_source) = 0
       OR position('pg_advisory_xact_lock'
           IN v_commit_source) = 0
       OR (
              length(v_commit_source) -
              length(replace(v_commit_source, '27006', ''))
          ) / length('27006') < 1
       OR position('REORG_SUSPECTED'
           IN v_commit_source) = 0
       OR position('parent_block_hash'
           IN v_commit_source) = 0
       OR position('v_existing_committed_batch'
           IN v_commit_source) = 0
       OR position('lease_owner = NULL' IN v_commit_source) = 0
       OR position('leased_target_fingerprint_sha256 = NULL'
           IN v_commit_source) = 0
       OR position('version = cursor_state.version + 1'
           IN v_commit_source) = 0
       OR position(
              'v_cursor.lease_owner IS DISTINCT FROM p_lease_owner'
              IN v_commit_source
          ) = 0
       OR position(
              'v_cursor.leased_target_count IS DISTINCT FROM v_target_count'
              IN v_commit_source
          ) = 0
       OR position(
              'v_replay_scope_fingerprint :='
              IN v_commit_source
          ) = 0
       OR position(
              'v_cursor.lease_owner IS DISTINCT FROM p_lease_owner'
              IN v_commit_source
          ) >= position(
              'v_replay_scope_fingerprint :='
              IN v_commit_source
          )
       OR position(
              'v_cursor.leased_target_count IS DISTINCT FROM v_target_count'
              IN v_commit_source
          ) >= position(
              'v_replay_scope_fingerprint :='
              IN v_commit_source
          )
       OR position(
              'v_baseline_conflict :='
              IN v_commit_source
          ) = 0
       OR position(
              'v_baseline_conflict :='
              IN v_commit_source
          ) >= position(
              'v_replay_scope_fingerprint :='
              IN v_commit_source
          )
       OR position(
              'SOURCE_A_SOLIDIFIED_TERMINAL_MISMATCH'
              IN v_commit_source
          ) >= v_normal_replay_position
       OR position(
              'SOURCE_A_HISTORICAL_SOLIDIFIED_HASH_DRIFT'
               IN v_commit_source
           ) >= v_normal_replay_position
       OR position(
              'SOURCE_A_HISTORICAL_BLOCK_HASH_DRIFT'
               IN v_commit_source
           ) >= v_normal_replay_position
       OR v_normal_replay_guard_position = 0
       OR v_normal_replay_position = 0
       OR v_provider_history_position = 0
       OR v_transaction_fence_position = 0
       OR v_conflict_latch_guard_position = 0
       OR v_conflict_latch_position = 0
       OR v_conflict_persist_position = 0
       OR v_first_batch_insert_position = 0
       OR v_provider_history_position >=
          v_normal_replay_guard_position
       OR position(
              'observation.transaction_count <>'
              IN v_commit_source
          ) >= v_normal_replay_guard_position
       OR v_transaction_fence_position >=
          v_normal_replay_guard_position
       OR v_transaction_fence_position >=
          v_conflict_latch_guard_position
       OR v_conflict_latch_position >=
          v_conflict_latch_guard_position
       OR v_conflict_latch_position >=
          v_normal_replay_guard_position
       OR v_conflict_latch_position >=
          v_first_batch_insert_position
       OR v_normal_replay_guard_position >
          v_normal_replay_position
       OR v_normal_replay_position >= v_conflict_persist_position
       OR position(
              'v_conflict_type IS NULL'
              IN v_normal_replay_tail
          ) = 0
       OR position(
              'v_existing_committed_batch.comparison_fingerprint_sha256 ='
              IN v_normal_replay_tail
          ) = 0
       OR position(
              'v_now := clock_timestamp();'
              IN v_normal_replay_tail
          ) = 0
       OR position(
              'v_now := clock_timestamp();'
              IN v_normal_replay_tail
          ) >= position(
              'UPDATE chain.chain_scan_cursors AS cursor_state'
              IN v_normal_replay_tail
          )
       OR position(
              'conflict_batch.cursor_id = p_cursor_id'
              IN v_conflict_latch_tail
          ) = 0
       OR position(
              'conflict_batch.discovery_cohort_id ='
              IN v_conflict_latch_tail
          ) = 0
       OR position(
              'v_cursor.leased_discovery_cohort_config_version'
              IN v_conflict_latch_tail
          ) = 0
       OR position(
              'v_cursor.leased_independence_evidence_sha256'
              IN v_conflict_latch_tail
          ) = 0
       OR position(
              'v_cursor.leased_independence_checked_at'
              IN v_conflict_latch_tail
          ) = 0
       OR position(
              'v_cursor.leased_independence_valid_until'
              IN v_conflict_latch_tail
          ) = 0
       OR position(
              'conflict_batch.source_a_provider_group_config_version ='
              IN v_conflict_latch_tail
          ) = 0
       OR position(
              'conflict_batch.source_b_provider_group_config_version ='
              IN v_conflict_latch_tail
          ) = 0
       OR position(
              'ORDER BY conflict_batch.recorded_at, conflict_batch.batch_id'
              IN v_conflict_latch_tail
          ) = 0
       OR position(
              '''REPLAYED_CONFLICT''::text'
              IN v_conflict_latch_tail
          ) = 0
       OR position(
              'v_cursor.lease_expires_at <= v_now'
              IN v_conflict_latch_tail
          ) = 0
       OR (
              length(v_commit_source) -
              length(
                  replace(
                      v_commit_source,
                      'v_now := clock_timestamp();',
                      ''
                  )
              )
          ) / length('v_now := clock_timestamp();') < 3
       OR (
              length(v_commit_source) -
              length(
                  replace(
                      v_commit_source,
                      'v_cursor.lease_expires_at <= v_now',
                      ''
                  )
              )
          ) / length(
              'v_cursor.lease_expires_at <= v_now'
          ) < 3
       OR v_fail_source IS NULL
       OR position('BASELINE_HASH_MISMATCH'
           IN v_fail_source) = 0
       OR position('HEAD_REGRESSION'
           IN v_fail_source) = 0
       OR position('HEAD_NOT_READY'
           IN v_fail_source) = 0
       OR (
              length(v_fail_source) -
              length(
                  replace(
                      v_fail_source,
                      'BASELINE_HASH_MISMATCH',
                      ''
                  )
              )
          ) / length('BASELINE_HASH_MISMATCH') < 3
       OR (
              length(v_fail_source) -
              length(
                  replace(
                      v_fail_source,
                      'HEAD_REGRESSION',
                      ''
                  )
              )
          ) / length('HEAD_REGRESSION') < 3
       OR position(
              'AND p_failed_source_slot <> ''NONE'''
              IN v_fail_source
          ) = 0
       OR position(
              'WHEN p_error_code = ''HEAD_NOT_READY'''
              IN v_fail_source
          ) = 0
       OR position(
              'ELSE least(v_cursor.consecutive_failures + 1'
              IN v_fail_source
          ) = 0
       OR position('last_error_at = CASE'
           IN v_fail_source) = 0
       OR position('last_error_code = CASE'
           IN v_fail_source) = 0
       OR position('ELSE p_error_code'
           IN v_fail_source) = 0
       OR position(
              'THEN cursor_state.last_failed_endpoint_id'
              IN v_fail_source
          ) = 0
       OR position(
              'THEN cursor_state.last_failed_secondary_endpoint_id'
              IN v_fail_source
          ) = 0
       OR position('v_now := clock_timestamp();'
           IN v_fail_source) <= position('FOR UPDATE' IN v_fail_source)
       OR position('payments.' IN v_commit_source) > 0
       OR position('payment_allocations' IN v_commit_source) > 0
       OR position('invoices' IN v_commit_source) > 0
       OR position('outbox' IN lower(v_commit_source)) > 0
       OR position('webhook' IN lower(v_commit_source)) > 0
       OR position('chain_finality_attestations' IN v_commit_source) > 0
       OR position('chain_finality_decisions' IN v_commit_source) > 0
       OR position('evaluate_chain_finality_v1' IN v_commit_source) > 0
    THEN
        RAISE EXCEPTION
            'v27 lease, history continuity, failure or separation boundary drifted';
    END IF;
END
$tron_dual_discovery_function_boundary$;

DO $tron_dual_discovery_acl_boundary$
DECLARE
    v_owner_oid oid;
    v_watcher_oid oid;
    v_backup_oid oid;
    v_role_oid oid;
    v_role_name text;
    v_relation_oid oid;
    v_evidence_relations oid[] := ARRAY[
        'chain.chain_discovery_cohorts'::regclass::oid,
        'chain.chain_scan_cursors'::regclass::oid,
        'chain.chain_discovery_batches'::regclass::oid,
        'chain.chain_dual_discovery_batches'::regclass::oid,
        'chain.chain_dual_discovery_block_observations'::regclass::oid,
        'chain.chain_dual_discovery_event_observations'::regclass::oid,
        'chain.chain_dual_discovery_event_decisions'::regclass::oid,
        'chain.chain_dual_discovery_conflict_witnesses'::regclass::oid
    ]::oid[];
BEGIN
    SELECT oid INTO v_owner_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_table_owner';
    SELECT oid INTO v_watcher_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_watcher';
    SELECT oid INTO v_backup_oid
    FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_backup';

    IF v_owner_oid IS NULL
       OR v_watcher_oid IS NULL
       OR v_backup_oid IS NULL THEN
        RAISE EXCEPTION
            'required v27 discovery ACL role is missing';
    END IF;

    FOREACH v_relation_oid IN ARRAY v_evidence_relations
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
        ) THEN
            RAISE EXCEPTION
                'backup discovery relation posture is unsafe: %',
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
                'v27 discovery relation ACL is not exact: %',
                v_relation_oid::regclass;
        END IF;
    END LOOP;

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
        SELECT oid INTO v_role_oid
        FROM pg_catalog.pg_roles
        WHERE rolname = v_role_name;

        IF v_role_oid IS NULL OR EXISTS (
            SELECT 1
            FROM unnest(v_evidence_relations)
                 AS relation_list(relation_oid)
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
                'runtime capability retained direct discovery evidence access: %',
                v_role_name;
        END IF;
    END LOOP;

    FOR v_relation_oid IN
        SELECT relation_state.oid
        FROM pg_catalog.pg_class AS relation_state
        JOIN pg_catalog.pg_namespace AS namespace_state
          ON namespace_state.oid = relation_state.relnamespace
        WHERE namespace_state.nspname IN (
            'chain',
            'payments',
            'webhook'
        )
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
                'watcher retained direct financial/evidence DML: %',
                v_relation_oid::regclass;
        END IF;
    END LOOP;

    FOREACH v_relation_oid IN ARRAY ARRAY[
        'payments.invoices'::regclass::oid,
        'payments.payment_allocations'::regclass::oid,
        'infra.outbox_events'::regclass::oid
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
                'watcher retained direct payment/outbox DML: %',
                v_relation_oid::regclass;
        END IF;
    END LOOP;
END
$tron_dual_discovery_acl_boundary$;

DO $tron_dual_discovery_persisted_evidence_boundary$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM chain.chain_discovery_cohorts AS cohort
        JOIN chain.chain_assets AS asset
          ON asset.id = cohort.chain_asset_id
        WHERE cohort.scanner_name <>
              'TRON_USDT_DUAL_RECEIPTS_V2'
           OR asset.network <> 'TRON'
           OR asset.chain_id <> 'mainnet'
           OR asset.asset_code <> 'USDT'
           OR asset.token_standard <> 'TRC20'
           OR asset.contract_address <>
              'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
           OR asset.contract_address_canonical <>
              decode(
                  '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
                  'hex'
              )
           OR asset.decimals <> 6
           OR asset.finality_policy <> 'SOLIDIFIED'
    ) THEN
        RAISE EXCEPTION
            'persisted v27 cohort escaped official USDT-TRC20 identity';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM chain.chain_discovery_cohorts AS cohort
        JOIN chain.chain_provider_groups AS source_a
          ON source_a.id =
             cohort.source_a_provider_group_id
        JOIN chain.chain_provider_groups AS source_b
          ON source_b.id =
             cohort.source_b_provider_group_id
        WHERE cohort.status = 'ACTIVE'
          AND (
              cohort.independence_valid_until <=
                  statement_timestamp()
              OR source_a.config_version <>
                  cohort.source_a_provider_group_config_version
              OR source_b.config_version <>
                  cohort.source_b_provider_group_config_version
              OR source_a.status <> 'ACTIVE'
              OR source_b.status <> 'ACTIVE'
              OR source_a.operator_key =
                  source_b.operator_key
              OR source_a.trust_domain =
                  source_b.trust_domain
          )
    ) THEN
        RAISE EXCEPTION
            'an ACTIVE discovery cohort is expired or no longer independently bound';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM chain.chain_scan_cursors AS cursor_state
        LEFT JOIN chain.chain_discovery_cohorts AS cohort
          ON cohort.id = cursor_state.discovery_cohort_id
        WHERE cursor_state.scanner_name <>
              'TRON_USDT_DUAL_RECEIPTS_V2'
           OR (
               cursor_state.discovery_cohort_id IS NOT NULL
               AND (
                   cohort.id IS NULL
                   OR cohort.chain_asset_id <>
                      cursor_state.chain_asset_id
                   OR cohort.scanner_name <>
                      cursor_state.scanner_name
                   OR cohort.config_version <>
                      cursor_state.discovery_cohort_config_version
               )
           )
    ) THEN
        RAISE EXCEPTION
            'persisted v27 cursor/cohort binding drifted';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches AS batch_state
        WHERE batch_state.outcome_status = 'COMMITTED'
        GROUP BY batch_state.replay_scope_fingerprint_sha256
        HAVING count(*) > 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches AS batch_state
        WHERE batch_state.outcome_status = 'COMMITTED'
        GROUP BY batch_state.comparison_fingerprint_sha256
        HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION
            'persisted v27 normal replay/comparison identity is duplicated';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches AS batch_state
        WHERE (
                (
                    SELECT count(*)
                    FROM chain.chain_dual_discovery_block_observations
                         AS source_a
                    JOIN chain.chain_dual_discovery_block_observations
                         AS source_b
                      ON source_b.batch_id = source_a.batch_id
                     AND source_b.block_number =
                         source_a.block_number
                     AND source_b.source_slot = 'B'
                    WHERE source_a.batch_id =
                          batch_state.batch_id
                      AND source_a.source_slot = 'A'
                      AND (
                          source_a.transaction_count <>
                              source_b.transaction_count
                          OR source_a.event_set_fingerprint_sha256
                             IS DISTINCT FROM
                             source_b.event_set_fingerprint_sha256
                      )
                ) <> batch_state.diverged_block_count
            )
           OR (
                batch_state.outcome_status = 'COMMITTED'
                AND (
                    (
                        batch_state.comparison_status = 'AGREED'
                        AND (
                            batch_state.source_a_only_event_count <> 0
                            OR batch_state.source_b_only_event_count <> 0
                            OR EXISTS (
                                SELECT 1
                                FROM chain.chain_dual_discovery_block_observations
                                     AS source_a
                                JOIN chain.chain_dual_discovery_block_observations
                                     AS source_b
                                  ON source_b.batch_id =
                                     source_a.batch_id
                                 AND source_b.block_number =
                                     source_a.block_number
                                 AND source_b.source_slot = 'B'
                                WHERE source_a.batch_id =
                                      batch_state.batch_id
                                  AND source_a.source_slot = 'A'
                                  AND (
                                      source_a.transaction_count <>
                                          source_b.transaction_count
                                      OR source_a.receipt_count <>
                                          source_b.receipt_count
                                      OR source_a.event_set_fingerprint_sha256
                                         IS DISTINCT FROM
                                         source_b.event_set_fingerprint_sha256
                                  )
                            )
                        )
                    )
                    OR (
                        batch_state.comparison_status = 'DISPUTED'
                        AND batch_state.source_a_only_event_count = 0
                        AND batch_state.source_b_only_event_count = 0
                        AND NOT EXISTS (
                            SELECT 1
                            FROM chain.chain_dual_discovery_block_observations
                                 AS source_a
                            JOIN chain.chain_dual_discovery_block_observations
                                 AS source_b
                              ON source_b.batch_id =
                                 source_a.batch_id
                             AND source_b.block_number =
                                 source_a.block_number
                             AND source_b.source_slot = 'B'
                            WHERE source_a.batch_id =
                                  batch_state.batch_id
                              AND source_a.source_slot = 'A'
                              AND (
                                  source_a.transaction_count <>
                                      source_b.transaction_count
                                  OR source_a.receipt_count <>
                                      source_b.receipt_count
                                  OR source_a.event_set_fingerprint_sha256
                                     IS DISTINCT FROM
                                     source_b.event_set_fingerprint_sha256
                              )
                        )
                    )
                )
            )
           OR (
                batch_state.outcome_status = 'RECORDED_CONFLICT'
                AND (
                    batch_state.inserted_transaction_count <> 0
                    OR batch_state.replayed_transaction_count <> 0
                    OR batch_state.initialized_probe_count <> 0
                    OR batch_state.committed_next_block_number IS NOT NULL
                    OR NOT EXISTS (
                        SELECT 1
                        FROM chain.chain_dual_discovery_conflict_witnesses
                             AS witness
                        WHERE witness.batch_id =
                              batch_state.batch_id
                    )
                )
           )
    ) THEN
        RAISE EXCEPTION
            'persisted v27 agreed/disputed/conflict outcome is inconsistent';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches AS batch_state
        WHERE (
            SELECT count(*)
            FROM chain.chain_dual_discovery_block_observations
                 AS observation
            WHERE observation.batch_id = batch_state.batch_id
        ) <> batch_state.manifest_block_count * 2
           OR (
               SELECT count(*)
               FROM chain.chain_dual_discovery_event_observations
                    AS observation
               WHERE observation.batch_id = batch_state.batch_id
                 AND observation.source_slot = 'A'
           ) <> batch_state.source_a_event_count
           OR (
               SELECT count(*)
               FROM chain.chain_dual_discovery_event_observations
                    AS observation
               WHERE observation.batch_id = batch_state.batch_id
                 AND observation.source_slot = 'B'
           ) <> batch_state.source_b_event_count
           OR (
               batch_state.outcome_status = 'COMMITTED'
               AND (
                   SELECT count(*)
                   FROM chain.chain_dual_discovery_event_decisions
                        AS decision
                   WHERE decision.batch_id =
                         batch_state.batch_id
               ) <> batch_state.union_event_count
           )
           OR (
               batch_state.outcome_status = 'RECORDED_CONFLICT'
               AND EXISTS (
                   SELECT 1
                   FROM chain.chain_dual_discovery_event_decisions
                        AS decision
                   WHERE decision.batch_id =
                         batch_state.batch_id
               )
           )
    ) THEN
        RAISE EXCEPTION
            'persisted v27 block/event/decision witness cardinality drifted';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_event_decisions AS decision
        JOIN chain.blockchain_transactions AS transaction_state
          ON transaction_state.id =
             decision.blockchain_transaction_id
        WHERE transaction_state.network <> 'TRON'
           OR transaction_state.txid <> decision.txid
           OR transaction_state.event_index <>
              decision.event_index
           OR transaction_state.discovery_contract_version <> 2
           OR transaction_state.discovery_event_fingerprint_sha256
              IS DISTINCT FROM decision.fact_fingerprint_sha256
           OR transaction_state.transaction_status <> 'SUCCESS'
           OR transaction_state.confirmation_status <> 'OBSERVED'
           OR transaction_state.match_status <> 'UNMATCHED'
           OR transaction_state.discovery_contract_version NOT IN (1, 2)
           OR (
               transaction_state.discovery_contract_version = 1
               AND transaction_state.raw_payload ->> 'contract' <>
                   'w2cpay-tron-discovery-event-v1'
           )
           OR (
               transaction_state.discovery_contract_version = 2
               AND (
                   transaction_state.raw_payload ->> 'contract' <>
                       'w2cpay-tron-dual-union-event-v2'
                   OR transaction_state.raw_payload ->>
                      'observation_status' <>
                      decision.observation_status
               )
           )
    ) THEN
        RAISE EXCEPTION
            'persisted source-neutral discovery candidate escaped shadow/finality boundary';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_event_decisions AS decision
        WHERE (
                decision.observation_status = 'SHARED'
                AND NOT (
                    EXISTS (
                        SELECT 1
                        FROM chain.chain_dual_discovery_event_observations
                             AS source_a
                        WHERE source_a.batch_id = decision.batch_id
                          AND source_a.source_slot = 'A'
                          AND source_a.txid = decision.txid
                          AND source_a.event_index =
                              decision.event_index
                          AND source_a.observation_fingerprint_sha256 =
                              decision.source_a_observation_fingerprint_sha256
                    )
                    AND EXISTS (
                        SELECT 1
                        FROM chain.chain_dual_discovery_event_observations
                             AS source_b
                        WHERE source_b.batch_id = decision.batch_id
                          AND source_b.source_slot = 'B'
                          AND source_b.txid = decision.txid
                          AND source_b.event_index =
                              decision.event_index
                          AND source_b.observation_fingerprint_sha256 =
                              decision.source_b_observation_fingerprint_sha256
                    )
                )
            )
           OR (
                decision.observation_status = 'SOURCE_A_ONLY'
                AND NOT EXISTS (
                    SELECT 1
                    FROM chain.chain_dual_discovery_event_observations
                         AS source_a
                    WHERE source_a.batch_id = decision.batch_id
                      AND source_a.source_slot = 'A'
                      AND source_a.txid = decision.txid
                      AND source_a.event_index =
                          decision.event_index
                      AND source_a.observation_fingerprint_sha256 =
                          decision.source_a_observation_fingerprint_sha256
                )
            )
           OR (
                decision.observation_status = 'SOURCE_B_ONLY'
                AND NOT EXISTS (
                    SELECT 1
                    FROM chain.chain_dual_discovery_event_observations
                         AS source_b
                    WHERE source_b.batch_id = decision.batch_id
                      AND source_b.source_slot = 'B'
                      AND source_b.txid = decision.txid
                      AND source_b.event_index =
                          decision.event_index
                      AND source_b.observation_fingerprint_sha256 =
                          decision.source_b_observation_fingerprint_sha256
                )
            )
    ) THEN
        RAISE EXCEPTION
            'persisted source-neutral decision lost its source witness';
    END IF;
END
$tron_dual_discovery_persisted_evidence_boundary$;

COMMIT;

\echo '030_tron_dual_source_discovery_capability_boundary.sql: PASS'
