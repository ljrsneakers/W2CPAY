\set ON_ERROR_STOP on

-- Restore/promotion audit for the V28 finalized payment matcher.  This file
-- is safe on a non-empty restore: it is strictly read-only and never invokes
-- either mutating batch function.

BEGIN;
SET TRANSACTION READ ONLY;

DO $matcher_cluster_and_version_boundary$
BEGIN
    IF pg_catalog.current_setting(
        'max_prepared_transactions'
    )::integer <> 0 THEN
        RAISE EXCEPTION
            'Matcher restore gate requires max_prepared_transactions=0';
    END IF;

    IF to_regclass('public.schema_migrations') IS NULL
       OR (
            SELECT count(*) <> 1
                OR min(version) <> 28
                OR bool_or(dirty)
            FROM public.schema_migrations
       )
    THEN
        RAISE EXCEPTION
            'restored schema is not exactly v28 with dirty=false';
    END IF;
END
$matcher_cluster_and_version_boundary$;

DO $matcher_role_boundary$
DECLARE
    v_matcher_oid oid;
BEGIN
    SELECT role_state.oid
    INTO v_matcher_oid
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = 'w2cpay_matcher'
      AND NOT role_state.rolcanlogin
      AND NOT role_state.rolinherit
      AND NOT role_state.rolsuper
      AND NOT role_state.rolcreatedb
      AND NOT role_state.rolcreaterole
      AND NOT role_state.rolreplication
      AND NOT role_state.rolbypassrls
      AND role_state.rolconnlimit = -1
      AND role_state.rolvaliduntil = 'infinity'::timestamptz
      AND role_state.rolconfig IS NOT DISTINCT FROM
          ARRAY[
              'search_path=pg_catalog, chain, payments'
          ]::text[];

    IF v_matcher_oid IS NULL THEN
        RAISE EXCEPTION 'Matcher capability role is missing or unsafe';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = membership.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = membership.member
        WHERE granted.rolname = 'w2cpay_watcher'
          AND member.rolname = 'w2cpay_matcher'
          AND NOT membership.admin_option
          AND NOT membership.inherit_option
          AND NOT membership.set_option
    ) OR NOT pg_catalog.pg_has_role(
        'w2cpay_matcher',
        'w2cpay_watcher',
        'MEMBER'
    ) OR pg_catalog.pg_has_role(
        'w2cpay_matcher',
        'w2cpay_watcher',
        'USAGE'
    ) OR pg_catalog.pg_has_role(
        'w2cpay_matcher',
        'w2cpay_watcher',
        'SET'
    ) THEN
        RAISE EXCEPTION
            'Matcher-to-Watcher identification-only bridge is unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = membership.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = membership.member
        JOIN pg_catalog.pg_roles AS grantor
          ON grantor.oid = membership.grantor
        WHERE (
            granted.rolname = 'w2cpay_matcher'
            OR member.rolname = 'w2cpay_matcher'
            OR grantor.rolname = 'w2cpay_matcher'
        )
          AND NOT (
              granted.rolname = 'w2cpay_watcher'
              AND member.rolname = 'w2cpay_matcher'
              AND NOT membership.admin_option
              AND NOT membership.inherit_option
              AND NOT membership.set_option
          )
          AND NOT (
              granted.rolname = 'w2cpay_matcher'
              AND member.rolname = 'w2cpay_matcher_login'
              AND member.rolcanlogin
              AND NOT membership.admin_option
              AND membership.inherit_option
              AND NOT membership.set_option
          )
    ) THEN
        RAISE EXCEPTION
            'Matcher capability has an unexpected role relationship';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation_state
        JOIN pg_catalog.pg_namespace AS namespace_state
          ON namespace_state.oid = relation_state.relnamespace
        WHERE namespace_state.nspname IN (
            'auth', 'merchant', 'pricing', 'wallet',
            'payments', 'chain', 'infra', 'audit'
        )
          AND relation_state.relkind IN (
              'r', 'p', 'v', 'm', 'S', 'f'
          )
          AND pg_catalog.has_table_privilege(
              'w2cpay_matcher',
              relation_state.oid,
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
    ) THEN
        RAISE EXCEPTION
            'Matcher capability has an effective relation privilege';
    END IF;

    IF NOT has_schema_privilege(
        'w2cpay_matcher', 'chain', 'USAGE'
    ) OR NOT has_schema_privilege(
        'w2cpay_matcher', 'payments', 'USAGE'
    ) OR has_schema_privilege(
        'w2cpay_matcher', 'chain', 'CREATE'
    ) OR has_schema_privilege(
        'w2cpay_matcher', 'payments', 'CREATE'
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace AS namespace_state
        WHERE namespace_state.nspname IN (
            'auth', 'merchant', 'pricing',
            'wallet', 'infra', 'audit'
        )
          AND pg_catalog.has_schema_privilege(
              'w2cpay_matcher',
              namespace_state.oid,
              'USAGE'
          )
    ) THEN
        RAISE EXCEPTION 'Matcher schema privileges are too broad';
    END IF;
END
$matcher_role_boundary$;

DO $matcher_function_contract_boundary$
DECLARE
    v_state_owner oid := (
        SELECT oid
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_state_owner'
    );
    v_function record;
BEGIN
    FOR v_function IN
        SELECT *
        FROM (
            VALUES
                (
                    'chain.process_pending_finality_for_matcher_v1(integer)',
                    'TABLE(evaluated bigint, satisfied bigint, pending bigint, conflict bigint)'
                ),
                (
                    'payments.process_finalized_tron_exact_matches_v1(integer)',
                    'TABLE(scanned bigint, matched bigint, skipped bigint)'
                )
        ) AS expected(signature, result_type)
    LOOP
        IF to_regprocedure(v_function.signature) IS NULL
           OR NOT EXISTS (
                SELECT 1
                FROM pg_catalog.pg_proc AS procedure_state
                WHERE procedure_state.oid =
                      to_regprocedure(v_function.signature)
                  AND procedure_state.proowner = v_state_owner
                  AND procedure_state.prosecdef
                  AND procedure_state.provolatile = 'v'
                  AND procedure_state.proleakproof = false
                  AND procedure_state.proparallel = 'u'
                  AND pg_catalog.pg_get_function_result(
                      procedure_state.oid
                  ) = v_function.result_type
                  AND procedure_state.proconfig @>
                      ARRAY['row_security=on']::text[]
                  AND procedure_state.proconfig @>
                      ARRAY['TimeZone=UTC']::text[]
           )
        THEN
            RAISE EXCEPTION
                'unsafe Matcher wrapper contract: %',
                v_function.signature;
        END IF;
    END LOOP;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure_state
        WHERE procedure_state.oid =
              'chain.payment_fact_has_conflict_v1(uuid,uuid,uuid)'::regprocedure
          AND procedure_state.proowner = v_state_owner
          AND procedure_state.prosecdef
          AND procedure_state.provolatile = 'v'
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure_state
        WHERE procedure_state.oid =
              'payments.invoice_has_competing_finalized_exact_transfer_v1(uuid,uuid)'::regprocedure
          AND procedure_state.proowner = v_state_owner
          AND procedure_state.prosecdef
          AND procedure_state.provolatile = 'v'
    ) THEN
        RAISE EXCEPTION
            'conflict checks must be VOLATILE post-lock snapshots';
    END IF;
END
$matcher_function_contract_boundary$;

DO $matcher_function_acl_boundary$
DECLARE
    v_role text;
    v_finality regprocedure :=
        'chain.process_pending_finality_for_matcher_v1(integer)'::regprocedure;
    v_match regprocedure :=
        'payments.process_finalized_tron_exact_matches_v1(integer)'::regprocedure;
    v_legacy regprocedure :=
        'chain.evaluate_chain_finality_v1(uuid,bigint)'::regprocedure;
BEGIN
    IF NOT has_function_privilege(
        'w2cpay_matcher', v_finality, 'EXECUTE'
    ) OR NOT has_function_privilege(
        'w2cpay_matcher', v_match, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_matcher', v_legacy, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_watcher', v_finality, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_watcher', v_match, 'EXECUTE'
    ) OR has_function_privilege(
        'w2cpay_watcher', v_legacy, 'EXECUTE'
    ) OR has_function_privilege(
        'public', v_finality, 'EXECUTE'
    ) OR has_function_privilege(
        'public', v_match, 'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'unsafe public/Watcher/Matcher function ACL';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_worker',
        'w2cpay_rate_ingestor',
        'w2cpay_finality_attestor',
        'w2cpay_readonly',
        'w2cpay_backup'
    ]::text[]
    LOOP
        IF has_function_privilege(v_role, v_finality, 'EXECUTE')
           OR has_function_privilege(v_role, v_match, 'EXECUTE')
        THEN
            RAISE EXCEPTION
                'runtime role % can execute a Matcher wrapper',
                v_role;
        END IF;
    END LOOP;

    IF NOT has_function_privilege(
        'w2cpay_state_owner', v_legacy, 'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'state owner cannot reach the private finality evaluator';
    END IF;
END
$matcher_function_acl_boundary$;

DO $state_owner_lock_capability_boundary$
DECLARE
    v_lock_column record;
BEGIN
    FOR v_lock_column IN
        SELECT *
        FROM (
            VALUES
                ('chain.chain_assets', 'updated_at'),
                ('chain.chain_provider_groups', 'updated_at'),
                ('chain.chain_providers', 'updated_at'),
                ('chain.chain_provider_endpoints', 'updated_at'),
                ('chain.chain_finality_policies', 'updated_at'),
                ('chain.chain_finality_decisions', 'updated_at'),
                ('chain.chain_dual_discovery_batches', 'recorded_at'),
                ('wallet.wallet_compliance_checks', 'created_at'),
                ('payments.invoice_amount_reservations', 'released_at')
        ) AS expected(relation_name, column_name)
    LOOP
        IF NOT has_column_privilege(
            'w2cpay_state_owner',
            v_lock_column.relation_name,
            v_lock_column.column_name,
            'UPDATE'
        ) OR has_table_privilege(
            'w2cpay_state_owner',
            v_lock_column.relation_name,
            'UPDATE'
        ) THEN
            RAISE EXCEPTION
                'state-owner row-lock capability is missing or broad on %.%',
                v_lock_column.relation_name,
                v_lock_column.column_name;
        END IF;
    END LOOP;

    IF NOT has_table_privilege(
        'w2cpay_state_owner',
        'chain.chain_assets',
        'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner',
        'payments.invoice_status_history',
        'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner',
        'infra.outbox_events',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'payments.invoice_status_history',
        'UPDATE,DELETE,TRUNCATE'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'infra.outbox_events',
        'UPDATE,DELETE,TRUNCATE'
    ) THEN
        RAISE EXCEPTION
            'state-owner transition evidence capability is missing or broad';
    END IF;
END
$state_owner_lock_capability_boundary$;

DO $matcher_relation_and_trigger_boundary$
DECLARE
    v_constraint text;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute_state
        WHERE attribute_state.attrelid =
              'payments.payment_allocations'::regclass
          AND attribute_state.attname =
              'match_evidence_sha256'
          AND attribute_state.atttypid = 'bytea'::regtype
          AND NOT attribute_state.attisdropped
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute_state
        WHERE attribute_state.attrelid =
              'payments.payment_allocations'::regclass
          AND attribute_state.attname =
              'wallet_compliance_check_id'
          AND attribute_state.atttypid = 'uuid'::regtype
          AND NOT attribute_state.attisdropped
    ) THEN
        RAISE EXCEPTION 'V28 allocation evidence columns are missing';
    END IF;

    SELECT pg_catalog.pg_get_constraintdef(constraint_state.oid)
    INTO v_constraint
    FROM pg_catalog.pg_constraint AS constraint_state
    WHERE constraint_state.conrelid =
          'payments.payment_allocations'::regclass
      AND constraint_state.conname =
          'ck_payment_allocation_v28_evidence'
      AND constraint_state.convalidated;

    IF v_constraint IS NULL
       OR position(
            'match_evidence_sha256 IS NOT NULL'
            IN v_constraint
       ) = 0
       OR position('match_contract_version = 1' IN v_constraint) = 0
       OR position('status' IN v_constraint) = 0
       OR position('CONFIRMED' IN v_constraint) = 0
    THEN
        RAISE EXCEPTION
            'V28 allocation evidence CHECK is missing NULL/finality guards';
    END IF;

    IF (
        SELECT count(*) <> 3
        FROM pg_catalog.pg_trigger AS trigger_state
        WHERE trigger_state.tgname IN (
            'ct_assert_v28_payment_allocation',
            'ct_assert_v28_transaction_allocation',
            'ct_assert_v28_invoice_funding'
        )
          AND NOT trigger_state.tgisinternal
          AND trigger_state.tgdeferrable
          AND trigger_state.tginitdeferred
          AND trigger_state.tgenabled = 'O'
    ) OR (
        SELECT count(*) <> 4
        FROM pg_catalog.pg_trigger AS trigger_state
        WHERE trigger_state.tgname IN (
            'trg_serialize_v28_discovery_conflict',
            'trg_serialize_v28_shared_discovery_fact',
            'trg_guard_v28_payment_allocation_mutation',
            'trg_guard_v28_payment_allocation_truncate'
        )
          AND NOT trigger_state.tgisinternal
          AND NOT trigger_state.tgdeferrable
          AND trigger_state.tgenabled = 'O'
    ) THEN
        RAISE EXCEPTION 'V28 invariant triggers are missing or unsafe';
    END IF;
END
$matcher_relation_and_trigger_boundary$;

DO $matcher_source_boundary$
DECLARE
    v_match text := lower(pg_catalog.pg_get_functiondef(
        'payments.process_finalized_tron_exact_matches_v1(integer)'::regprocedure
    ));
    v_finality text := lower(pg_catalog.pg_get_functiondef(
        'chain.process_pending_finality_for_matcher_v1(integer)'::regprocedure
    ));
    v_competitor text := lower(pg_catalog.pg_get_functiondef(
        'payments.invoice_has_competing_finalized_exact_transfer_v1(uuid,uuid)'::regprocedure
    ));
    v_shared_discovery text := lower(pg_catalog.pg_get_functiondef(
        'chain.serialize_v28_shared_discovery_fact_v1()'::regprocedure
    ));
    v_allocation_guard text := lower(pg_catalog.pg_get_functiondef(
        'payments.assert_v28_payment_allocation_v1()'::regprocedure
    ));
    v_match_digest text := lower(pg_catalog.pg_get_functiondef(
        'payments.compute_finalized_exact_match_evidence_v1(uuid,uuid,uuid,uuid,uuid,uuid)'::regprocedure
    ));
BEGIN
    IF position('pricing.' IN v_match) > 0
       OR position('pricing_currency' IN v_match) > 0
       OR position('from_address' IN v_match) > 0
       OR position('current_invoice_id' IN v_match) = 0
       OR position('reservation.released_at is null' IN v_match) = 0
       OR position('invoice_has_competing_finalized_exact_transfer_v1'
                   IN v_match) = 0
       OR position('pg_advisory_xact_lock' IN v_match) = 0
       OR position('for update' IN v_match) = 0
       OR position('for share' IN v_match) = 0
       OR pg_catalog.regexp_count(
            v_match,
            'v_now[[:space:]]*:=[[:space:]]*clock_timestamp'
       ) < 1
       OR position(
            'never authorize with the function-entry clock'
            IN v_match
       ) = 0
       OR position('current_pending_count = v_actual_pending_count'
                   IN v_match) = 0
       OR position('transaction_isolation' IN v_match) = 0
       OR position('read committed' IN v_match) = 0
       OR position('limit p_limit' IN v_match) = 0
       OR position('later_check' IN v_match) = 0
       OR position('later_check' IN v_match) >
          position('limit p_limit' IN v_match)
       OR position('contradiction.created_at >= decision.decided_at'
                   IN v_match) = 0
       OR position('contradiction.created_at >= decision.decided_at'
                   IN v_match) >
          position('limit p_limit' IN v_match)
    THEN
        RAISE EXCEPTION
            'Matcher source lost exact-only/lock/freshness/starvation guards';
    END IF;

    IF position('chain_finality_attestations' IN v_finality) = 0
       OR position('required_independent_groups' IN v_finality) = 0
       OR position('valid_until' IN v_finality) = 0
       OR position('transaction_isolation' IN v_finality) = 0
       OR position('read committed' IN v_finality) = 0
       OR position('limit p_limit' IN v_finality) = 0
       OR position('pg_advisory_xact_lock' IN v_finality) = 0
       OR position('receipt_success' IN v_finality) = 0
       OR position('is distinct from true' IN v_finality) = 0
       OR position(
            'result_decision_status = ''pending'''
            IN v_finality
       ) = 0
       OR position(
            'unexpected finality evaluator decision status'
            IN v_finality
       ) = 0
    THEN
        RAISE EXCEPTION
            'finality batch lost evidence-ready/starvation guards';
    END IF;

    IF position('outcome_status = ''committed''' IN v_competitor) = 0
       OR position('observation_status = ''shared''' IN v_competitor) = 0
       OR position('competing.id <> p_blockchain_transaction_id'
                   IN v_competitor) = 0
       OR position('finality_status' IN v_competitor) > 0
       OR position('chain_finality_decisions' IN v_competitor) > 0
    THEN
        RAISE EXCEPTION
            'PENDING committed-SHARED competitor guard regressed';
    END IF;

    IF position('observation_status <> ''shared'''
                IN v_shared_discovery) = 0
       OR position('pg_advisory_xact_lock'
                   IN v_shared_discovery) = 0
       OR position('w2cpay-v28-exact:'
                   IN v_shared_discovery) = 0
       OR position('to_address_canonical'
                   IN v_shared_discovery) = 0
       OR position('amount_atomic'
                   IN v_shared_discovery) = 0
    THEN
        RAISE EXCEPTION
            'V27 SHARED discovery lost exact-tuple serialization';
    END IF;

    IF position('new.match_evidence_sha256 is null'
                IN v_allocation_guard) = 0
       OR position('is distinct from v_expected_evidence'
                   IN v_allocation_guard) = 0
       OR position('wallet_compliance_check_id'
                   IN v_allocation_guard) = 0
       OR position('payment_fact_has_conflict_v1'
                   IN v_allocation_guard) = 0
       OR position('chain.chain_assets'
                   IN v_allocation_guard) = 0
       OR position('v_asset.chain_id <> ''mainnet'''
                   IN v_allocation_guard) = 0
       OR position('v_asset.asset_code <> ''usdt'''
                   IN v_allocation_guard) = 0
       OR position('v_asset.token_standard <> ''trc20'''
                   IN v_allocation_guard) = 0
       OR position('v_asset.contract_address_canonical <>'
                   IN v_allocation_guard) = 0
       OR position('v_asset.decimals <> 6'
                   IN v_allocation_guard) = 0
       OR position('v_asset.finality_policy <> ''solidified'''
                   IN v_allocation_guard) = 0
    THEN
        RAISE EXCEPTION
            'allocation deferred guard lost evidence/official-asset binding';
    END IF;

    IF position('settlement_network' IN v_match_digest) = 0
       OR position('settlement_chain_id' IN v_match_digest) = 0
       OR position('settlement_asset_code' IN v_match_digest) = 0
       OR position('settlement_token_standard' IN v_match_digest) = 0
       OR position('settlement_contract_address_canonical'
                   IN v_match_digest) = 0
       OR position('settlement_decimals' IN v_match_digest) = 0
       OR position('settlement_finality_policy' IN v_match_digest) = 0
       OR position('settlement_asset_status' IN v_match_digest) = 0
    THEN
        RAISE EXCEPTION
            'match digest lost immutable official settlement asset snapshot';
    END IF;
END
$matcher_source_boundary$;

DO $retained_v27_capability_boundary$
BEGIN
    IF NOT has_function_privilege(
        'w2cpay_watcher',
        'chain.commit_tron_discovery_window_v2(uuid,uuid,bigint,uuid,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,character varying,bigint,bigint,bigint,character varying,bigint,character varying,jsonb,jsonb,bigint,character varying,bigint,character varying,jsonb,jsonb)'::regprocedure,
        'EXECUTE'
    ) OR has_table_privilege(
        'w2cpay_watcher',
        'chain.chain_dual_discovery_batches',
        'INSERT,UPDATE,DELETE,TRUNCATE'
    ) OR has_table_privilege(
        'w2cpay_watcher',
        'chain.blockchain_transactions',
        'INSERT,UPDATE,DELETE,TRUNCATE'
    ) OR has_function_privilege(
        'w2cpay_matcher',
        'chain.commit_tron_discovery_window_v2(uuid,uuid,bigint,uuid,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,uuid,integer,character varying,bigint,bigint,bigint,character varying,bigint,character varying,jsonb,jsonb,bigint,character varying,bigint,character varying,jsonb,jsonb)'::regprocedure,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'V27 discovery capability boundary regressed';
    END IF;
END
$retained_v27_capability_boundary$;

DO $persisted_matcher_evidence_boundary$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM payments.payment_allocations AS allocation
        JOIN payments.invoices AS invoice
          ON invoice.id = allocation.invoice_id
        JOIN payments.payment_intents AS intent
          ON intent.id = invoice.payment_intent_id
        JOIN payments.invoice_amount_reservations AS reservation
          ON reservation.id = allocation.reservation_id
        JOIN chain.chain_assets AS asset_state
          ON asset_state.id = invoice.chain_asset_id
        JOIN chain.blockchain_transactions AS transaction_state
          ON transaction_state.id =
             allocation.blockchain_transaction_id
        JOIN chain.chain_finality_decisions AS decision
          ON decision.id = allocation.finality_decision_id
        JOIN chain.chain_dual_discovery_batches AS batch_state
          ON batch_state.batch_id = allocation.discovery_batch_id
        JOIN chain.chain_dual_discovery_event_decisions
             AS event_decision
          ON event_decision.batch_id = batch_state.batch_id
         AND event_decision.blockchain_transaction_id =
             transaction_state.id
         AND event_decision.txid = transaction_state.txid
         AND event_decision.event_index =
             transaction_state.event_index
        JOIN wallet.wallets AS wallet_state
          ON wallet_state.id = invoice.wallet_id
        JOIN wallet.wallet_compliance_checks AS compliance
          ON compliance.id =
             allocation.wallet_compliance_check_id
        WHERE allocation.match_contract_version = 1
          AND (
              allocation.status <> 'CONFIRMED'
              OR allocation.match_method <> 'EXACT_AMOUNT'
              OR allocation.match_evidence_sha256 IS NULL
              OR octet_length(
                    allocation.match_evidence_sha256
                 ) <> 32
              OR allocation.match_evidence_sha256 IS DISTINCT FROM
                 payments
                   .compute_finalized_exact_match_evidence_v1(
                       transaction_state.id,
                       invoice.id,
                       reservation.id,
                       decision.id,
                       batch_state.batch_id,
                       compliance.id
                   )
              OR allocation.allocated_amount_atomic <>
                 transaction_state.amount_atomic
              OR allocation.allocated_amount_atomic <>
                 invoice.expected_amount_atomic
              OR allocation.confirmed_at IS DISTINCT FROM
                 invoice.paid_at
              OR allocation.confirmed_at < decision.decided_at
              OR asset_state.network <> 'TRON'
              OR asset_state.chain_id <> 'mainnet'
              OR asset_state.asset_code <> 'USDT'
              OR asset_state.token_standard <> 'TRC20'
              OR asset_state.contract_address <>
                 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
              OR asset_state.contract_address_canonical <>
                 decode(
                   '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
                   'hex'
                 )
              OR asset_state.decimals <> 6
              OR asset_state.finality_policy <> 'SOLIDIFIED'
              OR asset_state.status <> 'ACTIVE'
              OR transaction_state.network <> asset_state.network
              OR transaction_state.token_contract <>
                 asset_state.contract_address
              OR invoice.network <> asset_state.network
              OR invoice.asset <> asset_state.asset_code
              OR invoice.token_contract <>
                 asset_state.contract_address
              OR invoice.asset_decimals <> asset_state.decimals
              OR intent.current_invoice_id IS DISTINCT FROM
                 invoice.id
              OR reservation.invoice_id <> invoice.id
              OR reservation.store_id <> invoice.store_id
              OR reservation.wallet_id <> invoice.wallet_id
              OR reservation.chain_asset_id <>
                 invoice.chain_asset_id
              OR reservation.expected_amount_atomic <>
                 invoice.expected_amount_atomic
              OR reservation.released_at IS NOT NULL
              OR transaction_state.chain_asset_id <>
                 invoice.chain_asset_id
              OR transaction_state.to_address_canonical <>
                 invoice.payment_address_canonical
              OR transaction_state.block_timestamp <
                 invoice.created_at
              OR transaction_state.block_timestamp >
                 invoice.expires_at
              OR transaction_state.discovery_contract_version <> 2
              OR transaction_state.transaction_status <> 'SUCCESS'
              OR transaction_state.confirmation_status <> 'CONFIRMED'
              OR transaction_state.finality_status <> 'SATISFIED'
              OR transaction_state.match_status <> 'ALLOCATED'
              OR transaction_state.finality_decision_id <>
                 decision.id
              OR decision.blockchain_transaction_id <>
                 transaction_state.id
              OR decision.status <> 'SATISFIED'
              OR decision.agreed_event_fingerprint_sha256 <>
                 transaction_state
                   .discovery_event_fingerprint_sha256
              OR batch_state.chain_asset_id <>
                 transaction_state.chain_asset_id
              OR batch_state.outcome_status <> 'COMMITTED'
              OR event_decision.observation_status <> 'SHARED'
              OR event_decision.fact_fingerprint_sha256 <>
                 transaction_state
                   .discovery_event_fingerprint_sha256
              OR wallet_state.merchant_id <> invoice.merchant_id
              OR wallet_state.chain_asset_id <>
                 invoice.chain_asset_id
              OR wallet_state.address_canonical <>
                 invoice.payment_address_canonical
              OR wallet_state.status NOT IN ('ACTIVE', 'PAUSED')
              OR wallet_state.ownership_status NOT IN (
                  'VERIFIED', 'EXEMPTED'
              )
              OR wallet_state.compliance_status <> 'CLEAR'
              OR compliance.wallet_id <> wallet_state.id
              OR compliance.check_type <> 'TETHER_BLACKLIST'
              OR compliance.result <> 'CLEAR'
              OR compliance.checked_at <>
                 wallet_state.compliance_checked_at
              OR compliance.valid_until <>
                 wallet_state.compliance_valid_until
              OR compliance.checked_at > allocation.confirmed_at
              OR compliance.valid_until <=
                 allocation.confirmed_at
              OR compliance.evidence_hash IS NULL
              OR octet_length(compliance.evidence_hash) <> 32
              OR compliance.evidence_hash =
                 decode(repeat('00', 32), 'hex')
              OR btrim(compliance.provider) = ''
              OR btrim(compliance.trust_domain) = ''
              OR invoice.status <> 'PAID'
              OR invoice.funding_outcome <> 'EXACT'
              OR invoice.review_required
              OR invoice.received_amount_atomic <>
                 allocation.allocated_amount_atomic
              OR invoice.confirmed_amount_atomic <>
                 allocation.allocated_amount_atomic
              OR invoice.detected_at IS NULL
              OR invoice.paid_at IS NULL
              OR chain.payment_fact_has_conflict_v1(
                    transaction_state.id,
                    decision.id,
                    batch_state.batch_id
                 )
              OR payments
                   .invoice_has_competing_finalized_exact_transfer_v1(
                       invoice.id,
                       transaction_state.id
                   )
          )
    ) OR EXISTS (
        SELECT 1
        FROM payments.payment_allocations AS allocation
        LEFT JOIN payments.invoices AS invoice
          ON invoice.id = allocation.invoice_id
        LEFT JOIN payments.invoice_amount_reservations AS reservation
          ON reservation.id = allocation.reservation_id
        LEFT JOIN chain.chain_assets AS asset_state
          ON asset_state.id = invoice.chain_asset_id
        LEFT JOIN chain.blockchain_transactions AS transaction_state
          ON transaction_state.id =
             allocation.blockchain_transaction_id
        LEFT JOIN chain.chain_finality_decisions AS decision
          ON decision.id = allocation.finality_decision_id
        LEFT JOIN chain.chain_dual_discovery_batches AS batch_state
          ON batch_state.batch_id = allocation.discovery_batch_id
        LEFT JOIN wallet.wallet_compliance_checks AS compliance
          ON compliance.id =
             allocation.wallet_compliance_check_id
        WHERE allocation.match_contract_version IS DISTINCT FROM 1
           OR allocation.status <> 'CONFIRMED'
           OR allocation.match_method <> 'EXACT_AMOUNT'
           OR allocation.match_evidence_sha256 IS NULL
           OR octet_length(allocation.match_evidence_sha256) <> 32
           OR invoice.id IS NULL
           OR asset_state.id IS NULL
           OR reservation.id IS NULL
           OR transaction_state.id IS NULL
           OR decision.id IS NULL
           OR batch_state.batch_id IS NULL
           OR compliance.id IS NULL
    ) OR EXISTS (
        SELECT 1
        FROM chain.blockchain_transactions AS transaction_state
        LEFT JOIN payments.payment_allocations AS allocation
          ON allocation.blockchain_transaction_id =
             transaction_state.id
         AND allocation.match_contract_version = 1
        WHERE (
            transaction_state.match_status = 'ALLOCATED'
            AND allocation.id IS NULL
        ) OR (
            allocation.id IS NOT NULL
            AND transaction_state.match_status <> 'ALLOCATED'
        )
    ) OR EXISTS (
        SELECT 1
        FROM payments.invoices AS invoice
        LEFT JOIN payments.payment_allocations AS allocation
          ON allocation.invoice_id = invoice.id
         AND allocation.match_contract_version = 1
        WHERE invoice.status = 'PAID'
          AND (
              allocation.id IS NULL
              OR invoice.funding_outcome <> 'EXACT'
              OR invoice.review_required
              OR invoice.received_amount_atomic <>
                 allocation.allocated_amount_atomic
              OR invoice.confirmed_amount_atomic <>
                 allocation.allocated_amount_atomic
          )
    ) THEN
        RAISE EXCEPTION
            'persisted V28 settlement evidence is inconsistent';
    END IF;
END
$persisted_matcher_evidence_boundary$;

DO $persisted_matcher_transition_boundary$
DECLARE
    v_allocation record;
    v_expected record;
BEGIN
    FOR v_allocation IN
        SELECT
            allocation.id AS allocation_id,
            allocation.invoice_id,
            allocation.blockchain_transaction_id,
            allocation.finality_decision_id,
            allocation.discovery_batch_id,
            allocation.wallet_compliance_check_id,
            allocation.allocated_amount_atomic,
            invoice.invoice_no,
            invoice.invoice_version,
            invoice.network,
            invoice.asset,
            invoice.token_contract,
            invoice.payment_address,
            invoice.expected_amount_atomic,
            invoice.received_amount_atomic,
            invoice.paid_at,
            intent.payment_id,
            intent.external_order_id,
            transaction_state.txid,
            transaction_state.event_index,
            transaction_state.block_number
        FROM payments.payment_allocations AS allocation
        JOIN payments.invoices AS invoice
          ON invoice.id = allocation.invoice_id
        JOIN payments.payment_intents AS intent
          ON intent.id = invoice.payment_intent_id
        JOIN chain.blockchain_transactions AS transaction_state
          ON transaction_state.id =
             allocation.blockchain_transaction_id
        WHERE allocation.match_contract_version = 1
    LOOP
        IF (
            SELECT count(*) <> 3
            FROM payments.invoice_status_history AS history
            WHERE history.invoice_id = v_allocation.invoice_id
              AND history.reason_code IN (
                  'V28_FINALIZED_EXACT_DETECTED',
                  'V28_FINALIZED_EXACT_CONFIRMING',
                  'V28_FINALIZED_EXACT_PAID'
              )
        ) OR (
            SELECT count(*) <> 3
            FROM infra.outbox_events AS outbox
            WHERE outbox.aggregate_type = 'INVOICE'
              AND outbox.aggregate_id = v_allocation.invoice_id
              AND outbox.payload ->>
                  'match_contract_version' = '1'
        ) THEN
            RAISE EXCEPTION
                'V28 invoice % lost its exact transition cardinality',
                v_allocation.invoice_id;
        END IF;

        FOR v_expected IN
            SELECT *
            FROM (
                VALUES
                    (
                        'DETECTED'::text,
                        'V28_FINALIZED_EXACT_DETECTED'::text,
                        'payment.detected'::text,
                        -2::integer,
                        ARRAY['PENDING', 'EXPIRED']::text[]
                    ),
                    (
                        'CONFIRMING'::text,
                        'V28_FINALIZED_EXACT_CONFIRMING'::text,
                        'payment.confirming'::text,
                        -1::integer,
                        ARRAY['DETECTED']::text[]
                    ),
                    (
                        'PAID'::text,
                        'V28_FINALIZED_EXACT_PAID'::text,
                        'payment.paid'::text,
                        0::integer,
                        ARRAY['CONFIRMING']::text[]
                    )
            ) AS expected(
                status, reason_code, event_type,
                version_offset, from_statuses
            )
        LOOP
            IF (
                SELECT count(*) <> 1
                FROM payments.invoice_status_history AS history
                WHERE history.invoice_id =
                      v_allocation.invoice_id
                  AND history.to_status = v_expected.status
                  AND history.from_status =
                      ANY(v_expected.from_statuses)
                  AND history.invoice_version =
                      v_allocation.invoice_version +
                      v_expected.version_offset
                  AND history.cause_type = 'CHAIN_EVENT'
                  AND history.cause_id =
                      v_allocation.blockchain_transaction_id
                  AND history.actor_type = 'SYSTEM'
                  AND history.actor_user_id IS NULL
                  AND history.reason_code =
                      v_expected.reason_code
                  AND history.reason IS NULL
                  AND history.snapshot ->>
                      'match_contract_version' = '1'
                  AND history.snapshot ->> 'allocation_id' =
                      v_allocation.allocation_id::text
                  AND history.snapshot ->>
                      'blockchain_transaction_id' =
                      v_allocation
                        .blockchain_transaction_id::text
                  AND history.snapshot ->>
                      'finality_decision_id' =
                      v_allocation.finality_decision_id::text
                  AND history.snapshot ->>
                      'discovery_batch_id' =
                      v_allocation.discovery_batch_id::text
                  AND history.snapshot ->>
                      'wallet_compliance_check_id' =
                      v_allocation
                        .wallet_compliance_check_id::text
                  AND history.snapshot ->> 'amount_atomic' =
                      v_allocation
                        .allocated_amount_atomic::text
                  AND history.snapshot ->> 'txid' =
                      v_allocation.txid
                  AND (
                      history.snapshot ->> 'event_index'
                  )::integer = v_allocation.event_index
                  AND (
                      history.snapshot ->> 'block_number'
                  )::bigint = v_allocation.block_number
            ) THEN
                RAISE EXCEPTION
                    'V28 invoice % lost exact % history binding',
                    v_allocation.invoice_id,
                    v_expected.status;
            END IF;

            IF (
                SELECT count(*) <> 1
                FROM infra.outbox_events AS outbox
                WHERE outbox.aggregate_type = 'INVOICE'
                  AND outbox.aggregate_id =
                      v_allocation.invoice_id
                  AND outbox.aggregate_version =
                      v_allocation.invoice_version +
                      v_expected.version_offset
                  AND outbox.event_type =
                      v_expected.event_type
                  AND outbox.payload ->>
                      'match_contract_version' = '1'
                  AND outbox.payload ->> 'payment_id' =
                      v_allocation.payment_id
                  AND outbox.payload ->> 'invoice_no' =
                      v_allocation.invoice_no
                  AND outbox.payload ->> 'order_id' =
                      v_allocation.external_order_id
                  AND outbox.payload ->> 'status' =
                      v_expected.status
                  AND (
                      outbox.payload ->> 'invoice_version'
                  )::bigint =
                      v_allocation.invoice_version +
                      v_expected.version_offset
                  AND outbox.payload ->> 'network' =
                      v_allocation.network
                  AND outbox.payload ->> 'asset' =
                      v_allocation.asset
                  AND outbox.payload ->> 'token_contract' =
                      v_allocation.token_contract
                  AND outbox.payload ->> 'address' =
                      v_allocation.payment_address
                  AND outbox.payload ->>
                      'expected_amount_atomic' =
                      v_allocation.expected_amount_atomic::text
                  AND outbox.payload ->>
                      'received_amount_atomic' =
                      v_allocation.received_amount_atomic::text
                  AND outbox.payload ->> 'txid' =
                      v_allocation.txid
                  AND (
                      outbox.payload ->> 'event_index'
                  )::integer = v_allocation.event_index
                  AND (
                      outbox.payload ->> 'block_number'
                  )::bigint = v_allocation.block_number
                  AND (
                      (
                          v_expected.status <> 'PAID'
                          AND outbox.payload ->> 'paid_at'
                              IS NULL
                      )
                      OR (
                          v_expected.status = 'PAID'
                          AND (
                              outbox.payload ->> 'paid_at'
                          )::timestamptz =
                              v_allocation.paid_at
                      )
                  )
            ) THEN
                RAISE EXCEPTION
                    'V28 invoice % lost exact % outbox binding',
                    v_allocation.invoice_id,
                    v_expected.status;
            END IF;
        END LOOP;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM payments.invoice_status_history AS history
        WHERE history.reason_code IN (
            'V28_FINALIZED_EXACT_DETECTED',
            'V28_FINALIZED_EXACT_CONFIRMING',
            'V28_FINALIZED_EXACT_PAID'
        )
          AND NOT EXISTS (
              SELECT 1
              FROM payments.payment_allocations AS allocation
              WHERE allocation.match_contract_version = 1
                AND allocation.invoice_id = history.invoice_id
                AND allocation.blockchain_transaction_id =
                    history.cause_id
                AND history.snapshot ->> 'allocation_id' =
                    allocation.id::text
          )
    ) OR EXISTS (
        SELECT 1
        FROM infra.outbox_events AS outbox
        WHERE outbox.payload ->>
              'match_contract_version' = '1'
          AND NOT EXISTS (
              SELECT 1
              FROM payments.payment_allocations AS allocation
              JOIN chain.blockchain_transactions AS transaction_state
                ON transaction_state.id =
                   allocation.blockchain_transaction_id
              WHERE allocation.match_contract_version = 1
                AND allocation.invoice_id =
                    outbox.aggregate_id
                AND transaction_state.txid =
                    outbox.payload ->> 'txid'
          )
    ) THEN
        RAISE EXCEPTION
            'orphan V28 history or outbox evidence exists';
    END IF;
END
$persisted_matcher_transition_boundary$;

COMMIT;

SELECT 'v28 Matcher capability boundary passed' AS result;
