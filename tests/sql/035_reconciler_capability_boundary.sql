\set ON_ERROR_STOP on

-- Restore/promotion audit for the V29 post-payment Reconciler. This file is
-- deliberately read-only and is safe to run against a non-empty restore.

BEGIN;
SET TRANSACTION READ ONLY;

DO $reconciler_cluster_and_version_boundary$
BEGIN
    IF pg_catalog.current_setting(
        'max_prepared_transactions'
    )::integer <> 0 THEN
        RAISE EXCEPTION
            'Reconciler restore gate requires max_prepared_transactions=0';
    END IF;

    IF to_regclass('public.schema_migrations') IS NULL
       OR (
            SELECT count(*) <> 1
                OR min(version) <> 29
                OR bool_or(dirty)
            FROM public.schema_migrations
       )
    THEN
        RAISE EXCEPTION
            'restored schema is not exactly v29 with dirty=false';
    END IF;
END
$reconciler_cluster_and_version_boundary$;

DO $reconciler_role_boundary$
DECLARE
    v_reconciler_oid oid;
    v_login_oid oid;
BEGIN
    SELECT role_state.oid
    INTO v_reconciler_oid
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = 'w2cpay_reconciler'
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
          ARRAY['search_path=pg_catalog, payments']::text[];

    IF v_reconciler_oid IS NULL THEN
        RAISE EXCEPTION
            'Reconciler capability role is missing or unsafe';
    END IF;

    SELECT role_state.oid
    INTO v_login_oid
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = 'w2cpay_reconciler_login'
      AND role_state.rolcanlogin
      AND role_state.rolinherit
      AND NOT role_state.rolsuper
      AND NOT role_state.rolcreatedb
      AND NOT role_state.rolcreaterole
      AND NOT role_state.rolreplication
      AND NOT role_state.rolbypassrls
      AND role_state.rolconnlimit = -1
      AND role_state.rolvaliduntil = 'infinity'::timestamptz
      AND role_state.rolconfig IS NOT DISTINCT FROM
          ARRAY['search_path=pg_catalog, payments']::text[];

    IF v_login_oid IS NULL THEN
        RAISE EXCEPTION
            'Reconciler LOGIN role is missing or unsafe';
    END IF;

    IF (
        SELECT count(*) <> 1
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = membership.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = membership.member
        WHERE granted.rolname = 'w2cpay_reconciler'
          AND member.rolname = 'w2cpay_reconciler_login'
          AND member.rolcanlogin
          AND NOT membership.admin_option
          AND membership.inherit_option
          AND NOT membership.set_option
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = membership.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = membership.member
        JOIN pg_catalog.pg_roles AS grantor
          ON grantor.oid = membership.grantor
        WHERE (
            granted.rolname IN (
                'w2cpay_reconciler',
                'w2cpay_reconciler_login'
            )
            OR member.rolname IN (
                'w2cpay_reconciler',
                'w2cpay_reconciler_login'
            )
            OR grantor.rolname IN (
                'w2cpay_reconciler',
                'w2cpay_reconciler_login'
            )
        )
          AND NOT (
              granted.rolname = 'w2cpay_reconciler'
              AND member.rolname = 'w2cpay_reconciler_login'
              AND member.rolcanlogin
              AND NOT membership.admin_option
              AND membership.inherit_option
              AND NOT membership.set_option
          )
    ) THEN
        RAISE EXCEPTION
            'Reconciler LOGIN/capability has an unexpected role relationship';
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
              'w2cpay_reconciler',
              relation_state.oid,
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
    ) THEN
        RAISE EXCEPTION
            'Reconciler capability has an effective relation privilege';
    END IF;

    IF NOT has_schema_privilege(
        'w2cpay_reconciler', 'payments', 'USAGE'
    ) OR has_schema_privilege(
        'w2cpay_reconciler', 'payments', 'CREATE'
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace AS namespace_state
        WHERE namespace_state.nspname IN (
            'auth', 'merchant', 'pricing', 'wallet',
            'chain', 'infra', 'audit'
        )
          AND pg_catalog.has_schema_privilege(
              'w2cpay_reconciler',
              namespace_state.oid,
              'USAGE'
          )
    ) THEN
        RAISE EXCEPTION
            'Reconciler schema privileges are missing or too broad';
    END IF;
END
$reconciler_role_boundary$;

DO $reconciler_function_boundary$
DECLARE
    v_state_owner oid := (
        SELECT oid
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_state_owner'
    );
    v_process regprocedure :=
        'payments.process_paid_reconciliation_v1(integer)'::regprocedure;
    v_role text;
    v_source text := lower(pg_catalog.pg_get_functiondef(
        'payments.process_paid_reconciliation_v1(integer)'::regprocedure
    ));
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure_state
        WHERE procedure_state.oid = v_process
          AND procedure_state.proowner = v_state_owner
          AND procedure_state.prosecdef
          AND procedure_state.provolatile = 'v'
          AND NOT procedure_state.proleakproof
          AND procedure_state.proparallel = 'u'
          AND pg_catalog.pg_get_function_result(
              procedure_state.oid
          ) =
              'TABLE(examined bigint, escalated bigint, appended bigint, skipped bigint)'
          AND procedure_state.proconfig @>
              ARRAY['row_security=on']::text[]
          AND procedure_state.proconfig @>
              ARRAY['TimeZone=UTC']::text[]
          AND procedure_state.proconfig @>
              ARRAY['DateStyle=ISO, YMD']::text[]
    ) THEN
        RAISE EXCEPTION
            'unsafe Reconciler aggregate function contract';
    END IF;

    IF NOT has_function_privilege(
        'w2cpay_reconciler', v_process, 'EXECUTE'
    ) OR has_function_privilege(
        'public', v_process, 'EXECUTE'
    ) THEN
        RAISE EXCEPTION
            'Reconciler aggregate function ACL is missing or public';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_worker',
        'w2cpay_watcher',
        'w2cpay_rate_ingestor',
        'w2cpay_finality_attestor',
        'w2cpay_matcher',
        'w2cpay_readonly',
        'w2cpay_backup'
    ]::text[]
    LOOP
        IF has_function_privilege(v_role, v_process, 'EXECUTE') THEN
            RAISE EXCEPTION
                'runtime role % can execute the Reconciler contract',
                v_role;
        END IF;
    END LOOP;

    IF EXISTS (
        WITH column_acl AS (
            SELECT
                namespace_state.nspname AS table_schema,
                relation_state.relname AS table_name,
                attribute_state.attname AS column_name,
                CASE acl_state.grantee
                    WHEN 0 THEN 'public'
                    ELSE pg_catalog.pg_get_userbyid(acl_state.grantee)
                END AS grantee,
                pg_catalog.pg_get_userbyid(
                    acl_state.grantor
                ) AS grantor,
                acl_state.privilege_type,
                acl_state.is_grantable
            FROM pg_catalog.pg_attribute AS attribute_state
            JOIN pg_catalog.pg_class AS relation_state
              ON relation_state.oid = attribute_state.attrelid
            JOIN pg_catalog.pg_namespace AS namespace_state
              ON namespace_state.oid = relation_state.relnamespace
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                attribute_state.attacl
            ) AS acl_state
            WHERE attribute_state.attnum > 0
              AND NOT attribute_state.attisdropped
              AND attribute_state.attacl IS NOT NULL
              AND relation_state.oid IN (
                  'payments.payment_reconciliation_findings'::regclass,
                  'payments.paid_reconciliation_scan_state'::regclass,
                  'chain.chain_finality_decision_policy_snapshots'::regclass
              )
        )
        SELECT 1
        FROM column_acl
        WHERE NOT (
            column_acl.table_schema = 'payments'
            AND column_acl.table_name =
                'paid_reconciliation_scan_state'
            AND column_acl.column_name IN (
                'last_paid_at',
                'last_invoice_id',
                'scan_through_paid_at',
                'scan_through_invoice_id',
                'scan_generation',
                'updated_at'
            )
            AND column_acl.grantee = 'w2cpay_state_owner'
            AND column_acl.grantor = 'w2cpay_table_owner'
            AND column_acl.privilege_type = 'UPDATE'
            AND NOT column_acl.is_grantable
        )
    ) THEN
        RAISE EXCEPTION
            'V29 relation has an unexpected column-level grant';
    END IF;

    IF position('transaction_isolation' IN v_source) = 0
       OR position('read committed' IN v_source) = 0
       OR position('p_limit not between 1 and 100' IN v_source) = 0
       OR position('for update of invoice skip locked' IN v_source) = 0
       OR position('invoice.status = ''paid''' IN v_source) = 0
       OR position('invoice.status = ''manual_review''' IN v_source) = 0
       OR position(
            'invoice.status in (''paid'', ''manual_review'')'
            IN v_source
       ) = 0
       OR position('invoice.paid_at is not null' IN v_source) = 0
       OR position('invoice.funding_outcome = ''exact''' IN v_source) = 0
       OR position('paid_reconciliation_scan_state' IN v_source) = 0
       OR position('scan_through_paid_at' IN v_source) = 0
       OR position('scan_through_invoice_id' IN v_source) = 0
       OR position('scan_generation = scan_generation + 1' IN v_source) = 0
       OR position(
            'invoice_has_unrecorded_paid_reconciliation_v1'
            IN v_source
       ) > 0
       OR position(
            'attestation.created_at >= v_decision.decided_at'
            IN v_source
       ) = 0
       OR position(
            'chain_finality_decision_policy_snapshots'
            IN v_source
       ) = 0
       OR position(
            'conflict_witness_impacts_transaction_v1'
            IN v_source
       ) = 0
       OR position('pricing.' IN v_source) > 0
       OR position('pricing_currency' IN v_source) > 0
    THEN
        RAISE EXCEPTION
            'Reconciler source lost bounded, post-decision, or settlement-only guards';
    END IF;
END
$reconciler_function_boundary$;

DO $reconciler_private_function_acl_boundary$
DECLARE
    v_signature text;
    v_role text;
    v_function regprocedure;
BEGIN
    FOREACH v_signature IN ARRAY ARRAY[
        'chain.conflict_witness_impacts_transaction_v1(uuid,uuid)',
        'chain.compute_finality_policy_snapshot_sha256_v1(uuid,uuid,uuid,integer,smallint,integer,varchar,timestamptz)',
        'chain.assert_finality_policy_snapshot_v1()',
        'chain.capture_finality_policy_snapshot_v1()',
        'chain.reject_finality_policy_snapshot_mutation_v1()',
        'payments.compute_paid_reconciliation_fingerprint_v1(uuid,varchar,uuid,uuid,uuid,uuid)',
        'payments.assert_manual_review_case_alignment_v1()',
        'payments.guard_reconciled_manual_review_case_v1()',
        'payments.build_paid_reconciliation_evidence_v1(uuid,uuid,uuid,varchar,uuid,uuid,uuid,uuid,varchar,bigint,bigint,timestamptz,varchar,numeric,numeric,numeric,numeric,timestamptz,timestamptz,uuid,bigint,varchar,integer,timestamptz,uuid,timestamptz,varchar,timestamptz,timestamptz,boolean)',
        'payments.recompute_paid_reconciliation_evidence_v1(uuid)',
        'payments.assert_paid_reconciliation_finding_v1()',
        'payments.reject_paid_reconciliation_finding_mutation_v1()',
        'payments.guard_paid_reconciliation_history_v1()',
        'payments.guard_paid_reconciliation_outbox_v1()',
        'payments.block_paid_reconciliation_auto_recovery_v1()',
        'payments.invoice_has_current_paid_reconciliation_v1(uuid,bigint)',
        'payments.invoice_has_unrecorded_paid_reconciliation_v1(uuid)',
        'payments.build_paid_reconciliation_history_v1(uuid)',
        'payments.build_paid_reconciliation_outbox_v1(uuid)',
        'payments.assert_paid_reconciliation_invoice_v1()'
    ]::text[]
    LOOP
        v_function := to_regprocedure(v_signature);
        IF v_function IS NULL THEN
            RAISE EXCEPTION
                'V29 private function is missing: %',
                v_signature;
        END IF;

        FOREACH v_role IN ARRAY ARRAY[
            'public',
            'w2cpay_api',
            'w2cpay_auth',
            'w2cpay_bootstrap',
            'w2cpay_worker',
            'w2cpay_watcher',
            'w2cpay_rate_ingestor',
            'w2cpay_finality_attestor',
            'w2cpay_matcher',
            'w2cpay_reconciler',
            'w2cpay_readonly',
            'w2cpay_backup'
        ]::text[]
        LOOP
            IF has_function_privilege(
                v_role,
                v_function,
                'EXECUTE'
            ) THEN
                RAISE EXCEPTION
                    'role % can execute private V29 function %',
                    v_role,
                    v_signature;
            END IF;
        END LOOP;
    END LOOP;
END
$reconciler_private_function_acl_boundary$;

DO $deterministic_text_contract_boundary$
DECLARE
    v_signature text;
    v_function regprocedure;
BEGIN
    FOREACH v_signature IN ARRAY ARRAY[
        'chain.compute_finality_policy_snapshot_sha256_v1(uuid,uuid,uuid,integer,smallint,integer,varchar,timestamptz)',
        'payments.build_paid_reconciliation_evidence_v1(uuid,uuid,uuid,varchar,uuid,uuid,uuid,uuid,varchar,bigint,bigint,timestamptz,varchar,numeric,numeric,numeric,numeric,timestamptz,timestamptz,uuid,bigint,varchar,integer,timestamptz,uuid,timestamptz,varchar,timestamptz,timestamptz,boolean)',
        'payments.recompute_paid_reconciliation_evidence_v1(uuid)',
        'payments.build_paid_reconciliation_history_v1(uuid)',
        'payments.build_paid_reconciliation_outbox_v1(uuid)',
        'payments.record_v28_exact_transition_facts_v1(uuid,varchar,uuid,uuid,varchar,varchar)',
        'payments.assert_v28_invoice_funding_v1()',
        'payments.compute_finalized_exact_match_evidence_v1(uuid,uuid,uuid,uuid,uuid,uuid)'
    ]::text[]
    LOOP
        v_function := v_signature::regprocedure;
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_proc AS procedure_state
            WHERE procedure_state.oid = v_function
              AND procedure_state.proconfig @>
                  ARRAY['TimeZone=UTC']::text[]
              AND procedure_state.proconfig @>
                  ARRAY['DateStyle=ISO, YMD']::text[]
        ) THEN
            RAISE EXCEPTION
                'function % lacks deterministic TimeZone/DateStyle',
                v_signature;
        END IF;
    END LOOP;
END
$deterministic_text_contract_boundary$;

DO $exact_conflict_gate_boundary$
DECLARE
    v_signature text;
    v_source text;
BEGIN
    FOREACH v_signature IN ARRAY ARRAY[
        'chain.payment_fact_has_conflict_v1(uuid,uuid,uuid)',
        'payments.process_finalized_tron_exact_matches_v1(integer)',
        'chain.process_pending_finality_for_matcher_v1(integer)',
        'payments.invoice_has_unrecorded_paid_reconciliation_v1(uuid)',
        'payments.process_paid_reconciliation_v1(integer)'
    ]::text[]
    LOOP
        v_source := lower(pg_catalog.pg_get_functiondef(
            v_signature::regprocedure
        ));
        IF position(
            'conflict_witness_impacts_transaction_v1'
            IN v_source
        ) = 0 OR position(
            'conflict_batch.chain_asset_id'
            IN v_source
        ) = 0 OR position(
            'conflict_batch.outcome_status'
            IN v_source
        ) = 0 OR position(
            '''recorded_conflict'''
            IN v_source
        ) = 0 OR position(
            'int8range('
            IN v_source
        ) = 0 OR position(
            '@>'
            IN v_source
        ) = 0 THEN
            RAISE EXCEPTION
                'V28/V29 conflict gate % lacks indexed exact-witness prefilter',
                v_signature;
        END IF;
    END LOOP;
END
$exact_conflict_gate_boundary$;

DO $reconciler_relation_boundary$
DECLARE
    v_table_owner oid := (
        SELECT oid
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_table_owner'
    );
    v_role text;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation_state
        WHERE relation_state.oid =
              'payments.payment_reconciliation_findings'::regclass
          AND relation_state.relowner = v_table_owner
          AND relation_state.relkind = 'r'
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation_state
        WHERE relation_state.oid =
              'chain.chain_finality_decision_policy_snapshots'::regclass
          AND relation_state.relowner = v_table_owner
          AND relation_state.relkind = 'r'
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation_state
        WHERE relation_state.oid =
              'payments.paid_reconciliation_scan_state'::regclass
          AND relation_state.relowner = v_table_owner
          AND relation_state.relkind = 'r'
    ) THEN
        RAISE EXCEPTION
            'V29 evidence or scan-state relations are missing or misowned';
    END IF;

    IF NOT has_table_privilege(
        'w2cpay_state_owner',
        'payments.payment_reconciliation_findings',
        'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner',
        'payments.payment_reconciliation_findings',
        'INSERT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'payments.payment_reconciliation_findings',
        'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner',
        'chain.chain_finality_decision_policy_snapshots',
        'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner',
        'chain.chain_finality_decision_policy_snapshots',
        'INSERT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'chain.chain_finality_decision_policy_snapshots',
        'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
    ) OR NOT has_table_privilege(
        'w2cpay_backup',
        'payments.payment_reconciliation_findings',
        'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_backup',
        'chain.chain_finality_decision_policy_snapshots',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_readonly',
        'payments.payment_reconciliation_findings',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_readonly',
        'chain.chain_finality_decision_policy_snapshots',
        'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner',
        'payments.paid_reconciliation_scan_state',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'payments.paid_reconciliation_scan_state',
        'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner',
        'payments.paid_reconciliation_scan_state',
        'last_paid_at',
        'UPDATE'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner',
        'payments.paid_reconciliation_scan_state',
        'last_invoice_id',
        'UPDATE'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner',
        'payments.paid_reconciliation_scan_state',
        'scan_through_paid_at',
        'UPDATE'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner',
        'payments.paid_reconciliation_scan_state',
        'scan_through_invoice_id',
        'UPDATE'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner',
        'payments.paid_reconciliation_scan_state',
        'scan_generation',
        'UPDATE'
    ) OR NOT has_column_privilege(
        'w2cpay_state_owner',
        'payments.paid_reconciliation_scan_state',
        'updated_at',
        'UPDATE'
    ) OR has_column_privilege(
        'w2cpay_state_owner',
        'payments.paid_reconciliation_scan_state',
        'singleton_id',
        'UPDATE'
    ) OR NOT has_table_privilege(
        'w2cpay_backup',
        'payments.paid_reconciliation_scan_state',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_readonly',
        'payments.paid_reconciliation_scan_state',
        'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner',
        'chain.chain_dual_discovery_block_observations',
        'SELECT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'chain.chain_dual_discovery_block_observations',
        'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
    ) THEN
        RAISE EXCEPTION
            'V29 evidence, scan-state, or conflict-observation ACL is unsafe';
    END IF;

    FOREACH v_role IN ARRAY ARRAY[
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_worker',
        'w2cpay_watcher',
        'w2cpay_rate_ingestor',
        'w2cpay_finality_attestor',
        'w2cpay_matcher',
        'w2cpay_readonly'
    ]::text[]
    LOOP
        IF has_table_privilege(
            v_role,
            'payments.payment_reconciliation_findings',
            'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
        ) OR has_table_privilege(
            v_role,
            'chain.chain_finality_decision_policy_snapshots',
            'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
        ) OR has_table_privilege(
            v_role,
            'payments.paid_reconciliation_scan_state',
            'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
        ) THEN
            RAISE EXCEPTION
                'runtime role % can access a private V29 relation',
                v_role;
        END IF;
    END LOOP;

    IF (
        SELECT count(*) <> 1
        FROM payments.paid_reconciliation_scan_state AS scan_state
        WHERE scan_state.singleton_id = 1
          AND scan_state.scan_generation >= 1
          AND (
              scan_state.last_paid_at IS NULL
          ) = (
              scan_state.last_invoice_id IS NULL
          )
          AND (
              scan_state.scan_through_paid_at IS NULL
          ) = (
              scan_state.scan_through_invoice_id IS NULL
          )
          AND (
              scan_state.last_paid_at IS NULL
              OR scan_state.scan_through_paid_at IS NOT NULL
          )
          AND (
              scan_state.last_paid_at IS NULL
              OR (
                  scan_state.last_paid_at,
                  scan_state.last_invoice_id
              ) <= (
                  scan_state.scan_through_paid_at,
                  scan_state.scan_through_invoice_id
              )
          )
    ) THEN
        RAISE EXCEPTION
            'V29 persisted reconciliation scan state is invalid';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'payments.payment_reconciliation_findings'::regclass
          AND constraint_state.contype = 'u'
          AND constraint_state.convalidated
          AND pg_catalog.pg_get_constraintdef(
              constraint_state.oid
          ) = 'UNIQUE (invoice_id, review_invoice_version)'
    ) THEN
        RAISE EXCEPTION
            'V29 invoice/version reconciliation uniqueness is missing';
    END IF;

    IF NOT (
        SELECT count(*) = 3
           AND count(*) FILTER (
                   WHERE constraint_state.contype = 'p'
               ) = 1
           AND count(*) FILTER (
                   WHERE constraint_state.contype = 'c'
               ) = 2
           AND bool_and(constraint_state.convalidated)
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'payments.paid_reconciliation_scan_state'::regclass
    ) OR NOT (
        SELECT count(*) = 7
           AND count(*) FILTER (
                   WHERE constraint_state.contype = 'p'
               ) = 1
           AND count(*) FILTER (
                   WHERE constraint_state.contype = 'u'
               ) = 1
           AND count(*) FILTER (
                   WHERE constraint_state.contype = 'f'
               ) = 2
           AND count(*) FILTER (
                   WHERE constraint_state.contype = 'c'
               ) = 3
           AND bool_and(constraint_state.convalidated)
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'chain.chain_finality_decision_policy_snapshots'::regclass
    ) THEN
        RAISE EXCEPTION
            'V29 scan-state or finality-snapshot constraints are incomplete';
    END IF;

    IF NOT (
        SELECT count(*) = 20
           AND count(*) FILTER (
                   WHERE constraint_state.contype = 'p'
               ) = 1
           AND count(*) FILTER (
                   WHERE constraint_state.contype = 'u'
               ) = 3
           AND count(*) FILTER (
                   WHERE constraint_state.contype = 'f'
               ) = 9
           AND count(*) FILTER (
                   WHERE constraint_state.contype = 'c'
               ) = 7
           AND count(*) FILTER (
                   WHERE constraint_state.conname IN (
                       'ck_payment_reconciliation_finding_type',
                       'ck_payment_reconciliation_versions',
                       'ck_payment_reconciliation_paid_outbox',
                       'ck_payment_reconciliation_money',
                       'ck_payment_reconciliation_hashes',
                       'ck_payment_reconciliation_evidence',
                       'ck_payment_reconciliation_time'
                   )
               ) = 7
           AND bool_and(constraint_state.convalidated)
        FROM pg_catalog.pg_constraint AS constraint_state
        WHERE constraint_state.conrelid =
              'payments.payment_reconciliation_findings'::regclass
    ) THEN
        RAISE EXCEPTION
            'V29 reconciliation finding constraints are incomplete';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_index AS index_state
        WHERE index_state.indexrelid =
              'payments.ix_paid_reconciliation_candidates'::regclass
          AND index_state.indisvalid
          AND index_state.indisready
          AND position(
              '(paid_at, id)'
              IN lower(pg_catalog.pg_get_indexdef(index_state.indexrelid))
          ) > 0
          AND position(
              'status'
              IN lower(pg_catalog.pg_get_expr(
                  index_state.indpred,
                  index_state.indrelid
              ))
          ) > 0
          AND position(
              'paid_at is not null'
              IN lower(pg_catalog.pg_get_expr(
                  index_state.indpred,
                  index_state.indrelid
              ))
          ) > 0
          AND position(
              'funding_outcome'
              IN lower(pg_catalog.pg_get_expr(
                  index_state.indpred,
                  index_state.indrelid
              ))
          ) > 0
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_index AS index_state
        WHERE index_state.indexrelid =
              'chain.ix_payment_reconciliation_conflict_block_range'::regclass
          AND index_state.indisvalid
          AND index_state.indisready
          AND position(
              'using gist'
              IN lower(pg_catalog.pg_get_indexdef(index_state.indexrelid))
          ) > 0
          AND position(
              'int8range(scan_from_block, scan_through_block'
              IN lower(pg_catalog.pg_get_indexdef(index_state.indexrelid))
          ) > 0
          AND position(
              'recorded_conflict'
              IN lower(pg_catalog.pg_get_expr(
                  index_state.indpred,
                  index_state.indrelid
              ))
          ) > 0
    ) THEN
        RAISE EXCEPTION
            'V29 bounded candidate or conflict-range index is unsafe';
    END IF;

    IF (
        SELECT count(*) <> 7
        FROM pg_catalog.pg_trigger AS trigger_state
        WHERE trigger_state.tgname IN (
            'trg_capture_finality_policy_snapshot',
            'trg_assert_finality_policy_snapshot',
            'trg_reject_finality_policy_snapshot_mutation',
            'trg_reject_finality_policy_snapshot_truncate',
            'trg_assert_paid_reconciliation_finding',
            'trg_reject_paid_reconciliation_finding_mutation',
            'trg_reject_paid_reconciliation_finding_truncate'
        )
          AND NOT trigger_state.tgisinternal
          AND trigger_state.tgenabled = 'O'
    ) THEN
        RAISE EXCEPTION
            'V29 evidence index or immutable triggers are missing';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM (
            VALUES
                (
                    'trg_capture_finality_policy_snapshot',
                    'chain.chain_finality_decisions'::regclass,
                    'chain.capture_finality_policy_snapshot_v1()'::regprocedure
                ),
                (
                    'trg_assert_finality_policy_snapshot',
                    'chain.chain_finality_decision_policy_snapshots'::regclass,
                    'chain.assert_finality_policy_snapshot_v1()'::regprocedure
                ),
                (
                    'trg_reject_finality_policy_snapshot_mutation',
                    'chain.chain_finality_decision_policy_snapshots'::regclass,
                    'chain.reject_finality_policy_snapshot_mutation_v1()'::regprocedure
                ),
                (
                    'trg_reject_finality_policy_snapshot_truncate',
                    'chain.chain_finality_decision_policy_snapshots'::regclass,
                    'chain.reject_finality_policy_snapshot_mutation_v1()'::regprocedure
                ),
                (
                    'trg_assert_paid_reconciliation_finding',
                    'payments.payment_reconciliation_findings'::regclass,
                    'payments.assert_paid_reconciliation_finding_v1()'::regprocedure
                ),
                (
                    'trg_reject_paid_reconciliation_finding_mutation',
                    'payments.payment_reconciliation_findings'::regclass,
                    'payments.reject_paid_reconciliation_finding_mutation_v1()'::regprocedure
                ),
                (
                    'trg_reject_paid_reconciliation_finding_truncate',
                    'payments.payment_reconciliation_findings'::regclass,
                    'payments.reject_paid_reconciliation_finding_mutation_v1()'::regprocedure
                )
        ) AS expected_trigger(trigger_name, relation_id, function_id)
        WHERE NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_trigger AS trigger_state
            WHERE trigger_state.tgname = expected_trigger.trigger_name
              AND trigger_state.tgrelid = expected_trigger.relation_id
              AND trigger_state.tgfoid = expected_trigger.function_id
              AND NOT trigger_state.tgisinternal
              AND trigger_state.tgenabled = 'O'
        )
    ) THEN
        RAISE EXCEPTION
            'V29 immutable trigger is bound to the wrong relation or function';
    END IF;

    IF (
        SELECT count(*) <> 2
        FROM pg_catalog.pg_trigger AS trigger_state
        WHERE trigger_state.tgname IN (
            'ct_assert_v28_invoice_funding',
            'ct_assert_paid_reconciliation_invoice'
        )
          AND NOT trigger_state.tgisinternal
          AND trigger_state.tgdeferrable
          AND trigger_state.tginitdeferred
          AND trigger_state.tgenabled = 'O'
    ) THEN
        RAISE EXCEPTION
            'V28/V29 funded-invoice guards are missing or unsafe';
    END IF;

    IF (
        SELECT count(*) <> 2
        FROM pg_catalog.pg_trigger AS trigger_state
        WHERE trigger_state.tgname IN (
            'ct_assert_manual_review_case_alignment',
            'ct_assert_invoice_review_case_alignment'
        )
          AND NOT trigger_state.tgisinternal
          AND trigger_state.tgdeferrable
          AND trigger_state.tginitdeferred
          AND trigger_state.tgenabled = 'O'
    ) OR (
        SELECT count(*) <> 6
        FROM pg_catalog.pg_trigger AS trigger_state
        WHERE trigger_state.tgname IN (
            'trg_guard_reconciled_manual_review_case',
            'trg_guard_paid_reconciliation_history',
            'trg_guard_paid_reconciliation_history_truncate',
            'trg_guard_paid_reconciliation_outbox',
            'trg_guard_paid_reconciliation_outbox_truncate',
            'trg_block_paid_reconciliation_auto_recovery'
        )
          AND NOT trigger_state.tgisinternal
          AND NOT trigger_state.tgdeferrable
          AND trigger_state.tgenabled = 'O'
    ) THEN
        RAISE EXCEPTION
            'V29 case, ledger, or auto-recovery guards are missing';
    END IF;
END
$reconciler_relation_boundary$;

DO $persisted_policy_snapshot_boundary$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM chain.chain_finality_decisions AS decision
        LEFT JOIN chain.chain_finality_decision_policy_snapshots
                  AS snapshot
          ON snapshot.finality_decision_id = decision.id
         AND snapshot.blockchain_transaction_id =
             decision.blockchain_transaction_id
        WHERE decision.status = 'SATISFIED'
          AND snapshot.finality_decision_id IS NULL
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_finality_decision_policy_snapshots AS snapshot
        LEFT JOIN chain.chain_finality_decisions AS decision
          ON decision.id = snapshot.finality_decision_id
         AND decision.blockchain_transaction_id =
             snapshot.blockchain_transaction_id
        LEFT JOIN chain.blockchain_transactions AS transaction_state
          ON transaction_state.id =
             snapshot.blockchain_transaction_id
        LEFT JOIN chain.chain_finality_policies AS current_policy
          ON current_policy.chain_asset_id = snapshot.chain_asset_id
        WHERE decision.id IS NULL
           OR transaction_state.id IS NULL
           OR decision.status <> 'SATISFIED'
           OR decision.decided_at IS DISTINCT FROM
              snapshot.decision_decided_at
           OR decision.policy_version <> snapshot.policy_version
           OR decision.required_independent_groups <>
              snapshot.required_independent_groups
           OR transaction_state.chain_asset_id <>
              snapshot.chain_asset_id
           OR snapshot.not_found_solidified_margin_blocks
              NOT BETWEEN 0 AND 1000
           OR snapshot.snapshot_basis NOT IN (
               'EXACT_POLICY_ROW',
               'CONSERVATIVE_V25_MAX'
           )
           OR (
               snapshot.snapshot_basis = 'CONSERVATIVE_V25_MAX'
               AND snapshot.not_found_solidified_margin_blocks <> 1000
           )
           OR (
               current_policy.chain_asset_id IS NOT NULL
               AND current_policy.policy_version = snapshot.policy_version
               AND current_policy.required_independent_groups =
                   snapshot.required_independent_groups
               AND (
                   snapshot.snapshot_basis <> 'EXACT_POLICY_ROW'
                   OR snapshot.not_found_solidified_margin_blocks <>
                      current_policy.not_found_solidified_margin_blocks
               )
           )
           OR snapshot.captured_at < snapshot.decision_decided_at
           OR snapshot.snapshot_sha256 IS DISTINCT FROM
              chain.compute_finality_policy_snapshot_sha256_v1(
                  snapshot.finality_decision_id,
                  snapshot.blockchain_transaction_id,
                  snapshot.chain_asset_id,
                  snapshot.policy_version,
                  snapshot.required_independent_groups,
                  snapshot.not_found_solidified_margin_blocks,
                  snapshot.snapshot_basis,
                  snapshot.decision_decided_at
              )
    ) THEN
        RAISE EXCEPTION
            'persisted finality policy snapshot is inconsistent';
    END IF;
END
$persisted_policy_snapshot_boundary$;

DO $persisted_reconciliation_boundary$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM payments.payment_reconciliation_findings AS finding
        LEFT JOIN payments.invoices AS invoice
          ON invoice.id = finding.invoice_id
        LEFT JOIN payments.payment_allocations AS allocation
          ON allocation.id = finding.allocation_id
         AND allocation.invoice_id = finding.invoice_id
         AND allocation.blockchain_transaction_id =
             finding.settlement_transaction_id
        LEFT JOIN payments.invoice_amount_reservations AS reservation
          ON reservation.id = allocation.reservation_id
         AND reservation.invoice_id = finding.invoice_id
        LEFT JOIN chain.blockchain_transactions AS settlement
          ON settlement.id = finding.settlement_transaction_id
         AND settlement.id = allocation.blockchain_transaction_id
        LEFT JOIN chain.chain_finality_decisions AS decision
          ON decision.id = allocation.finality_decision_id
         AND decision.blockchain_transaction_id = settlement.id
        LEFT JOIN payments.manual_review_cases AS review_case
          ON review_case.id = finding.manual_review_case_id
         AND review_case.invoice_id = finding.invoice_id
         AND review_case.merchant_id = invoice.merchant_id
         AND review_case.store_id = invoice.store_id
         AND review_case.transaction_id =
             finding.settlement_transaction_id
        WHERE invoice.id IS NULL
           OR allocation.id IS NULL
           OR reservation.id IS NULL
           OR settlement.id IS NULL
           OR decision.id IS NULL
           OR review_case.id IS NULL
           OR invoice.status <> 'MANUAL_REVIEW'
           OR NOT invoice.review_required
           OR invoice.invoice_version <
              finding.review_invoice_version
           OR invoice.invoice_version <> (
               SELECT max(chain_finding.review_invoice_version)
               FROM payments.payment_reconciliation_findings
                    AS chain_finding
               WHERE chain_finding.invoice_id = finding.invoice_id
           )
           OR review_case.status NOT IN ('OPEN', 'IN_PROGRESS')
           OR review_case.pending_chain_work IS DISTINCT FROM true
           OR review_case.watcher_safe_at IS NOT NULL
           OR review_case.risk_snapshot ->
              'fulfillment_hold_required'
              IS DISTINCT FROM 'true'::jsonb
           OR review_case.risk_snapshot ->>
              'delivery_uncertainty'
              IS DISTINCT FROM CASE
                  WHEN finding.paid_outbox_may_have_escaped
                  THEN 'REMOTE_DELIVERY_CANNOT_BE_EXCLUDED'
                  ELSE 'NO_DELIVERY_ATTEMPT_OBSERVED'
              END
           OR (
               finding.prior_status = 'PAID'
               AND (
                   review_case.risk_snapshot ->> 'finding_id'
                       IS DISTINCT FROM
                       finding.id::text
                   OR review_case.risk_snapshot ->> 'finding_type'
                       IS DISTINCT FROM
                       finding.finding_type
                   OR review_case.risk_snapshot ->>
                      'finding_fingerprint_sha256'
                       IS DISTINCT FROM
                       pg_catalog.encode(
                           finding.finding_fingerprint_sha256,
                           'hex'
                       )
                   OR review_case.risk_snapshot ->> 'evidence_sha256'
                       IS DISTINCT FROM
                       pg_catalog.encode(
                           finding.evidence_sha256,
                           'hex'
                       )
                   OR review_case.risk_snapshot ->> 'allocation_id'
                       IS DISTINCT FROM
                       finding.allocation_id::text
                   OR review_case.risk_snapshot ->>
                      'settlement_transaction_id'
                       IS DISTINCT FROM
                       finding.settlement_transaction_id::text
                   OR review_case.risk_snapshot ->>
                      'prior_paid_outbox_state'
                       IS DISTINCT FROM
                       finding.prior_paid_outbox_state
                   OR (
                       review_case.risk_snapshot ->>
                       'paid_outbox_may_have_escaped'
                      )::boolean IS DISTINCT FROM
                       finding.paid_outbox_may_have_escaped
               )
           )
           OR allocation.match_contract_version <> 1
           OR allocation.status <> 'CONFIRMED'
           OR allocation.match_method <> 'EXACT_AMOUNT'
           OR allocation.allocated_amount_atomic <>
              settlement.amount_atomic
           OR reservation.wallet_id <> invoice.wallet_id
           OR reservation.store_id <> invoice.store_id
           OR reservation.chain_asset_id <> invoice.chain_asset_id
           OR reservation.expected_amount_atomic <>
              invoice.expected_amount_atomic
           OR reservation.expires_at < invoice.expires_at
           OR reservation.reuse_after < invoice.matching_until
           OR reservation.reuse_after < invoice.reuse_after
           OR settlement.match_status <> 'ALLOCATED'
           OR settlement.transaction_status <> 'SUCCESS'
           OR settlement.confirmation_status <> 'CONFIRMED'
           OR settlement.finality_status <> 'SATISFIED'
           OR settlement.finality_decision_id IS DISTINCT FROM decision.id
           OR decision.status <> 'SATISFIED'
           OR invoice.paid_at IS NULL
           OR invoice.funding_outcome <> 'EXACT'
           OR invoice.chain_asset_id <> settlement.chain_asset_id
           OR invoice.payment_address_canonical <>
              settlement.to_address_canonical
           OR invoice.expected_amount_atomic <> settlement.amount_atomic
           OR invoice.received_amount_atomic <> settlement.amount_atomic
           OR invoice.confirmed_amount_atomic <> settlement.amount_atomic
           OR finding.prior_funding_outcome <> 'EXACT'
           OR finding.prior_received_payment_amount <>
              invoice.received_payment_amount
           OR finding.prior_confirmed_payment_amount <>
              invoice.confirmed_payment_amount
           OR finding.prior_received_amount_atomic <>
              invoice.received_amount_atomic
           OR finding.prior_confirmed_amount_atomic <>
              invoice.confirmed_amount_atomic
           OR finding.prior_detected_at IS DISTINCT FROM invoice.detected_at
           OR finding.prior_paid_at IS DISTINCT FROM invoice.paid_at
           OR finding.review_invoice_version <>
              finding.prior_invoice_version + 1
           OR NOT (
               (
                   finding.finding_type =
                       'LATE_FINALITY_CONTRADICTION'
                   AND finding.reason_code =
                       'V29_LATE_FINALITY_CONTRADICTION'
                   AND finding.trigger_transaction_id IS NULL
                   AND finding.trigger_attestation_id IS NOT NULL
                   AND finding.trigger_discovery_batch_id IS NULL
                   AND finding.trigger_conflict_witness_id IS NULL
               )
               OR (
                   finding.finding_type =
                       'CANONICAL_REORG_CONFLICT'
                   AND finding.reason_code =
                       'V29_CANONICAL_REORG_CONFLICT'
                   AND finding.trigger_transaction_id IS NULL
                   AND finding.trigger_attestation_id IS NULL
                   AND finding.trigger_discovery_batch_id IS NOT NULL
                   AND finding.trigger_conflict_witness_id IS NOT NULL
               )
               OR (
                   finding.finding_type =
                       'ADDITIONAL_EXACT_TRANSFER'
                   AND finding.reason_code =
                       'V29_ADDITIONAL_EXACT_TRANSFER'
                   AND finding.trigger_transaction_id IS NOT NULL
                   AND finding.trigger_attestation_id IS NULL
                   AND finding.trigger_discovery_batch_id IS NOT NULL
                   AND finding.trigger_conflict_witness_id IS NULL
               )
           )
           OR finding.evidence ->
              'fulfillment_hold_required'
              IS DISTINCT FROM 'true'::jsonb
           OR finding.evidence IS DISTINCT FROM
              payments.recompute_paid_reconciliation_evidence_v1(
                  finding.id
              )
           OR finding.evidence_sha256 IS DISTINCT FROM
              public.digest(
                  pg_catalog.convert_to(finding.evidence::text, 'UTF8'),
                  'sha256'
              )
           OR (
               SELECT count(*) <> 1
               FROM payments.invoice_status_history AS history
               WHERE history.invoice_id = finding.invoice_id
                 AND history.invoice_version =
                     finding.review_invoice_version
                 AND history.from_status = finding.prior_status
                 AND history.to_status = 'MANUAL_REVIEW'
                 AND history.cause_id = finding.id
                 AND history.actor_type = 'SYSTEM'
                 AND history.actor_user_id IS NULL
                 AND history.reason_code = finding.reason_code
                 AND history.reason IS NULL
                 AND history.cause_type = CASE
                     WHEN finding.finding_type =
                          'CANONICAL_REORG_CONFLICT'
                     THEN 'REORG'
                     ELSE 'CHAIN_EVENT'
                 END
                 AND history.snapshot ->
                     'fulfillment_hold_required'
                     IS NOT DISTINCT FROM 'true'::jsonb
                 AND history.snapshot ->>
                     'delivery_uncertainty'
                     IS NOT DISTINCT FROM CASE
                         WHEN finding.paid_outbox_may_have_escaped
                         THEN 'REMOTE_DELIVERY_CANNOT_BE_EXCLUDED'
                         ELSE 'NO_DELIVERY_ATTEMPT_OBSERVED'
                     END
                 AND history.snapshot =
                     payments.build_paid_reconciliation_history_v1(
                         finding.id
                     )
           )
           OR (
               SELECT count(*) <> 1
               FROM infra.outbox_events AS outbox
               WHERE outbox.aggregate_type = 'INVOICE'
                 AND outbox.aggregate_id = finding.invoice_id
                 AND outbox.aggregate_version =
                     finding.review_invoice_version
                 AND outbox.event_type = 'payment.manual_review'
                 AND outbox.payload ->
                     'fulfillment_hold_required'
                     IS NOT DISTINCT FROM 'true'::jsonb
                 AND outbox.payload ->>
                     'delivery_uncertainty'
                     IS NOT DISTINCT FROM CASE
                         WHEN finding.paid_outbox_may_have_escaped
                         THEN 'REMOTE_DELIVERY_CANNOT_BE_EXCLUDED'
                         ELSE 'NO_DELIVERY_ATTEMPT_OBSERVED'
                     END
                 AND outbox.payload =
                     payments.build_paid_reconciliation_outbox_v1(
                         finding.id
                     )
           )
    ) OR EXISTS (
        SELECT 1
        FROM payments.payment_reconciliation_findings AS finding
        WHERE finding.finding_type =
              'LATE_FINALITY_CONTRADICTION'
          AND (
              NOT EXISTS (
                  SELECT 1
                  FROM chain.chain_finality_attestations AS attestation
                  JOIN payments.payment_allocations AS allocation
                    ON allocation.id = finding.allocation_id
                   AND allocation.blockchain_transaction_id =
                       finding.settlement_transaction_id
                  JOIN chain.chain_finality_decisions AS decision
                    ON decision.id = allocation.finality_decision_id
                   AND decision.blockchain_transaction_id =
                       finding.settlement_transaction_id
                  JOIN chain.blockchain_transactions AS settlement
                    ON settlement.id =
                       finding.settlement_transaction_id
                  LEFT JOIN chain
                       .chain_finality_decision_policy_snapshots
                       AS snapshot
                    ON snapshot.finality_decision_id = decision.id
                   AND snapshot.blockchain_transaction_id =
                       settlement.id
                  WHERE attestation.id =
                        finding.trigger_attestation_id
                    AND attestation.blockchain_transaction_id =
                        finding.settlement_transaction_id
                    AND attestation.created_at >= decision.decided_at
                    AND (
                        (
                            attestation.observation_result = 'PRESENT'
                            AND (
                                attestation.receipt_success
                                    IS DISTINCT FROM true
                                OR attestation
                                    .event_fingerprint_sha256
                                    IS DISTINCT FROM decision
                                        .agreed_event_fingerprint_sha256
                            )
                        )
                        OR (
                            attestation.observation_result = 'NOT_FOUND'
                            AND snapshot.finality_decision_id IS NOT NULL
                            AND attestation.solidified_head_number >=
                                settlement.block_number
                            AND attestation.solidified_head_number -
                                settlement.block_number >=
                                snapshot
                                    .not_found_solidified_margin_blocks
                        )
                    )
              )
          )
    ) OR EXISTS (
        SELECT 1
        FROM payments.payment_reconciliation_findings AS finding
        WHERE finding.finding_type = 'CANONICAL_REORG_CONFLICT'
          AND NOT EXISTS (
              SELECT 1
              FROM chain.chain_dual_discovery_conflict_witnesses
                   AS witness
              WHERE witness.id =
                    finding.trigger_conflict_witness_id
                AND witness.batch_id =
                    finding.trigger_discovery_batch_id
                AND chain.conflict_witness_impacts_transaction_v1(
                    witness.id,
                    finding.settlement_transaction_id
                )
          )
    ) OR EXISTS (
        SELECT 1
        FROM payments.payment_reconciliation_findings AS finding
        JOIN payments.invoices AS invoice
          ON invoice.id = finding.invoice_id
        JOIN chain.blockchain_transactions AS settlement
          ON settlement.id = finding.settlement_transaction_id
        WHERE finding.finding_type = 'ADDITIONAL_EXACT_TRANSFER'
          AND NOT EXISTS (
              SELECT 1
              FROM chain.blockchain_transactions AS trigger_transaction
              JOIN chain.chain_dual_discovery_batches AS batch_state
                ON batch_state.batch_id =
                   finding.trigger_discovery_batch_id
               AND batch_state.chain_asset_id =
                   trigger_transaction.chain_asset_id
               AND batch_state.outcome_status = 'COMMITTED'
              JOIN chain.chain_dual_discovery_event_decisions
                   AS event_decision
                ON event_decision.batch_id = batch_state.batch_id
               AND event_decision.blockchain_transaction_id =
                   trigger_transaction.id
               AND event_decision.txid = trigger_transaction.txid
               AND event_decision.event_index =
                   trigger_transaction.event_index
               AND event_decision.observation_status = 'SHARED'
               AND event_decision.fact_fingerprint_sha256 =
                   trigger_transaction
                       .discovery_event_fingerprint_sha256
              WHERE trigger_transaction.id =
                    finding.trigger_transaction_id
                AND trigger_transaction.id <> settlement.id
                AND trigger_transaction.chain_asset_id =
                    invoice.chain_asset_id
                AND trigger_transaction.to_address_canonical =
                    invoice.payment_address_canonical
                AND trigger_transaction.amount_atomic =
                    invoice.expected_amount_atomic
                AND trigger_transaction.block_timestamp >=
                    invoice.created_at
                AND trigger_transaction.block_timestamp <=
                    invoice.matching_until
                AND trigger_transaction.discovery_contract_version = 2
                AND trigger_transaction.network = 'TRON'
                AND trigger_transaction.transaction_status = 'SUCCESS'
                AND NOT EXISTS (
                    SELECT 1
                    FROM payments.invoices AS other_invoice
                    JOIN payments.invoice_amount_reservations
                         AS other_reservation
                      ON other_reservation.invoice_id = other_invoice.id
                     AND other_reservation.wallet_id =
                         other_invoice.wallet_id
                     AND other_reservation.chain_asset_id =
                         other_invoice.chain_asset_id
                     AND other_reservation.expected_amount_atomic =
                         other_invoice.expected_amount_atomic
                    WHERE other_invoice.id <> invoice.id
                      AND other_invoice.wallet_id = invoice.wallet_id
                      AND other_invoice.chain_asset_id =
                          invoice.chain_asset_id
                      AND other_invoice.payment_address_canonical =
                          invoice.payment_address_canonical
                      AND other_invoice.expected_amount_atomic =
                          invoice.expected_amount_atomic
                      AND trigger_transaction.block_timestamp >=
                          other_invoice.created_at
                      AND trigger_transaction.block_timestamp <=
                          other_invoice.matching_until
                )
          )
    ) OR EXISTS (
        SELECT 1
        FROM (
            SELECT
                finding.invoice_id,
                finding.prior_status,
                finding.prior_invoice_version,
                finding.review_invoice_version,
                pg_catalog.row_number() OVER (
                    PARTITION BY finding.invoice_id
                    ORDER BY finding.review_invoice_version
                ) AS chain_position,
                pg_catalog.lag(finding.review_invoice_version) OVER (
                    PARTITION BY finding.invoice_id
                    ORDER BY finding.review_invoice_version
                ) AS previous_review_invoice_version
            FROM payments.payment_reconciliation_findings AS finding
        ) AS version_chain
        WHERE (
              version_chain.chain_position = 1
              AND version_chain.prior_status <> 'PAID'
          )
           OR (
              version_chain.chain_position > 1
              AND (
                  version_chain.prior_status <> 'MANUAL_REVIEW'
                  OR version_chain.prior_invoice_version
                     IS DISTINCT FROM
                     version_chain.previous_review_invoice_version
              )
          )
    ) OR EXISTS (
        SELECT 1
        FROM payments.payment_reconciliation_findings AS finding
        GROUP BY finding.invoice_id
        HAVING count(DISTINCT finding.manual_review_case_id) <> 1
            OR count(DISTINCT finding.allocation_id) <> 1
            OR count(DISTINCT finding.settlement_transaction_id) <> 1
            OR count(DISTINCT ROW(
                   finding.prior_paid_outbox_id,
                   finding.prior_paid_outbox_aggregate_version,
                   finding.prior_paid_outbox_state,
                   finding.prior_paid_outbox_attempt_count,
                   finding.prior_paid_outbox_available_at,
                   finding.prior_paid_outbox_locked_by,
                   finding.prior_paid_outbox_locked_until,
                   finding.prior_paid_outbox_last_error_code,
                   finding.prior_paid_outbox_published_at,
                   finding.paid_outbox_superseded_at,
                   finding.paid_outbox_may_have_escaped
               )) <> 1
            OR count(DISTINCT ROW(
                   finding.terminal_status_at,
                   finding.prior_funding_outcome,
                   finding.prior_received_payment_amount,
                   finding.prior_confirmed_payment_amount,
                   finding.prior_received_amount_atomic,
                   finding.prior_confirmed_amount_atomic,
                   finding.prior_detected_at,
                   finding.prior_paid_at
               )) <> 1
            OR min(finding.prior_paid_outbox_aggregate_version) <>
               min(finding.prior_invoice_version)
    ) OR EXISTS (
        SELECT 1
        FROM payments.payment_reconciliation_findings AS finding
        WHERE (
            SELECT count(*)
            FROM payments.manual_review_cases AS active_case
            WHERE active_case.invoice_id = finding.invoice_id
              AND active_case.status IN ('OPEN', 'IN_PROGRESS')
        ) <> 1
    ) OR EXISTS (
        SELECT 1
        FROM payments.payment_reconciliation_findings AS finding
        LEFT JOIN infra.outbox_events AS paid_outbox
          ON paid_outbox.id = finding.prior_paid_outbox_id
        WHERE paid_outbox.id IS NULL
           OR paid_outbox.aggregate_type <> 'INVOICE'
           OR paid_outbox.aggregate_id <> finding.invoice_id
           OR paid_outbox.aggregate_version <>
              finding.prior_paid_outbox_aggregate_version
           OR paid_outbox.event_type <> 'payment.paid'
           OR (
              finding.prior_paid_outbox_state = 'PUBLISHED'
              AND ROW(
                  paid_outbox.state,
                  paid_outbox.attempt_count,
                  paid_outbox.available_at,
                  paid_outbox.locked_by,
                  paid_outbox.locked_until,
                  paid_outbox.last_error_code,
                  paid_outbox.published_at
              ) IS DISTINCT FROM ROW(
                  finding.prior_paid_outbox_state,
                  finding.prior_paid_outbox_attempt_count,
                  finding.prior_paid_outbox_available_at,
                  finding.prior_paid_outbox_locked_by,
                  finding.prior_paid_outbox_locked_until,
                  finding.prior_paid_outbox_last_error_code,
                  finding.prior_paid_outbox_published_at
              )
           )
           OR (
              finding.prior_paid_outbox_state <> 'PUBLISHED'
              AND (
                  paid_outbox.state <> 'DEAD'
                  OR paid_outbox.attempt_count <>
                     finding.prior_paid_outbox_attempt_count
                  OR paid_outbox.available_at IS DISTINCT FROM
                     finding.paid_outbox_superseded_at
                  OR paid_outbox.locked_by IS NOT NULL
                  OR paid_outbox.locked_until IS NOT NULL
                  OR paid_outbox.last_error_code <>
                     'V29_SUPERSEDED_MANUAL_REVIEW'
                  OR paid_outbox.published_at IS NOT NULL
              )
           )
    ) THEN
        RAISE EXCEPTION
            'persisted V29 reconciliation evidence is inconsistent';
    END IF;
END
$persisted_reconciliation_boundary$;

COMMIT;

SELECT 'v29 Reconciler capability boundary passed' AS result;
