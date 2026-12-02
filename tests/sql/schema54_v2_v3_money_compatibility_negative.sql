\set ON_ERROR_STOP on
-- M56-G0 deny-only evidence for the known Schema54 V3-discovery/V1-money
-- incompatibility.  This file cannot approve, activate, or mutate a money
-- path.  Its only successful result is a deterministic description of the
-- current incompatibility, consumed by a candidate that still exits BLOCKED.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL TimeZone = 'UTC';
SET LOCAL DateStyle = 'ISO, YMD';
SET LOCAL client_encoding = 'UTF8';
SET LOCAL standard_conforming_strings = on;
SET LOCAL extra_float_digits = 3;

DO $environment_guard$
DECLARE
    schema_version_value bigint;
    schema_dirty_value boolean;
BEGIN
    IF pg_catalog.current_setting('server_version_num')::integer <> 160014 THEN
        RAISE EXCEPTION 'M56-G0 requires PostgreSQL 16.14 exactly';
    END IF;
    SELECT version, dirty
      INTO STRICT schema_version_value, schema_dirty_value
      FROM public.schema_migrations;
    IF schema_version_value IS DISTINCT FROM 54
       OR schema_dirty_value IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'M56-G0 requires exact clean Schema54';
    END IF;
    IF pg_catalog.pg_is_in_recovery() THEN
        RAISE EXCEPTION 'M56-G0 requires a disposable primary';
    END IF;
    IF pg_catalog.current_setting('transaction_read_only') <> 'on'
       OR pg_catalog.current_setting('transaction_isolation') <> 'repeatable read'
       OR pg_catalog.current_setting('search_path') <> 'pg_catalog'
       OR pg_catalog.current_setting('TimeZone') <> 'UTC'
       OR pg_catalog.current_setting('DateStyle') <> 'ISO, YMD'
       OR pg_catalog.current_setting('client_encoding') <> 'UTF8'
       OR pg_catalog.current_setting('standard_conforming_strings') <> 'on'
       OR pg_catalog.current_setting('extra_float_digits') <> '3' THEN
        RAISE EXCEPTION 'M56-G0 canonical transaction/GUC contract changed';
    END IF;
END
$environment_guard$;

DO $identity_guard$
DECLARE
    signature text;
    target oid;
    target_schema text;
    target_name text;
    overload_count integer;
    relation_name text;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'chain.approve_revoked_activation_impact_v1(uuid,text,text,bytea,bytea)',
        'chain.assert_activation_pair_for_money_path_v1(uuid,uuid,uuid,uuid)',
        'chain.bind_live_activation_provenance_v1()',
        'chain.bind_live_promotion_activation_v1()',
        'chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)',
        'chain.create_revoked_activation_impact_assessment_v1(uuid,bigint,bigint,text,bytea,bytea)',
        'chain.preview_revoked_activation_impact_v1(uuid,bigint,bigint)',
        'chain.process_pending_finality_for_matcher_v1(integer)',
        'fulfillment.acknowledge_v1(uuid,uuid,uuid,bigint,bigint,bigint,bytea,bytea,varchar,varchar,varchar,bigint,varchar,varchar,inet)',
        'fulfillment.bind_paid_delivery_v1()',
        'fulfillment.create_paid_hold_v1()',
        'fulfillment.sync_invoice_manual_review_v1()',
        'payments.assert_v28_invoice_funding_v1()',
        'payments.classify_cumulative_candidate_internal_v1(uuid)',
        'payments.invoice_has_competing_finalized_exact_transfer_v1(uuid,uuid)',
        'payments.process_finalized_tron_cumulative_matches_v2(integer)',
        'payments.process_finalized_tron_exact_matches_v1(integer)',
        'payments.process_paid_reconciliation_v1(integer)'
    ] LOOP
        target := pg_catalog.to_regprocedure(signature)::oid;
        IF target IS NULL THEN
            RAISE EXCEPTION 'M56-G0 primary function missing: %', signature;
        END IF;
        SELECT namespace_name.nspname, procedure_state.proname
          INTO STRICT target_schema, target_name
          FROM pg_catalog.pg_proc AS procedure_state
          JOIN pg_catalog.pg_namespace AS namespace_name
            ON namespace_name.oid = procedure_state.pronamespace
         WHERE procedure_state.oid = target;
        SELECT pg_catalog.count(*)::integer
          INTO overload_count
          FROM pg_catalog.pg_proc AS overload
          JOIN pg_catalog.pg_namespace AS overload_schema
            ON overload_schema.oid = overload.pronamespace
         WHERE overload_schema.nspname = target_schema
           AND overload.proname = target_name;
        IF overload_count <> 1 THEN
            RAISE EXCEPTION 'M56-G0 overload drift for %.%', target_schema, target_name;
        END IF;
    END LOOP;

    FOREACH relation_name IN ARRAY ARRAY[
        'chain.blockchain_transactions',
        'chain.chain_activation_impact_assessments_v1',
        'chain.chain_activation_impacted_invoices_v1',
        'chain.chain_activation_impacted_transactions_v1',
        'chain.chain_activation_provenance_candidates_v1',
        'chain.chain_discovery_aggregations_v3',
        'chain.chain_discovery_observations_v3',
        'chain.chain_discovery_promotions_v1',
        'chain.chain_discovery_transaction_provenance_v1',
        'chain.chain_dual_discovery_batches',
        'chain.chain_finality_decision_policy_snapshots',
        'chain.chain_finality_decisions',
        'chain.chain_finality_policies',
        'chain.chain_production_activation_attestations_v1',
        'fulfillment.holds',
        'infra.outbox_events',
        'payments.cumulative_payment_allocation_evidence_v2',
        'payments.invoice_amount_reservations',
        'payments.invoices',
        'payments.manual_review_cases',
        'payments.paid_reconciliation_scan_state',
        'payments.payment_allocations',
        'payments.payment_intents',
        'payments.payment_reconciliation_findings',
        'payments.v3_cumulative_allocation_evidence_v1',
        'wallet.wallets',
        'webhook.deliveries',
        'webhook.events'
    ] LOOP
        IF pg_catalog.to_regclass(relation_name) IS NULL THEN
            RAISE EXCEPTION 'M56-G0 relation/view missing: %', relation_name;
        END IF;
    END LOOP;
END
$identity_guard$;

DO $entrypoint_catalog_acl_guard$
DECLARE
    expected record;
    actual record;
BEGIN
    FOR expected IN
        SELECT *
          FROM (VALUES
            (
                'chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)'::text,
                'w2cpay_table_owner'::text,
                'TABLE(result_status text, result_inserted_count bigint, result_existing_count bigint, result_promoted_through_block bigint)'::text,
                'v'::"char",
                ARRAY['search_path=pg_catalog, chain, wallet, pg_temp']::text[],
                'w2cpay_discovery_promoter'::text
            ),
            (
                'chain.process_pending_finality_for_matcher_v1(integer)',
                'w2cpay_state_owner',
                'TABLE(evaluated bigint, satisfied bigint, pending bigint, conflict bigint)',
                'v'::"char",
                ARRAY[
                    'search_path=pg_catalog, chain, pg_temp',
                    'TimeZone=UTC',
                    'row_security=on'
                ]::text[],
                'w2cpay_matcher'
            ),
            (
                'payments.process_finalized_tron_exact_matches_v1(integer)',
                'w2cpay_state_owner',
                'TABLE(scanned bigint, matched bigint, skipped bigint)',
                'v'::"char",
                ARRAY[
                    'search_path=pg_catalog, payments, chain, wallet, infra, pg_temp',
                    'TimeZone=UTC',
                    'row_security=on'
                ]::text[],
                'w2cpay_matcher'
            ),
            (
                'payments.process_paid_reconciliation_v1(integer)',
                'w2cpay_state_owner',
                'TABLE(examined bigint, escalated bigint, appended bigint, skipped bigint)',
                'v'::"char",
                ARRAY[
                    'search_path=pg_catalog, payments, chain, infra, public, pg_temp',
                    'TimeZone=UTC',
                    'DateStyle=ISO, YMD',
                    'row_security=on'
                ]::text[],
                'w2cpay_reconciler'
            ),
            (
                'payments.process_finalized_tron_cumulative_matches_v2(integer)',
                'w2cpay_table_owner',
                'TABLE(scanned bigint, matched bigint, partial bigint, paid bigint, reviewed bigint, skipped bigint)',
                'v'::"char",
                ARRAY['search_path=pg_catalog, payments, pg_temp']::text[],
                NULL::text
            ),
            (
                'payments.classify_cumulative_candidate_internal_v1(uuid)',
                'w2cpay_table_owner',
                'TABLE(result_classification text, result_exact_candidates bigint, result_all_candidates bigint)',
                's'::"char",
                ARRAY[
                    'search_path=pg_catalog, payments, chain, wallet, pg_temp',
                    'TimeZone=UTC',
                    'row_security=on'
                ]::text[],
                NULL::text
            )
          ) AS contract(
              signature, owner_name, result_type, volatility,
              function_config, execute_role
          )
    LOOP
        SELECT owner_role.rolname AS owner_name,
               language_state.lanname AS language_name,
               procedure_state.prokind,
               procedure_state.proretset,
               procedure_state.prosecdef,
               procedure_state.proleakproof,
               procedure_state.proisstrict,
               procedure_state.provolatile,
               procedure_state.proparallel,
               procedure_state.pronargdefaults,
               procedure_state.provariadic,
               procedure_state.proconfig,
               pg_catalog.pg_get_function_result(procedure_state.oid) AS result_type,
               procedure_state.proacl,
               procedure_state.proowner,
               procedure_state.oid
          INTO STRICT actual
          FROM pg_catalog.pg_proc AS procedure_state
          JOIN pg_catalog.pg_roles AS owner_role
            ON owner_role.oid = procedure_state.proowner
          JOIN pg_catalog.pg_language AS language_state
            ON language_state.oid = procedure_state.prolang
         WHERE procedure_state.oid = pg_catalog.to_regprocedure(expected.signature);

        IF actual.owner_name <> expected.owner_name
           OR actual.language_name <> 'plpgsql'
           OR actual.prokind <> 'f'
           OR NOT actual.proretset
           OR NOT actual.prosecdef
           OR actual.proleakproof
           OR actual.proisstrict
           OR actual.provolatile <> expected.volatility
           OR actual.proparallel <> 'u'
           OR actual.pronargdefaults <> 0
           OR actual.provariadic <> 0
           OR actual.proconfig IS DISTINCT FROM expected.function_config
           OR actual.result_type <> expected.result_type THEN
            RAISE EXCEPTION
                'M56-G0 entrypoint catalog contract drift: %',
                expected.signature;
        END IF;

        IF EXISTS (
            SELECT 1
              FROM pg_catalog.aclexplode(
                  COALESCE(
                      actual.proacl,
                      pg_catalog.acldefault('f', actual.proowner)
                  )
              ) AS acl_state
              LEFT JOIN pg_catalog.pg_roles AS grantee_role
                ON grantee_role.oid = acl_state.grantee
             WHERE acl_state.privilege_type <> 'EXECUTE'
                OR COALESCE(grantee_role.rolname, 'PUBLIC')
                   NOT IN (
                       expected.owner_name,
                       COALESCE(expected.execute_role, expected.owner_name)
                   )
                OR (
                    COALESCE(grantee_role.rolname, 'PUBLIC') <>
                    expected.owner_name
                    AND acl_state.is_grantable
                )
        ) OR pg_catalog.has_function_privilege(
            'public', expected.signature, 'EXECUTE'
        ) OR (
            expected.execute_role IS NOT NULL
            AND NOT pg_catalog.has_function_privilege(
                expected.execute_role, expected.signature, 'EXECUTE'
            )
        ) THEN
            RAISE EXCEPTION
                'M56-G0 entrypoint ACL contract drift: %',
                expected.signature;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1
          FROM (VALUES
              ('payments.cumulative_payment_allocation_evidence_v2'::text),
              ('payments.v3_cumulative_allocation_evidence_v1')
          ) AS expected_view(relation_name)
          JOIN pg_catalog.pg_class AS view_state
            ON view_state.oid = pg_catalog.to_regclass(expected_view.relation_name)
          JOIN pg_catalog.pg_roles AS owner_role
            ON owner_role.oid = view_state.relowner
         WHERE view_state.relkind <> 'v'
            OR owner_role.rolname <> 'w2cpay_table_owner'
            OR view_state.reloptions IS NULL
            OR NOT view_state.reloptions @>
                   ARRAY['security_barrier=true']::text[]
            OR NOT pg_catalog.has_table_privilege(
                   'w2cpay_backup', expected_view.relation_name, 'SELECT'
               )
            OR pg_catalog.has_table_privilege(
                   'public', expected_view.relation_name, 'SELECT'
               )
            OR EXISTS (
                SELECT 1
                  FROM pg_catalog.aclexplode(
                      COALESCE(
                          view_state.relacl,
                          pg_catalog.acldefault('r', view_state.relowner)
                      )
                  ) AS acl_state
                  LEFT JOIN pg_catalog.pg_roles AS grantee_role
                    ON grantee_role.oid = acl_state.grantee
                 WHERE COALESCE(grantee_role.rolname, 'PUBLIC') <>
                       'w2cpay_table_owner'
                   AND (
                       COALESCE(grantee_role.rolname, 'PUBLIC') <>
                       'w2cpay_backup'
                       OR acl_state.privilege_type <> 'SELECT'
                       OR acl_state.is_grantable
                   )
            )
            OR EXISTS (
                SELECT 1
                  FROM pg_catalog.pg_attribute AS attribute_state
                  CROSS JOIN LATERAL pg_catalog.aclexplode(
                      attribute_state.attacl
                  ) AS column_acl
                  LEFT JOIN pg_catalog.pg_roles AS grantee_role
                    ON grantee_role.oid = column_acl.grantee
                 WHERE attribute_state.attrelid = view_state.oid
                   AND attribute_state.attnum > 0
                   AND NOT attribute_state.attisdropped
                   AND (
                       column_acl.privilege_type <> 'SELECT'
                       OR COALESCE(grantee_role.rolname, 'PUBLIC')
                          NOT IN ('w2cpay_table_owner', 'w2cpay_backup')
                       OR (
                           COALESCE(grantee_role.rolname, 'PUBLIC') <>
                           'w2cpay_table_owner'
                           AND column_acl.is_grantable
                       )
                   )
            )
    ) THEN
        RAISE EXCEPTION 'M56-G0 M52/M54 evidence view owner/ACL drift';
    END IF;
END
$entrypoint_catalog_acl_guard$;

DO $trigger_and_topology_guard$
DECLARE
    identity text;
    separator integer;
    relation_name text;
    object_name text;
BEGIN
    FOREACH identity IN ARRAY ARRAY[
        'chain.blockchain_transactions|ct_assert_v28_transaction_allocation',
        'chain.chain_discovery_promotions_v1|bind_live_promotion_activation',
        'chain.chain_discovery_transaction_provenance_v1|bind_live_activation_provenance',
        'chain.chain_discovery_transaction_provenance_v1|discovery_transaction_provenance_immutable',
        'chain.chain_discovery_transaction_provenance_v1|discovery_transaction_provenance_no_truncate',
        'infra.outbox_events|contained_paid_outbox_fence',
        'infra.outbox_events|contained_paid_outbox_no_truncate',
        'payments.invoices|ct_assert_v28_invoice_funding',
        'payments.invoices|trg_invoice_create_fulfillment_hold',
        'payments.invoices|trg_invoice_sync_fulfillment_manual_review',
        'payments.payment_allocations|ct_assert_v28_payment_allocation',
        'webhook.deliveries|contained_paid_delivery_fence',
        'webhook.deliveries|contained_paid_delivery_no_truncate',
        'webhook.deliveries|trg_webhook_delivery_bind_fulfillment_hold'
    ] LOOP
        separator := pg_catalog.strpos(identity, '|');
        relation_name := pg_catalog.substr(identity, 1, separator - 1);
        object_name := pg_catalog.substr(identity, separator + 1);
        IF NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_trigger AS trigger_state
             WHERE trigger_state.tgrelid = pg_catalog.to_regclass(relation_name)
               AND trigger_state.tgname = object_name
               AND NOT trigger_state.tgisinternal
               AND trigger_state.tgenabled = 'O'
        ) THEN
            RAISE EXCEPTION 'M56-G0 trigger missing or disabled: %', identity;
        END IF;
    END LOOP;

    FOREACH identity IN ARRAY ARRAY[
        'chain.chain_discovery_promotions_v1|uq_discovery_promotion_id_activation',
        'chain.chain_discovery_promotions_v1|uq_discovery_promotion_id_aggregation',
        'chain.chain_discovery_transaction_provenance_v1|uq_discovery_provenance_activation_transaction',
        'payments.payment_allocations|ck_payment_allocation_v28_v2_v3_evidence',
        'payments.payment_allocations|fk_allocation_v3_activation',
        'payments.payment_allocations|fk_allocation_v3_promotion',
        'payments.payment_allocations|fk_allocation_v3_promotion_activation',
        'payments.payment_allocations|fk_allocation_v3_promotion_aggregation',
        'payments.payment_allocations|fk_allocation_v3_provenance',
        'payments.payment_allocations|fk_allocation_v3_provenance_activation',
        'payments.payment_allocations|fk_allocation_v3_provenance_aggregation'
    ] LOOP
        separator := pg_catalog.strpos(identity, '|');
        relation_name := pg_catalog.substr(identity, 1, separator - 1);
        object_name := pg_catalog.substr(identity, separator + 1);
        IF NOT EXISTS (
            SELECT 1
              FROM pg_catalog.pg_constraint AS constraint_state
             WHERE constraint_state.conrelid = pg_catalog.to_regclass(relation_name)
               AND constraint_state.conname = object_name
               AND constraint_state.convalidated
        ) THEN
            RAISE EXCEPTION 'M56-G0 M54 constraint missing/unvalidated: %', identity;
        END IF;
    END LOOP;

    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class
         WHERE oid = 'payments.cumulative_payment_allocation_evidence_v2'::regclass
           AND relkind = 'v'
           AND reloptions @> ARRAY['security_barrier=true']::text[]
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class
         WHERE oid = 'payments.v3_cumulative_allocation_evidence_v1'::regclass
           AND relkind = 'v'
           AND reloptions @> ARRAY['security_barrier=true']::text[]
    ) THEN
        RAISE EXCEPTION 'M56-G0 M54 evidence view contract drift';
    END IF;

    IF (
        SELECT pg_catalog.count(*)
          FROM pg_catalog.pg_attribute
         WHERE attrelid = 'payments.payment_allocations'::regclass
           AND attname IN (
               'discovery_evidence_contract_version',
               'discovery_provenance_transaction_id',
               'discovery_aggregation_id',
               'discovery_promotion_id',
               'activation_attestation_id'
           )
           AND attnum > 0
           AND NOT attisdropped
    ) <> 5 THEN
        RAISE EXCEPTION 'M56-G0 M54 allocation provenance columns drifted';
    END IF;
END
$trigger_and_topology_guard$;

DO $money_semantics_guard$
DECLARE
    promoter_definition text;
    finality_definition text;
    matcher_definition text;
    competing_definition text;
    invoice_assertion_definition text;
    reconciler_definition text;
    hold_definition text;
    containment_definition text;
    classifier_definition text;
    stub_message text;
    stub_returned boolean := false;
    denied_role text;
    stub_owner text;
BEGIN
    promoter_definition := pg_catalog.regexp_replace(
        pg_catalog.pg_get_functiondef(
            'chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)'::regprocedure
        ), E'\\s+', '', 'g');
    finality_definition := pg_catalog.regexp_replace(
        pg_catalog.pg_get_functiondef(
            'chain.process_pending_finality_for_matcher_v1(integer)'::regprocedure
        ), E'\\s+', '', 'g');
    matcher_definition := pg_catalog.regexp_replace(
        pg_catalog.pg_get_functiondef(
            'payments.process_finalized_tron_exact_matches_v1(integer)'::regprocedure
        ), E'\\s+', '', 'g');
    competing_definition := pg_catalog.regexp_replace(
        pg_catalog.pg_get_functiondef(
            'payments.invoice_has_competing_finalized_exact_transfer_v1(uuid,uuid)'::regprocedure
        ), E'\\s+', '', 'g');
    invoice_assertion_definition := pg_catalog.regexp_replace(
        pg_catalog.pg_get_functiondef(
            'payments.assert_v28_invoice_funding_v1()'::regprocedure
        ), E'\\s+', '', 'g');
    reconciler_definition := pg_catalog.regexp_replace(
        pg_catalog.pg_get_functiondef(
            'payments.process_paid_reconciliation_v1(integer)'::regprocedure
        ), E'\\s+', '', 'g');
    hold_definition := pg_catalog.regexp_replace(
        pg_catalog.pg_get_functiondef(
            'fulfillment.create_paid_hold_v1()'::regprocedure
        ), E'\\s+', '', 'g');
    containment_definition := pg_catalog.regexp_replace(
        pg_catalog.pg_get_functiondef(
            'chain.preview_revoked_activation_impact_v1(uuid,bigint,bigint)'::regprocedure
        ), E'\\s+', '', 'g');
    classifier_definition := pg_catalog.regexp_replace(
        pg_catalog.pg_get_functiondef(
            'payments.classify_cumulative_candidate_internal_v1(uuid)'::regprocedure
        ), E'\\s+', '', 'g');

    IF pg_catalog.strpos(
        promoter_definition,
        'jsonb_build_object(''discovery_contract_version'',3'
    ) = 0 THEN
        RAISE EXCEPTION 'M38 no longer proves a V3 discovery producer';
    END IF;
    IF pg_catalog.strpos(
        finality_definition,
        'transaction_state.discovery_contract_version=2'
    ) = 0 OR pg_catalog.strpos(
        finality_definition,
        'transaction_state.discovery_contract_version=3'
    ) > 0 THEN
        RAISE EXCEPTION 'M28 pending-finality version semantics drifted';
    END IF;
    IF pg_catalog.strpos(
        matcher_definition,
        'transaction_state.discovery_contract_version=2'
    ) = 0 OR pg_catalog.strpos(
        matcher_definition,
        'transaction_state.discovery_contract_version=3'
    ) > 0 OR pg_catalog.strpos(
        competing_definition,
        'competing.discovery_contract_version=2'
    ) = 0 OR pg_catalog.strpos(
        invoice_assertion_definition,
        'allocation.match_contract_version=1'
    ) = 0 THEN
        RAISE EXCEPTION 'M28 V2/V1 exact-money semantics drifted';
    END IF;
    IF pg_catalog.strpos(
        reconciler_definition,
        'allocation.match_contract_version=1'
    ) = 0 OR pg_catalog.strpos(
        reconciler_definition,
        'competing.discovery_contract_version=2'
    ) = 0 OR pg_catalog.strpos(
        reconciler_definition,
        'competing.discovery_contract_version=3'
    ) > 0 THEN
        RAISE EXCEPTION 'M29 V1/V2 reconciliation semantics drifted';
    END IF;
    IF pg_catalog.strpos(hold_definition, 'IFNEW.status<>''PAID''THENRETURNNEW;ENDIF;') = 0 THEN
        RAISE EXCEPTION 'M34 paid hold boundary drifted';
    END IF;
    IF pg_catalog.strpos(
        containment_definition,
        'JOINpayments.payment_allocationspaONpa.blockchain_transaction_id=x.id'
    ) = 0 THEN
        RAISE EXCEPTION 'M45 allocation bridge semantics drifted';
    END IF;
    IF pg_catalog.strpos(classifier_definition, 't.discovery_contract_version<>2') = 0
       OR pg_catalog.strpos(classifier_definition, 't.discovery_contract_version<>3') > 0 THEN
        RAISE EXCEPTION 'M53 V2-only classifier semantics drifted';
    END IF;

    IF pg_catalog.to_regprocedure(
        'payments.process_paid_reconciliation_v2(uuid,integer)'
    ) IS NOT NULL OR EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc AS procedure_state
          JOIN pg_catalog.pg_namespace AS namespace_name
            ON namespace_name.oid = procedure_state.pronamespace
         WHERE namespace_name.nspname = 'payments'
           AND procedure_state.proname = 'process_paid_reconciliation_v2'
    ) THEN
        RAISE EXCEPTION 'M29 V2 is no longer absent; Schema54 ABI is stale';
    END IF;
    IF (
        SELECT pg_catalog.count(*)
          FROM pg_catalog.pg_proc AS procedure_state
          JOIN pg_catalog.pg_namespace AS namespace_name
            ON namespace_name.oid = procedure_state.pronamespace
         WHERE namespace_name.nspname = 'payments'
           AND procedure_state.proname LIKE 'process_finalized_tron_cumulative_matches%'
    ) <> 1 THEN
        RAISE EXCEPTION 'cumulative writer name/overload surface drifted';
    END IF;

    SELECT owner_role.rolname
      INTO STRICT stub_owner
      FROM pg_catalog.pg_proc AS procedure_state
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid = procedure_state.proowner
     WHERE procedure_state.oid =
           'payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure;
    IF stub_owner <> 'w2cpay_table_owner' THEN
        RAISE EXCEPTION 'M52 stub owner drifted';
    END IF;
    FOREACH denied_role IN ARRAY ARRAY[
        'public', 'w2cpay_api', 'w2cpay_backup', 'w2cpay_finality_attestor',
        'w2cpay_matcher', 'w2cpay_readonly', 'w2cpay_reconciler',
        'w2cpay_watcher', 'w2cpay_worker'
    ] LOOP
        IF pg_catalog.has_function_privilege(
            denied_role,
            'payments.process_finalized_tron_cumulative_matches_v2(integer)',
            'EXECUTE'
        ) THEN
            RAISE EXCEPTION 'M52 stub EXECUTE widened to %', denied_role;
        END IF;
    END LOOP;
    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_roles AS login_role
         WHERE login_role.rolcanlogin
           AND NOT login_role.rolsuper
           AND (
               pg_catalog.pg_has_role(
                   login_role.rolname,
                   'w2cpay_table_owner',
                   'MEMBER'
               )
               OR pg_catalog.has_function_privilege(
                   login_role.rolname,
                   'payments.process_finalized_tron_cumulative_matches_v2(integer)',
                   'EXECUTE'
               )
           )
    ) THEN
        RAISE EXCEPTION
            'M52 owner/EXECUTE is reachable by a non-superuser LOGIN';
    END IF;

    BEGIN
        PERFORM *
          FROM payments.process_finalized_tron_cumulative_matches_v2(1);
        stub_returned := true;
    EXCEPTION WHEN SQLSTATE '55000' THEN
        GET STACKED DIAGNOSTICS stub_message = MESSAGE_TEXT;
        IF stub_message <> 'M52 cumulative matcher capability is not activated' THEN
            RAISE EXCEPTION 'M52 stub 55000 message drifted';
        END IF;
    END;
    IF stub_returned THEN
        RAISE EXCEPTION 'M52 cumulative matcher unexpectedly returned';
    END IF;
    IF EXISTS (
        SELECT 1 FROM payments.payment_allocations
         WHERE match_contract_version = 2
            OR discovery_evidence_contract_version = 3
    ) THEN
        RAISE EXCEPTION 'disposable Schema54 contains cumulative/V3 allocations';
    END IF;
END
$money_semantics_guard$;

WITH
groups(component, digest_key) AS (VALUES
    ('M28_FINALITY_V1'::text, 'M28_FINALITY_V1.catalog_sha256'::text),
    ('M28_MATCHER_V1', 'M28_MATCHER_V1.catalog_sha256'),
    ('M29_RECONCILER_V1', 'M29_RECONCILER_V1.catalog_sha256'),
    ('M34_FULFILLMENT_V1', 'M34_FULFILLMENT_V1.catalog_sha256'),
    ('M38_PROMOTER_V3', 'M38_PROMOTER_V3.catalog_sha256'),
    ('M44_ACTIVATION_PROVENANCE_V1', 'M44_ACTIVATION_PROVENANCE_V1.catalog_sha256'),
    ('M45_CONTAINMENT_V1', 'M45_CONTAINMENT_V1.catalog_sha256'),
    ('M52_STUB', 'M52_STUB.catalog_sha256'),
    ('M53_CLASSIFIER_V2', 'M53_CLASSIFIER_V2.catalog_sha256'),
    ('M54_TOPOLOGY', 'M54_TOPOLOGY.catalog_sha256')
),
expected_functions(component, signature, member) AS (VALUES
    ('M45_CONTAINMENT_V1'::text, 'chain.approve_revoked_activation_impact_v1(uuid,text,text,bytea,bytea)'::text, 'FUNCTION|chain.approve_revoked_activation_impact_v1(uuid,text,text,bytea,bytea)'::text),
    ('M44_ACTIVATION_PROVENANCE_V1', 'chain.assert_activation_pair_for_money_path_v1(uuid,uuid,uuid,uuid)', 'FUNCTION|chain.assert_activation_pair_for_money_path_v1(uuid,uuid,uuid,uuid)'),
    ('M44_ACTIVATION_PROVENANCE_V1', 'chain.bind_live_activation_provenance_v1()', 'FUNCTION|chain.bind_live_activation_provenance_v1()'),
    ('M44_ACTIVATION_PROVENANCE_V1', 'chain.bind_live_promotion_activation_v1()', 'FUNCTION|chain.bind_live_promotion_activation_v1()'),
    ('M38_PROMOTER_V3', 'chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)', 'FUNCTION|chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)'),
    ('M45_CONTAINMENT_V1', 'chain.create_revoked_activation_impact_assessment_v1(uuid,bigint,bigint,text,bytea,bytea)', 'FUNCTION|chain.create_revoked_activation_impact_assessment_v1(uuid,bigint,bigint,text,bytea,bytea)'),
    ('M45_CONTAINMENT_V1', 'chain.preview_revoked_activation_impact_v1(uuid,bigint,bigint)', 'FUNCTION|chain.preview_revoked_activation_impact_v1(uuid,bigint,bigint)'),
    ('M28_FINALITY_V1', 'chain.process_pending_finality_for_matcher_v1(integer)', 'FUNCTION|chain.process_pending_finality_for_matcher_v1(integer)'),
    ('M34_FULFILLMENT_V1', 'fulfillment.acknowledge_v1(uuid,uuid,uuid,bigint,bigint,bigint,bytea,bytea,varchar,varchar,varchar,bigint,varchar,varchar,inet)', 'FUNCTION|fulfillment.acknowledge_v1(uuid,uuid,uuid,bigint,bigint,bigint,bytea,bytea,varchar,varchar,varchar,bigint,varchar,varchar,inet)'),
    ('M34_FULFILLMENT_V1', 'fulfillment.bind_paid_delivery_v1()', 'FUNCTION|fulfillment.bind_paid_delivery_v1()'),
    ('M34_FULFILLMENT_V1', 'fulfillment.create_paid_hold_v1()', 'FUNCTION|fulfillment.create_paid_hold_v1()'),
    ('M34_FULFILLMENT_V1', 'fulfillment.sync_invoice_manual_review_v1()', 'FUNCTION|fulfillment.sync_invoice_manual_review_v1()'),
    ('M28_MATCHER_V1', 'payments.assert_v28_invoice_funding_v1()', 'FUNCTION|payments.assert_v28_invoice_funding_v1()'),
    ('M53_CLASSIFIER_V2', 'payments.classify_cumulative_candidate_internal_v1(uuid)', 'FUNCTION|payments.classify_cumulative_candidate_internal_v1(uuid)'),
    ('M28_MATCHER_V1', 'payments.invoice_has_competing_finalized_exact_transfer_v1(uuid,uuid)', 'FUNCTION|payments.invoice_has_competing_finalized_exact_transfer_v1(uuid,uuid)'),
    ('M52_STUB', 'payments.process_finalized_tron_cumulative_matches_v2(integer)', 'FUNCTION|payments.process_finalized_tron_cumulative_matches_v2(integer)'),
    ('M28_MATCHER_V1', 'payments.process_finalized_tron_exact_matches_v1(integer)', 'FUNCTION|payments.process_finalized_tron_exact_matches_v1(integer)'),
    ('M29_RECONCILER_V1', 'payments.process_paid_reconciliation_v1(integer)', 'FUNCTION|payments.process_paid_reconciliation_v1(integer)')
),
expected_relations(component, relation_name) AS (VALUES
    ('M38_PROMOTER_V3'::text, 'chain.blockchain_transactions'::text),
    ('M38_PROMOTER_V3', 'chain.chain_discovery_aggregations_v3'),
    ('M38_PROMOTER_V3', 'chain.chain_discovery_observations_v3'),
    ('M38_PROMOTER_V3', 'chain.chain_discovery_promotions_v1'),
    ('M38_PROMOTER_V3', 'chain.chain_discovery_transaction_provenance_v1'),
    ('M44_ACTIVATION_PROVENANCE_V1', 'chain.chain_activation_provenance_candidates_v1'),
    ('M44_ACTIVATION_PROVENANCE_V1', 'chain.chain_discovery_promotions_v1'),
    ('M44_ACTIVATION_PROVENANCE_V1', 'chain.chain_discovery_transaction_provenance_v1'),
    ('M44_ACTIVATION_PROVENANCE_V1', 'chain.chain_production_activation_attestations_v1'),
    ('M28_FINALITY_V1', 'chain.blockchain_transactions'),
    ('M28_FINALITY_V1', 'chain.chain_finality_decisions'),
    ('M28_FINALITY_V1', 'chain.chain_finality_policies'),
    ('M28_MATCHER_V1', 'chain.blockchain_transactions'),
    ('M28_MATCHER_V1', 'chain.chain_dual_discovery_batches'),
    ('M28_MATCHER_V1', 'payments.invoice_amount_reservations'),
    ('M28_MATCHER_V1', 'payments.invoices'),
    ('M28_MATCHER_V1', 'payments.payment_allocations'),
    ('M29_RECONCILER_V1', 'chain.chain_finality_decision_policy_snapshots'),
    ('M29_RECONCILER_V1', 'payments.invoices'),
    ('M29_RECONCILER_V1', 'payments.manual_review_cases'),
    ('M29_RECONCILER_V1', 'payments.paid_reconciliation_scan_state'),
    ('M29_RECONCILER_V1', 'payments.payment_allocations'),
    ('M29_RECONCILER_V1', 'payments.payment_reconciliation_findings'),
    ('M29_RECONCILER_V1', 'infra.outbox_events'),
    ('M34_FULFILLMENT_V1', 'fulfillment.holds'),
    ('M34_FULFILLMENT_V1', 'payments.invoices'),
    ('M34_FULFILLMENT_V1', 'webhook.deliveries'),
    ('M34_FULFILLMENT_V1', 'webhook.events'),
    ('M45_CONTAINMENT_V1', 'chain.chain_activation_impact_assessments_v1'),
    ('M45_CONTAINMENT_V1', 'chain.chain_activation_impacted_invoices_v1'),
    ('M45_CONTAINMENT_V1', 'chain.chain_activation_impacted_transactions_v1'),
    ('M45_CONTAINMENT_V1', 'chain.chain_discovery_transaction_provenance_v1'),
    ('M45_CONTAINMENT_V1', 'fulfillment.holds'),
    ('M45_CONTAINMENT_V1', 'infra.outbox_events'),
    ('M45_CONTAINMENT_V1', 'payments.payment_allocations'),
    ('M45_CONTAINMENT_V1', 'webhook.deliveries'),
    ('M52_STUB', 'payments.cumulative_payment_allocation_evidence_v2'),
    ('M52_STUB', 'payments.payment_allocations'),
    ('M53_CLASSIFIER_V2', 'chain.blockchain_transactions'),
    ('M53_CLASSIFIER_V2', 'payments.invoice_amount_reservations'),
    ('M53_CLASSIFIER_V2', 'payments.invoices'),
    ('M53_CLASSIFIER_V2', 'payments.payment_intents'),
    ('M53_CLASSIFIER_V2', 'wallet.wallets'),
    ('M54_TOPOLOGY', 'chain.chain_discovery_promotions_v1'),
    ('M54_TOPOLOGY', 'chain.chain_discovery_transaction_provenance_v1'),
    ('M54_TOPOLOGY', 'payments.cumulative_payment_allocation_evidence_v2'),
    ('M54_TOPOLOGY', 'payments.payment_allocations'),
    ('M54_TOPOLOGY', 'payments.v3_cumulative_allocation_evidence_v1')
),
function_documents AS (
    SELECT expected.component, expected.signature, expected.member,
           pg_catalog.jsonb_build_object(
               'identity_arguments', pg_catalog.pg_get_function_identity_arguments(procedure_state.oid),
               'result', pg_catalog.pg_get_function_result(procedure_state.oid),
               'owner', owner_role.rolname,
               'language', language_state.lanname,
               'kind', procedure_state.prokind,
               'returns_set', procedure_state.proretset,
               'security_definer', procedure_state.prosecdef,
               'leakproof', procedure_state.proleakproof,
               'strict', procedure_state.proisstrict,
               'volatility', procedure_state.provolatile,
               'parallel', procedure_state.proparallel,
               'config', procedure_state.proconfig,
               'definition', pg_catalog.pg_get_functiondef(procedure_state.oid),
               'acl', (
                   SELECT pg_catalog.jsonb_agg(
                       pg_catalog.jsonb_build_array(
                           grantor_role.rolname,
                           COALESCE(grantee_role.rolname, 'PUBLIC'),
                           acl_state.privilege_type,
                           acl_state.is_grantable
                       ) ORDER BY grantor_role.rolname COLLATE "C",
                                  COALESCE(grantee_role.rolname, 'PUBLIC') COLLATE "C",
                                  acl_state.privilege_type COLLATE "C"
                   )
                     FROM pg_catalog.aclexplode(
                         COALESCE(
                             procedure_state.proacl,
                             pg_catalog.acldefault('f', procedure_state.proowner)
                         )
                     ) AS acl_state
                     JOIN pg_catalog.pg_roles AS grantor_role
                       ON grantor_role.oid = acl_state.grantor
                     LEFT JOIN pg_catalog.pg_roles AS grantee_role
                       ON grantee_role.oid = acl_state.grantee
               )
           ) AS document
      FROM expected_functions AS expected
      JOIN pg_catalog.pg_proc AS procedure_state
        ON procedure_state.oid = pg_catalog.to_regprocedure(expected.signature)
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid = procedure_state.proowner
      JOIN pg_catalog.pg_language AS language_state
        ON language_state.oid = procedure_state.prolang
),
relation_documents AS (
    SELECT expected.component, expected.relation_name,
           pg_catalog.jsonb_build_object(
               'kind', relation_state.relkind,
               'owner', owner_role.rolname,
               'row_security', relation_state.relrowsecurity,
               'force_row_security', relation_state.relforcerowsecurity,
               'options', relation_state.reloptions,
               'view_definition', CASE WHEN relation_state.relkind = 'v'
                   THEN pg_catalog.pg_get_viewdef(relation_state.oid, true)
                   ELSE NULL END,
               'columns', (
                   SELECT pg_catalog.jsonb_agg(
                       pg_catalog.jsonb_build_array(
                           attribute_state.attnum,
                           attribute_state.attname,
                           attribute_state.atttypid::regtype::text,
                           attribute_state.attnotnull,
                           attribute_state.attgenerated,
                           pg_catalog.pg_get_expr(default_state.adbin, default_state.adrelid),
                           pg_catalog.col_description(attribute_state.attrelid, attribute_state.attnum),
                           (
                               SELECT COALESCE(
                                   pg_catalog.jsonb_agg(
                                       pg_catalog.jsonb_build_array(
                                           grantor_role.rolname,
                                           COALESCE(grantee_role.rolname, 'PUBLIC'),
                                           column_acl.privilege_type,
                                           column_acl.is_grantable
                                       ) ORDER BY grantor_role.rolname COLLATE "C",
                                                  COALESCE(grantee_role.rolname, 'PUBLIC') COLLATE "C",
                                                  column_acl.privilege_type COLLATE "C"
                                   ), '[]'::jsonb
                               )
                                 FROM pg_catalog.aclexplode(
                                     attribute_state.attacl
                                 ) AS column_acl
                                 JOIN pg_catalog.pg_roles AS grantor_role
                                   ON grantor_role.oid = column_acl.grantor
                                 LEFT JOIN pg_catalog.pg_roles AS grantee_role
                                   ON grantee_role.oid = column_acl.grantee
                           )
                       ) ORDER BY attribute_state.attnum
                   )
                     FROM pg_catalog.pg_attribute AS attribute_state
                     LEFT JOIN pg_catalog.pg_attrdef AS default_state
                       ON default_state.adrelid = attribute_state.attrelid
                      AND default_state.adnum = attribute_state.attnum
                    WHERE attribute_state.attrelid = relation_state.oid
                      AND attribute_state.attnum > 0
                      AND NOT attribute_state.attisdropped
               ),
               'constraints', (
                   SELECT pg_catalog.jsonb_agg(
                       pg_catalog.jsonb_build_array(
                           constraint_state.conname,
                           constraint_state.contype,
                           constraint_state.convalidated,
                           pg_catalog.pg_get_constraintdef(constraint_state.oid, true)
                       ) ORDER BY constraint_state.conname COLLATE "C"
                   )
                     FROM pg_catalog.pg_constraint AS constraint_state
                    WHERE constraint_state.conrelid = relation_state.oid
               ),
               'indexes', (
                   SELECT pg_catalog.jsonb_agg(
                       pg_catalog.pg_get_indexdef(index_state.indexrelid)
                       ORDER BY index_state.indexrelid::regclass::text COLLATE "C"
                   )
                     FROM pg_catalog.pg_index AS index_state
                    WHERE index_state.indrelid = relation_state.oid
               ),
               'triggers', (
                   SELECT pg_catalog.jsonb_agg(
                       pg_catalog.jsonb_build_array(
                           trigger_state.tgname,
                           trigger_state.tgenabled,
                           pg_catalog.pg_get_triggerdef(trigger_state.oid, true),
                           trigger_owner.rolname,
                           pg_catalog.pg_get_functiondef(trigger_function.oid)
                       ) ORDER BY trigger_state.tgname COLLATE "C"
                   )
                     FROM pg_catalog.pg_trigger AS trigger_state
                     JOIN pg_catalog.pg_proc AS trigger_function
                       ON trigger_function.oid = trigger_state.tgfoid
                     JOIN pg_catalog.pg_roles AS trigger_owner
                       ON trigger_owner.oid = trigger_function.proowner
                    WHERE trigger_state.tgrelid = relation_state.oid
                      AND NOT trigger_state.tgisinternal
               ),
               'acl', (
                   SELECT pg_catalog.jsonb_agg(
                       pg_catalog.jsonb_build_array(
                           grantor_role.rolname,
                           COALESCE(grantee_role.rolname, 'PUBLIC'),
                           acl_state.privilege_type,
                           acl_state.is_grantable
                       ) ORDER BY grantor_role.rolname COLLATE "C",
                                  COALESCE(grantee_role.rolname, 'PUBLIC') COLLATE "C",
                                  acl_state.privilege_type COLLATE "C"
                   )
                     FROM pg_catalog.aclexplode(
                         COALESCE(
                             relation_state.relacl,
                             pg_catalog.acldefault('r', relation_state.relowner)
                         )
                     ) AS acl_state
                     JOIN pg_catalog.pg_roles AS grantor_role
                       ON grantor_role.oid = acl_state.grantor
                     LEFT JOIN pg_catalog.pg_roles AS grantee_role
                       ON grantee_role.oid = acl_state.grantee
               )
           ) AS document
      FROM expected_relations AS expected
      JOIN pg_catalog.pg_class AS relation_state
        ON relation_state.oid = pg_catalog.to_regclass(expected.relation_name)
      JOIN pg_catalog.pg_roles AS owner_role
        ON owner_role.oid = relation_state.relowner
),
component_documents AS (
    SELECT groups.component, groups.digest_key,
           pg_catalog.jsonb_build_object(
               'component', groups.component,
               'functions', COALESCE((
                   SELECT pg_catalog.jsonb_agg(
                       pg_catalog.jsonb_build_array(signature, document)
                       ORDER BY signature COLLATE "C"
                   ) FROM function_documents
                    WHERE function_documents.component = groups.component
               ), '[]'::jsonb),
               'relations', COALESCE((
                   SELECT pg_catalog.jsonb_agg(
                       pg_catalog.jsonb_build_array(relation_name, document)
                       ORDER BY relation_name COLLATE "C"
                   ) FROM relation_documents
                    WHERE relation_documents.component = groups.component
               ), '[]'::jsonb)
           )::text AS document
      FROM groups
),
component_digests(digest_key, digest_value) AS (
    SELECT digest_key,
           pg_catalog.encode(
               pg_catalog.sha256(pg_catalog.convert_to(document, 'UTF8')),
               'hex'
           )
      FROM component_documents
),
protected_roles(role_name) AS (VALUES
    ('w2cpay_activation_impact_approver'::text),
    ('w2cpay_activation_impact_assessor'),
    ('w2cpay_activation_verifier'),
    ('w2cpay_api'),
    ('w2cpay_backup'),
    ('w2cpay_discovery_promoter'),
    ('w2cpay_finality_attestor'),
    ('w2cpay_matcher'),
    ('w2cpay_readonly'),
    ('w2cpay_reconciler'),
    ('w2cpay_state_owner'),
    ('w2cpay_table_owner'),
    ('w2cpay_watcher'),
    ('w2cpay_worker')
),
acl_document AS (
    SELECT pg_catalog.jsonb_build_object(
        'roles', (
            SELECT pg_catalog.jsonb_agg(
                pg_catalog.jsonb_build_array(
                    role_state.rolname, role_state.rolcanlogin,
                    role_state.rolinherit, role_state.rolsuper,
                    role_state.rolcreatedb, role_state.rolcreaterole,
                    role_state.rolreplication, role_state.rolbypassrls,
                    role_state.rolconnlimit, role_state.rolvaliduntil,
                    role_state.rolconfig
                ) ORDER BY role_state.rolname COLLATE "C"
            )
              FROM pg_catalog.pg_roles AS role_state
             WHERE role_state.rolname IN (
                 SELECT protected_roles.role_name FROM protected_roles
             )
        ),
        'memberships', (
            SELECT COALESCE(pg_catalog.jsonb_agg(
                pg_catalog.jsonb_build_array(
                    member_role.rolname, granted_role.rolname,
                    grantor_role.rolname, membership.admin_option,
                    membership.inherit_option, membership.set_option
                ) ORDER BY member_role.rolname COLLATE "C",
                           granted_role.rolname COLLATE "C",
                           grantor_role.rolname COLLATE "C"
            ), '[]'::jsonb)
              FROM pg_catalog.pg_auth_members AS membership
              JOIN pg_catalog.pg_roles AS member_role
                ON member_role.oid = membership.member
              JOIN pg_catalog.pg_roles AS granted_role
                ON granted_role.oid = membership.roleid
              JOIN pg_catalog.pg_roles AS grantor_role
                ON grantor_role.oid = membership.grantor
             WHERE member_role.rolname IN (
                       SELECT protected_roles.role_name FROM protected_roles
                   )
                OR granted_role.rolname IN (
                       SELECT protected_roles.role_name FROM protected_roles
                   )
                OR grantor_role.rolname IN (
                       SELECT protected_roles.role_name FROM protected_roles
                   )
        ),
        'functions', (
            SELECT pg_catalog.jsonb_agg(
                pg_catalog.jsonb_build_array(signature, document)
                ORDER BY signature COLLATE "C"
            ) FROM function_documents
        ),
        'schemas', (
            SELECT pg_catalog.jsonb_agg(
                pg_catalog.jsonb_build_array(
                    namespace_state.nspname,
                    owner_role.rolname,
                    (
                        SELECT pg_catalog.jsonb_agg(
                            pg_catalog.jsonb_build_array(
                                grantor_role.rolname,
                                COALESCE(grantee_role.rolname, 'PUBLIC'),
                                acl_state.privilege_type,
                                acl_state.is_grantable
                            ) ORDER BY grantor_role.rolname COLLATE "C",
                                       COALESCE(grantee_role.rolname, 'PUBLIC') COLLATE "C",
                                       acl_state.privilege_type COLLATE "C"
                        )
                          FROM pg_catalog.aclexplode(
                              COALESCE(
                                  namespace_state.nspacl,
                                  pg_catalog.acldefault('n', namespace_state.nspowner)
                              )
                          ) AS acl_state
                          JOIN pg_catalog.pg_roles AS grantor_role
                            ON grantor_role.oid = acl_state.grantor
                          LEFT JOIN pg_catalog.pg_roles AS grantee_role
                            ON grantee_role.oid = acl_state.grantee
                    )
                ) ORDER BY namespace_state.nspname COLLATE "C"
            )
              FROM pg_catalog.pg_namespace AS namespace_state
              JOIN pg_catalog.pg_roles AS owner_role
                ON owner_role.oid = namespace_state.nspowner
             WHERE namespace_state.nspname IN (
                 'chain', 'fulfillment', 'infra', 'payments',
                 'wallet', 'webhook'
             )
        )
    )::text AS document
),
behavior_document AS (
    SELECT pg_catalog.jsonb_build_object(
        'abi', 'schema54_v2_v3_money_behavior_v1',
        'versions', pg_catalog.jsonb_build_object(
            'promoted_discovery_contract', 3,
            'pending_finality_discovery_contract', 2,
            'exact_matcher_discovery_contract', 2,
            'exact_matcher_allocation_contract', 1,
            'paid_reconciler_allocation_contract', 1,
            'paid_reconciler_additional_discovery_contract', 2
        ),
        'capabilities', pg_catalog.jsonb_build_object(
            'cumulative_matcher', 'DISABLED_SQLSTATE_55000',
            'm29_v2', 'ABSENT',
            'v3_funding_writer', 'ABSENT',
            'single_writer_cutover', 'UNPROVEN'
        ),
        'scenarios', pg_catalog.jsonb_build_object(
            'pure_v3_exact', 'UNALLOCATED_INVOICE_NOT_PAID',
            'mixed_v2_exact_v3_positive', 'V1_PAID_V3_UNALLOCATED',
            'mixed_v2_v3_reconciliation', 'NO_FINDING_NO_MANUAL_REVIEW',
            'mixed_v2_v3_received_amount', 'V2_ONLY'
        )
    )::text AS document
),
all_digests(digest_key, digest_value) AS (
    SELECT digest_key, digest_value FROM component_digests
    UNION ALL
    SELECT 'MONEY_PATH.acl_sha256',
           pg_catalog.encode(
               pg_catalog.sha256(pg_catalog.convert_to(document, 'UTF8')),
               'hex'
           ) FROM acl_document
    UNION ALL
    SELECT 'MONEY_PATH.behavior_sha256',
           pg_catalog.encode(
               pg_catalog.sha256(pg_catalog.convert_to(document, 'UTF8')),
               'hex'
           ) FROM behavior_document
),
member_json AS (
    SELECT pg_catalog.string_agg(
               pg_catalog.to_json(member)::text,
               ',' ORDER BY member COLLATE "C"
           ) AS value,
           pg_catalog.count(*) AS count_value,
           pg_catalog.count(DISTINCT member) AS unique_count
      FROM expected_functions
),
digest_json AS (
    SELECT pg_catalog.string_agg(
               pg_catalog.to_json(digest_key)::text || ':' ||
               pg_catalog.to_json(digest_value)::text,
               ',' ORDER BY digest_key COLLATE "C"
           ) AS value,
           pg_catalog.count(*) AS count_value,
           pg_catalog.count(DISTINCT digest_key) AS unique_count
      FROM all_digests
),
cardinality_guard AS (
    SELECT member_json.count_value = 18
       AND member_json.unique_count = 18
       AND digest_json.count_value = 12
       AND digest_json.unique_count = 12 AS accepted
      FROM member_json CROSS JOIN digest_json
)
SELECT
    '{' ||
    '"abi":"schema54_v2_v3_money_compatibility_evidence_v1",' ||
    '"server_version_num":160014,' ||
    '"schema_version":54,' ||
    '"schema_dirty":false,' ||
    '"versions":{' ||
      '"promoted_discovery_contract":3,' ||
      '"pending_finality_discovery_contract":2,' ||
      '"exact_matcher_discovery_contract":2,' ||
      '"exact_matcher_allocation_contract":1,' ||
      '"paid_reconciler_allocation_contract":1,' ||
      '"paid_reconciler_additional_discovery_contract":2},' ||
    '"capabilities":{' ||
      '"cumulative_matcher":"DISABLED_SQLSTATE_55000",' ||
      '"m29_v2":"ABSENT",' ||
      '"v3_funding_writer":"ABSENT",' ||
      '"single_writer_cutover":"UNPROVEN"},' ||
    '"scenarios":{' ||
      '"pure_v3_exact":"UNALLOCATED_INVOICE_NOT_PAID",' ||
      '"mixed_v2_exact_v3_positive":"V1_PAID_V3_UNALLOCATED",' ||
      '"mixed_v2_v3_reconciliation":"NO_FINDING_NO_MANUAL_REVIEW",' ||
      '"mixed_v2_v3_received_amount":"V2_ONLY"},' ||
    '"members":[' || member_json.value || '],' ||
    '"digests":{' || digest_json.value || '}' ||
    '}'
FROM member_json
CROSS JOIN digest_json
CROSS JOIN cardinality_guard
WHERE cardinality_guard.accepted;

ROLLBACK;
