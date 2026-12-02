\set ON_ERROR_STOP on

DO $contract$
DECLARE
    owner_name name;
    source text;
    function_oid oid;
    validator_oid oid;
    is_security_definer boolean;
    volatility "char";
    function_config text[];
    invoice_count bigint;
    history_count bigint;
    outbox_count bigint;
    audit_count bigint;
    grant_count bigint;
    got_state text;
    got_reason text;
BEGIN
    IF (SELECT version FROM public.schema_migrations) <> 54
       OR (SELECT dirty FROM public.schema_migrations)
    THEN
        RAISE EXCEPTION 'candidate was not applied to exact clean Schema54';
    END IF;

    SELECT r.rolname, p.prosrc, p.oid, p.prosecdef, p.provolatile, p.proconfig
    INTO owner_name, source, function_oid, is_security_definer, volatility,
         function_config
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    JOIN pg_roles r ON r.oid = p.proowner
    WHERE n.nspname = 'payments'
      AND p.proname = 'resolve_manual_review_no_valid_payment_v2';
    IF owner_name <> 'w2cpay_state_owner'
       OR pg_catalog.regexp_replace(source, '\s+', ' ', 'g') <>
          ' BEGIN RAISE EXCEPTION USING ERRCODE = ''55000'', MESSAGE = ''M5 capability disabled: Schema54 lacks a common promoter/matcher/manual-resolution fence''; END '
       OR NOT is_security_definer
       OR volatility <> 'v'
       OR NOT ('search_path=pg_catalog, pg_temp' = ANY(function_config))
       OR NOT ('row_security=on' = ANY(function_config))
    THEN
        RAISE EXCEPTION 'mutation stub owner/body contract drift';
    END IF;

    IF EXISTS (
           SELECT 1
           FROM pg_proc p
           CROSS JOIN LATERAL aclexplode(
               COALESCE(p.proacl, acldefault('f', p.proowner))
           ) x
           WHERE p.oid =
             'payments.resolve_manual_review_no_valid_payment_v2(uuid,bigint,uuid,uuid,bytea,bytea,bytea,bytea,inet,character varying,text)'::regprocedure
             AND x.grantee = 0 AND x.privilege_type = 'EXECUTE'
       ) OR has_function_privilege(
           'w2cpay_api',
           'payments.resolve_manual_review_no_valid_payment_v2(uuid,bigint,uuid,uuid,bytea,bytea,bytea,bytea,inet,character varying,text)',
           'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_worker',
           'payments.resolve_manual_review_no_valid_payment_v2(uuid,bigint,uuid,uuid,bytea,bytea,bytea,bytea,inet,character varying,text)',
           'EXECUTE'
       )
       OR NOT has_function_privilege(
           'w2cpay_state_owner',
           'payments.resolve_manual_review_no_valid_payment_v2(uuid,bigint,uuid,uuid,bytea,bytea,bytea,bytea,inet,character varying,text)',
           'EXECUTE'
       )
    THEN
        RAISE EXCEPTION 'mutation stub ACL contract drift';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles role_state
        WHERE NOT role_state.rolsuper
          AND role_state.rolname <> owner_name
          AND pg_catalog.has_function_privilege(
              role_state.rolname, function_oid, 'EXECUTE'
          )
    ) THEN
        RAISE EXCEPTION 'a non-owner role inherited mutation EXECUTE';
    END IF;

    SELECT p.oid INTO validator_oid
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'payments'
      AND p.proname = 'validate_manual_review_no_valid_payment_proposal_v2';
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles role_state
        WHERE NOT role_state.rolsuper
          AND role_state.rolname <> 'w2cpay_state_owner'
          AND pg_catalog.has_function_privilege(
              role_state.rolname, validator_oid, 'EXECUTE'
          )
    ) THEN
        RAISE EXCEPTION 'a non-owner role inherited validator EXECUTE';
    END IF;

    SELECT pg_get_functiondef(
        'payments.validate_manual_review_no_valid_payment_proposal_v2(uuid)'::regprocedure
    ) INTO source;
    IF source NOT LIKE '%f.invoice_id = i.id OR f.manual_review_case_id = c.id%'
       OR source NOT LIKE '%i.received_payment_amount <> 0%'
       OR source NOT LIKE '%i.confirmed_payment_amount <> 0%'
       OR source NOT LIKE '%i.received_amount_atomic <> 0%'
       OR source NOT LIKE '%i.confirmed_amount_atomic <> 0%'
       OR source NOT LIKE '%pa.status IN (''PROVISIONAL'', ''CONFIRMED'')%'
       OR source NOT LIKE '%p.source_a_terminal_at <= i.matching_until%'
       OR source NOT LIKE '%p.source_b_terminal_at <= i.matching_until%'
       OR source NOT LIKE '%r2.status IN (''PENDING_APPROVALS'', ''APPROVED'')%'
       OR source NOT LIKE '%t.finality_status = ''PENDING''%'
       OR source NOT LIKE '%c.opened_from_status = ''CANCELLED''%'
       OR source NOT LIKE '%i.chain_asset_id IS DISTINCT FROM ag.chain_asset_id%'
       OR source NOT LIKE '%a.scan_from_block IS DISTINCT FROM ag.scan_from_block%'
       OR source NOT LIKE '%b.scan_through_block IS DISTINCT FROM ag.scan_through_block%'
       OR source NOT LIKE '%DISCOVERY_SCOPE_MISMATCH%'
    THEN
        RAISE EXCEPTION 'offline evidence validator lost a fail-closed predicate';
    END IF;

    SELECT result_status, result_reason
    INTO got_state, got_reason
    FROM payments.validate_manual_review_no_valid_payment_proposal_v2(
        'ffffffff-ffff-4fff-8fff-ffffffffffff'::uuid
    );
    IF got_state <> 'REJECTED' OR got_reason <> 'PROPOSAL_NOT_FOUND' THEN
        RAISE EXCEPTION 'missing proposal did not fail closed';
    END IF;

    SELECT count(*) INTO invoice_count FROM payments.invoices;
    SELECT count(*) INTO history_count FROM payments.invoice_status_history;
    SELECT count(*) INTO outbox_count FROM infra.outbox_events;
    SELECT count(*) INTO audit_count FROM audit.audit_logs;
    SELECT count(*) INTO grant_count FROM auth.admin_step_up_grants;

    BEGIN
        PERFORM *
        FROM payments.resolve_manual_review_no_valid_payment_v2(
            NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
            NULL, NULL, NULL
        );
        RAISE EXCEPTION 'disabled mutation unexpectedly returned';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        NULL;
    END;

    IF invoice_count <> (SELECT count(*) FROM payments.invoices)
       OR history_count <> (SELECT count(*) FROM payments.invoice_status_history)
       OR outbox_count <> (SELECT count(*) FROM infra.outbox_events)
       OR audit_count <> (SELECT count(*) FROM audit.audit_logs)
       OR grant_count <> (SELECT count(*) FROM auth.admin_step_up_grants)
    THEN
        RAISE EXCEPTION 'disabled mutation changed protected state';
    END IF;

    IF has_table_privilege(
           'w2cpay_api',
           'payments.manual_review_no_valid_payment_proposals_v2',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_api',
           'payments.manual_review_no_valid_payment_proposals_v2',
           'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_state_owner',
           'payments.manual_review_no_valid_payment_proposals_v2',
           'INSERT'
       )
    THEN
        RAISE EXCEPTION 'offline proposal relation accidentally has a runtime writer';
    END IF;
END
$contract$;

SET session_replication_role = replica;

-- Minimal real rows for behavioral cross-scope splice rejection. Foreign-key
-- triggers are disabled only while building this deliberately isolated
-- negative fixture; CHECK constraints remain active.
INSERT INTO payments.invoices (
    id, invoice_no, payment_intent_id, attempt_no, merchant_id, store_id,
    wallet_id, chain_asset_id, network, asset, token_contract, asset_decimals,
    base_payment_amount, expected_payment_amount, base_amount_atomic,
    expected_amount_atomic, payment_address, payment_address_canonical,
    exchange_rate_quote_id, exchange_rate, rate_source,
    quote_valid_until_at_creation, status, funding_outcome, review_required,
    invoice_version, checkout_token_hash, checkout_token_ciphertext,
    checkout_token_nonce, checkout_token_key_version, created_at, expires_at,
    matching_until, reuse_after
) VALUES (
    '10000000-0000-4000-8000-000000000020',
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAA',
    '10000000-0000-4000-8000-000000000021', 1,
    '10000000-0000-4000-8000-000000000022',
    '10000000-0000-4000-8000-000000000023',
    '10000000-0000-4000-8000-000000000024',
    '10000000-0000-4000-8000-000000000025',
    'TRON', 'USDT', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 6,
    1, 1, 1000000, 1000000, 'T111111111111111111111111111111111',
    decode('411111111111111111111111111111111111111111', 'hex'),
    '10000000-0000-4000-8000-000000000026', 1, 'M5_NEGATIVE',
    statement_timestamp() + interval '5 minutes', 'MANUAL_REVIEW', 'NONE', true,
    7, decode(repeat('51', 32), 'hex'), decode(repeat('52', 16), 'hex'),
    decode(repeat('53', 12), 'hex'), 1,
    statement_timestamp() - interval '1 hour',
    statement_timestamp() - interval '30 minutes',
    statement_timestamp() - interval '10 minutes',
    statement_timestamp() + interval '1 day'
);
INSERT INTO payments.manual_review_cases (
    id, case_no, merchant_id, store_id, invoice_id, reason_code,
    status, opened_from_status, pending_chain_work
) VALUES (
    '10000000-0000-4000-8000-000000000027', 'case_m5_scope_negative',
    '10000000-0000-4000-8000-000000000022',
    '10000000-0000-4000-8000-000000000023',
    '10000000-0000-4000-8000-000000000020', 'M5_SCOPE_NEGATIVE',
    'OPEN', 'PENDING', false
);
INSERT INTO chain.chain_scan_cursors (
    id, chain_asset_id, scanner_name, start_block_number, next_block_number
) VALUES (
    '10000000-0000-4000-8000-000000000028',
    '10000000-0000-4000-8000-000000000025',
    'TRON_USDT_DUAL_RECEIPTS_V2', 100, 201
);
INSERT INTO chain.chain_discovery_observations_v3 (
    id, window_id, chain_asset_id, provider_group_id, provider_manifest_id,
    collector_login_role, scan_from_block, scan_through_block, manifest, events,
    payload_sha256, observed_at
) VALUES
(
    '10000000-0000-4000-8000-000000000031',
    '10000000-0000-4000-8000-000000000032',
    '10000000-0000-4000-8000-000000000029',
    '10000000-0000-4000-8000-000000000033',
    '10000000-0000-4000-8000-000000000034', 'm5_source_a',
    100, 200, '{"blocks":[]}', '{"transfers":[]}',
    decode(repeat('61', 32), 'hex'), statement_timestamp()
),
(
    '10000000-0000-4000-8000-000000000035',
    '10000000-0000-4000-8000-000000000036',
    '10000000-0000-4000-8000-000000000029',
    '10000000-0000-4000-8000-000000000037',
    '10000000-0000-4000-8000-000000000038', 'm5_source_b',
    100, 200, '{"blocks":[]}', '{"transfers":[]}',
    decode(repeat('62', 32), 'hex'), statement_timestamp()
);
INSERT INTO chain.chain_discovery_aggregations_v3 (
    id, chain_asset_id, scan_from_block, scan_through_block,
    source_a_observation_id, source_b_observation_id, lease_owner,
    lease_expires_at, status, result_sha256, committed_at
) VALUES (
    '10000000-0000-4000-8000-000000000039',
    '10000000-0000-4000-8000-000000000029', 100, 200,
    '10000000-0000-4000-8000-000000000031',
    '10000000-0000-4000-8000-000000000035',
    '10000000-0000-4000-8000-000000000040', statement_timestamp(),
    'COMMITTED', decode(repeat('63', 32), 'hex'), statement_timestamp()
);
INSERT INTO chain.chain_discovery_promotions_v1 (
    id, aggregation_id, lease_owner, lease_expires_at, status,
    promoted_count, promoted_through_block, first_block_hash, last_block_hash,
    result_sha256, promoted_at, activation_attestation_id
) VALUES (
    '10000000-0000-4000-8000-000000000041',
    '10000000-0000-4000-8000-000000000039',
    '10000000-0000-4000-8000-000000000042', statement_timestamp(),
    'PROMOTED', 0, 200, repeat('1', 64), repeat('2', 64),
    decode(repeat('64', 32), 'hex'), statement_timestamp(),
    '10000000-0000-4000-8000-000000000043'
);
INSERT INTO payments.manual_review_no_valid_payment_proposals_v2 (
    id, invoice_id, review_case_id, expected_invoice_version,
    chain_scan_cursor_id, aggregation_id, promotion_id,
    activation_attestation_id, source_a_observation_id,
    source_b_observation_id, matching_window_through_block,
    watcher_safe_height, source_a_terminal_at, source_b_terminal_at,
    checkpoint_from_block, checkpoint_through_block,
    checkpoint_first_hash, checkpoint_last_hash, checkpoint_parent_hash,
    checkpoint_no_gap, checkpoint_no_hash_conflict,
    candidate_snapshot_sha256, finality_snapshot_sha256,
    recovery_snapshot_sha256, proposal_sha256, created_by_user_id
) VALUES (
    '10000000-0000-4000-8000-000000000001',
    '10000000-0000-4000-8000-000000000020',
    '10000000-0000-4000-8000-000000000027', 7,
    '10000000-0000-4000-8000-000000000028',
    '10000000-0000-4000-8000-000000000039',
    '10000000-0000-4000-8000-000000000041',
    '10000000-0000-4000-8000-000000000043',
    '10000000-0000-4000-8000-000000000031',
    '10000000-0000-4000-8000-000000000035',
    150, 160, statement_timestamp(), statement_timestamp(),
    100, 200, repeat('1', 64), repeat('2', 64), repeat('3', 64),
    true, true, decode(repeat('11', 32), 'hex'),
    decode(repeat('22', 32), 'hex'), decode(repeat('33', 32), 'hex'),
    decode(repeat('44', 32), 'hex'),
    '10000000-0000-4000-8000-000000000010'
);
SET session_replication_role = origin;

DO $scope_splice$
DECLARE
    got_state text;
    got_reason text;
BEGIN
    SELECT result_status, result_reason INTO got_state, got_reason
    FROM payments.validate_manual_review_no_valid_payment_proposal_v2(
        '10000000-0000-4000-8000-000000000001'
    );
    IF got_state <> 'REJECTED' OR got_reason <> 'DISCOVERY_SCOPE_MISMATCH' THEN
        RAISE EXCEPTION 'cross-asset evidence splice was not rejected: %/%',
            got_state, got_reason;
    END IF;
END
$scope_splice$;

DO $immutability$
BEGIN
    BEGIN
        UPDATE payments.manual_review_no_valid_payment_proposals_v2
        SET watcher_safe_height = 111
        WHERE id = '10000000-0000-4000-8000-000000000001';
        RAISE EXCEPTION 'proposal update unexpectedly succeeded';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
    BEGIN
        DELETE FROM payments.manual_review_no_valid_payment_proposals_v2
        WHERE id = '10000000-0000-4000-8000-000000000001';
        RAISE EXCEPTION 'proposal delete unexpectedly succeeded';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
    BEGIN
        TRUNCATE payments.manual_review_no_valid_payment_proposals_v2;
        RAISE EXCEPTION 'proposal truncate unexpectedly succeeded';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
END
$immutability$;

SELECT 'MANUAL_REVIEW_RESOLUTION_CANDIDATE_OK|1';
