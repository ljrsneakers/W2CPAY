-- Finalized-only TRON USDT exact matcher.
--
-- V28 transfers finality evaluation from the discovery Watcher to a dedicated
-- least-privilege Matcher capability and implements one deliberately narrow
-- settlement path:
--
--   committed V2 SHARED discovery fact
--   + V25 SATISFIED independent finality decision
--   + no later contradictory finality/discovery evidence
--   + unique current Invoice exact reservation
--   + fresh CLEAR wallet compliance
--   -> one full-event CONFIRMED Allocation
--   -> DETECTED -> CONFIRMING -> PAID with History and Outbox
--
-- It does not perform provisional, partial, overpayment, split-payment, late,
-- cancelled, superseded-attempt, sender-bound, or manual matching.

BEGIN;

DO $assert_matcher_two_phase_disabled$
BEGIN
    IF pg_catalog.current_setting(
        'max_prepared_transactions'
    )::integer <> 0 THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finalized payment matcher requires max_prepared_transactions=0';
    END IF;
END
$assert_matcher_two_phase_disabled$;

DO $bootstrap_matcher_role$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_matcher'
    ) THEN
        CREATE ROLE w2cpay_matcher
            NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
END
$bootstrap_matcher_role$;

ALTER ROLE w2cpay_matcher
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL
    VALID UNTIL 'infinity';
ALTER ROLE w2cpay_matcher RESET ALL;

DO $reset_matcher_database_settings$
DECLARE
    role_setting record;
BEGIN
    FOR role_setting IN
        SELECT database_state.datname
        FROM pg_catalog.pg_db_role_setting AS setting_state
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = setting_state.setrole
        JOIN pg_catalog.pg_database AS database_state
          ON database_state.oid = setting_state.setdatabase
        WHERE role_state.rolname = 'w2cpay_matcher'
          AND setting_state.setdatabase <> 0
    LOOP
        EXECUTE pg_catalog.format(
            'ALTER ROLE w2cpay_matcher IN DATABASE %I RESET ALL',
            role_setting.datname
        );
    END LOOP;
END
$reset_matcher_database_settings$;

ALTER ROLE w2cpay_matcher
    SET search_path = pg_catalog, chain, payments;

-- Remove every pre-existing relationship involving the capability.  The only
-- permitted bridge is installed below.  A purpose-specific LOGIN is
-- provisioned outside migrations after this normalization.
DO $normalize_matcher_memberships$
DECLARE
    membership record;
BEGIN
    FOR membership IN
        SELECT
            granted.rolname AS granted_role,
            member.rolname AS member_role,
            grantor.rolname AS grantor_role
        FROM pg_catalog.pg_auth_members AS auth_member
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = auth_member.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = auth_member.member
        JOIN pg_catalog.pg_roles AS grantor
          ON grantor.oid = auth_member.grantor
        WHERE (
            granted.rolname = 'w2cpay_matcher'
            OR member.rolname = 'w2cpay_matcher'
            OR grantor.rolname = 'w2cpay_matcher'
        )
          AND NOT (
              granted.rolname = 'w2cpay_matcher'
              AND member.rolname = 'w2cpay_matcher_login'
              AND member.rolcanlogin
              AND NOT auth_member.admin_option
              AND auth_member.inherit_option
              AND NOT auth_member.set_option
          )
    LOOP
        EXECUTE pg_catalog.format(
            'REVOKE %I FROM %I GRANTED BY %I CASCADE',
            membership.granted_role,
            membership.member_role,
            membership.grantor_role
        );
    END LOOP;
END
$normalize_matcher_memberships$;

-- A pre-created capability must not own objects or retain direct ACL drift.
-- Provisioning may install only CONNECT on this exact database before the
-- migration.  pg_shdepend covers relation, sequence, schema, function and
-- ownership dependencies, including objects outside the application schemas.
DO $assert_clean_matcher_capability$
DECLARE
    v_role_oid oid;
BEGIN
    SELECT role_state.oid
    INTO v_role_oid
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = 'w2cpay_matcher';

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        WHERE dependency.refclassid =
              'pg_catalog.pg_authid'::regclass
          AND dependency.refobjid = v_role_oid
          AND NOT (
              dependency.dbid = 0
              AND dependency.classid =
                  'pg_catalog.pg_database'::regclass
              AND dependency.objid = (
                  SELECT database_state.oid
                  FROM pg_catalog.pg_database AS database_state
                  WHERE database_state.datname =
                        current_database()
              )
              AND dependency.objsubid = 0
              AND dependency.deptype = 'a'
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database AS database_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                database_state.datacl,
                pg_catalog.acldefault(
                    'd',
                    database_state.datdba
                )
            )
        ) AS database_acl
        WHERE database_state.datname = current_database()
          AND database_acl.grantee = v_role_oid
          AND database_acl.privilege_type <> 'CONNECT'
    ) OR (
        EXISTS (
            SELECT 1
            FROM pg_catalog.pg_shdepend AS dependency
            WHERE dependency.refclassid =
                  'pg_catalog.pg_authid'::regclass
              AND dependency.refobjid = v_role_oid
              AND dependency.classid =
                  'pg_catalog.pg_database'::regclass
              AND dependency.objid = (
                  SELECT database_state.oid
                  FROM pg_catalog.pg_database AS database_state
                  WHERE database_state.datname =
                        current_database()
              )
        )
        AND NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_database AS database_state
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    database_state.datacl,
                    pg_catalog.acldefault(
                        'd',
                        database_state.datdba
                    )
                )
            ) AS database_acl
            WHERE database_state.datname = current_database()
              AND database_acl.grantee = v_role_oid
              AND database_acl.privilege_type = 'CONNECT'
        )
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'pre-existing w2cpay_matcher has a residual shared dependency';
    END IF;
END
$assert_clean_matcher_capability$;

-- The legacy V25 evaluator derives authorization from session_user membership
-- in w2cpay_watcher.  This bridge is identification-only: Matcher cannot
-- inherit Watcher privileges and cannot SET ROLE to Watcher.  Direct evaluator
-- EXECUTE is revoked from both capabilities below, so only the V28 wrapper can
-- reach it.
GRANT w2cpay_watcher TO w2cpay_matcher
    WITH ADMIN FALSE, INHERIT FALSE, SET FALSE;

SET ROLE w2cpay_table_owner;

LOCK TABLE
    chain.chain_assets,
    chain.blockchain_transactions,
    chain.chain_finality_decisions,
    chain.chain_finality_attestations,
    chain.chain_dual_discovery_batches,
    chain.chain_dual_discovery_event_decisions,
    chain.chain_dual_discovery_conflict_witnesses,
    wallet.wallets,
    wallet.wallet_compliance_checks,
    payments.payment_intents,
    payments.invoices,
    payments.invoice_amount_reservations,
    payments.payment_allocations,
    payments.invoice_status_history,
    infra.outbox_events
IN SHARE ROW EXCLUSIVE MODE;

-- No trusted Allocation writer existed before V28.  Refuse to bless any
-- legacy relation or match status with provenance invented by this migration.
DO $reject_unproven_legacy_matching$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM payments.payment_allocations
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.blockchain_transactions
        WHERE match_status <> 'UNMATCHED'
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM payments.invoices
        WHERE received_payment_amount <> 0
           OR confirmed_payment_amount <> 0
           OR received_amount_atomic <> 0
           OR confirmed_amount_atomic <> 0
           OR funding_outcome <> 'NONE'
           OR status IN (
                'DETECTED',
                'PARTIAL',
                'CONFIRMING',
                'PAID',
                'OVERPAID',
                'REFUNDED'
           )
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'unproven legacy payment matching exists; refusing automatic V28 provenance';
    END IF;
END
$reject_unproven_legacy_matching$;

ALTER TABLE payments.payment_allocations
    ADD COLUMN reservation_id uuid,
    ADD COLUMN discovery_batch_id uuid,
    ADD COLUMN wallet_compliance_check_id uuid,
    ADD COLUMN match_contract_version smallint,
    ADD COLUMN match_evidence_sha256 bytea,
    ADD COLUMN confirmed_at timestamptz,
    ADD CONSTRAINT fk_payment_allocation_reservation_v28
        FOREIGN KEY (reservation_id)
        REFERENCES payments.invoice_amount_reservations(id)
        ON DELETE RESTRICT,
    ADD CONSTRAINT fk_payment_allocation_discovery_batch_v28
        FOREIGN KEY (discovery_batch_id)
        REFERENCES chain.chain_dual_discovery_batches(batch_id)
        ON DELETE RESTRICT,
    ADD CONSTRAINT fk_payment_allocation_compliance_check_v28
        FOREIGN KEY (wallet_compliance_check_id)
        REFERENCES wallet.wallet_compliance_checks(id)
        ON DELETE RESTRICT,
    ADD CONSTRAINT ck_payment_allocation_v28_evidence CHECK (
        (
            match_contract_version IS NULL
            AND reservation_id IS NULL
            AND discovery_batch_id IS NULL
            AND wallet_compliance_check_id IS NULL
            AND match_evidence_sha256 IS NULL
            AND confirmed_at IS NULL
        )
        OR (
            match_contract_version = 1
            AND reservation_id IS NOT NULL
            AND discovery_batch_id IS NOT NULL
            AND wallet_compliance_check_id IS NOT NULL
            AND match_evidence_sha256 IS NOT NULL
            AND octet_length(match_evidence_sha256) = 32
            AND status = 'CONFIRMED'
            AND finality_decision_id IS NOT NULL
            AND confirmed_at IS NOT NULL
            AND confirmed_at >= created_at
        )
    );

CREATE UNIQUE INDEX uq_v28_exact_reservation_allocation
    ON payments.payment_allocations (reservation_id)
    WHERE match_contract_version = 1;

CREATE INDEX ix_blockchain_transactions_matcher_ready_v28
    ON chain.blockchain_transactions (
        finality_status,
        match_status,
        block_number,
        event_index,
        id
    )
    WHERE discovery_contract_version = 2
      AND transaction_status = 'SUCCESS'
      AND match_status = 'UNMATCHED';

-- Exact state-owner capabilities for V28 SECURITY DEFINER functions.  Runtime
-- Matcher sessions receive no relation privilege.
GRANT SELECT ON TABLE
    chain.chain_assets,
    chain.blockchain_transactions,
    chain.chain_provider_groups,
    chain.chain_providers,
    chain.chain_provider_endpoints,
    chain.chain_finality_policies,
    chain.chain_dual_discovery_batches,
    chain.chain_dual_discovery_event_decisions,
    chain.chain_dual_discovery_conflict_witnesses,
    wallet.wallet_compliance_checks,
    payments.invoice_status_history,
    infra.outbox_events
TO w2cpay_state_owner;

GRANT INSERT ON TABLE
    payments.payment_allocations
TO w2cpay_state_owner;

GRANT UPDATE (
    match_status
) ON TABLE chain.blockchain_transactions
TO w2cpay_state_owner;

-- PostgreSQL requires an UPDATE privilege on every relation named by a
-- SELECT ... FOR SHARE/UPDATE clause.  Grant one inert column per otherwise
-- read-only evidence relation so the definer can hold row locks without
-- receiving table-wide mutation capability.  Runtime roles cannot SET this
-- NOLOGIN owner role, and immutable-ledger triggers still guard those facts.
GRANT UPDATE (updated_at) ON TABLE
    chain.chain_assets,
    chain.chain_provider_groups,
    chain.chain_providers,
    chain.chain_provider_endpoints,
    chain.chain_finality_policies,
    chain.chain_finality_decisions
TO w2cpay_state_owner;

GRANT UPDATE (recorded_at) ON TABLE
    chain.chain_dual_discovery_batches
TO w2cpay_state_owner;

GRANT UPDATE (created_at) ON TABLE
    wallet.wallet_compliance_checks
TO w2cpay_state_owner;

GRANT UPDATE (released_at) ON TABLE
    payments.invoice_amount_reservations
TO w2cpay_state_owner;

GRANT EXECUTE ON FUNCTION
    chain.evaluate_chain_finality_v1(uuid, bigint)
TO w2cpay_state_owner;

REVOKE EXECUTE ON FUNCTION
    chain.evaluate_chain_finality_v1(uuid, bigint)
FROM PUBLIC, w2cpay_api, w2cpay_worker, w2cpay_watcher,
     w2cpay_auth, w2cpay_bootstrap, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_readonly, w2cpay_backup,
     w2cpay_matcher;

GRANT CREATE ON SCHEMA chain, payments TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE FUNCTION chain.payment_fact_has_conflict_v1(
    p_blockchain_transaction_id uuid,
    p_finality_decision_id uuid,
    p_discovery_batch_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
    v_transaction chain.blockchain_transactions%ROWTYPE;
    v_policy chain.chain_finality_policies%ROWTYPE;
    v_decision chain.chain_finality_decisions%ROWTYPE;
BEGIN
    SELECT transaction_state.*
    INTO v_transaction
    FROM chain.blockchain_transactions AS transaction_state
    WHERE transaction_state.id = p_blockchain_transaction_id;

    SELECT decision.*
    INTO v_decision
    FROM chain.chain_finality_decisions AS decision
    WHERE decision.id = p_finality_decision_id
      AND decision.blockchain_transaction_id =
          p_blockchain_transaction_id;

    SELECT policy.*
    INTO v_policy
    FROM chain.chain_finality_policies AS policy
    WHERE policy.chain_asset_id = v_transaction.chain_asset_id;

    IF v_transaction.id IS NULL
       OR v_decision.id IS NULL
       OR v_policy.chain_asset_id IS NULL
       OR v_decision.status <> 'SATISFIED'
       OR v_decision.decided_at IS NULL
       OR v_decision.agreed_event_fingerprint_sha256 IS NULL
       OR v_policy.status <> 'ACTIVE'
       OR v_policy.policy_version <> v_decision.policy_version
       OR v_policy.required_independent_groups <>
          v_decision.required_independent_groups
       OR (
            SELECT count(
                DISTINCT evidence.provider_group_id
            )
            FROM chain.chain_finality_decision_evidence
                 AS evidence
            JOIN chain.chain_finality_attestations
                 AS attestation
              ON attestation.id = evidence.attestation_id
             AND attestation.blockchain_transaction_id =
                 evidence.blockchain_transaction_id
             AND attestation.provider_group_id =
                 evidence.provider_group_id
            JOIN chain.chain_provider_groups AS current_group
              ON current_group.id =
                 attestation.provider_group_id
             AND current_group.status = 'ACTIVE'
             AND current_group.config_version =
                 attestation.provider_group_config_version
            JOIN chain.chain_providers AS current_provider
              ON current_provider.id = attestation.provider_id
             AND current_provider.provider_group_id =
                 attestation.provider_group_id
             AND current_provider.status = 'ACTIVE'
             AND current_provider.config_version =
                 attestation.provider_config_version
            JOIN chain.chain_provider_endpoints
                 AS current_endpoint
              ON current_endpoint.id = attestation.endpoint_id
             AND current_endpoint.provider_id =
                 attestation.provider_id
             AND current_endpoint.status = 'ACTIVE'
             AND current_endpoint.config_version =
                 attestation.endpoint_config_version
            WHERE evidence.decision_id = v_decision.id
              AND evidence.blockchain_transaction_id =
                  v_transaction.id
              AND evidence.event_fingerprint_sha256 =
                  v_decision.agreed_event_fingerprint_sha256
              AND attestation.observation_result = 'PRESENT'
              AND attestation.receipt_success
              AND attestation.event_fingerprint_sha256 =
                  v_decision.agreed_event_fingerprint_sha256
              AND attestation.valid_until >
                  v_decision.decided_at
              AND attestation.solidified_head_number >=
                  attestation.transaction_block_number
       ) < v_decision.required_independent_groups
       OR NOT EXISTS (
            SELECT 1
            FROM chain.chain_dual_discovery_batches AS batch_state
            JOIN chain.chain_dual_discovery_event_decisions AS event_decision
              ON event_decision.batch_id = batch_state.batch_id
            WHERE batch_state.batch_id = p_discovery_batch_id
              AND batch_state.chain_asset_id =
                  v_transaction.chain_asset_id
              AND batch_state.outcome_status = 'COMMITTED'
              AND event_decision.blockchain_transaction_id =
                  v_transaction.id
              AND event_decision.txid = v_transaction.txid
              AND event_decision.event_index =
                  v_transaction.event_index
              AND event_decision.observation_status = 'SHARED'
              AND event_decision.fact_fingerprint_sha256 =
                  v_transaction.discovery_event_fingerprint_sha256
       )
    THEN
        RETURN true;
    END IF;

    -- A contradiction that arrived after the immutable SATISFIED decision
    -- permanently removes this fact from automatic settlement.  Operator
    -- review, not a later majority, is required to resolve it.
    IF EXISTS (
        SELECT 1
        FROM chain.chain_finality_attestations AS attestation
        WHERE attestation.blockchain_transaction_id =
              v_transaction.id
          AND attestation.created_at >= v_decision.decided_at
          AND (
              (
                  attestation.observation_result = 'PRESENT'
                  AND (
                      attestation.receipt_success IS DISTINCT FROM true
                      OR attestation.event_fingerprint_sha256
                         IS DISTINCT FROM
                         v_decision.agreed_event_fingerprint_sha256
                  )
              )
              OR (
                  attestation.observation_result = 'NOT_FOUND'
                  AND attestation.solidified_head_number >=
                      v_transaction.block_number +
                      v_policy.not_found_solidified_margin_blocks
              )
          )
    ) THEN
        RETURN true;
    END IF;

    -- V27 conflicts are immutable incident evidence.  Any conflict covering
    -- this block or exact event blocks automatic settlement, regardless of
    -- which discovery cohort observed it.
    IF EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches AS conflict_batch
        WHERE conflict_batch.chain_asset_id =
              v_transaction.chain_asset_id
          AND conflict_batch.outcome_status = 'RECORDED_CONFLICT'
          AND conflict_batch.scan_from_block <=
              v_transaction.block_number
          AND conflict_batch.scan_through_block >=
              v_transaction.block_number
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_conflict_witnesses AS witness
        JOIN chain.chain_dual_discovery_batches AS witness_batch
          ON witness_batch.batch_id = witness.batch_id
         AND witness_batch.chain_asset_id =
             v_transaction.chain_asset_id
        WHERE (
                witness.txid = v_transaction.txid
                AND witness.event_index = v_transaction.event_index
              )
           OR witness.block_number = v_transaction.block_number
    ) THEN
        RETURN true;
    END IF;

    RETURN false;
END
$function$;

CREATE FUNCTION payments.invoice_has_competing_finalized_exact_transfer_v1(
    p_invoice_id uuid,
    p_blockchain_transaction_id uuid
)
RETURNS boolean
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, payments, chain, pg_temp
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
    SELECT EXISTS (
        SELECT 1
        FROM payments.invoices AS invoice
        JOIN chain.blockchain_transactions AS competing
          ON competing.chain_asset_id = invoice.chain_asset_id
         AND competing.to_address_canonical =
             invoice.payment_address_canonical
         AND competing.amount_atomic =
             invoice.expected_amount_atomic
         AND competing.block_timestamp >= invoice.created_at
         AND competing.block_timestamp <= invoice.expires_at
        JOIN LATERAL (
            SELECT batch_state.batch_id
            FROM chain.chain_dual_discovery_event_decisions
                 AS event_decision
            JOIN chain.chain_dual_discovery_batches AS batch_state
              ON batch_state.batch_id = event_decision.batch_id
            WHERE event_decision.blockchain_transaction_id =
                  competing.id
              AND event_decision.txid = competing.txid
              AND event_decision.event_index =
                  competing.event_index
              AND event_decision.observation_status = 'SHARED'
              AND event_decision.fact_fingerprint_sha256 =
                  competing.discovery_event_fingerprint_sha256
              AND batch_state.chain_asset_id =
                  competing.chain_asset_id
              AND batch_state.outcome_status = 'COMMITTED'
            ORDER BY
                batch_state.recorded_at DESC,
                batch_state.batch_id DESC
            LIMIT 1
        ) AS shared_fact ON true
        WHERE invoice.id = p_invoice_id
          AND competing.id <> p_blockchain_transaction_id
          AND competing.discovery_contract_version = 2
          AND competing.network = 'TRON'
          AND competing.transaction_status = 'SUCCESS'
          -- Finality-independent by design: another committed SHARED success
          -- may become a second payment after this transaction.  Exact auto
          -- settlement must stop before that ambiguity, not wait for it to
          -- reach SATISFIED.
    )
$function$;

CREATE FUNCTION chain.serialize_v28_discovery_conflict_v1()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
    IF NEW.outcome_status = 'RECORDED_CONFLICT' THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended(
                'w2cpay-v28-discovery-conflict:' ||
                NEW.chain_asset_id::text,
                0
            )
        );
    END IF;
    RETURN NEW;
END
$function$;

-- V27 discovery and V28 settlement use the same exact-tuple transaction
-- mutex.  A newly committed SHARED transfer is therefore ordered wholly
-- before or after a settlement check; it cannot become visible halfway
-- through the duplicate-transfer decision.
CREATE FUNCTION chain.serialize_v28_shared_discovery_fact_v1()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, chain, pg_temp
AS $function$
DECLARE
    v_transaction chain.blockchain_transactions%ROWTYPE;
BEGIN
    IF NEW.observation_status <> 'SHARED' THEN
        RETURN NEW;
    END IF;

    SELECT transaction_state.*
    INTO STRICT v_transaction
    FROM chain.blockchain_transactions AS transaction_state
    WHERE transaction_state.id =
          NEW.blockchain_transaction_id
      AND transaction_state.txid = NEW.txid
      AND transaction_state.event_index = NEW.event_index;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'w2cpay-v28-exact:' ||
            v_transaction.chain_asset_id::text || ':' ||
            pg_catalog.encode(
                v_transaction.to_address_canonical,
                'hex'
            ) || ':' ||
            v_transaction.amount_atomic::text,
            0
        )
    );

    RETURN NEW;
END
$function$;

CREATE FUNCTION payments.record_v28_exact_transition_facts_v1(
    p_invoice_id uuid,
    p_from_status varchar,
    p_allocation_id uuid,
    p_blockchain_transaction_id uuid,
    p_reason_code varchar,
    p_event_type varchar
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, chain, infra, pg_temp
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
    v_invoice payments.invoices%ROWTYPE;
    v_intent payments.payment_intents%ROWTYPE;
    v_allocation payments.payment_allocations%ROWTYPE;
    v_transaction chain.blockchain_transactions%ROWTYPE;
    v_expected_reason text;
    v_expected_event text;
    v_delayed_detection boolean;
    v_snapshot jsonb;
    v_payload jsonb;
BEGIN
    SELECT * INTO STRICT v_invoice
    FROM payments.invoices
    WHERE id = p_invoice_id;

    SELECT * INTO STRICT v_intent
    FROM payments.payment_intents
    WHERE id = v_invoice.payment_intent_id;

    SELECT * INTO STRICT v_allocation
    FROM payments.payment_allocations
    WHERE id = p_allocation_id
      AND invoice_id = v_invoice.id
      AND blockchain_transaction_id =
          p_blockchain_transaction_id
      AND match_contract_version = 1;

    SELECT * INTO STRICT v_transaction
    FROM chain.blockchain_transactions
    WHERE id = p_blockchain_transaction_id;

    v_expected_reason := CASE v_invoice.status
        WHEN 'DETECTED' THEN 'V28_FINALIZED_EXACT_DETECTED'
        WHEN 'CONFIRMING' THEN 'V28_FINALIZED_EXACT_CONFIRMING'
        WHEN 'PAID' THEN 'V28_FINALIZED_EXACT_PAID'
        ELSE NULL
    END;
    v_expected_event := CASE v_invoice.status
        WHEN 'DETECTED' THEN 'payment.detected'
        WHEN 'CONFIRMING' THEN 'payment.confirming'
        WHEN 'PAID' THEN 'payment.paid'
        ELSE NULL
    END;

    IF p_reason_code IS DISTINCT FROM v_expected_reason
       OR p_event_type IS DISTINCT FROM v_expected_event
       OR (
            v_invoice.status = 'DETECTED'
            AND p_from_status NOT IN ('PENDING', 'EXPIRED')
       )
       OR (
            v_invoice.status = 'CONFIRMING'
            AND p_from_status <> 'DETECTED'
       )
       OR (
            v_invoice.status = 'PAID'
            AND p_from_status <> 'CONFIRMING'
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invalid V28 exact transition evidence request';
    END IF;

    v_delayed_detection :=
        v_transaction.first_seen_at > v_invoice.expires_at
        OR p_from_status = 'EXPIRED'
        OR EXISTS (
            SELECT 1
            FROM payments.invoice_status_history AS history
            WHERE history.invoice_id = v_invoice.id
              AND history.from_status = 'EXPIRED'
              AND history.to_status = 'DETECTED'
        );

    v_snapshot := pg_catalog.jsonb_build_object(
        'match_contract_version', 1,
        'allocation_id', v_allocation.id::text,
        'blockchain_transaction_id', v_transaction.id::text,
        'finality_decision_id',
            v_allocation.finality_decision_id::text,
        'discovery_batch_id',
            v_allocation.discovery_batch_id::text,
        'wallet_compliance_check_id',
            v_allocation.wallet_compliance_check_id::text,
        'amount_atomic', v_transaction.amount_atomic::text,
        'txid', v_transaction.txid,
        'event_index', v_transaction.event_index,
        'block_number', v_transaction.block_number::text,
        'block_timestamp', v_transaction.block_timestamp::text,
        'delayed_detection', v_delayed_detection
    );

    v_payload := pg_catalog.jsonb_build_object(
        'match_contract_version', 1,
        'payment_id', v_intent.payment_id,
        'invoice_no', v_invoice.invoice_no,
        'order_id', v_intent.external_order_id,
        'status', v_invoice.status,
        'invoice_version', v_invoice.invoice_version,
        'network', v_invoice.network,
        'asset', v_invoice.asset,
        'token_contract', v_invoice.token_contract,
        'address', v_invoice.payment_address,
        'expected_amount_atomic',
            v_invoice.expected_amount_atomic::text,
        'received_amount_atomic',
            v_invoice.received_amount_atomic::text,
        'txid', v_transaction.txid,
        'event_index', v_transaction.event_index,
        'block_number', v_transaction.block_number::text,
        'block_timestamp', v_transaction.block_timestamp::text,
        'paid_at',
            CASE
                WHEN v_invoice.paid_at IS NULL THEN NULL
                ELSE v_invoice.paid_at::text
            END
    );

    INSERT INTO payments.invoice_status_history (
        invoice_id,
        from_status,
        to_status,
        invoice_version,
        cause_type,
        cause_id,
        actor_type,
        actor_user_id,
        reason_code,
        reason,
        snapshot
    ) VALUES (
        v_invoice.id,
        p_from_status,
        v_invoice.status,
        v_invoice.invoice_version,
        'CHAIN_EVENT',
        v_transaction.id,
        'SYSTEM',
        NULL,
        p_reason_code,
        NULL,
        v_snapshot
    );

    INSERT INTO infra.outbox_events (
        event_id,
        aggregate_type,
        aggregate_id,
        aggregate_version,
        event_type,
        payload
    ) VALUES (
        'evt_' || replace(infra.uuid_v7()::text, '-', ''),
        'INVOICE',
        v_invoice.id,
        v_invoice.invoice_version,
        p_event_type,
        v_payload
    );
END
$function$;

CREATE FUNCTION payments.process_finalized_tron_exact_matches_v1(
    p_limit integer
)
RETURNS TABLE (
    scanned bigint,
    matched bigint,
    skipped bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, chain, wallet, infra, pg_temp
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_candidate record;
    v_candidate_ids uuid[];
    v_compliance_ids uuid[];
    v_transaction chain.blockchain_transactions%ROWTYPE;
    v_asset chain.chain_assets%ROWTYPE;
    v_policy chain.chain_finality_policies%ROWTYPE;
    v_decision chain.chain_finality_decisions%ROWTYPE;
    v_batch chain.chain_dual_discovery_batches%ROWTYPE;
    v_invoice payments.invoices%ROWTYPE;
    v_intent payments.payment_intents%ROWTYPE;
    v_reservation payments.invoice_amount_reservations%ROWTYPE;
    v_wallet wallet.wallets%ROWTYPE;
    v_compliance wallet.wallet_compliance_checks%ROWTYPE;
    v_allocation_id uuid;
    v_evidence bytea;
    v_payment_amount numeric(38,18);
    v_from_status varchar(24);
    v_actual_pending_count integer;
    v_scanned bigint := 0;
    v_matched bigint := 0;
    v_skipped bigint := 0;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_matcher',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'matcher runtime role required';
    END IF;

    IF pg_catalog.current_setting(
        'transaction_isolation'
    ) <> 'read committed' THEN
        RAISE EXCEPTION USING
            ERRCODE = '25001',
            MESSAGE =
                'Matcher requires READ COMMITTED for post-lock evidence snapshots';
    END IF;

    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'limit must be between 1 and 100';
    END IF;

    FOR v_candidate IN
        SELECT transaction_state.id
        FROM chain.blockchain_transactions AS transaction_state
        JOIN chain.chain_assets AS asset
          ON asset.id = transaction_state.chain_asset_id
        JOIN chain.chain_finality_policies AS policy
          ON policy.chain_asset_id = transaction_state.chain_asset_id
        JOIN chain.chain_finality_decisions AS decision
          ON decision.id =
             transaction_state.finality_decision_id
         AND decision.blockchain_transaction_id =
             transaction_state.id
        WHERE transaction_state.discovery_contract_version = 2
          AND transaction_state.network = 'TRON'
          AND transaction_state.transaction_status = 'SUCCESS'
          AND transaction_state.confirmation_status = 'CONFIRMED'
          AND transaction_state.finality_status = 'SATISFIED'
          AND transaction_state.match_status = 'UNMATCHED'
          AND decision.status = 'SATISFIED'
          AND decision.agreed_event_fingerprint_sha256 =
              transaction_state.discovery_event_fingerprint_sha256
          AND asset.network = 'TRON'
          AND asset.chain_id = 'mainnet'
          AND asset.asset_code = 'USDT'
          AND asset.token_standard = 'TRC20'
          AND asset.contract_address =
              'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
          AND asset.contract_address_canonical =
              decode(
                  '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
                  'hex'
              )
          AND asset.decimals = 6
          AND asset.finality_policy = 'SOLIDIFIED'
          AND asset.status = 'ACTIVE'
          AND policy.status = 'ACTIVE'
          AND policy.policy_version = decision.policy_version
          AND policy.required_independent_groups =
              decision.required_independent_groups
          AND (
              SELECT count(
                  DISTINCT evidence.provider_group_id
              )
              FROM chain.chain_finality_decision_evidence
                   AS evidence
              JOIN chain.chain_finality_attestations
                   AS attestation
                ON attestation.id = evidence.attestation_id
               AND attestation.blockchain_transaction_id =
                   evidence.blockchain_transaction_id
               AND attestation.provider_group_id =
                   evidence.provider_group_id
              JOIN chain.chain_provider_groups AS current_group
                ON current_group.id =
                   attestation.provider_group_id
               AND current_group.status = 'ACTIVE'
               AND current_group.config_version =
                   attestation.provider_group_config_version
              JOIN chain.chain_providers AS current_provider
                ON current_provider.id = attestation.provider_id
               AND current_provider.provider_group_id =
                   attestation.provider_group_id
               AND current_provider.status = 'ACTIVE'
               AND current_provider.config_version =
                   attestation.provider_config_version
              JOIN chain.chain_provider_endpoints
                   AS current_endpoint
                ON current_endpoint.id = attestation.endpoint_id
               AND current_endpoint.provider_id =
                   attestation.provider_id
               AND current_endpoint.status = 'ACTIVE'
               AND current_endpoint.config_version =
                   attestation.endpoint_config_version
              WHERE evidence.decision_id = decision.id
                AND evidence.blockchain_transaction_id =
                    transaction_state.id
                AND evidence.event_fingerprint_sha256 =
                    decision.agreed_event_fingerprint_sha256
                AND attestation.observation_result = 'PRESENT'
                AND attestation.receipt_success
                AND attestation.event_fingerprint_sha256 =
                    decision.agreed_event_fingerprint_sha256
                AND attestation.valid_until > decision.decided_at
                AND attestation.solidified_head_number >=
                    attestation.transaction_block_number
          ) >= decision.required_independent_groups
          -- A permanently contradictory attestation must not consume one of
          -- the bounded rows only to be skipped inside the loop forever.
          AND NOT EXISTS (
              SELECT 1
              FROM chain.chain_finality_attestations AS contradiction
              WHERE contradiction.blockchain_transaction_id =
                    transaction_state.id
                AND contradiction.created_at >= decision.decided_at
                AND (
                    (
                        contradiction.observation_result = 'PRESENT'
                        AND (
                            contradiction.receipt_success
                                IS DISTINCT FROM true
                            OR contradiction
                                 .event_fingerprint_sha256
                               IS DISTINCT FROM
                               decision
                                 .agreed_event_fingerprint_sha256
                        )
                    )
                    OR (
                        contradiction.observation_result = 'NOT_FOUND'
                        AND contradiction.solidified_head_number >=
                            transaction_state.block_number +
                            policy
                              .not_found_solidified_margin_blocks
                    )
                )
          )
          AND transaction_state.token_contract =
              asset.contract_address
          AND EXISTS (
              SELECT 1
              FROM chain.chain_dual_discovery_event_decisions
                   AS event_decision
              JOIN chain.chain_dual_discovery_batches AS batch_state
                ON batch_state.batch_id =
                   event_decision.batch_id
              WHERE event_decision.blockchain_transaction_id =
                    transaction_state.id
                AND event_decision.txid =
                    transaction_state.txid
                AND event_decision.event_index =
                    transaction_state.event_index
                AND event_decision.observation_status = 'SHARED'
                AND event_decision.fact_fingerprint_sha256 =
                    transaction_state
                        .discovery_event_fingerprint_sha256
                AND batch_state.chain_asset_id =
                    transaction_state.chain_asset_id
                AND batch_state.outcome_status = 'COMMITTED'
          )
          AND NOT EXISTS (
              SELECT 1
              FROM chain.chain_dual_discovery_batches
                   AS conflict_batch
              WHERE conflict_batch.chain_asset_id =
                    transaction_state.chain_asset_id
                AND conflict_batch.outcome_status =
                    'RECORDED_CONFLICT'
                AND conflict_batch.scan_from_block <=
                    transaction_state.block_number
                AND conflict_batch.scan_through_block >=
                    transaction_state.block_number
          )
          AND NOT EXISTS (
              SELECT 1
              FROM chain.chain_dual_discovery_conflict_witnesses
                   AS witness
              JOIN chain.chain_dual_discovery_batches AS witness_batch
                ON witness_batch.batch_id = witness.batch_id
               AND witness_batch.chain_asset_id =
                   transaction_state.chain_asset_id
              WHERE (
                      witness.txid = transaction_state.txid
                      AND witness.event_index =
                          transaction_state.event_index
                    )
                 OR witness.block_number =
                    transaction_state.block_number
          )
          -- Head-of-line safety: orphan, partial, overpaid, split, late,
          -- cancelled and superseded events never consume the bounded batch.
          AND EXISTS (
              SELECT 1
              FROM payments.invoices AS invoice
              JOIN payments.payment_intents AS intent
                ON intent.id = invoice.payment_intent_id
               AND intent.current_invoice_id = invoice.id
              JOIN payments.invoice_amount_reservations
                   AS reservation
                ON reservation.invoice_id = invoice.id
               AND reservation.wallet_id = invoice.wallet_id
               AND reservation.store_id = invoice.store_id
               AND reservation.chain_asset_id =
                   invoice.chain_asset_id
               AND reservation.expected_amount_atomic =
                   invoice.expected_amount_atomic
               AND reservation.released_at IS NULL
              JOIN wallet.wallets AS candidate_wallet
                ON candidate_wallet.id = invoice.wallet_id
               AND candidate_wallet.merchant_id =
                   invoice.merchant_id
               AND candidate_wallet.chain_asset_id =
                   invoice.chain_asset_id
               AND candidate_wallet.address_canonical =
                   invoice.payment_address_canonical
              WHERE invoice.status IN ('PENDING', 'EXPIRED')
                AND invoice.chain_asset_id =
                    transaction_state.chain_asset_id
                AND invoice.payment_address_canonical =
                    transaction_state.to_address_canonical
                AND invoice.expected_amount_atomic =
                    transaction_state.amount_atomic
                AND transaction_state.block_timestamp >=
                    invoice.created_at
                AND transaction_state.block_timestamp <=
                    invoice.expires_at
                AND NOT
                    payments
                      .invoice_has_competing_finalized_exact_transfer_v1(
                          invoice.id,
                          transaction_state.id
                      )
                AND candidate_wallet.status IN (
                    'ACTIVE',
                    'PAUSED'
                )
                AND candidate_wallet.ownership_status IN (
                    'VERIFIED',
                    'EXEMPTED'
                )
                AND candidate_wallet.compliance_status = 'CLEAR'
                AND candidate_wallet.compliance_valid_until >
                    clock_timestamp()
                AND (
                    SELECT count(*)
                    FROM wallet.wallet_compliance_checks
                         AS compliance
                    WHERE compliance.wallet_id =
                          candidate_wallet.id
                      AND compliance.check_type =
                          'TETHER_BLACKLIST'
                      AND compliance.result = 'CLEAR'
                      AND compliance.checked_at =
                          candidate_wallet.compliance_checked_at
                      AND compliance.valid_until =
                          candidate_wallet.compliance_valid_until
                      AND compliance.checked_at <=
                          clock_timestamp()
                      AND compliance.valid_until >
                          clock_timestamp()
                      AND compliance.evidence_hash IS NOT NULL
                      AND octet_length(
                          compliance.evidence_hash
                      ) = 32
                      AND compliance.evidence_hash <>
                          decode(repeat('00', 32), 'hex')
                      AND btrim(compliance.provider) <> ''
                      AND btrim(compliance.trust_domain) <> ''
                ) = 1
                AND (
                    SELECT count(*)
                    FROM wallet.wallet_compliance_checks
                         AS later_check
                    WHERE later_check.wallet_id =
                          candidate_wallet.id
                      AND later_check.checked_at >=
                          candidate_wallet
                              .compliance_checked_at
                      AND later_check.created_at <=
                          clock_timestamp()
                ) = 1
                AND NOT EXISTS (
                    SELECT 1
                    FROM payments.payment_allocations AS allocation
                    WHERE allocation.invoice_id = invoice.id
                       OR allocation.blockchain_transaction_id =
                          transaction_state.id
                )
          )
        ORDER BY
            transaction_state.block_number,
            transaction_state.event_index,
            transaction_state.id
        LIMIT p_limit
        FOR UPDATE OF transaction_state SKIP LOCKED
    LOOP
        v_scanned := v_scanned + 1;

        SELECT * INTO STRICT v_transaction
        FROM chain.blockchain_transactions
        WHERE id = v_candidate.id;

        -- Serialize every exact address/amount/window candidate with finality
        -- evaluation for the same settlement tuple.  This makes another
        -- already-discovered committed SHARED transfer visible before an
        -- Invoice can become PAID, even while that transfer is not final.
        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended(
                'w2cpay-v28-exact:' ||
                v_transaction.chain_asset_id::text || ':' ||
                pg_catalog.encode(
                    v_transaction.to_address_canonical,
                    'hex'
                ) || ':' ||
                v_transaction.amount_atomic::text,
                0
            )
        );

        -- Conflicting V27 batches take the exclusive form of this lock.
        -- Holding the shared form through commit closes the check/commit race.
        PERFORM pg_catalog.pg_advisory_xact_lock_shared(
            pg_catalog.hashtextextended(
                'w2cpay-v28-discovery-conflict:' ||
                v_transaction.chain_asset_id::text,
                0
            )
        );

        SELECT asset_state.*
        INTO v_asset
        FROM chain.chain_assets AS asset_state
        WHERE asset_state.id = v_transaction.chain_asset_id
        FOR SHARE;

        SELECT * INTO v_policy
        FROM chain.chain_finality_policies
        WHERE chain_asset_id = v_transaction.chain_asset_id
          AND status = 'ACTIVE'
        FOR SHARE;

        SELECT * INTO v_decision
        FROM chain.chain_finality_decisions
        WHERE id = v_transaction.finality_decision_id
          AND blockchain_transaction_id = v_transaction.id
          AND status = 'SATISFIED'
        FOR SHARE;

        -- Preserve V25's configuration lock order.  The immutable decision
        -- evidence identifies every group/provider/endpoint whose current
        -- status and version must remain valid through this payment commit.
        PERFORM provider_group.id
        FROM chain.chain_provider_groups AS provider_group
        WHERE provider_group.id IN (
            SELECT evidence.provider_group_id
            FROM chain.chain_finality_decision_evidence AS evidence
            WHERE evidence.decision_id = v_decision.id
        )
        ORDER BY provider_group.id
        FOR SHARE OF provider_group;

        PERFORM provider.id
        FROM chain.chain_providers AS provider
        WHERE provider.id IN (
            SELECT attestation.provider_id
            FROM chain.chain_finality_decision_evidence AS evidence
            JOIN chain.chain_finality_attestations AS attestation
              ON attestation.id = evidence.attestation_id
            WHERE evidence.decision_id = v_decision.id
        )
        ORDER BY provider.id
        FOR SHARE OF provider;

        PERFORM endpoint.id
        FROM chain.chain_provider_endpoints AS endpoint
        WHERE endpoint.id IN (
            SELECT attestation.endpoint_id
            FROM chain.chain_finality_decision_evidence AS evidence
            JOIN chain.chain_finality_attestations AS attestation
              ON attestation.id = evidence.attestation_id
            WHERE evidence.decision_id = v_decision.id
        )
        ORDER BY endpoint.id
        FOR SHARE OF endpoint;

        SELECT batch_state.*
        INTO v_batch
        FROM chain.chain_dual_discovery_batches AS batch_state
        JOIN chain.chain_dual_discovery_event_decisions
             AS event_decision
          ON event_decision.batch_id = batch_state.batch_id
        WHERE event_decision.blockchain_transaction_id =
              v_transaction.id
          AND event_decision.txid = v_transaction.txid
          AND event_decision.event_index =
              v_transaction.event_index
          AND event_decision.observation_status = 'SHARED'
          AND event_decision.fact_fingerprint_sha256 =
              v_transaction.discovery_event_fingerprint_sha256
          AND batch_state.chain_asset_id =
              v_transaction.chain_asset_id
          AND batch_state.outcome_status = 'COMMITTED'
        ORDER BY batch_state.recorded_at DESC, batch_state.batch_id DESC
        LIMIT 1
        FOR SHARE OF batch_state;

        IF v_policy.chain_asset_id IS NULL
           OR v_policy.policy_version <> v_decision.policy_version
           OR v_policy.required_independent_groups <>
              v_decision.required_independent_groups
           OR v_decision.id IS NULL
           OR v_batch.batch_id IS NULL
           OR chain.payment_fact_has_conflict_v1(
                v_transaction.id,
                v_decision.id,
                v_batch.batch_id
           )
        THEN
            v_skipped := v_skipped + 1;
            CONTINUE;
        END IF;

        SELECT pg_catalog.array_agg(candidate.id ORDER BY candidate.id)
        INTO v_candidate_ids
        FROM (
            SELECT invoice.id
            FROM payments.invoices AS invoice
            JOIN payments.payment_intents AS intent
              ON intent.id = invoice.payment_intent_id
             AND intent.current_invoice_id = invoice.id
            JOIN payments.invoice_amount_reservations AS reservation
              ON reservation.invoice_id = invoice.id
             AND reservation.wallet_id = invoice.wallet_id
             AND reservation.store_id = invoice.store_id
             AND reservation.chain_asset_id =
                 invoice.chain_asset_id
             AND reservation.expected_amount_atomic =
                 invoice.expected_amount_atomic
             AND reservation.released_at IS NULL
            WHERE invoice.status IN ('PENDING', 'EXPIRED')
              AND invoice.chain_asset_id =
                  v_transaction.chain_asset_id
              AND invoice.payment_address_canonical =
                  v_transaction.to_address_canonical
              AND invoice.expected_amount_atomic =
                  v_transaction.amount_atomic
              AND v_transaction.block_timestamp >=
                  invoice.created_at
              AND v_transaction.block_timestamp <=
                  invoice.expires_at
              AND NOT EXISTS (
                  SELECT 1
                  FROM payments.payment_allocations AS allocation
                  WHERE allocation.invoice_id = invoice.id
                     OR allocation.blockchain_transaction_id =
                        v_transaction.id
              )
            ORDER BY invoice.id
            LIMIT 2
        ) AS candidate;

        IF COALESCE(pg_catalog.cardinality(v_candidate_ids), 0) <> 1
        THEN
            v_skipped := v_skipped + 1;
            CONTINUE;
        END IF;

        SELECT * INTO v_invoice
        FROM payments.invoices
        WHERE id = v_candidate_ids[1];

        SELECT * INTO v_wallet
        FROM wallet.wallets
        WHERE id = v_invoice.wallet_id
        FOR UPDATE;

        SELECT * INTO v_intent
        FROM payments.payment_intents
        WHERE id = v_invoice.payment_intent_id
        FOR UPDATE;

        SELECT * INTO v_invoice
        FROM payments.invoices
        WHERE id = v_candidate_ids[1]
        FOR UPDATE;

        SELECT * INTO v_reservation
        FROM payments.invoice_amount_reservations
        WHERE invoice_id = v_invoice.id
        FOR UPDATE;

        SELECT pg_catalog.array_agg(
            compliance.id
            ORDER BY compliance.created_at DESC, compliance.id DESC
        )
        INTO v_compliance_ids
        FROM (
            SELECT compliance_state.*
            FROM wallet.wallet_compliance_checks
                 AS compliance_state
            WHERE compliance_state.wallet_id = v_wallet.id
              AND compliance_state.check_type =
                  'TETHER_BLACKLIST'
              AND compliance_state.result = 'CLEAR'
              AND compliance_state.checked_at =
                  v_wallet.compliance_checked_at
              AND compliance_state.valid_until =
                  v_wallet.compliance_valid_until
              AND compliance_state.checked_at <= v_now
              AND compliance_state.valid_until > v_now
              AND compliance_state.evidence_hash IS NOT NULL
              AND octet_length(
                  compliance_state.evidence_hash
              ) = 32
              AND compliance_state.evidence_hash <>
                  decode(repeat('00', 32), 'hex')
              AND btrim(compliance_state.provider) <> ''
              AND btrim(compliance_state.trust_domain) <> ''
            ORDER BY
                compliance_state.created_at DESC,
                compliance_state.id DESC
            LIMIT 2
        ) AS compliance;

        IF v_wallet.id IS NULL
           OR v_intent.id IS NULL
           OR v_invoice.id IS NULL
           OR v_reservation.id IS NULL
           OR COALESCE(
                pg_catalog.cardinality(v_compliance_ids),
                0
           ) <> 1
        THEN
            v_skipped := v_skipped + 1;
            CONTINUE;
        END IF;

        SELECT * INTO v_compliance
        FROM wallet.wallet_compliance_checks
        WHERE id = v_compliance_ids[1]
        FOR SHARE;

        -- Never authorize with the function-entry clock after waiting for
        -- Transaction/Decision/Batch/Wallet/Intent/Invoice/Reservation/
        -- Compliance locks.
        v_now := clock_timestamp();

        -- Re-run uniqueness after taking Wallet -> Intent -> Invoice ->
        -- Reservation locks.  Payment-intent creation uses the same Wallet
        -- first order, so no competing receivable can cross this point.
        SELECT pg_catalog.array_agg(candidate.id ORDER BY candidate.id)
        INTO v_candidate_ids
        FROM (
            SELECT invoice.id
            FROM payments.invoices AS invoice
            JOIN payments.payment_intents AS intent
              ON intent.id = invoice.payment_intent_id
             AND intent.current_invoice_id = invoice.id
            JOIN payments.invoice_amount_reservations AS reservation
              ON reservation.invoice_id = invoice.id
             AND reservation.released_at IS NULL
            WHERE invoice.status IN ('PENDING', 'EXPIRED')
              AND invoice.chain_asset_id =
                  v_transaction.chain_asset_id
              AND invoice.payment_address_canonical =
                  v_transaction.to_address_canonical
              AND invoice.expected_amount_atomic =
                  v_transaction.amount_atomic
              AND reservation.wallet_id = invoice.wallet_id
              AND reservation.store_id = invoice.store_id
              AND reservation.chain_asset_id =
                  invoice.chain_asset_id
              AND reservation.expected_amount_atomic =
                  invoice.expected_amount_atomic
              AND v_transaction.block_timestamp >=
                  invoice.created_at
              AND v_transaction.block_timestamp <=
                  invoice.expires_at
              AND NOT EXISTS (
                  SELECT 1
                  FROM payments.payment_allocations AS allocation
                  WHERE allocation.invoice_id = invoice.id
                     OR allocation.blockchain_transaction_id =
                        v_transaction.id
              )
            ORDER BY invoice.id
            LIMIT 2
        ) AS candidate;

        IF COALESCE(pg_catalog.cardinality(v_candidate_ids), 0) <> 1
           OR v_candidate_ids[1] <> v_invoice.id
           OR v_intent.current_invoice_id <> v_invoice.id
           OR v_invoice.status NOT IN ('PENDING', 'EXPIRED')
           OR v_asset.id IS NULL
           OR v_asset.network <> 'TRON'
           OR v_asset.chain_id <> 'mainnet'
           OR v_asset.asset_code <> 'USDT'
           OR v_asset.token_standard <> 'TRC20'
           OR v_asset.contract_address <>
              'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
           OR v_asset.contract_address_canonical <>
              decode(
                  '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
                  'hex'
              )
           OR v_asset.decimals <> 6
           OR v_asset.finality_policy <> 'SOLIDIFIED'
           OR v_asset.status <> 'ACTIVE'
           OR v_transaction.network <> v_asset.network
           OR v_transaction.token_contract <>
              v_asset.contract_address
           OR v_invoice.network <> v_asset.network
           OR v_invoice.asset <> v_asset.asset_code
           OR v_invoice.token_contract <>
              v_asset.contract_address
           OR v_invoice.asset_decimals <> v_asset.decimals
           OR v_invoice.chain_asset_id <>
              v_transaction.chain_asset_id
           OR v_invoice.payment_address_canonical <>
              v_transaction.to_address_canonical
           OR v_invoice.expected_amount_atomic <>
              v_transaction.amount_atomic
           OR v_invoice.received_amount_atomic <> 0
           OR v_invoice.confirmed_amount_atomic <> 0
           OR v_invoice.received_payment_amount <> 0
           OR v_invoice.confirmed_payment_amount <> 0
           OR v_invoice.funding_outcome <> 'NONE'
           OR v_invoice.review_required
           OR v_transaction.block_timestamp <
              v_invoice.created_at
           OR v_transaction.block_timestamp >
              v_invoice.expires_at
           OR payments
                .invoice_has_competing_finalized_exact_transfer_v1(
                    v_invoice.id,
                    v_transaction.id
                )
           OR v_reservation.invoice_id <> v_invoice.id
           OR v_reservation.wallet_id <> v_invoice.wallet_id
           OR v_reservation.store_id <> v_invoice.store_id
           OR v_reservation.chain_asset_id <>
              v_invoice.chain_asset_id
           OR v_reservation.expected_amount_atomic <>
              v_invoice.expected_amount_atomic
           OR v_reservation.released_at IS NOT NULL
           OR v_wallet.merchant_id <> v_invoice.merchant_id
           OR v_wallet.chain_asset_id <>
              v_invoice.chain_asset_id
           OR v_wallet.address_canonical <>
              v_invoice.payment_address_canonical
           OR v_wallet.status NOT IN ('ACTIVE', 'PAUSED')
           OR v_wallet.ownership_status NOT IN (
                'VERIFIED',
                'EXEMPTED'
           )
           OR v_wallet.compliance_status <> 'CLEAR'
           OR v_wallet.compliance_checked_at <>
              v_compliance.checked_at
           OR v_wallet.compliance_valid_until <>
              v_compliance.valid_until
           OR v_compliance.wallet_id <> v_wallet.id
           OR v_compliance.result <> 'CLEAR'
           OR v_compliance.valid_until <= v_now
           OR EXISTS (
                SELECT 1
                FROM wallet.wallet_compliance_checks AS later_check
                WHERE later_check.wallet_id = v_wallet.id
                  AND (
                      later_check.checked_at >
                          v_compliance.checked_at
                      OR (
                          later_check.checked_at =
                              v_compliance.checked_at
                          AND later_check.id <>
                              v_compliance.id
                      )
                  )
                  AND later_check.created_at <= v_now
           )
           OR EXISTS (
                SELECT 1
                FROM payments.payment_allocations AS allocation
                WHERE allocation.invoice_id = v_invoice.id
                   OR allocation.blockchain_transaction_id =
                      v_transaction.id
           )
           OR v_transaction.match_status <> 'UNMATCHED'
           OR v_transaction.finality_status <> 'SATISFIED'
           OR v_transaction.confirmation_status <> 'CONFIRMED'
           OR v_transaction.finality_decision_id <>
              v_decision.id
           OR chain.payment_fact_has_conflict_v1(
                v_transaction.id,
                v_decision.id,
                v_batch.batch_id
           )
        THEN
            v_skipped := v_skipped + 1;
            CONTINUE;
        END IF;

        v_payment_amount :=
            v_transaction.amount_atomic /
            pg_catalog.power(10::numeric, v_invoice.asset_decimals);
        v_allocation_id := infra.uuid_v7();
        v_evidence :=
            payments.compute_finalized_exact_match_evidence_v1(
                v_transaction.id,
                v_invoice.id,
                v_reservation.id,
                v_decision.id,
                v_batch.batch_id,
                v_compliance.id
            );

        INSERT INTO payments.payment_allocations (
            id,
            invoice_id,
            blockchain_transaction_id,
            allocated_amount_atomic,
            match_method,
            status,
            finality_decision_id,
            reservation_id,
            discovery_batch_id,
            wallet_compliance_check_id,
            match_contract_version,
            match_evidence_sha256,
            confirmed_at,
            created_at,
            updated_at
        ) VALUES (
            v_allocation_id,
            v_invoice.id,
            v_transaction.id,
            v_transaction.amount_atomic,
            'EXACT_AMOUNT',
            'CONFIRMED',
            v_decision.id,
            v_reservation.id,
            v_batch.batch_id,
            v_compliance.id,
            1,
            v_evidence,
            v_now,
            v_now,
            v_now
        );

        UPDATE chain.blockchain_transactions AS transaction_state
        SET match_status = 'ALLOCATED'
        WHERE transaction_state.id = v_transaction.id;

        v_from_status := v_invoice.status;
        UPDATE payments.invoices AS invoice
        SET status = 'DETECTED',
            received_payment_amount = v_payment_amount,
            confirmed_payment_amount = v_payment_amount,
            received_amount_atomic = v_transaction.amount_atomic,
            confirmed_amount_atomic = v_transaction.amount_atomic,
            funding_outcome = 'EXACT',
            review_required = false,
            detected_at = v_now,
            invoice_version = invoice.invoice_version + 1,
            updated_at = v_now
        WHERE invoice.id = v_invoice.id
        RETURNING invoice.* INTO v_invoice;

        PERFORM payments.record_v28_exact_transition_facts_v1(
            v_invoice.id,
            v_from_status,
            v_allocation_id,
            v_transaction.id,
            'V28_FINALIZED_EXACT_DETECTED',
            'payment.detected'
        );

        v_from_status := v_invoice.status;
        UPDATE payments.invoices AS invoice
        SET status = 'CONFIRMING',
            invoice_version = invoice.invoice_version + 1,
            updated_at = v_now
        WHERE invoice.id = v_invoice.id
        RETURNING invoice.* INTO v_invoice;

        PERFORM payments.record_v28_exact_transition_facts_v1(
            v_invoice.id,
            v_from_status,
            v_allocation_id,
            v_transaction.id,
            'V28_FINALIZED_EXACT_CONFIRMING',
            'payment.confirming'
        );

        v_from_status := v_invoice.status;
        UPDATE payments.invoices AS invoice
        SET status = 'PAID',
            paid_at = v_now,
            invoice_version = invoice.invoice_version + 1,
            updated_at = v_now
        WHERE invoice.id = v_invoice.id
        RETURNING invoice.* INTO v_invoice;

        PERFORM payments.record_v28_exact_transition_facts_v1(
            v_invoice.id,
            v_from_status,
            v_allocation_id,
            v_transaction.id,
            'V28_FINALIZED_EXACT_PAID',
            'payment.paid'
        );

        SELECT count(*)::integer
        INTO v_actual_pending_count
        FROM payments.invoices AS open_invoice
        WHERE open_invoice.wallet_id = v_wallet.id
          AND open_invoice.status IN (
              'PENDING',
              'DETECTED',
              'PARTIAL',
              'CONFIRMING',
              'OVERPAID'
          );

        UPDATE wallet.wallets AS wallet_state
        SET current_pending_count = v_actual_pending_count,
            version = wallet_state.version + 1,
            updated_at = v_now
        WHERE wallet_state.id = v_wallet.id;

        v_matched := v_matched + 1;
    END LOOP;

    v_skipped := v_scanned - v_matched;
    RETURN QUERY SELECT v_scanned, v_matched, v_skipped;
END
$function$;

CREATE FUNCTION chain.process_pending_finality_for_matcher_v1(
    p_limit integer
)
RETURNS TABLE (
    evaluated bigint,
    satisfied bigint,
    pending bigint,
    conflict bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
    v_candidate record;
    v_result record;
    v_evaluated bigint := 0;
    v_satisfied bigint := 0;
    v_pending bigint := 0;
    v_conflict bigint := 0;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_matcher',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'matcher runtime role required';
    END IF;

    IF pg_catalog.current_setting(
        'transaction_isolation'
    ) <> 'read committed' THEN
        RAISE EXCEPTION USING
            ERRCODE = '25001',
            MESSAGE =
                'Matcher requires READ COMMITTED for post-lock evidence snapshots';
    END IF;

    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'limit must be between 1 and 100';
    END IF;

    FOR v_candidate IN
        SELECT
            transaction_state.id,
            transaction_state.chain_asset_id,
            transaction_state.to_address_canonical,
            transaction_state.amount_atomic,
            COALESCE(decision.decision_version, 0)
                AS expected_decision_version
        FROM chain.blockchain_transactions AS transaction_state
        JOIN chain.chain_assets AS asset
          ON asset.id = transaction_state.chain_asset_id
        JOIN chain.chain_finality_policies AS policy
          ON policy.chain_asset_id = transaction_state.chain_asset_id
        LEFT JOIN chain.chain_finality_decisions AS decision
          ON decision.blockchain_transaction_id =
             transaction_state.id
        WHERE transaction_state.discovery_contract_version = 2
          AND transaction_state.network = 'TRON'
          AND transaction_state.transaction_status = 'SUCCESS'
          AND transaction_state.finality_status = 'PENDING'
          AND transaction_state.match_status = 'UNMATCHED'
          AND asset.network = 'TRON'
          AND asset.chain_id = 'mainnet'
          AND asset.asset_code = 'USDT'
          AND asset.token_standard = 'TRC20'
          AND asset.contract_address =
              'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
          AND asset.contract_address_canonical =
              decode(
                  '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
                  'hex'
              )
          AND asset.decimals = 6
          AND asset.finality_policy = 'SOLIDIFIED'
          AND asset.status = 'ACTIVE'
          AND policy.status = 'ACTIVE'
          AND (
              decision.id IS NULL
              OR (
                  decision.status = 'PENDING'
                  AND decision.policy_version =
                      policy.policy_version
                  AND decision.required_independent_groups =
                      policy.required_independent_groups
              )
          )
          AND EXISTS (
              SELECT 1
              FROM chain.chain_dual_discovery_event_decisions
                   AS event_decision
              JOIN chain.chain_dual_discovery_batches AS batch_state
                ON batch_state.batch_id =
                   event_decision.batch_id
              WHERE event_decision.blockchain_transaction_id =
                    transaction_state.id
                AND event_decision.txid =
                    transaction_state.txid
                AND event_decision.event_index =
                    transaction_state.event_index
                AND event_decision.observation_status = 'SHARED'
                AND event_decision.fact_fingerprint_sha256 =
                    transaction_state
                        .discovery_event_fingerprint_sha256
                AND batch_state.chain_asset_id =
                    transaction_state.chain_asset_id
                AND batch_state.outcome_status = 'COMMITTED'
          )
          AND NOT EXISTS (
              SELECT 1
              FROM chain.chain_dual_discovery_batches
                   AS conflict_batch
              WHERE conflict_batch.chain_asset_id =
                    transaction_state.chain_asset_id
                AND conflict_batch.outcome_status =
                    'RECORDED_CONFLICT'
                AND conflict_batch.scan_from_block <=
                    transaction_state.block_number
                AND conflict_batch.scan_through_block >=
                    transaction_state.block_number
          )
          AND NOT EXISTS (
              SELECT 1
              FROM chain.chain_dual_discovery_conflict_witnesses
                   AS witness
              JOIN chain.chain_dual_discovery_batches AS witness_batch
                ON witness_batch.batch_id = witness.batch_id
               AND witness_batch.chain_asset_id =
                   transaction_state.chain_asset_id
              WHERE (
                      witness.txid = transaction_state.txid
                      AND witness.event_index =
                          transaction_state.event_index
                    )
                 OR witness.block_number =
                    transaction_state.block_number
          )
          AND (
              EXISTS (
                  SELECT 1
                  FROM chain.chain_finality_attestations
                       AS attestation
                  JOIN chain.chain_provider_groups
                       AS provider_group
                    ON provider_group.id =
                       attestation.provider_group_id
                  JOIN chain.chain_providers AS provider
                    ON provider.id = attestation.provider_id
                   AND provider.provider_group_id =
                       attestation.provider_group_id
                  JOIN chain.chain_provider_endpoints AS endpoint
                    ON endpoint.id = attestation.endpoint_id
                   AND endpoint.provider_id =
                       attestation.provider_id
                  WHERE attestation.blockchain_transaction_id =
                        transaction_state.id
                    AND attestation.valid_until >
                        clock_timestamp()
                    AND provider_group.status = 'ACTIVE'
                    AND provider_group.config_version =
                        attestation.provider_group_config_version
                    AND provider.status = 'ACTIVE'
                    AND provider.config_version =
                        attestation.provider_config_version
                    AND endpoint.status = 'ACTIVE'
                    AND endpoint.config_version =
                        attestation.endpoint_config_version
                    AND (
                        (
                            attestation.observation_result =
                                'PRESENT'
                            AND (
                                attestation.receipt_success
                                    IS DISTINCT FROM true
                                OR attestation
                                    .event_fingerprint_sha256
                                    IS DISTINCT FROM
                                    transaction_state
                                      .discovery_event_fingerprint_sha256
                            )
                        )
                        OR (
                            attestation.observation_result =
                                'NOT_FOUND'
                            AND attestation.solidified_head_number >=
                                transaction_state.block_number +
                                policy
                                  .not_found_solidified_margin_blocks
                        )
                    )
              )
              OR (
                  SELECT count(
                      DISTINCT attestation.provider_group_id
                  )
                  FROM chain.chain_finality_attestations
                       AS attestation
                  JOIN chain.chain_provider_groups
                       AS provider_group
                    ON provider_group.id =
                       attestation.provider_group_id
                  JOIN chain.chain_providers AS provider
                    ON provider.id = attestation.provider_id
                   AND provider.provider_group_id =
                       attestation.provider_group_id
                  JOIN chain.chain_provider_endpoints AS endpoint
                    ON endpoint.id = attestation.endpoint_id
                   AND endpoint.provider_id =
                       attestation.provider_id
                  WHERE attestation.blockchain_transaction_id =
                        transaction_state.id
                    AND attestation.observation_result =
                        'PRESENT'
                    AND attestation.receipt_success
                    AND attestation.event_fingerprint_sha256 =
                        transaction_state
                            .discovery_event_fingerprint_sha256
                    AND attestation.valid_until >
                        clock_timestamp()
                    AND attestation.solidified_head_number >=
                        attestation.transaction_block_number
                    AND provider_group.status = 'ACTIVE'
                    AND provider_group.config_version =
                        attestation.provider_group_config_version
                    AND provider.status = 'ACTIVE'
                    AND provider.config_version =
                        attestation.provider_config_version
                    AND endpoint.status = 'ACTIVE'
                    AND endpoint.config_version =
                        attestation.endpoint_config_version
              ) >= policy.required_independent_groups
          )
        ORDER BY
            transaction_state.block_number,
            transaction_state.event_index,
            transaction_state.id
        LIMIT p_limit
        FOR UPDATE OF transaction_state SKIP LOCKED
    LOOP
        v_evaluated := v_evaluated + 1;

        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended(
                'w2cpay-v28-exact:' ||
                v_candidate.chain_asset_id::text || ':' ||
                pg_catalog.encode(
                    v_candidate.to_address_canonical,
                    'hex'
                ) || ':' ||
                v_candidate.amount_atomic::text,
                0
            )
        );

        SELECT *
        INTO STRICT v_result
        FROM chain.evaluate_chain_finality_v1(
            v_candidate.id,
            v_candidate.expected_decision_version
        );

        IF v_result.result_decision_status = 'SATISFIED' THEN
            v_satisfied := v_satisfied + 1;
        ELSIF v_result.result_decision_status = 'CONFLICT' THEN
            v_conflict := v_conflict + 1;
        ELSIF v_result.result_decision_status = 'PENDING' THEN
            v_pending := v_pending + 1;
        ELSE
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'unexpected finality evaluator decision status';
        END IF;
    END LOOP;

    RETURN QUERY SELECT
        v_evaluated,
        v_satisfied,
        v_pending,
        v_conflict;
END
$function$;

-- The following three deferred assertions make Allocation, Transaction and
-- Invoice one commit-time fact.  Even w2cpay_state_owner cannot commit one
-- side without the other sides and the evidence bound below.
CREATE FUNCTION payments.guard_v28_payment_allocation_mutation_v1()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (
            SELECT 1
            FROM payments.payment_allocations
            WHERE match_contract_version = 1
            LIMIT 1
        ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'V28 finalized payment allocations are immutable';
        END IF;
        RETURN NULL;
    END IF;

    IF OLD.match_contract_version = 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'V28 finalized payment allocations are immutable';
    END IF;

    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END
$function$;

CREATE FUNCTION payments.assert_v28_payment_allocation_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, chain, wallet, pg_temp
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
    v_transaction chain.blockchain_transactions%ROWTYPE;
    v_asset chain.chain_assets%ROWTYPE;
    v_invoice payments.invoices%ROWTYPE;
    v_intent payments.payment_intents%ROWTYPE;
    v_reservation payments.invoice_amount_reservations%ROWTYPE;
    v_decision chain.chain_finality_decisions%ROWTYPE;
    v_batch chain.chain_dual_discovery_batches%ROWTYPE;
    v_compliance wallet.wallet_compliance_checks%ROWTYPE;
    v_wallet wallet.wallets%ROWTYPE;
    v_expected_evidence bytea;
    v_scale numeric;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'payment allocation deletion is not a valid V28 fact';
    END IF;

    IF NEW.match_contract_version IS DISTINCT FROM 1
       OR NEW.status <> 'CONFIRMED'
       OR NEW.match_method <> 'EXACT_AMOUNT'
       OR NEW.reservation_id IS NULL
       OR NEW.discovery_batch_id IS NULL
       OR NEW.wallet_compliance_check_id IS NULL
       OR NEW.finality_decision_id IS NULL
       OR NEW.confirmed_at IS NULL
       OR NEW.match_evidence_sha256 IS NULL
       OR octet_length(NEW.match_evidence_sha256) <> 32
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'every V28 allocation requires finalized exact-match evidence';
    END IF;

    SELECT * INTO v_transaction
    FROM chain.blockchain_transactions
    WHERE id = NEW.blockchain_transaction_id;

    SELECT * INTO v_invoice
    FROM payments.invoices
    WHERE id = NEW.invoice_id;

    SELECT * INTO v_asset
    FROM chain.chain_assets
    WHERE id = v_invoice.chain_asset_id;

    SELECT * INTO v_intent
    FROM payments.payment_intents
    WHERE id = v_invoice.payment_intent_id;

    SELECT * INTO v_reservation
    FROM payments.invoice_amount_reservations
    WHERE id = NEW.reservation_id;

    SELECT * INTO v_decision
    FROM chain.chain_finality_decisions
    WHERE id = NEW.finality_decision_id
      AND blockchain_transaction_id =
          NEW.blockchain_transaction_id;

    SELECT * INTO v_batch
    FROM chain.chain_dual_discovery_batches
    WHERE batch_id = NEW.discovery_batch_id;

    SELECT * INTO v_compliance
    FROM wallet.wallet_compliance_checks
    WHERE id = NEW.wallet_compliance_check_id;

    SELECT * INTO v_wallet
    FROM wallet.wallets
    WHERE id = v_invoice.wallet_id;

    v_scale := pg_catalog.power(10::numeric, v_invoice.asset_decimals);

    IF v_transaction.id IS NULL
       OR v_asset.id IS NULL
       OR v_invoice.id IS NULL
       OR v_intent.id IS NULL
       OR v_reservation.id IS NULL
       OR v_decision.id IS NULL
       OR v_batch.batch_id IS NULL
       OR v_compliance.id IS NULL
       OR v_wallet.id IS NULL
       OR v_asset.network <> 'TRON'
       OR v_asset.chain_id <> 'mainnet'
       OR v_asset.asset_code <> 'USDT'
       OR v_asset.token_standard <> 'TRC20'
       OR v_asset.contract_address <>
          'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
       OR v_asset.contract_address_canonical <>
          decode(
              '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
              'hex'
          )
       OR v_asset.decimals <> 6
       OR v_asset.finality_policy <> 'SOLIDIFIED'
       OR v_asset.status <> 'ACTIVE'
       OR v_transaction.network <> v_asset.network
       OR v_transaction.token_contract <>
          v_asset.contract_address
       OR v_invoice.network <> v_asset.network
       OR v_invoice.asset <> v_asset.asset_code
       OR v_invoice.token_contract <>
          v_asset.contract_address
       OR v_invoice.asset_decimals <> v_asset.decimals
       OR v_intent.current_invoice_id IS DISTINCT FROM v_invoice.id
       OR v_reservation.invoice_id <> v_invoice.id
       OR v_reservation.wallet_id <> v_invoice.wallet_id
       OR v_reservation.store_id <> v_invoice.store_id
       OR v_reservation.chain_asset_id <> v_invoice.chain_asset_id
       OR v_reservation.expected_amount_atomic <>
          v_invoice.expected_amount_atomic
       OR v_reservation.released_at IS NOT NULL
       OR v_transaction.chain_asset_id <> v_invoice.chain_asset_id
       OR v_transaction.to_address_canonical <>
          v_invoice.payment_address_canonical
       OR v_transaction.amount_atomic <>
          v_invoice.expected_amount_atomic
       OR NEW.allocated_amount_atomic <>
          v_transaction.amount_atomic
       OR v_transaction.amount <>
          v_transaction.amount_atomic / v_scale
       OR v_transaction.block_timestamp < v_invoice.created_at
       OR v_transaction.block_timestamp > v_invoice.expires_at
       OR payments
            .invoice_has_competing_finalized_exact_transfer_v1(
                v_invoice.id,
                v_transaction.id
            )
       OR v_transaction.discovery_contract_version
          IS DISTINCT FROM 2
       OR v_transaction.transaction_status <> 'SUCCESS'
       OR v_transaction.confirmation_status <> 'CONFIRMED'
       OR v_transaction.finality_status <> 'SATISFIED'
       OR v_transaction.finality_decision_id
          IS DISTINCT FROM v_decision.id
       OR v_transaction.match_status <> 'ALLOCATED'
       OR v_decision.status <> 'SATISFIED'
       OR v_decision.agreed_event_fingerprint_sha256
          IS DISTINCT FROM
          v_transaction.discovery_event_fingerprint_sha256
       OR v_batch.chain_asset_id <> v_transaction.chain_asset_id
       OR v_batch.outcome_status <> 'COMMITTED'
       OR NOT EXISTS (
            SELECT 1
            FROM chain.chain_dual_discovery_event_decisions
                 AS event_decision
            WHERE event_decision.batch_id = v_batch.batch_id
              AND event_decision.blockchain_transaction_id =
                  v_transaction.id
              AND event_decision.txid = v_transaction.txid
              AND event_decision.event_index =
                  v_transaction.event_index
              AND event_decision.observation_status = 'SHARED'
              AND event_decision.fact_fingerprint_sha256 =
                  v_transaction.discovery_event_fingerprint_sha256
       )
       OR chain.payment_fact_has_conflict_v1(
            v_transaction.id,
            v_decision.id,
            v_batch.batch_id
       )
       OR v_compliance.wallet_id <> v_wallet.id
       OR v_wallet.merchant_id <> v_invoice.merchant_id
       OR v_wallet.chain_asset_id <> v_invoice.chain_asset_id
       OR v_wallet.address_canonical <>
          v_invoice.payment_address_canonical
       OR v_compliance.evidence_hash IS NULL
       OR octet_length(v_compliance.evidence_hash) <> 32
       OR v_compliance.evidence_hash =
          decode(repeat('00', 32), 'hex')
       OR btrim(v_compliance.provider) = ''
       OR btrim(v_compliance.trust_domain) = ''
       OR v_compliance.result <> 'CLEAR'
       OR v_compliance.checked_at <>
          v_wallet.compliance_checked_at
       OR v_compliance.valid_until <>
          v_wallet.compliance_valid_until
       OR v_wallet.compliance_status <> 'CLEAR'
       OR v_wallet.compliance_checked_at IS NULL
       OR v_wallet.compliance_valid_until IS NULL
       OR v_wallet.status NOT IN ('ACTIVE', 'PAUSED')
       OR v_wallet.ownership_status NOT IN (
            'VERIFIED',
            'EXEMPTED'
       )
       OR v_invoice.paid_at IS NULL
       OR v_compliance.checked_at > v_invoice.paid_at
       OR v_compliance.valid_until <= v_invoice.paid_at
       OR EXISTS (
            SELECT 1
            FROM wallet.wallet_compliance_checks AS later_check
            WHERE later_check.wallet_id = v_wallet.id
              AND (
                  later_check.checked_at > v_compliance.checked_at
                  OR (
                      later_check.checked_at = v_compliance.checked_at
                      AND later_check.id <> v_compliance.id
                  )
              )
              AND later_check.created_at <= v_invoice.paid_at
       )
       OR v_invoice.status <> 'PAID'
       OR v_invoice.funding_outcome <> 'EXACT'
       OR v_invoice.review_required
       OR v_invoice.received_amount_atomic <>
          v_transaction.amount_atomic
       OR v_invoice.confirmed_amount_atomic <>
          v_transaction.amount_atomic
       OR v_invoice.received_payment_amount <>
          v_transaction.amount_atomic / v_scale
       OR v_invoice.confirmed_payment_amount <>
          v_transaction.amount_atomic / v_scale
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'V28 allocation is not bound to one current finalized exact payment';
    END IF;

    v_expected_evidence :=
        payments.compute_finalized_exact_match_evidence_v1(
            v_transaction.id,
            v_invoice.id,
            v_reservation.id,
            v_decision.id,
            v_batch.batch_id,
            v_compliance.id
        );

    IF NEW.match_evidence_sha256
       IS DISTINCT FROM v_expected_evidence
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'V28 allocation evidence digest mismatch';
    END IF;

    RETURN NULL;
END
$function$;

CREATE FUNCTION chain.assert_v28_transaction_allocation_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, payments, pg_temp
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
    v_allocation_count integer;
BEGIN
    SELECT count(*)::integer
    INTO v_allocation_count
    FROM payments.payment_allocations AS allocation
    WHERE allocation.blockchain_transaction_id = NEW.id
      AND allocation.match_contract_version = 1
      AND allocation.status = 'CONFIRMED';

    IF (
        NEW.match_status = 'ALLOCATED'
        AND v_allocation_count <> 1
    ) OR (
        v_allocation_count > 0
        AND NEW.match_status <> 'ALLOCATED'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'transaction ALLOCATED state requires exactly one V28 allocation';
    END IF;

    RETURN NULL;
END
$function$;

CREATE FUNCTION payments.assert_v28_invoice_funding_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, chain, infra, pg_temp
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
    v_allocation payments.payment_allocations%ROWTYPE;
    v_transaction chain.blockchain_transactions%ROWTYPE;
    v_intent payments.payment_intents%ROWTYPE;
    v_allocation_count integer;
    v_history_count integer;
    v_outbox_count integer;
    v_event_type text;
    v_reason_code text;
    v_expected_snapshot jsonb;
    v_expected_payload jsonb;
    v_scale numeric;
    v_delayed_detection boolean;
BEGIN
    -- Unfunded lifecycle transitions remain governed by the pre-existing
    -- invoice state machine.  Once any payment amount or an automatic payment
    -- state is asserted, V28 accepts only its one finalized exact path.
    IF NEW.status NOT IN ('DETECTED', 'CONFIRMING', 'PAID')
       AND NEW.funding_outcome = 'NONE'
       AND NEW.received_amount_atomic = 0
       AND NEW.confirmed_amount_atomic = 0
       AND NEW.received_payment_amount = 0
       AND NEW.confirmed_payment_amount = 0
    THEN
        RETURN NULL;
    END IF;

    SELECT count(*)::integer
    INTO v_allocation_count
    FROM payments.payment_allocations AS allocation
    WHERE allocation.invoice_id = NEW.id;

    SELECT allocation.*
    INTO v_allocation
    FROM payments.payment_allocations AS allocation
    WHERE allocation.invoice_id = NEW.id
      AND allocation.match_contract_version = 1
      AND allocation.status = 'CONFIRMED';

    SELECT transaction_state.*
    INTO v_transaction
    FROM chain.blockchain_transactions AS transaction_state
    WHERE transaction_state.id =
          v_allocation.blockchain_transaction_id;

    SELECT intent.*
    INTO v_intent
    FROM payments.payment_intents AS intent
    WHERE intent.id = NEW.payment_intent_id;

    v_scale := pg_catalog.power(10::numeric, NEW.asset_decimals);

    IF v_allocation_count <> 1
       OR v_allocation.id IS NULL
       OR v_transaction.id IS NULL
       OR v_intent.id IS NULL
       OR NEW.status NOT IN ('DETECTED', 'CONFIRMING', 'PAID')
       OR NEW.funding_outcome <> 'EXACT'
       OR NEW.review_required
       OR NEW.received_amount_atomic <>
          v_transaction.amount_atomic
       OR NEW.confirmed_amount_atomic <>
          v_transaction.amount_atomic
       OR NEW.received_payment_amount <>
          v_transaction.amount_atomic / v_scale
       OR NEW.confirmed_payment_amount <>
          v_transaction.amount_atomic / v_scale
       OR v_allocation.allocated_amount_atomic <>
          v_transaction.amount_atomic
       OR v_transaction.amount_atomic <>
          NEW.expected_amount_atomic
       OR v_transaction.chain_asset_id <>
          NEW.chain_asset_id
       OR v_transaction.to_address_canonical <>
          NEW.payment_address_canonical
       OR (
            NEW.status <> 'PAID'
            AND NEW.paid_at IS NOT NULL
       )
       OR NEW.detected_at IS NULL
       OR NEW.detected_at < NEW.created_at
       OR NEW.detected_at > NEW.updated_at
       OR (
            NEW.status = 'PAID'
            AND (
                NEW.paid_at IS NULL
                OR NEW.paid_at < NEW.detected_at
                OR NEW.paid_at > NEW.updated_at
                OR v_allocation.confirmed_at <> NEW.paid_at
            )
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'funded invoice requires one full finalized exact V28 allocation';
    END IF;

    v_event_type := CASE NEW.status
        WHEN 'DETECTED' THEN 'payment.detected'
        WHEN 'CONFIRMING' THEN 'payment.confirming'
        WHEN 'PAID' THEN 'payment.paid'
    END;

    v_reason_code := CASE NEW.status
        WHEN 'DETECTED' THEN 'V28_FINALIZED_EXACT_DETECTED'
        WHEN 'CONFIRMING' THEN 'V28_FINALIZED_EXACT_CONFIRMING'
        WHEN 'PAID' THEN 'V28_FINALIZED_EXACT_PAID'
    END;

    v_delayed_detection :=
        v_transaction.first_seen_at > NEW.expires_at
        OR EXISTS (
            SELECT 1
            FROM payments.invoice_status_history AS history
            WHERE history.invoice_id = NEW.id
              AND history.from_status = 'EXPIRED'
              AND history.to_status = 'DETECTED'
        );

    v_expected_snapshot := pg_catalog.jsonb_build_object(
        'match_contract_version', 1,
        'allocation_id', v_allocation.id::text,
        'blockchain_transaction_id', v_transaction.id::text,
        'finality_decision_id',
            v_allocation.finality_decision_id::text,
        'discovery_batch_id',
            v_allocation.discovery_batch_id::text,
        'wallet_compliance_check_id',
            v_allocation.wallet_compliance_check_id::text,
        'amount_atomic', v_transaction.amount_atomic::text,
        'txid', v_transaction.txid,
        'event_index', v_transaction.event_index,
        'block_number', v_transaction.block_number::text,
        'block_timestamp', v_transaction.block_timestamp::text,
        'delayed_detection', v_delayed_detection
    );

    v_expected_payload := pg_catalog.jsonb_build_object(
        'match_contract_version', 1,
        'payment_id', v_intent.payment_id,
        'invoice_no', NEW.invoice_no,
        'order_id', v_intent.external_order_id,
        'status', NEW.status,
        'invoice_version', NEW.invoice_version,
        'network', NEW.network,
        'asset', NEW.asset,
        'token_contract', NEW.token_contract,
        'address', NEW.payment_address,
        'expected_amount_atomic', NEW.expected_amount_atomic::text,
        'received_amount_atomic', NEW.received_amount_atomic::text,
        'txid', v_transaction.txid,
        'event_index', v_transaction.event_index,
        'block_number', v_transaction.block_number::text,
        'block_timestamp', v_transaction.block_timestamp::text,
        'paid_at',
            CASE
                WHEN NEW.paid_at IS NULL THEN NULL
                ELSE NEW.paid_at::text
            END
    );

    SELECT count(*)::integer
    INTO v_history_count
    FROM payments.invoice_status_history AS history
    WHERE history.invoice_id = NEW.id
      AND history.invoice_version = NEW.invoice_version;

    IF v_history_count <> 1
       OR NOT EXISTS (
            SELECT 1
            FROM payments.invoice_status_history AS history
            WHERE history.invoice_id = NEW.id
              AND history.invoice_version = NEW.invoice_version
              AND history.from_status IS NOT DISTINCT FROM OLD.status
              AND history.to_status = NEW.status
              AND history.cause_type = 'CHAIN_EVENT'
              AND history.cause_id = v_transaction.id
              AND history.actor_type = 'SYSTEM'
              AND history.actor_user_id IS NULL
              AND history.reason_code = v_reason_code
              AND history.reason IS NULL
              AND history.snapshot = v_expected_snapshot
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'V28 invoice transition is missing exact immutable history';
    END IF;

    SELECT count(*)::integer
    INTO v_outbox_count
    FROM infra.outbox_events AS outbox
    WHERE outbox.aggregate_type = 'INVOICE'
      AND outbox.aggregate_id = NEW.id
      AND outbox.aggregate_version = NEW.invoice_version;

    IF v_outbox_count <> 1
       OR NOT EXISTS (
            SELECT 1
            FROM infra.outbox_events AS outbox
            WHERE outbox.aggregate_type = 'INVOICE'
              AND outbox.aggregate_id = NEW.id
              AND outbox.aggregate_version =
                  NEW.invoice_version
              AND outbox.event_type = v_event_type
              AND outbox.payload = v_expected_payload
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'V28 invoice transition is missing exact outbox event binding';
    END IF;

    RETURN NULL;
END
$function$;

CREATE FUNCTION payments.compute_finalized_exact_match_evidence_v1(
    p_blockchain_transaction_id uuid,
    p_invoice_id uuid,
    p_reservation_id uuid,
    p_finality_decision_id uuid,
    p_discovery_batch_id uuid,
    p_wallet_compliance_check_id uuid
)
RETURNS bytea
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, payments, chain, pg_temp
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
    v_transaction chain.blockchain_transactions%ROWTYPE;
    v_asset chain.chain_assets%ROWTYPE;
    v_invoice payments.invoices%ROWTYPE;
    v_reservation payments.invoice_amount_reservations%ROWTYPE;
    v_decision chain.chain_finality_decisions%ROWTYPE;
    v_batch chain.chain_dual_discovery_batches%ROWTYPE;
    v_compliance wallet.wallet_compliance_checks%ROWTYPE;
BEGIN
    SELECT * INTO STRICT v_transaction
    FROM chain.blockchain_transactions
    WHERE id = p_blockchain_transaction_id;

    SELECT * INTO STRICT v_invoice
    FROM payments.invoices
    WHERE id = p_invoice_id;

    SELECT * INTO STRICT v_asset
    FROM chain.chain_assets
    WHERE id = v_invoice.chain_asset_id;

    SELECT * INTO STRICT v_reservation
    FROM payments.invoice_amount_reservations
    WHERE id = p_reservation_id;

    SELECT * INTO STRICT v_decision
    FROM chain.chain_finality_decisions
    WHERE id = p_finality_decision_id
      AND blockchain_transaction_id = p_blockchain_transaction_id;

    SELECT * INTO STRICT v_batch
    FROM chain.chain_dual_discovery_batches
    WHERE batch_id = p_discovery_batch_id;

    SELECT * INTO STRICT v_compliance
    FROM wallet.wallet_compliance_checks
    WHERE id = p_wallet_compliance_check_id;

    RETURN public.digest(
        pg_catalog.convert_to(
            pg_catalog.jsonb_build_object(
                'contract', 'w2cpay-finalized-exact-match-v1',
                'transaction_id', v_transaction.id::text,
                'txid', v_transaction.txid,
                'event_index', v_transaction.event_index,
                'block_number', v_transaction.block_number::text,
                'block_hash', v_transaction.block_hash,
                'event_fingerprint_sha256',
                    pg_catalog.encode(
                        v_transaction.discovery_event_fingerprint_sha256,
                        'hex'
                    ),
                'invoice_id', v_invoice.id::text,
                'reservation_id', v_reservation.id::text,
                'chain_asset_id', v_invoice.chain_asset_id::text,
                'settlement_network', v_asset.network,
                'settlement_chain_id', v_asset.chain_id,
                'settlement_asset_code', v_asset.asset_code,
                'settlement_token_standard', v_asset.token_standard,
                'settlement_contract_address',
                    v_asset.contract_address,
                'settlement_contract_address_canonical',
                    pg_catalog.encode(
                        v_asset.contract_address_canonical,
                        'hex'
                    ),
                'settlement_decimals', v_asset.decimals,
                'settlement_finality_policy',
                    v_asset.finality_policy,
                'settlement_asset_status', v_asset.status,
                'address_canonical',
                    pg_catalog.encode(
                        v_invoice.payment_address_canonical,
                        'hex'
                    ),
                'amount_atomic', v_transaction.amount_atomic::text,
                'finality_decision_id', v_decision.id::text,
                'finality_fingerprint_sha256',
                    pg_catalog.encode(
                        v_decision.agreed_event_fingerprint_sha256,
                        'hex'
                    ),
                'discovery_batch_id', v_batch.batch_id::text,
                'discovery_comparison_fingerprint_sha256',
                    pg_catalog.encode(
                        v_batch.comparison_fingerprint_sha256,
                        'hex'
                    ),
                'wallet_compliance_check_id', v_compliance.id::text,
                'wallet_compliance_checked_at',
                    v_compliance.checked_at::text,
                'wallet_compliance_valid_until',
                    v_compliance.valid_until::text,
                'wallet_compliance_evidence_sha256',
                    CASE
                        WHEN v_compliance.evidence_hash IS NULL
                        THEN NULL
                        ELSE pg_catalog.encode(
                            v_compliance.evidence_hash,
                            'hex'
                        )
                    END
            )::text,
            'UTF8'
        ),
        'sha256'
    );
END
$function$;

-- Creating a trigger requires EXECUTE on its function at definition time.
-- The table owner is a NOLOGIN DDL principal, never a runtime capability.
GRANT EXECUTE ON FUNCTION
    chain.serialize_v28_discovery_conflict_v1(),
    chain.serialize_v28_shared_discovery_fact_v1(),
    payments.guard_v28_payment_allocation_mutation_v1(),
    payments.assert_v28_payment_allocation_v1(),
    chain.assert_v28_transaction_allocation_v1(),
    payments.assert_v28_invoice_funding_v1()
TO w2cpay_table_owner;

RESET ROLE;
SET ROLE w2cpay_table_owner;

CREATE TRIGGER trg_serialize_v28_discovery_conflict
BEFORE INSERT ON chain.chain_dual_discovery_batches
FOR EACH ROW
EXECUTE FUNCTION chain.serialize_v28_discovery_conflict_v1();

CREATE TRIGGER trg_serialize_v28_shared_discovery_fact
BEFORE INSERT ON chain.chain_dual_discovery_event_decisions
FOR EACH ROW
EXECUTE FUNCTION chain.serialize_v28_shared_discovery_fact_v1();

CREATE TRIGGER trg_guard_v28_payment_allocation_mutation
BEFORE UPDATE OR DELETE ON payments.payment_allocations
FOR EACH ROW
EXECUTE FUNCTION
    payments.guard_v28_payment_allocation_mutation_v1();

CREATE TRIGGER trg_guard_v28_payment_allocation_truncate
BEFORE TRUNCATE ON payments.payment_allocations
FOR EACH STATEMENT
EXECUTE FUNCTION
    payments.guard_v28_payment_allocation_mutation_v1();

CREATE CONSTRAINT TRIGGER ct_assert_v28_payment_allocation
AFTER INSERT OR UPDATE OR DELETE
ON payments.payment_allocations
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION payments.assert_v28_payment_allocation_v1();

CREATE CONSTRAINT TRIGGER ct_assert_v28_transaction_allocation
AFTER INSERT OR UPDATE
ON chain.blockchain_transactions
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION chain.assert_v28_transaction_allocation_v1();

CREATE CONSTRAINT TRIGGER ct_assert_v28_invoice_funding
AFTER UPDATE ON payments.invoices
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
WHEN (
    OLD.status IS DISTINCT FROM NEW.status
    OR OLD.received_payment_amount IS DISTINCT FROM
       NEW.received_payment_amount
    OR OLD.confirmed_payment_amount IS DISTINCT FROM
       NEW.confirmed_payment_amount
    OR OLD.received_amount_atomic IS DISTINCT FROM
       NEW.received_amount_atomic
    OR OLD.confirmed_amount_atomic IS DISTINCT FROM
       NEW.confirmed_amount_atomic
    OR OLD.funding_outcome IS DISTINCT FROM NEW.funding_outcome
    OR OLD.review_required IS DISTINCT FROM NEW.review_required
    OR OLD.invoice_version IS DISTINCT FROM NEW.invoice_version
    OR OLD.detected_at IS DISTINCT FROM NEW.detected_at
    OR OLD.paid_at IS DISTINCT FROM NEW.paid_at
)
EXECUTE FUNCTION payments.assert_v28_invoice_funding_v1();

COMMENT ON COLUMN
    payments.payment_allocations.match_contract_version
IS
    '1 means one immutable V28 finalized exact settlement fact';
COMMENT ON COLUMN
    payments.payment_allocations.wallet_compliance_check_id
IS
    'Exact CLEAR compliance evidence current and valid at paid_at';

RESET ROLE;
SET ROLE w2cpay_state_owner;

COMMENT ON FUNCTION
    chain.process_pending_finality_for_matcher_v1(integer)
IS
    'Bounded Matcher-only V2 SHARED finality evaluation; returns evaluated/satisfied/pending/conflict counts';
COMMENT ON FUNCTION
    payments.process_finalized_tron_exact_matches_v1(integer)
IS
    'Bounded Matcher-only finalized full-event TRON USDT exact settlement; returns scanned/matched/skipped counts';

REVOKE ALL ON FUNCTION
    chain.payment_fact_has_conflict_v1(uuid, uuid, uuid),
    payments.invoice_has_competing_finalized_exact_transfer_v1(
        uuid, uuid
    ),
    chain.serialize_v28_discovery_conflict_v1(),
    chain.serialize_v28_shared_discovery_fact_v1(),
    payments.record_v28_exact_transition_facts_v1(
        uuid, varchar, uuid, uuid, varchar, varchar
    ),
    payments.guard_v28_payment_allocation_mutation_v1(),
    payments.assert_v28_payment_allocation_v1(),
    chain.assert_v28_transaction_allocation_v1(),
    payments.assert_v28_invoice_funding_v1(),
    payments.compute_finalized_exact_match_evidence_v1(
        uuid, uuid, uuid, uuid, uuid, uuid
    )
FROM PUBLIC, w2cpay_api, w2cpay_worker, w2cpay_watcher,
     w2cpay_auth, w2cpay_bootstrap, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_readonly, w2cpay_backup,
     w2cpay_matcher;

REVOKE ALL ON FUNCTION
    chain.process_pending_finality_for_matcher_v1(integer),
    payments.process_finalized_tron_exact_matches_v1(integer)
FROM PUBLIC, w2cpay_api, w2cpay_worker, w2cpay_watcher,
     w2cpay_auth, w2cpay_bootstrap, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_readonly, w2cpay_backup,
     w2cpay_matcher;

GRANT EXECUTE ON FUNCTION
    chain.process_pending_finality_for_matcher_v1(integer),
    payments.process_finalized_tron_exact_matches_v1(integer)
TO w2cpay_matcher;

RESET ROLE;
SET ROLE w2cpay_table_owner;

GRANT USAGE ON SCHEMA chain, payments TO w2cpay_matcher;
REVOKE CREATE ON SCHEMA chain, payments FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
