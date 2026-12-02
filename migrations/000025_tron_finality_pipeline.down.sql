-- Loss-safe downgrade for the TRON finality evidence boundary.
--
-- Provider configuration, collector identities, leases, attestations, and
-- decisions are financial/security evidence.  A downgrade never deletes
-- them.  Only an entirely unused v25 boundary may be removed.

BEGIN;

SET ROLE w2cpay_table_owner;

-- Downgrade is a maintenance-window operation.  Lock every v25 evidence
-- relation plus both legacy settlement relations before the emptiness gate;
-- otherwise a concurrent owner/migrator transaction could commit a row after
-- the read and have it destroyed by the subsequent DROP.
LOCK TABLE
    chain.chain_provider_groups,
    chain.chain_providers,
    chain.chain_provider_endpoints,
    chain.chain_finality_policies,
    chain.chain_finality_attestor_principals,
    chain.chain_finality_probe_states,
    chain.chain_finality_attestations,
    chain.chain_finality_decisions,
    chain.chain_finality_decision_evidence,
    chain.blockchain_transactions,
    payments.payment_allocations
IN ACCESS EXCLUSIVE MODE;

DO $assert_v25_downgrade_tables_locked$
BEGIN
    IF (
        SELECT count(DISTINCT lock_state.relation)
        FROM pg_catalog.pg_locks AS lock_state
        WHERE lock_state.pid = pg_catalog.pg_backend_pid()
          AND lock_state.locktype = 'relation'
          AND lock_state.mode = 'AccessExclusiveLock'
          AND lock_state.granted
          AND lock_state.relation IN (
              'chain.chain_provider_groups'::regclass,
              'chain.chain_providers'::regclass,
              'chain.chain_provider_endpoints'::regclass,
              'chain.chain_finality_policies'::regclass,
              'chain.chain_finality_attestor_principals'::regclass,
              'chain.chain_finality_probe_states'::regclass,
              'chain.chain_finality_attestations'::regclass,
              'chain.chain_finality_decisions'::regclass,
              'chain.chain_finality_decision_evidence'::regclass,
              'chain.blockchain_transactions'::regclass,
              'payments.payment_allocations'::regclass
          )
    ) <> 11 THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'v25 downgrade evidence tables are not exclusively locked';
    END IF;
END
$assert_v25_downgrade_tables_locked$;

DO $preserve_v25_chain_finality_evidence$
BEGIN
    IF EXISTS (
        SELECT 1 FROM chain.chain_provider_groups LIMIT 1
    ) OR EXISTS (
        SELECT 1 FROM chain.chain_providers LIMIT 1
    ) OR EXISTS (
        SELECT 1 FROM chain.chain_provider_endpoints LIMIT 1
    ) OR EXISTS (
        SELECT 1 FROM chain.chain_finality_policies LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_finality_attestor_principals
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_finality_probe_states
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_finality_attestations
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_finality_decisions
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_finality_decision_evidence
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.blockchain_transactions AS transaction_state
        WHERE transaction_state.finality_decision_id IS NOT NULL
           OR transaction_state.finality_status = 'SATISFIED'
           OR transaction_state.confirmation_status = 'CONFIRMED'
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM payments.payment_allocations AS allocation
        WHERE allocation.finality_decision_id IS NOT NULL
           OR allocation.status = 'CONFIRMED'
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'refusing to remove persisted TRON finality configuration or evidence';
    END IF;
END
$preserve_v25_chain_finality_evidence$;

REVOKE ALL PRIVILEGES ON FUNCTION
    chain.claim_chain_finality_probes_v1(uuid, integer, integer),
    chain.ingest_chain_finality_attestation_v1(
        uuid, integer, uuid, bigint, varchar, varchar, varchar,
        bigint, varchar, bigint, varchar, bigint, varchar,
        timestamptz, varchar, integer, boolean, bytea, varchar,
        bytea, bytea, bytea, numeric, bytea, bytea, timestamptz
    ),
    chain.complete_chain_finality_probe_v1(
        uuid, integer, uuid, bigint, varchar, varchar, integer
    ),
    chain.evaluate_chain_finality_v1(uuid, bigint)
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_state_owner,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP TRIGGER assert_allocation_finality_decision
    ON payments.payment_allocations;
DROP TRIGGER assert_transaction_finality_decision
    ON chain.blockchain_transactions;
DROP TRIGGER assert_finality_evidence_quorum
    ON chain.chain_finality_decision_evidence;
DROP TRIGGER assert_finality_decision_quorum
    ON chain.chain_finality_decisions;

DROP FUNCTION chain.assert_chain_finality_decision_v1();
DROP FUNCTION chain.evaluate_chain_finality_v1(uuid, bigint);
DROP FUNCTION chain.complete_chain_finality_probe_v1(
    uuid, integer, uuid, bigint, varchar, varchar, integer
);
DROP FUNCTION chain.ingest_chain_finality_attestation_v1(
    uuid, integer, uuid, bigint, varchar, varchar, varchar,
    bigint, varchar, bigint, varchar, bigint, varchar,
    timestamptz, varchar, integer, boolean, bytea, varchar,
    bytea, bytea, bytea, numeric, bytea, bytea, timestamptz
);
DROP FUNCTION chain.claim_chain_finality_probes_v1(
    uuid,
    integer,
    integer
);
DROP FUNCTION chain.compute_tron_usdt_transfer_event_fingerprint_v1(
    varchar,
    integer,
    bigint,
    varchar,
    timestamptz,
    bytea,
    bytea,
    bytea,
    numeric
);

DROP TRIGGER reject_finality_attestor_principal_truncate
    ON chain.chain_finality_attestor_principals;
DROP TRIGGER validate_finality_attestor_principal
    ON chain.chain_finality_attestor_principals;
DROP FUNCTION chain.validate_finality_attestor_principal_v1();

DROP TRIGGER reject_finality_decision_evidence_truncate
    ON chain.chain_finality_decision_evidence;
DROP TRIGGER reject_finality_decision_evidence_update
    ON chain.chain_finality_decision_evidence;
DROP TRIGGER reject_finality_attestation_truncate
    ON chain.chain_finality_attestations;
DROP TRIGGER reject_finality_attestation_update
    ON chain.chain_finality_attestations;
DROP FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

DROP TRIGGER enforce_chain_provider_endpoint_update
    ON chain.chain_provider_endpoints;
DROP TRIGGER enforce_chain_finality_policy_update
    ON chain.chain_finality_policies;
DROP TRIGGER enforce_chain_provider_update
    ON chain.chain_providers;
DROP TRIGGER enforce_chain_provider_group_update
    ON chain.chain_provider_groups;
DROP FUNCTION chain.enforce_chain_finality_policy_update_v1();
DROP FUNCTION chain.enforce_chain_finality_config_update_v1();

ALTER TABLE payments.payment_allocations
    DROP CONSTRAINT fk_payment_allocation_finality_decision,
    DROP COLUMN finality_decision_id;

ALTER TABLE chain.blockchain_transactions
    DROP CONSTRAINT fk_blockchain_transaction_finality_decision,
    DROP COLUMN finality_decision_id;

DROP TABLE chain.chain_finality_decision_evidence;
DROP TABLE chain.chain_finality_decisions;
DROP TABLE chain.chain_finality_attestations;
DROP TABLE chain.chain_finality_probe_states;
DROP TABLE chain.chain_finality_attestor_principals;
DROP TABLE chain.chain_finality_policies;
DROP TABLE chain.chain_provider_endpoints;
DROP TABLE chain.chain_providers;
DROP TABLE chain.chain_provider_groups;

-- Exact v24 Watcher grants are restored only after the zero-evidence gate.
-- v24 still cannot produce a trusted PAID decision; this merely keeps an
-- application-image rollback structurally reversible in an unused database.
GRANT SELECT, INSERT
    ON chain.blockchain_transactions
    TO w2cpay_watcher;
GRANT UPDATE (
    block_number,
    block_hash,
    transaction_status,
    confirmation_status,
    finality_status,
    match_status,
    raw_payload,
    confirmed_at
) ON chain.blockchain_transactions
TO w2cpay_watcher;

GRANT SELECT, INSERT
    ON payments.payment_allocations
    TO w2cpay_watcher;
GRANT UPDATE (status, updated_at)
    ON payments.payment_allocations
    TO w2cpay_watcher;
GRANT INSERT
    ON payments.manual_review_cases,
       wallet.wallet_compliance_checks
    TO w2cpay_watcher;
GRANT UPDATE (
    health_status,
    compliance_status,
    compliance_checked_at,
    compliance_valid_until,
    status,
    quarantined_at,
    quarantine_reason,
    health_checked_at,
    updated_at,
    version
) ON wallet.wallets
TO w2cpay_watcher;

REVOKE USAGE ON SCHEMA chain
    FROM w2cpay_finality_attestor;

RESET ROLE;

ALTER ROLE w2cpay_finality_attestor
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL
    VALID UNTIL 'infinity';
ALTER ROLE w2cpay_finality_attestor RESET ALL;

DO $reset_finality_attestor_database_settings$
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
        WHERE role_state.rolname = 'w2cpay_finality_attestor'
          AND setting_state.setdatabase <> 0
    LOOP
        EXECUTE pg_catalog.format(
            'ALTER ROLE w2cpay_finality_attestor IN DATABASE %I RESET ALL',
            role_setting.datname
        );
    END LOOP;
END
$reset_finality_attestor_database_settings$;

ALTER ROLE w2cpay_finality_attestor
    SET search_path = pg_catalog, chain;

COMMIT;
