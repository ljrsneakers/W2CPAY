-- Continuous reconciliation for V28-proven paid invoices.
--
-- V29 deliberately consumes only immutable evidence which remains unrecorded
-- after an exact V28 settlement:
--   * a contradictory finality attestation,
--   * a V27 RECORDED_CONFLICT exact witness for the settled event (a batch
--     range is only a search prefilter; block witnesses additionally require
--     a complete, differing block observation at the settlement height), or
--   * another committed V2 SHARED SUCCESS transfer with the same exact tuple.
--
-- Current provider, endpoint, policy, wallet, or compliance configuration is
-- not reconciliation evidence. Normal configuration rotation must never
-- rewrite historical money truth.
--
-- Source timestamps are evidence context, not visibility ordering.  A source
-- transaction may assign its timestamp before waiting on V28's locks and
-- become visible only after PAID commits, so no source timestamp is compared
-- with paid_at when deciding whether a contradiction is eligible.

BEGIN;

DO $assert_reconciler_two_phase_disabled$
BEGIN
    IF pg_catalog.current_setting(
        'max_prepared_transactions'
    )::integer <> 0 THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'paid payment reconciliation requires max_prepared_transactions=0';
    END IF;
END
$assert_reconciler_two_phase_disabled$;

DO $bootstrap_reconciler_role$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_reconciler'
    ) THEN
        CREATE ROLE w2cpay_reconciler
            NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
END
$bootstrap_reconciler_role$;

ALTER ROLE w2cpay_reconciler
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL
    VALID UNTIL 'infinity';
ALTER ROLE w2cpay_reconciler RESET ALL;

DO $reset_reconciler_database_settings$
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
        WHERE role_state.rolname = 'w2cpay_reconciler'
          AND setting_state.setdatabase <> 0
    LOOP
        EXECUTE pg_catalog.format(
            'ALTER ROLE w2cpay_reconciler IN DATABASE %I RESET ALL',
            role_setting.datname
        );
    END LOOP;
END
$reset_reconciler_database_settings$;

ALTER ROLE w2cpay_reconciler
    SET search_path = pg_catalog, payments;

DO $normalize_reconciler_memberships$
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
            granted.rolname = 'w2cpay_reconciler'
            OR member.rolname = 'w2cpay_reconciler'
            OR grantor.rolname = 'w2cpay_reconciler'
        )
          AND NOT (
              granted.rolname = 'w2cpay_reconciler'
              AND member.rolname = 'w2cpay_reconciler_login'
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
$normalize_reconciler_memberships$;

DO $assert_clean_reconciler_capability$
DECLARE
    v_role_oid oid;
BEGIN
    SELECT role_state.oid
    INTO v_role_oid
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = 'w2cpay_reconciler';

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
                  WHERE database_state.datname = current_database()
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
                pg_catalog.acldefault('d', database_state.datdba)
            )
        ) AS database_acl
        WHERE database_state.datname = current_database()
          AND database_acl.grantee = v_role_oid
          AND database_acl.privilege_type <> 'CONNECT'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'pre-existing w2cpay_reconciler has a residual shared dependency';
    END IF;
END
$assert_clean_reconciler_capability$;

SET ROLE w2cpay_table_owner;

LOCK TABLE
    chain.blockchain_transactions,
    chain.chain_finality_decisions,
    chain.chain_finality_policies,
    payments.invoices,
    payments.manual_review_cases
IN SHARE ROW EXCLUSIVE MODE;

DO $reject_misaligned_active_case_preflight$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM payments.invoices AS invoice
        JOIN payments.manual_review_cases AS review_case
          ON review_case.invoice_id = invoice.id
         AND review_case.status IN ('OPEN', 'IN_PROGRESS')
        WHERE invoice.status <> 'MANUAL_REVIEW'
           OR NOT invoice.review_required
           OR review_case.merchant_id <> invoice.merchant_id
           OR review_case.store_id <> invoice.store_id
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'pre-existing active manual review case is not tenant/status aligned';
    END IF;
END
$reject_misaligned_active_case_preflight$;

CREATE TABLE chain.chain_finality_decision_policy_snapshots (
    finality_decision_id uuid PRIMARY KEY,
    blockchain_transaction_id uuid NOT NULL UNIQUE,
    chain_asset_id uuid NOT NULL
        REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
    policy_version integer NOT NULL,
    required_independent_groups smallint NOT NULL,
    not_found_solidified_margin_blocks integer NOT NULL,
    snapshot_basis varchar(32) NOT NULL,
    decision_decided_at timestamptz NOT NULL,
    snapshot_sha256 bytea NOT NULL,
    captured_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_finality_policy_snapshot_decision
        FOREIGN KEY (
            finality_decision_id,
            blockchain_transaction_id
        )
        REFERENCES chain.chain_finality_decisions (
            id,
            blockchain_transaction_id
        )
        ON DELETE RESTRICT,
    CONSTRAINT ck_finality_policy_snapshot_values CHECK (
        policy_version >= 1
        AND required_independent_groups BETWEEN 2 AND 5
        AND not_found_solidified_margin_blocks BETWEEN 0 AND 1000
        AND snapshot_basis IN (
            'EXACT_POLICY_ROW',
            'CONSERVATIVE_V25_MAX'
        )
        AND (
            snapshot_basis <> 'CONSERVATIVE_V25_MAX'
            OR not_found_solidified_margin_blocks = 1000
        )
    ),
    CONSTRAINT ck_finality_policy_snapshot_hash CHECK (
        octet_length(snapshot_sha256) = 32
        AND snapshot_sha256 <> decode(repeat('00', 32), 'hex')
    ),
    CONSTRAINT ck_finality_policy_snapshot_time CHECK (
        captured_at >= decision_decided_at
    )
);

CREATE TABLE payments.paid_reconciliation_scan_state (
    singleton_id smallint PRIMARY KEY DEFAULT 1,
    last_paid_at timestamptz,
    last_invoice_id uuid,
    scan_through_paid_at timestamptz,
    scan_through_invoice_id uuid,
    scan_generation bigint NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_paid_reconciliation_scan_singleton CHECK (
        singleton_id = 1
    ),
    CONSTRAINT ck_paid_reconciliation_scan_cursor CHECK (
        (last_paid_at IS NULL) = (last_invoice_id IS NULL)
        AND (scan_through_paid_at IS NULL) =
            (scan_through_invoice_id IS NULL)
        AND (
            last_paid_at IS NULL
            OR scan_through_paid_at IS NOT NULL
        )
        AND (
            last_paid_at IS NULL
            OR (last_paid_at, last_invoice_id) <=
               (scan_through_paid_at, scan_through_invoice_id)
        )
        AND scan_generation >= 1
    )
);

INSERT INTO payments.paid_reconciliation_scan_state (
    singleton_id
) VALUES (1);

CREATE TABLE payments.payment_reconciliation_findings (
    id uuid PRIMARY KEY,
    finding_no varchar(40) NOT NULL UNIQUE,
    invoice_id uuid NOT NULL
        REFERENCES payments.invoices(id) ON DELETE RESTRICT,
    allocation_id uuid NOT NULL
        REFERENCES payments.payment_allocations(id) ON DELETE RESTRICT,
    settlement_transaction_id uuid NOT NULL
        REFERENCES chain.blockchain_transactions(id) ON DELETE RESTRICT,
    trigger_transaction_id uuid
        REFERENCES chain.blockchain_transactions(id) ON DELETE RESTRICT,
    trigger_attestation_id uuid
        REFERENCES chain.chain_finality_attestations(id) ON DELETE RESTRICT,
    trigger_discovery_batch_id uuid
        REFERENCES chain.chain_dual_discovery_batches(batch_id)
        ON DELETE RESTRICT,
    trigger_conflict_witness_id uuid
        REFERENCES chain.chain_dual_discovery_conflict_witnesses(id)
        ON DELETE RESTRICT,
    manual_review_case_id uuid NOT NULL
        REFERENCES payments.manual_review_cases(id) ON DELETE RESTRICT,
    prior_paid_outbox_id uuid NOT NULL
        REFERENCES infra.outbox_events(id) ON DELETE RESTRICT,
    prior_paid_outbox_aggregate_version bigint NOT NULL,
    prior_paid_outbox_state varchar(20) NOT NULL,
    prior_paid_outbox_attempt_count integer NOT NULL,
    prior_paid_outbox_available_at timestamptz NOT NULL,
    prior_paid_outbox_locked_by uuid,
    prior_paid_outbox_locked_until timestamptz,
    prior_paid_outbox_last_error_code varchar(64),
    prior_paid_outbox_published_at timestamptz,
    paid_outbox_superseded_at timestamptz,
    paid_outbox_may_have_escaped boolean NOT NULL,
    finding_type varchar(40) NOT NULL,
    reason_code varchar(64) NOT NULL,
    prior_status varchar(24) NOT NULL,
    prior_invoice_version bigint NOT NULL,
    review_invoice_version bigint NOT NULL,
    terminal_status_at timestamptz NOT NULL,
    prior_funding_outcome varchar(16) NOT NULL,
    prior_received_payment_amount numeric(38,18) NOT NULL,
    prior_confirmed_payment_amount numeric(38,18) NOT NULL,
    prior_received_amount_atomic numeric(78,0) NOT NULL,
    prior_confirmed_amount_atomic numeric(78,0) NOT NULL,
    prior_detected_at timestamptz NOT NULL,
    prior_paid_at timestamptz NOT NULL,
    finding_fingerprint_sha256 bytea NOT NULL,
    evidence jsonb NOT NULL,
    evidence_sha256 bytea NOT NULL,
    found_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_payment_reconciliation_finding
        UNIQUE (invoice_id, finding_fingerprint_sha256),
    CONSTRAINT uq_payment_reconciliation_invoice_version
        UNIQUE (invoice_id, review_invoice_version),
    CONSTRAINT ck_payment_reconciliation_finding_type CHECK (
        (
            finding_type = 'LATE_FINALITY_CONTRADICTION'
            AND reason_code = 'V29_LATE_FINALITY_CONTRADICTION'
            AND trigger_transaction_id IS NULL
            AND trigger_attestation_id IS NOT NULL
            AND trigger_discovery_batch_id IS NULL
            AND trigger_conflict_witness_id IS NULL
        )
        OR (
            finding_type = 'CANONICAL_REORG_CONFLICT'
            AND reason_code = 'V29_CANONICAL_REORG_CONFLICT'
            AND trigger_transaction_id IS NULL
            AND trigger_attestation_id IS NULL
            AND trigger_discovery_batch_id IS NOT NULL
            AND trigger_conflict_witness_id IS NOT NULL
        )
        OR (
            finding_type = 'ADDITIONAL_EXACT_TRANSFER'
            AND reason_code = 'V29_ADDITIONAL_EXACT_TRANSFER'
            AND trigger_transaction_id IS NOT NULL
            AND trigger_attestation_id IS NULL
            AND trigger_discovery_batch_id IS NOT NULL
            AND trigger_conflict_witness_id IS NULL
        )
    ),
    CONSTRAINT ck_payment_reconciliation_versions CHECK (
        prior_invoice_version >= 1
        AND review_invoice_version = prior_invoice_version + 1
        AND prior_status IN ('PAID', 'MANUAL_REVIEW')
    ),
    CONSTRAINT ck_payment_reconciliation_paid_outbox CHECK (
        prior_paid_outbox_state IN (
            'PENDING', 'FAILED', 'PROCESSING', 'PUBLISHED', 'DEAD'
        )
        AND prior_paid_outbox_aggregate_version >= 1
        AND prior_paid_outbox_attempt_count >= 0
        AND paid_outbox_may_have_escaped =
            NOT (
                prior_paid_outbox_state = 'PENDING'
                AND prior_paid_outbox_attempt_count = 0
                AND prior_paid_outbox_locked_by IS NULL
                AND prior_paid_outbox_locked_until IS NULL
                AND prior_paid_outbox_last_error_code IS NULL
                AND prior_paid_outbox_published_at IS NULL
            )
        AND (
            (
                prior_paid_outbox_state = 'PROCESSING'
                AND prior_paid_outbox_locked_by IS NOT NULL
                AND prior_paid_outbox_locked_until IS NOT NULL
            )
            OR prior_paid_outbox_state <> 'PROCESSING'
        )
        AND (
            (
                prior_paid_outbox_state = 'PUBLISHED'
                AND prior_paid_outbox_published_at IS NOT NULL
                AND paid_outbox_superseded_at IS NULL
            )
            OR (
                prior_paid_outbox_state <> 'PUBLISHED'
                AND prior_paid_outbox_published_at IS NULL
                AND paid_outbox_superseded_at IS NOT NULL
            )
        )
    ),
    CONSTRAINT ck_payment_reconciliation_money CHECK (
        prior_funding_outcome = 'EXACT'
        AND prior_received_payment_amount > 0
        AND prior_received_payment_amount =
            prior_confirmed_payment_amount
        AND prior_received_amount_atomic > 0
        AND prior_received_amount_atomic =
            prior_confirmed_amount_atomic
        AND prior_detected_at <= prior_paid_at
    ),
    CONSTRAINT ck_payment_reconciliation_hashes CHECK (
        octet_length(finding_fingerprint_sha256) = 32
        AND finding_fingerprint_sha256 <>
            decode(repeat('00', 32), 'hex')
        AND octet_length(evidence_sha256) = 32
        AND evidence_sha256 <> decode(repeat('00', 32), 'hex')
    ),
    CONSTRAINT ck_payment_reconciliation_evidence CHECK (
        jsonb_typeof(evidence) = 'object'
        AND pg_column_size(evidence) <= 32768
    ),
    CONSTRAINT ck_payment_reconciliation_time CHECK (
        terminal_status_at <= found_at
        AND created_at >= found_at
    )
);

CREATE INDEX ix_payment_reconciliation_invoice
    ON payments.payment_reconciliation_findings (
        invoice_id,
        review_invoice_version,
        created_at,
        id
    );

CREATE INDEX ix_payment_reconciliation_attestation
    ON chain.chain_finality_attestations (
        blockchain_transaction_id,
        created_at,
        id
    );

CREATE INDEX ix_payment_reconciliation_conflict_batch
    ON chain.chain_dual_discovery_batches (
        chain_asset_id,
        scan_from_block,
        scan_through_block,
        batch_id
    )
    INCLUDE (recorded_at)
    WHERE outcome_status = 'RECORDED_CONFLICT';

CREATE INDEX ix_payment_reconciliation_conflict_block_range
    ON chain.chain_dual_discovery_batches
    USING gist (
        int8range(scan_from_block, scan_through_block, '[]')
    )
    WHERE outcome_status = 'RECORDED_CONFLICT';

CREATE INDEX ix_payment_reconciliation_shared_event
    ON chain.chain_dual_discovery_event_decisions (
        blockchain_transaction_id,
        created_at,
        batch_id
    )
    WHERE observation_status = 'SHARED';

CREATE INDEX ix_paid_reconciliation_candidates
    ON payments.invoices (paid_at, id)
    WHERE status IN ('PAID', 'MANUAL_REVIEW')
      AND paid_at IS NOT NULL
      AND funding_outcome = 'EXACT';

GRANT SELECT, INSERT ON TABLE
    payments.payment_reconciliation_findings,
    chain.chain_finality_decision_policy_snapshots
TO w2cpay_state_owner;

GRANT SELECT ON TABLE
    chain.chain_dual_discovery_block_observations
TO w2cpay_state_owner;

GRANT SELECT ON TABLE
    payments.paid_reconciliation_scan_state
TO w2cpay_state_owner;

GRANT UPDATE (
    last_paid_at,
    last_invoice_id,
    scan_through_paid_at,
    scan_through_invoice_id,
    scan_generation,
    updated_at
) ON TABLE payments.paid_reconciliation_scan_state
TO w2cpay_state_owner;

GRANT INSERT ON TABLE
    payments.manual_review_cases
TO w2cpay_state_owner;

GRANT UPDATE (
    state,
    available_at,
    locked_by,
    locked_until,
    last_error_code
) ON TABLE infra.outbox_events
TO w2cpay_state_owner;

GRANT CREATE ON SCHEMA payments, chain TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

-- V28 evidence payloads contain timestamptz::text.  Pin DateStyle in-place so
-- fresh and upgraded databases produce the same immutable hashes.
ALTER FUNCTION payments.record_v28_exact_transition_facts_v1(
    uuid, varchar, uuid, uuid, varchar, varchar
) SET DateStyle = 'ISO, YMD';
ALTER FUNCTION payments.assert_v28_invoice_funding_v1()
    SET DateStyle = 'ISO, YMD';
ALTER FUNCTION payments.compute_finalized_exact_match_evidence_v1(
    uuid, uuid, uuid, uuid, uuid, uuid
) SET DateStyle = 'ISO, YMD';

CREATE FUNCTION chain.conflict_witness_impacts_transaction_v1(
    p_conflict_witness_id uuid,
    p_blockchain_transaction_id uuid
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
    SELECT EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_conflict_witnesses
             AS witness
        JOIN chain.chain_dual_discovery_batches AS batch_state
          ON batch_state.batch_id = witness.batch_id
        JOIN chain.blockchain_transactions AS transaction_state
          ON transaction_state.id = p_blockchain_transaction_id
        WHERE witness.id = p_conflict_witness_id
          AND batch_state.chain_asset_id =
              transaction_state.chain_asset_id
          AND batch_state.outcome_status = 'RECORDED_CONFLICT'
          AND batch_state.scan_from_block <=
              transaction_state.block_number
          AND batch_state.scan_through_block >=
              transaction_state.block_number
          AND (
              (
                  witness.conflict_type IN (
                      'EVENT_FACT_MISMATCH',
                      'TX_FACT_MISMATCH'
                  )
                  AND witness.txid = transaction_state.txid
                  AND witness.event_index =
                      transaction_state.event_index
              )
              OR (
                  witness.conflict_type IN (
                      'HEADER_MISMATCH',
                      'HISTORICAL_SOURCE_DRIFT',
                      'REORG_SUSPECTED'
                  )
                  AND EXISTS (
                      SELECT 1
                      FROM chain.chain_dual_discovery_block_observations
                           AS block_observation
                      WHERE block_observation.batch_id =
                            batch_state.batch_id
                        AND block_observation.block_number =
                            transaction_state.block_number
                        AND block_observation.complete
                        AND block_observation.block_hash <>
                            transaction_state.block_hash
                  )
              )
          )
    )
$function$;

-- V28 conservatively rejected every RECORDED_CONFLICT batch covering a
-- settlement block.  Replace the three legacy broad-range gates in-place so
-- upgraded databases use the same exact witness semantics as V29.  The
-- replacement is fail-closed: an unexpected V28 function body aborts upgrade.
DO $tighten_v28_conflict_gates$
DECLARE
    v_definition text;
    v_rewritten text;
    v_occurrences integer;
    v_target regprocedure;
    v_old_payment_fact constant text := $old_fact$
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
$old_fact$;
    v_new_payment_fact constant text := $new_fact$
    IF EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches AS conflict_batch
        JOIN chain.chain_dual_discovery_conflict_witnesses AS witness
          ON witness.batch_id = conflict_batch.batch_id
        WHERE conflict_batch.chain_asset_id =
              v_transaction.chain_asset_id
          AND conflict_batch.outcome_status = 'RECORDED_CONFLICT'
          AND int8range(
                  conflict_batch.scan_from_block,
                  conflict_batch.scan_through_block,
                  '[]'
              ) @> v_transaction.block_number
          AND chain.conflict_witness_impacts_transaction_v1(
            witness.id,
            v_transaction.id
        )
    ) THEN
$new_fact$;
    v_old_candidate constant text := $old_candidate$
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
$old_candidate$;
    v_new_candidate constant text := $new_candidate$
          AND NOT EXISTS (
              SELECT 1
              FROM chain.chain_dual_discovery_batches
                   AS conflict_batch
              JOIN chain.chain_dual_discovery_conflict_witnesses
                   AS witness
                ON witness.batch_id = conflict_batch.batch_id
              WHERE conflict_batch.chain_asset_id =
                    transaction_state.chain_asset_id
                AND conflict_batch.outcome_status =
                    'RECORDED_CONFLICT'
                AND int8range(
                        conflict_batch.scan_from_block,
                        conflict_batch.scan_through_block,
                        '[]'
                    ) @> transaction_state.block_number
                AND chain.conflict_witness_impacts_transaction_v1(
                  witness.id,
                  transaction_state.id
              )
          )
$new_candidate$;
BEGIN
    v_target :=
        'chain.payment_fact_has_conflict_v1(uuid,uuid,uuid)'::regprocedure;
    v_definition := pg_catalog.pg_get_functiondef(v_target);
    v_occurrences := (
        pg_catalog.length(v_definition) -
        pg_catalog.length(
            pg_catalog.replace(v_definition, v_old_payment_fact, '')
        )
    ) / pg_catalog.length(v_old_payment_fact);
    IF v_occurrences <> 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'unexpected V28 payment conflict helper body; refusing V29 rewrite';
    END IF;
    v_rewritten := pg_catalog.replace(
        v_definition,
        v_old_payment_fact,
        v_new_payment_fact
    );
    EXECUTE v_rewritten;

    FOREACH v_target IN ARRAY ARRAY[
        'payments.process_finalized_tron_exact_matches_v1(integer)'::regprocedure,
        'chain.process_pending_finality_for_matcher_v1(integer)'::regprocedure
    ]
    LOOP
        v_definition := pg_catalog.pg_get_functiondef(v_target);
        v_occurrences := (
            pg_catalog.length(v_definition) -
            pg_catalog.length(
                pg_catalog.replace(v_definition, v_old_candidate, '')
            )
        ) / pg_catalog.length(v_old_candidate);
        IF v_occurrences <> 1 THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE =
                    'unexpected V28 Matcher candidate body; refusing V29 rewrite';
        END IF;
        v_rewritten := pg_catalog.replace(
            v_definition,
            v_old_candidate,
            v_new_candidate
        );
        EXECUTE v_rewritten;
    END LOOP;
END
$tighten_v28_conflict_gates$;

CREATE FUNCTION chain.compute_finality_policy_snapshot_sha256_v1(
    p_finality_decision_id uuid,
    p_blockchain_transaction_id uuid,
    p_chain_asset_id uuid,
    p_policy_version integer,
    p_required_independent_groups smallint,
    p_not_found_solidified_margin_blocks integer,
    p_snapshot_basis varchar,
    p_decision_decided_at timestamptz
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog, public, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
AS $function$
    SELECT public.digest(
        pg_catalog.convert_to(
            pg_catalog.jsonb_build_object(
                'contract',
                    'w2cpay-finality-decision-policy-snapshot-v1',
                'finality_decision_id',
                    p_finality_decision_id::text,
                'blockchain_transaction_id',
                    p_blockchain_transaction_id::text,
                'chain_asset_id', p_chain_asset_id::text,
                'policy_version', p_policy_version,
                'required_independent_groups',
                    p_required_independent_groups,
                'not_found_solidified_margin_blocks',
                    p_not_found_solidified_margin_blocks,
                'snapshot_basis', p_snapshot_basis,
                'decision_decided_at',
                    p_decision_decided_at::text
            )::text,
            'UTF8'
        ),
        'sha256'
    )
$function$;

CREATE FUNCTION chain.assert_finality_policy_snapshot_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, public, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
DECLARE
    v_decision chain.chain_finality_decisions%ROWTYPE;
    v_transaction chain.blockchain_transactions%ROWTYPE;
    v_policy chain.chain_finality_policies%ROWTYPE;
BEGIN
    SELECT * INTO v_decision
    FROM chain.chain_finality_decisions
    WHERE id = NEW.finality_decision_id
      AND blockchain_transaction_id =
          NEW.blockchain_transaction_id;

    SELECT * INTO v_transaction
    FROM chain.blockchain_transactions
    WHERE id = NEW.blockchain_transaction_id;

    SELECT * INTO v_policy
    FROM chain.chain_finality_policies
    WHERE chain_asset_id = NEW.chain_asset_id;

    IF v_decision.id IS NULL
       OR v_transaction.id IS NULL
       OR v_decision.status <> 'SATISFIED'
       OR v_decision.decided_at IS NULL
       OR v_transaction.chain_asset_id <> NEW.chain_asset_id
       OR v_decision.policy_version <> NEW.policy_version
       OR v_decision.required_independent_groups <>
          NEW.required_independent_groups
       OR v_decision.decided_at IS DISTINCT FROM
          NEW.decision_decided_at
       OR (
            NEW.snapshot_basis = 'EXACT_POLICY_ROW'
            AND (
                v_policy.chain_asset_id IS NULL
                OR v_policy.policy_version <> NEW.policy_version
                OR v_policy.required_independent_groups <>
                   NEW.required_independent_groups
                OR v_policy.not_found_solidified_margin_blocks <>
                   NEW.not_found_solidified_margin_blocks
            )
       )
       OR (
            NEW.snapshot_basis = 'CONSERVATIVE_V25_MAX'
            AND (
                NEW.not_found_solidified_margin_blocks <> 1000
                OR (
                    v_policy.chain_asset_id IS NOT NULL
                    AND v_policy.policy_version = NEW.policy_version
                    AND v_policy.required_independent_groups =
                        NEW.required_independent_groups
                )
            )
       )
       OR NEW.snapshot_sha256 IS DISTINCT FROM
          chain.compute_finality_policy_snapshot_sha256_v1(
              NEW.finality_decision_id,
              NEW.blockchain_transaction_id,
              NEW.chain_asset_id,
              NEW.policy_version,
              NEW.required_independent_groups,
              NEW.not_found_solidified_margin_blocks,
              NEW.snapshot_basis,
              NEW.decision_decided_at
          )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'finality policy snapshot is not bound to the SATISFIED decision';
    END IF;

    RETURN NULL;
END
$function$;

CREATE FUNCTION chain.capture_finality_policy_snapshot_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, public, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
DECLARE
    v_transaction chain.blockchain_transactions%ROWTYPE;
    v_policy chain.chain_finality_policies%ROWTYPE;
    v_margin integer;
    v_captured_at timestamptz;
BEGIN
    IF NEW.status <> 'SATISFIED'
       OR (
           TG_OP = 'UPDATE'
           AND OLD.status = 'SATISFIED'
       )
    THEN
        RETURN NULL;
    END IF;

    SELECT * INTO v_transaction
    FROM chain.blockchain_transactions
    WHERE id = NEW.blockchain_transaction_id;

    SELECT * INTO v_policy
    FROM chain.chain_finality_policies
    WHERE chain_asset_id = v_transaction.chain_asset_id
    FOR SHARE;

    IF v_transaction.id IS NULL
       OR v_policy.chain_asset_id IS NULL
       OR NEW.decided_at IS NULL
       OR v_policy.status <> 'ACTIVE'
       OR NEW.policy_version <> v_policy.policy_version
       OR NEW.required_independent_groups <>
          v_policy.required_independent_groups
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'SATISFIED decision lacks a current policy for immutable snapshot';
    END IF;

    v_margin :=
        v_policy.not_found_solidified_margin_blocks;
    v_captured_at := clock_timestamp();

    INSERT INTO chain.chain_finality_decision_policy_snapshots (
        finality_decision_id,
        blockchain_transaction_id,
        chain_asset_id,
        policy_version,
        required_independent_groups,
        not_found_solidified_margin_blocks,
        snapshot_basis,
        decision_decided_at,
        snapshot_sha256,
        captured_at
    ) VALUES (
        NEW.id,
        NEW.blockchain_transaction_id,
        v_transaction.chain_asset_id,
        NEW.policy_version,
        NEW.required_independent_groups,
        v_margin,
        'EXACT_POLICY_ROW',
        NEW.decided_at,
        chain.compute_finality_policy_snapshot_sha256_v1(
            NEW.id,
            NEW.blockchain_transaction_id,
            v_transaction.chain_asset_id,
            NEW.policy_version,
            NEW.required_independent_groups,
            v_margin,
            'EXACT_POLICY_ROW',
            NEW.decided_at
        ),
        v_captured_at
    );

    RETURN NULL;
END
$function$;

CREATE FUNCTION chain.reject_finality_policy_snapshot_mutation_v1()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (
            SELECT 1
            FROM chain.chain_finality_decision_policy_snapshots
            LIMIT 1
        ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'finality decision policy snapshots are immutable';
        END IF;
        RETURN NULL;
    END IF;

    RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE =
            'finality decision policy snapshots are immutable';
END
$function$;

CREATE FUNCTION payments.assert_manual_review_case_alignment_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
DECLARE
    v_invoice payments.invoices%ROWTYPE;
    v_case payments.manual_review_cases%ROWTYPE;
    v_requires_v29_binding boolean;
BEGIN
    IF TG_TABLE_NAME = 'manual_review_cases' THEN
        IF NEW.invoice_id IS NULL
           OR NEW.status NOT IN ('OPEN', 'IN_PROGRESS')
        THEN
            RETURN NULL;
        END IF;

        SELECT * INTO v_invoice
        FROM payments.invoices
        WHERE id = NEW.invoice_id;

        v_requires_v29_binding := EXISTS (
            SELECT 1
            FROM payments.payment_reconciliation_findings AS finding
            WHERE finding.invoice_id = v_invoice.id
              AND finding.review_invoice_version =
                  v_invoice.invoice_version
        );

        IF v_invoice.id IS NULL
           OR v_invoice.status <> 'MANUAL_REVIEW'
           OR NOT v_invoice.review_required
           OR NEW.merchant_id <> v_invoice.merchant_id
           OR NEW.store_id <> v_invoice.store_id
           OR (
                v_requires_v29_binding
                AND NOT EXISTS (
                    SELECT 1
                    FROM payments.payment_reconciliation_findings
                         AS finding
                    WHERE finding.invoice_id = v_invoice.id
                      AND finding.manual_review_case_id = NEW.id
                      AND finding.review_invoice_version =
                          v_invoice.invoice_version
                      AND finding.settlement_transaction_id
                          IS NOT DISTINCT FROM NEW.transaction_id
                )
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'active manual review case is not aligned with its invoice';
        END IF;

        RETURN NULL;
    ELSIF TG_TABLE_NAME = 'invoices' THEN
        IF NEW.status <> 'MANUAL_REVIEW'
           OR NOT NEW.review_required
        THEN
            IF EXISTS (
                SELECT 1
                FROM payments.manual_review_cases AS review_case
                WHERE review_case.invoice_id = NEW.id
                  AND review_case.status IN ('OPEN', 'IN_PROGRESS')
            ) THEN
                RAISE EXCEPTION USING
                    ERRCODE = '23514',
                    MESSAGE =
                        'non-review invoice cannot retain an active manual review case';
            END IF;
            RETURN NULL;
        END IF;

        SELECT * INTO v_case
        FROM payments.manual_review_cases
        WHERE invoice_id = NEW.id
          AND status IN ('OPEN', 'IN_PROGRESS');

        IF v_case.id IS NOT NULL
           AND (
               v_case.merchant_id <> NEW.merchant_id
               OR v_case.store_id <> NEW.store_id
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'active manual review case crosses its invoice tenant';
        END IF;

        v_requires_v29_binding := EXISTS (
            SELECT 1
            FROM payments.payment_reconciliation_findings AS finding
            WHERE finding.invoice_id = NEW.id
              AND finding.review_invoice_version =
                  NEW.invoice_version
        );

        IF v_requires_v29_binding AND (
            v_case.id IS NULL
            OR NOT EXISTS (
                SELECT 1
                FROM payments.payment_reconciliation_findings
                     AS finding
                WHERE finding.invoice_id = NEW.id
                  AND finding.manual_review_case_id = v_case.id
                  AND finding.review_invoice_version =
                      NEW.invoice_version
                  AND finding.settlement_transaction_id
                      IS NOT DISTINCT FROM v_case.transaction_id
            )
        )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'funded manual review invoice lacks its exact V29 case binding';
        END IF;

        RETURN NULL;
    END IF;

    RAISE EXCEPTION USING
        ERRCODE = '55000',
        MESSAGE =
            'unexpected manual review alignment relation';
END
$function$;

CREATE FUNCTION payments.guard_reconciled_manual_review_case_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM payments.payment_reconciliation_findings AS finding
        WHERE finding.manual_review_case_id = OLD.id
    ) THEN
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        END IF;
        RETURN NEW;
    END IF;

    IF TG_OP = 'DELETE'
       OR NEW.merchant_id IS DISTINCT FROM OLD.merchant_id
       OR NEW.store_id IS DISTINCT FROM OLD.store_id
       OR NEW.invoice_id IS DISTINCT FROM OLD.invoice_id
       OR NEW.transaction_id IS DISTINCT FROM OLD.transaction_id
       OR NEW.status NOT IN ('OPEN', 'IN_PROGRESS')
       OR NEW.pending_chain_work IS DISTINCT FROM true
       OR NEW.watcher_safe_at IS NOT NULL
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'V29 reconciliation case cannot be detached or resolved automatically';
    END IF;

    RETURN NEW;
END
$function$;

CREATE FUNCTION payments.compute_paid_reconciliation_fingerprint_v1(
    p_invoice_id uuid,
    p_finding_type varchar,
    p_trigger_transaction_id uuid,
    p_trigger_attestation_id uuid,
    p_trigger_discovery_batch_id uuid,
    p_trigger_conflict_witness_id uuid
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog, public, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
AS $function$
    SELECT public.digest(
        pg_catalog.convert_to(
            pg_catalog.jsonb_build_object(
                'contract',
                    'w2cpay-paid-reconciliation-finding-identity-v1',
                'invoice_id', p_invoice_id::text,
                'finding_type', p_finding_type,
                'trigger_transaction_id',
                    p_trigger_transaction_id::text,
                'trigger_attestation_id',
                    p_trigger_attestation_id::text,
                'trigger_discovery_batch_id',
                    p_trigger_discovery_batch_id::text,
                'trigger_conflict_witness_id',
                    p_trigger_conflict_witness_id::text
            )::text,
            'UTF8'
        ),
        'sha256'
    )
$function$;

CREATE FUNCTION payments.build_paid_reconciliation_evidence_v1(
    p_invoice_id uuid,
    p_allocation_id uuid,
    p_settlement_transaction_id uuid,
    p_finding_type varchar,
    p_trigger_transaction_id uuid,
    p_trigger_attestation_id uuid,
    p_trigger_discovery_batch_id uuid,
    p_trigger_conflict_witness_id uuid,
    p_prior_status varchar,
    p_prior_invoice_version bigint,
    p_review_invoice_version bigint,
    p_terminal_status_at timestamptz,
    p_prior_funding_outcome varchar,
    p_prior_received_payment_amount numeric,
    p_prior_confirmed_payment_amount numeric,
    p_prior_received_amount_atomic numeric,
    p_prior_confirmed_amount_atomic numeric,
    p_prior_detected_at timestamptz,
    p_prior_paid_at timestamptz,
    p_prior_paid_outbox_id uuid,
    p_prior_paid_outbox_aggregate_version bigint,
    p_prior_paid_outbox_state varchar,
    p_prior_paid_outbox_attempt_count integer,
    p_prior_paid_outbox_available_at timestamptz,
    p_prior_paid_outbox_locked_by uuid,
    p_prior_paid_outbox_locked_until timestamptz,
    p_prior_paid_outbox_last_error_code varchar,
    p_prior_paid_outbox_published_at timestamptz,
    p_paid_outbox_superseded_at timestamptz,
    p_paid_outbox_may_have_escaped boolean
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, payments, chain, public, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
DECLARE
    v_invoice payments.invoices%ROWTYPE;
    v_intent payments.payment_intents%ROWTYPE;
    v_allocation payments.payment_allocations%ROWTYPE;
    v_reservation payments.invoice_amount_reservations%ROWTYPE;
    v_settlement chain.blockchain_transactions%ROWTYPE;
    v_decision chain.chain_finality_decisions%ROWTYPE;
    v_policy_snapshot
        chain.chain_finality_decision_policy_snapshots%ROWTYPE;
    v_trigger chain.blockchain_transactions%ROWTYPE;
    v_attestation chain.chain_finality_attestations%ROWTYPE;
    v_batch chain.chain_dual_discovery_batches%ROWTYPE;
    v_witness chain.chain_dual_discovery_conflict_witnesses%ROWTYPE;
    v_source jsonb;
BEGIN
    SELECT * INTO STRICT v_invoice
    FROM payments.invoices
    WHERE id = p_invoice_id;

    SELECT * INTO STRICT v_intent
    FROM payments.payment_intents
    WHERE id = v_invoice.payment_intent_id;

    SELECT * INTO STRICT v_allocation
    FROM payments.payment_allocations
    WHERE id = p_allocation_id;

    SELECT * INTO STRICT v_settlement
    FROM chain.blockchain_transactions
    WHERE id = p_settlement_transaction_id;

    SELECT * INTO STRICT v_reservation
    FROM payments.invoice_amount_reservations
    WHERE id = v_allocation.reservation_id
      AND invoice_id = v_invoice.id;

    SELECT * INTO STRICT v_decision
    FROM chain.chain_finality_decisions
    WHERE id = v_allocation.finality_decision_id
      AND blockchain_transaction_id = v_settlement.id;

    SELECT * INTO v_policy_snapshot
    FROM chain.chain_finality_decision_policy_snapshots
    WHERE finality_decision_id = v_decision.id
      AND blockchain_transaction_id = v_settlement.id;

    IF p_trigger_transaction_id IS NOT NULL THEN
        SELECT * INTO STRICT v_trigger
        FROM chain.blockchain_transactions
        WHERE id = p_trigger_transaction_id;
    END IF;

    IF p_trigger_attestation_id IS NOT NULL THEN
        SELECT * INTO STRICT v_attestation
        FROM chain.chain_finality_attestations
        WHERE id = p_trigger_attestation_id;
    END IF;

    IF p_trigger_discovery_batch_id IS NOT NULL THEN
        SELECT * INTO STRICT v_batch
        FROM chain.chain_dual_discovery_batches
        WHERE batch_id = p_trigger_discovery_batch_id;
    END IF;

    IF p_trigger_conflict_witness_id IS NOT NULL THEN
        SELECT * INTO STRICT v_witness
        FROM chain.chain_dual_discovery_conflict_witnesses
        WHERE id = p_trigger_conflict_witness_id;
    END IF;

    v_source := CASE p_finding_type
        WHEN 'LATE_FINALITY_CONTRADICTION' THEN
            pg_catalog.jsonb_build_object(
                'attestation_id', v_attestation.id::text,
                'provider_group_id',
                    v_attestation.provider_group_id::text,
                'provider_id', v_attestation.provider_id::text,
                'endpoint_id', v_attestation.endpoint_id::text,
                'observation_result',
                    v_attestation.observation_result,
                'solidified_head_number',
                    v_attestation.solidified_head_number::text,
                'solidified_head_hash',
                    v_attestation.solidified_head_hash,
                'event_fingerprint_sha256',
                    CASE
                        WHEN v_attestation
                             .event_fingerprint_sha256 IS NULL
                        THEN NULL
                        ELSE pg_catalog.encode(
                            v_attestation
                                .event_fingerprint_sha256,
                            'hex'
                        )
                    END,
                'content_fingerprint_sha256',
                    pg_catalog.encode(
                        v_attestation
                            .content_fingerprint_sha256,
                        'hex'
                    ),
                'raw_response_sha256',
                    pg_catalog.encode(
                        v_attestation.raw_response_sha256,
                        'hex'
                    ),
                'decision_decided_at',
                    v_decision.decided_at::text,
                'policy_snapshot_sha256',
                    CASE
                        WHEN v_policy_snapshot.finality_decision_id
                             IS NULL
                        THEN NULL
                        ELSE pg_catalog.encode(
                            v_policy_snapshot.snapshot_sha256,
                            'hex'
                        )
                    END,
                'finality_policy_basis',
                    CASE
                        WHEN v_attestation.observation_result =
                             'NOT_FOUND'
                        THEN v_policy_snapshot.snapshot_basis
                        ELSE 'NOT_APPLICABLE'
                    END,
                'effective_not_found_solidified_margin_blocks',
                    CASE
                        WHEN v_attestation.observation_result =
                             'NOT_FOUND'
                        THEN v_policy_snapshot
                            .not_found_solidified_margin_blocks
                        ELSE NULL
                    END,
                'not_found_solidified_margin_blocks',
                    v_policy_snapshot
                        .not_found_solidified_margin_blocks,
                'observed_at', v_attestation.observed_at::text,
                'created_at', v_attestation.created_at::text
            )
        WHEN 'CANONICAL_REORG_CONFLICT' THEN
            pg_catalog.jsonb_build_object(
                'batch_id', v_batch.batch_id::text,
                'comparison_status', v_batch.comparison_status,
                'scan_from_block',
                    v_batch.scan_from_block::text,
                'scan_through_block',
                    v_batch.scan_through_block::text,
                'comparison_fingerprint_sha256',
                    pg_catalog.encode(
                        v_batch.comparison_fingerprint_sha256,
                        'hex'
                    ),
                'batch_fingerprint_sha256',
                    pg_catalog.encode(
                        v_batch.batch_fingerprint_sha256,
                        'hex'
                    ),
                'recorded_at', v_batch.recorded_at::text,
                'witness_id',
                    v_witness.id::text,
                'witness_type', v_witness.conflict_type,
                'witness_fingerprint_sha256',
                    CASE
                        WHEN v_witness.id IS NULL THEN NULL
                        ELSE pg_catalog.encode(
                            v_witness.witness_fingerprint_sha256,
                            'hex'
                        )
                    END
            )
        WHEN 'ADDITIONAL_EXACT_TRANSFER' THEN
            pg_catalog.jsonb_build_object(
                'transaction_id', v_trigger.id::text,
                'txid', v_trigger.txid,
                'event_index', v_trigger.event_index,
                'block_number', v_trigger.block_number::text,
                'block_hash', v_trigger.block_hash,
                'block_timestamp', v_trigger.block_timestamp::text,
                'event_fingerprint_sha256',
                    pg_catalog.encode(
                        v_trigger
                            .discovery_event_fingerprint_sha256,
                        'hex'
                    ),
                'amount_atomic', v_trigger.amount_atomic::text,
                'batch_id', v_batch.batch_id::text,
                'comparison_fingerprint_sha256',
                    pg_catalog.encode(
                        v_batch.comparison_fingerprint_sha256,
                        'hex'
                    ),
                'recorded_at', v_batch.recorded_at::text
            )
        ELSE NULL
    END;

    IF v_source IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'unknown paid reconciliation finding type';
    END IF;

    RETURN pg_catalog.jsonb_build_object(
        'reconciliation_contract_version', 1,
        'contract', 'w2cpay-paid-payment-reconciliation-v1',
        'fulfillment_hold_required', true,
        'finding_type', p_finding_type,
        'invoice_id', v_invoice.id::text,
        'invoice_no', v_invoice.invoice_no,
        'payment_id', v_intent.payment_id,
        'order_id', v_intent.external_order_id,
        'allocation_id', v_allocation.id::text,
        'reservation_id', v_reservation.id::text,
        'matching_until', v_invoice.matching_until::text,
        'reuse_after', v_invoice.reuse_after::text,
        'reservation_reuse_after',
            v_reservation.reuse_after::text,
        'settlement_transaction_id', v_settlement.id::text,
        'settlement_txid', v_settlement.txid,
        'settlement_event_index', v_settlement.event_index,
        'settlement_block_number',
            v_settlement.block_number::text,
        'settlement_block_hash', v_settlement.block_hash,
        'settlement_event_fingerprint_sha256',
            pg_catalog.encode(
                v_settlement.discovery_event_fingerprint_sha256,
                'hex'
            ),
        'chain_asset_id', v_invoice.chain_asset_id::text,
        'address_canonical',
            pg_catalog.encode(
                v_invoice.payment_address_canonical,
                'hex'
            ),
        'expected_amount_atomic',
            v_invoice.expected_amount_atomic::text,
        'prior_status', p_prior_status,
        'prior_invoice_version', p_prior_invoice_version,
        'review_invoice_version', p_review_invoice_version,
        'terminal_status_at', p_terminal_status_at::text,
        'prior_funding_outcome', p_prior_funding_outcome,
        'prior_received_payment_amount',
            p_prior_received_payment_amount::text,
        'prior_confirmed_payment_amount',
            p_prior_confirmed_payment_amount::text,
        'prior_received_amount_atomic',
            p_prior_received_amount_atomic::text,
        'prior_confirmed_amount_atomic',
            p_prior_confirmed_amount_atomic::text,
        'prior_detected_at', p_prior_detected_at::text,
        'prior_paid_at', p_prior_paid_at::text,
        'prior_paid_outbox',
            pg_catalog.jsonb_build_object(
                'id', p_prior_paid_outbox_id::text,
                'aggregate_version',
                    p_prior_paid_outbox_aggregate_version,
                'state', p_prior_paid_outbox_state,
                'attempt_count',
                    p_prior_paid_outbox_attempt_count,
                'available_at',
                    p_prior_paid_outbox_available_at::text,
                'locked_by',
                    p_prior_paid_outbox_locked_by::text,
                'locked_until',
                    p_prior_paid_outbox_locked_until::text,
                'last_error_code',
                    p_prior_paid_outbox_last_error_code,
                'published_at',
                    p_prior_paid_outbox_published_at::text,
                'superseded_at',
                    p_paid_outbox_superseded_at::text,
                'may_have_escaped',
                    p_paid_outbox_may_have_escaped
            ),
        'source', v_source
    );
END
$function$;

CREATE FUNCTION payments.recompute_paid_reconciliation_evidence_v1(
    p_finding_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, payments, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
DECLARE
    v_finding payments.payment_reconciliation_findings%ROWTYPE;
BEGIN
    SELECT * INTO STRICT v_finding
    FROM payments.payment_reconciliation_findings
    WHERE id = p_finding_id;

    RETURN payments.build_paid_reconciliation_evidence_v1(
        v_finding.invoice_id,
        v_finding.allocation_id,
        v_finding.settlement_transaction_id,
        v_finding.finding_type,
        v_finding.trigger_transaction_id,
        v_finding.trigger_attestation_id,
        v_finding.trigger_discovery_batch_id,
        v_finding.trigger_conflict_witness_id,
        v_finding.prior_status,
        v_finding.prior_invoice_version,
        v_finding.review_invoice_version,
        v_finding.terminal_status_at,
        v_finding.prior_funding_outcome,
        v_finding.prior_received_payment_amount,
        v_finding.prior_confirmed_payment_amount,
        v_finding.prior_received_amount_atomic,
        v_finding.prior_confirmed_amount_atomic,
        v_finding.prior_detected_at,
        v_finding.prior_paid_at,
        v_finding.prior_paid_outbox_id,
        v_finding.prior_paid_outbox_aggregate_version,
        v_finding.prior_paid_outbox_state,
        v_finding.prior_paid_outbox_attempt_count,
        v_finding.prior_paid_outbox_available_at,
        v_finding.prior_paid_outbox_locked_by,
        v_finding.prior_paid_outbox_locked_until,
        v_finding.prior_paid_outbox_last_error_code,
        v_finding.prior_paid_outbox_published_at,
        v_finding.paid_outbox_superseded_at,
        v_finding.paid_outbox_may_have_escaped
    );
END
$function$;

CREATE FUNCTION payments.assert_paid_reconciliation_finding_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, chain, infra, public, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
DECLARE
    v_invoice payments.invoices%ROWTYPE;
    v_allocation payments.payment_allocations%ROWTYPE;
    v_reservation payments.invoice_amount_reservations%ROWTYPE;
    v_settlement chain.blockchain_transactions%ROWTYPE;
    v_review_case payments.manual_review_cases%ROWTYPE;
    v_paid_outbox infra.outbox_events%ROWTYPE;
    v_first_finding payments.payment_reconciliation_findings%ROWTYPE;
    v_decision chain.chain_finality_decisions%ROWTYPE;
    v_policy_snapshot
        chain.chain_finality_decision_policy_snapshots%ROWTYPE;
    v_attestation chain.chain_finality_attestations%ROWTYPE;
    v_batch chain.chain_dual_discovery_batches%ROWTYPE;
    v_witness chain.chain_dual_discovery_conflict_witnesses%ROWTYPE;
    v_trigger chain.blockchain_transactions%ROWTYPE;
    v_expected_fingerprint bytea;
    v_expected_evidence jsonb;
BEGIN
    SELECT * INTO v_invoice
    FROM payments.invoices
    WHERE id = NEW.invoice_id;

    SELECT * INTO v_allocation
    FROM payments.payment_allocations
    WHERE id = NEW.allocation_id
      AND invoice_id = NEW.invoice_id
      AND blockchain_transaction_id =
          NEW.settlement_transaction_id;

    SELECT * INTO v_settlement
    FROM chain.blockchain_transactions
    WHERE id = NEW.settlement_transaction_id;

    SELECT * INTO v_reservation
    FROM payments.invoice_amount_reservations
    WHERE id = v_allocation.reservation_id
      AND invoice_id = NEW.invoice_id;

    SELECT * INTO v_review_case
    FROM payments.manual_review_cases
    WHERE id = NEW.manual_review_case_id
      AND invoice_id = NEW.invoice_id
      AND merchant_id = v_invoice.merchant_id
      AND store_id = v_invoice.store_id
      AND transaction_id = NEW.settlement_transaction_id;

    SELECT * INTO v_decision
    FROM chain.chain_finality_decisions
    WHERE id = v_allocation.finality_decision_id
      AND blockchain_transaction_id =
          NEW.settlement_transaction_id;

    SELECT * INTO v_paid_outbox
    FROM infra.outbox_events
    WHERE id = NEW.prior_paid_outbox_id
      AND aggregate_type = 'INVOICE'
      AND aggregate_id = NEW.invoice_id
      AND aggregate_version =
          NEW.prior_paid_outbox_aggregate_version
      AND event_type = 'payment.paid';

    SELECT * INTO v_first_finding
    FROM payments.payment_reconciliation_findings AS finding
    WHERE finding.invoice_id = NEW.invoice_id
      AND finding.id <> NEW.id
    ORDER BY finding.created_at, finding.id
    LIMIT 1;

    SELECT * INTO v_policy_snapshot
    FROM chain.chain_finality_decision_policy_snapshots
    WHERE finality_decision_id = v_decision.id
      AND blockchain_transaction_id =
          NEW.settlement_transaction_id;

    v_expected_fingerprint :=
        payments.compute_paid_reconciliation_fingerprint_v1(
            NEW.invoice_id,
            NEW.finding_type,
            NEW.trigger_transaction_id,
            NEW.trigger_attestation_id,
            NEW.trigger_discovery_batch_id,
            NEW.trigger_conflict_witness_id
        );

    v_expected_evidence :=
        payments.build_paid_reconciliation_evidence_v1(
            NEW.invoice_id,
            NEW.allocation_id,
            NEW.settlement_transaction_id,
            NEW.finding_type,
            NEW.trigger_transaction_id,
            NEW.trigger_attestation_id,
            NEW.trigger_discovery_batch_id,
            NEW.trigger_conflict_witness_id,
            NEW.prior_status,
            NEW.prior_invoice_version,
            NEW.review_invoice_version,
            NEW.terminal_status_at,
            NEW.prior_funding_outcome,
            NEW.prior_received_payment_amount,
            NEW.prior_confirmed_payment_amount,
            NEW.prior_received_amount_atomic,
            NEW.prior_confirmed_amount_atomic,
            NEW.prior_detected_at,
            NEW.prior_paid_at,
            NEW.prior_paid_outbox_id,
            NEW.prior_paid_outbox_aggregate_version,
            NEW.prior_paid_outbox_state,
            NEW.prior_paid_outbox_attempt_count,
            NEW.prior_paid_outbox_available_at,
            NEW.prior_paid_outbox_locked_by,
            NEW.prior_paid_outbox_locked_until,
            NEW.prior_paid_outbox_last_error_code,
            NEW.prior_paid_outbox_published_at,
            NEW.paid_outbox_superseded_at,
            NEW.paid_outbox_may_have_escaped
        );

    IF v_invoice.id IS NULL
       OR v_allocation.id IS NULL
       OR v_settlement.id IS NULL
       OR v_reservation.id IS NULL
       OR v_review_case.id IS NULL
       OR v_decision.id IS NULL
       OR v_paid_outbox.id IS NULL
       OR v_paid_outbox.aggregate_version <>
          NEW.prior_paid_outbox_aggregate_version
       OR v_allocation.match_contract_version
          IS DISTINCT FROM 1
       OR v_allocation.status <> 'CONFIRMED'
       OR v_allocation.match_method <> 'EXACT_AMOUNT'
       OR v_allocation.allocated_amount_atomic <>
          v_settlement.amount_atomic
       OR v_reservation.wallet_id <> v_invoice.wallet_id
       OR v_reservation.store_id <> v_invoice.store_id
       OR v_reservation.chain_asset_id <>
          v_invoice.chain_asset_id
       OR v_reservation.expected_amount_atomic <>
          v_invoice.expected_amount_atomic
       OR v_reservation.expires_at < v_invoice.expires_at
       OR v_reservation.reuse_after <
          v_invoice.matching_until
       OR v_reservation.reuse_after < v_invoice.reuse_after
       OR v_settlement.match_status <> 'ALLOCATED'
       OR v_settlement.transaction_status <> 'SUCCESS'
       OR v_settlement.confirmation_status <> 'CONFIRMED'
       OR v_settlement.finality_status <> 'SATISFIED'
       OR v_settlement.finality_decision_id
          IS DISTINCT FROM v_decision.id
       OR v_decision.status <> 'SATISFIED'
       OR v_invoice.status <> NEW.prior_status
       OR v_invoice.invoice_version <>
          NEW.prior_invoice_version
       OR v_invoice.funding_outcome <>
          NEW.prior_funding_outcome
       OR v_invoice.received_payment_amount <>
          NEW.prior_received_payment_amount
       OR v_invoice.confirmed_payment_amount <>
          NEW.prior_confirmed_payment_amount
       OR v_invoice.received_amount_atomic <>
          NEW.prior_received_amount_atomic
       OR v_invoice.confirmed_amount_atomic <>
          NEW.prior_confirmed_amount_atomic
       OR v_invoice.detected_at IS DISTINCT FROM
          NEW.prior_detected_at
       OR v_invoice.paid_at IS DISTINCT FROM
          NEW.prior_paid_at
       OR (
            NEW.prior_status = 'PAID'
            AND (
                v_first_finding.id IS NOT NULL
                OR v_paid_outbox.state <>
                   NEW.prior_paid_outbox_state
                OR v_paid_outbox.attempt_count <>
                   NEW.prior_paid_outbox_attempt_count
                OR v_paid_outbox.available_at IS DISTINCT FROM
                   NEW.prior_paid_outbox_available_at
                OR v_paid_outbox.locked_by IS DISTINCT FROM
                   NEW.prior_paid_outbox_locked_by
                OR v_paid_outbox.locked_until IS DISTINCT FROM
                   NEW.prior_paid_outbox_locked_until
                OR v_paid_outbox.last_error_code IS DISTINCT FROM
                   NEW.prior_paid_outbox_last_error_code
                OR v_paid_outbox.published_at IS DISTINCT FROM
                   NEW.prior_paid_outbox_published_at
            )
       )
       OR (
            NEW.prior_status = 'MANUAL_REVIEW'
            AND (
                v_first_finding.id IS NULL
                OR NEW.manual_review_case_id <>
                   v_first_finding.manual_review_case_id
                OR ROW(
                    NEW.prior_paid_outbox_id,
                    NEW.prior_paid_outbox_aggregate_version,
                    NEW.prior_paid_outbox_state,
                    NEW.prior_paid_outbox_attempt_count,
                    NEW.prior_paid_outbox_available_at,
                    NEW.prior_paid_outbox_locked_by,
                    NEW.prior_paid_outbox_locked_until,
                    NEW.prior_paid_outbox_last_error_code,
                    NEW.prior_paid_outbox_published_at,
                    NEW.paid_outbox_superseded_at,
                    NEW.paid_outbox_may_have_escaped
                ) IS DISTINCT FROM ROW(
                    v_first_finding.prior_paid_outbox_id,
                    v_first_finding
                        .prior_paid_outbox_aggregate_version,
                    v_first_finding.prior_paid_outbox_state,
                    v_first_finding
                        .prior_paid_outbox_attempt_count,
                    v_first_finding
                        .prior_paid_outbox_available_at,
                    v_first_finding.prior_paid_outbox_locked_by,
                    v_first_finding
                        .prior_paid_outbox_locked_until,
                    v_first_finding
                        .prior_paid_outbox_last_error_code,
                    v_first_finding
                        .prior_paid_outbox_published_at,
                    v_first_finding.paid_outbox_superseded_at,
                    v_first_finding.paid_outbox_may_have_escaped
                )
                OR (
                    NEW.prior_paid_outbox_state = 'PUBLISHED'
                    AND ROW(
                        v_paid_outbox.state,
                        v_paid_outbox.attempt_count,
                        v_paid_outbox.available_at,
                        v_paid_outbox.locked_by,
                        v_paid_outbox.locked_until,
                        v_paid_outbox.last_error_code,
                        v_paid_outbox.published_at
                    ) IS DISTINCT FROM ROW(
                        NEW.prior_paid_outbox_state,
                        NEW.prior_paid_outbox_attempt_count,
                        NEW.prior_paid_outbox_available_at,
                        NEW.prior_paid_outbox_locked_by,
                        NEW.prior_paid_outbox_locked_until,
                        NEW.prior_paid_outbox_last_error_code,
                        NEW.prior_paid_outbox_published_at
                    )
                )
                OR (
                    NEW.prior_paid_outbox_state <> 'PUBLISHED'
                    AND (
                        v_paid_outbox.state <> 'DEAD'
                        OR v_paid_outbox.attempt_count <>
                           NEW.prior_paid_outbox_attempt_count
                        OR v_paid_outbox.available_at IS DISTINCT FROM
                           NEW.paid_outbox_superseded_at
                        OR v_paid_outbox.locked_by IS NOT NULL
                        OR v_paid_outbox.locked_until IS NOT NULL
                        OR v_paid_outbox.last_error_code <>
                           'V29_SUPERSEDED_MANUAL_REVIEW'
                        OR v_paid_outbox.published_at IS NOT NULL
                    )
                )
            )
       )
       OR v_invoice.paid_at IS NULL
       OR v_invoice.funding_outcome <> 'EXACT'
       OR v_invoice.received_amount_atomic <>
          v_settlement.amount_atomic
       OR v_invoice.confirmed_amount_atomic <>
          v_settlement.amount_atomic
       OR v_invoice.expected_amount_atomic <>
          v_settlement.amount_atomic
       OR v_invoice.chain_asset_id <>
          v_settlement.chain_asset_id
       OR v_invoice.payment_address_canonical <>
          v_settlement.to_address_canonical
       OR (
            NEW.prior_status = 'PAID'
            AND v_invoice.review_required
       )
       OR (
            NEW.prior_status = 'MANUAL_REVIEW'
            AND (
                NOT v_invoice.review_required
                OR NOT EXISTS (
                    SELECT 1
                    FROM payments.payment_reconciliation_findings
                         AS previous_finding
                    WHERE previous_finding.invoice_id =
                          NEW.invoice_id
                      AND previous_finding.manual_review_case_id =
                          NEW.manual_review_case_id
                      AND previous_finding
                          .review_invoice_version =
                          NEW.prior_invoice_version
                )
            )
       )
       OR v_review_case.status NOT IN ('OPEN', 'IN_PROGRESS')
       OR v_review_case.pending_chain_work IS DISTINCT FROM true
       OR v_review_case.watcher_safe_at IS NOT NULL
       OR NEW.finding_fingerprint_sha256 IS DISTINCT FROM
          v_expected_fingerprint
       OR NEW.evidence IS DISTINCT FROM v_expected_evidence
       OR NEW.evidence_sha256 IS DISTINCT FROM
          public.digest(
              pg_catalog.convert_to(
                  v_expected_evidence::text,
                  'UTF8'
              ),
              'sha256'
          )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'paid reconciliation finding is not bound to proven V28 money truth';
    END IF;

    IF NEW.finding_type = 'LATE_FINALITY_CONTRADICTION' THEN
        SELECT * INTO v_attestation
        FROM chain.chain_finality_attestations
        WHERE id = NEW.trigger_attestation_id
          AND blockchain_transaction_id =
              NEW.settlement_transaction_id;

        IF v_attestation.id IS NULL
           OR v_attestation.created_at <
              v_decision.decided_at
           OR NOT (
                (
                    v_attestation.observation_result = 'PRESENT'
                    AND (
                        v_attestation.receipt_success
                            IS DISTINCT FROM true
                        OR v_attestation
                            .event_fingerprint_sha256
                            IS DISTINCT FROM
                            v_decision
                                .agreed_event_fingerprint_sha256
                    )
                )
                OR (
                    v_attestation.observation_result = 'NOT_FOUND'
                    AND v_policy_snapshot.finality_decision_id
                        IS NOT NULL
                    AND v_attestation.solidified_head_number >=
                        v_settlement.block_number
                    AND v_attestation.solidified_head_number -
                        v_settlement.block_number >=
                        v_policy_snapshot
                            .not_found_solidified_margin_blocks
                )
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'late finality finding lacks contradictory immutable attestation';
        END IF;
    ELSIF NEW.finding_type = 'CANONICAL_REORG_CONFLICT' THEN
        SELECT * INTO v_batch
        FROM chain.chain_dual_discovery_batches
        WHERE batch_id = NEW.trigger_discovery_batch_id;

        SELECT * INTO v_witness
        FROM chain.chain_dual_discovery_conflict_witnesses
        WHERE id = NEW.trigger_conflict_witness_id
          AND batch_id = v_batch.batch_id;

        IF v_batch.batch_id IS NULL
           OR v_witness.id IS NULL
           OR v_batch.chain_asset_id <>
              v_settlement.chain_asset_id
           OR v_batch.outcome_status <> 'RECORDED_CONFLICT'
           OR v_batch.scan_from_block >
              v_settlement.block_number
           OR v_batch.scan_through_block <
              v_settlement.block_number
           OR NOT chain.conflict_witness_impacts_transaction_v1(
                v_witness.id,
                v_settlement.id
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'canonicality finding lacks immutable V27 conflict evidence';
        END IF;
    ELSIF NEW.finding_type = 'ADDITIONAL_EXACT_TRANSFER' THEN
        SELECT * INTO v_trigger
        FROM chain.blockchain_transactions
        WHERE id = NEW.trigger_transaction_id;

        SELECT * INTO v_batch
        FROM chain.chain_dual_discovery_batches
        WHERE batch_id = NEW.trigger_discovery_batch_id;

        IF v_trigger.id IS NULL
           OR v_batch.batch_id IS NULL
           OR v_trigger.id = v_settlement.id
           OR v_trigger.chain_asset_id <>
              v_invoice.chain_asset_id
           OR v_trigger.to_address_canonical <>
              v_invoice.payment_address_canonical
           OR v_trigger.amount_atomic <>
              v_invoice.expected_amount_atomic
           OR v_trigger.block_timestamp <
              v_invoice.created_at
           OR v_trigger.block_timestamp >
              v_invoice.matching_until
           OR v_trigger.discovery_contract_version
              IS DISTINCT FROM 2
           OR v_trigger.network <> 'TRON'
           OR v_trigger.transaction_status <> 'SUCCESS'
           OR v_batch.chain_asset_id <>
              v_trigger.chain_asset_id
           OR v_batch.outcome_status <> 'COMMITTED'
           OR EXISTS (
                SELECT 1
                FROM payments.invoices AS other_invoice
                JOIN payments.invoice_amount_reservations
                     AS other_reservation
                  ON other_reservation.invoice_id =
                     other_invoice.id
                 AND other_reservation.wallet_id =
                     other_invoice.wallet_id
                 AND other_reservation.chain_asset_id =
                     other_invoice.chain_asset_id
                 AND other_reservation.expected_amount_atomic =
                     other_invoice.expected_amount_atomic
                WHERE other_invoice.id <> v_invoice.id
                  AND other_invoice.wallet_id =
                      v_invoice.wallet_id
                  AND other_invoice.chain_asset_id =
                      v_invoice.chain_asset_id
                  AND other_invoice
                      .payment_address_canonical =
                      v_invoice.payment_address_canonical
                  AND other_invoice.expected_amount_atomic =
                      v_invoice.expected_amount_atomic
                  AND v_trigger.block_timestamp >=
                      other_invoice.created_at
                  AND v_trigger.block_timestamp <=
                      other_invoice.matching_until
           )
           OR NOT EXISTS (
                SELECT 1
                FROM chain.chain_dual_discovery_event_decisions
                     AS event_decision
                WHERE event_decision.batch_id = v_batch.batch_id
                  AND event_decision
                      .blockchain_transaction_id = v_trigger.id
                  AND event_decision.txid = v_trigger.txid
                  AND event_decision.event_index =
                      v_trigger.event_index
                  AND event_decision.observation_status = 'SHARED'
                  AND event_decision
                      .fact_fingerprint_sha256 =
                      v_trigger
                          .discovery_event_fingerprint_sha256
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'additional-payment finding lacks committed exact-tuple SHARED evidence';
        END IF;
    ELSE
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'unknown paid reconciliation finding type';
    END IF;

    RETURN NULL;
END
$function$;

CREATE FUNCTION payments.reject_paid_reconciliation_finding_mutation_v1()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (
            SELECT 1
            FROM payments.payment_reconciliation_findings
            LIMIT 1
        ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'paid reconciliation findings are immutable';
        END IF;
        RETURN NULL;
    END IF;

    RAISE EXCEPTION USING
        ERRCODE = '23514',
        MESSAGE = 'paid reconciliation findings are immutable';
END
$function$;

CREATE FUNCTION payments.guard_paid_reconciliation_history_v1()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (
            SELECT 1
            FROM payments.invoice_status_history
            WHERE reason_code LIKE 'V29\_%' ESCAPE '\'
            LIMIT 1
        ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'V29 reconciliation history is immutable';
        END IF;
        RETURN NULL;
    END IF;

    IF OLD.reason_code LIKE 'V29\_%' ESCAPE '\' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'V29 reconciliation history is immutable';
    END IF;

    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END
$function$;

CREATE FUNCTION payments.guard_paid_reconciliation_outbox_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, infra, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_invoice payments.invoices%ROWTYPE;
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (
            SELECT 1
            FROM infra.outbox_events
            WHERE payload ->>
                  'reconciliation_contract_version' = '1'
            LIMIT 1
        ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'V29 reconciliation outbox identity is immutable';
        END IF;
        RETURN NULL;
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.aggregate_type = 'INVOICE'
           AND NEW.event_type = 'payment.paid'
           AND NEW.state IN ('PROCESSING', 'PUBLISHED')
        THEN
            SELECT * INTO v_invoice
            FROM payments.invoices
            WHERE id = NEW.aggregate_id;

            IF v_invoice.id IS NULL
               OR v_invoice.status <> 'PAID'
               OR v_invoice.review_required
               OR v_invoice.invoice_version <>
                  NEW.aggregate_version
               OR EXISTS (
                    SELECT 1
                    FROM payments.payment_reconciliation_findings
                         AS finding
                    WHERE finding.invoice_id = NEW.aggregate_id
               )
            THEN
                RAISE EXCEPTION USING
                    ERRCODE = '23514',
                    MESSAGE =
                        'payment.paid cannot enter delivery after reconciliation';
            END IF;
        END IF;

        RETURN NEW;
    END IF;

    IF OLD.aggregate_type = 'INVOICE'
       AND OLD.event_type = 'payment.paid'
       AND EXISTS (
            SELECT 1
            FROM payments.payment_reconciliation_findings AS finding
            WHERE finding.invoice_id = OLD.aggregate_id
              AND finding.prior_paid_outbox_id = OLD.id
       )
    THEN
        IF TG_OP = 'DELETE'
           OR ROW(
                NEW.id,
                NEW.event_id,
                NEW.aggregate_type,
                NEW.aggregate_id,
                NEW.aggregate_version,
                NEW.event_type,
                NEW.payload,
                NEW.created_at
           ) IS DISTINCT FROM ROW(
                OLD.id,
                OLD.event_id,
                OLD.aggregate_type,
                OLD.aggregate_id,
                OLD.aggregate_version,
                OLD.event_type,
                OLD.payload,
                OLD.created_at
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'reconciled payment.paid outbox identity is immutable';
        END IF;

        IF EXISTS (
            SELECT 1
            FROM payments.payment_reconciliation_findings AS finding
            WHERE finding.invoice_id = OLD.aggregate_id
              AND finding.prior_paid_outbox_id = OLD.id
              AND finding.prior_paid_outbox_aggregate_version =
                  OLD.aggregate_version
              AND finding.prior_paid_outbox_state = OLD.state
              AND finding.prior_paid_outbox_attempt_count =
                  OLD.attempt_count
              AND finding.prior_paid_outbox_available_at
                  IS NOT DISTINCT FROM OLD.available_at
              AND finding.prior_paid_outbox_locked_by
                  IS NOT DISTINCT FROM OLD.locked_by
              AND finding.prior_paid_outbox_locked_until
                  IS NOT DISTINCT FROM OLD.locked_until
              AND finding.prior_paid_outbox_last_error_code
                  IS NOT DISTINCT FROM OLD.last_error_code
              AND finding.prior_paid_outbox_published_at
                  IS NOT DISTINCT FROM OLD.published_at
              AND finding.prior_paid_outbox_state <> 'PUBLISHED'
              AND NEW.state = 'DEAD'
              AND NEW.attempt_count = OLD.attempt_count
              AND NEW.available_at IS NOT DISTINCT FROM
                  finding.paid_outbox_superseded_at
              AND NEW.locked_by IS NULL
              AND NEW.locked_until IS NULL
              AND NEW.last_error_code =
                  'V29_SUPERSEDED_MANUAL_REVIEW'
              AND NEW.published_at IS NULL
        ) THEN
            RETURN NEW;
        END IF;

        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'reconciled payment.paid outbox is held and cannot be resurrected';
    END IF;

    IF TG_OP = 'UPDATE'
       AND NEW.aggregate_type = 'INVOICE'
       AND NEW.event_type = 'payment.paid'
       AND NEW.state IN ('PROCESSING', 'PUBLISHED')
    THEN
        SELECT * INTO v_invoice
        FROM payments.invoices
        WHERE id = NEW.aggregate_id;

        IF v_invoice.id IS NULL
           OR v_invoice.status <> 'PAID'
           OR v_invoice.review_required
           OR v_invoice.invoice_version <> NEW.aggregate_version
           OR EXISTS (
                SELECT 1
                FROM payments.payment_reconciliation_findings
                     AS finding
                WHERE finding.invoice_id = NEW.aggregate_id
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'payment.paid cannot enter delivery after reconciliation';
        END IF;
    END IF;

    IF OLD.payload ->>
       'reconciliation_contract_version' = '1'
    THEN
        IF TG_OP = 'DELETE'
           OR ROW(
                NEW.id,
                NEW.event_id,
                NEW.aggregate_type,
                NEW.aggregate_id,
                NEW.aggregate_version,
                NEW.event_type,
                NEW.payload,
                NEW.created_at
           ) IS DISTINCT FROM ROW(
                OLD.id,
                OLD.event_id,
                OLD.aggregate_type,
                OLD.aggregate_id,
                OLD.aggregate_version,
                OLD.event_type,
                OLD.payload,
                OLD.created_at
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'V29 reconciliation outbox identity is immutable';
        END IF;
    END IF;

    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END
$function$;

CREATE FUNCTION payments.block_paid_reconciliation_auto_recovery_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, pg_temp
SET row_security = on
AS $function$
BEGIN
    IF OLD.status = 'MANUAL_REVIEW'
       AND NEW.status = 'PAID'
       AND EXISTS (
            SELECT 1
            FROM payments.payment_reconciliation_findings AS finding
            WHERE finding.invoice_id = OLD.id
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'V29 reconciliation finding forbids automatic PAID recovery';
    END IF;

    RETURN NEW;
END
$function$;

CREATE FUNCTION payments.invoice_has_current_paid_reconciliation_v1(
    p_invoice_id uuid,
    p_invoice_version bigint
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, payments, pg_temp
SET row_security = on
AS $function$
    SELECT EXISTS (
        SELECT 1
        FROM payments.payment_reconciliation_findings AS finding
        WHERE finding.invoice_id = p_invoice_id
          AND finding.review_invoice_version = p_invoice_version
    )
$function$;

CREATE FUNCTION payments.invoice_has_unrecorded_paid_reconciliation_v1(
    p_invoice_id uuid
)
RETURNS boolean
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, payments, chain, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
    WITH paid_fact AS (
        SELECT
            invoice.*,
            allocation.id AS allocation_id,
            allocation.blockchain_transaction_id
                AS settlement_transaction_id,
            transaction_state.txid AS settlement_txid,
            transaction_state.event_index
                AS settlement_event_index,
            transaction_state.block_number
                AS settlement_block_number,
            transaction_state.discovery_event_fingerprint_sha256
                AS settlement_fingerprint,
            decision.id AS decision_id,
            decision.agreed_event_fingerprint_sha256
                AS decision_fingerprint,
            decision.decided_at AS decision_decided_at
        FROM payments.invoices AS invoice
        JOIN payments.payment_allocations AS allocation
          ON allocation.invoice_id = invoice.id
         AND allocation.match_contract_version = 1
         AND allocation.status = 'CONFIRMED'
         AND allocation.match_method = 'EXACT_AMOUNT'
        JOIN payments.invoice_amount_reservations AS reservation
          ON reservation.id = allocation.reservation_id
         AND reservation.invoice_id = invoice.id
         AND reservation.wallet_id = invoice.wallet_id
         AND reservation.store_id = invoice.store_id
         AND reservation.chain_asset_id = invoice.chain_asset_id
         AND reservation.expected_amount_atomic =
             invoice.expected_amount_atomic
         AND reservation.expires_at >= invoice.expires_at
         AND reservation.reuse_after >= invoice.matching_until
         AND reservation.reuse_after >= invoice.reuse_after
        JOIN chain.blockchain_transactions AS transaction_state
          ON transaction_state.id =
             allocation.blockchain_transaction_id
         AND transaction_state.match_status = 'ALLOCATED'
         AND transaction_state.transaction_status = 'SUCCESS'
         AND transaction_state.confirmation_status = 'CONFIRMED'
         AND transaction_state.finality_status = 'SATISFIED'
        JOIN chain.chain_finality_decisions AS decision
          ON decision.id = allocation.finality_decision_id
         AND decision.blockchain_transaction_id =
             transaction_state.id
         AND decision.status = 'SATISFIED'
        WHERE invoice.id = p_invoice_id
          AND invoice.paid_at IS NOT NULL
          AND invoice.funding_outcome = 'EXACT'
          AND invoice.received_amount_atomic =
              transaction_state.amount_atomic
          AND invoice.confirmed_amount_atomic =
              transaction_state.amount_atomic
          AND invoice.expected_amount_atomic =
              transaction_state.amount_atomic
          AND invoice.chain_asset_id =
              transaction_state.chain_asset_id
          AND invoice.payment_address_canonical =
              transaction_state.to_address_canonical
          AND (
              (
                  invoice.status = 'PAID'
                  AND NOT invoice.review_required
              )
              OR (
                  invoice.status = 'MANUAL_REVIEW'
                  AND invoice.review_required
                  AND EXISTS (
                      SELECT 1
                      FROM payments.payment_reconciliation_findings
                           AS existing_finding
                      WHERE existing_finding.invoice_id = invoice.id
                  )
              )
          )
    )
    SELECT EXISTS (
        SELECT 1
        FROM paid_fact
        JOIN chain.chain_finality_attestations AS attestation
          ON attestation.blockchain_transaction_id =
             paid_fact.settlement_transaction_id
        WHERE attestation.created_at >=
              paid_fact.decision_decided_at
          AND (
                (
                    attestation.observation_result = 'PRESENT'
                    AND (
                        attestation.receipt_success
                            IS DISTINCT FROM true
                        OR attestation.event_fingerprint_sha256
                            IS DISTINCT FROM
                            paid_fact.decision_fingerprint
                    )
                )
                OR (
                    attestation.observation_result = 'NOT_FOUND'
                    AND EXISTS (
                        SELECT 1
                        FROM chain
                             .chain_finality_decision_policy_snapshots
                             AS policy_snapshot
                        WHERE policy_snapshot.finality_decision_id =
                              paid_fact.decision_id
                          AND policy_snapshot
                              .blockchain_transaction_id =
                              paid_fact.settlement_transaction_id
                          AND attestation.solidified_head_number >=
                              paid_fact.settlement_block_number
                          AND attestation.solidified_head_number -
                              paid_fact.settlement_block_number >=
                              policy_snapshot
                                  .not_found_solidified_margin_blocks
                    )
                )
              )
          AND NOT EXISTS (
              SELECT 1
              FROM payments.payment_reconciliation_findings
                   AS finding
              WHERE finding.invoice_id = paid_fact.id
                AND finding.finding_type =
                    'LATE_FINALITY_CONTRADICTION'
                AND finding.trigger_attestation_id =
                    attestation.id
          )
    ) OR EXISTS (
        SELECT 1
        FROM paid_fact
        JOIN chain.chain_dual_discovery_batches AS conflict_batch
          ON conflict_batch.chain_asset_id = paid_fact.chain_asset_id
         AND conflict_batch.outcome_status = 'RECORDED_CONFLICT'
         AND int8range(
                 conflict_batch.scan_from_block,
                 conflict_batch.scan_through_block,
                 '[]'
             ) @> paid_fact.settlement_block_number
        JOIN chain.chain_dual_discovery_conflict_witnesses
             AS conflict_witness
          ON conflict_witness.batch_id = conflict_batch.batch_id
        WHERE chain.conflict_witness_impacts_transaction_v1(
                  conflict_witness.id,
                  paid_fact.settlement_transaction_id
              )
          AND NOT EXISTS (
            SELECT 1
            FROM payments.payment_reconciliation_findings AS finding
            WHERE finding.invoice_id = paid_fact.id
              AND finding.finding_type =
                  'CANONICAL_REORG_CONFLICT'
              AND finding.trigger_conflict_witness_id =
                  conflict_witness.id
        )
    ) OR EXISTS (
        SELECT 1
        FROM paid_fact
        JOIN chain.blockchain_transactions AS competing
          ON competing.id <>
             paid_fact.settlement_transaction_id
         AND competing.chain_asset_id =
             paid_fact.chain_asset_id
         AND competing.to_address_canonical =
             paid_fact.payment_address_canonical
         AND competing.amount_atomic =
             paid_fact.expected_amount_atomic
         AND competing.block_timestamp >=
             paid_fact.created_at
         AND competing.block_timestamp <=
             paid_fact.matching_until
         AND competing.discovery_contract_version = 2
         AND competing.network = 'TRON'
         AND competing.transaction_status = 'SUCCESS'
        JOIN chain.chain_dual_discovery_event_decisions
             AS event_decision
          ON event_decision.blockchain_transaction_id =
             competing.id
         AND event_decision.txid = competing.txid
         AND event_decision.event_index =
             competing.event_index
         AND event_decision.observation_status = 'SHARED'
         AND event_decision.fact_fingerprint_sha256 =
             competing.discovery_event_fingerprint_sha256
        JOIN chain.chain_dual_discovery_batches AS committed_batch
          ON committed_batch.batch_id = event_decision.batch_id
         AND committed_batch.chain_asset_id =
             competing.chain_asset_id
         AND committed_batch.outcome_status = 'COMMITTED'
        WHERE NOT EXISTS (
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
            WHERE other_invoice.id <> paid_fact.id
              AND other_invoice.wallet_id = paid_fact.wallet_id
              AND other_invoice.chain_asset_id =
                  paid_fact.chain_asset_id
              AND other_invoice.payment_address_canonical =
                  paid_fact.payment_address_canonical
              AND other_invoice.expected_amount_atomic =
                  paid_fact.expected_amount_atomic
              AND competing.block_timestamp >=
                  other_invoice.created_at
              AND competing.block_timestamp <=
                  other_invoice.matching_until
        )
          AND NOT EXISTS (
            SELECT 1
            FROM payments.payment_reconciliation_findings AS finding
            WHERE finding.invoice_id = paid_fact.id
              AND finding.finding_type =
                  'ADDITIONAL_EXACT_TRANSFER'
              AND finding.trigger_transaction_id = competing.id
        )
    )
$function$;

CREATE FUNCTION payments.build_paid_reconciliation_history_v1(
    p_finding_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, payments, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
DECLARE
    v_finding payments.payment_reconciliation_findings%ROWTYPE;
    v_review_case payments.manual_review_cases%ROWTYPE;
BEGIN
    SELECT * INTO STRICT v_finding
    FROM payments.payment_reconciliation_findings
    WHERE id = p_finding_id;

    SELECT * INTO STRICT v_review_case
    FROM payments.manual_review_cases
    WHERE id = v_finding.manual_review_case_id;

    RETURN pg_catalog.jsonb_build_object(
        'reconciliation_contract_version', 1,
        'fulfillment_hold_required', true,
        'finding_id', v_finding.id::text,
        'finding_no', v_finding.finding_no,
        'finding_type', v_finding.finding_type,
        'finding_fingerprint_sha256',
            pg_catalog.encode(
                v_finding.finding_fingerprint_sha256,
                'hex'
            ),
        'evidence_sha256',
            pg_catalog.encode(v_finding.evidence_sha256, 'hex'),
        'manual_review_case_id', v_review_case.id::text,
        'manual_review_case_no', v_review_case.case_no,
        'allocation_id', v_finding.allocation_id::text,
        'settlement_transaction_id',
            v_finding.settlement_transaction_id::text,
        'prior_paid_outbox_id',
            v_finding.prior_paid_outbox_id::text,
        'prior_paid_outbox_aggregate_version',
            v_finding.prior_paid_outbox_aggregate_version,
        'prior_paid_outbox_state',
            v_finding.prior_paid_outbox_state,
        'paid_outbox_superseded_at',
            v_finding.paid_outbox_superseded_at,
        'paid_outbox_may_have_escaped',
            v_finding.paid_outbox_may_have_escaped,
        'delivery_uncertainty',
            CASE
                WHEN v_finding.paid_outbox_may_have_escaped
                THEN 'REMOTE_DELIVERY_CANNOT_BE_EXCLUDED'
                ELSE 'NO_DELIVERY_ATTEMPT_OBSERVED'
            END,
        'preserved_funding_outcome',
            v_finding.prior_funding_outcome,
        'preserved_received_amount_atomic',
            v_finding.prior_received_amount_atomic::text,
        'preserved_confirmed_amount_atomic',
            v_finding.prior_confirmed_amount_atomic::text,
        'preserved_paid_at', v_finding.prior_paid_at::text
    );
END
$function$;

CREATE FUNCTION payments.build_paid_reconciliation_outbox_v1(
    p_finding_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, payments, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
DECLARE
    v_finding payments.payment_reconciliation_findings%ROWTYPE;
    v_invoice payments.invoices%ROWTYPE;
    v_intent payments.payment_intents%ROWTYPE;
    v_review_case payments.manual_review_cases%ROWTYPE;
BEGIN
    SELECT * INTO STRICT v_finding
    FROM payments.payment_reconciliation_findings
    WHERE id = p_finding_id;

    SELECT * INTO STRICT v_invoice
    FROM payments.invoices
    WHERE id = v_finding.invoice_id;

    SELECT * INTO STRICT v_intent
    FROM payments.payment_intents
    WHERE id = v_invoice.payment_intent_id;

    SELECT * INTO STRICT v_review_case
    FROM payments.manual_review_cases
    WHERE id = v_finding.manual_review_case_id;

    RETURN pg_catalog.jsonb_build_object(
        'reconciliation_contract_version', 1,
        'fulfillment_hold_required', true,
        'payment_id', v_intent.payment_id,
        'invoice_no', v_invoice.invoice_no,
        'order_id', v_intent.external_order_id,
        'status', 'MANUAL_REVIEW',
        'invoice_version', v_finding.review_invoice_version,
        'network', v_invoice.network,
        'asset', v_invoice.asset,
        'token_contract', v_invoice.token_contract,
        'address', v_invoice.payment_address,
        'expected_amount_atomic',
            v_invoice.expected_amount_atomic::text,
        'received_amount_atomic',
            v_invoice.received_amount_atomic::text,
        'confirmed_amount_atomic',
            v_invoice.confirmed_amount_atomic::text,
        'paid_at', v_invoice.paid_at::text,
        'review_required', true,
        'finding_no', v_finding.finding_no,
        'finding_type', v_finding.finding_type,
        'reason_code', v_finding.reason_code,
        'prior_paid_outbox_id',
            v_finding.prior_paid_outbox_id::text,
        'prior_paid_outbox_aggregate_version',
            v_finding.prior_paid_outbox_aggregate_version,
        'prior_paid_outbox_state',
            v_finding.prior_paid_outbox_state,
        'paid_outbox_superseded_at',
            v_finding.paid_outbox_superseded_at,
        'paid_outbox_may_have_escaped',
            v_finding.paid_outbox_may_have_escaped,
        'delivery_uncertainty',
            CASE
                WHEN v_finding.paid_outbox_may_have_escaped
                THEN 'REMOTE_DELIVERY_CANNOT_BE_EXCLUDED'
                ELSE 'NO_DELIVERY_ATTEMPT_OBSERVED'
            END,
        'evidence_sha256',
            pg_catalog.encode(v_finding.evidence_sha256, 'hex'),
        'manual_review_case_no', v_review_case.case_no
    );
END
$function$;

CREATE FUNCTION payments.assert_paid_reconciliation_invoice_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, chain, infra, public, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
DECLARE
    v_finding payments.payment_reconciliation_findings%ROWTYPE;
    v_allocation payments.payment_allocations%ROWTYPE;
    v_settlement chain.blockchain_transactions%ROWTYPE;
    v_review_case payments.manual_review_cases%ROWTYPE;
    v_paid_outbox infra.outbox_events%ROWTYPE;
    v_expected_history jsonb;
    v_expected_outbox jsonb;
    v_cause_type text;
    v_finding_count integer;
    v_history_count integer;
    v_outbox_count integer;
BEGIN
    SELECT count(*)::integer
    INTO v_finding_count
    FROM payments.payment_reconciliation_findings AS finding
    WHERE finding.invoice_id = NEW.id
      AND finding.review_invoice_version =
          NEW.invoice_version;

    SELECT * INTO v_finding
    FROM payments.payment_reconciliation_findings AS finding
    WHERE finding.invoice_id = NEW.id
      AND finding.review_invoice_version =
          NEW.invoice_version;

    SELECT * INTO v_allocation
    FROM payments.payment_allocations
    WHERE id = v_finding.allocation_id
      AND invoice_id = NEW.id;

    SELECT * INTO v_settlement
    FROM chain.blockchain_transactions
    WHERE id = v_finding.settlement_transaction_id;

    SELECT * INTO v_review_case
    FROM payments.manual_review_cases
    WHERE id = v_finding.manual_review_case_id
      AND invoice_id = NEW.id
      AND merchant_id = NEW.merchant_id
      AND store_id = NEW.store_id
      AND transaction_id =
          v_finding.settlement_transaction_id;

    SELECT * INTO v_paid_outbox
    FROM infra.outbox_events
    WHERE id = v_finding.prior_paid_outbox_id
      AND aggregate_type = 'INVOICE'
      AND aggregate_id = NEW.id
      AND event_type = 'payment.paid';

    v_expected_history :=
        payments.build_paid_reconciliation_history_v1(
            v_finding.id
        );
    v_expected_outbox :=
        payments.build_paid_reconciliation_outbox_v1(
            v_finding.id
        );
    v_cause_type := CASE v_finding.finding_type
        WHEN 'CANONICAL_REORG_CONFLICT' THEN 'REORG'
        ELSE 'CHAIN_EVENT'
    END;

    IF v_finding_count <> 1
       OR v_finding.id IS NULL
       OR v_allocation.id IS NULL
       OR v_settlement.id IS NULL
       OR v_review_case.id IS NULL
       OR v_paid_outbox.id IS NULL
       OR OLD.status NOT IN ('PAID', 'MANUAL_REVIEW')
       OR NEW.status <> 'MANUAL_REVIEW'
       OR NOT NEW.review_required
       OR NEW.invoice_version <> OLD.invoice_version + 1
       OR v_finding.prior_status <> OLD.status
       OR v_finding.prior_invoice_version <>
          OLD.invoice_version
       OR v_finding.review_invoice_version <>
          NEW.invoice_version
       OR v_finding.prior_funding_outcome <>
          OLD.funding_outcome
       OR v_finding.prior_received_payment_amount <>
          OLD.received_payment_amount
       OR v_finding.prior_confirmed_payment_amount <>
          OLD.confirmed_payment_amount
       OR v_finding.prior_received_amount_atomic <>
          OLD.received_amount_atomic
       OR v_finding.prior_confirmed_amount_atomic <>
          OLD.confirmed_amount_atomic
       OR v_finding.prior_detected_at IS DISTINCT FROM
          OLD.detected_at
       OR v_finding.prior_paid_at IS DISTINCT FROM
          OLD.paid_at
       OR ROW(
            NEW.received_payment_amount,
            NEW.confirmed_payment_amount,
            NEW.received_amount_atomic,
            NEW.confirmed_amount_atomic,
            NEW.funding_outcome,
            NEW.detected_at,
            NEW.paid_at,
            NEW.expired_at,
            NEW.cancelled_at
       ) IS DISTINCT FROM ROW(
            OLD.received_payment_amount,
            OLD.confirmed_payment_amount,
            OLD.received_amount_atomic,
            OLD.confirmed_amount_atomic,
            OLD.funding_outcome,
            OLD.detected_at,
            OLD.paid_at,
            OLD.expired_at,
            OLD.cancelled_at
       )
       OR v_allocation.match_contract_version
          IS DISTINCT FROM 1
       OR v_allocation.status <> 'CONFIRMED'
       OR v_allocation.blockchain_transaction_id <>
          v_settlement.id
       OR v_settlement.match_status <> 'ALLOCATED'
       OR v_settlement.finality_status <> 'SATISFIED'
       OR v_review_case.status NOT IN ('OPEN', 'IN_PROGRESS')
       OR v_review_case.pending_chain_work IS DISTINCT FROM true
       OR v_review_case.watcher_safe_at IS NOT NULL
       OR (
            v_finding.prior_paid_outbox_state = 'PUBLISHED'
            AND (
                v_paid_outbox.state <> 'PUBLISHED'
                OR v_paid_outbox.aggregate_version <>
                   v_finding
                       .prior_paid_outbox_aggregate_version
                OR v_paid_outbox.attempt_count <>
                   v_finding.prior_paid_outbox_attempt_count
                OR v_paid_outbox.available_at IS DISTINCT FROM
                   v_finding.prior_paid_outbox_available_at
                OR v_paid_outbox.locked_by IS DISTINCT FROM
                   v_finding.prior_paid_outbox_locked_by
                OR v_paid_outbox.locked_until IS DISTINCT FROM
                   v_finding.prior_paid_outbox_locked_until
                OR v_paid_outbox.last_error_code IS DISTINCT FROM
                   v_finding.prior_paid_outbox_last_error_code
                OR v_paid_outbox.published_at IS DISTINCT FROM
                   v_finding.prior_paid_outbox_published_at
            )
       )
       OR (
            v_finding.prior_paid_outbox_state <> 'PUBLISHED'
            AND (
                v_paid_outbox.state <> 'DEAD'
                OR v_paid_outbox.aggregate_version <>
                   v_finding
                       .prior_paid_outbox_aggregate_version
                OR v_paid_outbox.locked_by IS NOT NULL
                OR v_paid_outbox.locked_until IS NOT NULL
                OR v_paid_outbox.last_error_code <>
                   'V29_SUPERSEDED_MANUAL_REVIEW'
                OR v_paid_outbox.available_at IS DISTINCT FROM
                   v_finding.paid_outbox_superseded_at
                OR v_paid_outbox.attempt_count <>
                   v_finding.prior_paid_outbox_attempt_count
                OR v_paid_outbox.published_at IS NOT NULL
            )
       )
       OR (
            OLD.status = 'MANUAL_REVIEW'
            AND NOT EXISTS (
                SELECT 1
                FROM payments.payment_reconciliation_findings
                     AS previous_finding
                WHERE previous_finding.invoice_id = OLD.id
                  AND previous_finding.manual_review_case_id =
                      v_review_case.id
                  AND previous_finding.review_invoice_version =
                      OLD.invoice_version
            )
       )
       OR v_finding.evidence IS DISTINCT FROM
          payments
              .recompute_paid_reconciliation_evidence_v1(
                  v_finding.id
              )
       OR v_finding.evidence_sha256 IS DISTINCT FROM
          public.digest(
              pg_catalog.convert_to(
                  v_finding.evidence::text,
                  'UTF8'
              ),
              'sha256'
          )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'MANUAL_REVIEW requires one exact immutable V29 reconciliation finding';
    END IF;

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
              AND history.invoice_version =
                  NEW.invoice_version
              AND history.from_status = OLD.status
              AND history.to_status = 'MANUAL_REVIEW'
              AND history.cause_type = v_cause_type
              AND history.cause_id = v_finding.id
              AND history.actor_type = 'SYSTEM'
              AND history.actor_user_id IS NULL
              AND history.reason_code =
                  v_finding.reason_code
              AND history.reason IS NULL
              AND history.snapshot = v_expected_history
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'V29 reconciliation transition lacks exact immutable history';
    END IF;

    SELECT count(*)::integer
    INTO v_outbox_count
    FROM infra.outbox_events AS outbox
    WHERE outbox.aggregate_type = 'INVOICE'
      AND outbox.aggregate_id = NEW.id
      AND outbox.aggregate_version =
          NEW.invoice_version;

    IF v_outbox_count <> 1
       OR NOT EXISTS (
            SELECT 1
            FROM infra.outbox_events AS outbox
            WHERE outbox.aggregate_type = 'INVOICE'
              AND outbox.aggregate_id = NEW.id
              AND outbox.aggregate_version =
                  NEW.invoice_version
              AND outbox.event_type =
                  'payment.manual_review'
              AND outbox.payload = v_expected_outbox
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'V29 reconciliation transition lacks exact outbox binding';
    END IF;

    RETURN NULL;
END
$function$;

CREATE FUNCTION payments.process_paid_reconciliation_v1(
    p_limit integer
)
RETURNS TABLE (
    examined bigint,
    escalated bigint,
    appended bigint,
    skipped bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, chain, infra, public, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
DECLARE
    v_candidate record;
    v_previous payments.invoices%ROWTYPE;
    v_invoice payments.invoices%ROWTYPE;
    v_allocation payments.payment_allocations%ROWTYPE;
    v_reservation payments.invoice_amount_reservations%ROWTYPE;
    v_settlement chain.blockchain_transactions%ROWTYPE;
    v_decision chain.chain_finality_decisions%ROWTYPE;
    v_policy_snapshot
        chain.chain_finality_decision_policy_snapshots%ROWTYPE;
    v_scan_state payments.paid_reconciliation_scan_state%ROWTYPE;
    v_scan_through_paid_at timestamptz;
    v_scan_through_invoice_id uuid;
    v_attestation chain.chain_finality_attestations%ROWTYPE;
    v_batch chain.chain_dual_discovery_batches%ROWTYPE;
    v_witness chain.chain_dual_discovery_conflict_witnesses%ROWTYPE;
    v_trigger chain.blockchain_transactions%ROWTYPE;
    v_review_case payments.manual_review_cases%ROWTYPE;
    v_origin_finding payments.payment_reconciliation_findings%ROWTYPE;
    v_paid_outbox infra.outbox_events%ROWTYPE;
    v_terminal_status_at timestamptz;
    v_finding_id uuid;
    v_finding_no varchar(40);
    v_finding_type varchar(40);
    v_reason_code varchar(64);
    v_cause_type varchar(20);
    v_trigger_transaction_id uuid;
    v_trigger_attestation_id uuid;
    v_trigger_discovery_batch_id uuid;
    v_trigger_conflict_witness_id uuid;
    v_fingerprint bytea;
    v_evidence jsonb;
    v_evidence_sha256 bytea;
    v_now timestamptz;
    v_examined bigint := 0;
    v_escalated bigint := 0;
    v_appended bigint := 0;
    v_skipped bigint := 0;
    v_affected integer;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_reconciler',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE =
                'paid reconciliation capability role required';
    END IF;

    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE =
                'paid reconciliation limit must be between 1 and 100';
    END IF;

    IF pg_catalog.current_setting('transaction_isolation') <>
       'read committed'
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '25001',
            MESSAGE =
                'paid reconciliation requires READ COMMITTED isolation';
    END IF;

    -- Serialize cursor movement.  Each generation freezes an upper key so a
    -- continuously growing PAID tail cannot postpone a complete historical
    -- sweep.  Calls remain bounded by p_limit and start a new generation only
    -- after reaching that frozen key (or exhausting the eligible prefix).
    SELECT * INTO STRICT v_scan_state
    FROM payments.paid_reconciliation_scan_state
    WHERE singleton_id = 1
    FOR UPDATE;

    IF v_scan_state.scan_through_paid_at IS NULL THEN
        SELECT invoice.paid_at, invoice.id
        INTO v_scan_through_paid_at, v_scan_through_invoice_id
        FROM payments.invoices AS invoice
        WHERE invoice.status IN ('PAID', 'MANUAL_REVIEW')
          AND (
              invoice.status = 'PAID'
              OR (
                  invoice.status = 'MANUAL_REVIEW'
                  AND EXISTS (
                      SELECT 1
                      FROM payments.payment_reconciliation_findings
                           AS existing_finding
                      WHERE existing_finding.invoice_id = invoice.id
                  )
              )
          )
          AND invoice.paid_at IS NOT NULL
          AND invoice.funding_outcome = 'EXACT'
        ORDER BY invoice.paid_at DESC, invoice.id DESC
        LIMIT 1;

        UPDATE payments.paid_reconciliation_scan_state
        SET scan_through_paid_at = v_scan_through_paid_at,
            scan_through_invoice_id = v_scan_through_invoice_id,
            updated_at = clock_timestamp()
        WHERE singleton_id = 1;

        v_scan_state.scan_through_paid_at :=
            v_scan_through_paid_at;
        v_scan_state.scan_through_invoice_id :=
            v_scan_through_invoice_id;
    END IF;

    FOR v_candidate IN
        SELECT invoice.id, invoice.paid_at
        FROM payments.invoices AS invoice
        WHERE invoice.status IN ('PAID', 'MANUAL_REVIEW')
          AND (
              invoice.status = 'PAID'
              OR (
                  invoice.status = 'MANUAL_REVIEW'
                  AND EXISTS (
                      SELECT 1
                      FROM payments.payment_reconciliation_findings
                           AS existing_finding
                      WHERE existing_finding.invoice_id =
                            invoice.id
                  )
              )
          )
          AND invoice.paid_at IS NOT NULL
          AND invoice.funding_outcome = 'EXACT'
          AND v_scan_state.scan_through_paid_at IS NOT NULL
          AND (invoice.paid_at, invoice.id) <=
              (
                  v_scan_state.scan_through_paid_at,
                  v_scan_state.scan_through_invoice_id
              )
          AND EXISTS (
              SELECT 1
              FROM payments.payment_allocations AS allocation
              JOIN payments.invoice_amount_reservations AS reservation
                ON reservation.id = allocation.reservation_id
               AND reservation.invoice_id = invoice.id
               AND reservation.wallet_id = invoice.wallet_id
               AND reservation.store_id = invoice.store_id
               AND reservation.chain_asset_id = invoice.chain_asset_id
               AND reservation.expected_amount_atomic =
                   invoice.expected_amount_atomic
               AND reservation.expires_at >= invoice.expires_at
               AND reservation.reuse_after >= invoice.matching_until
               AND reservation.reuse_after >= invoice.reuse_after
              JOIN chain.blockchain_transactions AS settlement
                ON settlement.id = allocation.blockchain_transaction_id
               AND settlement.match_status = 'ALLOCATED'
               AND settlement.transaction_status = 'SUCCESS'
               AND settlement.confirmation_status = 'CONFIRMED'
               AND settlement.finality_status = 'SATISFIED'
               AND settlement.chain_asset_id = invoice.chain_asset_id
               AND settlement.to_address_canonical =
                   invoice.payment_address_canonical
               AND settlement.amount_atomic =
                   invoice.expected_amount_atomic
              JOIN chain.chain_finality_decisions AS decision
                ON decision.id = allocation.finality_decision_id
               AND decision.blockchain_transaction_id = settlement.id
               AND decision.status = 'SATISFIED'
              WHERE allocation.invoice_id = invoice.id
                AND allocation.match_contract_version = 1
                AND allocation.status = 'CONFIRMED'
                AND allocation.match_method = 'EXACT_AMOUNT'
          )
          AND (
              v_scan_state.last_paid_at IS NULL
              OR (invoice.paid_at, invoice.id) >
                 (
                     v_scan_state.last_paid_at,
                     v_scan_state.last_invoice_id
                 )
          )
        ORDER BY invoice.paid_at, invoice.id
        FOR UPDATE OF invoice SKIP LOCKED
        LIMIT p_limit
    LOOP
        v_examined := v_examined + 1;
        v_now := clock_timestamp();
        v_attestation := NULL;
        v_policy_snapshot := NULL;
        v_batch := NULL;
        v_witness := NULL;
        v_trigger := NULL;
        v_reservation := NULL;
        v_review_case := NULL;
        v_origin_finding := NULL;
        v_paid_outbox := NULL;
        v_trigger_transaction_id := NULL;
        v_trigger_attestation_id := NULL;
        v_trigger_discovery_batch_id := NULL;
        v_trigger_conflict_witness_id := NULL;
        v_finding_type := NULL;
        v_reason_code := NULL;

        UPDATE payments.paid_reconciliation_scan_state
        SET last_paid_at = v_candidate.paid_at,
            last_invoice_id = v_candidate.id,
            updated_at = v_now
        WHERE singleton_id = 1;

        v_scan_state.last_paid_at := v_candidate.paid_at;
        v_scan_state.last_invoice_id := v_candidate.id;

        SELECT * INTO STRICT v_previous
        FROM payments.invoices
        WHERE id = v_candidate.id;

        SELECT * INTO STRICT v_allocation
        FROM payments.payment_allocations
        WHERE invoice_id = v_previous.id
          AND match_contract_version = 1
          AND status = 'CONFIRMED'
          AND match_method = 'EXACT_AMOUNT';

        SELECT * INTO STRICT v_settlement
        FROM chain.blockchain_transactions
        WHERE id = v_allocation.blockchain_transaction_id;

        SELECT * INTO STRICT v_reservation
        FROM payments.invoice_amount_reservations
        WHERE id = v_allocation.reservation_id
          AND invoice_id = v_previous.id
          AND wallet_id = v_previous.wallet_id
          AND store_id = v_previous.store_id
          AND chain_asset_id = v_previous.chain_asset_id
          AND expected_amount_atomic =
              v_previous.expected_amount_atomic
          AND expires_at >= v_previous.expires_at
          AND reuse_after >= v_previous.matching_until
          AND reuse_after >= v_previous.reuse_after;

        SELECT * INTO STRICT v_decision
        FROM chain.chain_finality_decisions
        WHERE id = v_allocation.finality_decision_id
          AND blockchain_transaction_id = v_settlement.id;

        SELECT * INTO v_policy_snapshot
        FROM chain.chain_finality_decision_policy_snapshots
        WHERE finality_decision_id = v_decision.id
          AND blockchain_transaction_id = v_settlement.id;

        SELECT COALESCE(
            (
                SELECT min(finding.terminal_status_at)
                FROM payments.payment_reconciliation_findings
                     AS finding
                WHERE finding.invoice_id = v_previous.id
            ),
            v_previous.paid_at
        )
        INTO v_terminal_status_at;

        SELECT attestation.*
        INTO v_attestation
        FROM chain.chain_finality_attestations AS attestation
        WHERE attestation.blockchain_transaction_id =
              v_settlement.id
          AND attestation.created_at >= v_decision.decided_at
          AND (
              (
                  attestation.observation_result = 'PRESENT'
                  AND (
                      attestation.receipt_success
                          IS DISTINCT FROM true
                      OR attestation.event_fingerprint_sha256
                          IS DISTINCT FROM
                          v_decision
                              .agreed_event_fingerprint_sha256
                  )
              )
              OR (
                  attestation.observation_result = 'NOT_FOUND'
                  AND v_policy_snapshot.finality_decision_id
                      IS NOT NULL
                  AND attestation.solidified_head_number >=
                      v_settlement.block_number
                  AND attestation.solidified_head_number -
                      v_settlement.block_number >=
                      v_policy_snapshot
                          .not_found_solidified_margin_blocks
              )
          )
          AND NOT EXISTS (
              SELECT 1
              FROM payments.payment_reconciliation_findings
                   AS finding
              WHERE finding.invoice_id = v_previous.id
                AND finding.finding_type =
                    'LATE_FINALITY_CONTRADICTION'
                AND finding.trigger_attestation_id =
                    attestation.id
          )
        ORDER BY attestation.created_at, attestation.id
        LIMIT 1;

        IF v_attestation.id IS NOT NULL THEN
            v_finding_type := 'LATE_FINALITY_CONTRADICTION';
            v_reason_code := 'V29_LATE_FINALITY_CONTRADICTION';
            v_trigger_attestation_id := v_attestation.id;
        END IF;

        IF v_finding_type IS NULL THEN
            SELECT
                conflict_batch.batch_id,
                conflict_witness.id
            INTO
                v_trigger_discovery_batch_id,
                v_trigger_conflict_witness_id
            FROM chain.chain_dual_discovery_conflict_witnesses
                 AS conflict_witness
            JOIN chain.chain_dual_discovery_batches AS conflict_batch
              ON conflict_batch.batch_id = conflict_witness.batch_id
            WHERE conflict_batch.chain_asset_id =
                  v_settlement.chain_asset_id
              AND conflict_batch.outcome_status =
                  'RECORDED_CONFLICT'
              AND int8range(
                      conflict_batch.scan_from_block,
                      conflict_batch.scan_through_block,
                      '[]'
                  ) @> v_settlement.block_number
              AND chain.conflict_witness_impacts_transaction_v1(
                      conflict_witness.id,
                      v_settlement.id
                  )
              AND NOT EXISTS (
                  SELECT 1
                  FROM payments.payment_reconciliation_findings
                       AS finding
                  WHERE finding.invoice_id = v_previous.id
                    AND finding.finding_type =
                        'CANONICAL_REORG_CONFLICT'
                    AND finding.trigger_conflict_witness_id =
                        conflict_witness.id
              )
            ORDER BY conflict_witness.created_at,
                     conflict_witness.id
            LIMIT 1;

            IF v_trigger_discovery_batch_id IS NOT NULL THEN
                SELECT * INTO STRICT v_batch
                FROM chain.chain_dual_discovery_batches
                WHERE batch_id =
                      v_trigger_discovery_batch_id;

                SELECT * INTO STRICT v_witness
                FROM chain.chain_dual_discovery_conflict_witnesses
                WHERE id = v_trigger_conflict_witness_id;

                v_finding_type := 'CANONICAL_REORG_CONFLICT';
                v_reason_code := 'V29_CANONICAL_REORG_CONFLICT';
            END IF;
        END IF;

        IF v_finding_type IS NULL THEN
            SELECT
                competing.id,
                shared_fact.batch_id
            INTO
                v_trigger_transaction_id,
                v_trigger_discovery_batch_id
            FROM chain.blockchain_transactions AS competing
            JOIN LATERAL (
                SELECT committed_batch.batch_id
                FROM chain.chain_dual_discovery_event_decisions
                     AS event_decision
                JOIN chain.chain_dual_discovery_batches
                     AS committed_batch
                  ON committed_batch.batch_id =
                     event_decision.batch_id
                WHERE event_decision
                      .blockchain_transaction_id =
                      competing.id
                  AND event_decision.txid = competing.txid
                  AND event_decision.event_index =
                      competing.event_index
                  AND event_decision.observation_status = 'SHARED'
                  AND event_decision
                      .fact_fingerprint_sha256 =
                      competing
                          .discovery_event_fingerprint_sha256
                  AND committed_batch.chain_asset_id =
                      competing.chain_asset_id
                  AND committed_batch.outcome_status = 'COMMITTED'
                ORDER BY committed_batch.recorded_at,
                         committed_batch.batch_id
                LIMIT 1
            ) AS shared_fact ON true
            WHERE competing.id <> v_settlement.id
              AND competing.chain_asset_id =
                  v_previous.chain_asset_id
              AND competing.to_address_canonical =
                  v_previous.payment_address_canonical
              AND competing.amount_atomic =
                  v_previous.expected_amount_atomic
              AND competing.block_timestamp >=
                  v_previous.created_at
              AND competing.block_timestamp <=
                  v_previous.matching_until
              AND competing.discovery_contract_version = 2
              AND competing.network = 'TRON'
              AND competing.transaction_status = 'SUCCESS'
              AND NOT EXISTS (
                  SELECT 1
                  FROM payments.invoices AS other_invoice
                  JOIN payments.invoice_amount_reservations
                       AS other_reservation
                    ON other_reservation.invoice_id =
                       other_invoice.id
                   AND other_reservation.wallet_id =
                       other_invoice.wallet_id
                   AND other_reservation.chain_asset_id =
                       other_invoice.chain_asset_id
                   AND other_reservation.expected_amount_atomic =
                       other_invoice.expected_amount_atomic
                  WHERE other_invoice.id <> v_previous.id
                    AND other_invoice.wallet_id =
                        v_previous.wallet_id
                    AND other_invoice.chain_asset_id =
                        v_previous.chain_asset_id
                    AND other_invoice
                        .payment_address_canonical =
                        v_previous.payment_address_canonical
                    AND other_invoice.expected_amount_atomic =
                        v_previous.expected_amount_atomic
                    AND competing.block_timestamp >=
                        other_invoice.created_at
                    AND competing.block_timestamp <=
                        other_invoice.matching_until
              )
              AND NOT EXISTS (
                  SELECT 1
                  FROM payments.payment_reconciliation_findings
                       AS finding
                  WHERE finding.invoice_id = v_previous.id
                    AND finding.finding_type =
                        'ADDITIONAL_EXACT_TRANSFER'
                    AND finding.trigger_transaction_id =
                        competing.id
              )
            ORDER BY competing.first_seen_at, competing.id
            LIMIT 1;

            IF v_trigger_transaction_id IS NOT NULL THEN
                SELECT * INTO STRICT v_trigger
                FROM chain.blockchain_transactions
                WHERE id = v_trigger_transaction_id;

                SELECT * INTO STRICT v_batch
                FROM chain.chain_dual_discovery_batches
                WHERE batch_id =
                      v_trigger_discovery_batch_id;

                v_finding_type := 'ADDITIONAL_EXACT_TRANSFER';
                v_reason_code := 'V29_ADDITIONAL_EXACT_TRANSFER';
            END IF;
        END IF;

        IF v_finding_type IS NULL THEN
            v_skipped := v_skipped + 1;
            CONTINUE;
        END IF;

        v_finding_id := infra.uuid_v7();
        v_finding_no :=
            'pfr_' || replace(v_finding_id::text, '-', '');
        v_fingerprint :=
            payments.compute_paid_reconciliation_fingerprint_v1(
                v_previous.id,
                v_finding_type,
                v_trigger_transaction_id,
                v_trigger_attestation_id,
                v_trigger_discovery_batch_id,
                v_trigger_conflict_witness_id
            );

        SELECT review_case.*
        INTO v_review_case
        FROM payments.manual_review_cases AS review_case
        WHERE review_case.invoice_id = v_previous.id
          AND review_case.status IN ('OPEN', 'IN_PROGRESS')
        FOR UPDATE;

        IF v_review_case.id IS NOT NULL
           AND (
               v_review_case.merchant_id <>
                   v_previous.merchant_id
               OR v_review_case.store_id <>
                   v_previous.store_id
               OR v_review_case.transaction_id IS DISTINCT FROM
                   v_settlement.id
               OR v_review_case.pending_chain_work
                   IS DISTINCT FROM true
               OR v_review_case.watcher_safe_at IS NOT NULL
               OR NOT EXISTS (
                    SELECT 1
                    FROM payments.payment_reconciliation_findings
                         AS previous_finding
                    WHERE previous_finding.invoice_id =
                          v_previous.id
                      AND previous_finding.manual_review_case_id =
                          v_review_case.id
                      AND previous_finding.review_invoice_version =
                          v_previous.invoice_version
               )
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE =
                    'existing manual review case is not bound to the prior V29 finding';
        END IF;

        IF v_previous.status = 'PAID' THEN
            SELECT * INTO STRICT v_paid_outbox
            FROM infra.outbox_events
            WHERE aggregate_type = 'INVOICE'
              AND aggregate_id = v_previous.id
              AND aggregate_version =
                  v_previous.invoice_version
              AND event_type = 'payment.paid'
            FOR UPDATE;

            v_origin_finding.prior_paid_outbox_id :=
                v_paid_outbox.id;
            v_origin_finding
                .prior_paid_outbox_aggregate_version :=
                v_paid_outbox.aggregate_version;
            v_origin_finding.prior_paid_outbox_state :=
                v_paid_outbox.state;
            v_origin_finding
                .prior_paid_outbox_attempt_count :=
                v_paid_outbox.attempt_count;
            v_origin_finding
                .prior_paid_outbox_available_at :=
                v_paid_outbox.available_at;
            v_origin_finding.prior_paid_outbox_locked_by :=
                v_paid_outbox.locked_by;
            v_origin_finding
                .prior_paid_outbox_locked_until :=
                v_paid_outbox.locked_until;
            v_origin_finding
                .prior_paid_outbox_last_error_code :=
                v_paid_outbox.last_error_code;
            v_origin_finding
                .prior_paid_outbox_published_at :=
                v_paid_outbox.published_at;
            v_origin_finding.paid_outbox_superseded_at :=
                CASE
                    WHEN v_paid_outbox.state = 'PUBLISHED'
                    THEN NULL
                    ELSE v_now
                END;
            v_origin_finding.paid_outbox_may_have_escaped :=
                NOT (
                    v_paid_outbox.state = 'PENDING'
                    AND v_paid_outbox.attempt_count = 0
                    AND v_paid_outbox.locked_by IS NULL
                    AND v_paid_outbox.locked_until IS NULL
                    AND v_paid_outbox.last_error_code IS NULL
                    AND v_paid_outbox.published_at IS NULL
                );
        ELSE
            SELECT * INTO STRICT v_origin_finding
            FROM payments.payment_reconciliation_findings AS finding
            WHERE finding.invoice_id = v_previous.id
            ORDER BY finding.created_at, finding.id
            LIMIT 1;

            SELECT * INTO STRICT v_paid_outbox
            FROM infra.outbox_events
            WHERE id =
                  v_origin_finding.prior_paid_outbox_id
              AND aggregate_type = 'INVOICE'
              AND aggregate_id = v_previous.id
              AND aggregate_version =
                  v_origin_finding
                      .prior_paid_outbox_aggregate_version
              AND event_type = 'payment.paid'
            FOR UPDATE;

            IF (
                v_origin_finding.prior_paid_outbox_state =
                    'PUBLISHED'
                AND ROW(
                    v_paid_outbox.state,
                    v_paid_outbox.attempt_count,
                    v_paid_outbox.available_at,
                    v_paid_outbox.locked_by,
                    v_paid_outbox.locked_until,
                    v_paid_outbox.last_error_code,
                    v_paid_outbox.published_at
                ) IS DISTINCT FROM ROW(
                    v_origin_finding.prior_paid_outbox_state,
                    v_origin_finding
                        .prior_paid_outbox_attempt_count,
                    v_origin_finding
                        .prior_paid_outbox_available_at,
                    v_origin_finding.prior_paid_outbox_locked_by,
                    v_origin_finding
                        .prior_paid_outbox_locked_until,
                    v_origin_finding
                        .prior_paid_outbox_last_error_code,
                    v_origin_finding
                        .prior_paid_outbox_published_at
                )
            ) OR (
                v_origin_finding.prior_paid_outbox_state <>
                    'PUBLISHED'
                AND (
                    v_paid_outbox.state <> 'DEAD'
                    OR v_paid_outbox.attempt_count <>
                       v_origin_finding
                           .prior_paid_outbox_attempt_count
                    OR v_paid_outbox.available_at IS DISTINCT FROM
                       v_origin_finding.paid_outbox_superseded_at
                    OR v_paid_outbox.locked_by IS NOT NULL
                    OR v_paid_outbox.locked_until IS NOT NULL
                    OR v_paid_outbox.last_error_code <>
                       'V29_SUPERSEDED_MANUAL_REVIEW'
                    OR v_paid_outbox.published_at IS NOT NULL
                )
            )
            THEN
                RAISE EXCEPTION USING
                    ERRCODE = '23514',
                    MESSAGE =
                        'original payment.paid outbox is not in its immutable V29 delivery state';
            END IF;
        END IF;

        v_evidence :=
            payments.build_paid_reconciliation_evidence_v1(
                v_previous.id,
                v_allocation.id,
                v_settlement.id,
                v_finding_type,
                v_trigger_transaction_id,
                v_trigger_attestation_id,
                v_trigger_discovery_batch_id,
                v_trigger_conflict_witness_id,
                v_previous.status,
                v_previous.invoice_version,
                v_previous.invoice_version + 1,
                v_terminal_status_at,
                v_previous.funding_outcome,
                v_previous.received_payment_amount,
                v_previous.confirmed_payment_amount,
                v_previous.received_amount_atomic,
                v_previous.confirmed_amount_atomic,
                v_previous.detected_at,
                v_previous.paid_at,
                v_origin_finding.prior_paid_outbox_id,
                v_origin_finding
                    .prior_paid_outbox_aggregate_version,
                v_origin_finding.prior_paid_outbox_state,
                v_origin_finding
                    .prior_paid_outbox_attempt_count,
                v_origin_finding
                    .prior_paid_outbox_available_at,
                v_origin_finding.prior_paid_outbox_locked_by,
                v_origin_finding
                    .prior_paid_outbox_locked_until,
                v_origin_finding
                    .prior_paid_outbox_last_error_code,
                v_origin_finding
                    .prior_paid_outbox_published_at,
                v_origin_finding.paid_outbox_superseded_at,
                v_origin_finding.paid_outbox_may_have_escaped
            );
        v_evidence_sha256 := public.digest(
            pg_catalog.convert_to(v_evidence::text, 'UTF8'),
            'sha256'
        );

        IF v_review_case.id IS NULL THEN
            v_review_case.id := infra.uuid_v7();
            v_review_case.case_no :=
                'case_' || replace(v_review_case.id::text, '-', '');

            INSERT INTO payments.manual_review_cases (
                id,
                case_no,
                merchant_id,
                store_id,
                invoice_id,
                transaction_id,
                reason_code,
                status,
                risk_snapshot,
                opened_from_status,
                original_cancellation_valid,
                watcher_safe_at,
                pending_chain_work,
                created_at
            ) VALUES (
                v_review_case.id,
                v_review_case.case_no,
                v_previous.merchant_id,
                v_previous.store_id,
                v_previous.id,
                v_settlement.id,
                v_reason_code,
                'OPEN',
                pg_catalog.jsonb_build_object(
                    'reconciliation_contract_version', 1,
                    'fulfillment_hold_required', true,
                    'finding_id', v_finding_id::text,
                    'finding_type', v_finding_type,
                    'finding_fingerprint_sha256',
                        pg_catalog.encode(v_fingerprint, 'hex'),
                    'evidence_sha256',
                        pg_catalog.encode(v_evidence_sha256, 'hex'),
                    'allocation_id', v_allocation.id::text,
                    'settlement_transaction_id',
                        v_settlement.id::text,
                    'prior_paid_outbox_state',
                        v_origin_finding
                            .prior_paid_outbox_state,
                    'paid_outbox_may_have_escaped',
                        v_origin_finding
                            .paid_outbox_may_have_escaped,
                    'delivery_uncertainty',
                        CASE
                            WHEN v_origin_finding
                                 .paid_outbox_may_have_escaped
                            THEN
                                'REMOTE_DELIVERY_CANNOT_BE_EXCLUDED'
                            ELSE
                                'NO_DELIVERY_ATTEMPT_OBSERVED'
                        END
                ),
                v_previous.status,
                false,
                NULL,
                true,
                v_now
            );
        END IF;

        INSERT INTO payments.payment_reconciliation_findings (
            id,
            finding_no,
            invoice_id,
            allocation_id,
            settlement_transaction_id,
            trigger_transaction_id,
            trigger_attestation_id,
            trigger_discovery_batch_id,
            trigger_conflict_witness_id,
            manual_review_case_id,
            prior_paid_outbox_id,
            prior_paid_outbox_aggregate_version,
            prior_paid_outbox_state,
            prior_paid_outbox_attempt_count,
            prior_paid_outbox_available_at,
            prior_paid_outbox_locked_by,
            prior_paid_outbox_locked_until,
            prior_paid_outbox_last_error_code,
            prior_paid_outbox_published_at,
            paid_outbox_superseded_at,
            paid_outbox_may_have_escaped,
            finding_type,
            reason_code,
            prior_status,
            prior_invoice_version,
            review_invoice_version,
            terminal_status_at,
            prior_funding_outcome,
            prior_received_payment_amount,
            prior_confirmed_payment_amount,
            prior_received_amount_atomic,
            prior_confirmed_amount_atomic,
            prior_detected_at,
            prior_paid_at,
            finding_fingerprint_sha256,
            evidence,
            evidence_sha256,
            found_at,
            created_at
        ) VALUES (
            v_finding_id,
            v_finding_no,
            v_previous.id,
            v_allocation.id,
            v_settlement.id,
            v_trigger_transaction_id,
            v_trigger_attestation_id,
            v_trigger_discovery_batch_id,
            v_trigger_conflict_witness_id,
            v_review_case.id,
            v_origin_finding.prior_paid_outbox_id,
            v_origin_finding
                .prior_paid_outbox_aggregate_version,
            v_origin_finding.prior_paid_outbox_state,
            v_origin_finding
                .prior_paid_outbox_attempt_count,
            v_origin_finding
                .prior_paid_outbox_available_at,
            v_origin_finding.prior_paid_outbox_locked_by,
            v_origin_finding
                .prior_paid_outbox_locked_until,
            v_origin_finding
                .prior_paid_outbox_last_error_code,
            v_origin_finding
                .prior_paid_outbox_published_at,
            v_origin_finding.paid_outbox_superseded_at,
            v_origin_finding.paid_outbox_may_have_escaped,
            v_finding_type,
            v_reason_code,
            v_previous.status,
            v_previous.invoice_version,
            v_previous.invoice_version + 1,
            v_terminal_status_at,
            v_previous.funding_outcome,
            v_previous.received_payment_amount,
            v_previous.confirmed_payment_amount,
            v_previous.received_amount_atomic,
            v_previous.confirmed_amount_atomic,
            v_previous.detected_at,
            v_previous.paid_at,
            v_fingerprint,
            v_evidence,
            v_evidence_sha256,
            v_now,
            v_now
        );

        IF v_previous.status = 'PAID'
           AND v_origin_finding.prior_paid_outbox_state <>
               'PUBLISHED'
        THEN
            UPDATE infra.outbox_events AS outbox
            SET state = 'DEAD',
                available_at =
                    v_origin_finding.paid_outbox_superseded_at,
                locked_by = NULL,
                locked_until = NULL,
                last_error_code =
                    'V29_SUPERSEDED_MANUAL_REVIEW'
            WHERE outbox.id =
                  v_origin_finding.prior_paid_outbox_id
              AND outbox.aggregate_type = 'INVOICE'
              AND outbox.aggregate_id = v_previous.id
              AND outbox.aggregate_version =
                  v_origin_finding
                      .prior_paid_outbox_aggregate_version
              AND outbox.event_type = 'payment.paid'
              AND outbox.state =
                  v_origin_finding.prior_paid_outbox_state
              AND outbox.attempt_count =
                  v_origin_finding.prior_paid_outbox_attempt_count
              AND outbox.available_at IS NOT DISTINCT FROM
                  v_origin_finding
                      .prior_paid_outbox_available_at
              AND outbox.locked_by IS NOT DISTINCT FROM
                  v_origin_finding.prior_paid_outbox_locked_by
              AND outbox.locked_until IS NOT DISTINCT FROM
                  v_origin_finding
                      .prior_paid_outbox_locked_until
              AND outbox.last_error_code IS NOT DISTINCT FROM
                  v_origin_finding
                      .prior_paid_outbox_last_error_code
              AND outbox.published_at IS NOT DISTINCT FROM
                  v_origin_finding
                      .prior_paid_outbox_published_at;

            GET DIAGNOSTICS v_affected = ROW_COUNT;
            IF v_affected <> 1 THEN
                RAISE EXCEPTION USING
                    ERRCODE = '40001',
                    MESSAGE =
                        'payment.paid outbox changed during reconciliation';
            END IF;
        END IF;

        UPDATE payments.invoices AS invoice
        SET status = 'MANUAL_REVIEW',
            review_required = true,
            invoice_version = invoice.invoice_version + 1,
            updated_at = v_now
        WHERE invoice.id = v_previous.id
        RETURNING invoice.* INTO v_invoice;

        v_cause_type := CASE v_finding_type
            WHEN 'CANONICAL_REORG_CONFLICT' THEN 'REORG'
            ELSE 'CHAIN_EVENT'
        END;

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
            snapshot,
            created_at
        ) VALUES (
            v_invoice.id,
            v_previous.status,
            v_invoice.status,
            v_invoice.invoice_version,
            v_cause_type,
            v_finding_id,
            'SYSTEM',
            NULL,
            v_reason_code,
            NULL,
            payments.build_paid_reconciliation_history_v1(
                v_finding_id
            ),
            v_now
        );

        INSERT INTO infra.outbox_events (
            event_id,
            aggregate_type,
            aggregate_id,
            aggregate_version,
            event_type,
            payload,
            created_at
        ) VALUES (
            'evt_' || replace(infra.uuid_v7()::text, '-', ''),
            'INVOICE',
            v_invoice.id,
            v_invoice.invoice_version,
            'payment.manual_review',
            payments.build_paid_reconciliation_outbox_v1(
                v_finding_id
            ),
            v_now
        );

        IF v_previous.status = 'PAID' THEN
            v_escalated := v_escalated + 1;
        ELSE
            v_appended := v_appended + 1;
        END IF;
    END LOOP;

    -- A short tail means this generation reached the current end.  Reset the
    -- keyset for the next call; evidence arriving for an older PAID invoice is
    -- therefore revisited no later than the following full bounded sweep.
    IF v_examined < p_limit
       OR (
            v_scan_state.last_paid_at IS NOT NULL
            AND (
                v_scan_state.last_paid_at,
                v_scan_state.last_invoice_id
            ) = (
                v_scan_state.scan_through_paid_at,
                v_scan_state.scan_through_invoice_id
            )
       )
    THEN
        UPDATE payments.paid_reconciliation_scan_state
        SET last_paid_at = NULL,
            last_invoice_id = NULL,
            scan_through_paid_at = NULL,
            scan_through_invoice_id = NULL,
            scan_generation = scan_generation + 1,
            updated_at = clock_timestamp()
        WHERE singleton_id = 1;
    END IF;

    RETURN QUERY SELECT
        v_examined,
        v_escalated,
        v_appended,
        v_skipped;
END
$function$;

GRANT EXECUTE ON FUNCTION
    chain.compute_finality_policy_snapshot_sha256_v1(
        uuid, uuid, uuid, integer, smallint, integer, varchar,
        timestamptz
    ),
    chain.assert_finality_policy_snapshot_v1(),
    chain.capture_finality_policy_snapshot_v1(),
    chain.reject_finality_policy_snapshot_mutation_v1(),
    payments.assert_manual_review_case_alignment_v1(),
    payments.guard_reconciled_manual_review_case_v1(),
    payments.assert_paid_reconciliation_finding_v1(),
    payments.reject_paid_reconciliation_finding_mutation_v1(),
    payments.guard_paid_reconciliation_history_v1(),
    payments.guard_paid_reconciliation_outbox_v1(),
    payments.block_paid_reconciliation_auto_recovery_v1(),
    payments.invoice_has_current_paid_reconciliation_v1(uuid, bigint),
    payments.assert_paid_reconciliation_invoice_v1()
TO w2cpay_table_owner;

RESET ROLE;
SET ROLE w2cpay_table_owner;

CREATE TRIGGER trg_capture_finality_policy_snapshot
AFTER INSERT OR UPDATE
ON chain.chain_finality_decisions
FOR EACH ROW
EXECUTE FUNCTION
    chain.capture_finality_policy_snapshot_v1();

CREATE TRIGGER trg_assert_finality_policy_snapshot
AFTER INSERT
ON chain.chain_finality_decision_policy_snapshots
FOR EACH ROW
EXECUTE FUNCTION
    chain.assert_finality_policy_snapshot_v1();

CREATE TRIGGER trg_reject_finality_policy_snapshot_mutation
BEFORE UPDATE OR DELETE
ON chain.chain_finality_decision_policy_snapshots
FOR EACH ROW
EXECUTE FUNCTION
    chain.reject_finality_policy_snapshot_mutation_v1();

CREATE TRIGGER trg_reject_finality_policy_snapshot_truncate
BEFORE TRUNCATE
ON chain.chain_finality_decision_policy_snapshots
FOR EACH STATEMENT
EXECUTE FUNCTION
    chain.reject_finality_policy_snapshot_mutation_v1();

INSERT INTO chain.chain_finality_decision_policy_snapshots (
    finality_decision_id,
    blockchain_transaction_id,
    chain_asset_id,
    policy_version,
    required_independent_groups,
    not_found_solidified_margin_blocks,
    snapshot_basis,
    decision_decided_at,
    snapshot_sha256,
    captured_at
)
SELECT
    decision.id,
    decision.blockchain_transaction_id,
    transaction_state.chain_asset_id,
    decision.policy_version,
    decision.required_independent_groups,
    CASE
        WHEN policy.chain_asset_id IS NOT NULL
         AND policy.policy_version = decision.policy_version
         AND policy.required_independent_groups =
             decision.required_independent_groups
        THEN policy.not_found_solidified_margin_blocks
        ELSE 1000
    END,
    CASE
        WHEN policy.chain_asset_id IS NOT NULL
         AND policy.policy_version = decision.policy_version
         AND policy.required_independent_groups =
             decision.required_independent_groups
        THEN 'EXACT_POLICY_ROW'
        ELSE 'CONSERVATIVE_V25_MAX'
    END,
    decision.decided_at,
    chain.compute_finality_policy_snapshot_sha256_v1(
        decision.id,
        decision.blockchain_transaction_id,
        transaction_state.chain_asset_id,
        decision.policy_version,
        decision.required_independent_groups,
        CASE
            WHEN policy.chain_asset_id IS NOT NULL
             AND policy.policy_version = decision.policy_version
             AND policy.required_independent_groups =
                 decision.required_independent_groups
            THEN policy.not_found_solidified_margin_blocks
            ELSE 1000
        END,
        CASE
            WHEN policy.chain_asset_id IS NOT NULL
             AND policy.policy_version = decision.policy_version
             AND policy.required_independent_groups =
                 decision.required_independent_groups
            THEN 'EXACT_POLICY_ROW'
            ELSE 'CONSERVATIVE_V25_MAX'
        END,
        decision.decided_at
    ),
    clock_timestamp()
FROM chain.chain_finality_decisions AS decision
JOIN chain.blockchain_transactions AS transaction_state
  ON transaction_state.id =
     decision.blockchain_transaction_id
LEFT JOIN chain.chain_finality_policies AS policy
  ON policy.chain_asset_id = transaction_state.chain_asset_id
WHERE decision.status = 'SATISFIED'
  AND decision.decided_at IS NOT NULL;

CREATE CONSTRAINT TRIGGER
    ct_assert_manual_review_case_alignment
AFTER INSERT OR UPDATE
ON payments.manual_review_cases
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION
    payments.assert_manual_review_case_alignment_v1();

CREATE CONSTRAINT TRIGGER
    ct_assert_invoice_review_case_alignment
AFTER UPDATE
ON payments.invoices
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
WHEN (
    OLD.status IS DISTINCT FROM NEW.status
    OR OLD.review_required IS DISTINCT FROM NEW.review_required
    OR OLD.funding_outcome IS DISTINCT FROM NEW.funding_outcome
    OR OLD.received_payment_amount IS DISTINCT FROM
       NEW.received_payment_amount
    OR OLD.confirmed_payment_amount IS DISTINCT FROM
       NEW.confirmed_payment_amount
    OR OLD.received_amount_atomic IS DISTINCT FROM
       NEW.received_amount_atomic
    OR OLD.confirmed_amount_atomic IS DISTINCT FROM
       NEW.confirmed_amount_atomic
    OR OLD.paid_at IS DISTINCT FROM NEW.paid_at
    OR OLD.invoice_version IS DISTINCT FROM NEW.invoice_version
)
EXECUTE FUNCTION
    payments.assert_manual_review_case_alignment_v1();

CREATE TRIGGER trg_guard_reconciled_manual_review_case
BEFORE UPDATE OR DELETE
ON payments.manual_review_cases
FOR EACH ROW
EXECUTE FUNCTION
    payments.guard_reconciled_manual_review_case_v1();

CREATE TRIGGER trg_assert_paid_reconciliation_finding
AFTER INSERT ON payments.payment_reconciliation_findings
FOR EACH ROW
EXECUTE FUNCTION
    payments.assert_paid_reconciliation_finding_v1();

CREATE TRIGGER trg_reject_paid_reconciliation_finding_mutation
BEFORE UPDATE OR DELETE
ON payments.payment_reconciliation_findings
FOR EACH ROW
EXECUTE FUNCTION
    payments.reject_paid_reconciliation_finding_mutation_v1();

CREATE TRIGGER trg_reject_paid_reconciliation_finding_truncate
BEFORE TRUNCATE
ON payments.payment_reconciliation_findings
FOR EACH STATEMENT
EXECUTE FUNCTION
    payments.reject_paid_reconciliation_finding_mutation_v1();

CREATE TRIGGER trg_guard_paid_reconciliation_history
BEFORE UPDATE OR DELETE
ON payments.invoice_status_history
FOR EACH ROW
EXECUTE FUNCTION
    payments.guard_paid_reconciliation_history_v1();

CREATE TRIGGER trg_guard_paid_reconciliation_history_truncate
BEFORE TRUNCATE
ON payments.invoice_status_history
FOR EACH STATEMENT
EXECUTE FUNCTION
    payments.guard_paid_reconciliation_history_v1();

CREATE TRIGGER trg_guard_paid_reconciliation_outbox
BEFORE INSERT OR UPDATE OR DELETE
ON infra.outbox_events
FOR EACH ROW
EXECUTE FUNCTION
    payments.guard_paid_reconciliation_outbox_v1();

CREATE TRIGGER trg_guard_paid_reconciliation_outbox_truncate
BEFORE TRUNCATE
ON infra.outbox_events
FOR EACH STATEMENT
EXECUTE FUNCTION
    payments.guard_paid_reconciliation_outbox_v1();

CREATE TRIGGER trg_block_paid_reconciliation_auto_recovery
BEFORE UPDATE OF status
ON payments.invoices
FOR EACH ROW
EXECUTE FUNCTION
    payments.block_paid_reconciliation_auto_recovery_v1();

DROP TRIGGER ct_assert_v28_invoice_funding
ON payments.invoices;

CREATE CONSTRAINT TRIGGER ct_assert_v28_invoice_funding
AFTER UPDATE ON payments.invoices
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
WHEN (
    (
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
    AND NOT payments
        .invoice_has_current_paid_reconciliation_v1(
            NEW.id,
            NEW.invoice_version
        )
)
EXECUTE FUNCTION payments.assert_v28_invoice_funding_v1();

CREATE CONSTRAINT TRIGGER ct_assert_paid_reconciliation_invoice
AFTER UPDATE ON payments.invoices
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
WHEN (
    (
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
    AND payments
        .invoice_has_current_paid_reconciliation_v1(
            NEW.id,
            NEW.invoice_version
        )
)
EXECUTE FUNCTION
    payments.assert_paid_reconciliation_invoice_v1();

RESET ROLE;
SET ROLE w2cpay_state_owner;

REVOKE ALL ON FUNCTION
    chain.conflict_witness_impacts_transaction_v1(uuid, uuid),
    chain.compute_finality_policy_snapshot_sha256_v1(
        uuid, uuid, uuid, integer, smallint, integer, varchar,
        timestamptz
    ),
    chain.assert_finality_policy_snapshot_v1(),
    chain.capture_finality_policy_snapshot_v1(),
    chain.reject_finality_policy_snapshot_mutation_v1()
FROM PUBLIC, w2cpay_api, w2cpay_worker, w2cpay_watcher,
     w2cpay_auth, w2cpay_bootstrap, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_readonly, w2cpay_backup,
     w2cpay_matcher, w2cpay_reconciler;

REVOKE ALL ON FUNCTION
    payments.compute_paid_reconciliation_fingerprint_v1(
        uuid, varchar, uuid, uuid, uuid, uuid
    ),
    payments.assert_manual_review_case_alignment_v1(),
    payments.guard_reconciled_manual_review_case_v1(),
    payments.build_paid_reconciliation_evidence_v1(
        uuid, uuid, uuid, varchar, uuid, uuid, uuid, uuid,
        varchar, bigint, bigint, timestamptz, varchar,
        numeric, numeric, numeric, numeric, timestamptz, timestamptz,
        uuid, bigint, varchar, integer, timestamptz, uuid,
        timestamptz, varchar, timestamptz, timestamptz, boolean
    ),
    payments.recompute_paid_reconciliation_evidence_v1(uuid),
    payments.assert_paid_reconciliation_finding_v1(),
    payments.reject_paid_reconciliation_finding_mutation_v1(),
    payments.guard_paid_reconciliation_history_v1(),
    payments.guard_paid_reconciliation_outbox_v1(),
    payments.block_paid_reconciliation_auto_recovery_v1(),
    payments.invoice_has_current_paid_reconciliation_v1(uuid, bigint),
    payments.invoice_has_unrecorded_paid_reconciliation_v1(uuid),
    payments.build_paid_reconciliation_history_v1(uuid),
    payments.build_paid_reconciliation_outbox_v1(uuid),
    payments.assert_paid_reconciliation_invoice_v1()
FROM PUBLIC, w2cpay_api, w2cpay_worker, w2cpay_watcher,
     w2cpay_auth, w2cpay_bootstrap, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_readonly, w2cpay_backup,
     w2cpay_matcher, w2cpay_reconciler;

REVOKE ALL ON FUNCTION
    payments.process_paid_reconciliation_v1(integer)
FROM PUBLIC, w2cpay_api, w2cpay_worker, w2cpay_watcher,
     w2cpay_auth, w2cpay_bootstrap, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_readonly, w2cpay_backup,
     w2cpay_matcher, w2cpay_reconciler;

GRANT EXECUTE ON FUNCTION
    payments.process_paid_reconciliation_v1(integer)
TO w2cpay_reconciler;

COMMENT ON FUNCTION
    payments.process_paid_reconciliation_v1(integer)
IS
    'Reconciler-only immutable post-PAID evidence scan; returns examined/escalated/appended/skipped';

RESET ROLE;
SET ROLE w2cpay_table_owner;

GRANT USAGE ON SCHEMA payments TO w2cpay_reconciler;
REVOKE CREATE ON SCHEMA payments, chain FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
