-- STAGED (post-cutover) admin curated reader over payment reconciliation findings.
--
-- payments.payment_reconciliation_findings (000029:276-423) is the V29 post-paid
-- reconciliation forensics ledger: for every terminal invoice that later reveals a
-- late-finality contradiction, a canonical-reorg conflict, or an additional exact
-- transfer, it records the finding type / reason code, the PRIOR paid-outbox state
-- (including paid_outbox_may_have_escaped -- the double-send-risk signal), the prior
-- funding amounts, an evidence jsonb payload, and Merkle-style fingerprints. It is a
-- deliberately privileged relation: the ONLY SELECT grant is to w2cpay_state_owner
-- (SELECT, INSERT at 000029:471-474, the reconciliation writer); w2cpay_backup gets
-- SELECT via the table_owner default privilege (000004:200-202). NO admin runtime
-- role -- not w2cpay_api, not w2cpay_readonly -- can read this table directly (api
-- had a broad SELECT+INSERT at 000004:53 but that predates this table; nothing
-- re-grants api/readonly on payment_reconciliation_findings, which is created only
-- at 000029).
--
-- Rather than punch a direct SELECT grant through that boundary, this migration adds
-- ONE SECURITY DEFINER reader that returns a CURATED projection: the forensic
-- columns operators legitimately need to triage a double-send / reconciliation
-- finding, and deliberately EXCLUDING the raw evidence jsonb, both sha256
-- fingerprints (finding_fingerprint_sha256, evidence_sha256) and EVERY internal
-- UUID (id except as an opaque cursor, invoice_id, allocation_id,
-- settlement_transaction_id, the four trigger_* linkage ids, manual_review_case_id,
-- prior_paid_outbox_id and prior_paid_outbox_locked_by). This mirrors the
-- app-pool-calls-definer boundary of the 000058 observation reader and the 000060
-- quote-candidate reader: the app pool can only EXECUTE the function; it can never
-- read the raw table.
--
-- PUBLIC IDENTITY VIA JOIN. Unlike 000060 (whose table denormalizes its public
-- identity), payment_reconciliation_findings carries only internal UUID linkage. To
-- make a finding actionable this reader INNER JOINs two reference tables to surface
-- the public business identifiers an operator keys on: payments.invoices.invoice_no
-- and payments.manual_review_cases.case_no. Both linkage columns are NOT NULL with
-- ON DELETE RESTRICT (000029:279-280, 295-296), so the inner joins never drop or
-- duplicate a finding.
--
-- OWNERSHIP. Like 000058 / 000060 (and unlike the money-path 000059 checkout
-- reader), this is a forensics reader owned by w2cpay_table_owner. table_owner owns
-- schema payments (000002:15 CREATE SCHEMA payments AUTHORIZATION w2cpay_table_owner)
-- and every relation this function reads -- payment_reconciliation_findings
-- (000029:276 under SET ROLE w2cpay_table_owner), payments.invoices (000002:635) and
-- payments.manual_review_cases (000002:925), all created under SET ROLE
-- w2cpay_table_owner (000002:18) -- so it already holds SELECT on every projected
-- column. There is therefore NO new persistent grant (contrast 000059, which had to
-- grant its state_owner definer one new read) and NO transient CREATE-on-schema loan
-- (table_owner owns schema payments; only non-owner definers like 000029's
-- state_owner functions needed the loan at 000029:507). The app pool needs only
-- EXECUTE. STABLE: pure read, no writes and no row locks. Keyset paging is internal:
-- newest-first on the uuid primary key, so the caller passes only (no-cursor flag,
-- after-id, limit) and never sees the raw id except as the opaque cursor text
-- returned alongside each row.
--
-- COVERAGE NOTE (honest). payment_reconciliation_findings is already consumed at
-- DEPLOY TIME by the schema56 admin-plane audit modules (internal/platform/migration
-- package, e.g. schema56_postgres_admin_plane_schema55_m29_manual_review_audit.go),
-- which run under the migration/bootstrap role and emit Merkle-rooted attestation
-- manifests. Those are NOT interactive runtime reads via w2cpay_api / w2cpay_readonly
-- and do not model the 058/060 app-pool-calls-definer paradigm. This reader is
-- therefore ADDITIVE: it gives operators an interactive, curated, paginated runtime
-- read of the same ledger, distinct from the deploy-time attestation pipeline.
--
-- STAGING NOTE. This is migration 000061: it can only apply after the irreversible
-- 000055-000057 cutover AND after ReleaseSchemaMax is raised past 54
-- (internal/platform/migration/migration.go:34). It is therefore INERT in ordinary
-- deployments. The consuming Go endpoint is registered behind a default-OFF flag
-- (W2CPAY_RECONCILIATION_FINDING_READ_ENABLED). Neither this function nor the
-- endpoint has any effect until an owner performs the cutover and flips the flag. The
-- always-run v54-live-catalog-audit gate does not yet cover schema >54 definers, so
-- an owner MUST security-review this function (pinned search_path / role check /
-- REVOKE PUBLIC / STABLE / no dynamic SQL / curated projection excluding evidence and
-- fingerprints) before activation.

BEGIN;

SET ROLE w2cpay_table_owner;

-- Curated, read-only reconciliation-finding reader. Owned by w2cpay_table_owner
-- (which owns payment_reconciliation_findings, payments.invoices and
-- payments.manual_review_cases and therefore holds SELECT on every projected
-- column); the app pool needs only EXECUTE. STABLE: pure read, no writes and no row
-- locks. Keyset paging is internal: newest-first on the uuid primary key, so the
-- caller passes only (no-cursor flag, after-id, limit) and never sees the raw id
-- except as the opaque cursor text returned alongside each row.
CREATE FUNCTION payments.admin_list_payment_reconciliation_findings_v1(
    p_no_cursor boolean,
    p_after_id uuid,
    p_limit integer
)
RETURNS TABLE (
    item jsonb,
    cursor_id text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, payments, pg_temp
SET row_security = on
AS $function$
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    IF p_no_cursor IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'cursor presence flag required';
    END IF;

    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'reconciliation finding page limit must be between 1 and 10000';
    END IF;

    IF NOT p_no_cursor AND p_after_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'cursor position required when not on the first page';
    END IF;

    RETURN QUERY
    SELECT
        jsonb_build_object(
            'finding_no', finding.finding_no,
            'invoice_no', invoice.invoice_no,
            'case_no', review_case.case_no,
            'finding_type', finding.finding_type,
            'reason_code', finding.reason_code,
            'paid_outbox_may_have_escaped', finding.paid_outbox_may_have_escaped,
            'prior_paid_outbox_state', finding.prior_paid_outbox_state,
            'prior_paid_outbox_aggregate_version',
                finding.prior_paid_outbox_aggregate_version,
            'prior_paid_outbox_attempt_count',
                finding.prior_paid_outbox_attempt_count,
            'prior_paid_outbox_available_at',
                finding.prior_paid_outbox_available_at,
            'prior_paid_outbox_last_error_code',
                finding.prior_paid_outbox_last_error_code,
            'prior_paid_outbox_published_at',
                finding.prior_paid_outbox_published_at,
            'paid_outbox_superseded_at', finding.paid_outbox_superseded_at,
            'prior_status', finding.prior_status,
            'prior_invoice_version', finding.prior_invoice_version,
            'review_invoice_version', finding.review_invoice_version,
            'terminal_status_at', finding.terminal_status_at,
            'prior_funding_outcome', finding.prior_funding_outcome,
            'prior_received_payment_amount',
                finding.prior_received_payment_amount::text,
            'prior_confirmed_payment_amount',
                finding.prior_confirmed_payment_amount::text,
            'prior_received_amount_atomic',
                finding.prior_received_amount_atomic::text,
            'prior_confirmed_amount_atomic',
                finding.prior_confirmed_amount_atomic::text,
            'prior_detected_at', finding.prior_detected_at,
            'prior_paid_at', finding.prior_paid_at,
            'found_at', finding.found_at,
            'created_at', finding.created_at
        ) AS item,
        finding.id::text AS cursor_id
    FROM payments.payment_reconciliation_findings AS finding
    JOIN payments.invoices AS invoice
      ON invoice.id = finding.invoice_id
    JOIN payments.manual_review_cases AS review_case
      ON review_case.id = finding.manual_review_case_id
    WHERE (p_no_cursor OR finding.id < p_after_id)
    ORDER BY finding.id DESC
    LIMIT p_limit;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.admin_list_payment_reconciliation_findings_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    payments.admin_list_payment_reconciliation_findings_v1(boolean, uuid, integer)
TO w2cpay_api;

RESET ROLE;

COMMIT;
