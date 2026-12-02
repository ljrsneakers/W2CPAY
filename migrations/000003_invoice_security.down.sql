SET ROLE w2cpay_table_owner;

DROP TRIGGER IF EXISTS trg_invoices_initialize_aggregate ON payments.invoices;
DROP TRIGGER IF EXISTS ct_invoices_transition_complete ON payments.invoices;
DROP TRIGGER IF EXISTS trg_invoices_guard_protected_update ON payments.invoices;
DROP TRIGGER IF EXISTS trg_invoices_guard_insert ON payments.invoices;

DROP FUNCTION IF EXISTS payments.initialize_invoice_aggregate();
DROP FUNCTION IF EXISTS payments.cancel_unfunded_invoice(uuid, bigint, uuid, text);
DROP FUNCTION IF EXISTS payments.expire_unfunded_invoice(uuid, bigint, text);
DROP FUNCTION IF EXISTS payments.resolve_manual_review_no_valid_payment(
    uuid, bigint, uuid, uuid, varchar, text
);
DROP FUNCTION IF EXISTS payments.assert_invoice_transition_complete();
DROP FUNCTION IF EXISTS payments.guard_invoice_protected_update();
DROP FUNCTION IF EXISTS payments.guard_invoice_insert();

REVOKE ALL PRIVILEGES ON payments.invoices,
    payments.payment_allocations,
    payments.manual_review_cases,
    payments.invoice_status_history
    FROM w2cpay_state_owner;
REVOKE ALL PRIVILEGES ON auth.users, auth.mfa_challenges
    FROM w2cpay_state_owner;
REVOKE ALL PRIVILEGES ON infra.outbox_events FROM w2cpay_state_owner;
REVOKE ALL PRIVILEGES ON audit.audit_logs FROM w2cpay_state_owner;
REVOKE USAGE ON SCHEMA auth, payments, infra, audit FROM w2cpay_state_owner;

RESET ROLE;
