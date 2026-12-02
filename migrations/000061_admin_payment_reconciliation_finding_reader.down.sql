-- Remove the staged reconciliation-finding SECURITY DEFINER reader.
--
-- The function is owned by w2cpay_table_owner (the owner of schema payments and of
-- payment_reconciliation_findings / payments.invoices / payments.manual_review_cases),
-- so both the REVOKE and the DROP run under that role. Unlike 000059, the up
-- migration added NO new persistent grant (table_owner already held SELECT on every
-- projected relation) and needed NO transient CREATE-on-schema loan (table_owner
-- owns schema payments), so there is nothing else to reverse. No base table, data,
-- or grant boundary is touched. Fully reversible: the reader adds no state.

BEGIN;

SET ROLE w2cpay_table_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.admin_list_payment_reconciliation_findings_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION payments.admin_list_payment_reconciliation_findings_v1(boolean, uuid, integer);

RESET ROLE;

COMMIT;
