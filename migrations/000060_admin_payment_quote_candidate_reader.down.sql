-- Remove the staged admin curated quote-candidate reader. This only drops the
-- SECURITY DEFINER read function added by the paired up migration; the raw
-- pricing.payment_intent_quote_candidates table, its data, and the 000023 grant
-- boundary are untouched. The reader needed no new persistent grant (its owner
-- w2cpay_table_owner already owns the table), so there is nothing to revoke here.
-- Fully reversible: the reader adds no state.

BEGIN;

SET ROLE w2cpay_table_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.admin_list_payment_quote_candidates_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION pricing.admin_list_payment_quote_candidates_v1(boolean, uuid, integer);

RESET ROLE;

COMMIT;
