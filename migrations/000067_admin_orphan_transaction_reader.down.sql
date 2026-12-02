-- Remove the staged admin curated orphan (UNMATCHED) on-chain transaction reader.
-- This only drops the SECURITY DEFINER read function added by the paired up
-- migration; the raw chain.blockchain_transactions table, its data, and every
-- 000002/000004 grant boundary are untouched. The reader needed no new persistent
-- grant (its owner w2cpay_table_owner already owns schema chain and the table) and
-- no transient CREATE loan, so there is nothing to revoke here. Fully reversible:
-- the reader adds no state.

BEGIN;

SET ROLE w2cpay_table_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    chain.admin_list_orphan_transactions_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION chain.admin_list_orphan_transactions_v1(boolean, uuid, integer);

RESET ROLE;

COMMIT;
