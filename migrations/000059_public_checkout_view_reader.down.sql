-- Remove the staged public-checkout SECURITY DEFINER reader and the single narrow
-- read grant its owner needed. The function is dropped under its owner
-- (w2cpay_state_owner); the chain.blockchain_transactions SELECT grant is revoked
-- under the base-table owner (w2cpay_table_owner). No base table, data, or 000022
-- grant boundary is touched. The transient CREATE-on-schema loan from the up
-- migration was already revoked at the end of up, so it needs no reversal here.
-- Fully reversible: the reader adds no state.

BEGIN;

SET ROLE w2cpay_state_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.checkout_view_by_token_hash_v1(bytea)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION payments.checkout_view_by_token_hash_v1(bytea);

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE SELECT ON chain.blockchain_transactions FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
