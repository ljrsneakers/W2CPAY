-- Remove the staged webhook-endpoint-verification-attempt forensics SECURITY DEFINER
-- reader. The function is dropped under its owner (w2cpay_table_owner, which owns schema
-- webhook and created the function). This migration granted NO new persistent privilege
-- and took out NO transient CREATE loan (table_owner already owns schema webhook + all
-- webhook tables), so there is nothing to revoke here beyond the function's own ACL.
-- No base table, data, or 000030/000031/000032 grant boundary is touched. Fully
-- reversible: the reader adds no state.

BEGIN;

SET ROLE w2cpay_table_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    webhook.admin_list_webhook_verification_attempts_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION webhook.admin_list_webhook_verification_attempts_v1(boolean, uuid, integer);

RESET ROLE;

COMMIT;
