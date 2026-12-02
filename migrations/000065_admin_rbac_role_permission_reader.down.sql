-- Remove the staged RBAC role -> permission SECURITY DEFINER reader.
--
-- The function is owned by w2cpay_table_owner (the owner of schema auth and of
-- auth.roles / auth.permissions / auth.role_permissions), so both the REVOKE and the
-- DROP run under that role. Like 000060 / 000061 the up migration added NO new persistent
-- grant (table_owner already held SELECT on every projected relation) and needed NO
-- transient CREATE-on-schema loan (table_owner owns schema auth), so there is nothing
-- else to reverse. No base table, data, RBAC seed row, or grant boundary is touched.
-- Fully reversible: the reader adds no state.

BEGIN;

SET ROLE w2cpay_table_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    auth.admin_list_rbac_role_permissions_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION auth.admin_list_rbac_role_permissions_v1(boolean, uuid, integer);

RESET ROLE;

COMMIT;
