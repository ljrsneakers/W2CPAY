-- Remove the staged admin curated system-settings reader. This only drops the
-- SECURITY DEFINER read function added by the paired up migration; the raw
-- infra.system_settings table, its data, and the 000004 grant boundary are
-- untouched. The reader needed no new persistent grant (its owner
-- w2cpay_table_owner already owns the table) and created no transient object, so
-- there is nothing else to revoke here. Fully reversible: the reader adds no state.

BEGIN;

SET ROLE w2cpay_table_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    infra.admin_list_system_settings_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION infra.admin_list_system_settings_v1(boolean, uuid, integer);

RESET ROLE;

COMMIT;
