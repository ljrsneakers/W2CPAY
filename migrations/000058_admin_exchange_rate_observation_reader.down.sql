-- Remove the staged admin curated observation reader. This only drops the
-- SECURITY DEFINER read function added by the paired up migration; the raw
-- pricing.exchange_rate_observations table, its data, and the 000024 grant
-- boundary are untouched. Fully reversible: the reader adds no state.

BEGIN;

SET ROLE w2cpay_table_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.admin_list_exchange_rate_observations_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION pricing.admin_list_exchange_rate_observations_v1(boolean, uuid, integer);

RESET ROLE;

COMMIT;
