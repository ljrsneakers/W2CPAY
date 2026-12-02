-- Security-sensitive downgrade. Runtime services must be stopped and runtime
-- LOGIN principals deprovisioned before moving below this version.

BEGIN;

SET ROLE w2cpay_state_owner;

REVOKE EXECUTE ON FUNCTION auth.bootstrap_initial_super_admin(
    uuid, text, text, text
) FROM w2cpay_bootstrap;
GRANT EXECUTE ON FUNCTION auth.bootstrap_initial_super_admin(
    uuid, text, text, text
) TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE USAGE ON SCHEMA auth FROM w2cpay_bootstrap;

RESET ROLE;

DROP ROLE IF EXISTS w2cpay_bootstrap;

COMMIT;
