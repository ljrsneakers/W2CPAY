\set ON_ERROR_STOP on

BEGIN;

DO $remove_login_memberships$
DECLARE
    membership record;
BEGIN
    FOR membership IN
        SELECT
            granted.rolname AS granted_role,
            member.rolname AS member_role,
            grantor.rolname AS grantor_role
        FROM pg_catalog.pg_auth_members AS am
        JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
        JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
        JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = am.grantor
        WHERE member.rolname IN (
            'w2cpay_api_login', 'w2cpay_auth_login',
            'w2cpay_bootstrap_login',
            'w2cpay_watcher_login', 'w2cpay_worker_login',
            'w2cpay_rate_ingestor_login', 'w2cpay_matcher_login',
            'w2cpay_reconciler_login',
            'w2cpay_readonly_login', 'w2cpay_backup_login'
        )
           OR granted.rolname IN (
            'w2cpay_api_login', 'w2cpay_auth_login',
            'w2cpay_bootstrap_login',
            'w2cpay_watcher_login', 'w2cpay_worker_login',
            'w2cpay_rate_ingestor_login', 'w2cpay_matcher_login',
            'w2cpay_reconciler_login',
            'w2cpay_readonly_login', 'w2cpay_backup_login'
        )
    LOOP
        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_auth_members AS am
            JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
            JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
            JOIN pg_catalog.pg_roles AS grantor ON grantor.oid = am.grantor
            WHERE granted.rolname = membership.granted_role
              AND member.rolname = membership.member_role
              AND grantor.rolname = membership.grantor_role
        ) THEN
            EXECUTE format(
                'REVOKE %I FROM %I GRANTED BY %I CASCADE',
                membership.granted_role,
                membership.member_role,
                membership.grantor_role
            );
        END IF;
    END LOOP;
END
$remove_login_memberships$;

-- CONNECT is granted to capability roles by the provisioner so LOGINs inherit
-- it without a direct database ACL. Remove only grants whose capability role
-- exists. This keeps deprovision usable on a pre-000011 schema where the
-- dedicated w2cpay_auth capability has not been created yet.
DO $revoke_capability_connect$
DECLARE
    capability_role text;
BEGIN
    FOREACH capability_role IN ARRAY ARRAY[
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_watcher',
        'w2cpay_worker',
        'w2cpay_rate_ingestor',
        'w2cpay_matcher',
        'w2cpay_reconciler',
        'w2cpay_readonly',
        'w2cpay_backup'
    ]
    LOOP
        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_roles
            WHERE rolname = capability_role
        ) THEN
            EXECUTE format(
                'REVOKE CONNECT ON DATABASE %I FROM %I',
                current_database(),
                capability_role
            );
        END IF;
    END LOOP;
END
$revoke_capability_connect$;

DROP ROLE IF EXISTS w2cpay_backup_login;
DROP ROLE IF EXISTS w2cpay_readonly_login;
DROP ROLE IF EXISTS w2cpay_worker_login;
DROP ROLE IF EXISTS w2cpay_rate_ingestor_login;
DROP ROLE IF EXISTS w2cpay_matcher_login;
DROP ROLE IF EXISTS w2cpay_reconciler_login;
DROP ROLE IF EXISTS w2cpay_watcher_login;
DROP ROLE IF EXISTS w2cpay_auth_login;
DROP ROLE IF EXISTS w2cpay_api_login;
DROP ROLE IF EXISTS w2cpay_bootstrap_login;

COMMIT;
