-- Remove the unused v14 bootstrap TOTP boundary.
--
-- A populated permanent marker is proof that enrollment has already been
-- activated or deliberately locked for manual review.  Downgrading such a
-- database would reopen a bootstrap path, so it is refused.

BEGIN;

SET ROLE w2cpay_table_owner;

-- Match activation's singleton lock order before testing the permanent marker.
-- The locks are held through COMMIT, closing the check-then-DROP race.
LOCK TABLE auth.bootstrap_initialization IN ACCESS EXCLUSIVE MODE;
LOCK TABLE auth.initial_admin_mfa_enrollments IN ACCESS EXCLUSIVE MODE;

DO $refuse_used_initial_admin_totp_downgrade$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM auth.initial_admin_mfa_enrollments
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'cannot downgrade: initial administrator MFA enrollment is permanently closed',
            CONSTRAINT = 'ck_initial_admin_mfa_enrollment_down_unused';
    END IF;
END
$refuse_used_initial_admin_totp_downgrade$;

GRANT CREATE ON SCHEMA auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $normalize_initial_admin_totp_acls$
DECLARE
    v_function pg_catalog.regprocedure;
    v_grantee_sql text;
BEGIN
    FOREACH v_function IN ARRAY ARRAY[
        'auth.load_initial_super_admin_totp_enrollment()'::pg_catalog.regprocedure,
        'auth.activate_initial_super_admin_totp(uuid,bigint,bytea,bytea,integer,bigint)'::pg_catalog.regprocedure
    ]
    LOOP
        FOR v_grantee_sql IN
            SELECT DISTINCT
                CASE
                    WHEN privilege.grantee = 0 THEN 'PUBLIC'
                    ELSE pg_catalog.quote_ident(grantee.rolname)
                END
            FROM pg_catalog.pg_proc AS proc
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    proc.proacl,
                    pg_catalog.acldefault('f', proc.proowner)
                )
            ) AS privilege
            LEFT JOIN pg_catalog.pg_roles AS grantee
              ON grantee.oid = privilege.grantee
            WHERE proc.oid = v_function
              AND privilege.grantee <> proc.proowner
        LOOP
            IF v_grantee_sql IS NULL THEN
                RAISE EXCEPTION USING
                    ERRCODE = '42704',
                    MESSAGE =
                        'cannot resolve initial admin TOTP function ACL grantee';
            END IF;

            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON FUNCTION %s FROM %s CASCADE',
                v_function,
                v_grantee_sql
            );
        END LOOP;
    END LOOP;
END
$normalize_initial_admin_totp_acls$;

DROP FUNCTION auth.activate_initial_super_admin_totp(
    uuid, bigint, bytea, bytea, integer, bigint
);
DROP FUNCTION auth.load_initial_super_admin_totp_enrollment();

RESET ROLE;
SET ROLE w2cpay_table_owner;

DROP TRIGGER trg_initial_admin_mfa_enrollment_immutable
    ON auth.initial_admin_mfa_enrollments;
DROP TABLE auth.initial_admin_mfa_enrollments;
DROP FUNCTION auth.guard_initial_admin_mfa_enrollment_immutable();

REVOKE UPDATE (initialized_at)
    ON auth.bootstrap_initialization FROM w2cpay_state_owner;
REVOKE INSERT ON auth.user_mfa_methods FROM w2cpay_state_owner;
REVOKE UPDATE (two_factor_enabled, credential_version)
    ON auth.users FROM w2cpay_state_owner;
REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
