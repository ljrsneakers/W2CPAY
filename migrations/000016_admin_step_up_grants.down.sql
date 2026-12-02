-- Security-sensitive STEP_UP downgrade.
--
-- Stop API/Auth traffic and run quiesce-admin-auth before this migration.
-- Every unconsumed grant and pending STEP_UP challenge is invalidated before
-- the v16 functions and table disappear. The legacy manual-review resolver
-- intentionally remains disabled after downgrade.

BEGIN;

SET ROLE w2cpay_state_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.resolve_manual_review_no_valid_payment(
        uuid, bigint, uuid, uuid, varchar, text
    )
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;

WITH revoked_grants AS (
    UPDATE auth.admin_step_up_grants AS grant_row
    SET status = CASE
        WHEN grant_row.expires_at <= statement_timestamp() THEN 'EXPIRED'
        ELSE 'REVOKED'
    END
    WHERE grant_row.status = 'ACTIVE'
    RETURNING
        grant_row.id,
        grant_row.challenge_id,
        grant_row.user_id,
        grant_row.session_id,
        grant_row.action_code,
        grant_row.resource_type,
        grant_row.resource_id,
        grant_row.created_ip,
        grant_row.status
)
INSERT INTO auth.auth_security_events (
    user_id,
    session_id,
    event_type,
    ip_address,
    details,
    created_at
)
SELECT
    revoked.user_id,
    revoked.session_id,
    'auth.mfa.step_up.grant_downgrade_invalidated',
    revoked.created_ip,
    jsonb_build_object(
        'challenge_id', revoked.challenge_id,
        'grant_id', revoked.id,
        'action_code', revoked.action_code,
        'resource_type', revoked.resource_type,
        'resource_id', revoked.resource_id,
        'terminal_status', revoked.status,
        'migration', '000016',
        'direction', 'down'
    ),
    statement_timestamp()
FROM revoked_grants AS revoked;

WITH invalidated_challenges AS (
    UPDATE auth.mfa_challenges AS challenge
    SET status = CASE
        WHEN challenge.expires_at <= statement_timestamp() THEN 'EXPIRED'
        ELSE 'FAILED'
    END
    WHERE challenge.purpose = 'STEP_UP'
      AND challenge.status = 'PENDING'
    RETURNING
        challenge.id,
        challenge.user_id,
        challenge.session_id,
        challenge.action_code,
        challenge.resource_type,
        challenge.resource_id,
        challenge.created_ip,
        challenge.status
)
INSERT INTO auth.auth_security_events (
    user_id,
    session_id,
    event_type,
    ip_address,
    details,
    created_at
)
SELECT
    invalidated.user_id,
    invalidated.session_id,
    'auth.mfa.step_up.challenge_downgrade_invalidated',
    invalidated.created_ip,
    jsonb_build_object(
        'challenge_id', invalidated.id,
        'action_code', invalidated.action_code,
        'resource_type', invalidated.resource_type,
        'resource_id', invalidated.resource_id,
        'terminal_status', invalidated.status,
        'migration', '000016',
        'direction', 'down'
    ),
    statement_timestamp()
FROM invalidated_challenges AS invalidated;

REVOKE ALL PRIVILEGES ON FUNCTION auth.create_admin_step_up_challenge(
    uuid, uuid, varchar, varchar, uuid, bytea, bytea, bytea,
    inet, integer, integer
) FROM PUBLIC, w2cpay_auth, w2cpay_api, w2cpay_bootstrap,
       w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;
REVOKE ALL PRIVILEGES ON FUNCTION auth.load_admin_step_up_challenge(
    bytea, bytea, uuid, uuid, inet
) FROM PUBLIC, w2cpay_auth, w2cpay_api, w2cpay_bootstrap,
       w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;
REVOKE ALL PRIVILEGES ON FUNCTION auth.record_admin_step_up_failure(
    bytea, bytea, uuid, uuid, inet
) FROM PUBLIC, w2cpay_auth, w2cpay_api, w2cpay_bootstrap,
       w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;
REVOKE ALL PRIVILEGES ON FUNCTION auth.complete_admin_step_up_challenge(
    bytea, bytea, uuid, uuid, inet, bigint, bytea, integer
) FROM PUBLIC, w2cpay_auth, w2cpay_api, w2cpay_bootstrap,
       w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;
REVOKE ALL PRIVILEGES ON FUNCTION auth.consume_admin_step_up_grant(
    bytea, bytea, uuid, uuid, varchar, varchar, uuid, bytea, inet
) FROM PUBLIC, w2cpay_auth, w2cpay_api, w2cpay_bootstrap,
       w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION auth.consume_admin_step_up_grant(
    bytea, bytea, uuid, uuid, varchar, varchar, uuid, bytea, inet
);
DROP FUNCTION auth.complete_admin_step_up_challenge(
    bytea, bytea, uuid, uuid, inet, bigint, bytea, integer
);
DROP FUNCTION auth.record_admin_step_up_failure(
    bytea, bytea, uuid, uuid, inet
);
DROP FUNCTION auth.load_admin_step_up_challenge(
    bytea, bytea, uuid, uuid, inet
);
DROP FUNCTION auth.create_admin_step_up_challenge(
    uuid, uuid, varchar, varchar, uuid, bytea, bytea, bytea,
    inet, integer, integer
);

RESET ROLE;
SET ROLE w2cpay_table_owner;

DROP TABLE auth.admin_step_up_grants;

REVOKE CREATE ON SCHEMA auth FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
