-- STAGED (post-cutover) webhook-delivery-ATTEMPT forensics SECURITY DEFINER reader.
--
-- webhook.delivery_attempts (migrations/000030:187-247) records the per-attempt
-- timeline of the outbound webhook dispatcher: for each delivery, every individual
-- HTTP attempt with its outcome, the resolved / remote IP it actually connected to,
-- the HTTP status, a sha256 digest of the response body, the dispatch error code,
-- the attempt duration, and the started / completed / next-retry timestamps. Where
-- the 000062 reader is the delivery-LEVEL spine (one row per delivery: status,
-- attempt_count, last status/error), THIS reader is the attempt-LEVEL drill-down --
-- the packet-capture-adjacent forensics that answer "attempt #3 connected to which
-- IP, got what status, failed with which error, and when does it retry?".
--
-- Like every webhook table, delivery_attempts is under the whole-schema
-- REVOKE ALL FROM PUBLIC and its SELECT is granted ONLY to w2cpay_backup (000030:728,
-- DR) besides its owner; no admin runtime role (neither w2cpay_api nor w2cpay_readonly)
-- can read it directly, and w2cpay_readonly does not even hold USAGE on schema webhook.
-- So this endpoint does NOT do a direct SELECT: the app pool (w2cpay_api) calls this
-- SECURITY DEFINER reader, exactly the app-pool-calls-definer paradigm of the
-- 000058 / 000060 / 000061 / 000062 readers.
--
-- OWNERSHIP -- ZERO NEW GRANT, ZERO CREATE LOAN (identical to 000062, the cleanest
-- posture). Schema webhook is owned by w2cpay_table_owner (000030:6 CREATE SCHEMA
-- webhook AUTHORIZATION w2cpay_table_owner), which therefore owns
-- webhook.delivery_attempts AND webhook.deliveries and holds implicit SELECT on all
-- their columns. This migration adds NO new persistent grant. And unlike every
-- state_owner function migration, it needs NO transient CREATE-on-schema loan:
-- table_owner owns schema webhook, so it can CREATE the function directly. The app
-- pool already holds USAGE on schema webhook (000031:470), so it can resolve and --
-- once granted EXECUTE below -- call this function; it still cannot read any webhook
-- table. No JOIN to schema payments is needed (the parent whd_ delivery number lives
-- on webhook.deliveries), so the pinned search_path is smaller than 000062's.
--
-- PUBLIC IDENTITY VIA JOIN. delivery_attempts links to its delivery only by the
-- internal uuid delivery_id; the human-addressable delivery number (whd_...) lives on
-- webhook.deliveries.delivery_id (000030:131, varchar(40) UNIQUE, ck ^whd_[0-9a-f]{32}$).
-- The function INNER JOINs webhook.deliveries (delivery_attempts.delivery_id NOT NULL +
-- ON DELETE RESTRICT 000030:189-190) so an attempt is operationally correlatable to its
-- parent delivery (attempt -> delivery_no); an operator can then pivot to the 000062
-- delivery reader for the event / invoice linkage. The link is NOT NULL + RESTRICT, so
-- the inner join never drops rows or duplicates.
--
-- SECRET / INTERNAL BOUNDARY (curated projection, enforced inside the function):
--   - Internal UUIDs excluded: attempt.id (only ::text out for the opaque cursor, never
--     in the response), delivery_id, lease_owner.
--   - Signing / transport secrets excluded: secret_version (rotation state),
--     protocol_signature_version and request_timestamp (signature-envelope construction
--     plumbing, not delivery outcome).
--   - Lease plumbing excluded: lease_owner / lease_generation / lease_expires_at
--     (internal worker-lease mechanics; the LEASE_EXPIRED *outcome* is the forensic
--     fact, the exact lease deadline is plumbing).
--   - response_body_truncated EXCLUDED. It is a captured slice of the merchant
--     endpoint's actual HTTP response body -- arbitrary uncurated remote content that
--     may contain error dumps, echoed tokens or PII. It is deliberately NOT projected.
--     response_body_digest IS projected instead, hex-encoded as response_body_sha256:
--     a one-way sha256 (000030 ck octet_length = 32) that lets an operator tell whether
--     two attempts got identical response bodies WITHOUT exposing any body content.
--   - resolved_ip / remote_ip ARE projected (as text). Unlike the 000062 delivery-level
--     reader (which excludes them as attempt-level noise), they are the whole point of
--     the attempt-level drill-down: which address did this attempt actually reach
--     (SSRF / DNS-rebinding forensics). They are the merchant's own destination
--     infrastructure addresses, not a platform secret.
--
-- STAGING NOTE. Migration 000063 can only apply after the irreversible 000055-057
-- cutover AND after ReleaseSchemaMax is raised past 54
-- (internal/platform/migration/migration.go:34). It is INERT in ordinary deployments;
-- the consuming endpoint stays behind the default-OFF
-- W2CPAY_WEBHOOK_DELIVERY_ATTEMPT_READ_ENABLED flag. The function is a pure STABLE
-- read: no writes, no row locks, no dynamic SQL. An owner MUST security-review it
-- (pinned search_path / role check / limit bound / REVOKE PUBLIC / STABLE / EXECUTE
-- only to w2cpay_api) before activation.

BEGIN;

SET ROLE w2cpay_table_owner;

CREATE FUNCTION webhook.admin_list_webhook_delivery_attempts_v1(
    p_no_cursor boolean,
    p_after_id uuid,
    p_limit integer
)
RETURNS TABLE (item jsonb, cursor_id text)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, webhook, pg_temp
SET row_security = on
AS $function$
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user, 'w2cpay_api', 'MEMBER') THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;
    IF p_no_cursor IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'no-cursor flag must not be null';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'limit must be between 1 and 10000';
    END IF;
    IF NOT p_no_cursor AND p_after_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'cursor id must not be null when a cursor is supplied';
    END IF;

    RETURN QUERY
    SELECT
        jsonb_build_object(
            'delivery_no', delivery.delivery_id,
            'attempt_no', attempt.attempt_no,
            'outcome', attempt.outcome,
            'response_status', attempt.response_status,
            'resolved_ip', attempt.resolved_ip::text,
            'remote_ip', attempt.remote_ip::text,
            'response_body_sha256', encode(attempt.response_body_digest, 'hex'),
            'error_code', attempt.error_code,
            'duration_ms', attempt.duration_ms,
            'started_at', attempt.started_at,
            'completed_at', attempt.completed_at,
            'next_retry_at', attempt.next_retry_at
        ) AS item,
        attempt.id::text AS cursor_id
    FROM webhook.delivery_attempts AS attempt
    JOIN webhook.deliveries AS delivery
      ON delivery.id = attempt.delivery_id
    WHERE (p_no_cursor OR attempt.id < p_after_id)
    ORDER BY attempt.id DESC
    LIMIT p_limit;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    webhook.admin_list_webhook_delivery_attempts_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    webhook.admin_list_webhook_delivery_attempts_v1(boolean, uuid, integer)
TO w2cpay_api;

RESET ROLE;

COMMIT;
