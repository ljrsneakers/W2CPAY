-- STAGED (post-cutover) webhook-endpoint-VERIFICATION-ATTEMPT forensics SECURITY
-- DEFINER reader.
--
-- webhook.verification_attempts (migrations/000031:45-79, extended by
-- 000032:5-39) records the endpoint ownership / challenge verification job timeline:
-- for each webhook endpoint, the platform issues an encrypted challenge, a worker
-- resolves the endpoint URL, connects to prove control, and the attempt lands in one
-- of PENDING / VERIFIED / FAILED / CONSUMED. This is the SSRF & endpoint-verification
-- forensic trail: which address a verification attempt actually resolved to and
-- connected from (resolved_ip / remote_ip), the sha256 of the proof-of-receipt
-- evidence, the failure code when a challenge could not be proven, and the
-- issued / verified / consumed / failed timestamps. It answers "did endpoint X ever
-- verify, from which IP, and if it failed, why?".
--
-- Like every webhook table, verification_attempts is under the whole-schema
-- REVOKE ALL FROM PUBLIC (000030:9) and its SELECT is granted ONLY to w2cpay_backup
-- (000030:728, DR) besides its owner; no admin runtime role (neither w2cpay_api nor
-- w2cpay_readonly) can read it directly, and w2cpay_readonly does not even hold USAGE
-- on schema webhook. So this endpoint does NOT do a direct SELECT: the app pool
-- (w2cpay_api) calls this SECURITY DEFINER reader, exactly the app-pool-calls-definer
-- paradigm of the 000058 / 000060 / 000061 / 000062 / 000063 readers.
--
-- OWNERSHIP -- ZERO NEW GRANT, ZERO CREATE LOAN (identical to 000062 / 000063, the
-- cleanest posture). Schema webhook is owned by w2cpay_table_owner (000030:6 CREATE
-- SCHEMA webhook AUTHORIZATION w2cpay_table_owner), which therefore owns
-- webhook.verification_attempts AND webhook.endpoints and holds implicit SELECT on all
-- their columns. This migration adds NO new persistent grant. And unlike every
-- state_owner function migration, it needs NO transient CREATE-on-schema loan:
-- table_owner owns schema webhook, so it can CREATE the function directly. The app
-- pool already holds USAGE on schema webhook (000031:470), so it can resolve and --
-- once granted EXECUTE below -- call this function; it still cannot read any webhook
-- table. No JOIN to schema payments is needed (the endpoint identity lives on
-- webhook.endpoints), so the pinned search_path is the smaller
-- pg_catalog, webhook, pg_temp (same as 000063).
--
-- PUBLIC IDENTITY VIA JOIN. verification_attempts links to its endpoint only by the
-- internal uuid endpoint_id; the human-addressable endpoint number (whep_...), the
-- SSRF-validated host, and the normalized callback URL all live on webhook.endpoints
-- (000030:11-45). The function INNER JOINs webhook.endpoints (verification_attempts.
-- endpoint_id NOT NULL + ON DELETE RESTRICT, 000031:47) so an attempt is operationally
-- correlatable to its endpoint and, crucially, the resolved_ip / remote_ip it reached
-- can be compared against the endpoint's declared host (DNS-rebinding detection). The
-- link is NOT NULL + RESTRICT, so the inner join never drops rows or duplicates.
-- endpoint_no / host / url_normalized are the merchant's own declared destination
-- identity (000062 already treats the callback URL as a legitimate forensic target,
-- NOT a secret), not a platform secret.
--
-- SECRET / INTERNAL BOUNDARY (curated projection, enforced inside the function):
--   - Internal UUIDs excluded: attempt.id (only ::text out for the opaque cursor, never
--     in the response), endpoint_id, lease_owner.
--   - Challenge / secret family excluded: challenge_ciphertext (the encrypted challenge
--     token), challenge_nonce (its AES-GCM nonce), challenge_key_version (KEK rotation
--     state), challenge_digest (the sha256 of the secret challenge itself), url_digest
--     (verification-input plumbing: sha256 of the URL at attempt time -- ambiguous
--     forensic value, excluded per the "if in doubt, exclude" rule; the live endpoint
--     URL is projected instead).
--   - Lease plumbing excluded: lease_owner / lease_generation / locked_until (internal
--     worker-lease fencing mechanics).
--   - evidence_digest IS projected, hex-encoded as evidence_sha256: a one-way sha256
--     (000031 ck octet_length = 32) of the proof-of-receipt evidence -- exactly mirrors
--     000063's response_body_sha256. It lets an operator tell whether two attempts
--     produced identical evidence WITHOUT exposing the evidence content. The raw
--     evidence is never stored, only its digest.
--   - resolved_ip / remote_ip ARE projected (as text) -- the whole point of the
--     verification forensic trail: which address did this attempt actually resolve to
--     and connect from (SSRF / DNS-rebinding). They are the merchant's own destination
--     infrastructure addresses, not a platform secret.
--   - failure_code IS projected (the FAILED reason, ^[A-Z0-9_]{3,64}$ per the failing
--     function; an operator-facing error code, not a secret).
--
-- STAGING NOTE. Migration 000064 can only apply after the irreversible 000055-057
-- cutover AND after ReleaseSchemaMax is raised past 54
-- (internal/platform/migration/migration.go). It is INERT in ordinary deployments;
-- the consuming endpoint stays behind the default-OFF
-- W2CPAY_WEBHOOK_VERIFICATION_ATTEMPT_READ_ENABLED flag. The function is a pure STABLE
-- read: no writes, no row locks, no dynamic SQL. An owner MUST security-review it
-- (pinned search_path / role check / limit bound / REVOKE PUBLIC / STABLE / EXECUTE
-- only to w2cpay_api) before activation.

BEGIN;

SET ROLE w2cpay_table_owner;

CREATE FUNCTION webhook.admin_list_webhook_verification_attempts_v1(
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
            'endpoint_no', endpoint.endpoint_no,
            'endpoint_host', endpoint.host,
            'endpoint_url', endpoint.url_normalized,
            'endpoint_config_version', attempt.endpoint_config_version,
            'status', attempt.status,
            'evidence_sha256', encode(attempt.evidence_digest, 'hex'),
            'resolved_ip', attempt.resolved_ip::text,
            'remote_ip', attempt.remote_ip::text,
            'failure_code', attempt.failure_code,
            'expires_at', attempt.expires_at,
            'verified_at', attempt.verified_at,
            'consumed_at', attempt.consumed_at,
            'failed_at', attempt.failed_at,
            'created_at', attempt.created_at
        ) AS item,
        attempt.id::text AS cursor_id
    FROM webhook.verification_attempts AS attempt
    JOIN webhook.endpoints AS endpoint
      ON endpoint.id = attempt.endpoint_id
    WHERE (p_no_cursor OR attempt.id < p_after_id)
    ORDER BY attempt.id DESC
    LIMIT p_limit;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    webhook.admin_list_webhook_verification_attempts_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    webhook.admin_list_webhook_verification_attempts_v1(boolean, uuid, integer)
TO w2cpay_api;

RESET ROLE;

COMMIT;
