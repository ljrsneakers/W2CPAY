-- STAGED (post-cutover) webhook-delivery forensics SECURITY DEFINER reader.
--
-- webhook.deliveries / webhook.events / webhook.delivery_attempts (migrations/000030)
-- record the outbound webhook delivery ledger: for each materialized invoice event,
-- which endpoint it was dispatched to, the delivery status / attempt count / last HTTP
-- status / last error code, and (in delivery_attempts) the per-attempt timeline. The
-- whole webhook schema is REVOKE ALL FROM PUBLIC and every table's SELECT is granted
-- ONLY to w2cpay_backup (000030:728, DR) besides its owner; no admin runtime role
-- (neither w2cpay_api nor w2cpay_readonly) can read any webhook table directly, and
-- w2cpay_readonly does not even hold USAGE on schema webhook. So this endpoint does NOT
-- do a direct SELECT: the app pool (w2cpay_api) calls this SECURITY DEFINER reader,
-- exactly the app-pool-calls-definer paradigm of the 000058 / 000060 / 000061 readers.
--
-- OWNERSHIP -- ZERO NEW GRANT, ZERO CREATE LOAN. Schema webhook is owned by
-- w2cpay_table_owner (000030:6 CREATE SCHEMA webhook AUTHORIZATION w2cpay_table_owner),
-- which therefore owns webhook.deliveries / webhook.events / webhook.delivery_attempts
-- and holds implicit SELECT on all their columns; it also owns schema payments and
-- payments.invoices (000002:15), so the invoice_no JOIN needs no grant either. Unlike
-- 000059, this migration adds NO new persistent grant. And unlike every state_owner
-- function migration, it needs NO transient CREATE-on-schema loan: table_owner owns
-- schema webhook, so it can CREATE the function directly. The app pool already holds
-- USAGE on schema webhook (000031:470, granted for the endpoint-lifecycle definers),
-- so it can resolve and -- once granted EXECUTE below -- call this function; it still
-- cannot read any webhook table.
--
-- PUBLIC IDENTITY VIA JOIN. deliveries.delivery_id (whd_...) and events.event_id
-- (evt_...) are public business identifiers, but the human-addressable invoice number
-- lives on payments.invoices. The function INNER JOINs webhook.events (delivery ->
-- event, deliveries.webhook_event_id NOT NULL + ON DELETE RESTRICT 000030:132-133) and
-- payments.invoices (event -> invoice, events.invoice_id NOT NULL + ON DELETE RESTRICT
-- 000030:105) so a delivery is operationally locatable (delivery -> event -> invoice).
-- Both links are NOT NULL + RESTRICT, so the inner joins never drop rows or duplicate.
--
-- SECRET / INTERNAL BOUNDARY (curated projection, enforced inside the function):
--   - Internal UUIDs excluded: deliveries.id (only ::text out for the opaque cursor,
--     never in the response), webhook_event_id, endpoint_id, lease_owner; events.id /
--     merchant_id / store_id / invoice_id / source_outbox_event_id.
--   - Signing / transport secrets excluded: secret_version (rotation state),
--     events.payload_json / payload_bytes (raw signed payload); and the per-attempt
--     network / body columns (resolved_ip / remote_ip / response_body_digest /
--     response_body_truncated) are not projected at all -- this reader is the
--     delivery-level spine, not the attempt-level packet capture.
--   - Lease / lock plumbing excluded: lease_owner / lease_generation / locked_until
--     (internal worker-lease mechanics; their CHECK ties them to non-projected
--     columns, so projecting a subset would only invite false-positive validation).
--   - callback_url_snapshot IS projected as callback_url: it is the merchant's own
--     configured (SSRF-validated, 000030 ck_webhook_endpoint_host) destination URL,
--     legitimate and necessary forensics for a platform-scoped operator debugging
--     "was the webhook sent to the right place?"; it carries no secret.
--
-- COVERAGE NOTE (honest). The webhook delivery ledger is also consumed at schema56
-- deploy time by the admin-plane delivery-irreversibility audit. This runtime reader is
-- therefore ADDITIVE -- an interactive operator forensics view (delivery -> event ->
-- invoice correlation, live status / attempt / error drill-down), not a pure
-- blind-spot closure. It adds genuine interactive value over the one-shot deploy audit.
--
-- STAGING NOTE. Migration 000062 can only apply after the irreversible 000055-057
-- cutover AND after ReleaseSchemaMax is raised past 54
-- (internal/platform/migration/migration.go:34). It is INERT in ordinary deployments;
-- the consuming endpoint stays behind the default-OFF W2CPAY_WEBHOOK_DELIVERY_READ_ENABLED
-- flag. The function is a pure STABLE read: no writes, no row locks, no dynamic SQL. An
-- owner MUST security-review it (pinned search_path / role check / limit bound / REVOKE
-- PUBLIC / STABLE / EXECUTE only to w2cpay_api) before activation.

BEGIN;

SET ROLE w2cpay_table_owner;

CREATE FUNCTION webhook.admin_list_webhook_deliveries_v1(
    p_no_cursor boolean,
    p_after_id uuid,
    p_limit integer
)
RETURNS TABLE (item jsonb, cursor_id text)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, webhook, payments, pg_temp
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
            'event_no', event.event_id,
            'invoice_no', invoice.invoice_no,
            'event_type', event.event_type,
            'invoice_version', event.invoice_version,
            'endpoint_config_version', delivery.endpoint_config_version,
            'callback_url', delivery.callback_url_snapshot,
            'status', delivery.status,
            'attempt_count', delivery.attempt_count,
            'last_http_status', delivery.last_http_status,
            'last_error_code', delivery.last_error_code,
            'next_attempt_at', delivery.next_attempt_at,
            'delivered_at', delivery.delivered_at,
            'created_at', delivery.created_at,
            'updated_at', delivery.updated_at
        ) AS item,
        delivery.id::text AS cursor_id
    FROM webhook.deliveries AS delivery
    JOIN webhook.events AS event
      ON event.id = delivery.webhook_event_id
    JOIN payments.invoices AS invoice
      ON invoice.id = event.invoice_id
    WHERE (p_no_cursor OR delivery.id < p_after_id)
    ORDER BY delivery.id DESC
    LIMIT p_limit;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    webhook.admin_list_webhook_deliveries_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    webhook.admin_list_webhook_deliveries_v1(boolean, uuid, integer)
TO w2cpay_api;

RESET ROLE;

COMMIT;
