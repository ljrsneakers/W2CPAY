-- STAGED (post-cutover) admin curated reader over payment-intent quote candidates.
--
-- pricing.payment_intent_quote_candidates holds short-lived, one-time,
-- database-authoritative pricing snapshots (000023:78-197): for each priced
-- payment intent it records the chosen rate, the min/max rate band snapshot, the
-- three-tier markup (platform/merchant/store bps), the source, the policy limits,
-- the validity/expiry/consume windows, and the ACTIVE->CONSUMED lifecycle. It is a
-- deliberately privileged relation: migration 000023 REVOKEs ALL on it from every
-- runtime role and then normalizes away w2cpay_api's column ACLs entirely
-- (000023:212-216, 241-262). Only w2cpay_state_owner (SELECT/INSERT/UPDATE, the
-- money-path writer at 000023:289-298) and w2cpay_backup (SELECT, 000023:284-287)
-- retain any privilege. NO admin runtime role -- not w2cpay_api, not
-- w2cpay_readonly -- can read this table directly. The table comment is explicit:
-- "API runtime has no direct relation privileges" (000023:203-204).
--
-- Rather than punch a direct SELECT grant through that deliberate boundary, this
-- migration adds ONE SECURITY DEFINER reader that returns a CURATED projection: the
-- pricing-forensics columns operators legitimately need for pricing-dispute audit,
-- and deliberately EXCLUDING the raw provider evidence (source_rates jsonb) and
-- every internal UUID (id except as an opaque cursor, merchant_id, store_id,
-- pricing_currency_id, payment_chain_asset_id, rate_pair_id, consumed_quote_id).
-- The public payment/pricing identity (pricing_currency_code, network, asset) is
-- already denormalized onto the table, so -- unlike the 000058 observation reader --
-- this function needs no JOIN and reaches only schema pricing. This mirrors the
-- app-pool-calls-definer boundary of the 000058 observation reader and the
-- pricing.lock_payment_intent_quote_dependencies_v1 definer (000023): the app pool
-- can only EXECUTE the function; it can never read the raw table.
--
-- OWNERSHIP. Like 000058 (and unlike the money-path 000059 checkout reader), this
-- is a reference/forensics reader owned by w2cpay_table_owner, which owns
-- pricing.payment_intent_quote_candidates (created under SET ROLE
-- w2cpay_table_owner at 000023:9) and therefore already holds SELECT on every
-- projected column. There is NO secret column here (no checkout_token_hash, no
-- key material, no sha256 digest), so table_owner is the correct minimal owner and
-- no new persistent grant is required: the app pool needs only EXECUTE. STABLE:
-- pure read, no writes and no row locks (unlike the VOLATILE quote helpers in
-- 000023). Keyset paging is internal: newest-first on the uuid primary key, so the
-- caller passes only (no-cursor flag, after-id, limit) and never sees the raw id
-- except as the opaque cursor text returned alongside each row.
--
-- STAGING NOTE. This is migration 000060: it can only apply after the irreversible
-- 000055-000057 cutover AND after ReleaseSchemaMax is raised past 54
-- (internal/platform/migration/migration.go:34). It is therefore INERT in ordinary
-- deployments. The consuming Go endpoint is registered behind a default-OFF flag
-- (W2CPAY_QUOTE_CANDIDATE_READ_ENABLED). Neither this function nor the endpoint has
-- any effect until an owner performs the cutover and flips the flag. The always-run
-- v54-live-catalog-audit gate does not yet cover schema >54 definers, so an owner
-- MUST security-review this function (pinned search_path / role check / REVOKE
-- PUBLIC / STABLE / no dynamic SQL / curated projection) before activation.

BEGIN;

SET ROLE w2cpay_table_owner;

-- Curated, read-only, currency-kind-neutral quote-candidate reader. Owned by
-- w2cpay_table_owner (which owns pricing.payment_intent_quote_candidates and
-- therefore holds SELECT on every projected column); the app pool needs only
-- EXECUTE. STABLE: pure read, no writes and no row locks. Keyset paging is
-- internal: newest-first on the uuid primary key, so the caller passes only
-- (no-cursor flag, after-id, limit) and never sees the raw id except as the opaque
-- cursor text returned alongside each row.
CREATE FUNCTION pricing.admin_list_payment_quote_candidates_v1(
    p_no_cursor boolean,
    p_after_id uuid,
    p_limit integer
)
RETURNS TABLE (
    item jsonb,
    cursor_id text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pricing, pg_temp
SET row_security = on
AS $function$
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    IF p_no_cursor IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'cursor presence flag required';
    END IF;

    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'quote candidate page limit must be between 1 and 10000';
    END IF;

    IF NOT p_no_cursor AND p_after_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'cursor position required when not on the first page';
    END IF;

    RETURN QUERY
    SELECT
        jsonb_build_object(
            'pricing_currency_code', candidate.pricing_currency_code,
            'payment_network', candidate.network,
            'payment_asset_code', candidate.asset,
            'merchant_version', candidate.merchant_version,
            'store_version', candidate.store_version,
            'pair_config_version', candidate.pair_config_version,
            'pricing_amount', candidate.pricing_amount::text,
            'min_rate_snapshot', candidate.min_rate_snapshot::text,
            'max_rate_snapshot', candidate.max_rate_snapshot::text,
            'max_quote_age_seconds', candidate.max_quote_age_seconds,
            'min_source_count', candidate.min_source_count,
            'max_source_deviation_bps', candidate.max_source_deviation_bps,
            'max_total_markup_bps', candidate.max_total_markup_bps,
            'quote_commit_margin_seconds', candidate.quote_commit_margin_seconds,
            'rate', candidate.rate::text,
            'source_name', candidate.source_name,
            'source_observed_at', candidate.source_observed_at,
            'source_valid_until', candidate.source_valid_until,
            'quote_expires_at', candidate.quote_expires_at,
            'platform_markup_bps', candidate.platform_markup_bps,
            'merchant_markup_bps', candidate.merchant_markup_bps,
            'store_markup_bps', candidate.store_markup_bps,
            'rounding_mode', candidate.rounding_mode,
            'calculated_payment_amount', candidate.calculated_payment_amount::text,
            'status', candidate.status,
            'consume_before', candidate.consume_before,
            'consumed_at', candidate.consumed_at,
            'created_at', candidate.created_at
        ) AS item,
        candidate.id::text AS cursor_id
    FROM pricing.payment_intent_quote_candidates AS candidate
    WHERE (p_no_cursor OR candidate.id < p_after_id)
    ORDER BY candidate.id DESC
    LIMIT p_limit;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.admin_list_payment_quote_candidates_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    pricing.admin_list_payment_quote_candidates_v1(boolean, uuid, integer)
TO w2cpay_api;

RESET ROLE;

COMMIT;
