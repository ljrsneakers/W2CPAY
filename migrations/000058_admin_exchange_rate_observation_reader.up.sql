-- STAGED (post-cutover) admin curated reader over raw rate observations.
--
-- Rate ingestion is an independent privileged boundary: migration 000024
-- REVOKEd ALL on pricing.exchange_rate_observations from every runtime role and
-- then re-granted w2cpay_readonly only 8 provenance columns (ingestion_origin,
-- provider_id, provider_config_version, provider_endpoint_id,
-- endpoint_config_version, provider_pair_config_id, provider_pair_config_version,
-- received_at). The confidentiality comment at 000024:2183-2184 is explicit:
-- "Read-only operators see configuration and health, but not secret references,
-- fingerprints, raw evidence, or external-id digests." The rate/status/observed_at
-- debug columns are therefore NOT directly readable by any admin runtime role.
--
-- Rather than punch a direct SELECT grant through that deliberate boundary, this
-- migration adds ONE SECURITY DEFINER reader that returns a CURATED projection:
-- the rate-debug columns operators legitimately need for pricing audit, JOINed to
-- public currency/asset identity, and deliberately EXCLUDING every confidential
-- payload the 000024 comment names -- evidence (raw jsonb), evidence_sha256,
-- external_observation_id_sha256, ingestion_fingerprint_sha256 -- and every
-- internal UUID (id except as an opaque cursor, rate_pair_id, provider_id and the
-- other provider/endpoint UUIDs). This mirrors the pricing definer boundary set by
-- pricing.lock_payment_intent_quote_dependencies_v1 (000023): the app pool can only
-- EXECUTE the function; it can never read the raw table.
--
-- STAGING NOTE. This is migration 000058: it can only apply after the irreversible
-- 000055-000057 cutover AND after ReleaseSchemaMax is raised past 54
-- (internal/platform/migration/migration.go:34). It is therefore INERT in ordinary
-- deployments. The consuming Go endpoint is registered behind a default-OFF flag
-- (W2CPAY_RATE_OBSERVATION_READ_ENABLED). Neither this function nor the endpoint
-- has any effect until an owner performs the cutover and flips the flag. The
-- always-run v54-live-catalog-audit gate does not yet cover schema >54 definers, so
-- an owner MUST security-review this function (pinned search_path / role check /
-- REVOKE PUBLIC / STABLE / no dynamic SQL / curated projection) before activation.

BEGIN;

SET ROLE w2cpay_table_owner;

-- Curated, read-only, currency-kind-neutral observation reader. Owned by
-- w2cpay_table_owner (which owns the pricing/chain relations and therefore holds
-- the required SELECTs); the app pool needs only EXECUTE. STABLE: pure read, no
-- writes and no row locks (unlike the VOLATILE lock/purge helpers in 000023).
-- Keyset paging is internal: newest-first on the uuid_v7 primary key, so the
-- caller passes only (no-cursor flag, after-id, limit) and never sees the raw id
-- except as the opaque cursor text returned alongside each row.
CREATE FUNCTION pricing.admin_list_exchange_rate_observations_v1(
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
SET search_path = pg_catalog, pricing, chain, pg_temp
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
            MESSAGE = 'observation page limit must be between 1 and 10000';
    END IF;

    IF NOT p_no_cursor AND p_after_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'cursor position required when not on the first page';
    END IF;

    RETURN QUERY
    SELECT
        jsonb_build_object(
            'pricing_currency_code', currency.code,
            'payment_network', asset.network,
            'payment_chain_id', asset.chain_id,
            'payment_asset_code', asset.asset_code,
            'pair_config_version', observation.pair_config_version,
            'source_name', observation.source_name,
            'trust_domain', observation.trust_domain,
            'source_kind', observation.source_kind,
            'rate', observation.rate::text,
            'status', observation.status,
            'ingestion_origin', observation.ingestion_origin,
            'observed_at', observation.observed_at,
            'valid_until', observation.valid_until,
            'received_at', observation.received_at,
            'created_at', observation.created_at,
            'revoked_at', observation.revoked_at
        ) AS item,
        observation.id::text AS cursor_id
    FROM pricing.exchange_rate_observations AS observation
    JOIN pricing.exchange_rate_pairs AS rate_pair
      ON rate_pair.id = observation.rate_pair_id
    JOIN pricing.currencies AS currency
      ON currency.id = rate_pair.pricing_currency_id
    JOIN chain.chain_assets AS asset
      ON asset.id = rate_pair.payment_chain_asset_id
    WHERE (p_no_cursor OR observation.id < p_after_id)
    ORDER BY observation.id DESC
    LIMIT p_limit;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.admin_list_exchange_rate_observations_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    pricing.admin_list_exchange_rate_observations_v1(boolean, uuid, integer)
TO w2cpay_api;

RESET ROLE;

COMMIT;
