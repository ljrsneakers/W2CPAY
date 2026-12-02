-- STAGED (post-cutover) admin curated reader over ORPHAN / UNMATCHED on-chain
-- transactions.
--
-- chain.blockchain_transactions (000002:854-895) is the ledger of every transfer
-- event the chain watcher observes on a monitored deposit address. Each row records
-- the on-chain identity (network, txid, event_index, block_number/hash,
-- token_contract, from/to address), the observed value (amount / amount_atomic),
-- the observation lifecycle (transaction_status, confirmation_status,
-- finality_status) and, critically, a match_status that tracks whether the observed
-- payment was ever tied to an invoice: match_status IN ('UNMATCHED', 'PROVISIONAL',
-- 'ALLOCATED', 'AMBIGUOUS', 'IGNORED') (ck_blockchain_transactions_status,
-- 000002:887-889). This reader returns ONLY the orphan tail -- rows with
-- match_status = 'UNMATCHED': payments that landed on-chain but were never allocated
-- to any invoice. It is the "money arrived but was not credited" forensic surface.
--
-- GLOBAL SCOPE -- READ THIS. An unmatched transaction has, by definition, no
-- invoice, and therefore no store and no merchant: it CANNOT be merchant-scoped.
-- This reader is a bare, GLOBAL, cross-tenant view of raw on-chain deposits with no
-- tenant predicate possible in SQL. It is a PLATFORM-ADMIN-ONLY forensic surface.
-- The only authorization gate is the service layer's platform-scope assertion
-- (permissionScope(setting.read) + scope.PlatformAllowed): a merchant-scoped grant
-- fails closed. There is no per-tenant narrowing here and there can be none, so the
-- platform-scope gate MUST hold. This is the same global-forensics posture as the
-- 000058 observation, 000060 quote-candidate, 000061 reconciliation-finding and
-- 000062 webhook-delivery readers, but with an even flatter blast radius: it exposes
-- deposit addresses and amounts that belong to no identified tenant.
--
-- CURATION. The function returns a CURATED projection of public on-chain forensic
-- fields and deliberately EXCLUDES: raw_payload (the full node-RPC response blob,
-- CHECK-bounded to <=256KiB and free-form -- it can carry material beyond the
-- curated columns, so it is never projected); the canonicalized address bytea
-- columns (from_address_canonical / to_address_canonical -- internal normalization
-- forms; the human-readable from_address / to_address are projected instead); and
-- every internal UUID (id, except as an opaque keyset cursor, and chain_asset_id).
-- On-chain data (txid, addresses, amount, block coordinates) is inherently public
-- blockchain data; raw_payload is the one field that could carry more than the
-- curated set, hence its exclusion.
--
-- OWNERSHIP -- ZERO NEW GRANT, ZERO CREATE LOAN. Like the 000060 quote-candidate
-- reader (and unlike the money-path 000059 checkout reader), this is a
-- single-table forensics reader owned by w2cpay_table_owner, which OWNS schema
-- chain (000002:13, CREATE SCHEMA chain AUTHORIZATION w2cpay_table_owner) and OWNS
-- chain.blockchain_transactions (created under SET ROLE w2cpay_table_owner,
-- 000002:18/854). As the table owner it already holds implicit SELECT on every
-- projected column, and as the schema owner it can CREATE the function in place. So
-- this migration adds NO new persistent grant and needs NO transient CREATE loan --
-- the cleanest form of the paradigm. The app pool (w2cpay_api) needs only EXECUTE;
-- it already holds USAGE on schema chain (000004:16-17).
--
-- HONEST NUANCE (not a privilege boundary here). Unlike 000059/000060/000062 --
-- where no admin runtime role could read the base table at all, so the definer was
-- a genuine privilege boundary -- w2cpay_api ALREADY holds direct SELECT on
-- chain.blockchain_transactions (000004:48). This definer therefore does not deny
-- the app pool anything it lacks; it is a CURATION and consistency choke point: the
-- read path calls this ONE function, which is the single place that excludes
-- raw_payload / canonical addresses / internal UUIDs, keeping the paradigm and the
-- projection contract identical to the sibling STAGED readers. That the app pool
-- could read the raw table by another code path is an existing grant fact this
-- migration neither creates nor widens.
--
-- STABLE: pure read, no writes and no row locks. Keyset paging is internal:
-- newest-first on the uuid primary key, so the caller passes only (no-cursor flag,
-- after-id, limit) and never sees the raw id except as the opaque cursor text
-- returned alongside each row.
--
-- STAGING NOTE. This is migration 000067: it can only apply after the irreversible
-- 000055-000057 cutover AND after ReleaseSchemaMax is raised past 54
-- (internal/platform/migration/migration.go). It is therefore INERT in ordinary
-- deployments. The consuming Go endpoint is registered behind a default-OFF flag
-- (W2CPAY_ORPHAN_TRANSACTION_READ_ENABLED). Neither this function nor the endpoint
-- has any effect until an owner performs the cutover and flips the flag. The
-- always-run v54-live-catalog-audit gate does not yet cover schema >54 definers, so
-- an owner MUST security-review this function (pinned search_path / role check /
-- REVOKE PUBLIC / STABLE / no dynamic SQL / curated projection / global-scope
-- exposure) before activation.

BEGIN;

SET ROLE w2cpay_table_owner;

-- Curated, read-only, single-table orphan (match_status = 'UNMATCHED') on-chain
-- transaction reader. Owned by w2cpay_table_owner (which owns schema chain and
-- chain.blockchain_transactions and therefore holds SELECT on every projected
-- column); the app pool needs only EXECUTE. STABLE: pure read, no writes and no row
-- locks. Keyset paging is internal: newest-first on the uuid primary key, so the
-- caller passes only (no-cursor flag, after-id, limit) and never sees the raw id
-- except as the opaque cursor text returned alongside each row. GLOBAL scope: no
-- merchant predicate is possible (an unmatched tx has no invoice); the platform
-- scope assertion in the service layer is the only authorization gate.
CREATE FUNCTION chain.admin_list_orphan_transactions_v1(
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
SET search_path = pg_catalog, chain, pg_temp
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
            MESSAGE = 'orphan transaction page limit must be between 1 and 10000';
    END IF;

    IF NOT p_no_cursor AND p_after_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'cursor position required when not on the first page';
    END IF;

    RETURN QUERY
    SELECT
        jsonb_build_object(
            'network', tx.network,
            'txid', tx.txid::text,
            'event_index', tx.event_index,
            'block_number', tx.block_number,
            'block_hash', tx.block_hash,
            'token_contract', tx.token_contract,
            'from_address', tx.from_address::text,
            'to_address', tx.to_address::text,
            'amount', tx.amount::text,
            'amount_atomic', tx.amount_atomic::text,
            'transaction_status', tx.transaction_status,
            'confirmation_status', tx.confirmation_status,
            'finality_status', tx.finality_status,
            'match_status', tx.match_status,
            'block_timestamp', tx.block_timestamp,
            'first_seen_at', tx.first_seen_at,
            'confirmed_at', tx.confirmed_at,
            'created_at', tx.created_at
        ) AS item,
        tx.id::text AS cursor_id
    FROM chain.blockchain_transactions AS tx
    WHERE tx.match_status = 'UNMATCHED'
      AND (p_no_cursor OR tx.id < p_after_id)
    ORDER BY tx.id DESC
    LIMIT p_limit;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    chain.admin_list_orphan_transactions_v1(boolean, uuid, integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    chain.admin_list_orphan_transactions_v1(boolean, uuid, integer)
TO w2cpay_api;

RESET ROLE;

COMMIT;
