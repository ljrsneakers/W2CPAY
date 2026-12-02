-- Merchant HMAC credential lookup and PostgreSQL-authoritative replay floor.
--
-- Plaintext API Secrets never cross this database boundary. The API runtime
-- receives one opaque envelope only when the supplied request context is
-- currently eligible. A successfully verified HMAC must then consume its
-- Nonce through the narrow function below before authorization or business
-- admission. Redis may mirror a committed PostgreSQL result, never replace it.

BEGIN;

SET ROLE w2cpay_table_owner;

-- Refuse to normalize pre-existing replay evidence. A non-empty installation
-- must explicitly resolve legacy rows before this boundary can be enabled.
DO $preflight_api_nonces$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM auth.api_nonces AS nonce
        WHERE octet_length(nonce.nonce_hash) <> 32
           OR nonce.nonce_hash = decode(repeat('00', 32), 'hex')
           OR nonce.created_at IS DISTINCT FROM
              date_trunc('second', nonce.created_at)
           OR nonce.request_timestamp IS DISTINCT FROM
              date_trunc('second', nonce.request_timestamp)
           OR nonce.request_timestamp <
              nonce.created_at - interval '5 minutes'
           OR nonce.request_timestamp >
              nonce.created_at + interval '5 minutes'
           OR nonce.expires_at IS DISTINCT FROM
              nonce.created_at + interval '660 seconds'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'pre-v21 API Nonce evidence is not canonical';
    END IF;
END
$preflight_api_nonces$;

-- PostgreSQL inet accepts IPv4-compatible and IPv4-mapped IPv6 carriers.
-- Reject those rule shapes so Go and PostgreSQL cannot classify one source IP
-- differently.
DO $preflight_store_ip_rules$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM merchant.store_ip_rules AS rule
        WHERE family(rule.cidr) = 6
          AND (
              rule.cidr <<= '::/96'::cidr
              OR rule.cidr <<= '::ffff:0:0/96'::cidr
          )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'pre-v21 Store IP rule contains an IPv4 carrier';
    END IF;
END
$preflight_store_ip_rules$;

ALTER TABLE auth.api_nonces
    DROP CONSTRAINT IF EXISTS ck_api_nonces_hash,
    DROP CONSTRAINT IF EXISTS ck_api_nonces_timestamp_window,
    DROP CONSTRAINT IF EXISTS ck_api_nonces_retention,
    ADD CONSTRAINT ck_api_nonces_hash CHECK (
        octet_length(nonce_hash) = 32
        AND nonce_hash <> decode(repeat('00', 32), 'hex')
    ),
    ADD CONSTRAINT ck_api_nonces_timestamp_window CHECK (
        created_at = date_trunc('second', created_at)
        AND request_timestamp = date_trunc('second', request_timestamp)
        AND request_timestamp >= created_at - interval '5 minutes'
        AND request_timestamp <= created_at + interval '5 minutes'
    ),
    ADD CONSTRAINT ck_api_nonces_retention CHECK (
        expires_at = created_at + interval '660 seconds'
    );

ALTER TABLE merchant.store_ip_rules
    DROP CONSTRAINT IF EXISTS ck_store_ip_rules_safe_cidr,
    ADD CONSTRAINT ck_store_ip_rules_safe_cidr CHECK (
        family(cidr) = 4
        OR (
            family(cidr) = 6
            AND NOT (
                cidr <<= '::/96'::cidr
                OR cidr <<= '::ffff:0:0/96'::cidr
            )
        )
    );

-- Normalize the legacy v4 API Nonce ACL. Relation revokes do not remove
-- historical column grants, so both forms are cleared before exposing the
-- narrow consume function.
REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE auth.api_nonces
FROM w2cpay_api;

DO $normalize_api_nonce_column_acls$
DECLARE
    v_columns text;
BEGIN
    SELECT string_agg(
        pg_catalog.quote_ident(attribute.attname),
        ', ' ORDER BY attribute.attnum
    )
    INTO v_columns
    FROM pg_catalog.pg_attribute AS attribute
    WHERE attribute.attrelid = 'auth.api_nonces'::regclass
      AND attribute.attnum > 0
      AND NOT attribute.attisdropped;

    IF v_columns IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42704',
            MESSAGE = 'API Nonce relation has no columns';
    END IF;

    EXECUTE pg_catalog.format(
        'REVOKE SELECT (%1$s), INSERT (%1$s), UPDATE (%1$s) ' ||
        'ON TABLE auth.api_nonces FROM w2cpay_api',
        v_columns
    );
END
$normalize_api_nonce_column_acls$;

-- The NOLOGIN state owner receives only the columns needed by the two
-- SECURITY DEFINER boundaries. The API role itself never receives an envelope
-- projection or direct replay-evidence mutation.
GRANT SELECT (
    secret_envelope_version,
    secret_ciphertext,
    secret_nonce
) ON TABLE merchant.api_keys TO w2cpay_state_owner;

GRANT SELECT (
    store_id,
    cidr,
    action
) ON TABLE merchant.store_ip_rules TO w2cpay_state_owner;

GRANT SELECT (
    id,
    api_key_id,
    nonce_hash,
    created_at,
    expires_at
) ON TABLE auth.api_nonces TO w2cpay_state_owner;

GRANT INSERT (
    id,
    api_key_id,
    nonce_hash,
    request_timestamp,
    expires_at,
    created_at
) ON TABLE auth.api_nonces TO w2cpay_state_owner;

GRANT DELETE ON TABLE auth.api_nonces TO w2cpay_state_owner;

-- PostgreSQL requires an UPDATE-capable column privilege for SELECT ... FOR
-- UPDATE. The purge function never changes this immutable evidence column; the
-- grant exists only so its bounded SKIP LOCKED claim can take row locks.
GRANT UPDATE (created_at)
ON TABLE auth.api_nonces TO w2cpay_state_owner;

-- Worker previously had no auth schema capability. USAGE exposes no table;
-- it is required only to resolve the bounded purge function granted below.
GRANT USAGE ON SCHEMA auth TO w2cpay_worker;

GRANT CREATE ON SCHEMA merchant, auth TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

-- Exactly one row is returned for every call. Known-but-ineligible credentials
-- expose only found=true; every other output is NULL. Permission is metadata at
-- lookup time because a valid HMAC with insufficient permission must still
-- consume its Nonce before returning FORBIDDEN.
CREATE OR REPLACE FUNCTION merchant.load_api_hmac_credential(
    p_key_id varchar,
    p_source_ip inet,
    p_request_timestamp_epoch bigint
)
RETURNS TABLE (
    result_found boolean,
    result_eligible boolean,
    result_api_key_id uuid,
    result_merchant_id uuid,
    result_store_id uuid,
    result_api_key_version bigint,
    result_merchant_version bigint,
    result_store_version bigint,
    result_key_id varchar,
    result_permissions text[],
    result_secret_envelope_version smallint,
    result_secret_key_version integer,
    result_secret_ciphertext bytea,
    result_secret_nonce bytea
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, merchant, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_now_epoch bigint :=
        floor(extract(epoch FROM statement_timestamp()))::bigint;
    v_key record;
    v_store_rule_count bigint;
    v_store_ip_matches boolean;
    v_key_ip_matches boolean;
    v_context_valid boolean;
    v_envelope record;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    -- Malformed public identifiers are handled like an unknown credential.
    IF p_key_id IS NULL
       OR p_key_id !~ '^w2c_pk_live_[a-z2-7]{32}$'
    THEN
        RETURN QUERY SELECT
            false, false,
            NULL::uuid, NULL::uuid, NULL::uuid,
            NULL::bigint, NULL::bigint, NULL::bigint,
            NULL::varchar, NULL::text[],
            NULL::smallint, NULL::integer, NULL::bytea, NULL::bytea;
        RETURN;
    END IF;

    -- Deliberately exclude every recoverable Secret column from the first
    -- lookup. Ineligible requests never read an envelope at all.
    SELECT
        api_key.id AS api_key_id,
        api_key.merchant_id,
        api_key.store_id,
        api_key.version AS api_key_version,
        merchant_row.version AS merchant_version,
        store_row.version AS store_version,
        api_key.key_id,
        api_key.permissions,
        api_key.allowed_ips,
        api_key.status AS api_key_status,
        api_key.expires_at,
        merchant_row.status AS merchant_status,
        store_row.status AS store_status
    INTO v_key
    FROM merchant.api_keys AS api_key
    JOIN merchant.merchants AS merchant_row
      ON merchant_row.id = api_key.merchant_id
    JOIN merchant.stores AS store_row
      ON store_row.id = api_key.store_id
     AND store_row.merchant_id = api_key.merchant_id
    WHERE api_key.key_id = p_key_id;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            false, false,
            NULL::uuid, NULL::uuid, NULL::uuid,
            NULL::bigint, NULL::bigint, NULL::bigint,
            NULL::varchar, NULL::text[],
            NULL::smallint, NULL::integer, NULL::bytea, NULL::bytea;
        RETURN;
    END IF;

    v_context_valid :=
        p_source_ip IS NOT NULL
        AND family(p_source_ip) IN (4, 6)
        AND (
            (family(p_source_ip) = 4 AND masklen(p_source_ip) = 32)
            OR (family(p_source_ip) = 6 AND masklen(p_source_ip) = 128)
        )
        AND NOT (
            family(p_source_ip) = 6
            AND (
                p_source_ip <<= '::/96'::cidr
                OR p_source_ip <<= '::ffff:0:0/96'::cidr
            )
        )
        AND p_request_timestamp_epoch IS NOT NULL
        AND p_request_timestamp_epoch BETWEEN
            v_now_epoch - 300 AND v_now_epoch + 300;

    SELECT
        count(*),
        COALESCE(bool_or(p_source_ip <<= rule.cidr), false)
    INTO v_store_rule_count, v_store_ip_matches
    FROM (
        SELECT candidate.cidr
        FROM merchant.store_ip_rules AS candidate
        WHERE candidate.store_id = v_key.store_id
          AND candidate.action = 'ALLOW'
        LIMIT 65
    ) AS rule;

    SELECT
        cardinality(v_key.allowed_ips) = 0
        OR EXISTS (
            SELECT 1
            FROM unnest(v_key.allowed_ips) AS allowed(ip)
            WHERE p_source_ip <<= allowed.ip
        )
    INTO v_key_ip_matches;

    v_context_valid :=
        v_context_valid
        AND v_key.merchant_status = 'ACTIVE'
        AND v_key.store_status = 'ACTIVE'
        AND v_key.api_key_status = 'ACTIVE'
        AND (
            v_key.expires_at IS NULL
            OR v_key.expires_at > v_now
        )
        AND v_store_rule_count <= 64
        AND (
            v_store_rule_count = 0
            OR v_store_ip_matches
        )
        AND v_key_ip_matches;

    IF v_context_valid IS DISTINCT FROM true THEN
        RETURN QUERY SELECT
            true, false,
            NULL::uuid, NULL::uuid, NULL::uuid,
            NULL::bigint, NULL::bigint, NULL::bigint,
            NULL::varchar, NULL::text[],
            NULL::smallint, NULL::integer, NULL::bytea, NULL::bytea;
        RETURN;
    END IF;

    -- Reassert the exact metadata snapshot while loading the envelope. This is
    -- still an unlocked fast path; the post-HMAC consume function is the
    -- authoritative serialization and eligibility boundary.
    SELECT
        api_key.secret_envelope_version,
        api_key.secret_key_version,
        api_key.secret_ciphertext,
        api_key.secret_nonce
    INTO v_envelope
    FROM merchant.api_keys AS api_key
    JOIN merchant.merchants AS merchant_row
      ON merchant_row.id = api_key.merchant_id
    JOIN merchant.stores AS store_row
      ON store_row.id = api_key.store_id
     AND store_row.merchant_id = api_key.merchant_id
    WHERE api_key.id = v_key.api_key_id
      AND api_key.merchant_id = v_key.merchant_id
      AND api_key.store_id = v_key.store_id
      AND api_key.key_id = v_key.key_id
      AND api_key.version = v_key.api_key_version
      AND merchant_row.version = v_key.merchant_version
      AND store_row.version = v_key.store_version
      AND api_key.status = 'ACTIVE'
      AND merchant_row.status = 'ACTIVE'
      AND store_row.status = 'ACTIVE'
      AND (
          api_key.expires_at IS NULL
          OR api_key.expires_at > v_now
      );

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            true, false,
            NULL::uuid, NULL::uuid, NULL::uuid,
            NULL::bigint, NULL::bigint, NULL::bigint,
            NULL::varchar, NULL::text[],
            NULL::smallint, NULL::integer, NULL::bytea, NULL::bytea;
        RETURN;
    END IF;

    RETURN QUERY SELECT
        true,
        true,
        v_key.api_key_id::uuid,
        v_key.merchant_id::uuid,
        v_key.store_id::uuid,
        v_key.api_key_version::bigint,
        v_key.merchant_version::bigint,
        v_key.store_version::bigint,
        v_key.key_id::varchar,
        v_key.permissions::text[],
        v_envelope.secret_envelope_version::smallint,
        v_envelope.secret_key_version::integer,
        v_envelope.secret_ciphertext::bytea,
        v_envelope.secret_nonce::bytea;
END
$function$;

-- This function is called only after a real eligible envelope has produced a
-- valid HMAC. It revalidates the complete lookup binding under the canonical
-- Merchant -> Store -> API Key lock order. FOR SHARE is intentional: FOR KEY
-- SHARE would not conflict with the non-key UPDATE used by revoke.
CREATE OR REPLACE FUNCTION auth.consume_api_hmac_nonce(
    p_api_key_id uuid,
    p_expected_merchant_id uuid,
    p_expected_store_id uuid,
    p_expected_api_key_version bigint,
    p_expected_merchant_version bigint,
    p_expected_store_version bigint,
    p_key_id varchar,
    p_source_ip inet,
    p_request_timestamp_epoch bigint,
    p_required_permission varchar,
    p_nonce_hash bytea
)
RETURNS TABLE (
    result_status text,
    result_created_at timestamptz,
    result_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, merchant, infra, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := statement_timestamp();
    v_now_epoch bigint :=
        floor(extract(epoch FROM statement_timestamp()))::bigint;
    v_zero_uuid constant uuid :=
        '00000000-0000-0000-0000-000000000000'::uuid;
    v_merchant record;
    v_store record;
    v_key record;
    v_store_rule_count bigint;
    v_store_ip_matches boolean;
    v_key_ip_matches boolean;
    v_inserted boolean;
    v_nonce_created_at timestamptz := to_timestamp(v_now_epoch);
    v_expires_at timestamptz :=
        to_timestamp(v_now_epoch) + interval '660 seconds';
    v_existing_created_at timestamptz;
    v_existing_expires_at timestamptz;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_api',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'API runtime role required';
    END IF;

    IF p_api_key_id IS NULL
       OR p_api_key_id = v_zero_uuid
       OR p_expected_merchant_id IS NULL
       OR p_expected_merchant_id = v_zero_uuid
       OR p_expected_store_id IS NULL
       OR p_expected_store_id = v_zero_uuid
       OR p_expected_api_key_version IS NULL
       OR p_expected_api_key_version < 1
       OR p_expected_merchant_version IS NULL
       OR p_expected_merchant_version < 1
       OR p_expected_store_version IS NULL
       OR p_expected_store_version < 1
       OR p_key_id IS NULL
       OR p_key_id !~ '^w2c_pk_live_[a-z2-7]{32}$'
       OR p_source_ip IS NULL
       OR family(p_source_ip) NOT IN (4, 6)
       OR (
           family(p_source_ip) = 4
           AND masklen(p_source_ip) <> 32
       )
       OR (
           family(p_source_ip) = 6
           AND masklen(p_source_ip) <> 128
       )
       OR (
           family(p_source_ip) = 6
           AND (
               p_source_ip <<= '::/96'::cidr
               OR p_source_ip <<= '::ffff:0:0/96'::cidr
           )
       )
       OR p_request_timestamp_epoch IS NULL
       OR p_request_timestamp_epoch NOT BETWEEN
          v_now_epoch - 300 AND v_now_epoch + 300
       OR p_nonce_hash IS NULL
       OR octet_length(p_nonce_hash) <> 32
       OR p_nonce_hash = decode(repeat('00', 32), 'hex')
    THEN
        RETURN QUERY SELECT
            'INELIGIBLE'::text,
            NULL::timestamptz,
            NULL::timestamptz;
        RETURN;
    END IF;

    -- Authoritative lock order. Concurrent authentication requests take
    -- compatible SHARE locks; status/configuration mutation and revoke wait.
    SELECT
        merchant_row.status,
        merchant_row.version
    INTO v_merchant
    FROM merchant.merchants AS merchant_row
    WHERE merchant_row.id = p_expected_merchant_id
    FOR SHARE;

    IF NOT FOUND
       OR v_merchant.status IS DISTINCT FROM 'ACTIVE'
       OR v_merchant.version IS DISTINCT FROM
          p_expected_merchant_version
    THEN
        RETURN QUERY SELECT
            'INELIGIBLE'::text,
            NULL::timestamptz,
            NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        store_row.status,
        store_row.version
    INTO v_store
    FROM merchant.stores AS store_row
    WHERE store_row.id = p_expected_store_id
      AND store_row.merchant_id = p_expected_merchant_id
    FOR SHARE;

    IF NOT FOUND
       OR v_store.status IS DISTINCT FROM 'ACTIVE'
       OR v_store.version IS DISTINCT FROM p_expected_store_version
    THEN
        RETURN QUERY SELECT
            'INELIGIBLE'::text,
            NULL::timestamptz,
            NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        api_key.status,
        api_key.version,
        api_key.expires_at,
        api_key.permissions,
        api_key.allowed_ips
    INTO v_key
    FROM merchant.api_keys AS api_key
    WHERE api_key.id = p_api_key_id
      AND api_key.merchant_id = p_expected_merchant_id
      AND api_key.store_id = p_expected_store_id
      AND api_key.key_id = p_key_id
    FOR SHARE;

    IF NOT FOUND
       OR v_key.status IS DISTINCT FROM 'ACTIVE'
       OR v_key.version IS DISTINCT FROM p_expected_api_key_version
       OR (
           v_key.expires_at IS NOT NULL
           AND v_key.expires_at <= v_now
       )
    THEN
        RETURN QUERY SELECT
            'INELIGIBLE'::text,
            NULL::timestamptz,
            NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        count(*),
        COALESCE(bool_or(p_source_ip <<= rule.cidr), false)
    INTO v_store_rule_count, v_store_ip_matches
    FROM (
        SELECT candidate.cidr
        FROM merchant.store_ip_rules AS candidate
        WHERE candidate.store_id = p_expected_store_id
          AND candidate.action = 'ALLOW'
        LIMIT 65
    ) AS rule;

    SELECT
        cardinality(v_key.allowed_ips) = 0
        OR EXISTS (
            SELECT 1
            FROM unnest(v_key.allowed_ips) AS allowed(ip)
            WHERE p_source_ip <<= allowed.ip
        )
    INTO v_key_ip_matches;

    IF v_store_rule_count > 64
       OR (
           v_store_rule_count > 0
           AND NOT v_store_ip_matches
       )
       OR NOT v_key_ip_matches
    THEN
        RETURN QUERY SELECT
            'INELIGIBLE'::text,
            NULL::timestamptz,
            NULL::timestamptz;
        RETURN;
    END IF;

    INSERT INTO auth.api_nonces (
        id,
        api_key_id,
        nonce_hash,
        request_timestamp,
        expires_at,
        created_at
    ) VALUES (
        infra.uuid_v7(),
        p_api_key_id,
        p_nonce_hash,
        to_timestamp(p_request_timestamp_epoch),
        v_expires_at,
        v_nonce_created_at
    )
    ON CONFLICT (api_key_id, nonce_hash) DO NOTHING;
    v_inserted := FOUND;

    IF NOT v_inserted THEN
        SELECT
            nonce.created_at,
            nonce.expires_at
        INTO
            v_existing_created_at,
            v_existing_expires_at
        FROM auth.api_nonces AS nonce
        WHERE nonce.api_key_id = p_api_key_id
          AND nonce.nonce_hash = p_nonce_hash;

        IF NOT FOUND
           OR v_existing_created_at IS NULL
           OR v_existing_expires_at IS NULL
           OR v_existing_expires_at IS DISTINCT FROM
              v_existing_created_at + interval '660 seconds'
        THEN
            RAISE EXCEPTION USING ERRCODE = '55000',
                MESSAGE = 'committed API Nonce replay evidence is unavailable';
        END IF;

        RETURN QUERY SELECT
            'REPLAYED'::text,
            v_existing_created_at,
            v_existing_expires_at;
        RETURN;
    END IF;

    -- Permission is intentionally evaluated after durable replay consumption.
    -- A valid signature cannot probe or retry authorization with one Nonce.
    IF p_required_permission IS NULL
       OR char_length(p_required_permission) NOT BETWEEN 1 AND 96
       OR p_required_permission !~
          '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'
       OR NOT (p_required_permission = ANY(v_key.permissions))
    THEN
        RETURN QUERY SELECT
            'FORBIDDEN'::text,
            v_nonce_created_at,
            v_expires_at;
        RETURN;
    END IF;

    RETURN QUERY SELECT
        'CONSUMED'::text,
        v_nonce_created_at,
        v_expires_at;
END
$function$;

-- Bounded worker-only cleanup. Authentication requests never perform cleanup,
-- so an attacker cannot amplify request latency into arbitrary deletion work.
CREATE OR REPLACE FUNCTION auth.purge_expired_api_nonces(
    p_limit integer
)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_deleted integer;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_worker',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'Worker runtime role required';
    END IF;

    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'purge limit must be between 1 and 10000';
    END IF;

    WITH candidates AS MATERIALIZED (
        SELECT nonce.id
        FROM auth.api_nonces AS nonce
        WHERE nonce.expires_at < statement_timestamp()
        ORDER BY nonce.expires_at, nonce.id
        LIMIT p_limit
        FOR UPDATE SKIP LOCKED
    ),
    deleted AS (
        DELETE FROM auth.api_nonces AS nonce
        USING candidates
        WHERE nonce.id = candidates.id
          AND nonce.expires_at < statement_timestamp()
        RETURNING nonce.id
    )
    SELECT count(*)::integer
    INTO v_deleted
    FROM deleted;

    RETURN v_deleted;
END
$function$;

REVOKE ALL PRIVILEGES ON FUNCTION
    merchant.load_api_hmac_credential(varchar, inet, bigint)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    auth.consume_api_hmac_nonce(
        uuid, uuid, uuid, bigint, bigint, bigint,
        varchar, inet, bigint, varchar, bytea
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

REVOKE ALL PRIVILEGES ON FUNCTION
    auth.purge_expired_api_nonces(integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    merchant.load_api_hmac_credential(varchar, inet, bigint)
TO w2cpay_api;

GRANT EXECUTE ON FUNCTION
    auth.consume_api_hmac_nonce(
        uuid, uuid, uuid, bigint, bigint, bigint,
        varchar, inet, bigint, varchar, bytea
    )
TO w2cpay_api;

GRANT EXECUTE ON FUNCTION
    auth.purge_expired_api_nonces(integer)
TO w2cpay_worker;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA merchant, auth FROM w2cpay_state_owner;

-- Reassert the two critical negative capabilities at commit.
REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE auth.api_nonces
FROM w2cpay_api;
REVOKE SELECT (
    secret_envelope_version,
    secret_ciphertext,
    secret_nonce,
    secret_hash,
    issuance_id
) ON TABLE merchant.api_keys FROM w2cpay_api;

RESET ROLE;

COMMIT;
