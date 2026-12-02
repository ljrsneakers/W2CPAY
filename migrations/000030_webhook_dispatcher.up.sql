-- Durable, fenced webhook delivery contract.
-- The worker has EXECUTE-only access; raw webhook secrets remain encrypted at rest.

BEGIN;

CREATE SCHEMA webhook AUTHORIZATION w2cpay_table_owner;

SET ROLE w2cpay_table_owner;
REVOKE ALL ON SCHEMA webhook FROM PUBLIC;

CREATE TABLE webhook.endpoints (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    endpoint_no varchar(40) NOT NULL UNIQUE,
    merchant_id uuid NOT NULL,
    store_id uuid NOT NULL,
    url_normalized text NOT NULL,
    host varchar(253) NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'PENDING_VERIFY',
    is_default boolean NOT NULL DEFAULT false,
    config_version bigint NOT NULL DEFAULT 1,
    activated_at timestamptz,
    disabled_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_webhook_endpoint_store
        FOREIGN KEY (store_id, merchant_id)
        REFERENCES merchant.stores(id, merchant_id) ON DELETE RESTRICT,
    CONSTRAINT ck_webhook_endpoint_no CHECK (
        endpoint_no ~ '^whep_[0-9A-HJKMNP-TV-Z]{26}$'
    ),
    CONSTRAINT ck_webhook_endpoint_url CHECK (
        char_length(url_normalized) BETWEEN 12 AND 2048
        AND url_normalized ~ '^https://'
        AND url_normalized !~ '[#[:space:]]'
        AND url_normalized !~ '^https://[^/]*@'
    ),
    CONSTRAINT ck_webhook_endpoint_host CHECK (
        host = lower(host)
        AND char_length(host) BETWEEN 1 AND 253
        AND host !~ '[:/@#[:space:]]'
    ),
    CONSTRAINT ck_webhook_endpoint_status CHECK (
        status IN ('PENDING_VERIFY', 'ACTIVE', 'DISABLED')
    ),
    CONSTRAINT ck_webhook_endpoint_version CHECK (config_version >= 1),
    CONSTRAINT ck_webhook_endpoint_lifecycle CHECK (
        (status = 'PENDING_VERIFY'
            AND activated_at IS NULL AND disabled_at IS NULL)
        OR (status = 'ACTIVE'
            AND is_default AND activated_at IS NOT NULL
            AND disabled_at IS NULL)
        OR (status = 'DISABLED'
            AND NOT is_default AND disabled_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX uq_webhook_default_active_endpoint
    ON webhook.endpoints(store_id)
    WHERE status = 'ACTIVE' AND is_default;

CREATE TABLE webhook.secret_versions (
    endpoint_id uuid NOT NULL
        REFERENCES webhook.endpoints(id) ON DELETE RESTRICT,
    secret_version integer NOT NULL,
    envelope_version smallint NOT NULL DEFAULT 1,
    secret_ciphertext bytea NOT NULL,
    secret_nonce bytea NOT NULL,
    secret_key_version integer NOT NULL,
    status varchar(16) NOT NULL,
    valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
    grace_until timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (endpoint_id, secret_version),
    CONSTRAINT ck_webhook_secret_version CHECK (
        secret_version >= 1 AND envelope_version >= 1
        AND secret_key_version >= 1
    ),
    CONSTRAINT ck_webhook_secret_material CHECK (
        octet_length(secret_ciphertext) = 48
        AND octet_length(secret_nonce) = 12
    ),
    CONSTRAINT ck_webhook_secret_status CHECK (
        status IN ('CURRENT', 'GRACE', 'REVOKED')
    ),
    CONSTRAINT ck_webhook_secret_lifecycle CHECK (
        (status = 'CURRENT' AND grace_until IS NULL AND revoked_at IS NULL)
        OR (status = 'GRACE' AND grace_until IS NOT NULL
            AND grace_until > valid_from AND revoked_at IS NULL)
        OR (status = 'REVOKED' AND revoked_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX uq_webhook_current_secret
    ON webhook.secret_versions(endpoint_id)
    WHERE status = 'CURRENT';

CREATE TABLE webhook.events (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    event_id varchar(40) NOT NULL UNIQUE,
    source_outbox_event_id uuid NOT NULL UNIQUE
        REFERENCES infra.outbox_events(id) ON DELETE RESTRICT,
    merchant_id uuid NOT NULL REFERENCES merchant.merchants(id) ON DELETE RESTRICT,
    store_id uuid NOT NULL,
    invoice_id uuid NOT NULL REFERENCES payments.invoices(id) ON DELETE RESTRICT,
    invoice_version bigint NOT NULL,
    event_type varchar(96) NOT NULL,
    payload_json jsonb NOT NULL,
    payload_bytes bytea NOT NULL,
    created_at timestamptz NOT NULL,
    materialized_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_webhook_event_store
        FOREIGN KEY (store_id, merchant_id)
        REFERENCES merchant.stores(id, merchant_id) ON DELETE RESTRICT,
    CONSTRAINT uq_webhook_invoice_event UNIQUE (
        invoice_id, invoice_version, event_type
    ),
    CONSTRAINT ck_webhook_event_version CHECK (invoice_version >= 1),
    CONSTRAINT ck_webhook_event_id CHECK (
        event_id ~ '^evt_[0-9a-f]{32}$'
    ),
    CONSTRAINT ck_webhook_event_payload CHECK (
        jsonb_typeof(payload_json) = 'object'
        AND octet_length(payload_bytes) BETWEEN 2 AND 131072
        AND payload_bytes = convert_to(payload_json::text, 'UTF8')
    )
);

CREATE TABLE webhook.deliveries (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    delivery_id varchar(40) NOT NULL UNIQUE,
    webhook_event_id uuid NOT NULL
        REFERENCES webhook.events(id) ON DELETE RESTRICT,
    endpoint_id uuid NOT NULL,
    endpoint_config_version bigint NOT NULL,
    secret_version integer NOT NULL,
    callback_url_snapshot text NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'PENDING',
    attempt_count integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_owner uuid,
    lease_generation bigint NOT NULL DEFAULT 0,
    locked_until timestamptz,
    last_error_code varchar(64),
    last_http_status integer,
    delivered_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_webhook_delivery_secret
        FOREIGN KEY (endpoint_id, secret_version)
        REFERENCES webhook.secret_versions(endpoint_id, secret_version)
        ON DELETE RESTRICT,
    CONSTRAINT uq_webhook_event_endpoint UNIQUE (webhook_event_id, endpoint_id),
    CONSTRAINT ck_webhook_delivery_id CHECK (
        delivery_id ~ '^whd_[0-9a-f]{32}$'
    ),
    CONSTRAINT ck_webhook_delivery_status CHECK (
        status IN (
            'PENDING', 'PROCESSING', 'RETRYING',
            'DELIVERED', 'DEAD_LETTER', 'DISABLED'
        )
    ),
    CONSTRAINT ck_webhook_delivery_counters CHECK (
        endpoint_config_version >= 1 AND secret_version >= 1
        AND attempt_count >= 0 AND lease_generation >= 0
    ),
    CONSTRAINT ck_webhook_delivery_http CHECK (
        last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599
    ),
    CONSTRAINT ck_webhook_delivery_lock CHECK (
        (status = 'PROCESSING' AND lease_owner IS NOT NULL
            AND locked_until IS NOT NULL)
        OR (status <> 'PROCESSING' AND lease_owner IS NULL
            AND locked_until IS NULL)
    ),
    CONSTRAINT ck_webhook_delivery_terminal CHECK (
        (status = 'DELIVERED' AND delivered_at IS NOT NULL
            AND last_http_status BETWEEN 200 AND 299)
        OR (status <> 'DELIVERED' AND delivered_at IS NULL)
    )
);

CREATE INDEX ix_webhook_delivery_claim
    ON webhook.deliveries(next_attempt_at, created_at, id)
    WHERE status IN ('PENDING', 'RETRYING', 'PROCESSING');

CREATE TABLE webhook.delivery_attempts (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    delivery_id uuid NOT NULL
        REFERENCES webhook.deliveries(id) ON DELETE RESTRICT,
    attempt_no integer NOT NULL,
    lease_generation bigint NOT NULL,
    lease_owner uuid NOT NULL,
    request_timestamp bigint NOT NULL,
    protocol_signature_version varchar(16) NOT NULL DEFAULT 'v1',
    secret_version integer NOT NULL,
    started_at timestamptz NOT NULL,
    lease_expires_at timestamptz NOT NULL,
    completed_at timestamptz,
    duration_ms bigint,
    outcome varchar(24) NOT NULL DEFAULT 'IN_PROGRESS',
    resolved_ip inet,
    remote_ip inet,
    response_status integer,
    response_body_digest bytea,
    response_body_truncated text,
    error_code varchar(64),
    next_retry_at timestamptz,
    UNIQUE (delivery_id, attempt_no),
    UNIQUE (delivery_id, lease_generation),
    CONSTRAINT ck_webhook_attempt_counter CHECK (
        attempt_no >= 1 AND lease_generation >= 1
    ),
    CONSTRAINT ck_webhook_attempt_signature CHECK (
        protocol_signature_version = 'v1' AND secret_version >= 1
    ),
    CONSTRAINT ck_webhook_attempt_window CHECK (
        lease_expires_at > started_at
        AND (completed_at IS NULL OR completed_at >= started_at)
        AND (duration_ms IS NULL OR duration_ms >= 0)
    ),
    CONSTRAINT ck_webhook_attempt_outcome CHECK (
        outcome IN (
            'IN_PROGRESS', 'SUCCEEDED', 'RETRYABLE_FAILURE',
            'TERMINAL_FAILURE', 'LEASE_EXPIRED'
        )
    ),
    CONSTRAINT ck_webhook_attempt_response CHECK (
        (response_status IS NULL OR response_status BETWEEN 100 AND 599)
        AND (response_body_digest IS NULL
            OR octet_length(response_body_digest) = 32)
        AND (response_body_truncated IS NULL
            OR octet_length(convert_to(response_body_truncated, 'UTF8')) <= 65536)
    ),
    CONSTRAINT ck_webhook_attempt_completion CHECK (
        (outcome = 'IN_PROGRESS' AND completed_at IS NULL
            AND duration_ms IS NULL AND next_retry_at IS NULL)
        OR (outcome = 'SUCCEEDED' AND completed_at IS NOT NULL
            AND response_status BETWEEN 200 AND 299
            AND error_code IS NULL AND next_retry_at IS NULL)
        OR (outcome = 'RETRYABLE_FAILURE' AND completed_at IS NOT NULL
            AND error_code IS NOT NULL AND next_retry_at IS NOT NULL)
        OR (outcome IN ('TERMINAL_FAILURE', 'LEASE_EXPIRED')
            AND completed_at IS NOT NULL AND error_code IS NOT NULL
            AND next_retry_at IS NULL)
    )
);

CREATE FUNCTION webhook.reject_event_mutation_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, webhook, pg_temp
AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000',
        MESSAGE = 'webhook event bytes are immutable';
END
$function$;

CREATE TRIGGER trg_reject_webhook_event_mutation
BEFORE UPDATE OR DELETE ON webhook.events
FOR EACH ROW EXECUTE FUNCTION webhook.reject_event_mutation_v1();

CREATE TRIGGER trg_reject_webhook_event_truncate
BEFORE TRUNCATE ON webhook.events
FOR EACH STATEMENT EXECUTE FUNCTION webhook.reject_event_mutation_v1();

CREATE FUNCTION webhook.materialize_outbox_events_v1(p_limit integer)
RETURNS TABLE(materialized_count integer)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, webhook, infra, payments, merchant, pg_temp
SET TimeZone = 'UTC'
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_row record;
    v_payload jsonb;
    v_event_id uuid;
    v_count integer := 0;
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'materialize limit must be between 1 and 500';
    END IF;

    FOR v_row IN
        SELECT
            outbox.id AS outbox_id,
            outbox.event_id,
            outbox.aggregate_version,
            outbox.event_type,
            outbox.payload,
            outbox.created_at,
            invoice.id AS invoice_id,
            invoice.merchant_id,
            invoice.store_id,
            endpoint.id AS endpoint_id,
            endpoint.url_normalized,
            endpoint.config_version,
            secret.secret_version
        FROM infra.outbox_events AS outbox
        JOIN payments.invoices AS invoice
          ON outbox.aggregate_type = 'INVOICE'
         AND invoice.id = outbox.aggregate_id
        JOIN webhook.endpoints AS endpoint
          ON endpoint.store_id = invoice.store_id
         AND endpoint.merchant_id = invoice.merchant_id
         AND endpoint.status = 'ACTIVE'
         AND endpoint.is_default
         AND endpoint.activated_at <= outbox.created_at
        JOIN webhook.secret_versions AS secret
          ON secret.endpoint_id = endpoint.id
         AND secret.status = 'CURRENT'
        WHERE (
            (outbox.state IN ('PENDING', 'FAILED')
                AND outbox.available_at <= v_now)
            OR (outbox.state = 'PROCESSING'
                AND outbox.locked_until <= v_now)
        )
        ORDER BY outbox.available_at, outbox.created_at, outbox.id
        LIMIT p_limit
        FOR UPDATE OF outbox SKIP LOCKED
    LOOP
        v_payload := jsonb_build_object(
            'id', v_row.event_id,
            'type', v_row.event_type,
            'created_at', to_char(
                v_row.created_at AT TIME ZONE 'UTC',
                'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
            ),
            'data', v_row.payload
        );

        INSERT INTO webhook.events (
            event_id, source_outbox_event_id, merchant_id, store_id,
            invoice_id, invoice_version, event_type, payload_json,
            payload_bytes, created_at
        ) VALUES (
            v_row.event_id, v_row.outbox_id, v_row.merchant_id,
            v_row.store_id, v_row.invoice_id, v_row.aggregate_version,
            v_row.event_type, v_payload, convert_to(v_payload::text, 'UTF8'),
            v_row.created_at
        )
        ON CONFLICT (source_outbox_event_id) DO NOTHING
        RETURNING id INTO v_event_id;

        IF v_event_id IS NULL THEN
            SELECT event.id INTO STRICT v_event_id
            FROM webhook.events AS event
            WHERE event.source_outbox_event_id = v_row.outbox_id;
        END IF;

        INSERT INTO webhook.deliveries (
            delivery_id, webhook_event_id, endpoint_id,
            endpoint_config_version, secret_version,
            callback_url_snapshot, next_attempt_at, created_at, updated_at
        ) VALUES (
            'whd_' || replace(infra.uuid_v7()::text, '-', ''),
            v_event_id, v_row.endpoint_id, v_row.config_version,
            v_row.secret_version, v_row.url_normalized, v_now, v_now, v_now
        ) ON CONFLICT (webhook_event_id, endpoint_id) DO NOTHING;

        UPDATE infra.outbox_events AS outbox
        SET state = 'PUBLISHED', locked_by = NULL, locked_until = NULL,
            last_error_code = NULL, published_at = v_now
        WHERE outbox.id = v_row.outbox_id;

        v_count := v_count + 1;
        v_event_id := NULL;
    END LOOP;

    RETURN QUERY SELECT v_count;
END
$function$;

CREATE FUNCTION webhook.claim_deliveries_v1(
    p_lease_owner uuid,
    p_lease_seconds integer,
    p_limit integer
)
RETURNS TABLE (
    delivery_uuid uuid,
    delivery_id varchar,
    outbox_event_id uuid,
    event_id varchar,
    event_type varchar,
    merchant_id uuid,
    store_id uuid,
    invoice_id uuid,
    webhook_endpoint_id uuid,
    callback_url_snapshot text,
    protocol_signature_version varchar,
    secret_version integer,
    secret_envelope_version smallint,
    secret_ciphertext bytea,
    secret_nonce bytea,
    secret_key_version integer,
    payload_bytes bytea,
    attempt_count integer,
    lease_owner uuid,
    lease_generation bigint,
    lease_expires_at timestamptz,
    request_timestamp bigint,
    created_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, webhook, pg_temp
SET TimeZone = 'UTC'
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_locked_until timestamptz;
    v_row record;
BEGIN
    IF p_lease_owner IS NULL
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 5 AND 300
       OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'valid owner, lease 5..300 seconds and limit 1..100 required';
    END IF;

    v_locked_until := v_now + make_interval(secs => p_lease_seconds);

    FOR v_row IN
        SELECT delivery.id
        FROM webhook.deliveries AS delivery
        JOIN webhook.endpoints AS endpoint
          ON endpoint.id = delivery.endpoint_id
         AND endpoint.status = 'ACTIVE' AND endpoint.is_default
        JOIN webhook.secret_versions AS secret
          ON secret.endpoint_id = delivery.endpoint_id
         AND secret.secret_version = delivery.secret_version
         AND (
             secret.status = 'CURRENT'
             OR (secret.status = 'GRACE' AND secret.grace_until > v_now)
         )
        WHERE (
            (delivery.status IN ('PENDING', 'RETRYING')
                AND delivery.next_attempt_at <= v_now)
            OR (delivery.status = 'PROCESSING'
                AND delivery.locked_until <= v_now)
        )
        ORDER BY delivery.next_attempt_at, delivery.created_at, delivery.id
        LIMIT p_limit
        FOR UPDATE OF delivery SKIP LOCKED
    LOOP
        UPDATE webhook.delivery_attempts AS attempt
        SET outcome = 'LEASE_EXPIRED', completed_at = v_now,
            duration_ms = greatest(
                0, floor(extract(epoch FROM (v_now - attempt.started_at)) * 1000)::bigint
            ), error_code = 'LEASE_EXPIRED'
        WHERE attempt.delivery_id = v_row.id
          AND attempt.outcome = 'IN_PROGRESS';

        UPDATE webhook.deliveries AS delivery
        SET status = 'PROCESSING', attempt_count = delivery.attempt_count + 1,
            lease_owner = p_lease_owner,
            lease_generation = delivery.lease_generation + 1,
            locked_until = v_locked_until, updated_at = v_now
        WHERE delivery.id = v_row.id
        RETURNING delivery.* INTO v_row;

        INSERT INTO webhook.delivery_attempts (
            delivery_id, attempt_no, lease_generation, lease_owner,
            request_timestamp, secret_version, started_at, lease_expires_at
        ) VALUES (
            v_row.id, v_row.attempt_count, v_row.lease_generation,
            p_lease_owner, floor(extract(epoch FROM v_now))::bigint,
            v_row.secret_version, v_now, v_locked_until
        );

        RETURN QUERY
        SELECT
            delivery.id, delivery.delivery_id, event.source_outbox_event_id,
            event.event_id, event.event_type, event.merchant_id, event.store_id,
            event.invoice_id, delivery.endpoint_id,
            delivery.callback_url_snapshot, 'v1'::varchar,
            delivery.secret_version, secret.envelope_version,
            secret.secret_ciphertext, secret.secret_nonce,
            secret.secret_key_version, event.payload_bytes,
            delivery.attempt_count, delivery.lease_owner,
            delivery.lease_generation, delivery.locked_until,
            floor(extract(epoch FROM v_now))::bigint, delivery.created_at
        FROM webhook.deliveries AS delivery
        JOIN webhook.events AS event ON event.id = delivery.webhook_event_id
        JOIN webhook.secret_versions AS secret
          ON secret.endpoint_id = delivery.endpoint_id
         AND secret.secret_version = delivery.secret_version
        WHERE delivery.id = v_row.id;
    END LOOP;
END
$function$;

CREATE FUNCTION webhook.renew_delivery_lease_v1(
    p_delivery_id uuid, p_lease_owner uuid,
    p_lease_generation bigint, p_lease_seconds integer
)
RETURNS TABLE(result_status text, lease_expires_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, webhook, pg_temp
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_until timestamptz;
BEGIN
    IF p_delivery_id IS NULL OR p_lease_owner IS NULL
       OR p_lease_generation IS NULL OR p_lease_generation < 1
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid lease renewal';
    END IF;
    v_until := v_now + make_interval(secs => p_lease_seconds);
    UPDATE webhook.deliveries AS delivery
    SET locked_until = v_until, updated_at = v_now
    WHERE delivery.id = p_delivery_id AND delivery.status = 'PROCESSING'
      AND delivery.lease_owner = p_lease_owner
      AND delivery.lease_generation = p_lease_generation
      AND delivery.locked_until > v_now;
    IF NOT FOUND THEN RETURN QUERY SELECT 'STALE_LEASE'::text, NULL::timestamptz; RETURN; END IF;
    UPDATE webhook.delivery_attempts AS attempt
    SET lease_expires_at = v_until
    WHERE attempt.delivery_id = p_delivery_id
      AND attempt.lease_generation = p_lease_generation
      AND attempt.outcome = 'IN_PROGRESS';
    RETURN QUERY SELECT 'RENEWED'::text, v_until;
END
$function$;

CREATE FUNCTION webhook.complete_delivery_v1(
    p_delivery_id uuid, p_delivery_public_id varchar,
    p_outbox_event_id uuid, p_attempt_no integer,
    p_lease_owner uuid, p_lease_generation bigint,
    p_http_status integer, p_response_digest bytea,
    p_response_body_truncated text, p_resolved_ip inet, p_remote_ip inet
)
RETURNS TABLE(result_status text, delivered_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, webhook, pg_temp
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
BEGIN
    IF p_delivery_id IS NULL OR p_delivery_public_id IS NULL
       OR p_delivery_public_id !~ '^whd_[0-9a-f]{32}$'
       OR p_outbox_event_id IS NULL
       OR p_attempt_no IS NULL OR p_attempt_no < 1
       OR p_lease_owner IS NULL
       OR p_lease_generation IS NULL OR p_lease_generation < 1
       OR p_http_status IS NULL OR p_http_status NOT BETWEEN 200 AND 299
       OR (p_response_digest IS NOT NULL AND octet_length(p_response_digest) <> 32)
       OR (p_response_body_truncated IS NOT NULL AND
           octet_length(convert_to(p_response_body_truncated, 'UTF8')) > 65536) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid successful response evidence';
    END IF;
    UPDATE webhook.deliveries AS delivery
    SET status = 'DELIVERED', lease_owner = NULL, locked_until = NULL,
        last_error_code = NULL, last_http_status = p_http_status,
        delivered_at = v_now, updated_at = v_now
    WHERE delivery.id = p_delivery_id AND delivery.status = 'PROCESSING'
      AND delivery.delivery_id = p_delivery_public_id
      AND delivery.attempt_count = p_attempt_no
      AND delivery.lease_owner = p_lease_owner
      AND delivery.lease_generation = p_lease_generation
      AND delivery.locked_until > v_now
      AND EXISTS (
          SELECT 1
          FROM webhook.events AS event
          WHERE event.id = delivery.webhook_event_id
            AND event.source_outbox_event_id = p_outbox_event_id
      );
    IF NOT FOUND THEN RETURN QUERY SELECT 'STALE_LEASE'::text, NULL::timestamptz; RETURN; END IF;
    UPDATE webhook.delivery_attempts AS attempt
    SET outcome = 'SUCCEEDED', completed_at = v_now,
        duration_ms = greatest(0, floor(extract(epoch FROM (v_now - attempt.started_at)) * 1000)::bigint),
        resolved_ip = p_resolved_ip, remote_ip = p_remote_ip,
        response_status = p_http_status, response_body_digest = p_response_digest,
        response_body_truncated = p_response_body_truncated
    WHERE attempt.delivery_id = p_delivery_id
      AND attempt.attempt_no = p_attempt_no
      AND attempt.lease_owner = p_lease_owner
      AND attempt.lease_generation = p_lease_generation
      AND attempt.outcome = 'IN_PROGRESS';
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'active attempt missing'; END IF;
    RETURN QUERY SELECT 'DELIVERED'::text, v_now;
END
$function$;

CREATE FUNCTION webhook.fail_delivery_v1(
    p_delivery_id uuid, p_delivery_public_id varchar,
    p_outbox_event_id uuid, p_attempt_no integer,
    p_lease_owner uuid, p_lease_generation bigint,
    p_retryable boolean, p_error_code varchar, p_http_status integer,
    p_response_digest bytea, p_response_body_truncated text,
    p_resolved_ip inet, p_remote_ip inet
)
RETURNS TABLE(result_status text, next_attempt_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, webhook, pg_temp
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_attempt_count integer;
    v_delay interval;
    v_next timestamptz;
    v_status varchar(20);
BEGIN
    IF p_delivery_id IS NULL OR p_delivery_public_id IS NULL
       OR p_delivery_public_id !~ '^whd_[0-9a-f]{32}$'
       OR p_outbox_event_id IS NULL
       OR p_attempt_no IS NULL OR p_attempt_no < 1
       OR p_lease_owner IS NULL
       OR p_lease_generation IS NULL OR p_lease_generation < 1
       OR p_retryable IS NULL OR p_error_code IS NULL
       OR p_error_code !~ '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
       OR (p_http_status IS NOT NULL AND
           (p_http_status NOT BETWEEN 100 AND 599 OR p_http_status BETWEEN 200 AND 299))
       OR (p_response_digest IS NOT NULL AND octet_length(p_response_digest) <> 32)
       OR (p_response_body_truncated IS NOT NULL AND
           octet_length(convert_to(p_response_body_truncated, 'UTF8')) > 65536) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid failure evidence';
    END IF;

    SELECT delivery.attempt_count INTO v_attempt_count
    FROM webhook.deliveries AS delivery
    WHERE delivery.id = p_delivery_id AND delivery.status = 'PROCESSING'
      AND delivery.delivery_id = p_delivery_public_id
      AND delivery.attempt_count = p_attempt_no
      AND delivery.lease_owner = p_lease_owner
      AND delivery.lease_generation = p_lease_generation
      AND delivery.locked_until > v_now
      AND EXISTS (
          SELECT 1
          FROM webhook.events AS event
          WHERE event.id = delivery.webhook_event_id
            AND event.source_outbox_event_id = p_outbox_event_id
      )
    FOR UPDATE;
    IF NOT FOUND THEN RETURN QUERY SELECT 'STALE_LEASE'::text, NULL::timestamptz; RETURN; END IF;

    v_delay := CASE v_attempt_count
        WHEN 1 THEN interval '0 seconds'
        WHEN 2 THEN interval '1 minute'
        WHEN 3 THEN interval '5 minutes'
        WHEN 4 THEN interval '15 minutes'
        WHEN 5 THEN interval '1 hour'
        WHEN 6 THEN interval '6 hours'
        WHEN 7 THEN interval '24 hours'
        ELSE NULL
    END;
    IF p_retryable AND v_delay IS NOT NULL THEN
        v_status := 'RETRYING'; v_next := v_now + v_delay;
    ELSE
        v_status := 'DEAD_LETTER'; v_next := NULL;
    END IF;

    UPDATE webhook.deliveries AS delivery
    SET status = v_status, lease_owner = NULL, locked_until = NULL,
        next_attempt_at = COALESCE(v_next, delivery.next_attempt_at),
        last_error_code = p_error_code, last_http_status = p_http_status,
        updated_at = v_now
    WHERE delivery.id = p_delivery_id;

    UPDATE webhook.delivery_attempts AS attempt
    SET outcome = CASE WHEN v_status = 'RETRYING'
                       THEN 'RETRYABLE_FAILURE' ELSE 'TERMINAL_FAILURE' END,
        completed_at = v_now,
        duration_ms = greatest(0, floor(extract(epoch FROM (v_now - attempt.started_at)) * 1000)::bigint),
        resolved_ip = p_resolved_ip, remote_ip = p_remote_ip,
        response_status = p_http_status, response_body_digest = p_response_digest,
        response_body_truncated = p_response_body_truncated,
        error_code = p_error_code, next_retry_at = v_next
    WHERE attempt.delivery_id = p_delivery_id
      AND attempt.attempt_no = p_attempt_no
      AND attempt.lease_owner = p_lease_owner
      AND attempt.lease_generation = p_lease_generation
      AND attempt.outcome = 'IN_PROGRESS';
    IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'active attempt missing'; END IF;
    RETURN QUERY SELECT v_status::text, v_next;
END
$function$;

CREATE FUNCTION webhook.requeue_dead_delivery_v1(
    p_delivery_id uuid, p_reason_code varchar
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, webhook, pg_temp
AS $function$
BEGIN
    IF p_reason_code IS NULL OR p_reason_code !~ '^[A-Z0-9][A-Z0-9_.:-]{0,63}$' THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'valid reason code required';
    END IF;
    UPDATE webhook.deliveries AS delivery
    SET status = 'RETRYING', next_attempt_at = clock_timestamp(),
        last_error_code = p_reason_code, updated_at = clock_timestamp()
    WHERE delivery.id = p_delivery_id AND delivery.status = 'DEAD_LETTER';
    RETURN FOUND;
END
$function$;

REVOKE ALL ON ALL TABLES IN SCHEMA webhook FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA webhook FROM PUBLIC;
REVOKE ALL ON infra.outbox_events FROM w2cpay_worker;

GRANT USAGE ON SCHEMA webhook TO w2cpay_worker;
GRANT EXECUTE ON FUNCTION webhook.materialize_outbox_events_v1(integer)
    TO w2cpay_worker;
GRANT EXECUTE ON FUNCTION webhook.claim_deliveries_v1(uuid, integer, integer)
    TO w2cpay_worker;
GRANT EXECUTE ON FUNCTION webhook.renew_delivery_lease_v1(uuid, uuid, bigint, integer)
    TO w2cpay_worker;
GRANT EXECUTE ON FUNCTION webhook.complete_delivery_v1(
    uuid, varchar, uuid, integer, uuid, bigint,
    integer, bytea, text, inet, inet
) TO w2cpay_worker;
GRANT EXECUTE ON FUNCTION webhook.fail_delivery_v1(
    uuid, varchar, uuid, integer, uuid, bigint,
    boolean, varchar, integer, bytea, text, inet, inet
) TO w2cpay_worker;

GRANT USAGE ON SCHEMA webhook TO w2cpay_backup;
GRANT SELECT ON ALL TABLES IN SCHEMA webhook TO w2cpay_backup;

RESET ROLE;
COMMIT;
