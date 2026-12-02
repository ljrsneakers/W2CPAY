-- Merchant-side reference schema for a W2C Pay webhook receiver.
-- Install this in the merchant application's PostgreSQL database, not in the
-- W2C Pay gateway database. Verify the HMAC signature and timestamp before
-- calling receiver_example.ingest_webhook_v1.

CREATE SCHEMA receiver_example;

CREATE TABLE receiver_example.webhook_inbox (
    delivery_id varchar(40) PRIMARY KEY,
    event_id varchar(40) NOT NULL,
    invoice_no varchar(70) NOT NULL,
    order_id varchar(128) NOT NULL,
    invoice_version bigint NOT NULL CHECK (invoice_version BETWEEN 1 AND 9007199254740991),
    event_type varchar(64) NOT NULL,
    payment_status varchar(24) NOT NULL,
    funding_outcome varchar(24) NOT NULL,
    payload_octets integer NOT NULL CHECK (payload_octets BETWEEN 2 AND 131072),
    payload_sha256 bytea NOT NULL CHECK (octet_length(payload_sha256) = 32),
    processing_result varchar(16) NOT NULL
        CHECK (processing_result IN ('ACCEPTED','DUPLICATE','REJECTED')),
    reason varchar(64) NOT NULL,
    verified_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE (event_id, delivery_id)
);

CREATE TABLE receiver_example.event_ledger (
    event_id varchar(40) PRIMARY KEY,
    invoice_no varchar(70) NOT NULL,
    order_id varchar(128) NOT NULL,
    invoice_version bigint NOT NULL CHECK (invoice_version BETWEEN 1 AND 9007199254740991),
    event_type varchar(64) NOT NULL,
    payment_status varchar(24) NOT NULL,
    funding_outcome varchar(24) NOT NULL,
    payload_octets integer NOT NULL CHECK (payload_octets BETWEEN 2 AND 131072),
    payload_sha256 bytea NOT NULL CHECK (octet_length(payload_sha256) = 32),
    first_delivery_id varchar(40) NOT NULL REFERENCES receiver_example.webhook_inbox(delivery_id),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE receiver_example.invoice_projection (
    invoice_no varchar(70) PRIMARY KEY,
    order_id varchar(128) NOT NULL UNIQUE,
    invoice_version bigint NOT NULL CHECK (invoice_version BETWEEN 1 AND 9007199254740991),
    event_id varchar(40) NOT NULL REFERENCES receiver_example.event_ledger(event_id),
    event_type varchar(64) NOT NULL,
    payment_status varchar(24) NOT NULL,
    funding_outcome varchar(24) NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE receiver_example.fulfillment_commands (
    invoice_no varchar(70) PRIMARY KEY REFERENCES receiver_example.invoice_projection(invoice_no),
    source_order_id varchar(128) NOT NULL UNIQUE,
    source_event_id varchar(40) NOT NULL UNIQUE REFERENCES receiver_example.event_ledger(event_id),
    source_invoice_version bigint NOT NULL CHECK (source_invoice_version BETWEEN 1 AND 9007199254740991),
    source_payment_status varchar(24) NOT NULL,
    source_funding_outcome varchar(24) NOT NULL,
    state varchar(16) NOT NULL
        CHECK (state IN ('READY','CLAIMED','COMPLETED','FAILED','BLOCKED')),
    claim_attempt_no integer NOT NULL DEFAULT 0 CHECK (claim_attempt_no >= 0),
    claimed_at timestamptz,
    completed_at timestamptz,
    failed_at timestamptz,
    failure_reason varchar(512),
    blocked_by_event_id varchar(40) REFERENCES receiver_example.event_ledger(event_id),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((state IN ('CLAIMED','COMPLETED','FAILED')) = (claimed_at IS NOT NULL)),
    CHECK ((state = 'COMPLETED') = (completed_at IS NOT NULL)),
    CHECK ((state = 'FAILED') = (failed_at IS NOT NULL)),
    CHECK ((state = 'FAILED') = (failure_reason IS NOT NULL)),
    CHECK ((state = 'BLOCKED') = (blocked_by_event_id IS NOT NULL)),
    CHECK ((state IN ('CLAIMED','COMPLETED','FAILED')) = (claim_attempt_no > 0))
);

CREATE TABLE receiver_example.ack_outbox (
    delivery_id varchar(40) PRIMARY KEY REFERENCES receiver_example.webhook_inbox(delivery_id),
    event_id varchar(40) NOT NULL,
    invoice_no varchar(70) NOT NULL,
    order_id varchar(128) NOT NULL,
    invoice_version bigint NOT NULL CHECK (invoice_version BETWEEN 1 AND 9007199254740991),
    processing_result varchar(16) NOT NULL
        CHECK (processing_result IN ('ACCEPTED','DUPLICATE','REJECTED')),
    merchant_order_status varchar(64) NOT NULL,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    sent_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE FUNCTION receiver_example.ingest_webhook_v1(
    p_delivery_id varchar,
    p_event_id varchar,
    p_invoice_no varchar,
    p_invoice_version bigint,
    p_event_type varchar,
    p_payment_status varchar,
    p_funding_outcome varchar,
    p_payload_sha256 bytea,
    p_payload_octets integer,
    p_verified_at timestamptz,
    p_order_id varchar
) RETURNS TABLE(processing_result varchar, reason varchar, fulfillment_state varchar)
LANGUAGE plpgsql AS $function$
DECLARE
    existing receiver_example.webhook_inbox%ROWTYPE;
    known_event receiver_example.event_ledger%ROWTYPE;
    projection receiver_example.invoice_projection%ROWTYPE;
    result varchar(16);
    result_reason varchar(64);
    order_status varchar(64);
BEGIN
    IF p_delivery_id IS NULL OR p_delivery_id !~ '^whd_[0-9a-f]{32}$'
       OR p_event_id IS NULL OR p_event_id !~ '^evt_[0-9a-f]{32}$'
       OR p_invoice_no IS NULL OR p_invoice_no !~ '^inv_[0-9A-HJKMNP-TV-Z]{26}$'
       OR p_order_id IS NULL OR length(p_order_id) NOT BETWEEN 1 AND 128
       OR p_order_id ~ '[[:cntrl:]]'
       OR p_invoice_version IS NULL
       OR p_invoice_version NOT BETWEEN 1 AND 9007199254740991
       OR p_event_type IS NULL OR p_event_type !~ '^payment\.[a-z_]{1,56}$'
       OR p_payment_status IS NULL OR p_payment_status !~ '^[A-Z][A-Z0-9_]{0,23}$'
       OR p_funding_outcome IS NULL OR p_funding_outcome !~ '^[A-Z][A-Z0-9_]{0,23}$'
       OR p_payload_sha256 IS NULL OR octet_length(p_payload_sha256) <> 32
       OR p_payload_octets IS NULL OR p_payload_octets NOT BETWEEN 2 AND 131072
       OR p_verified_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid verified webhook envelope';
    END IF;

    SELECT * INTO existing FROM receiver_example.webhook_inbox
      WHERE delivery_id=p_delivery_id FOR UPDATE;
    IF FOUND THEN
        IF existing.event_id<>p_event_id OR existing.invoice_no<>p_invoice_no
           OR existing.order_id<>p_order_id
           OR existing.invoice_version<>p_invoice_version OR existing.event_type<>p_event_type
           OR existing.payment_status<>p_payment_status
           OR existing.funding_outcome<>p_funding_outcome
           OR existing.payload_octets<>p_payload_octets
           OR existing.payload_sha256<>p_payload_sha256 THEN
            RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='delivery_id payload conflict';
        END IF;
        RETURN QUERY SELECT 'DUPLICATE'::varchar, 'DELIVERY_REPLAY'::varchar,
          COALESCE((SELECT state FROM receiver_example.fulfillment_commands
                    WHERE invoice_no=p_invoice_no),'NONE')::varchar;
        RETURN;
    END IF;

    -- Serialize even the first event for one invoice. A row lock alone cannot
    -- protect the initially absent projection row.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_invoice_no, 928517));
    SELECT * INTO projection FROM receiver_example.invoice_projection
      WHERE invoice_no=p_invoice_no FOR UPDATE;

    -- The merchant order/invoice relationship is immutable. A signed event
    -- cannot retarget an existing gateway invoice to another merchant order.
    IF projection.invoice_no IS NOT NULL AND projection.order_id<>p_order_id THEN
        RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='invoice/order binding conflict';
    END IF;

    SELECT * INTO known_event FROM receiver_example.event_ledger WHERE event_id=p_event_id;
    IF FOUND AND (known_event.invoice_no<>p_invoice_no
       OR known_event.order_id<>p_order_id
       OR known_event.invoice_version<>p_invoice_version
       OR known_event.event_type<>p_event_type
       OR known_event.payment_status<>p_payment_status
       OR known_event.funding_outcome<>p_funding_outcome
       OR known_event.payload_octets<>p_payload_octets
       OR known_event.payload_sha256<>p_payload_sha256) THEN
        RAISE EXCEPTION USING ERRCODE='23505', MESSAGE='event_id payload conflict';
    END IF;

    IF FOUND THEN
        result:='DUPLICATE'; result_reason:='EVENT_REPLAY';
    ELSIF p_event_type='payment.paid'
          AND (p_payment_status<>'PAID' OR p_funding_outcome<>'EXACT') THEN
        result:='REJECTED'; result_reason:='INVALID_PAID_FACTS';
    ELSIF projection.invoice_no IS NOT NULL AND projection.event_id<>p_event_id
          AND p_invoice_version < projection.invoice_version THEN
        result:='REJECTED'; result_reason:='STALE_VERSION';
    ELSIF projection.invoice_no IS NOT NULL AND projection.event_id<>p_event_id
          AND p_invoice_version = projection.invoice_version THEN
        result:='REJECTED'; result_reason:='VERSION_CONFLICT';
    ELSE
        result:='ACCEPTED'; result_reason:='APPLIED';
    END IF;

    INSERT INTO receiver_example.webhook_inbox(delivery_id,event_id,invoice_no,order_id,invoice_version,
      event_type,payment_status,funding_outcome,payload_sha256,payload_octets,
      processing_result,reason,verified_at)
    VALUES(p_delivery_id,p_event_id,p_invoice_no,p_order_id,p_invoice_version,p_event_type,
      p_payment_status,p_funding_outcome,p_payload_sha256,p_payload_octets,
      result,result_reason,p_verified_at);

    IF known_event.event_id IS NULL THEN
      INSERT INTO receiver_example.event_ledger(event_id,invoice_no,order_id,invoice_version,event_type,
        payment_status,funding_outcome,payload_sha256,payload_octets,first_delivery_id)
      VALUES(p_event_id,p_invoice_no,p_order_id,p_invoice_version,p_event_type,
        p_payment_status,p_funding_outcome,p_payload_sha256,p_payload_octets,p_delivery_id);
    END IF;

    IF result='ACCEPTED' THEN
      INSERT INTO receiver_example.invoice_projection(invoice_no,order_id,invoice_version,event_id,event_type,
        payment_status,funding_outcome)
      VALUES(p_invoice_no,p_order_id,p_invoice_version,p_event_id,p_event_type,p_payment_status,p_funding_outcome)
      ON CONFLICT(invoice_no) DO UPDATE SET invoice_version=EXCLUDED.invoice_version,
        event_id=EXCLUDED.event_id,event_type=EXCLUDED.event_type,
        payment_status=EXCLUDED.payment_status,funding_outcome=EXCLUDED.funding_outcome,
        updated_at=statement_timestamp()
      WHERE invoice_projection.order_id=EXCLUDED.order_id;

      IF p_event_type='payment.paid' THEN
        INSERT INTO receiver_example.fulfillment_commands(invoice_no,source_order_id,source_event_id,
          source_invoice_version,source_payment_status,source_funding_outcome,state)
        VALUES(p_invoice_no,p_order_id,p_event_id,p_invoice_version,p_payment_status,p_funding_outcome,'READY')
        ON CONFLICT(invoice_no) DO UPDATE SET
          source_order_id=EXCLUDED.source_order_id,
          source_event_id=EXCLUDED.source_event_id,
          source_invoice_version=EXCLUDED.source_invoice_version,
          source_payment_status=EXCLUDED.source_payment_status,
          source_funding_outcome=EXCLUDED.source_funding_outcome,
          state='READY',claimed_at=NULL,completed_at=NULL,failed_at=NULL,
          failure_reason=NULL,blocked_by_event_id=NULL,
          updated_at=statement_timestamp()
        WHERE fulfillment_commands.state='BLOCKED'
          AND fulfillment_commands.claim_attempt_no=0;
      ELSE
        -- Unsafe and non-paid events never create eligibility. If fulfillment
        -- has not been claimed yet, a newer event closes the READY window.
        UPDATE receiver_example.fulfillment_commands SET state='BLOCKED',
          blocked_by_event_id=p_event_id,updated_at=statement_timestamp()
        WHERE invoice_no=p_invoice_no AND state='READY';
      END IF;
    END IF;

    -- A contradictory PAID generation at or above the current projection is
    -- containment evidence even though it is not eligible for projection.
    -- It must close any unclaimed fulfillment window. A lower stale event is
    -- retained and ACKed for review but cannot mutate current eligibility.
    IF result='REJECTED' AND p_event_type='payment.paid'
       AND projection.invoice_no IS NOT NULL
       AND p_invoice_version>=projection.invoice_version
       AND result_reason IN ('INVALID_PAID_FACTS','VERSION_CONFLICT') THEN
      UPDATE receiver_example.fulfillment_commands SET state='BLOCKED',
        blocked_by_event_id=p_event_id,updated_at=statement_timestamp()
      WHERE invoice_no=p_invoice_no AND state='READY';
    END IF;

    -- ACK is evidence of durable receiver processing, not proof that goods
    -- were fulfilled. ON_HOLD is part of the gateway's accepted ACK enum and
    -- is the only honest status until a merchant-owned worker claims READY.
    order_status:='ON_HOLD';
    -- The gateway's fulfillment-ACK protocol is defined only for a
    -- payment.paid delivery. Other event types are durably projected and may
    -- block fulfillment, but must never enter this outbox.
    IF p_event_type='payment.paid' THEN
      INSERT INTO receiver_example.ack_outbox(delivery_id,event_id,invoice_no,order_id,invoice_version,
        processing_result,merchant_order_status)
      VALUES(p_delivery_id,p_event_id,p_invoice_no,p_order_id,p_invoice_version,result,order_status);
    END IF;

    RETURN QUERY SELECT result,result_reason,
      COALESCE((SELECT state FROM receiver_example.fulfillment_commands
                WHERE invoice_no=p_invoice_no),'NONE')::varchar;
END $function$;

-- A merchant fulfillment worker must claim through this function, never by
-- selecting READY rows and updating later. The projection re-check closes the
-- race with a newer manual-review/overpaid event.
CREATE FUNCTION receiver_example.claim_fulfillment_v1(p_invoice_no varchar)
RETURNS TABLE(invoice_no varchar, order_id varchar, event_id varchar,
              invoice_version bigint, claim_attempt_no integer)
LANGUAGE plpgsql AS $function$
BEGIN
  RETURN QUERY
  UPDATE receiver_example.fulfillment_commands c SET state='CLAIMED',
    claim_attempt_no=c.claim_attempt_no+1,
    claimed_at=statement_timestamp(),updated_at=statement_timestamp()
  FROM receiver_example.invoice_projection p
  WHERE c.invoice_no=p_invoice_no AND p.invoice_no=c.invoice_no
    AND c.state='READY' AND p.event_type='payment.paid'
    AND p.event_id=c.source_event_id AND p.invoice_version=c.source_invoice_version
    AND p.order_id=c.source_order_id
    AND p.payment_status='PAID' AND p.funding_outcome='EXACT'
    AND c.source_payment_status='PAID' AND c.source_funding_outcome='EXACT'
  RETURNING c.invoice_no,c.source_order_id,c.source_event_id,
    c.source_invoice_version,c.claim_attempt_no;
END $function$;

-- Completion is a compare-and-set over the exact claim identity returned by
-- claim_fulfillment_v1. A replay, stale worker, or cross-order mix-up returns
-- zero rows and cannot mutate the command.
CREATE FUNCTION receiver_example.complete_fulfillment_v1(
  p_invoice_no varchar,
  p_order_id varchar,
  p_event_id varchar,
  p_invoice_version bigint,
  p_claim_attempt_no integer
) RETURNS TABLE(invoice_no varchar, order_id varchar, event_id varchar,
                invoice_version bigint, claim_attempt_no integer, state varchar)
LANGUAGE plpgsql AS $function$
BEGIN
  IF p_invoice_no IS NULL OR p_invoice_no !~ '^inv_[0-9A-HJKMNP-TV-Z]{26}$'
     OR p_order_id IS NULL OR length(p_order_id) NOT BETWEEN 1 AND 128
     OR p_order_id ~ '[[:cntrl:]]'
     OR p_event_id IS NULL OR p_event_id !~ '^evt_[0-9a-f]{32}$'
     OR p_invoice_version IS NULL
     OR p_invoice_version NOT BETWEEN 1 AND 9007199254740991
     OR p_claim_attempt_no IS NULL OR p_claim_attempt_no < 1 THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid fulfillment claim identity';
  END IF;

  RETURN QUERY
  UPDATE receiver_example.fulfillment_commands c SET state='COMPLETED',
    completed_at=statement_timestamp(),updated_at=statement_timestamp()
  WHERE c.invoice_no=p_invoice_no AND c.source_order_id=p_order_id
    AND c.source_event_id=p_event_id
    AND c.source_invoice_version=p_invoice_version
    AND c.claim_attempt_no=p_claim_attempt_no
    AND c.state='CLAIMED'
  RETURNING c.invoice_no,c.source_order_id,c.source_event_id,
    c.source_invoice_version,c.claim_attempt_no,c.state;
END $function$;

-- Failure is terminal in this reference. Retrying the merchant side effect
-- requires an explicit operator workflow; a later PAID delivery cannot silently
-- turn the same command back into READY.
CREATE FUNCTION receiver_example.fail_fulfillment_v1(
  p_invoice_no varchar,
  p_order_id varchar,
  p_event_id varchar,
  p_invoice_version bigint,
  p_claim_attempt_no integer,
  p_failure_reason varchar
) RETURNS TABLE(invoice_no varchar, order_id varchar, event_id varchar,
                invoice_version bigint, claim_attempt_no integer, state varchar)
LANGUAGE plpgsql AS $function$
BEGIN
  IF p_invoice_no IS NULL OR p_invoice_no !~ '^inv_[0-9A-HJKMNP-TV-Z]{26}$'
     OR p_order_id IS NULL OR length(p_order_id) NOT BETWEEN 1 AND 128
     OR p_order_id ~ '[[:cntrl:]]'
     OR p_event_id IS NULL OR p_event_id !~ '^evt_[0-9a-f]{32}$'
     OR p_invoice_version IS NULL
     OR p_invoice_version NOT BETWEEN 1 AND 9007199254740991
     OR p_claim_attempt_no IS NULL OR p_claim_attempt_no < 1
     OR p_failure_reason IS NULL OR length(p_failure_reason) NOT BETWEEN 1 AND 512
     OR p_failure_reason ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid fulfillment failure';
  END IF;

  RETURN QUERY
  UPDATE receiver_example.fulfillment_commands c SET state='FAILED',
    failed_at=statement_timestamp(),failure_reason=p_failure_reason,
    updated_at=statement_timestamp()
  WHERE c.invoice_no=p_invoice_no AND c.source_order_id=p_order_id
    AND c.source_event_id=p_event_id
    AND c.source_invoice_version=p_invoice_version
    AND c.claim_attempt_no=p_claim_attempt_no
    AND c.state='CLAIMED'
  RETURNING c.invoice_no,c.source_order_id,c.source_event_id,
    c.source_invoice_version,c.claim_attempt_no,c.state;
END $function$;
