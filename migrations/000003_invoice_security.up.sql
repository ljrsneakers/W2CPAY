-- Database-enforced Invoice aggregate boundary.
-- Runtime roles cannot update protected columns. Narrow SECURITY DEFINER
-- functions owned by a separate NOLOGIN role are the only write path.

SET ROLE w2cpay_table_owner;

GRANT USAGE ON SCHEMA auth, payments, infra, audit TO w2cpay_state_owner;
GRANT SELECT ON auth.users, auth.mfa_challenges TO w2cpay_state_owner;
GRANT SELECT ON payments.invoices, payments.payment_allocations,
    payments.manual_review_cases TO w2cpay_state_owner;
GRANT UPDATE (
    status,
    received_payment_amount,
    confirmed_payment_amount,
    received_amount_atomic,
    confirmed_amount_atomic,
    funding_outcome,
    review_required,
    invoice_version,
    detected_at,
    paid_at,
    expired_at,
    cancelled_at,
    updated_at
) ON payments.invoices TO w2cpay_state_owner;
GRANT INSERT ON payments.invoice_status_history, infra.outbox_events,
    audit.audit_logs TO w2cpay_state_owner;
GRANT UPDATE (
    status,
    resolution_type,
    resolution_code,
    resolution_reason,
    resolved_at
) ON payments.manual_review_cases TO w2cpay_state_owner;

CREATE FUNCTION payments.guard_invoice_insert()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
    IF NEW.status <> 'PENDING'
        OR NEW.funding_outcome <> 'NONE'
        OR NEW.review_required
        OR NEW.invoice_version <> 1
        OR NEW.received_payment_amount <> 0
        OR NEW.confirmed_payment_amount <> 0
        OR NEW.received_amount_atomic <> 0
        OR NEW.confirmed_amount_atomic <> 0
        OR NEW.detected_at IS NOT NULL
        OR NEW.paid_at IS NOT NULL
        OR NEW.expired_at IS NOT NULL
        OR NEW.cancelled_at IS NOT NULL
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'new invoice must start as an unfunded PENDING aggregate';
    END IF;

    RETURN NEW;
END
$function$;

CREATE TRIGGER trg_invoices_guard_insert
BEFORE INSERT ON payments.invoices
FOR EACH ROW
EXECUTE FUNCTION payments.guard_invoice_insert();

CREATE FUNCTION payments.guard_invoice_protected_update()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
DECLARE
    is_legal_edge boolean;
BEGIN
    IF ROW(
        NEW.status,
        NEW.received_payment_amount,
        NEW.confirmed_payment_amount,
        NEW.received_amount_atomic,
        NEW.confirmed_amount_atomic,
        NEW.funding_outcome,
        NEW.review_required,
        NEW.invoice_version,
        NEW.detected_at,
        NEW.paid_at,
        NEW.expired_at,
        NEW.cancelled_at
    ) IS NOT DISTINCT FROM ROW(
        OLD.status,
        OLD.received_payment_amount,
        OLD.confirmed_payment_amount,
        OLD.received_amount_atomic,
        OLD.confirmed_amount_atomic,
        OLD.funding_outcome,
        OLD.review_required,
        OLD.invoice_version,
        OLD.detected_at,
        OLD.paid_at,
        OLD.expired_at,
        OLD.cancelled_at
    ) THEN
        RETURN NEW;
    END IF;

    IF current_user <> 'w2cpay_state_owner' THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'invoice protected columns require a controlled transition function';
    END IF;

    IF NEW.invoice_version <> OLD.invoice_version + 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = '40001',
            MESSAGE = 'invoice_version must increase by exactly one';
    END IF;

    IF NEW.confirmed_amount_atomic > NEW.received_amount_atomic
        OR NEW.confirmed_payment_amount > NEW.received_payment_amount
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'confirmed amount cannot exceed received amount';
    END IF;

    IF NEW.status IS DISTINCT FROM OLD.status THEN
        is_legal_edge := (OLD.status, NEW.status) IN (
            ('PENDING', 'DETECTED'),
            ('PENDING', 'PARTIAL'),
            ('PENDING', 'CONFIRMING'),
            ('PENDING', 'OVERPAID'),
            ('PENDING', 'MANUAL_REVIEW'),
            ('PENDING', 'EXPIRED'),
            ('PENDING', 'CANCELLED'),
            ('DETECTED', 'PARTIAL'),
            ('DETECTED', 'CONFIRMING'),
            ('DETECTED', 'OVERPAID'),
            ('DETECTED', 'MANUAL_REVIEW'),
            ('PARTIAL', 'CONFIRMING'),
            ('PARTIAL', 'OVERPAID'),
            ('PARTIAL', 'MANUAL_REVIEW'),
            ('CONFIRMING', 'PAID'),
            ('CONFIRMING', 'OVERPAID'),
            ('CONFIRMING', 'MANUAL_REVIEW'),
            ('OVERPAID', 'PAID'),
            ('OVERPAID', 'MANUAL_REVIEW'),
            ('OVERPAID', 'REFUNDED'),
            ('EXPIRED', 'DETECTED'),
            ('EXPIRED', 'MANUAL_REVIEW'),
            ('CANCELLED', 'MANUAL_REVIEW'),
            ('MANUAL_REVIEW', 'PENDING'),
            ('MANUAL_REVIEW', 'CONFIRMING'),
            ('MANUAL_REVIEW', 'PAID'),
            ('MANUAL_REVIEW', 'EXPIRED'),
            ('MANUAL_REVIEW', 'CANCELLED'),
            ('MANUAL_REVIEW', 'REFUNDED'),
            ('PAID', 'MANUAL_REVIEW'),
            ('PAID', 'REFUNDED')
        );

        IF NOT is_legal_edge THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = format(
                    'illegal invoice status transition: %s -> %s',
                    OLD.status,
                    NEW.status
                );
        END IF;
    END IF;

    RETURN NEW;
END
$function$;

CREATE TRIGGER trg_invoices_guard_protected_update
BEFORE UPDATE OF
    status,
    received_payment_amount,
    confirmed_payment_amount,
    received_amount_atomic,
    confirmed_amount_atomic,
    funding_outcome,
    review_required,
    invoice_version,
    detected_at,
    paid_at,
    expired_at,
    cancelled_at
ON payments.invoices
FOR EACH ROW
EXECUTE FUNCTION payments.guard_invoice_protected_update();

CREATE FUNCTION payments.assert_invoice_transition_complete()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, infra, pg_temp
AS $function$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM payments.invoice_status_history AS h
        WHERE h.invoice_id = NEW.id
          AND h.invoice_version = NEW.invoice_version
          AND h.from_status = OLD.status
          AND h.to_status = NEW.status
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'protected invoice update is missing matching status history';
    END IF;

    IF NEW.status IS DISTINCT FROM OLD.status
        AND NOT EXISTS (
            SELECT 1
            FROM infra.outbox_events AS o
            WHERE o.aggregate_type = 'INVOICE'
              AND o.aggregate_id = NEW.id
              AND o.aggregate_version = NEW.invoice_version
        )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invoice status transition is missing matching outbox event';
    END IF;

    RETURN NULL;
END
$function$;

CREATE CONSTRAINT TRIGGER ct_invoices_transition_complete
AFTER UPDATE ON payments.invoices
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
WHEN (
    OLD.status IS DISTINCT FROM NEW.status
    OR OLD.received_payment_amount IS DISTINCT FROM NEW.received_payment_amount
    OR OLD.confirmed_payment_amount IS DISTINCT FROM NEW.confirmed_payment_amount
    OR OLD.received_amount_atomic IS DISTINCT FROM NEW.received_amount_atomic
    OR OLD.confirmed_amount_atomic IS DISTINCT FROM NEW.confirmed_amount_atomic
    OR OLD.funding_outcome IS DISTINCT FROM NEW.funding_outcome
    OR OLD.review_required IS DISTINCT FROM NEW.review_required
    OR OLD.invoice_version IS DISTINCT FROM NEW.invoice_version
    OR OLD.detected_at IS DISTINCT FROM NEW.detected_at
    OR OLD.paid_at IS DISTINCT FROM NEW.paid_at
    OR OLD.expired_at IS DISTINCT FROM NEW.expired_at
    OR OLD.cancelled_at IS DISTINCT FROM NEW.cancelled_at
)
EXECUTE FUNCTION payments.assert_invoice_transition_complete();

-- Only the state owner may create functions in the payment schema, and only
-- while this migration is running.
GRANT CREATE ON SCHEMA payments TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE FUNCTION payments.initialize_invoice_aggregate()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, infra, pg_temp
AS $function$
BEGIN
    INSERT INTO payments.invoice_status_history (
        invoice_id,
        from_status,
        to_status,
        invoice_version,
        cause_type,
        actor_type,
        reason_code,
        snapshot
    ) VALUES (
        NEW.id,
        NULL,
        NEW.status,
        NEW.invoice_version,
        'SYSTEM',
        'SYSTEM',
        'INVOICE_CREATED',
        jsonb_build_object(
            'expected_amount_atomic', NEW.expected_amount_atomic::text,
            'received_amount_atomic', NEW.received_amount_atomic::text,
            'confirmed_amount_atomic', NEW.confirmed_amount_atomic::text
        )
    );

    INSERT INTO infra.outbox_events (
        event_id,
        aggregate_type,
        aggregate_id,
        aggregate_version,
        event_type,
        payload
    ) VALUES (
        'evt_' || replace(infra.uuid_v7()::text, '-', ''),
        'INVOICE',
        NEW.id,
        NEW.invoice_version,
        'payment.created',
        jsonb_build_object(
            'invoice_no', NEW.invoice_no,
            'status', NEW.status,
            'invoice_version', NEW.invoice_version
        )
    );

    RETURN NULL;
END
$function$;

CREATE FUNCTION payments.cancel_unfunded_invoice(
    p_invoice_id uuid,
    p_expected_invoice_version bigint,
    p_actor_user_id uuid,
    p_reason text
)
RETURNS TABLE (
    out_invoice_id uuid,
    out_invoice_no varchar,
    out_status varchar,
    out_invoice_version bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, infra, audit, pg_temp
AS $function$
DECLARE
    previous_invoice payments.invoices%ROWTYPE;
    transitioned_invoice payments.invoices%ROWTYPE;
BEGIN
    IF p_actor_user_id IS NULL
        OR p_reason IS NULL
        OR char_length(btrim(p_reason)) NOT BETWEEN 8 AND 1000
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'actor and cancellation reason of 8..1000 characters are required';
    END IF;

    SELECT i.*
    INTO STRICT previous_invoice
    FROM payments.invoices AS i
    WHERE i.id = p_invoice_id
    FOR UPDATE;

    IF previous_invoice.invoice_version <> p_expected_invoice_version THEN
        RAISE EXCEPTION USING
            ERRCODE = '40001',
            MESSAGE = 'invoice version conflict';
    END IF;

    IF previous_invoice.status <> 'PENDING' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'only an unfunded PENDING invoice may be cancelled';
    END IF;

    IF previous_invoice.received_amount_atomic <> 0
        OR previous_invoice.confirmed_amount_atomic <> 0
        OR EXISTS (
            SELECT 1
            FROM payments.payment_allocations AS a
            WHERE a.invoice_id = previous_invoice.id
              AND a.status IN ('PROVISIONAL', 'CONFIRMED')
        )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invoice with payment evidence cannot be cancelled';
    END IF;

    UPDATE payments.invoices AS i
    SET status = 'CANCELLED',
        cancelled_at = clock_timestamp(),
        invoice_version = i.invoice_version + 1,
        updated_at = clock_timestamp()
    WHERE i.id = previous_invoice.id
    RETURNING i.* INTO transitioned_invoice;

    INSERT INTO payments.invoice_status_history (
        invoice_id, from_status, to_status, invoice_version,
        cause_type, actor_type, actor_user_id, reason_code, reason, snapshot
    ) VALUES (
        transitioned_invoice.id,
        previous_invoice.status,
        transitioned_invoice.status,
        transitioned_invoice.invoice_version,
        'ADMIN',
        'USER',
        p_actor_user_id,
        'ADMIN_CANCEL_UNFUNDED',
        btrim(p_reason),
        jsonb_build_object(
            'received_amount_atomic', transitioned_invoice.received_amount_atomic::text,
            'confirmed_amount_atomic', transitioned_invoice.confirmed_amount_atomic::text
        )
    );

    INSERT INTO infra.outbox_events (
        event_id, aggregate_type, aggregate_id, aggregate_version, event_type, payload
    ) VALUES (
        'evt_' || replace(infra.uuid_v7()::text, '-', ''),
        'INVOICE',
        transitioned_invoice.id,
        transitioned_invoice.invoice_version,
        'payment.cancelled',
        jsonb_build_object(
            'invoice_no', transitioned_invoice.invoice_no,
            'status', transitioned_invoice.status,
            'invoice_version', transitioned_invoice.invoice_version
        )
    );

    INSERT INTO audit.audit_logs (
        user_id, merchant_id, store_id, action, resource_type, resource_id,
        old_data, new_data, reason
    ) VALUES (
        p_actor_user_id,
        transitioned_invoice.merchant_id,
        transitioned_invoice.store_id,
        'invoice.cancel',
        'INVOICE',
        transitioned_invoice.id,
        jsonb_build_object(
            'status', previous_invoice.status,
            'invoice_version', previous_invoice.invoice_version
        ),
        jsonb_build_object(
            'status', transitioned_invoice.status,
            'invoice_version', transitioned_invoice.invoice_version
        ),
        btrim(p_reason)
    );

    RETURN QUERY SELECT
        transitioned_invoice.id,
        transitioned_invoice.invoice_no,
        transitioned_invoice.status,
        transitioned_invoice.invoice_version;
END
$function$;

CREATE FUNCTION payments.expire_unfunded_invoice(
    p_invoice_id uuid,
    p_expected_invoice_version bigint,
    p_reason text DEFAULT 'invoice payment window elapsed'
)
RETURNS TABLE (
    out_invoice_id uuid,
    out_invoice_no varchar,
    out_status varchar,
    out_invoice_version bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, payments, infra, pg_temp
AS $function$
DECLARE
    previous_invoice payments.invoices%ROWTYPE;
    transitioned_invoice payments.invoices%ROWTYPE;
BEGIN
    IF p_reason IS NULL OR char_length(btrim(p_reason)) NOT BETWEEN 8 AND 1000 THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'expiry reason of 8..1000 characters is required';
    END IF;

    SELECT i.*
    INTO STRICT previous_invoice
    FROM payments.invoices AS i
    WHERE i.id = p_invoice_id
    FOR UPDATE;

    IF previous_invoice.invoice_version <> p_expected_invoice_version THEN
        RAISE EXCEPTION USING
            ERRCODE = '40001',
            MESSAGE = 'invoice version conflict';
    END IF;

    IF previous_invoice.status <> 'PENDING' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'only an unfunded PENDING invoice may be expired by this function';
    END IF;

    IF previous_invoice.expires_at > statement_timestamp() THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invoice has not reached expires_at';
    END IF;

    IF previous_invoice.received_amount_atomic <> 0
        OR previous_invoice.confirmed_amount_atomic <> 0
        OR EXISTS (
            SELECT 1
            FROM payments.payment_allocations AS a
            WHERE a.invoice_id = previous_invoice.id
              AND a.status IN ('PROVISIONAL', 'CONFIRMED')
        )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invoice with payment evidence cannot take the unfunded expiry path';
    END IF;

    UPDATE payments.invoices AS i
    SET status = 'EXPIRED',
        expired_at = clock_timestamp(),
        invoice_version = i.invoice_version + 1,
        updated_at = clock_timestamp()
    WHERE i.id = previous_invoice.id
    RETURNING i.* INTO transitioned_invoice;

    INSERT INTO payments.invoice_status_history (
        invoice_id, from_status, to_status, invoice_version,
        cause_type, actor_type, reason_code, reason, snapshot
    ) VALUES (
        transitioned_invoice.id,
        previous_invoice.status,
        transitioned_invoice.status,
        transitioned_invoice.invoice_version,
        'EXPIRY',
        'SYSTEM',
        'PAYMENT_WINDOW_ELAPSED',
        btrim(p_reason),
        jsonb_build_object(
            'expires_at', transitioned_invoice.expires_at,
            'received_amount_atomic', transitioned_invoice.received_amount_atomic::text
        )
    );

    INSERT INTO infra.outbox_events (
        event_id, aggregate_type, aggregate_id, aggregate_version, event_type, payload
    ) VALUES (
        'evt_' || replace(infra.uuid_v7()::text, '-', ''),
        'INVOICE',
        transitioned_invoice.id,
        transitioned_invoice.invoice_version,
        'payment.expired',
        jsonb_build_object(
            'invoice_no', transitioned_invoice.invoice_no,
            'status', transitioned_invoice.status,
            'invoice_version', transitioned_invoice.invoice_version
        )
    );

    RETURN QUERY SELECT
        transitioned_invoice.id,
        transitioned_invoice.invoice_no,
        transitioned_invoice.status,
        transitioned_invoice.invoice_version;
END
$function$;

CREATE FUNCTION payments.resolve_manual_review_no_valid_payment(
    p_invoice_id uuid,
    p_expected_invoice_version bigint,
    p_actor_user_id uuid,
    p_mfa_step_up_id uuid,
    p_resolution_code varchar,
    p_reason text
)
RETURNS TABLE (
    out_invoice_id uuid,
    out_invoice_no varchar,
    out_status varchar,
    out_invoice_version bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, auth, payments, infra, audit, pg_temp
AS $function$
DECLARE
    previous_invoice payments.invoices%ROWTYPE;
    transitioned_invoice payments.invoices%ROWTYPE;
    review_case payments.manual_review_cases%ROWTYPE;
    target_status varchar(24);
    target_event varchar(96);
BEGIN
    IF p_actor_user_id IS NULL
        OR p_mfa_step_up_id IS NULL
        OR p_resolution_code IS NULL
        OR char_length(btrim(p_resolution_code)) NOT BETWEEN 3 AND 64
        OR p_reason IS NULL
        OR char_length(btrim(p_reason)) NOT BETWEEN 8 AND 1000
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'actor, consumed step-up, resolution code and reason are required';
    END IF;

    SELECT i.*
    INTO STRICT previous_invoice
    FROM payments.invoices AS i
    WHERE i.id = p_invoice_id
    FOR UPDATE;

    IF previous_invoice.invoice_version <> p_expected_invoice_version THEN
        RAISE EXCEPTION USING
            ERRCODE = '40001',
            MESSAGE = 'invoice version conflict';
    END IF;

    IF previous_invoice.status <> 'MANUAL_REVIEW' THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'invoice is not in MANUAL_REVIEW';
    END IF;

    SELECT c.*
    INTO STRICT review_case
    FROM payments.manual_review_cases AS c
    WHERE c.invoice_id = previous_invoice.id
      AND c.status IN ('OPEN', 'IN_PROGRESS')
    FOR UPDATE;

    IF review_case.watcher_safe_at IS NULL
        OR review_case.watcher_safe_at > statement_timestamp()
        OR review_case.pending_chain_work
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'watcher/finality work is not complete for this review';
    END IF;

    IF previous_invoice.received_amount_atomic <> 0
        OR previous_invoice.confirmed_amount_atomic <> 0
        OR previous_invoice.received_payment_amount <> 0
        OR previous_invoice.confirmed_payment_amount <> 0
        OR EXISTS (
            SELECT 1
            FROM payments.payment_allocations AS a
            WHERE a.invoice_id = previous_invoice.id
              AND a.status IN ('PROVISIONAL', 'CONFIRMED')
        )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'review contains valid or unresolved payment evidence';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM auth.mfa_challenges AS m
        WHERE m.id = p_mfa_step_up_id
          AND m.user_id = p_actor_user_id
          AND m.purpose = 'STEP_UP'
          AND m.action_code = 'invoice.resolve_no_valid_payment'
          AND m.resource_type = 'INVOICE'
          AND m.resource_id = previous_invoice.id
          AND m.status = 'CONSUMED'
          AND m.consumed_at IS NOT NULL
          AND m.consumed_at >= statement_timestamp() - interval '5 minutes'
          AND m.expires_at >= m.consumed_at
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'a recent consumed step-up challenge bound to this action is required';
    END IF;

    IF review_case.opened_from_status = 'CANCELLED'
        AND review_case.original_cancellation_valid
    THEN
        target_status := 'CANCELLED';
        target_event := 'payment.cancelled';
    ELSIF previous_invoice.expires_at <= statement_timestamp() THEN
        target_status := 'EXPIRED';
        target_event := 'payment.expired';
    ELSE
        target_status := 'PENDING';
        target_event := 'payment.pending';
    END IF;

    UPDATE payments.invoices AS i
    SET status = target_status,
        review_required = false,
        expired_at = CASE
            WHEN target_status = 'EXPIRED' THEN COALESCE(i.expired_at, clock_timestamp())
            ELSE NULL
        END,
        cancelled_at = CASE
            WHEN target_status = 'CANCELLED' THEN COALESCE(i.cancelled_at, clock_timestamp())
            ELSE NULL
        END,
        invoice_version = i.invoice_version + 1,
        updated_at = clock_timestamp()
    WHERE i.id = previous_invoice.id
    RETURNING i.* INTO transitioned_invoice;

    UPDATE payments.manual_review_cases AS c
    SET status = 'RESOLVED',
        resolution_type = 'NO_VALID_PAYMENT',
        resolution_code = btrim(p_resolution_code),
        resolution_reason = btrim(p_reason),
        resolved_at = clock_timestamp()
    WHERE c.id = review_case.id;

    INSERT INTO payments.invoice_status_history (
        invoice_id, from_status, to_status, invoice_version,
        cause_type, cause_id, actor_type, actor_user_id,
        reason_code, reason, snapshot
    ) VALUES (
        transitioned_invoice.id,
        previous_invoice.status,
        transitioned_invoice.status,
        transitioned_invoice.invoice_version,
        'ADMIN',
        review_case.id,
        'USER',
        p_actor_user_id,
        btrim(p_resolution_code),
        btrim(p_reason),
        jsonb_build_object(
            'review_case_no', review_case.case_no,
            'watcher_safe_at', review_case.watcher_safe_at,
            'active_allocation_count', 0
        )
    );

    INSERT INTO infra.outbox_events (
        event_id, aggregate_type, aggregate_id, aggregate_version, event_type, payload
    ) VALUES (
        'evt_' || replace(infra.uuid_v7()::text, '-', ''),
        'INVOICE',
        transitioned_invoice.id,
        transitioned_invoice.invoice_version,
        target_event,
        jsonb_build_object(
            'invoice_no', transitioned_invoice.invoice_no,
            'status', transitioned_invoice.status,
            'invoice_version', transitioned_invoice.invoice_version,
            'review_resolution_code', btrim(p_resolution_code)
        )
    );

    INSERT INTO audit.audit_logs (
        user_id, merchant_id, store_id, action, resource_type, resource_id,
        old_data, new_data, reason, mfa_step_up_id
    ) VALUES (
        p_actor_user_id,
        transitioned_invoice.merchant_id,
        transitioned_invoice.store_id,
        'invoice.resolve_no_valid_payment',
        'INVOICE',
        transitioned_invoice.id,
        jsonb_build_object(
            'status', previous_invoice.status,
            'invoice_version', previous_invoice.invoice_version,
            'review_case_no', review_case.case_no
        ),
        jsonb_build_object(
            'status', transitioned_invoice.status,
            'invoice_version', transitioned_invoice.invoice_version,
            'resolution_code', btrim(p_resolution_code)
        ),
        btrim(p_reason),
        p_mfa_step_up_id
    );

    RETURN QUERY SELECT
        transitioned_invoice.id,
        transitioned_invoice.invoice_no,
        transitioned_invoice.status,
        transitioned_invoice.invoice_version;
END
$function$;

REVOKE ALL ON FUNCTION payments.initialize_invoice_aggregate() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION payments.initialize_invoice_aggregate()
    TO w2cpay_table_owner;
REVOKE ALL ON FUNCTION payments.cancel_unfunded_invoice(uuid, bigint, uuid, text)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION payments.expire_unfunded_invoice(uuid, bigint, text)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION payments.resolve_manual_review_no_valid_payment(
    uuid, bigint, uuid, uuid, varchar, text
) FROM PUBLIC;

RESET ROLE;
SET ROLE w2cpay_table_owner;

CREATE TRIGGER trg_invoices_initialize_aggregate
AFTER INSERT ON payments.invoices
FOR EACH ROW
EXECUTE FUNCTION payments.initialize_invoice_aggregate();

REVOKE ALL ON FUNCTION payments.guard_invoice_insert() FROM PUBLIC;
REVOKE ALL ON FUNCTION payments.guard_invoice_protected_update() FROM PUBLIC;
REVOKE ALL ON FUNCTION payments.assert_invoice_transition_complete() FROM PUBLIC;

RESET ROLE;
REVOKE EXECUTE ON FUNCTION payments.initialize_invoice_aggregate()
    FROM w2cpay_table_owner;
SET ROLE w2cpay_table_owner;
REVOKE CREATE ON SCHEMA payments FROM w2cpay_state_owner;

RESET ROLE;
