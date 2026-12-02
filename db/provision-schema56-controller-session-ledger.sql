\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

-- One-shot extension for the dedicated Schema56 controller database created by
-- provision-schema56-controller-journal.sql. It persists externally proven
-- controller sessions and phase evidence; it performs no host mutation and
-- creates no LOGIN or production activation path.
SET statement_timeout = '30s';
SET lock_timeout = '5s';
SET idle_in_transaction_session_timeout = '20s';
SET application_name = 'w2cpay/schema56-controller-session-ledger-provision';
SET search_path = pg_catalog;

BEGIN;

DO $assert_controller_journal_foundation$
DECLARE
    direct_superuser boolean;
    foundation_role_count integer;
BEGIN
    SELECT role_state.rolsuper
    INTO direct_superuser
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = session_user
      AND current_user = session_user;
    IF direct_superuser IS DISTINCT FROM true THEN
        RAISE EXCEPTION USING ERRCODE='42501',
          MESSAGE='Schema56 controller session ledger provisioning requires a direct superuser session';
    END IF;
    IF pg_catalog.current_setting('max_prepared_transactions')::integer <> 0 THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 controller session ledger requires max_prepared_transactions=0';
    END IF;
    IF pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL
       OR pg_catalog.to_regclass('w2cpay_schema56_controller.operation_journal_v1') IS NULL
       OR pg_catalog.to_regprocedure(
           'w2cpay_schema56_controller.claim_operation_v1(bytea,text,bytea,bytea,bytea,bigint)'
       ) IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 controller session ledger requires the exact dedicated journal foundation';
    END IF;
    SELECT count(*)::integer
    INTO foundation_role_count
    FROM pg_catalog.pg_roles
    WHERE rolname IN (
        'w2cpay_schema56_controller_owner',
        'w2cpay_schema56_controller_runtime',
        'w2cpay_schema56_controller_auditor'
    ) AND NOT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
      AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls;
    IF foundation_role_count <> 3 THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 controller session ledger foundation roles are not exact';
    END IF;
    IF pg_catalog.to_regclass('w2cpay_schema56_controller.session_authority_v1') IS NOT NULL
       OR pg_catalog.to_regclass('w2cpay_schema56_controller.session_ledger_v1') IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema56 controller session ledger already exists';
    END IF;
END
$assert_controller_journal_foundation$;

SET LOCAL ROLE w2cpay_schema56_controller_owner;

CREATE TABLE w2cpay_schema56_controller.session_authority_v1 (
    external_authority_sha256 bytea PRIMARY KEY,
    active_session_id bytea NULL,
    last_crash_epoch bigint NOT NULL DEFAULT 0,
    updated_at_unix bigint NOT NULL,
    CONSTRAINT session_authority_digest CHECK (
        octet_length(external_authority_sha256) = 32
        AND (active_session_id IS NULL OR octet_length(active_session_id) = 32)
    ),
    CONSTRAINT session_authority_epoch CHECK (last_crash_epoch >= 0),
    CONSTRAINT session_authority_time CHECK (updated_at_unix > 0)
);

CREATE TABLE w2cpay_schema56_controller.session_ledger_v1 (
    session_id bytea PRIMARY KEY,
    session_key_sha256 bytea NOT NULL,
    external_authority_sha256 bytea NOT NULL REFERENCES
        w2cpay_schema56_controller.session_authority_v1(external_authority_sha256),
    session_kind text NOT NULL,
    session_state text NOT NULL,
    selector_sha256 bytea NOT NULL,
    selector_raw bytea NOT NULL,
    primary_evidence_sha256 bytea NULL,
    primary_evidence_raw bytea NULL,
    stopped_receipt_sha256 bytea NULL,
    crash_owner_id bytea NULL,
    crash_epoch bigint NULL,
	control_sessions_sha256 bytea NULL,
    credential_receipt_sha256 bytea NULL,
    credential_receipt_raw bytea NULL,
    hba_receipt_sha256 bytea NULL,
    hba_receipt_raw bytea NULL,
    opened_at_unix bigint NOT NULL,
    updated_at_unix bigint NOT NULL,
    released_at_unix bigint NULL,
    CONSTRAINT session_ledger_digests CHECK (
        octet_length(session_id) = 32
        AND octet_length(session_key_sha256) = 32
        AND octet_length(external_authority_sha256) = 32
        AND octet_length(selector_sha256) = 32
        AND (primary_evidence_sha256 IS NULL OR octet_length(primary_evidence_sha256) = 32)
        AND (stopped_receipt_sha256 IS NULL OR octet_length(stopped_receipt_sha256) = 32)
        AND (crash_owner_id IS NULL OR octet_length(crash_owner_id) = 32)
		AND (control_sessions_sha256 IS NULL OR octet_length(control_sessions_sha256) = 32)
        AND (credential_receipt_sha256 IS NULL OR octet_length(credential_receipt_sha256) = 32)
        AND (hba_receipt_sha256 IS NULL OR octet_length(hba_receipt_sha256) = 32)
    ),
    CONSTRAINT session_ledger_raw_sizes CHECK (
        octet_length(selector_raw) BETWEEN 1 AND 4096
        AND (primary_evidence_raw IS NULL OR octet_length(primary_evidence_raw) BETWEEN 1 AND 4096)
        AND (credential_receipt_raw IS NULL OR octet_length(credential_receipt_raw) BETWEEN 1 AND 4096)
        AND (hba_receipt_raw IS NULL OR octet_length(hba_receipt_raw) BETWEEN 1 AND 4096)
    ),
    CONSTRAINT session_ledger_pairs CHECK (
        (primary_evidence_sha256 IS NULL) = (primary_evidence_raw IS NULL)
        AND (credential_receipt_sha256 IS NULL) = (credential_receipt_raw IS NULL)
        AND (hba_receipt_sha256 IS NULL) = (hba_receipt_raw IS NULL)
    ),
    CONSTRAINT session_ledger_kind CHECK (session_kind IN ('CHANGE', 'CRASH')),
    CONSTRAINT session_ledger_state CHECK (session_state IN (
        'CHANGE_OPEN', 'CREDENTIALS_FENCED', 'ADMISSION_CLOSED',
        'CHANGE_RELEASED', 'CHANGE_SUPERSEDED',
		'CRASH_RESERVED', 'CRASH_OPEN', 'CRASH_CONTROLS_TERMINATED', 'CRASH_RELEASED', 'CRASH_SUPERSEDED'
    )),
    CONSTRAINT session_ledger_kind_state CHECK (
        (session_kind = 'CHANGE' AND session_state IN (
            'CHANGE_OPEN', 'CREDENTIALS_FENCED', 'ADMISSION_CLOSED',
            'CHANGE_RELEASED', 'CHANGE_SUPERSEDED'
        )) OR
        (session_kind = 'CRASH' AND session_state IN (
			'CRASH_RESERVED', 'CRASH_OPEN', 'CRASH_CONTROLS_TERMINATED', 'CRASH_RELEASED', 'CRASH_SUPERSEDED'
        ))
    ),
    CONSTRAINT session_ledger_crash_fields CHECK (
        (session_kind = 'CHANGE' AND stopped_receipt_sha256 IS NULL
			AND crash_owner_id IS NULL AND crash_epoch IS NULL AND control_sessions_sha256 IS NULL) OR
        (session_kind = 'CRASH' AND stopped_receipt_sha256 IS NOT NULL
			AND crash_owner_id IS NOT NULL AND crash_epoch > 0
			AND (control_sessions_sha256 IS NULL OR session_state IN (
				'CRASH_CONTROLS_TERMINATED', 'CRASH_RELEASED', 'CRASH_SUPERSEDED'
			))
			AND (session_state <> 'CRASH_CONTROLS_TERMINATED' OR control_sessions_sha256 IS NOT NULL))
    ),
    CONSTRAINT session_ledger_primary_evidence CHECK (
        (session_state = 'CRASH_RESERVED' AND primary_evidence_raw IS NULL) OR
        (session_state <> 'CRASH_RESERVED' AND primary_evidence_raw IS NOT NULL)
    ),
    CONSTRAINT session_ledger_stage_evidence CHECK (
        (session_kind = 'CRASH' AND credential_receipt_raw IS NULL AND hba_receipt_raw IS NULL) OR
        (session_kind = 'CHANGE'
            AND (hba_receipt_raw IS NULL OR credential_receipt_raw IS NOT NULL)
            AND (session_state <> 'CREDENTIALS_FENCED' OR credential_receipt_raw IS NOT NULL)
            AND (session_state <> 'ADMISSION_CLOSED' OR hba_receipt_raw IS NOT NULL))
    ),
    CONSTRAINT session_ledger_times CHECK (
        opened_at_unix > 0 AND updated_at_unix >= opened_at_unix
        AND (
            (session_state IN ('CHANGE_RELEASED', 'CHANGE_SUPERSEDED', 'CRASH_RELEASED', 'CRASH_SUPERSEDED')
                AND released_at_unix >= opened_at_unix)
            OR
            (session_state NOT IN ('CHANGE_RELEASED', 'CHANGE_SUPERSEDED', 'CRASH_RELEASED', 'CRASH_SUPERSEDED')
                AND released_at_unix IS NULL)
        )
    )
);

CREATE UNIQUE INDEX session_ledger_crash_epoch_unique
ON w2cpay_schema56_controller.session_ledger_v1(external_authority_sha256, crash_epoch)
WHERE crash_epoch IS NOT NULL;

CREATE FUNCTION w2cpay_schema56_controller.open_change_session_v1(
    new_session_id bytea,
    new_session_key_sha256 bytea,
    expected_external_authority_sha256 bytea,
    new_selector_sha256 bytea,
    new_selector_raw bytea,
    new_lease_evidence_sha256 bytea,
    new_lease_evidence_raw bytea,
    new_opened_at_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    observed_active bytea;
    inserted_id bytea;
BEGIN
    IF octet_length(new_session_id) <> 32
       OR octet_length(new_session_key_sha256) <> 32
       OR octet_length(expected_external_authority_sha256) <> 32
       OR octet_length(new_selector_sha256) <> 32
       OR octet_length(new_selector_raw) NOT BETWEEN 1 AND 4096
       OR octet_length(new_lease_evidence_sha256) <> 32
       OR octet_length(new_lease_evidence_raw) NOT BETWEEN 1 AND 4096
       OR new_opened_at_unix <= 0 THEN
        RETURN false;
    END IF;
    INSERT INTO w2cpay_schema56_controller.session_authority_v1 (
        external_authority_sha256, updated_at_unix
    ) VALUES (expected_external_authority_sha256, new_opened_at_unix)
    ON CONFLICT (external_authority_sha256) DO NOTHING;
    SELECT active_session_id INTO observed_active
    FROM w2cpay_schema56_controller.session_authority_v1
    WHERE external_authority_sha256 = expected_external_authority_sha256
    FOR UPDATE;
    IF observed_active IS NOT NULL THEN
        RETURN false;
    END IF;
    INSERT INTO w2cpay_schema56_controller.session_ledger_v1 (
        session_id, session_key_sha256, external_authority_sha256,
        session_kind, session_state, selector_sha256, selector_raw,
        primary_evidence_sha256, primary_evidence_raw,
        opened_at_unix, updated_at_unix
    ) VALUES (
        new_session_id, new_session_key_sha256, expected_external_authority_sha256,
        'CHANGE', 'CHANGE_OPEN', new_selector_sha256, new_selector_raw,
        new_lease_evidence_sha256, new_lease_evidence_raw,
        new_opened_at_unix, new_opened_at_unix
    ) ON CONFLICT (session_id) DO NOTHING
    RETURNING session_id INTO inserted_id;
    IF inserted_id IS NULL THEN
        RETURN false;
    END IF;
    UPDATE w2cpay_schema56_controller.session_authority_v1
    SET active_session_id = new_session_id,
        updated_at_unix = new_opened_at_unix
    WHERE external_authority_sha256 = expected_external_authority_sha256
      AND active_session_id IS NULL;
    RETURN FOUND;
END
$function$;

CREATE FUNCTION w2cpay_schema56_controller.record_credential_fence_v1(
    expected_session_id bytea,
    expected_session_key_sha256 bytea,
    expected_external_authority_sha256 bytea,
    expected_selector_sha256 bytea,
    expected_lease_evidence_sha256 bytea,
    new_credential_receipt_sha256 bytea,
    new_credential_receipt_raw bytea,
    new_updated_at_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    affected bigint;
BEGIN
    UPDATE w2cpay_schema56_controller.session_ledger_v1 AS session_state
    SET session_state = 'CREDENTIALS_FENCED',
        credential_receipt_sha256 = new_credential_receipt_sha256,
        credential_receipt_raw = new_credential_receipt_raw,
        updated_at_unix = new_updated_at_unix
    FROM w2cpay_schema56_controller.session_authority_v1 AS authority_state
    WHERE session_state.session_id = expected_session_id
      AND session_state.session_key_sha256 = expected_session_key_sha256
      AND session_state.external_authority_sha256 = expected_external_authority_sha256
      AND session_state.selector_sha256 = expected_selector_sha256
      AND session_state.primary_evidence_sha256 = expected_lease_evidence_sha256
      AND session_state.session_kind = 'CHANGE'
      AND session_state.session_state = 'CHANGE_OPEN'
      AND authority_state.external_authority_sha256 = expected_external_authority_sha256
      AND authority_state.active_session_id = expected_session_id
      AND octet_length(new_credential_receipt_sha256) = 32
      AND octet_length(new_credential_receipt_raw) BETWEEN 1 AND 4096
      AND new_updated_at_unix >= session_state.opened_at_unix;
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END
$function$;

CREATE FUNCTION w2cpay_schema56_controller.record_admission_close_v1(
    expected_session_id bytea,
    expected_session_key_sha256 bytea,
    expected_external_authority_sha256 bytea,
    expected_selector_sha256 bytea,
    expected_lease_evidence_sha256 bytea,
    expected_credential_receipt_sha256 bytea,
    new_hba_receipt_sha256 bytea,
    new_hba_receipt_raw bytea,
    new_updated_at_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    affected bigint;
BEGIN
    UPDATE w2cpay_schema56_controller.session_ledger_v1 AS session_state
    SET session_state = 'ADMISSION_CLOSED',
        hba_receipt_sha256 = new_hba_receipt_sha256,
        hba_receipt_raw = new_hba_receipt_raw,
        updated_at_unix = new_updated_at_unix
    FROM w2cpay_schema56_controller.session_authority_v1 AS authority_state
    WHERE session_state.session_id = expected_session_id
      AND session_state.session_key_sha256 = expected_session_key_sha256
      AND session_state.external_authority_sha256 = expected_external_authority_sha256
      AND session_state.selector_sha256 = expected_selector_sha256
      AND session_state.primary_evidence_sha256 = expected_lease_evidence_sha256
      AND session_state.credential_receipt_sha256 = expected_credential_receipt_sha256
      AND session_state.session_kind = 'CHANGE'
      AND session_state.session_state = 'CREDENTIALS_FENCED'
      AND authority_state.external_authority_sha256 = expected_external_authority_sha256
      AND authority_state.active_session_id = expected_session_id
      AND octet_length(new_hba_receipt_sha256) = 32
      AND octet_length(new_hba_receipt_raw) BETWEEN 1 AND 4096
      AND new_updated_at_unix >= session_state.opened_at_unix;
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END
$function$;

CREATE FUNCTION w2cpay_schema56_controller.release_change_session_v1(
    expected_session_id bytea,
    expected_session_key_sha256 bytea,
    expected_external_authority_sha256 bytea,
    new_released_at_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    active_id bytea;
    affected bigint;
BEGIN
    SELECT active_session_id INTO active_id
    FROM w2cpay_schema56_controller.session_authority_v1
    WHERE external_authority_sha256 = expected_external_authority_sha256
    FOR UPDATE;
    IF active_id IS NULL OR active_id <> expected_session_id THEN
        RETURN false;
    END IF;
    UPDATE w2cpay_schema56_controller.session_ledger_v1
    SET session_state = 'CHANGE_RELEASED',
        updated_at_unix = new_released_at_unix,
        released_at_unix = new_released_at_unix
    WHERE session_id = expected_session_id
      AND session_key_sha256 = expected_session_key_sha256
      AND external_authority_sha256 = expected_external_authority_sha256
      AND session_kind = 'CHANGE'
      AND session_state IN ('CHANGE_OPEN', 'CREDENTIALS_FENCED', 'ADMISSION_CLOSED')
      AND new_released_at_unix >= opened_at_unix;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN
        RETURN false;
    END IF;
    UPDATE w2cpay_schema56_controller.session_authority_v1
    SET active_session_id = NULL,
        updated_at_unix = new_released_at_unix
    WHERE external_authority_sha256 = expected_external_authority_sha256
      AND active_session_id = expected_session_id;
    RETURN FOUND;
END
$function$;

CREATE FUNCTION w2cpay_schema56_controller.reserve_crash_session_v1(
    new_session_id bytea,
    new_session_key_sha256 bytea,
    expected_external_authority_sha256 bytea,
    new_selector_sha256 bytea,
    new_selector_raw bytea,
    new_stopped_receipt_sha256 bytea,
    new_crash_owner_id bytea,
    new_opened_at_unix bigint
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    observed_active bytea;
    observed_kind text;
    next_epoch bigint;
    inserted_id bytea;
BEGIN
    IF octet_length(new_session_id) <> 32
       OR octet_length(new_session_key_sha256) <> 32
       OR octet_length(expected_external_authority_sha256) <> 32
       OR octet_length(new_selector_sha256) <> 32
       OR octet_length(new_selector_raw) NOT BETWEEN 1 AND 4096
       OR octet_length(new_stopped_receipt_sha256) <> 32
       OR octet_length(new_crash_owner_id) <> 32
       OR new_opened_at_unix <= 0 THEN
        RETURN 0;
    END IF;
    INSERT INTO w2cpay_schema56_controller.session_authority_v1 (
        external_authority_sha256, updated_at_unix
    ) VALUES (expected_external_authority_sha256, new_opened_at_unix)
    ON CONFLICT (external_authority_sha256) DO NOTHING;
    SELECT active_session_id, last_crash_epoch + 1
    INTO observed_active, next_epoch
    FROM w2cpay_schema56_controller.session_authority_v1
    WHERE external_authority_sha256 = expected_external_authority_sha256
    FOR UPDATE;
    IF next_epoch <= 0 THEN
        RETURN 0;
    END IF;
    INSERT INTO w2cpay_schema56_controller.session_ledger_v1 (
        session_id, session_key_sha256, external_authority_sha256,
        session_kind, session_state, selector_sha256, selector_raw,
        stopped_receipt_sha256, crash_owner_id, crash_epoch,
        opened_at_unix, updated_at_unix
    ) VALUES (
        new_session_id, new_session_key_sha256, expected_external_authority_sha256,
        'CRASH', 'CRASH_RESERVED', new_selector_sha256, new_selector_raw,
        new_stopped_receipt_sha256, new_crash_owner_id, next_epoch,
        new_opened_at_unix, new_opened_at_unix
    ) ON CONFLICT (session_id) DO NOTHING
    RETURNING session_id INTO inserted_id;
    IF inserted_id IS NULL THEN
        RETURN 0;
    END IF;
    IF observed_active IS NOT NULL THEN
        SELECT session_kind INTO observed_kind
        FROM w2cpay_schema56_controller.session_ledger_v1
        WHERE session_id = observed_active
          AND external_authority_sha256 = expected_external_authority_sha256
          AND released_at_unix IS NULL
        FOR UPDATE;
        IF observed_kind IS NULL THEN
            RETURN 0;
        END IF;
        UPDATE w2cpay_schema56_controller.session_ledger_v1
        SET session_state = CASE observed_kind
                WHEN 'CHANGE' THEN 'CHANGE_SUPERSEDED'
                WHEN 'CRASH' THEN 'CRASH_SUPERSEDED'
                ELSE session_state
            END,
            updated_at_unix = new_opened_at_unix,
            released_at_unix = new_opened_at_unix
        WHERE session_id = observed_active
          AND external_authority_sha256 = expected_external_authority_sha256
          AND released_at_unix IS NULL
          AND new_opened_at_unix >= opened_at_unix;
        IF NOT FOUND THEN
            DELETE FROM w2cpay_schema56_controller.session_ledger_v1
            WHERE session_id = new_session_id
              AND session_state = 'CRASH_RESERVED';
            RETURN 0;
        END IF;
    END IF;
    UPDATE w2cpay_schema56_controller.session_authority_v1
    SET active_session_id = new_session_id,
        last_crash_epoch = next_epoch,
        updated_at_unix = new_opened_at_unix
    WHERE external_authority_sha256 = expected_external_authority_sha256;
    RETURN next_epoch;
END
$function$;

CREATE FUNCTION w2cpay_schema56_controller.bind_crash_evidence_v1(
    expected_session_id bytea,
    expected_session_key_sha256 bytea,
    expected_external_authority_sha256 bytea,
    expected_selector_sha256 bytea,
    expected_stopped_receipt_sha256 bytea,
    expected_crash_owner_id bytea,
    expected_crash_epoch bigint,
    new_crash_evidence_sha256 bytea,
    new_crash_evidence_raw bytea,
    new_updated_at_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    affected bigint;
BEGIN
    UPDATE w2cpay_schema56_controller.session_ledger_v1 AS session_state
    SET session_state = 'CRASH_OPEN',
        primary_evidence_sha256 = new_crash_evidence_sha256,
        primary_evidence_raw = new_crash_evidence_raw,
        updated_at_unix = new_updated_at_unix
    FROM w2cpay_schema56_controller.session_authority_v1 AS authority_state
    WHERE session_state.session_id = expected_session_id
      AND session_state.session_key_sha256 = expected_session_key_sha256
      AND session_state.external_authority_sha256 = expected_external_authority_sha256
      AND session_state.selector_sha256 = expected_selector_sha256
      AND session_state.stopped_receipt_sha256 = expected_stopped_receipt_sha256
      AND session_state.crash_owner_id = expected_crash_owner_id
      AND session_state.crash_epoch = expected_crash_epoch
      AND session_state.session_kind = 'CRASH'
      AND session_state.session_state = 'CRASH_RESERVED'
      AND authority_state.external_authority_sha256 = expected_external_authority_sha256
      AND authority_state.active_session_id = expected_session_id
      AND octet_length(new_crash_evidence_sha256) = 32
      AND octet_length(new_crash_evidence_raw) BETWEEN 1 AND 4096
      AND new_updated_at_unix >= session_state.opened_at_unix;
    GET DIAGNOSTICS affected = ROW_COUNT;
    RETURN affected = 1;
END
$function$;

CREATE FUNCTION w2cpay_schema56_controller.record_crash_control_termination_v1(
	expected_session_id bytea,
	expected_session_key_sha256 bytea,
	expected_external_authority_sha256 bytea,
	expected_selector_sha256 bytea,
	expected_crash_evidence_sha256 bytea,
	new_control_sessions_sha256 bytea,
	new_updated_at_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
	affected bigint;
BEGIN
	UPDATE w2cpay_schema56_controller.session_ledger_v1 AS session_state
	SET session_state = 'CRASH_CONTROLS_TERMINATED',
		control_sessions_sha256 = new_control_sessions_sha256,
		updated_at_unix = new_updated_at_unix
	FROM w2cpay_schema56_controller.session_authority_v1 AS authority_state
	WHERE session_state.session_id = expected_session_id
	  AND session_state.session_key_sha256 = expected_session_key_sha256
	  AND session_state.external_authority_sha256 = expected_external_authority_sha256
	  AND session_state.selector_sha256 = expected_selector_sha256
	  AND session_state.primary_evidence_sha256 = expected_crash_evidence_sha256
	  AND session_state.session_kind = 'CRASH'
	  AND session_state.session_state = 'CRASH_OPEN'
	  AND authority_state.external_authority_sha256 = expected_external_authority_sha256
	  AND authority_state.active_session_id = expected_session_id
	  AND octet_length(new_control_sessions_sha256) = 32
	  AND new_updated_at_unix >= session_state.opened_at_unix;
	GET DIAGNOSTICS affected = ROW_COUNT;
	RETURN affected = 1;
END
$function$;

CREATE FUNCTION w2cpay_schema56_controller.release_crash_session_v1(
    expected_session_id bytea,
    expected_session_key_sha256 bytea,
    expected_external_authority_sha256 bytea,
    new_released_at_unix bigint
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    active_id bytea;
    affected bigint;
BEGIN
    SELECT active_session_id INTO active_id
    FROM w2cpay_schema56_controller.session_authority_v1
    WHERE external_authority_sha256 = expected_external_authority_sha256
    FOR UPDATE;
    IF active_id IS NULL OR active_id <> expected_session_id THEN
        RETURN false;
    END IF;
    UPDATE w2cpay_schema56_controller.session_ledger_v1
    SET session_state = 'CRASH_RELEASED',
        updated_at_unix = new_released_at_unix,
        released_at_unix = new_released_at_unix
    WHERE session_id = expected_session_id
      AND session_key_sha256 = expected_session_key_sha256
      AND external_authority_sha256 = expected_external_authority_sha256
      AND session_kind = 'CRASH'
	  AND session_state IN ('CRASH_OPEN', 'CRASH_CONTROLS_TERMINATED')
      AND new_released_at_unix >= opened_at_unix;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN
        RETURN false;
    END IF;
    UPDATE w2cpay_schema56_controller.session_authority_v1
    SET active_session_id = NULL,
        updated_at_unix = new_released_at_unix
    WHERE external_authority_sha256 = expected_external_authority_sha256
      AND active_session_id = expected_session_id;
    RETURN FOUND;
END
$function$;

CREATE FUNCTION w2cpay_schema56_controller.inspect_active_session_v1(
    expected_external_authority_sha256 bytea
) RETURNS TABLE(
    session_id bytea,
    session_key_sha256 bytea,
    session_kind text,
    session_state text,
    selector_raw bytea,
    primary_evidence_raw bytea,
    stopped_receipt_sha256 bytea,
    crash_epoch bigint,
    credential_receipt_raw bytea,
    hba_receipt_raw bytea
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT session_state.session_id,
           session_state.session_key_sha256,
           session_state.session_kind,
           session_state.session_state,
           session_state.selector_raw,
           session_state.primary_evidence_raw,
           session_state.stopped_receipt_sha256,
           session_state.crash_epoch,
           session_state.credential_receipt_raw,
           session_state.hba_receipt_raw
    FROM w2cpay_schema56_controller.session_authority_v1 AS authority_state
    JOIN w2cpay_schema56_controller.session_ledger_v1 AS session_state
      ON session_state.session_id = authority_state.active_session_id
     AND session_state.external_authority_sha256 = authority_state.external_authority_sha256
    WHERE authority_state.external_authority_sha256 = expected_external_authority_sha256
      AND session_state.released_at_unix IS NULL
$function$;

CREATE FUNCTION w2cpay_schema56_controller.resolve_session_v1(
    expected_external_authority_sha256 bytea,
    expected_session_id bytea
) RETURNS TABLE(
    session_id bytea,
    session_key_sha256 bytea,
    session_kind text,
    session_state text,
    selector_raw bytea,
    primary_evidence_raw bytea,
    stopped_receipt_sha256 bytea,
    crash_epoch bigint,
    credential_receipt_raw bytea,
    hba_receipt_raw bytea
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
    SELECT session_state.session_id,
           session_state.session_key_sha256,
           session_state.session_kind,
           session_state.session_state,
           session_state.selector_raw,
           session_state.primary_evidence_raw,
           session_state.stopped_receipt_sha256,
           session_state.crash_epoch,
           session_state.credential_receipt_raw,
           session_state.hba_receipt_raw
    FROM w2cpay_schema56_controller.session_ledger_v1 AS session_state
    WHERE session_state.external_authority_sha256 = expected_external_authority_sha256
      AND session_state.session_id = expected_session_id
$function$;

RESET ROLE;

REVOKE ALL ON TABLE w2cpay_schema56_controller.session_authority_v1 FROM PUBLIC;
REVOKE ALL ON TABLE w2cpay_schema56_controller.session_ledger_v1 FROM PUBLIC;

REVOKE ALL ON FUNCTION w2cpay_schema56_controller.open_change_session_v1(
    bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.record_credential_fence_v1(
    bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.record_admission_close_v1(
    bytea, bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.release_change_session_v1(
    bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.reserve_crash_session_v1(
    bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.bind_crash_evidence_v1(
    bytea, bytea, bytea, bytea, bytea, bytea, bigint, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.record_crash_control_termination_v1(
	bytea, bytea, bytea, bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.release_crash_session_v1(
    bytea, bytea, bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.inspect_active_session_v1(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_schema56_controller.resolve_session_v1(bytea, bytea) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.open_change_session_v1(
    bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.record_credential_fence_v1(
    bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.record_admission_close_v1(
    bytea, bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.release_change_session_v1(
    bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.reserve_crash_session_v1(
    bytea, bytea, bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.bind_crash_evidence_v1(
    bytea, bytea, bytea, bytea, bytea, bytea, bigint, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.record_crash_control_termination_v1(
	bytea, bytea, bytea, bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.release_crash_session_v1(
    bytea, bytea, bytea, bigint
) TO w2cpay_schema56_controller_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.inspect_active_session_v1(bytea)
TO w2cpay_schema56_controller_runtime, w2cpay_schema56_controller_auditor;
GRANT EXECUTE ON FUNCTION w2cpay_schema56_controller.resolve_session_v1(bytea, bytea)
TO w2cpay_schema56_controller_runtime, w2cpay_schema56_controller_auditor;

COMMIT;

\echo 'SCHEMA56_CONTROLLER_SESSION_LEDGER_PROVISIONED|TABLES=2|FUNCTIONS=10|LOGIN_CREATED=0'
