-- TRON finality evidence boundary.
--
-- This migration deliberately does not implement payment matching.  It
-- establishes the database facts that a later matcher/state transition must
-- consume: independently scoped provider groups, generation-fenced probes,
-- immutable attestations, and a database-evaluated quorum decision.
--
-- A discovery Watcher may ask PostgreSQL to evaluate evidence, but it cannot
-- write an attestation.  Each finality collector connects with a distinct
-- LOGIN principal.  SECURITY DEFINER functions derive the collector's one
-- provider group from session_user; no caller can assert its own trust domain.

BEGIN;

-- V1 deliberately disables PostgreSQL two-phase commit.  Otherwise a probe
-- transaction prepared by a collector could outlive credential revocation and
-- later be committed through a delegated SET ROLE path.
DO $assert_finality_two_phase_disabled$
BEGIN
    IF pg_catalog.current_setting(
        'max_prepared_transactions'
    )::integer <> 0 THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality attestation V1 requires max_prepared_transactions=0';
    END IF;
END
$assert_finality_two_phase_disabled$;

DO $bootstrap_finality_attestor_role$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_finality_attestor'
    ) THEN
        CREATE ROLE w2cpay_finality_attestor
            NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
END
$bootstrap_finality_attestor_role$;

ALTER ROLE w2cpay_finality_attestor
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL
    VALID UNTIL 'infinity';
ALTER ROLE w2cpay_finality_attestor RESET ALL;

DO $reset_finality_attestor_database_settings$
DECLARE
    role_setting record;
BEGIN
    FOR role_setting IN
        SELECT database_state.datname
        FROM pg_catalog.pg_db_role_setting AS setting_state
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = setting_state.setrole
        JOIN pg_catalog.pg_database AS database_state
          ON database_state.oid = setting_state.setdatabase
        WHERE role_state.rolname = 'w2cpay_finality_attestor'
          AND setting_state.setdatabase <> 0
    LOOP
        EXECUTE pg_catalog.format(
            'ALTER ROLE w2cpay_finality_attestor IN DATABASE %I RESET ALL',
            role_setting.datname
        );
    END LOOP;
END
$reset_finality_attestor_database_settings$;

ALTER ROLE w2cpay_finality_attestor
    SET search_path = pg_catalog, chain;

-- Preserve only safe, non-SET, inherited memberships to purpose-specific
-- finality collector LOGINs.  A collector identity is bound to exactly one
-- provider group by chain.chain_finality_attestor_principals below.
DO $normalize_finality_attestor_memberships$
DECLARE
    membership record;
BEGIN
    FOR membership IN
        SELECT
            granted.rolname AS granted_role,
            member.rolname AS member_role,
            grantor.rolname AS grantor_role
        FROM pg_catalog.pg_auth_members AS auth_member
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = auth_member.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = auth_member.member
        JOIN pg_catalog.pg_roles AS grantor
          ON grantor.oid = auth_member.grantor
        WHERE (
            granted.rolname = 'w2cpay_finality_attestor'
            OR member.rolname = 'w2cpay_finality_attestor'
            OR grantor.rolname = 'w2cpay_finality_attestor'
        )
          AND NOT (
              granted.rolname = 'w2cpay_finality_attestor'
              AND member.rolname ~
                  '^w2cpay_finality_[a-z0-9_]{1,48}_login$'
              AND member.rolcanlogin
              AND NOT auth_member.admin_option
              AND auth_member.inherit_option
              AND NOT auth_member.set_option
          )
    LOOP
        EXECUTE pg_catalog.format(
            'REVOKE %I FROM %I GRANTED BY %I CASCADE',
            membership.granted_role,
            membership.member_role,
            membership.grantor_role
        );
    END LOOP;
END
$normalize_finality_attestor_memberships$;

-- A pre-created capability must not retain ownership or a direct ACL on an
-- unrelated object.  The sole tolerated shared dependency is CONNECT on this
-- exact database, which provisioning may have installed before migration.
DO $assert_clean_finality_attestor_capability$
DECLARE
    v_role_oid oid;
BEGIN
    SELECT role_state.oid
    INTO v_role_oid
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = 'w2cpay_finality_attestor';

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        WHERE dependency.refclassid =
              'pg_catalog.pg_authid'::regclass
          AND dependency.refobjid = v_role_oid
          AND NOT (
              dependency.dbid = 0
              AND dependency.classid =
                  'pg_catalog.pg_database'::regclass
              AND dependency.objid = (
                  SELECT database_state.oid
                  FROM pg_catalog.pg_database AS database_state
                  WHERE database_state.datname =
                        current_database()
              )
              AND dependency.objsubid = 0
              AND dependency.deptype = 'a'
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database AS database_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(
                database_state.datacl,
                pg_catalog.acldefault(
                    'd',
                    database_state.datdba
                )
            )
        ) AS database_acl
        WHERE database_state.datname = current_database()
          AND database_acl.grantee = v_role_oid
          AND database_acl.privilege_type <> 'CONNECT'
    ) OR (
        EXISTS (
            SELECT 1
            FROM pg_catalog.pg_shdepend AS dependency
            WHERE dependency.refclassid =
                  'pg_catalog.pg_authid'::regclass
              AND dependency.refobjid = v_role_oid
              AND dependency.classid =
                  'pg_catalog.pg_database'::regclass
              AND dependency.objid = (
                  SELECT database_state.oid
                  FROM pg_catalog.pg_database AS database_state
                  WHERE database_state.datname =
                        current_database()
              )
        )
        AND NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_database AS database_state
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(
                    database_state.datacl,
                    pg_catalog.acldefault(
                        'd',
                        database_state.datdba
                    )
                )
            ) AS database_acl
            WHERE database_state.datname = current_database()
              AND database_acl.grantee = v_role_oid
              AND database_acl.privilege_type = 'CONNECT'
        )
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'pre-existing w2cpay_finality_attestor has a residual shared dependency';
    END IF;
END
$assert_clean_finality_attestor_capability$;

SET ROLE w2cpay_table_owner;

-- Refuse to bless legacy "confirmed" facts that have no independent
-- attestation provenance.  The current repository has not implemented that
-- payment path, so a non-empty result requires explicit incident review.
--
-- These locks are intentionally acquired before the read and retained through
-- COMMIT.  SHARE ROW EXCLUSIVE conflicts with every INSERT/UPDATE/DELETE
-- RowExclusiveLock, closing the v24-Watcher race both before this check and
-- until its broad DML grants are revoked below.
LOCK TABLE
    chain.blockchain_transactions,
    payments.payment_allocations
IN SHARE ROW EXCLUSIVE MODE;

DO $assert_legacy_finality_tables_locked$
BEGIN
    IF (
        SELECT count(DISTINCT lock_state.relation)
        FROM pg_catalog.pg_locks AS lock_state
        WHERE lock_state.pid = pg_catalog.pg_backend_pid()
          AND lock_state.locktype = 'relation'
          AND lock_state.mode = 'ShareRowExclusiveLock'
          AND lock_state.granted
          AND lock_state.relation IN (
              'chain.blockchain_transactions'::regclass,
              'payments.payment_allocations'::regclass
          )
    ) <> 2 THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'legacy finality tables are not protected by migration locks';
    END IF;
END
$assert_legacy_finality_tables_locked$;

DO $reject_unproven_legacy_finality$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM chain.blockchain_transactions AS transaction_state
        WHERE transaction_state.finality_status = 'SATISFIED'
           OR transaction_state.confirmation_status = 'CONFIRMED'
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM payments.payment_allocations AS allocation
        WHERE allocation.status = 'CONFIRMED'
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'unproven legacy finality exists; refusing automatic v25 provenance';
    END IF;
END
$reject_unproven_legacy_finality$;

CREATE TABLE chain.chain_provider_groups (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    group_code varchar(40) NOT NULL,
    network varchar(20) NOT NULL,
    chain_id varchar(64) NOT NULL,
    operator_key varchar(80) NOT NULL,
    operator_name varchar(160) NOT NULL,
    trust_domain varchar(120) NOT NULL,
    assurance_type varchar(24) NOT NULL,
    expected_network_identity varchar(128) NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    status_reason_code varchar(64),
    config_version integer NOT NULL DEFAULT 1,
    public_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status_changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_chain_provider_group_code UNIQUE (
        network,
        chain_id,
        group_code
    ),
    CONSTRAINT uq_chain_provider_group_trust UNIQUE (
        network,
        chain_id,
        trust_domain
    ),
    CONSTRAINT uq_chain_provider_group_operator UNIQUE (
        network,
        chain_id,
        operator_key
    ),
    CONSTRAINT uq_chain_provider_group_identity UNIQUE (
        id,
        network,
        chain_id
    ),
    CONSTRAINT ck_chain_provider_group_v1 CHECK (
        network = 'TRON'
        AND chain_id = 'mainnet'
        AND expected_network_identity =
            'TRON/mainnet#7000000/' ||
            '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'
    ),
    CONSTRAINT ck_chain_provider_group_code CHECK (
        group_code = upper(btrim(group_code))
        AND group_code ~ '^[A-Z0-9][A-Z0-9_.:-]{1,39}$'
    ),
    CONSTRAINT ck_chain_provider_group_operator CHECK (
        operator_key = lower(btrim(operator_key))
        AND operator_key ~ '^[a-z0-9][a-z0-9_.:-]{1,79}$'
        AND operator_name = btrim(operator_name)
        AND char_length(operator_name) BETWEEN 1 AND 160
    ),
    CONSTRAINT ck_chain_provider_group_trust CHECK (
        trust_domain = lower(btrim(trust_domain))
        AND char_length(trust_domain) BETWEEN 4 AND 120
        AND trust_domain ~ '^[a-z0-9][a-z0-9.-]*[a-z0-9]$'
        AND trust_domain LIKE '%.%'
        AND trust_domain !~ '\.\.'
        AND trust_domain !~ '(^|\.)-'
        AND trust_domain !~ '-(\.|$)'
        AND trust_domain !~ '(^|\.)[^.]{64,}(\.|$)'
    ),
    CONSTRAINT ck_chain_provider_group_assurance CHECK (
        assurance_type IN ('SELF_HOSTED', 'EXTERNAL_OPERATOR')
    ),
    CONSTRAINT ck_chain_provider_group_status CHECK (
        (status = 'ACTIVE' AND status_reason_code IS NULL)
        OR (
            status IN ('DISABLED', 'QUARANTINED')
            AND status_reason_code IS NOT NULL
            AND status_reason_code ~
                '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
        )
    ),
    CONSTRAINT ck_chain_provider_group_version CHECK (
        config_version >= 1
    ),
    CONSTRAINT ck_chain_provider_group_metadata CHECK (
        jsonb_typeof(public_metadata) = 'object'
        AND pg_column_size(public_metadata) <= 8192
        AND NOT pricing.jsonb_contains_sensitive_key_v1(
            public_metadata
        )
    )
);

CREATE TABLE chain.chain_providers (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    provider_group_id uuid NOT NULL
        REFERENCES chain.chain_provider_groups(id)
        ON DELETE RESTRICT,
    provider_code varchar(40) NOT NULL,
    display_name varchar(120) NOT NULL,
    provider_type varchar(32) NOT NULL,
    purpose varchar(20) NOT NULL,
    priority smallint NOT NULL DEFAULT 100,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    status_reason_code varchar(64),
    config_version integer NOT NULL DEFAULT 1,
    public_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status_changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_chain_provider_code UNIQUE (
        provider_group_id,
        provider_code
    ),
    CONSTRAINT uq_chain_provider_identity_group UNIQUE (
        id,
        provider_group_id
    ),
    CONSTRAINT ck_chain_provider_code CHECK (
        provider_code = upper(btrim(provider_code))
        AND provider_code ~ '^[A-Z0-9][A-Z0-9_.:-]{1,39}$'
    ),
    CONSTRAINT ck_chain_provider_name CHECK (
        display_name = btrim(display_name)
        AND char_length(display_name) BETWEEN 1 AND 120
    ),
    CONSTRAINT ck_chain_provider_type CHECK (
        provider_type IN (
            'TRONGRID',
            'TRON_FULL_NODE',
            'TRON_SOLIDITY_NODE',
            'TRON_HTTP_API'
        )
    ),
    CONSTRAINT ck_chain_provider_purpose CHECK (
        purpose IN ('DISCOVERY', 'FINALITY', 'BOTH')
    ),
    CONSTRAINT ck_chain_provider_priority CHECK (
        priority BETWEEN 0 AND 1000
    ),
    CONSTRAINT ck_chain_provider_status CHECK (
        (status = 'ACTIVE' AND status_reason_code IS NULL)
        OR (
            status IN ('DISABLED', 'QUARANTINED')
            AND status_reason_code IS NOT NULL
            AND status_reason_code ~
                '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
        )
    ),
    CONSTRAINT ck_chain_provider_version CHECK (
        config_version >= 1
    ),
    CONSTRAINT ck_chain_provider_metadata CHECK (
        jsonb_typeof(public_metadata) = 'object'
        AND pg_column_size(public_metadata) <= 8192
        AND NOT pricing.jsonb_contains_sensitive_key_v1(
            public_metadata
        )
    )
);

CREATE TABLE chain.chain_provider_endpoints (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    provider_id uuid NOT NULL
        REFERENCES chain.chain_providers(id)
        ON DELETE RESTRICT,
    endpoint_code varchar(40) NOT NULL,
    host varchar(253) NOT NULL,
    port integer NOT NULL DEFAULT 443,
    -- The Go TRON RPC client owns the method path. V1 therefore permits only
    -- an origin-root base URL and must never persist a method-specific path.
    base_path text NOT NULL DEFAULT '/',
    auth_scheme varchar(24) NOT NULL DEFAULT 'NONE',
    credential_secret_ref text,
    credential_fingerprint_sha256 bytea,
    tls_spki_sha256 bytea,
    priority smallint NOT NULL DEFAULT 100,
    connect_timeout_ms integer NOT NULL DEFAULT 2000,
    request_timeout_ms integer NOT NULL DEFAULT 5000,
    max_response_bytes integer NOT NULL DEFAULT 1048576,
    max_redirects smallint NOT NULL DEFAULT 0,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    status_reason_code varchar(64),
    config_version integer NOT NULL DEFAULT 1,
    public_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status_changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_chain_provider_endpoint_code UNIQUE (
        provider_id,
        endpoint_code
    ),
    CONSTRAINT uq_chain_provider_endpoint_identity UNIQUE (
        id,
        provider_id
    ),
    -- An endpoint authority or credential can belong to only one configured
    -- source.  This is deliberately stricter than per-group uniqueness:
    -- aliases of one backend/credential must never manufacture two votes.
    CONSTRAINT uq_chain_provider_endpoint_authority UNIQUE (
        host,
        port
    ),
    CONSTRAINT uq_chain_provider_endpoint_secret_ref UNIQUE (
        credential_secret_ref
    ),
    CONSTRAINT uq_chain_provider_endpoint_credential_fingerprint UNIQUE (
        credential_fingerprint_sha256
    ),
    CONSTRAINT ck_chain_provider_endpoint_code CHECK (
        endpoint_code = upper(btrim(endpoint_code))
        AND endpoint_code ~ '^[A-Z0-9][A-Z0-9_.:-]{1,39}$'
    ),
    CONSTRAINT ck_chain_provider_endpoint_network CHECK (
        host = lower(btrim(host))
        AND char_length(host) BETWEEN 4 AND 253
        AND host ~ '^[a-z0-9][a-z0-9.-]*[a-z0-9]$'
        AND host LIKE '%.%'
        AND host !~ '\.\.'
        AND host !~ '(^|\.)-'
        AND host !~ '-(\.|$)'
        AND host !~ '(^|\.)[^.]{64,}(\.|$)'
        AND host !~ '^[0-9.]+$'
        AND host !~ '(^|\.)(localhost|local|internal|home|lan)$'
        AND host NOT IN (
            'metadata.google.internal',
            'instance-data.ec2.internal'
        )
        AND port = 443
        AND base_path = '/'
    ),
    CONSTRAINT ck_chain_provider_endpoint_auth CHECK (
        auth_scheme IN (
            'NONE',
            'API_KEY_HEADER',
            'BEARER_TOKEN',
            'HMAC_SHA256'
        )
        AND (
            (
                auth_scheme = 'NONE'
                AND credential_secret_ref IS NULL
                AND credential_fingerprint_sha256 IS NULL
            )
            OR (
                auth_scheme <> 'NONE'
                AND credential_secret_ref IS NOT NULL
                AND credential_fingerprint_sha256 IS NOT NULL
                AND credential_secret_ref = btrim(
                    credential_secret_ref
                )
                AND char_length(credential_secret_ref)
                    BETWEEN 8 AND 255
                AND credential_secret_ref ~
                    '^[a-z][a-z0-9+.-]*://[A-Za-z0-9._~:/@-]+$'
                AND credential_secret_ref !~ '[[:space:]?#&]'
                AND octet_length(
                    credential_fingerprint_sha256
                ) = 32
            )
        )
    ),
    CONSTRAINT ck_chain_provider_endpoint_tls CHECK (
        -- V1 fails closed until the TRON transport implements pin
        -- verification and safe dual-pin rotation.
        tls_spki_sha256 IS NULL
    ),
    CONSTRAINT ck_chain_provider_endpoint_limits CHECK (
        priority BETWEEN 0 AND 1000
        AND connect_timeout_ms BETWEEN 100 AND 10000
        AND request_timeout_ms
            BETWEEN connect_timeout_ms AND 30000
        AND max_response_bytes BETWEEN 1024 AND 4194304
        AND max_redirects = 0
    ),
    CONSTRAINT ck_chain_provider_endpoint_status CHECK (
        (status = 'ACTIVE' AND status_reason_code IS NULL)
        OR (
            status IN ('DISABLED', 'QUARANTINED')
            AND status_reason_code IS NOT NULL
            AND status_reason_code ~
                '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
        )
    ),
    CONSTRAINT ck_chain_provider_endpoint_version CHECK (
        config_version >= 1
    ),
    CONSTRAINT ck_chain_provider_endpoint_metadata CHECK (
        jsonb_typeof(public_metadata) = 'object'
        AND pg_column_size(public_metadata) <= 8192
        AND NOT pricing.jsonb_contains_sensitive_key_v1(
            public_metadata
        )
    )
);

CREATE TABLE chain.chain_finality_policies (
    chain_asset_id uuid PRIMARY KEY
        REFERENCES chain.chain_assets(id)
        ON DELETE RESTRICT,
    policy_version integer NOT NULL DEFAULT 1,
    required_independent_groups smallint NOT NULL DEFAULT 2,
    attestation_max_age_seconds integer NOT NULL DEFAULT 300,
    max_future_skew_seconds integer NOT NULL DEFAULT 30,
    not_found_solidified_margin_blocks integer NOT NULL DEFAULT 0,
    recheck_interval_seconds integer NOT NULL DEFAULT 5,
    failure_threshold smallint NOT NULL DEFAULT 3,
    base_backoff_seconds integer NOT NULL DEFAULT 5,
    max_backoff_seconds integer NOT NULL DEFAULT 300,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_chain_finality_policy_version CHECK (
        policy_version >= 1
    ),
    CONSTRAINT ck_chain_finality_policy_quorum CHECK (
        required_independent_groups BETWEEN 2 AND 5
    ),
    CONSTRAINT ck_chain_finality_policy_times CHECK (
        attestation_max_age_seconds BETWEEN 10 AND 3600
        AND max_future_skew_seconds BETWEEN 0 AND 300
        AND not_found_solidified_margin_blocks BETWEEN 0 AND 1000
        AND recheck_interval_seconds BETWEEN 1 AND 300
        AND failure_threshold BETWEEN 1 AND 20
        AND base_backoff_seconds BETWEEN 1 AND 3600
        AND max_backoff_seconds
            BETWEEN base_backoff_seconds AND 86400
    ),
    CONSTRAINT ck_chain_finality_policy_status CHECK (
        status IN ('ACTIVE', 'DISABLED')
    )
);

CREATE TABLE chain.chain_finality_attestor_principals (
    login_role_name name PRIMARY KEY,
    provider_group_id uuid NOT NULL
        REFERENCES chain.chain_provider_groups(id)
        ON DELETE RESTRICT,
    provider_group_config_version integer NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_finality_attestor_role_name CHECK (
        login_role_name::text ~
            '^w2cpay_finality_[a-z0-9_]{1,48}_login$'
    ),
    CONSTRAINT ck_finality_attestor_version CHECK (
        provider_group_config_version >= 1
    ),
    CONSTRAINT ck_finality_attestor_status CHECK (
        status IN ('ACTIVE', 'DISABLED', 'REVOKED')
    )
);

CREATE TABLE chain.chain_finality_probe_states (
    blockchain_transaction_id uuid NOT NULL
        REFERENCES chain.blockchain_transactions(id)
        ON DELETE RESTRICT,
    provider_group_id uuid NOT NULL
        REFERENCES chain.chain_provider_groups(id)
        ON DELETE RESTRICT,
    policy_version integer NOT NULL,
    provider_group_config_version integer NOT NULL,
    probe_status varchar(24) NOT NULL DEFAULT 'READY',
    next_probe_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    attempt_count integer NOT NULL DEFAULT 0,
    consecutive_failures integer NOT NULL DEFAULT 0,
    lease_owner uuid,
    lease_generation bigint NOT NULL DEFAULT 0,
    lease_expires_at timestamptz,
    leased_principal_name name,
    leased_provider_id uuid,
    leased_provider_config_version integer,
    leased_endpoint_id uuid,
    leased_endpoint_config_version integer,
    last_claimed_at timestamptz,
    last_success_at timestamptz,
    last_failure_at timestamptz,
    last_error_code varchar(64),
    last_latency_ms integer,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (
        blockchain_transaction_id,
        provider_group_id
    ),
    CONSTRAINT fk_finality_probe_provider
        FOREIGN KEY (leased_provider_id, provider_group_id)
        REFERENCES chain.chain_providers(id, provider_group_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_finality_probe_endpoint
        FOREIGN KEY (leased_endpoint_id, leased_provider_id)
        REFERENCES chain.chain_provider_endpoints(id, provider_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_finality_probe_versions CHECK (
        policy_version >= 1
        AND provider_group_config_version >= 1
        AND lease_generation >= 0
    ),
    CONSTRAINT ck_finality_probe_status CHECK (
        probe_status IN (
            'READY',
            'HEALTHY',
            'DEGRADED',
            'CIRCUIT_OPEN',
            'DISABLED',
            'STALE_CONFIG'
        )
    ),
    CONSTRAINT ck_finality_probe_counts CHECK (
        attempt_count BETWEEN 0 AND 1000000
        AND consecutive_failures BETWEEN 0 AND 1000000
    ),
    CONSTRAINT ck_finality_probe_lease CHECK (
        (
            lease_owner IS NULL
            AND lease_expires_at IS NULL
            AND leased_principal_name IS NULL
            AND leased_provider_id IS NULL
            AND leased_provider_config_version IS NULL
            AND leased_endpoint_id IS NULL
            AND leased_endpoint_config_version IS NULL
        )
        OR (
            lease_owner IS NOT NULL
            AND lease_expires_at IS NOT NULL
            AND last_claimed_at IS NOT NULL
            AND lease_expires_at > last_claimed_at
            AND leased_principal_name IS NOT NULL
            AND leased_provider_id IS NOT NULL
            AND leased_provider_config_version IS NOT NULL
            AND leased_provider_config_version >= 1
            AND leased_endpoint_id IS NOT NULL
            AND leased_endpoint_config_version IS NOT NULL
            AND leased_endpoint_config_version >= 1
        )
    ),
    CONSTRAINT ck_finality_probe_error CHECK (
        last_error_code IS NULL
        OR last_error_code ~
            '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
    ),
    CONSTRAINT ck_finality_probe_latency CHECK (
        last_latency_ms IS NULL
        OR last_latency_ms BETWEEN 0 AND 600000
    )
);

CREATE INDEX ix_chain_finality_probe_due
    ON chain.chain_finality_probe_states (
        provider_group_id,
        next_probe_at,
        blockchain_transaction_id
    )
    WHERE probe_status NOT IN ('DISABLED', 'STALE_CONFIG');

CREATE TABLE chain.chain_finality_attestations (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    blockchain_transaction_id uuid NOT NULL
        REFERENCES chain.blockchain_transactions(id)
        ON DELETE RESTRICT,
    provider_group_id uuid NOT NULL,
    provider_group_config_version integer NOT NULL,
    provider_id uuid NOT NULL,
    provider_config_version integer NOT NULL,
    endpoint_id uuid NOT NULL,
    endpoint_config_version integer NOT NULL,
    attestor_principal_name name NOT NULL,
    probe_lease_owner uuid NOT NULL,
    probe_lease_generation bigint NOT NULL,
    operator_key_snapshot varchar(80) NOT NULL,
    trust_domain_snapshot varchar(120) NOT NULL,
    network_identity varchar(128) NOT NULL,
    observation_result varchar(20) NOT NULL,
    provider_head_number bigint NOT NULL,
    provider_head_hash char(64) NOT NULL,
    solidified_head_number bigint NOT NULL,
    solidified_head_hash char(64) NOT NULL,
    transaction_block_number bigint,
    transaction_block_hash char(64),
    block_timestamp timestamptz,
    txid char(64) NOT NULL,
    event_index integer NOT NULL,
    receipt_success boolean,
    transfer_topic bytea,
    token_contract varchar(96),
    token_contract_canonical bytea,
    from_address_canonical bytea,
    to_address_canonical bytea,
    amount_atomic numeric(78,0),
    external_attestation_id_sha256 bytea NOT NULL,
    event_fingerprint_sha256 bytea,
    content_fingerprint_sha256 bytea NOT NULL,
    receipt_digest_sha256 bytea,
    raw_response_sha256 bytea NOT NULL,
    observed_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    valid_until timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_finality_attestation_external_event UNIQUE (
        blockchain_transaction_id,
        provider_group_id,
        external_attestation_id_sha256
    ),
    CONSTRAINT uq_finality_attestation_composite UNIQUE (
        id,
        blockchain_transaction_id,
        provider_group_id
    ),
    CONSTRAINT fk_finality_attestation_provider
        FOREIGN KEY (provider_id, provider_group_id)
        REFERENCES chain.chain_providers(id, provider_group_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_finality_attestation_endpoint
        FOREIGN KEY (endpoint_id, provider_id)
        REFERENCES chain.chain_provider_endpoints(id, provider_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_finality_attestation_versions CHECK (
        provider_group_config_version >= 1
        AND provider_config_version >= 1
        AND endpoint_config_version >= 1
        AND probe_lease_generation >= 1
    ),
    CONSTRAINT ck_finality_attestation_identity CHECK (
        txid ~ '^[0-9a-f]{64}$'
        AND event_index >= 0
        AND event_index <= 2147483647
        AND provider_head_number > 0
        AND provider_head_hash ~ '^[0-9a-f]{64}$'
        AND substring(
                decode(provider_head_hash::text, 'hex')
                FROM 1 FOR 8
            ) = pg_catalog.int8send(provider_head_number)
        AND solidified_head_number > 0
        AND solidified_head_hash ~ '^[0-9a-f]{64}$'
        AND substring(
                decode(solidified_head_hash::text, 'hex')
                FROM 1 FOR 8
            ) = pg_catalog.int8send(solidified_head_number)
        AND provider_head_number >= solidified_head_number
    ),
    CONSTRAINT ck_finality_attestation_result CHECK (
        (
            observation_result = 'PRESENT'
            AND transaction_block_number IS NOT NULL
            AND transaction_block_number > 0
            AND transaction_block_hash IS NOT NULL
            AND transaction_block_hash ~ '^[0-9a-f]{64}$'
            AND substring(
                    decode(transaction_block_hash::text, 'hex')
                    FROM 1 FOR 8
                ) = pg_catalog.int8send(transaction_block_number)
            AND block_timestamp IS NOT NULL
            AND block_timestamp > '1970-01-01 00:00:00+00'
            AND (
                EXTRACT(EPOCH FROM block_timestamp) * 1000
            ) = pg_catalog.trunc(
                EXTRACT(EPOCH FROM block_timestamp) * 1000
            )
            AND observed_at >= block_timestamp
            AND receipt_success IS TRUE
            AND transfer_topic IS NOT NULL
            AND octet_length(transfer_topic) = 32
            AND token_contract IS NOT NULL
            AND token_contract_canonical IS NOT NULL
            AND octet_length(token_contract_canonical) = 21
            AND from_address_canonical IS NOT NULL
            AND octet_length(from_address_canonical) = 21
            AND to_address_canonical IS NOT NULL
            AND octet_length(to_address_canonical) = 21
            AND substring(
                    from_address_canonical FROM 1 FOR 1
                ) = decode('41', 'hex')
            AND substring(
                    to_address_canonical FROM 1 FOR 1
                ) = decode('41', 'hex')
            AND amount_atomic IS NOT NULL
            AND amount_atomic > 0
            AND solidified_head_number >= transaction_block_number
            AND (
                solidified_head_number > transaction_block_number
                OR solidified_head_hash = transaction_block_hash
            )
            AND receipt_digest_sha256 IS NOT NULL
            AND octet_length(receipt_digest_sha256) = 32
            AND event_fingerprint_sha256 IS NOT NULL
            AND octet_length(event_fingerprint_sha256) = 32
        )
        OR (
            observation_result = 'NOT_FOUND'
            AND transaction_block_number IS NULL
            AND transaction_block_hash IS NULL
            AND block_timestamp IS NULL
            AND receipt_success IS NULL
            AND transfer_topic IS NULL
            AND token_contract IS NULL
            AND token_contract_canonical IS NULL
            AND from_address_canonical IS NULL
            AND to_address_canonical IS NULL
            AND amount_atomic IS NULL
            AND receipt_digest_sha256 IS NULL
            AND event_fingerprint_sha256 IS NULL
        )
    ),
    CONSTRAINT ck_finality_attestation_hashes CHECK (
        octet_length(external_attestation_id_sha256) = 32
        AND octet_length(content_fingerprint_sha256) = 32
        AND octet_length(raw_response_sha256) = 32
    ),
    CONSTRAINT ck_finality_attestation_time CHECK (
        valid_until > observed_at
        AND received_at >= observed_at - interval '5 minutes'
    )
);

CREATE INDEX ix_chain_finality_attestation_candidate
    ON chain.chain_finality_attestations (
        blockchain_transaction_id,
        provider_group_id,
        observed_at DESC
    );

CREATE TABLE chain.chain_finality_decisions (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    blockchain_transaction_id uuid NOT NULL UNIQUE
        REFERENCES chain.blockchain_transactions(id)
        ON DELETE RESTRICT,
    policy_version integer NOT NULL,
    required_independent_groups smallint NOT NULL,
    agreed_event_fingerprint_sha256 bytea,
    status varchar(20) NOT NULL DEFAULT 'PENDING',
    reason_code varchar(64),
    decision_version bigint NOT NULL DEFAULT 1,
    decided_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_finality_decision_composite UNIQUE (
        id,
        blockchain_transaction_id
    ),
    CONSTRAINT ck_finality_decision_version CHECK (
        policy_version >= 1
        AND required_independent_groups BETWEEN 2 AND 5
        AND decision_version >= 1
    ),
    CONSTRAINT ck_finality_decision_status CHECK (
        (
            status = 'PENDING'
            AND agreed_event_fingerprint_sha256 IS NULL
            AND reason_code IS NULL
            AND decided_at IS NULL
            AND revoked_at IS NULL
        )
        OR (
            status = 'SATISFIED'
            AND agreed_event_fingerprint_sha256 IS NOT NULL
            AND octet_length(
                agreed_event_fingerprint_sha256
            ) = 32
            AND reason_code IS NULL
            AND decided_at IS NOT NULL
            AND revoked_at IS NULL
        )
        OR (
            status = 'CONFLICT'
            AND agreed_event_fingerprint_sha256 IS NULL
            AND reason_code IS NOT NULL
            AND reason_code ~
                '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
            AND decided_at IS NOT NULL
            AND revoked_at IS NULL
        )
        OR (
            status = 'REVOKED'
            AND reason_code IS NOT NULL
            AND reason_code ~
                '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
            AND decided_at IS NOT NULL
            AND revoked_at IS NOT NULL
        )
    )
);

CREATE TABLE chain.chain_finality_decision_evidence (
    decision_id uuid NOT NULL,
    blockchain_transaction_id uuid NOT NULL,
    provider_group_id uuid NOT NULL,
    attestation_id uuid NOT NULL,
    event_fingerprint_sha256 bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (decision_id, provider_group_id),
    CONSTRAINT uq_finality_decision_attestation UNIQUE (
        attestation_id
    ),
    CONSTRAINT fk_finality_decision_evidence_decision
        FOREIGN KEY (
            decision_id,
            blockchain_transaction_id
        )
        REFERENCES chain.chain_finality_decisions(
            id,
            blockchain_transaction_id
        )
        ON DELETE RESTRICT,
    CONSTRAINT fk_finality_decision_evidence_attestation
        FOREIGN KEY (
            attestation_id,
            blockchain_transaction_id,
            provider_group_id
        )
        REFERENCES chain.chain_finality_attestations(
            id,
            blockchain_transaction_id,
            provider_group_id
        )
        ON DELETE RESTRICT,
    CONSTRAINT ck_finality_decision_evidence_hash CHECK (
        octet_length(event_fingerprint_sha256) = 32
    )
);

ALTER TABLE chain.blockchain_transactions
    ADD COLUMN finality_decision_id uuid,
    ADD CONSTRAINT fk_blockchain_transaction_finality_decision
        FOREIGN KEY (finality_decision_id, id)
        REFERENCES chain.chain_finality_decisions(
            id,
            blockchain_transaction_id
        )
        DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE payments.payment_allocations
    ADD COLUMN finality_decision_id uuid,
    ADD CONSTRAINT fk_payment_allocation_finality_decision
        FOREIGN KEY (
            finality_decision_id,
            blockchain_transaction_id
        )
        REFERENCES chain.chain_finality_decisions(
            id,
            blockchain_transaction_id
        )
        DEFERRABLE INITIALLY DEFERRED;

-- Provider identities and evidence are history, not mutable aliases.
CREATE FUNCTION chain.enforce_chain_finality_config_update_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
AS $function$
BEGIN
    IF TG_TABLE_NAME = 'chain_provider_groups' THEN
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.group_code IS DISTINCT FROM OLD.group_code
           OR NEW.network IS DISTINCT FROM OLD.network
           OR NEW.chain_id IS DISTINCT FROM OLD.chain_id
           OR NEW.operator_key IS DISTINCT FROM OLD.operator_key
           OR NEW.operator_name IS DISTINCT FROM OLD.operator_name
           OR NEW.trust_domain IS DISTINCT FROM OLD.trust_domain
           OR NEW.assurance_type IS DISTINCT FROM OLD.assurance_type
           OR NEW.expected_network_identity IS DISTINCT FROM
              OLD.expected_network_identity
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
        THEN
            RAISE EXCEPTION USING ERRCODE = '23514',
                MESSAGE = 'chain provider group identity is immutable';
        END IF;
    ELSIF TG_TABLE_NAME = 'chain_providers' THEN
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.provider_group_id IS DISTINCT FROM
              OLD.provider_group_id
           OR NEW.provider_code IS DISTINCT FROM OLD.provider_code
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
        THEN
            RAISE EXCEPTION USING ERRCODE = '23514',
                MESSAGE = 'chain provider identity is immutable';
        END IF;
    ELSIF TG_TABLE_NAME = 'chain_provider_endpoints' THEN
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.provider_id IS DISTINCT FROM OLD.provider_id
           OR NEW.endpoint_code IS DISTINCT FROM OLD.endpoint_code
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
        THEN
            RAISE EXCEPTION USING ERRCODE = '23514',
                MESSAGE = 'chain provider endpoint identity is immutable';
        END IF;
    END IF;

    IF NEW.config_version IS DISTINCT FROM
       OLD.config_version + 1
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'chain provider config version must increment once';
    END IF;

    NEW.updated_at := clock_timestamp();
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        NEW.status_changed_at := NEW.updated_at;
    ELSE
        NEW.status_changed_at := OLD.status_changed_at;
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER enforce_chain_provider_group_update
BEFORE UPDATE ON chain.chain_provider_groups
FOR EACH ROW
EXECUTE FUNCTION chain.enforce_chain_finality_config_update_v1();

CREATE TRIGGER enforce_chain_provider_update
BEFORE UPDATE ON chain.chain_providers
FOR EACH ROW
EXECUTE FUNCTION chain.enforce_chain_finality_config_update_v1();

CREATE TRIGGER enforce_chain_provider_endpoint_update
BEFORE UPDATE ON chain.chain_provider_endpoints
FOR EACH ROW
EXECUTE FUNCTION chain.enforce_chain_finality_config_update_v1();

CREATE FUNCTION chain.enforce_chain_finality_policy_update_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
AS $function$
BEGIN
    IF NEW.chain_asset_id IS DISTINCT FROM OLD.chain_asset_id THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'chain finality policy identity is immutable';
    END IF;

    IF NEW.policy_version IS DISTINCT FROM
       OLD.policy_version + 1
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'finality policy version must increment once';
    END IF;

    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END
$function$;

CREATE TRIGGER enforce_chain_finality_policy_update
BEFORE UPDATE ON chain.chain_finality_policies
FOR EACH ROW
EXECUTE FUNCTION chain.enforce_chain_finality_policy_update_v1();

CREATE FUNCTION chain.reject_chain_finality_evidence_mutation_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000',
        MESSAGE = 'chain finality evidence is append-only';
END
$function$;

CREATE TRIGGER reject_finality_attestation_update
BEFORE UPDATE OR DELETE ON chain.chain_finality_attestations
FOR EACH ROW
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_finality_attestation_truncate
BEFORE TRUNCATE ON chain.chain_finality_attestations
FOR EACH STATEMENT
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_finality_decision_evidence_update
BEFORE UPDATE OR DELETE ON chain.chain_finality_decision_evidence
FOR EACH ROW
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_finality_decision_evidence_truncate
BEFORE TRUNCATE ON chain.chain_finality_decision_evidence
FOR EACH STATEMENT
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

-- Only a real LOGIN with the exact inherited, non-SET capability membership
-- may be registered.  Registration is owner-controlled and never exposed to
-- an application runtime.
CREATE FUNCTION chain.validate_finality_attestor_principal_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
AS $function$
DECLARE
    v_role record;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE =
                'finality attestor principal identity cannot be deleted';
    END IF;

    IF TG_OP = 'UPDATE'
       AND (
            NEW.login_role_name IS DISTINCT FROM
                OLD.login_role_name
           OR NEW.provider_group_id IS DISTINCT FROM
              OLD.provider_group_id
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
       )
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE =
                'finality attestor principal identity is immutable';
    END IF;

    IF TG_OP = 'INSERT' AND NEW.status <> 'ACTIVE' THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE =
                'a finality attestor principal must be created ACTIVE';
    END IF;

    -- REVOKED is terminal.  DISABLED identities require a new, separately
    -- reviewed principal rather than an ordinary status flip.  Crucially,
    -- moving an unsafe or already-NOLOGIN identity away from ACTIVE must not
    -- depend on its current runtime-role posture; emergency revocation has to
    -- remain possible after credential or membership compromise.
    IF TG_OP = 'UPDATE'
       AND (
           (OLD.status = 'REVOKED' AND NEW.status <> 'REVOKED')
           OR (OLD.status = 'DISABLED' AND NEW.status = 'ACTIVE')
       )
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE =
                'invalid finality attestor principal status transition';
    END IF;

    -- A terminal or disabled row is also an audit record.  Its historical
    -- provider-group version must not be rewritten during revocation or by a
    -- later no-op update.  Only an identity that remains ACTIVE may advance to
    -- the group's currently validated configuration version.
    IF TG_OP = 'UPDATE'
       AND NEW.status <> 'ACTIVE'
       AND NEW.provider_group_config_version IS DISTINCT FROM
           OLD.provider_group_config_version
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE =
                'inactive finality attestor principal history is immutable';
    END IF;

    IF NEW.status <> 'ACTIVE' THEN
        NEW.updated_at := clock_timestamp();
        RETURN NEW;
    END IF;

    SELECT
        role_state.oid,
        role_state.rolcanlogin,
        role_state.rolinherit,
        role_state.rolsuper,
        role_state.rolcreatedb,
        role_state.rolcreaterole,
        role_state.rolreplication,
        role_state.rolbypassrls
    INTO v_role
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = NEW.login_role_name;

    IF NOT FOUND
       OR NOT v_role.rolcanlogin
       OR NOT v_role.rolinherit
       OR v_role.rolsuper
       OR v_role.rolcreatedb
       OR v_role.rolcreaterole
       OR v_role.rolreplication
       OR v_role.rolbypassrls
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           WHERE membership.member = v_role.oid
             AND granted.rolname = 'w2cpay_finality_attestor'
             AND NOT membership.admin_option
             AND membership.inherit_option
             AND NOT membership.set_option
       )
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           WHERE membership.member = v_role.oid
             AND granted.rolname <>
                 'w2cpay_finality_attestor'
       )
    THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE =
                'unsafe or unscoped finality attestor login role';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM chain.chain_provider_groups AS provider_group
        WHERE provider_group.id = NEW.provider_group_id
          AND provider_group.config_version =
              NEW.provider_group_config_version
          AND provider_group.status = 'ACTIVE'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23503',
            MESSAGE = 'finality attestor group version is stale';
    END IF;

    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END
$function$;

CREATE TRIGGER validate_finality_attestor_principal
BEFORE INSERT OR UPDATE OR DELETE
ON chain.chain_finality_attestor_principals
FOR EACH ROW
EXECUTE FUNCTION chain.validate_finality_attestor_principal_v1();

CREATE TRIGGER reject_finality_attestor_principal_truncate
BEFORE TRUNCATE ON chain.chain_finality_attestor_principals
FOR EACH STATEMENT
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

-- Byte-for-byte implementation of the Go transferEventFingerprint V1
-- contract.  Each field has a four-byte big-endian length prefix.  Integers
-- and the uint256 amount are big-endian; hashes and canonical addresses are
-- raw bytes.  The immutable checkpoint domain-separates the intended Mainnet;
-- the adapter must still prove that checkpoint independently for each
-- provider before it is allowed to attest.
CREATE FUNCTION chain.compute_tron_usdt_transfer_event_fingerprint_v1(
    p_txid varchar,
    p_event_index integer,
    p_block_number bigint,
    p_block_hash varchar,
    p_block_timestamp timestamptz,
    p_contract_canonical bytea,
    p_from_address_canonical bytea,
    p_to_address_canonical bytea,
    p_amount_atomic numeric
)
RETURNS bytea
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
AS $function$
DECLARE
    v_payload bytea := ''::bytea;
    v_field bytea;
    v_amount numeric;
    v_amount_hex text := '';
    v_amount_bytes bytea;
    v_timestamp_ms numeric;
    v_hex_digits constant text := '0123456789abcdef';
BEGIN
    v_timestamp_ms :=
        EXTRACT(EPOCH FROM p_block_timestamp) * 1000;

    IF p_txid IS NULL
       OR p_txid !~ '^[0-9a-f]{64}$'
       OR p_event_index IS NULL
       OR p_event_index < 0
       OR p_event_index > 2147483647
       OR p_block_number IS NULL
       OR p_block_number <= 0
       OR p_block_hash IS NULL
       OR p_block_hash !~ '^[0-9a-f]{64}$'
       OR substring(
              pg_catalog.decode(p_block_hash, 'hex')
              FROM 1 FOR 8
          ) <> pg_catalog.int8send(p_block_number)
       OR p_block_timestamp IS NULL
       OR p_block_timestamp <= '1970-01-01 00:00:00+00'
       OR v_timestamp_ms <> pg_catalog.trunc(v_timestamp_ms)
       OR v_timestamp_ms > 9223372036854775807
       OR p_contract_canonical IS NULL
       OR p_contract_canonical <>
          pg_catalog.decode(
              '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
              'hex'
          )
       OR pg_catalog.octet_length(p_from_address_canonical) <> 21
       OR pg_catalog.octet_length(p_to_address_canonical) <> 21
       OR substring(
              p_from_address_canonical FROM 1 FOR 1
          ) <> pg_catalog.decode('41', 'hex')
       OR substring(
              p_to_address_canonical FROM 1 FOR 1
          ) <> pg_catalog.decode('41', 'hex')
       OR p_amount_atomic IS NULL
       OR p_amount_atomic <= 0
       OR p_amount_atomic <> pg_catalog.trunc(p_amount_atomic)
       OR p_amount_atomic >=
          115792089237316195423570985008687907853269984665640564039457584007913129639936
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE =
                'invalid canonical TRON USDT transfer fingerprint input';
    END IF;

    v_amount := p_amount_atomic;
    WHILE v_amount > 0 LOOP
        v_amount_hex :=
            pg_catalog.substring(
                v_hex_digits,
                pg_catalog.mod(v_amount, 16)::integer + 1,
                1
            ) || v_amount_hex;
        v_amount := pg_catalog.trunc(v_amount / 16);
    END LOOP;
    v_amount_bytes := pg_catalog.decode(
        pg_catalog.lpad(v_amount_hex, 64, '0'),
        'hex'
    );

    v_field := pg_catalog.convert_to(
        'w2cpay-tron-usdt-transfer-event-v1',
        'UTF8'
    );
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := pg_catalog.convert_to('TRON', 'UTF8');
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := pg_catalog.convert_to('mainnet', 'UTF8');
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := pg_catalog.convert_to(
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
        'UTF8'
    );
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := pg_catalog.decode(p_txid, 'hex');
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := pg_catalog.int4send(p_event_index);
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := pg_catalog.int8send(p_block_number);
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := pg_catalog.decode(p_block_hash, 'hex');
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := pg_catalog.int8send(v_timestamp_ms::bigint);
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := pg_catalog.convert_to('SUCCESS', 'UTF8');
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := pg_catalog.decode(
        'ddf252ad1be2c89b69c2b068fc378daa' ||
        '952ba7f163c4a11628f55a4df523b3ef',
        'hex'
    );
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := p_contract_canonical;
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := p_from_address_canonical;
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := p_to_address_canonical;
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;
    v_field := v_amount_bytes;
    v_payload := v_payload
        || pg_catalog.int4send(pg_catalog.octet_length(v_field))
        || v_field;

    RETURN public.digest(v_payload, 'sha256');
END
$function$;

CREATE FUNCTION chain.claim_chain_finality_probes_v1(
    p_lease_owner uuid,
    p_lease_seconds integer,
    p_limit integer
)
RETURNS TABLE (
    result_blockchain_transaction_id uuid,
    result_provider_group_id uuid,
    result_provider_group_config_version integer,
    result_trust_domain varchar,
    result_provider_id uuid,
    result_provider_config_version integer,
    result_endpoint_id uuid,
    result_endpoint_config_version integer,
    result_endpoint_url text,
    result_connect_timeout_ms integer,
    result_request_timeout_ms integer,
    result_max_response_bytes integer,
    result_max_redirects smallint,
    result_auth_scheme varchar,
    result_credential_secret_ref text,
    result_credential_fingerprint_sha256 bytea,
    result_policy_version integer,
    result_attestation_max_age_seconds integer,
    result_max_future_skew_seconds integer,
    result_not_found_solidified_margin_blocks integer,
    result_network varchar,
    result_chain_id varchar,
    result_expected_network_identity varchar,
    result_txid varchar,
    result_event_index integer,
    result_block_number bigint,
    result_block_hash varchar,
    result_block_timestamp timestamptz,
    result_token_contract varchar,
    result_token_contract_canonical bytea,
    result_from_address_canonical bytea,
    result_to_address_canonical bytea,
    result_amount_atomic numeric,
    result_lease_generation bigint,
    result_lease_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pricing, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_group_id uuid;
    v_group_version integer;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_finality_attestor',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'finality attestor runtime role required';
    END IF;

    IF p_lease_owner IS NULL
       OR p_lease_owner =
          '00000000-0000-0000-0000-000000000000'::uuid
       OR p_lease_seconds IS NULL
       OR p_lease_seconds NOT BETWEEN 5 AND 300
       OR p_limit IS NULL
       OR p_limit NOT BETWEEN 1 AND 100
    THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'invalid finality probe claim parameters';
    END IF;

    SELECT
        principal.provider_group_id,
        principal.provider_group_config_version
    INTO
        v_group_id,
        v_group_version
    FROM chain.chain_finality_attestor_principals AS principal
    JOIN chain.chain_provider_groups AS provider_group
      ON provider_group.id = principal.provider_group_id
    WHERE principal.login_role_name = session_user
      AND principal.status = 'ACTIVE'
      AND provider_group.status = 'ACTIVE'
      AND provider_group.config_version =
          principal.provider_group_config_version;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE =
                'session identity has no active finality provider group';
    END IF;

    RETURN QUERY
    WITH due_probe AS MATERIALIZED (
        SELECT
            probe.blockchain_transaction_id,
            probe.provider_group_id,
            selected_provider.provider_id,
            selected_provider.provider_config_version,
            selected_provider.endpoint_id,
            selected_provider.endpoint_config_version
        FROM chain.chain_finality_probe_states AS probe
        JOIN chain.blockchain_transactions AS transaction_state
          ON transaction_state.id =
             probe.blockchain_transaction_id
        JOIN chain.chain_assets AS chain_asset
          ON chain_asset.id = transaction_state.chain_asset_id
        JOIN chain.chain_finality_policies AS policy
          ON policy.chain_asset_id = chain_asset.id
        JOIN chain.chain_provider_groups AS provider_group
          ON provider_group.id = probe.provider_group_id
        CROSS JOIN LATERAL (
            SELECT
                provider.id AS provider_id,
                provider.config_version AS provider_config_version,
                endpoint.id AS endpoint_id,
                endpoint.config_version AS endpoint_config_version
            FROM chain.chain_providers AS provider
            JOIN chain.chain_provider_endpoints AS endpoint
              ON endpoint.provider_id = provider.id
            WHERE provider.provider_group_id =
                  probe.provider_group_id
              AND provider.status = 'ACTIVE'
              AND provider.purpose IN ('FINALITY', 'BOTH')
              AND endpoint.status = 'ACTIVE'
            ORDER BY
                provider.priority DESC,
                endpoint.priority DESC,
                provider.id,
                endpoint.id
            LIMIT 1
        ) AS selected_provider
        WHERE probe.provider_group_id = v_group_id
          AND probe.provider_group_config_version =
              v_group_version
          AND probe.policy_version = policy.policy_version
          AND probe.probe_status NOT IN (
              'DISABLED',
              'STALE_CONFIG'
          )
          AND probe.next_probe_at <= v_now
          AND (
              probe.lease_owner IS NULL
              OR probe.lease_expires_at <= v_now
          )
          AND probe.lease_generation < 9223372036854775807
          AND provider_group.status = 'ACTIVE'
          AND provider_group.config_version = v_group_version
          AND policy.status = 'ACTIVE'
          AND transaction_state.transaction_status = 'SUCCESS'
          AND transaction_state.finality_status = 'PENDING'
          AND chain_asset.network = 'TRON'
          AND chain_asset.chain_id = 'mainnet'
          AND chain_asset.asset_code = 'USDT'
          AND chain_asset.token_standard = 'TRC20'
          AND chain_asset.contract_address =
              'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
          AND chain_asset.contract_address_canonical =
              decode(
                  '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
                  'hex'
              )
          AND chain_asset.decimals = 6
          AND chain_asset.finality_policy = 'SOLIDIFIED'
          AND chain_asset.status = 'ACTIVE'
        ORDER BY
            probe.next_probe_at,
            probe.blockchain_transaction_id
        FOR UPDATE OF probe SKIP LOCKED
        LIMIT p_limit
    ),
    leased_probe AS (
        UPDATE chain.chain_finality_probe_states AS probe
        SET lease_owner = p_lease_owner,
            lease_generation = probe.lease_generation + 1,
            lease_expires_at =
                v_now + pg_catalog.make_interval(
                    secs => p_lease_seconds
                ),
            leased_principal_name = session_user,
            leased_provider_id = due_probe.provider_id,
            leased_provider_config_version =
                due_probe.provider_config_version,
            leased_endpoint_id = due_probe.endpoint_id,
            leased_endpoint_config_version =
                due_probe.endpoint_config_version,
            last_claimed_at = v_now,
            attempt_count = least(
                probe.attempt_count + 1,
                1000000
            ),
            updated_at = v_now
        FROM due_probe
        WHERE probe.blockchain_transaction_id =
              due_probe.blockchain_transaction_id
          AND probe.provider_group_id =
              due_probe.provider_group_id
        RETURNING
            probe.blockchain_transaction_id,
            probe.provider_group_id,
            probe.policy_version,
            probe.provider_group_config_version,
            probe.leased_provider_id,
            probe.leased_provider_config_version,
            probe.leased_endpoint_id,
            probe.leased_endpoint_config_version,
            probe.lease_generation,
            probe.lease_expires_at
    )
    SELECT
        transaction_state.id,
        provider_group.id,
        leased_probe.provider_group_config_version,
        provider_group.trust_domain,
        provider.id,
        leased_probe.leased_provider_config_version,
        endpoint.id,
        leased_probe.leased_endpoint_config_version,
        'https://' || endpoint.host || endpoint.base_path,
        endpoint.connect_timeout_ms,
        endpoint.request_timeout_ms,
        endpoint.max_response_bytes,
        endpoint.max_redirects,
        endpoint.auth_scheme,
        endpoint.credential_secret_ref,
        endpoint.credential_fingerprint_sha256,
        policy.policy_version,
        policy.attestation_max_age_seconds,
        policy.max_future_skew_seconds,
        policy.not_found_solidified_margin_blocks,
        chain_asset.network,
        chain_asset.chain_id,
        provider_group.expected_network_identity,
        transaction_state.txid::varchar,
        transaction_state.event_index,
        transaction_state.block_number,
        transaction_state.block_hash,
        transaction_state.block_timestamp,
        transaction_state.token_contract,
        chain_asset.contract_address_canonical,
        transaction_state.from_address_canonical,
        transaction_state.to_address_canonical,
        transaction_state.amount_atomic,
        leased_probe.lease_generation,
        leased_probe.lease_expires_at
    FROM leased_probe
    JOIN chain.blockchain_transactions AS transaction_state
      ON transaction_state.id =
         leased_probe.blockchain_transaction_id
    JOIN chain.chain_assets AS chain_asset
      ON chain_asset.id = transaction_state.chain_asset_id
    JOIN chain.chain_finality_policies AS policy
      ON policy.chain_asset_id = chain_asset.id
    JOIN chain.chain_provider_groups AS provider_group
      ON provider_group.id = leased_probe.provider_group_id
    JOIN chain.chain_providers AS provider
      ON provider.id = leased_probe.leased_provider_id
    JOIN chain.chain_provider_endpoints AS endpoint
      ON endpoint.id = leased_probe.leased_endpoint_id
    ORDER BY transaction_state.id;
END
$function$;

CREATE FUNCTION chain.ingest_chain_finality_attestation_v1(
    p_blockchain_transaction_id uuid,
    p_expected_policy_version integer,
    p_lease_owner uuid,
    p_lease_generation bigint,
    p_external_attestation_id varchar,
    p_observation_result varchar,
    p_network_identity varchar,
    p_provider_head_number bigint,
    p_provider_head_hash varchar,
    p_solidified_head_number bigint,
    p_solidified_head_hash varchar,
    p_transaction_block_number bigint,
    p_transaction_block_hash varchar,
    p_block_timestamp timestamptz,
    p_txid varchar,
    p_event_index integer,
    p_receipt_success boolean,
    p_transfer_topic bytea,
    p_token_contract varchar,
    p_token_contract_canonical bytea,
    p_from_address_canonical bytea,
    p_to_address_canonical bytea,
    p_amount_atomic numeric,
    p_receipt_digest_sha256 bytea,
    p_raw_response_sha256 bytea,
    p_observed_at timestamptz
)
RETURNS TABLE (
    result_status text,
    result_attestation_id uuid,
    result_event_fingerprint_sha256 bytea
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pricing, pg_temp
SET row_security = on
SET TimeZone = 'UTC'
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_principal record;
    v_probe record;
    v_transaction record;
    v_asset record;
    v_policy record;
    v_current_group record;
    v_provider record;
    v_endpoint record;
    v_external_id_hash bytea;
    v_event_hash bytea;
    v_content_hash bytea;
    v_existing record;
    v_attestation_id uuid;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_finality_attestor',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'finality attestor runtime role required';
    END IF;

    IF p_blockchain_transaction_id IS NULL
       OR p_expected_policy_version IS NULL
       OR p_expected_policy_version < 1
       OR p_lease_owner IS NULL
       OR p_lease_generation IS NULL
       OR p_lease_generation < 1
       OR p_external_attestation_id IS NULL
       OR p_external_attestation_id <> btrim(
           p_external_attestation_id
       )
       OR char_length(p_external_attestation_id)
          NOT BETWEEN 1 AND 255
       OR p_external_attestation_id ~ '[[:cntrl:]]'
       OR p_observation_result IS NULL
       OR p_observation_result NOT IN ('PRESENT', 'NOT_FOUND')
       OR p_network_identity IS NULL
       OR p_provider_head_number IS NULL
       OR p_provider_head_number <= 0
       OR p_provider_head_hash IS NULL
       OR p_provider_head_hash !~ '^[0-9a-f]{64}$'
       OR substring(
              decode(p_provider_head_hash, 'hex')
              FROM 1 FOR 8
          ) <> pg_catalog.int8send(p_provider_head_number)
       OR p_solidified_head_number IS NULL
       OR p_solidified_head_number <= 0
       OR p_solidified_head_hash IS NULL
       OR p_solidified_head_hash !~ '^[0-9a-f]{64}$'
       OR substring(
              decode(p_solidified_head_hash, 'hex')
              FROM 1 FOR 8
          ) <> pg_catalog.int8send(p_solidified_head_number)
       OR p_provider_head_number < p_solidified_head_number
       OR p_txid IS NULL
       OR p_txid !~ '^[0-9a-f]{64}$'
       OR p_event_index IS NULL
       OR p_event_index < 0
       OR p_event_index > 2147483647
       OR p_raw_response_sha256 IS NULL
       OR octet_length(p_raw_response_sha256) <> 32
       OR p_observed_at IS NULL
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            NULL::uuid,
            NULL::bytea;
        RETURN;
    END IF;

    SELECT
        principal.provider_group_id,
        principal.provider_group_config_version,
        provider_group.operator_key,
        provider_group.trust_domain,
        provider_group.expected_network_identity,
        provider_group.status AS group_status,
        provider_group.config_version AS group_config_version
    INTO v_principal
    FROM chain.chain_finality_attestor_principals AS principal
    JOIN chain.chain_provider_groups AS provider_group
      ON provider_group.id = principal.provider_group_id
    WHERE principal.login_role_name = session_user
      AND principal.status = 'ACTIVE';

    IF NOT FOUND
       OR v_principal.group_status <> 'ACTIVE'
       OR v_principal.group_config_version IS DISTINCT FROM
          v_principal.provider_group_config_version
       OR p_network_identity IS DISTINCT FROM
          v_principal.expected_network_identity
    THEN
        RETURN QUERY SELECT
            'STALE_IDENTITY'::text,
            NULL::uuid,
            NULL::bytea;
        RETURN;
    END IF;

    -- Lock order: Transaction first, then its per-group probe.  The decision
    -- evaluator also starts with Transaction, so no reverse path exists.
    SELECT *
    INTO v_transaction
    FROM chain.blockchain_transactions AS transaction_state
    WHERE transaction_state.id =
          p_blockchain_transaction_id
    FOR KEY SHARE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            'NOT_FOUND'::text,
            NULL::uuid,
            NULL::bytea;
        RETURN;
    END IF;

    SELECT *
    INTO v_probe
    FROM chain.chain_finality_probe_states AS probe
    WHERE probe.blockchain_transaction_id =
          p_blockchain_transaction_id
      AND probe.provider_group_id =
          v_principal.provider_group_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_probe.policy_version IS DISTINCT FROM
          p_expected_policy_version
       OR v_probe.provider_group_config_version IS DISTINCT FROM
          v_principal.provider_group_config_version
    THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            NULL::uuid,
            NULL::bytea;
        RETURN;
    END IF;

    IF v_probe.lease_owner IS DISTINCT FROM p_lease_owner
       OR v_probe.lease_generation IS DISTINCT FROM
          p_lease_generation
       OR v_probe.lease_expires_at IS NULL
       OR v_probe.lease_expires_at <= v_now
       OR v_probe.leased_principal_name IS DISTINCT FROM
          session_user::name
    THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            NULL::uuid,
            NULL::bytea;
        RETURN;
    END IF;

    SELECT *
    INTO v_asset
    FROM chain.chain_assets AS chain_asset
    WHERE chain_asset.id = v_transaction.chain_asset_id;

    SELECT *
    INTO v_policy
    FROM chain.chain_finality_policies AS policy
    WHERE policy.chain_asset_id = v_asset.id
    FOR SHARE;

    SELECT *
    INTO v_current_group
    FROM chain.chain_provider_groups AS provider_group
    WHERE provider_group.id = v_principal.provider_group_id
    FOR SHARE;

    SELECT *
    INTO v_provider
    FROM chain.chain_providers AS provider
    WHERE provider.id = v_probe.leased_provider_id
      AND provider.provider_group_id =
          v_principal.provider_group_id
    FOR SHARE;

    SELECT *
    INTO v_endpoint
    FROM chain.chain_provider_endpoints AS endpoint
    WHERE endpoint.id = v_probe.leased_endpoint_id
      AND endpoint.provider_id = v_provider.id
    FOR SHARE;

    -- All blocking locks that protect the lease/config snapshot are now held.
    -- Never authorize with the function-entry clock after waiting.
    v_now := clock_timestamp();

    IF v_probe.lease_owner IS DISTINCT FROM p_lease_owner
       OR v_probe.lease_generation IS DISTINCT FROM
          p_lease_generation
       OR v_probe.lease_expires_at IS NULL
       OR v_probe.lease_expires_at <= v_now
       OR v_probe.leased_principal_name IS DISTINCT FROM
          session_user::name
    THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            NULL::uuid,
            NULL::bytea;
        RETURN;
    END IF;

    IF v_asset.id IS NULL
       OR v_policy.chain_asset_id IS NULL
       OR v_current_group.id IS NULL
       OR v_provider.id IS NULL
       OR v_endpoint.id IS NULL
       OR v_transaction.network <> 'TRON'
       OR p_txid IS DISTINCT FROM v_transaction.txid::varchar
       OR p_event_index IS DISTINCT FROM v_transaction.event_index
       OR v_transaction.txid !~ '^[0-9a-f]{64}$'
       OR v_transaction.block_hash !~ '^[0-9a-f]{64}$'
       OR v_transaction.block_number <= 0
       OR substring(
              decode(v_transaction.block_hash, 'hex')
              FROM 1 FOR 8
          ) <> pg_catalog.int8send(v_transaction.block_number)
       OR v_transaction.event_index < 0
       OR v_transaction.event_index > 2147483647
       OR v_transaction.block_timestamp <=
          '1970-01-01 00:00:00+00'
       OR (
              EXTRACT(EPOCH FROM v_transaction.block_timestamp) * 1000
          ) <> pg_catalog.trunc(
              EXTRACT(EPOCH FROM v_transaction.block_timestamp) * 1000
          )
       OR v_transaction.token_contract <>
          'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
       OR octet_length(
              v_transaction.from_address_canonical
          ) <> 21
       OR octet_length(
              v_transaction.to_address_canonical
          ) <> 21
       OR substring(
              v_transaction.from_address_canonical FROM 1 FOR 1
          ) <> decode('41', 'hex')
       OR substring(
              v_transaction.to_address_canonical FROM 1 FOR 1
          ) <> decode('41', 'hex')
       OR v_transaction.amount_atomic <= 0
       OR v_transaction.amount_atomic >=
          115792089237316195423570985008687907853269984665640564039457584007913129639936
       OR v_transaction.transaction_status <> 'SUCCESS'
       OR v_transaction.finality_status <> 'PENDING'
       OR v_asset.network <> 'TRON'
       OR v_asset.chain_id <> 'mainnet'
       OR v_asset.asset_code <> 'USDT'
       OR v_asset.token_standard <> 'TRC20'
       OR v_asset.contract_address <>
          'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
       OR v_asset.contract_address_canonical <>
          decode(
              '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
              'hex'
          )
       OR v_asset.decimals <> 6
       OR v_asset.finality_policy <> 'SOLIDIFIED'
       OR v_asset.status <> 'ACTIVE'
       OR v_current_group.status <> 'ACTIVE'
       OR v_current_group.config_version IS DISTINCT FROM
          v_principal.provider_group_config_version
       OR v_current_group.expected_network_identity IS DISTINCT FROM
          p_network_identity
       OR v_policy.policy_version IS DISTINCT FROM
          p_expected_policy_version
       OR v_policy.status <> 'ACTIVE'
       OR v_provider.status <> 'ACTIVE'
       OR v_provider.purpose NOT IN ('FINALITY', 'BOTH')
       OR v_provider.config_version IS DISTINCT FROM
          v_probe.leased_provider_config_version
       OR v_endpoint.status <> 'ACTIVE'
       OR v_endpoint.config_version IS DISTINCT FROM
          v_probe.leased_endpoint_config_version
    THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            NULL::uuid,
            NULL::bytea;
        RETURN;
    END IF;

    IF p_observed_at < v_now -
       pg_catalog.make_interval(
           secs => v_policy.attestation_max_age_seconds
       )
       OR p_observed_at > v_now +
          pg_catalog.make_interval(
              secs => v_policy.max_future_skew_seconds
          )
    THEN
        RETURN QUERY SELECT
            'STALE_OBSERVATION'::text,
            NULL::uuid,
            NULL::bytea;
        RETURN;
    END IF;

    IF p_observation_result = 'PRESENT' THEN
        IF p_transaction_block_number IS NULL
           OR p_transaction_block_number <= 0
           OR p_transaction_block_hash IS NULL
           OR p_transaction_block_hash !~ '^[0-9a-f]{64}$'
           OR substring(
                  decode(p_transaction_block_hash, 'hex')
                  FROM 1 FOR 8
              ) <> pg_catalog.int8send(p_transaction_block_number)
           OR p_block_timestamp IS NULL
           OR p_block_timestamp <= '1970-01-01 00:00:00+00'
           OR (
                  EXTRACT(EPOCH FROM p_block_timestamp) * 1000
              ) <> pg_catalog.trunc(
              EXTRACT(EPOCH FROM p_block_timestamp) * 1000
              )
           OR p_observed_at < p_block_timestamp
           OR p_receipt_success IS DISTINCT FROM true
           OR p_transfer_topic IS NULL
           OR p_transfer_topic <>
              decode(
                  'ddf252ad1be2c89b69c2b068fc378daa' ||
                  '952ba7f163c4a11628f55a4df523b3ef',
                  'hex'
              )
           OR p_token_contract IS NULL
           OR p_token_contract <>
              'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
           OR p_token_contract_canonical IS NULL
           OR p_token_contract_canonical <>
              v_asset.contract_address_canonical
           OR octet_length(p_from_address_canonical) <> 21
           OR octet_length(p_to_address_canonical) <> 21
           OR substring(
                  p_from_address_canonical FROM 1 FOR 1
              ) <> decode('41', 'hex')
           OR substring(
                  p_to_address_canonical FROM 1 FOR 1
              ) <> decode('41', 'hex')
           OR p_amount_atomic IS NULL
           OR p_amount_atomic <= 0
           OR p_amount_atomic <> trunc(p_amount_atomic)
           OR p_amount_atomic >=
              115792089237316195423570985008687907853269984665640564039457584007913129639936
           OR p_solidified_head_number <
              p_transaction_block_number
           OR (
                  p_solidified_head_number =
                      p_transaction_block_number
                  AND p_solidified_head_hash <>
                      p_transaction_block_hash
              )
           OR p_receipt_digest_sha256 IS NULL
           OR octet_length(p_receipt_digest_sha256) <> 32
        THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                NULL::uuid,
                NULL::bytea;
            RETURN;
        END IF;

        v_event_hash :=
            chain.compute_tron_usdt_transfer_event_fingerprint_v1(
                p_txid,
                p_event_index,
                p_transaction_block_number,
                p_transaction_block_hash,
                p_block_timestamp,
                p_token_contract_canonical,
                p_from_address_canonical,
                p_to_address_canonical,
                p_amount_atomic
            );
    ELSE
        IF p_transaction_block_number IS NOT NULL
           OR p_transaction_block_hash IS NOT NULL
           OR p_block_timestamp IS NOT NULL
           OR p_receipt_success IS NOT NULL
           OR p_transfer_topic IS NOT NULL
           OR p_token_contract IS NOT NULL
           OR p_token_contract_canonical IS NOT NULL
           OR p_from_address_canonical IS NOT NULL
           OR p_to_address_canonical IS NOT NULL
           OR p_amount_atomic IS NOT NULL
           OR p_receipt_digest_sha256 IS NOT NULL
        THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                NULL::uuid,
                NULL::bytea;
            RETURN;
        END IF;
        v_event_hash := NULL;
    END IF;

    v_external_id_hash := public.digest(
        pg_catalog.convert_to(
            p_external_attestation_id,
            'UTF8'
        ),
        'sha256'
    );
    v_content_hash := public.digest(
        pg_catalog.convert_to(
            pg_catalog.jsonb_build_array(
                p_observation_result,
                p_network_identity,
                p_provider_head_number,
                p_provider_head_hash,
                p_solidified_head_number,
                p_solidified_head_hash,
                pg_catalog.encode(
                    COALESCE(v_event_hash, ''::bytea),
                    'hex'
                ),
                pg_catalog.encode(
                    COALESCE(
                        p_receipt_digest_sha256,
                        ''::bytea
                    ),
                    'hex'
                ),
                pg_catalog.encode(
                    p_raw_response_sha256,
                    'hex'
                ),
                pg_catalog.to_char(
                    p_observed_at AT TIME ZONE 'UTC',
                    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
                )
            )::text,
            'UTF8'
        ),
        'sha256'
    );

    SELECT
        attestation.id,
        attestation.content_fingerprint_sha256,
        attestation.event_fingerprint_sha256
    INTO v_existing
    FROM chain.chain_finality_attestations AS attestation
    WHERE attestation.blockchain_transaction_id =
          p_blockchain_transaction_id
      AND attestation.provider_group_id =
          v_principal.provider_group_id
      AND attestation.external_attestation_id_sha256 =
          v_external_id_hash;

    IF FOUND THEN
        IF v_existing.content_fingerprint_sha256 =
           v_content_hash
        THEN
            RETURN QUERY SELECT
                'REPLAYED'::text,
                v_existing.id,
                v_existing.event_fingerprint_sha256;
        ELSE
            RETURN QUERY SELECT
                'CONFLICT'::text,
                v_existing.id,
                v_existing.event_fingerprint_sha256;
        END IF;
        RETURN;
    END IF;

    v_attestation_id := infra.uuid_v7();

    INSERT INTO chain.chain_finality_attestations (
        id,
        blockchain_transaction_id,
        provider_group_id,
        provider_group_config_version,
        provider_id,
        provider_config_version,
        endpoint_id,
        endpoint_config_version,
        attestor_principal_name,
        probe_lease_owner,
        probe_lease_generation,
        operator_key_snapshot,
        trust_domain_snapshot,
        network_identity,
        observation_result,
        provider_head_number,
        provider_head_hash,
        solidified_head_number,
        solidified_head_hash,
        transaction_block_number,
        transaction_block_hash,
        block_timestamp,
        txid,
        event_index,
        receipt_success,
        transfer_topic,
        token_contract,
        token_contract_canonical,
        from_address_canonical,
        to_address_canonical,
        amount_atomic,
        external_attestation_id_sha256,
        event_fingerprint_sha256,
        content_fingerprint_sha256,
        receipt_digest_sha256,
        raw_response_sha256,
        observed_at,
        received_at,
        valid_until,
        created_at
    ) VALUES (
        v_attestation_id,
        p_blockchain_transaction_id,
        v_principal.provider_group_id,
        v_principal.provider_group_config_version,
        v_provider.id,
        v_provider.config_version,
        v_endpoint.id,
        v_endpoint.config_version,
        session_user,
        p_lease_owner,
        p_lease_generation,
        v_principal.operator_key,
        v_principal.trust_domain,
        p_network_identity,
        p_observation_result,
        p_provider_head_number,
        p_provider_head_hash,
        p_solidified_head_number,
        p_solidified_head_hash,
        p_transaction_block_number,
        p_transaction_block_hash,
        p_block_timestamp,
        p_txid,
        p_event_index,
        p_receipt_success,
        p_transfer_topic,
        p_token_contract,
        p_token_contract_canonical,
        p_from_address_canonical,
        p_to_address_canonical,
        p_amount_atomic,
        v_external_id_hash,
        v_event_hash,
        v_content_hash,
        p_receipt_digest_sha256,
        p_raw_response_sha256,
        p_observed_at,
        v_now,
        p_observed_at + pg_catalog.make_interval(
            secs => v_policy.attestation_max_age_seconds
        ),
        v_now
    );

    RETURN QUERY SELECT
        'INGESTED'::text,
        v_attestation_id,
        v_event_hash;
END
$function$;

CREATE FUNCTION chain.complete_chain_finality_probe_v1(
    p_blockchain_transaction_id uuid,
    p_expected_policy_version integer,
    p_lease_owner uuid,
    p_lease_generation bigint,
    p_outcome varchar,
    p_error_code varchar,
    p_latency_ms integer
)
RETURNS TABLE (
    result_status text,
    result_probe_status varchar,
    result_consecutive_failures integer,
    result_next_probe_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_principal record;
    v_probe record;
    v_policy record;
    v_failures integer;
    v_delay_seconds integer;
    v_probe_status varchar;
    v_next_probe_at timestamptz;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_finality_attestor',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'finality attestor runtime role required';
    END IF;

    IF p_blockchain_transaction_id IS NULL
       OR p_expected_policy_version IS NULL
       OR p_expected_policy_version < 1
       OR p_lease_owner IS NULL
       OR p_lease_generation IS NULL
       OR p_lease_generation < 1
       OR p_outcome IS NULL
       OR p_outcome NOT IN (
           'SUCCESS',
           'TRANSIENT_FAILURE',
           'PERMANENT_FAILURE'
       )
       OR p_latency_ms IS NULL
       OR p_latency_ms NOT BETWEEN 0 AND 600000
       OR (
           p_outcome = 'SUCCESS'
           AND p_error_code IS NOT NULL
       )
       OR (
           p_outcome <> 'SUCCESS'
           AND (
               p_error_code IS NULL
               OR p_error_code !~
                  '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
           )
       )
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            NULL::varchar,
            NULL::integer,
            NULL::timestamptz;
        RETURN;
    END IF;

    SELECT
        principal.provider_group_id,
        principal.provider_group_config_version,
        principal.status
    INTO v_principal
    FROM chain.chain_finality_attestor_principals AS principal
    WHERE principal.login_role_name = session_user;

    IF NOT FOUND
       OR v_principal.status <> 'ACTIVE'
    THEN
        RETURN QUERY SELECT
            'STALE_IDENTITY'::text,
            NULL::varchar,
            NULL::integer,
            NULL::timestamptz;
        RETURN;
    END IF;

    SELECT *
    INTO v_probe
    FROM chain.chain_finality_probe_states AS probe
    WHERE probe.blockchain_transaction_id =
          p_blockchain_transaction_id
      AND probe.provider_group_id =
          v_principal.provider_group_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_probe.policy_version IS DISTINCT FROM
          p_expected_policy_version
       OR v_probe.provider_group_config_version IS DISTINCT FROM
          v_principal.provider_group_config_version
    THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            NULL::varchar,
            NULL::integer,
            NULL::timestamptz;
        RETURN;
    END IF;

    IF v_probe.lease_owner IS DISTINCT FROM p_lease_owner
       OR v_probe.lease_generation IS DISTINCT FROM
          p_lease_generation
       OR v_probe.lease_expires_at IS NULL
       OR v_probe.lease_expires_at <= v_now
       OR v_probe.leased_principal_name IS DISTINCT FROM
          session_user::name
    THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            v_probe.probe_status::varchar,
            v_probe.consecutive_failures,
            NULL::timestamptz;
        RETURN;
    END IF;

    SELECT policy.*
    INTO v_policy
    FROM chain.chain_finality_policies AS policy
    JOIN chain.blockchain_transactions AS transaction_state
      ON transaction_state.id =
         p_blockchain_transaction_id
    WHERE policy.chain_asset_id =
          transaction_state.chain_asset_id
    FOR SHARE OF policy;

    -- Probe and policy locks may have waited beyond the original lease.
    v_now := clock_timestamp();

    IF NOT FOUND
       OR v_policy.policy_version IS DISTINCT FROM
          p_expected_policy_version
    THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            NULL::varchar,
            NULL::integer,
            NULL::timestamptz;
        RETURN;
    END IF;

    IF v_probe.lease_owner IS DISTINCT FROM p_lease_owner
       OR v_probe.lease_generation IS DISTINCT FROM
          p_lease_generation
       OR v_probe.lease_expires_at IS NULL
       OR v_probe.lease_expires_at <= v_now
       OR v_probe.leased_principal_name IS DISTINCT FROM
          session_user::name
    THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            v_probe.probe_status::varchar,
            v_probe.consecutive_failures,
            NULL::timestamptz;
        RETURN;
    END IF;

    IF p_outcome = 'SUCCESS'
       AND NOT EXISTS (
           SELECT 1
           FROM chain.chain_finality_attestations AS attestation
           WHERE attestation.blockchain_transaction_id =
                 p_blockchain_transaction_id
             AND attestation.provider_group_id =
                 v_principal.provider_group_id
             AND attestation.attestor_principal_name =
                 session_user::name
             AND attestation.probe_lease_owner =
                 p_lease_owner
             AND attestation.probe_lease_generation =
                 p_lease_generation
       )
    THEN
        RETURN QUERY SELECT
            'MISSING_ATTESTATION'::text,
            v_probe.probe_status::varchar,
            v_probe.consecutive_failures,
            NULL::timestamptz;
        RETURN;
    END IF;

    IF p_outcome = 'SUCCESS' THEN
        v_failures := 0;
        v_probe_status := 'HEALTHY';
        v_delay_seconds := v_policy.recheck_interval_seconds;
    ELSE
        v_failures := least(
            v_probe.consecutive_failures + 1,
            1000000
        );
        IF p_outcome = 'PERMANENT_FAILURE'
           OR v_failures >= v_policy.failure_threshold
        THEN
            v_probe_status := 'CIRCUIT_OPEN';
        ELSE
            v_probe_status := 'DEGRADED';
        END IF;

        IF p_outcome = 'PERMANENT_FAILURE' THEN
            v_delay_seconds := v_policy.max_backoff_seconds;
        ELSE
            v_delay_seconds := least(
                v_policy.max_backoff_seconds::numeric,
                v_policy.base_backoff_seconds::numeric
                * power(
                    2::numeric,
                    least(v_failures - 1, 30)
                )
            )::integer;
        END IF;
    END IF;

    v_next_probe_at :=
        v_now + pg_catalog.make_interval(secs => v_delay_seconds);

    UPDATE chain.chain_finality_probe_states AS probe
    SET probe_status = v_probe_status,
        next_probe_at = v_next_probe_at,
        consecutive_failures = v_failures,
        lease_owner = NULL,
        lease_expires_at = NULL,
        leased_principal_name = NULL,
        leased_provider_id = NULL,
        leased_provider_config_version = NULL,
        leased_endpoint_id = NULL,
        leased_endpoint_config_version = NULL,
        last_success_at = CASE
            WHEN p_outcome = 'SUCCESS' THEN v_now
            ELSE probe.last_success_at
        END,
        last_failure_at = CASE
            WHEN p_outcome <> 'SUCCESS' THEN v_now
            ELSE probe.last_failure_at
        END,
        last_error_code = CASE
            WHEN p_outcome = 'SUCCESS' THEN NULL
            ELSE p_error_code
        END,
        last_latency_ms = p_latency_ms,
        updated_at = v_now
    WHERE probe.blockchain_transaction_id =
          p_blockchain_transaction_id
      AND probe.provider_group_id =
          v_principal.provider_group_id;

    RETURN QUERY SELECT
        'COMPLETED'::text,
        v_probe_status,
        v_failures,
        v_next_probe_at;
END
$function$;

-- PostgreSQL, not the caller, derives the quorum.  The caller supplies only
-- an optimistic decision version.  It cannot choose evidence, a fingerprint,
-- a status, or a confirmed amount.
CREATE FUNCTION chain.evaluate_chain_finality_v1(
    p_blockchain_transaction_id uuid,
    p_expected_decision_version bigint
)
RETURNS TABLE (
    result_status text,
    result_decision_id uuid,
    result_decision_status varchar,
    result_decision_version bigint,
    result_independent_group_count integer
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_transaction record;
    v_asset record;
    v_policy record;
    v_decision record;
    v_eligible_count integer := 0;
    v_conflict boolean := false;
    v_expected_event_hash bytea;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_watcher',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'watcher runtime role required';
    END IF;

    IF p_blockchain_transaction_id IS NULL
       OR p_expected_decision_version IS NULL
       OR p_expected_decision_version < 0
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            NULL::uuid,
            NULL::varchar,
            NULL::bigint,
            NULL::integer;
        RETURN;
    END IF;

    -- Required global lock order starts with Transaction.
    SELECT *
    INTO v_transaction
    FROM chain.blockchain_transactions AS transaction_state
    WHERE transaction_state.id =
          p_blockchain_transaction_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            'NOT_FOUND'::text,
            NULL::uuid,
            NULL::varchar,
            NULL::bigint,
            NULL::integer;
        RETURN;
    END IF;

    SELECT *
    INTO v_asset
    FROM chain.chain_assets AS chain_asset
    WHERE chain_asset.id = v_transaction.chain_asset_id;

    SELECT *
    INTO v_policy
    FROM chain.chain_finality_policies AS policy
    WHERE policy.chain_asset_id = v_asset.id
    FOR SHARE;

    IF NOT FOUND
       OR v_transaction.network <> 'TRON'
       OR v_transaction.txid !~ '^[0-9a-f]{64}$'
       OR v_transaction.block_hash !~ '^[0-9a-f]{64}$'
       OR v_transaction.block_number <= 0
       OR substring(
              decode(v_transaction.block_hash, 'hex')
              FROM 1 FOR 8
          ) <> pg_catalog.int8send(v_transaction.block_number)
       OR v_transaction.event_index < 0
       OR v_transaction.event_index > 2147483647
       OR v_transaction.block_timestamp <=
          '1970-01-01 00:00:00+00'
       OR (
              EXTRACT(EPOCH FROM v_transaction.block_timestamp) * 1000
          ) <> pg_catalog.trunc(
              EXTRACT(EPOCH FROM v_transaction.block_timestamp) * 1000
          )
       OR v_transaction.token_contract <>
          'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
       OR octet_length(
              v_transaction.from_address_canonical
          ) <> 21
       OR octet_length(
              v_transaction.to_address_canonical
          ) <> 21
       OR substring(
              v_transaction.from_address_canonical FROM 1 FOR 1
          ) <> decode('41', 'hex')
       OR substring(
              v_transaction.to_address_canonical FROM 1 FOR 1
          ) <> decode('41', 'hex')
       OR v_transaction.amount_atomic <= 0
       OR v_transaction.amount_atomic >=
          115792089237316195423570985008687907853269984665640564039457584007913129639936
       OR v_transaction.transaction_status <> 'SUCCESS'
       OR v_asset.network <> 'TRON'
       OR v_asset.chain_id <> 'mainnet'
       OR v_asset.asset_code <> 'USDT'
       OR v_asset.token_standard <> 'TRC20'
       OR v_asset.contract_address <>
          'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
       OR v_asset.contract_address_canonical <>
          decode(
              '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
              'hex'
          )
       OR v_asset.decimals <> 6
       OR v_asset.finality_policy <> 'SOLIDIFIED'
       OR v_asset.status <> 'ACTIVE'
       OR v_policy.status <> 'ACTIVE'
    THEN
        RETURN QUERY SELECT
            'INELIGIBLE'::text,
            NULL::uuid,
            NULL::varchar,
            NULL::bigint,
            NULL::integer;
        RETURN;
    END IF;

    SELECT *
    INTO v_decision
    FROM chain.chain_finality_decisions AS decision
    WHERE decision.blockchain_transaction_id =
          p_blockchain_transaction_id
    FOR UPDATE;

    IF NOT FOUND THEN
        IF p_expected_decision_version <> 0 THEN
            RETURN QUERY SELECT
                'STALE_VERSION'::text,
                NULL::uuid,
                NULL::varchar,
                NULL::bigint,
                NULL::integer;
            RETURN;
        END IF;

        INSERT INTO chain.chain_finality_decisions (
            blockchain_transaction_id,
            policy_version,
            required_independent_groups,
            status,
            decision_version,
            created_at,
            updated_at
        ) VALUES (
            p_blockchain_transaction_id,
            v_policy.policy_version,
            v_policy.required_independent_groups,
            'PENDING',
            1,
            v_now,
            v_now
        )
        RETURNING * INTO v_decision;
    ELSIF v_decision.decision_version IS DISTINCT FROM
          p_expected_decision_version
    THEN
        RETURN QUERY SELECT
            'STALE_VERSION'::text,
            v_decision.id,
            v_decision.status::varchar,
            v_decision.decision_version,
            NULL::integer;
        RETURN;
    END IF;

    IF v_decision.policy_version IS DISTINCT FROM
       v_policy.policy_version
       OR v_decision.required_independent_groups IS DISTINCT FROM
          v_policy.required_independent_groups
    THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            v_decision.id,
            v_decision.status::varchar,
            v_decision.decision_version,
            NULL::integer;
        RETURN;
    END IF;

    IF v_decision.status <> 'PENDING' THEN
        SELECT count(DISTINCT evidence.provider_group_id)::integer
        INTO v_eligible_count
        FROM chain.chain_finality_decision_evidence AS evidence
        WHERE evidence.decision_id = v_decision.id;

        RETURN QUERY SELECT
            'DECIDED'::text,
            v_decision.id,
            v_decision.status::varchar,
            v_decision.decision_version,
            v_eligible_count;
        RETURN;
    END IF;

    -- Serialize every configuration identity that can affect this decision.
    -- Fixed order is Transaction -> Decision -> Group -> Provider -> Endpoint.
    -- FOR SHARE conflicts with configuration UPDATE, so a concurrent
    -- quarantine/version bump is ordered wholly before or after the decision.
    PERFORM provider_group.id
    FROM chain.chain_provider_groups AS provider_group
    WHERE provider_group.id IN (
        SELECT attestation.provider_group_id
        FROM chain.chain_finality_attestations AS attestation
        WHERE attestation.blockchain_transaction_id =
              p_blockchain_transaction_id
          AND attestation.valid_until > v_now
    )
    ORDER BY provider_group.id
    FOR SHARE OF provider_group;

    PERFORM provider.id
    FROM chain.chain_providers AS provider
    WHERE provider.id IN (
        SELECT attestation.provider_id
        FROM chain.chain_finality_attestations AS attestation
        WHERE attestation.blockchain_transaction_id =
              p_blockchain_transaction_id
          AND attestation.valid_until > v_now
    )
    ORDER BY provider.id
    FOR SHARE OF provider;

    PERFORM endpoint.id
    FROM chain.chain_provider_endpoints AS endpoint
    WHERE endpoint.id IN (
        SELECT attestation.endpoint_id
        FROM chain.chain_finality_attestations AS attestation
        WHERE attestation.blockchain_transaction_id =
              p_blockchain_transaction_id
          AND attestation.valid_until > v_now
    )
    ORDER BY endpoint.id
    FOR SHARE OF endpoint;

    -- All potentially blocking decision/config locks are now held.  This
    -- timestamp is the authoritative freshness boundary and decided_at.
    v_now := clock_timestamp();

    v_expected_event_hash :=
        chain.compute_tron_usdt_transfer_event_fingerprint_v1(
            v_transaction.txid::varchar,
            v_transaction.event_index,
            v_transaction.block_number,
            v_transaction.block_hash::varchar,
            v_transaction.block_timestamp,
            v_asset.contract_address_canonical,
            v_transaction.from_address_canonical,
            v_transaction.to_address_canonical,
            v_transaction.amount_atomic
        );

    -- Any fresh structurally valid independent source that contradicts the
    -- stored event fails closed.  A third matching source cannot outvote it.
    WITH fresh_current_attestations AS (
        SELECT attestation.*
        FROM chain.chain_finality_attestations AS attestation
        JOIN chain.chain_provider_groups AS provider_group
          ON provider_group.id = attestation.provider_group_id
        JOIN chain.chain_providers AS provider
          ON provider.id = attestation.provider_id
        JOIN chain.chain_provider_endpoints AS endpoint
          ON endpoint.id = attestation.endpoint_id
        WHERE attestation.blockchain_transaction_id =
              p_blockchain_transaction_id
          AND attestation.valid_until > v_now
          AND provider_group.status = 'ACTIVE'
          AND provider_group.config_version =
              attestation.provider_group_config_version
          AND provider.status = 'ACTIVE'
          AND provider.config_version =
              attestation.provider_config_version
          AND endpoint.status = 'ACTIVE'
          AND endpoint.config_version =
              attestation.endpoint_config_version
    )
    SELECT EXISTS (
        SELECT 1
        FROM fresh_current_attestations AS attestation
        WHERE (
            attestation.observation_result = 'PRESENT'
            AND attestation.event_fingerprint_sha256 <>
                v_expected_event_hash
        ) OR (
            attestation.observation_result = 'NOT_FOUND'
            AND attestation.solidified_head_number >=
                v_transaction.block_number +
                v_policy.not_found_solidified_margin_blocks
        )
    )
    INTO v_conflict;

    IF v_conflict THEN
        UPDATE chain.chain_finality_decisions AS decision
        SET status = 'CONFLICT',
            reason_code = 'FINALITY_SOURCE_CONFLICT',
            decision_version = decision.decision_version + 1,
            decided_at = v_now,
            updated_at = v_now
        WHERE decision.id = v_decision.id
        RETURNING * INTO v_decision;

        UPDATE chain.blockchain_transactions AS transaction_state
        SET finality_status = 'CONFLICT',
            confirmation_status = 'CONFIRMING',
            finality_decision_id = v_decision.id
        WHERE transaction_state.id =
              p_blockchain_transaction_id;

        RETURN QUERY SELECT
            'DECIDED'::text,
            v_decision.id,
            v_decision.status::varchar,
            v_decision.decision_version,
            0;
        RETURN;
    END IF;

    WITH latest_matching AS (
        SELECT DISTINCT ON (attestation.provider_group_id)
            attestation.id,
            attestation.provider_group_id,
            attestation.event_fingerprint_sha256
        FROM chain.chain_finality_attestations AS attestation
        JOIN chain.chain_provider_groups AS provider_group
          ON provider_group.id = attestation.provider_group_id
        JOIN chain.chain_providers AS provider
          ON provider.id = attestation.provider_id
        JOIN chain.chain_provider_endpoints AS endpoint
          ON endpoint.id = attestation.endpoint_id
        WHERE attestation.blockchain_transaction_id =
              p_blockchain_transaction_id
          AND attestation.observation_result = 'PRESENT'
          AND attestation.event_fingerprint_sha256 =
              v_expected_event_hash
          AND attestation.valid_until > v_now
          AND attestation.receipt_success
          AND attestation.solidified_head_number >=
              attestation.transaction_block_number
          AND provider_group.status = 'ACTIVE'
          AND provider_group.config_version =
              attestation.provider_group_config_version
          AND provider.status = 'ACTIVE'
          AND provider.config_version =
              attestation.provider_config_version
          AND endpoint.status = 'ACTIVE'
          AND endpoint.config_version =
              attestation.endpoint_config_version
        ORDER BY
            attestation.provider_group_id,
            attestation.observed_at DESC,
            attestation.id DESC
    )
    SELECT count(*)::integer
    INTO v_eligible_count
    FROM latest_matching;

    IF v_eligible_count <
       v_policy.required_independent_groups
    THEN
        RETURN QUERY SELECT
            'PENDING'::text,
            v_decision.id,
            v_decision.status::varchar,
            v_decision.decision_version,
            v_eligible_count;
        RETURN;
    END IF;

    -- Evidence rows are immutable.  The deterministic group order selects
    -- exactly the required quorum after conflict detection has passed.
    WITH latest_matching AS (
        SELECT DISTINCT ON (attestation.provider_group_id)
            attestation.id,
            attestation.provider_group_id,
            attestation.event_fingerprint_sha256
        FROM chain.chain_finality_attestations AS attestation
        JOIN chain.chain_provider_groups AS provider_group
          ON provider_group.id = attestation.provider_group_id
        JOIN chain.chain_providers AS provider
          ON provider.id = attestation.provider_id
        JOIN chain.chain_provider_endpoints AS endpoint
          ON endpoint.id = attestation.endpoint_id
        WHERE attestation.blockchain_transaction_id =
              p_blockchain_transaction_id
          AND attestation.observation_result = 'PRESENT'
          AND attestation.event_fingerprint_sha256 =
              v_expected_event_hash
          AND attestation.valid_until > v_now
          AND attestation.receipt_success
          AND provider_group.status = 'ACTIVE'
          AND provider_group.config_version =
              attestation.provider_group_config_version
          AND provider.status = 'ACTIVE'
          AND provider.config_version =
              attestation.provider_config_version
          AND endpoint.status = 'ACTIVE'
          AND endpoint.config_version =
              attestation.endpoint_config_version
        ORDER BY
            attestation.provider_group_id,
            attestation.observed_at DESC,
            attestation.id DESC
    ),
    selected_evidence AS (
        SELECT *
        FROM latest_matching
        ORDER BY provider_group_id
        LIMIT v_policy.required_independent_groups
    )
    INSERT INTO chain.chain_finality_decision_evidence (
        decision_id,
        blockchain_transaction_id,
        provider_group_id,
        attestation_id,
        event_fingerprint_sha256,
        created_at
    )
    SELECT
        v_decision.id,
        p_blockchain_transaction_id,
        selected_evidence.provider_group_id,
        selected_evidence.id,
        selected_evidence.event_fingerprint_sha256,
        v_now
    FROM selected_evidence;

    UPDATE chain.chain_finality_decisions AS decision
    SET status = 'SATISFIED',
        agreed_event_fingerprint_sha256 =
            v_expected_event_hash,
        decision_version = decision.decision_version + 1,
        decided_at = v_now,
        updated_at = v_now
    WHERE decision.id = v_decision.id
    RETURNING * INTO v_decision;

    UPDATE chain.blockchain_transactions AS transaction_state
    SET finality_status = 'SATISFIED',
        confirmation_status = 'CONFIRMED',
        finality_decision_id = v_decision.id,
        confirmed_at = v_now
    WHERE transaction_state.id =
          p_blockchain_transaction_id;

    RETURN QUERY SELECT
        'DECIDED'::text,
        v_decision.id,
        v_decision.status::varchar,
        v_decision.decision_version,
        v_eligible_count;
END
$function$;

CREATE FUNCTION chain.assert_chain_finality_decision_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, payments, pg_temp
AS $function$
DECLARE
    v_decision_id uuid;
    v_transaction_id uuid;
    v_decision record;
    v_transaction record;
    v_asset record;
    v_expected_event_hash bytea;
    v_evidence_count integer;
BEGIN
    IF TG_TABLE_NAME = 'chain_finality_decisions' THEN
        IF NEW.status <> 'SATISFIED' THEN
            IF TG_OP = 'UPDATE'
               AND OLD.status = 'SATISFIED'
            THEN
                RAISE EXCEPTION USING ERRCODE = '23514',
                    MESSAGE =
                        'SATISFIED finality decision cannot be detached';
            END IF;
            RETURN NULL;
        END IF;
        v_decision_id := NEW.id;
        v_transaction_id := NEW.blockchain_transaction_id;
    ELSIF TG_TABLE_NAME =
          'chain_finality_decision_evidence'
    THEN
        v_decision_id := NEW.decision_id;
        v_transaction_id := NEW.blockchain_transaction_id;
    ELSIF TG_TABLE_NAME = 'blockchain_transactions' THEN
        IF NEW.finality_status <> 'SATISFIED' THEN
            IF TG_OP = 'UPDATE'
               AND OLD.finality_status = 'SATISFIED'
            THEN
                RAISE EXCEPTION USING ERRCODE = '23514',
                    MESSAGE =
                        'SATISFIED transaction finality cannot be detached';
            END IF;
            RETURN NULL;
        END IF;
        v_decision_id := NEW.finality_decision_id;
        v_transaction_id := NEW.id;
    ELSIF TG_TABLE_NAME = 'payment_allocations' THEN
        IF NEW.status <> 'CONFIRMED' THEN
            IF TG_OP = 'UPDATE'
               AND OLD.status = 'CONFIRMED'
            THEN
                RAISE EXCEPTION USING ERRCODE = '23514',
                    MESSAGE =
                        'CONFIRMED allocation finality cannot be detached';
            END IF;
            RETURN NULL;
        END IF;
        v_decision_id := NEW.finality_decision_id;
        v_transaction_id := NEW.blockchain_transaction_id;
    ELSE
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'unexpected finality assertion relation';
    END IF;

    SELECT *
    INTO v_decision
    FROM chain.chain_finality_decisions AS decision
    WHERE decision.id = v_decision_id
      AND decision.blockchain_transaction_id =
          v_transaction_id;

    IF NOT FOUND
       OR v_decision.status <> 'SATISFIED'
       OR v_decision.agreed_event_fingerprint_sha256
          IS NULL
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE =
                'confirmed chain fact requires a SATISFIED finality decision';
    END IF;

    SELECT *
    INTO v_transaction
    FROM chain.blockchain_transactions AS transaction_state
    WHERE transaction_state.id = v_transaction_id;

    SELECT *
    INTO v_asset
    FROM chain.chain_assets AS chain_asset
    WHERE chain_asset.id = v_transaction.chain_asset_id;

    IF NOT FOUND
       OR v_transaction.finality_decision_id IS DISTINCT FROM
          v_decision.id
       OR v_transaction.finality_status <> 'SATISFIED'
       OR v_transaction.confirmation_status <> 'CONFIRMED'
       OR v_transaction.confirmed_at IS NULL
       OR v_transaction.network <> 'TRON'
       OR v_transaction.transaction_status <> 'SUCCESS'
       OR v_transaction.txid !~ '^[0-9a-f]{64}$'
       OR v_transaction.block_hash !~ '^[0-9a-f]{64}$'
       OR v_transaction.block_number <= 0
       OR substring(
              decode(v_transaction.block_hash, 'hex')
              FROM 1 FOR 8
          ) <> pg_catalog.int8send(v_transaction.block_number)
       OR v_transaction.event_index < 0
       OR v_transaction.event_index > 2147483647
       OR v_transaction.block_timestamp <=
          '1970-01-01 00:00:00+00'
       OR (
              EXTRACT(EPOCH FROM v_transaction.block_timestamp) * 1000
          ) <> pg_catalog.trunc(
              EXTRACT(EPOCH FROM v_transaction.block_timestamp) * 1000
          )
       OR v_transaction.token_contract <>
          'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
       OR octet_length(
              v_transaction.from_address_canonical
          ) <> 21
       OR octet_length(
              v_transaction.to_address_canonical
          ) <> 21
       OR substring(
              v_transaction.from_address_canonical FROM 1 FOR 1
          ) <> decode('41', 'hex')
       OR substring(
              v_transaction.to_address_canonical FROM 1 FOR 1
          ) <> decode('41', 'hex')
       OR v_transaction.amount_atomic <= 0
       OR v_transaction.amount_atomic >=
          115792089237316195423570985008687907853269984665640564039457584007913129639936
       OR v_asset.network <> 'TRON'
       OR v_asset.chain_id <> 'mainnet'
       OR v_asset.asset_code <> 'USDT'
       OR v_asset.token_standard <> 'TRC20'
       OR v_asset.contract_address <>
          'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
       OR v_asset.contract_address_canonical <>
          decode(
              '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
              'hex'
          )
       OR v_asset.decimals <> 6
       OR v_asset.finality_policy <> 'SOLIDIFIED'
       OR v_asset.status <> 'ACTIVE'
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE =
                'SATISFIED decision references an ineligible TRON event';
    END IF;

    v_expected_event_hash :=
        chain.compute_tron_usdt_transfer_event_fingerprint_v1(
            v_transaction.txid::varchar,
            v_transaction.event_index,
            v_transaction.block_number,
            v_transaction.block_hash::varchar,
            v_transaction.block_timestamp,
            v_asset.contract_address_canonical,
            v_transaction.from_address_canonical,
            v_transaction.to_address_canonical,
            v_transaction.amount_atomic
        );

    IF v_decision.agreed_event_fingerprint_sha256 <>
       v_expected_event_hash
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE =
                'SATISFIED decision fingerprint does not bind the transaction';
    END IF;

    SELECT count(DISTINCT evidence.provider_group_id)::integer
    INTO v_evidence_count
    FROM chain.chain_finality_decision_evidence AS evidence
    JOIN chain.chain_finality_attestations AS attestation
      ON attestation.id = evidence.attestation_id
     AND attestation.blockchain_transaction_id =
         evidence.blockchain_transaction_id
     AND attestation.provider_group_id =
         evidence.provider_group_id
    JOIN chain.chain_provider_groups AS current_group
      ON current_group.id = attestation.provider_group_id
     AND current_group.status = 'ACTIVE'
     AND current_group.config_version =
         attestation.provider_group_config_version
    JOIN chain.chain_providers AS current_provider
      ON current_provider.id = attestation.provider_id
     AND current_provider.provider_group_id =
         attestation.provider_group_id
     AND current_provider.status = 'ACTIVE'
     AND current_provider.config_version =
         attestation.provider_config_version
    JOIN chain.chain_provider_endpoints AS current_endpoint
      ON current_endpoint.id = attestation.endpoint_id
     AND current_endpoint.provider_id = attestation.provider_id
     AND current_endpoint.status = 'ACTIVE'
     AND current_endpoint.config_version =
         attestation.endpoint_config_version
    WHERE evidence.decision_id = v_decision.id
      AND evidence.blockchain_transaction_id =
          v_decision.blockchain_transaction_id
      AND evidence.event_fingerprint_sha256 =
          v_decision.agreed_event_fingerprint_sha256
      AND attestation.observation_result = 'PRESENT'
      AND attestation.receipt_success
      AND attestation.event_fingerprint_sha256 =
          v_decision.agreed_event_fingerprint_sha256
      AND attestation.valid_until > v_decision.decided_at
      AND attestation.solidified_head_number >=
          attestation.transaction_block_number;

    IF v_evidence_count <
       v_decision.required_independent_groups
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE =
                'SATISFIED finality decision lacks independent evidence quorum';
    END IF;

    RETURN NULL;
END
$function$;

CREATE CONSTRAINT TRIGGER assert_finality_decision_quorum
AFTER INSERT OR UPDATE
ON chain.chain_finality_decisions
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION chain.assert_chain_finality_decision_v1();

CREATE CONSTRAINT TRIGGER assert_finality_evidence_quorum
AFTER INSERT OR UPDATE
ON chain.chain_finality_decision_evidence
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION chain.assert_chain_finality_decision_v1();

CREATE CONSTRAINT TRIGGER assert_transaction_finality_decision
AFTER INSERT OR UPDATE
ON chain.blockchain_transactions
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION chain.assert_chain_finality_decision_v1();

CREATE CONSTRAINT TRIGGER assert_allocation_finality_decision
AFTER INSERT OR UPDATE
ON payments.payment_allocations
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION chain.assert_chain_finality_decision_v1();

COMMENT ON TABLE chain.chain_provider_groups IS
    'Independent TRON operator/trust-domain registry; endpoints in one group count as one finality vote';
COMMENT ON TABLE chain.chain_finality_attestor_principals IS
    'Owner-controlled one-session_user-to-one-provider-group binding for isolated finality collectors';
COMMENT ON TABLE chain.chain_finality_attestations IS
    'Append-only, generation-fenced provider observations; provider group and trust domain are server-derived';
COMMENT ON TABLE chain.chain_finality_decisions IS
    'Database-evaluated finality decision; SATISFIED requires at least two independent provider groups';
COMMENT ON FUNCTION chain.evaluate_chain_finality_v1(
    uuid,
    bigint
) IS
    'Evaluates fresh immutable evidence; callers cannot supply quorum, status, fingerprint, or evidence ids';

-- Normalize all v25 relations.  No runtime receives direct evidence/config
-- DML; backup gets full reads and human read-only gets only non-secret views.
REVOKE ALL PRIVILEGES ON TABLE
    chain.chain_provider_groups,
    chain.chain_providers,
    chain.chain_provider_endpoints,
    chain.chain_finality_policies,
    chain.chain_finality_attestor_principals,
    chain.chain_finality_probe_states,
    chain.chain_finality_attestations,
    chain.chain_finality_decisions,
    chain.chain_finality_decision_evidence
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_state_owner,
     w2cpay_readonly, w2cpay_backup;

-- Remove the provisional broad Watcher DML from v4.  Future discovery,
-- matching, compliance, and manual-review mutations require their own narrow
-- SECURITY DEFINER functions; this migration does not pretend to implement
-- those business workflows.
REVOKE SELECT, INSERT, UPDATE, DELETE, TRUNCATE
    ON chain.blockchain_transactions
    FROM w2cpay_watcher;
REVOKE UPDATE (
    block_number,
    block_hash,
    transaction_status,
    confirmation_status,
    finality_status,
    match_status,
    raw_payload,
    confirmed_at
) ON chain.blockchain_transactions
FROM w2cpay_watcher;

REVOKE SELECT, INSERT, UPDATE, DELETE, TRUNCATE
    ON payments.payment_allocations
    FROM w2cpay_watcher;
REVOKE UPDATE (status, updated_at)
    ON payments.payment_allocations
    FROM w2cpay_watcher;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE
    ON payments.manual_review_cases,
       wallet.wallet_compliance_checks
    FROM w2cpay_watcher;
REVOKE UPDATE (
    health_status,
    compliance_status,
    compliance_checked_at,
    compliance_valid_until,
    status,
    quarantined_at,
    quarantine_reason,
    health_checked_at,
    updated_at,
    version
) ON wallet.wallets
FROM w2cpay_watcher;

GRANT SELECT (
    id,
    group_code,
    network,
    chain_id,
    operator_key,
    operator_name,
    trust_domain,
    assurance_type,
    expected_network_identity,
    status,
    status_reason_code,
    config_version,
    public_metadata,
    created_at,
    updated_at,
    status_changed_at
) ON chain.chain_provider_groups
TO w2cpay_readonly;

GRANT SELECT ON TABLE
    chain.chain_providers,
    chain.chain_finality_policies,
    chain.chain_finality_probe_states,
    chain.chain_finality_decisions,
    chain.chain_finality_decision_evidence
TO w2cpay_readonly;

GRANT SELECT (
    id,
    provider_id,
    endpoint_code,
    host,
    port,
    base_path,
    auth_scheme,
    priority,
    connect_timeout_ms,
    request_timeout_ms,
    max_response_bytes,
    max_redirects,
    status,
    status_reason_code,
    config_version,
    created_at,
    updated_at,
    status_changed_at
) ON chain.chain_provider_endpoints
TO w2cpay_readonly;

GRANT SELECT (
    id,
    blockchain_transaction_id,
    provider_group_id,
    provider_group_config_version,
    provider_id,
    provider_config_version,
    endpoint_id,
    endpoint_config_version,
    operator_key_snapshot,
    trust_domain_snapshot,
    network_identity,
    observation_result,
    provider_head_number,
    solidified_head_number,
    transaction_block_number,
    txid,
    event_index,
    receipt_success,
    amount_atomic,
    observed_at,
    received_at,
    valid_until,
    created_at
) ON chain.chain_finality_attestations
TO w2cpay_readonly;

GRANT SELECT ON TABLE
    chain.chain_finality_attestations,
    chain.chain_finality_decisions,
    chain.chain_finality_decision_evidence
TO w2cpay_state_owner;

GRANT SELECT ON TABLE
    chain.chain_provider_groups,
    chain.chain_providers,
    chain.chain_provider_endpoints,
    chain.chain_finality_policies,
    chain.chain_finality_attestor_principals,
    chain.chain_finality_probe_states,
    chain.chain_finality_attestations,
    chain.chain_finality_decisions,
    chain.chain_finality_decision_evidence
TO w2cpay_backup;

REVOKE ALL PRIVILEGES ON FUNCTION
    chain.enforce_chain_finality_config_update_v1(),
    chain.enforce_chain_finality_policy_update_v1(),
    chain.reject_chain_finality_evidence_mutation_v1(),
    chain.validate_finality_attestor_principal_v1(),
    chain.compute_tron_usdt_transfer_event_fingerprint_v1(
        varchar, integer, bigint, varchar, timestamptz,
        bytea, bytea, bytea, numeric
    ),
    chain.claim_chain_finality_probes_v1(uuid, integer, integer),
    chain.ingest_chain_finality_attestation_v1(
        uuid, integer, uuid, bigint, varchar, varchar, varchar,
        bigint, varchar, bigint, varchar, bigint, varchar,
        timestamptz, varchar, integer, boolean, bytea, varchar,
        bytea, bytea, bytea, numeric, bytea, bytea, timestamptz
    ),
    chain.complete_chain_finality_probe_v1(
        uuid, integer, uuid, bigint, varchar, varchar, integer
    ),
    chain.evaluate_chain_finality_v1(uuid, bigint),
    chain.assert_chain_finality_decision_v1()
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_state_owner,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT USAGE ON SCHEMA chain TO w2cpay_finality_attestor;

GRANT EXECUTE ON FUNCTION
    chain.claim_chain_finality_probes_v1(uuid, integer, integer),
    chain.ingest_chain_finality_attestation_v1(
        uuid, integer, uuid, bigint, varchar, varchar, varchar,
        bigint, varchar, bigint, varchar, bigint, varchar,
        timestamptz, varchar, integer, boolean, bytea, varchar,
        bytea, bytea, bytea, numeric, bytea, bytea, timestamptz
    ),
    chain.complete_chain_finality_probe_v1(
        uuid, integer, uuid, bigint, varchar, varchar, integer
    )
TO w2cpay_finality_attestor;

GRANT EXECUTE ON FUNCTION
    chain.evaluate_chain_finality_v1(uuid, bigint)
TO w2cpay_watcher;

RESET ROLE;

COMMIT;
