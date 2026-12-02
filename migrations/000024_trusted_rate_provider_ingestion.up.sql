-- Trusted exchange-rate provider registry and least-privilege ingestion.
--
-- The API role never writes pricing evidence. A dedicated, NOLOGIN
-- capability can only claim bounded polling work, submit one immutable
-- observation through a SECURITY DEFINER function, and complete its lease.
-- Provider credentials remain in an external secret store: PostgreSQL keeps
-- only an opaque secret reference and a non-verifier rotation fingerprint.

BEGIN;

DO $bootstrap_rate_ingestor_role$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_rate_ingestor'
    ) THEN
        CREATE ROLE w2cpay_rate_ingestor
            NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
END
$bootstrap_rate_ingestor_role$;

ALTER ROLE w2cpay_rate_ingestor
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL
    VALID UNTIL 'infinity';
ALTER ROLE w2cpay_rate_ingestor RESET ALL;

-- Database-specific role settings override global settings. Remove every
-- stale per-database GUC before installing the sole permitted search_path.
DO $reset_rate_ingestor_database_settings$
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
        WHERE role_state.rolname = 'w2cpay_rate_ingestor'
          AND setting_state.setdatabase <> 0
    LOOP
        EXECUTE pg_catalog.format(
            'ALTER ROLE w2cpay_rate_ingestor IN DATABASE %I RESET ALL',
            role_setting.datname
        );
    END LOOP;
END
$reset_rate_ingestor_database_settings$;

ALTER ROLE w2cpay_rate_ingestor SET search_path = pg_catalog, pricing;

-- A pre-created capability must not retain an escalation bridge. Preserve
-- only the exact non-SET, inherited runtime mapping if the cluster bootstrap
-- or an earlier provisioning pass already installed it.
DO $remove_rate_ingestor_membership$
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
            granted.rolname = 'w2cpay_rate_ingestor'
            OR member.rolname = 'w2cpay_rate_ingestor'
            OR grantor.rolname = 'w2cpay_rate_ingestor'
        )
          AND NOT (
              granted.rolname = 'w2cpay_rate_ingestor'
              AND member.rolname = 'w2cpay_rate_ingestor_login'
              AND NOT auth_member.admin_option
              AND auth_member.inherit_option
              AND NOT auth_member.set_option
          )
    LOOP
        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_auth_members AS auth_member
            JOIN pg_catalog.pg_roles AS granted
              ON granted.oid = auth_member.roleid
            JOIN pg_catalog.pg_roles AS member
              ON member.oid = auth_member.member
            JOIN pg_catalog.pg_roles AS grantor
              ON grantor.oid = auth_member.grantor
            WHERE granted.rolname = membership.granted_role
              AND member.rolname = membership.member_role
              AND grantor.rolname = membership.grantor_role
        ) THEN
            EXECUTE pg_catalog.format(
                'REVOKE %I FROM %I GRANTED BY %I CASCADE',
                membership.granted_role,
                membership.member_role,
                membership.grantor_role
            );
        END IF;
    END LOOP;
END
$remove_rate_ingestor_membership$;

-- Ownership or a stale direct ACL on an unrelated object cannot be safely
-- guessed away by this migration. A previously provisioned runtime may
-- already hold only CONNECT on this exact database; that single ACL is safe
-- and must survive a down/up or rolling update.
DO $assert_clean_rate_ingestor_capability$
DECLARE
    v_role_oid oid;
BEGIN
    SELECT role_state.oid
    INTO v_role_oid
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = 'w2cpay_rate_ingestor';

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
                  WHERE database_state.datname = current_database()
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
                pg_catalog.acldefault('d', database_state.datdba)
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
                  WHERE database_state.datname = current_database()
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
                'pre-existing w2cpay_rate_ingestor has a residual shared dependency';
    END IF;
END
$assert_clean_rate_ingestor_capability$;

SET ROLE w2cpay_table_owner;

-- JSON stored as public provider metadata or evidence must never become an
-- accidental credential vault. This recursively checks object keys; secret
-- values still belong in the external secret reference named by an endpoint.
CREATE FUNCTION pricing.jsonb_contains_sensitive_key_v1(
    p_document jsonb
)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SET search_path = pg_catalog, pricing, pg_temp
AS $function$
    WITH RECURSIVE document_node(value) AS (
        SELECT p_document

        UNION ALL

        SELECT child.value
        FROM document_node AS parent
        CROSS JOIN LATERAL (
            SELECT object_child.value
            FROM pg_catalog.jsonb_each(
                CASE pg_catalog.jsonb_typeof(parent.value)
                    WHEN 'object' THEN parent.value
                    ELSE '{}'::jsonb
                END
            ) AS object_child(key, value)

            UNION ALL

            SELECT array_child.value
            FROM pg_catalog.jsonb_array_elements(
                CASE pg_catalog.jsonb_typeof(parent.value)
                    WHEN 'array' THEN parent.value
                    ELSE '[]'::jsonb
                END
            ) AS array_child(value)
        ) AS child
    ),
    object_key AS (
        SELECT pg_catalog.regexp_replace(
            pg_catalog.lower(key_row.key),
            '[^a-z0-9]',
            '',
            'g'
        ) AS normalized_key
        FROM document_node AS node
        CROSS JOIN LATERAL pg_catalog.jsonb_object_keys(
            CASE pg_catalog.jsonb_typeof(node.value)
                WHEN 'object' THEN node.value
                ELSE '{}'::jsonb
            END
        ) AS key_row(key)
    )
    SELECT EXISTS (
        SELECT 1
        FROM object_key
        WHERE normalized_key IN (
            'apikey',
            'apisecret',
            'authorization',
            'bearer',
            'clientsecret',
            'credential',
            'credentials',
            'password',
            'passwd',
            'privatekey',
            'secret',
            'token',
            'accesstoken',
            'refreshtoken',
            'webhooksecret'
        )
    )
$function$;

CREATE TABLE pricing.rate_providers (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    provider_code varchar(40) NOT NULL,
    display_name varchar(120) NOT NULL,
    trust_domain varchar(120) NOT NULL,
    provider_type varchar(24) NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    status_reason_code varchar(64),
    config_version integer NOT NULL DEFAULT 1,
    public_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status_changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_rate_providers_code UNIQUE (provider_code),
    CONSTRAINT ck_rate_providers_code CHECK (
        provider_code = upper(btrim(provider_code))
        AND provider_code ~ '^[A-Z0-9][A-Z0-9_.:-]{1,39}$'
    ),
    CONSTRAINT ck_rate_providers_display_name CHECK (
        display_name = btrim(display_name)
        AND char_length(display_name) BETWEEN 1 AND 120
    ),
    CONSTRAINT ck_rate_providers_trust_domain CHECK (
        trust_domain = lower(btrim(trust_domain))
        AND char_length(trust_domain) BETWEEN 4 AND 120
        AND trust_domain ~
            '^[a-z0-9][a-z0-9.-]*[a-z0-9]$'
        AND trust_domain LIKE '%.%'
        AND trust_domain !~ '\.\.'
    ),
    CONSTRAINT ck_rate_providers_type CHECK (
        provider_type IN ('MARKET_API', 'MANUAL_FIXED')
    ),
    CONSTRAINT ck_rate_providers_status CHECK (
        (
            status = 'ACTIVE'
            AND status_reason_code IS NULL
        )
        OR (
            status IN ('DISABLED', 'QUARANTINED')
            AND status_reason_code ~ '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
        )
    ),
    CONSTRAINT ck_rate_providers_version CHECK (config_version >= 1),
    CONSTRAINT ck_rate_providers_metadata CHECK (
        jsonb_typeof(public_metadata) = 'object'
        AND pg_column_size(public_metadata) <= 8192
        AND NOT pricing.jsonb_contains_sensitive_key_v1(public_metadata)
    )
);

CREATE TABLE pricing.rate_provider_endpoints (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    provider_id uuid NOT NULL
        REFERENCES pricing.rate_providers(id) ON DELETE RESTRICT,
    endpoint_code varchar(40) NOT NULL,
    endpoint_kind varchar(24) NOT NULL,
    host varchar(253),
    port integer,
    base_path text,
    auth_scheme varchar(24) NOT NULL DEFAULT 'NONE',
    credential_secret_ref text,
    credential_fingerprint_sha256 bytea,
    tls_spki_sha256 bytea,
    connect_timeout_ms integer NOT NULL DEFAULT 2000,
    request_timeout_ms integer NOT NULL DEFAULT 3000,
    max_response_bytes integer NOT NULL DEFAULT 65536,
    max_redirects smallint NOT NULL DEFAULT 0,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    status_reason_code varchar(64),
    config_version integer NOT NULL DEFAULT 1,
    public_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status_changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_rate_provider_endpoints_code UNIQUE (
        provider_id,
        endpoint_code
    ),
    CONSTRAINT uq_rate_provider_endpoints_identity UNIQUE (id, provider_id),
    CONSTRAINT ck_rate_provider_endpoints_code CHECK (
        endpoint_code = upper(btrim(endpoint_code))
        AND endpoint_code ~ '^[A-Z0-9][A-Z0-9_.:-]{1,39}$'
    ),
    CONSTRAINT ck_rate_provider_endpoints_kind CHECK (
        endpoint_kind IN ('HTTPS_JSON', 'INTERNAL_FIXED')
    ),
    CONSTRAINT ck_rate_provider_endpoints_network CHECK (
        (
            endpoint_kind = 'HTTPS_JSON'
            AND host = lower(btrim(host))
            AND char_length(host) BETWEEN 4 AND 253
            AND host ~ '^[a-z0-9][a-z0-9.-]*[a-z0-9]$'
            AND host LIKE '%.%'
            AND host !~ '\.\.'
            AND host !~ '^[0-9.]+$'
            AND host !~ '(^|\.)(localhost|local|internal|home|lan)$'
            AND host NOT IN (
                'metadata.google.internal',
                'instance-data.ec2.internal'
            )
            AND port = 443
            AND base_path = btrim(base_path)
            AND char_length(base_path) BETWEEN 1 AND 512
            AND left(base_path, 1) = '/'
            AND base_path !~ '[?#\\]'
            AND base_path !~ '[[:cntrl:]]'
        )
        OR (
            endpoint_kind = 'INTERNAL_FIXED'
            AND host IS NULL
            AND port IS NULL
            AND base_path IS NULL
        )
    ),
    CONSTRAINT ck_rate_provider_endpoints_auth CHECK (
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
                AND endpoint_kind = 'HTTPS_JSON'
                AND credential_secret_ref = btrim(credential_secret_ref)
                AND char_length(credential_secret_ref) BETWEEN 8 AND 255
                AND credential_secret_ref ~
                    '^[a-z][a-z0-9+.-]*://[A-Za-z0-9._~:/@-]+$'
                AND credential_secret_ref !~ '[[:space:]?#&]'
                AND octet_length(credential_fingerprint_sha256) = 32
                AND credential_fingerprint_sha256 <>
                    decode(repeat('00', 32), 'hex')
            )
        )
    ),
    CONSTRAINT ck_rate_provider_endpoints_tls_pin CHECK (
        -- Reserved for a future adapter that can enforce pin rotation and
        -- dual-pin rollover. V1 must fail closed instead of silently storing
        -- a pin that the HTTP transport does not verify.
        tls_spki_sha256 IS NULL
    ),
    CONSTRAINT ck_rate_provider_endpoints_limits CHECK (
        connect_timeout_ms BETWEEN 100 AND 10000
        AND request_timeout_ms BETWEEN connect_timeout_ms AND 30000
        AND max_response_bytes BETWEEN 1024 AND 1048576
        AND max_redirects = 0
    ),
    CONSTRAINT ck_rate_provider_endpoints_status CHECK (
        (
            status = 'ACTIVE'
            AND status_reason_code IS NULL
        )
        OR (
            status IN ('DISABLED', 'QUARANTINED')
            AND status_reason_code ~ '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
        )
    ),
    CONSTRAINT ck_rate_provider_endpoints_version CHECK (
        config_version >= 1
    ),
    CONSTRAINT ck_rate_provider_endpoints_metadata CHECK (
        jsonb_typeof(public_metadata) = 'object'
        AND pg_column_size(public_metadata) <= 8192
        AND NOT pricing.jsonb_contains_sensitive_key_v1(public_metadata)
    )
);

CREATE TABLE pricing.rate_provider_pair_configs (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    provider_id uuid NOT NULL
        REFERENCES pricing.rate_providers(id) ON DELETE RESTRICT,
    provider_endpoint_id uuid NOT NULL,
    rate_pair_id uuid NOT NULL
        REFERENCES pricing.exchange_rate_pairs(id) ON DELETE RESTRICT,
    provider_config_version integer NOT NULL,
    endpoint_config_version integer NOT NULL,
    rate_pair_config_version integer NOT NULL,
    source_name varchar(80) NOT NULL,
    poll_interval_seconds integer NOT NULL DEFAULT 10,
    max_observation_age_seconds integer NOT NULL,
    max_future_skew_seconds integer NOT NULL DEFAULT 30,
    max_validity_seconds integer NOT NULL,
    failure_threshold smallint NOT NULL DEFAULT 3,
    base_backoff_seconds integer NOT NULL DEFAULT 5,
    max_backoff_seconds integer NOT NULL DEFAULT 300,
    fixed_rate numeric(38,18),
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    status_reason_code varchar(64),
    config_version integer NOT NULL DEFAULT 1,
    public_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status_changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_rate_provider_pair_endpoint
        FOREIGN KEY (provider_endpoint_id, provider_id)
        REFERENCES pricing.rate_provider_endpoints(id, provider_id)
        ON DELETE RESTRICT,
    CONSTRAINT uq_rate_provider_pair_provider UNIQUE (
        provider_id,
        rate_pair_id
    ),
    CONSTRAINT uq_rate_provider_pair_source UNIQUE (
        rate_pair_id,
        source_name
    ),
    CONSTRAINT uq_rate_provider_pair_identity UNIQUE (
        id,
        provider_id,
        provider_endpoint_id
    ),
    CONSTRAINT ck_rate_provider_pair_versions CHECK (
        provider_config_version >= 1
        AND endpoint_config_version >= 1
        AND rate_pair_config_version >= 1
        AND config_version >= 1
    ),
    CONSTRAINT ck_rate_provider_pair_source CHECK (
        source_name = upper(btrim(source_name))
        AND source_name ~ '^[A-Z0-9][A-Z0-9_.:-]{1,79}$'
    ),
    CONSTRAINT ck_rate_provider_pair_poll_policy CHECK (
        poll_interval_seconds BETWEEN 5 AND 86400
        AND max_observation_age_seconds BETWEEN 1 AND 86400
        AND poll_interval_seconds <= max_observation_age_seconds
        AND max_future_skew_seconds BETWEEN 0 AND 300
        AND max_validity_seconds BETWEEN 1 AND 86400
        AND failure_threshold BETWEEN 1 AND 20
        AND base_backoff_seconds BETWEEN 1 AND 3600
        AND max_backoff_seconds BETWEEN base_backoff_seconds AND 86400
    ),
    CONSTRAINT ck_rate_provider_pair_fixed_rate CHECK (
        fixed_rate IS NULL
        OR (
            fixed_rate > 0
            AND fixed_rate < power(10::numeric, 20)
        )
    ),
    CONSTRAINT ck_rate_provider_pair_status CHECK (
        (
            status = 'ACTIVE'
            AND status_reason_code IS NULL
        )
        OR (
            status = 'DISABLED'
            AND status_reason_code ~ '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
        )
    ),
    CONSTRAINT ck_rate_provider_pair_metadata CHECK (
        jsonb_typeof(public_metadata) = 'object'
        AND pg_column_size(public_metadata) <= 8192
        AND NOT pricing.jsonb_contains_sensitive_key_v1(public_metadata)
    )
);

CREATE TABLE pricing.rate_provider_runtime_states (
    provider_pair_config_id uuid PRIMARY KEY
        REFERENCES pricing.rate_provider_pair_configs(id)
        ON DELETE CASCADE,
    provider_pair_config_version integer NOT NULL,
    source_status varchar(24) NOT NULL DEFAULT 'READY',
    consecutive_failures integer NOT NULL DEFAULT 0,
    next_poll_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_owner uuid,
    lease_generation bigint NOT NULL DEFAULT 0,
    lease_expires_at timestamptz,
    last_claimed_at timestamptz,
    last_success_at timestamptz,
    last_failure_at timestamptz,
    last_observation_at timestamptz,
    last_error_code varchar(64),
    last_http_status integer,
    last_latency_ms integer,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT ck_rate_provider_runtime_version CHECK (
        provider_pair_config_version >= 1
    ),
    CONSTRAINT ck_rate_provider_runtime_status CHECK (
        source_status IN (
            'READY',
            'HEALTHY',
            'DEGRADED',
            'CIRCUIT_OPEN',
            'PROBING',
            'DISABLED',
            'STALE_CONFIG'
        )
    ),
    CONSTRAINT ck_rate_provider_runtime_failures CHECK (
        consecutive_failures BETWEEN 0 AND 1000000
    ),
    CONSTRAINT ck_rate_provider_runtime_lease CHECK (
        lease_generation >= 0
        AND (
            (
                lease_owner IS NULL
                AND lease_expires_at IS NULL
            )
            OR (
                lease_owner IS NOT NULL
                AND lease_expires_at IS NOT NULL
                AND lease_expires_at > last_claimed_at
            )
        )
    ),
    CONSTRAINT ck_rate_provider_runtime_error CHECK (
        last_error_code IS NULL
        OR last_error_code ~ '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
    ),
    CONSTRAINT ck_rate_provider_runtime_http CHECK (
        last_http_status IS NULL
        OR last_http_status BETWEEN 100 AND 599
    ),
    CONSTRAINT ck_rate_provider_runtime_latency CHECK (
        last_latency_ms IS NULL
        OR last_latency_ms BETWEEN 0 AND 600000
    )
);

CREATE INDEX ix_rate_provider_runtime_due
    ON pricing.rate_provider_runtime_states (
        next_poll_at,
        provider_pair_config_id
    )
    WHERE source_status NOT IN ('DISABLED', 'STALE_CONFIG');

-- Preserve pre-v24 evidence for audit, but fail closed: observations that
-- were not emitted through a registered provider can no longer participate
-- in a new quote. The marker permits an exact, safe rollback if no v24
-- provider configuration or registered observation has subsequently existed.
ALTER TABLE pricing.exchange_rate_observations
    DROP CONSTRAINT uq_exchange_rate_observation,
    ADD COLUMN ingestion_origin varchar(20) NOT NULL DEFAULT 'LEGACY',
    ADD COLUMN provider_id uuid,
    ADD COLUMN provider_config_version integer,
    ADD COLUMN provider_endpoint_id uuid,
    ADD COLUMN endpoint_config_version integer,
    ADD COLUMN provider_pair_config_id uuid,
    ADD COLUMN provider_pair_config_version integer,
    ADD COLUMN external_observation_id_sha256 bytea,
    ADD COLUMN ingestion_fingerprint_sha256 bytea,
    ADD COLUMN received_at timestamptz,
    ADD COLUMN legacy_migration_revoked_at timestamptz;

WITH migration_clock AS (
    SELECT clock_timestamp() AS revoked_at
)
UPDATE pricing.exchange_rate_observations AS observation
SET status = 'REVOKED',
    revoked_at = migration_clock.revoked_at,
    legacy_migration_revoked_at = migration_clock.revoked_at
FROM migration_clock
WHERE observation.status = 'ACTIVE';

ALTER TABLE pricing.exchange_rate_observations
    ADD CONSTRAINT fk_rate_observation_registered_source
        FOREIGN KEY (
            provider_pair_config_id,
            provider_id,
            provider_endpoint_id
        )
        REFERENCES pricing.rate_provider_pair_configs(
            id,
            provider_id,
            provider_endpoint_id
        )
        ON DELETE RESTRICT,
    ADD CONSTRAINT uq_rate_observation_external_id UNIQUE (
        provider_pair_config_id,
        external_observation_id_sha256
    ),
    ADD CONSTRAINT ck_rate_observation_ingestion_origin CHECK (
        (
            ingestion_origin = 'LEGACY'
            AND provider_id IS NULL
            AND provider_config_version IS NULL
            AND provider_endpoint_id IS NULL
            AND endpoint_config_version IS NULL
            AND provider_pair_config_id IS NULL
            AND provider_pair_config_version IS NULL
            AND external_observation_id_sha256 IS NULL
            AND ingestion_fingerprint_sha256 IS NULL
            AND received_at IS NULL
            AND status = 'REVOKED'
        )
        OR (
            ingestion_origin = 'REGISTERED_PROVIDER'
            AND provider_id IS NOT NULL
            AND provider_config_version >= 1
            AND provider_endpoint_id IS NOT NULL
            AND endpoint_config_version >= 1
            AND provider_pair_config_id IS NOT NULL
            AND provider_pair_config_version >= 1
            AND octet_length(external_observation_id_sha256) = 32
            AND external_observation_id_sha256 <>
                decode(repeat('00', 32), 'hex')
            AND octet_length(ingestion_fingerprint_sha256) = 32
            AND ingestion_fingerprint_sha256 <>
                decode(repeat('00', 32), 'hex')
            AND received_at IS NOT NULL
            AND legacy_migration_revoked_at IS NULL
        )
    ),
    ADD CONSTRAINT ck_rate_observation_registered_evidence CHECK (
        ingestion_origin = 'LEGACY'
        OR NOT pricing.jsonb_contains_sensitive_key_v1(evidence)
    );

CREATE INDEX ix_rate_observations_registered_source
    ON pricing.exchange_rate_observations (
        provider_pair_config_id,
        provider_pair_config_version,
        observed_at DESC
    )
    WHERE ingestion_origin = 'REGISTERED_PROVIDER'
      AND status = 'ACTIVE';

-- Configuration rows are versioned. Every update invalidates outstanding
-- leases and observations; stale workers therefore cannot commit evidence
-- after an operator changes a provider, endpoint, or pair policy.
CREATE FUNCTION pricing.enforce_rate_provider_update_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, pg_temp
AS $function$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.provider_code IS DISTINCT FROM OLD.provider_code
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'rate provider identity is immutable';
    END IF;

    IF NEW.config_version IS DISTINCT FROM OLD.config_version + 1 THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE =
                'rate provider update must increment config_version by one';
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

CREATE FUNCTION pricing.enforce_rate_provider_endpoint_update_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, pg_temp
AS $function$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.provider_id IS DISTINCT FROM OLD.provider_id
       OR NEW.endpoint_code IS DISTINCT FROM OLD.endpoint_code
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'rate provider endpoint identity is immutable';
    END IF;

    IF NEW.config_version IS DISTINCT FROM OLD.config_version + 1 THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE =
                'rate provider endpoint update must increment config_version by one';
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

CREATE FUNCTION pricing.enforce_rate_provider_pair_config_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, chain, pg_temp
AS $function$
DECLARE
    v_dependency record;
    v_official_contract constant varchar :=
        'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';
    v_official_contract_canonical constant bytea :=
        decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex');
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.provider_id IS DISTINCT FROM OLD.provider_id
           OR NEW.provider_endpoint_id IS DISTINCT FROM
              OLD.provider_endpoint_id
           OR NEW.rate_pair_id IS DISTINCT FROM OLD.rate_pair_id
           OR NEW.source_name IS DISTINCT FROM OLD.source_name
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
        THEN
            RAISE EXCEPTION USING ERRCODE = '23514',
                MESSAGE = 'rate provider pair identity is immutable';
        END IF;

        IF NEW.config_version IS DISTINCT FROM OLD.config_version + 1 THEN
            RAISE EXCEPTION USING ERRCODE = '23514',
                MESSAGE =
                    'rate provider pair update must increment config_version by one';
        END IF;
        NEW.updated_at := clock_timestamp();
        IF NEW.status IS DISTINCT FROM OLD.status THEN
            NEW.status_changed_at := NEW.updated_at;
        ELSE
            NEW.status_changed_at := OLD.status_changed_at;
        END IF;
    END IF;

    SELECT
        provider.provider_type,
        provider.status AS provider_status,
        provider.config_version AS current_provider_version,
        endpoint.endpoint_kind,
        endpoint.status AS endpoint_status,
        endpoint.config_version AS current_endpoint_version,
        rate_pair.status AS rate_pair_status,
        rate_pair.config_version AS current_rate_pair_version,
        rate_pair.min_rate,
        rate_pair.max_rate,
        rate_pair.max_quote_age_seconds,
        rate_pair.quote_commit_margin_seconds,
        pricing_currency.kind AS pricing_currency_kind,
        pricing_currency.status AS pricing_currency_status,
        chain_asset.network,
        chain_asset.chain_id,
        chain_asset.asset_code,
        chain_asset.token_standard,
        chain_asset.contract_address,
        chain_asset.contract_address_canonical,
        chain_asset.decimals,
        chain_asset.finality_policy,
        chain_asset.status AS chain_asset_status,
        settlement_currency.code AS settlement_currency_code,
        settlement_currency.kind AS settlement_currency_kind,
        settlement_currency.status AS settlement_currency_status
    INTO v_dependency
    FROM pricing.rate_providers AS provider
    JOIN pricing.rate_provider_endpoints AS endpoint
      ON endpoint.id = NEW.provider_endpoint_id
     AND endpoint.provider_id = provider.id
    JOIN pricing.exchange_rate_pairs AS rate_pair
      ON rate_pair.id = NEW.rate_pair_id
    JOIN pricing.currencies AS pricing_currency
      ON pricing_currency.id = rate_pair.pricing_currency_id
    JOIN chain.chain_assets AS chain_asset
      ON chain_asset.id = rate_pair.payment_chain_asset_id
    JOIN pricing.currencies AS settlement_currency
      ON settlement_currency.id = chain_asset.currency_id
    WHERE provider.id = NEW.provider_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23503',
            MESSAGE = 'rate provider pair dependency does not exist';
    END IF;

    IF NEW.provider_config_version IS DISTINCT FROM
       v_dependency.current_provider_version
       OR NEW.endpoint_config_version IS DISTINCT FROM
          v_dependency.current_endpoint_version
       OR NEW.rate_pair_config_version IS DISTINCT FROM
          v_dependency.current_rate_pair_version
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'rate provider pair dependency version is stale';
    END IF;

    IF v_dependency.pricing_currency_kind NOT IN ('FIAT', 'CRYPTO')
       OR v_dependency.network IS DISTINCT FROM 'TRON'
       OR v_dependency.chain_id IS DISTINCT FROM 'mainnet'
       OR v_dependency.asset_code IS DISTINCT FROM 'USDT'
       OR v_dependency.token_standard IS DISTINCT FROM 'TRC20'
       OR v_dependency.contract_address IS DISTINCT FROM
          v_official_contract
       OR v_dependency.contract_address_canonical IS DISTINCT FROM
          v_official_contract_canonical
       OR v_dependency.decimals IS DISTINCT FROM 6
       OR v_dependency.finality_policy IS DISTINCT FROM 'SOLIDIFIED'
       OR v_dependency.settlement_currency_code IS DISTINCT FROM 'USDT'
       OR v_dependency.settlement_currency_kind IS DISTINCT FROM 'CRYPTO'
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE =
                'v1 rate provider settlement must be official USDT-TRC20 mainnet';
    END IF;

    IF NEW.max_observation_age_seconds >
       v_dependency.max_quote_age_seconds
       OR NEW.max_validity_seconds >
          v_dependency.max_quote_age_seconds
       OR NEW.max_validity_seconds <=
          v_dependency.quote_commit_margin_seconds
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'rate provider freshness exceeds rate-pair policy';
    END IF;

    IF (
        v_dependency.provider_type = 'MARKET_API'
        AND (
            v_dependency.endpoint_kind <> 'HTTPS_JSON'
            OR NEW.fixed_rate IS NOT NULL
        )
    ) OR (
        v_dependency.provider_type = 'MANUAL_FIXED'
        AND (
            v_dependency.endpoint_kind <> 'INTERNAL_FIXED'
            OR NEW.fixed_rate IS NULL
            OR NEW.fixed_rate < v_dependency.min_rate
            OR NEW.fixed_rate > v_dependency.max_rate
        )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'rate provider type and pair source policy disagree';
    END IF;

    IF NEW.status = 'ACTIVE'
       AND (
           v_dependency.provider_status <> 'ACTIVE'
           OR v_dependency.endpoint_status <> 'ACTIVE'
           OR v_dependency.rate_pair_status <> 'ACTIVE'
           OR v_dependency.pricing_currency_status <> 'ACTIVE'
           OR v_dependency.chain_asset_status <> 'ACTIVE'
           OR v_dependency.settlement_currency_status <> 'ACTIVE'
       )
    THEN
        RAISE EXCEPTION USING ERRCODE = '23514',
            MESSAGE = 'active rate provider pair has an inactive dependency';
    END IF;

    RETURN NEW;
END
$function$;

CREATE FUNCTION pricing.invalidate_rate_provider_dependents_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, pg_temp
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
BEGIN
    UPDATE pricing.exchange_rate_observations AS observation
    SET status = 'REVOKED',
        revoked_at = v_now
    WHERE observation.provider_id = NEW.id
      AND observation.status = 'ACTIVE';

    UPDATE pricing.rate_provider_runtime_states AS runtime_state
    SET source_status = CASE
            WHEN NEW.status = 'ACTIVE' THEN 'STALE_CONFIG'
            ELSE 'DISABLED'
        END,
        lease_owner = NULL,
        lease_expires_at = NULL,
        next_poll_at = 'infinity'::timestamptz,
        updated_at = v_now
    FROM pricing.rate_provider_pair_configs AS pair_config
    WHERE pair_config.id = runtime_state.provider_pair_config_id
      AND pair_config.provider_id = NEW.id;
    RETURN NULL;
END
$function$;

CREATE FUNCTION pricing.invalidate_rate_endpoint_dependents_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, pg_temp
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
BEGIN
    UPDATE pricing.exchange_rate_observations AS observation
    SET status = 'REVOKED',
        revoked_at = v_now
    WHERE observation.provider_endpoint_id = NEW.id
      AND observation.status = 'ACTIVE';

    UPDATE pricing.rate_provider_runtime_states AS runtime_state
    SET source_status = CASE
            WHEN NEW.status = 'ACTIVE' THEN 'STALE_CONFIG'
            ELSE 'DISABLED'
        END,
        lease_owner = NULL,
        lease_expires_at = NULL,
        next_poll_at = 'infinity'::timestamptz,
        updated_at = v_now
    FROM pricing.rate_provider_pair_configs AS pair_config
    WHERE pair_config.id = runtime_state.provider_pair_config_id
      AND pair_config.provider_endpoint_id = NEW.id;
    RETURN NULL;
END
$function$;

CREATE FUNCTION pricing.reset_rate_provider_pair_runtime_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, pg_temp
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
BEGIN
    IF TG_OP = 'UPDATE' THEN
        UPDATE pricing.exchange_rate_observations AS observation
        SET status = 'REVOKED',
            revoked_at = v_now
        WHERE observation.provider_pair_config_id = NEW.id
          AND observation.status = 'ACTIVE';
    END IF;

    INSERT INTO pricing.rate_provider_runtime_states (
        provider_pair_config_id,
        provider_pair_config_version,
        source_status,
        consecutive_failures,
        next_poll_at,
        lease_owner,
        lease_generation,
        lease_expires_at,
        updated_at
    )
    VALUES (
        NEW.id,
        NEW.config_version,
        CASE WHEN NEW.status = 'ACTIVE' THEN 'READY' ELSE 'DISABLED' END,
        0,
        CASE
            WHEN NEW.status = 'ACTIVE' THEN v_now
            ELSE 'infinity'::timestamptz
        END,
        NULL,
        0,
        NULL,
        v_now
    )
    ON CONFLICT (provider_pair_config_id)
    DO UPDATE SET
        provider_pair_config_version =
            EXCLUDED.provider_pair_config_version,
        source_status = EXCLUDED.source_status,
        consecutive_failures = 0,
        next_poll_at = EXCLUDED.next_poll_at,
        lease_owner = NULL,
        lease_generation = 0,
        lease_expires_at = NULL,
        last_claimed_at = NULL,
        last_success_at = NULL,
        last_failure_at = NULL,
        last_observation_at = NULL,
        last_error_code = NULL,
        last_http_status = NULL,
        last_latency_ms = NULL,
        updated_at = EXCLUDED.updated_at;
    RETURN NULL;
END
$function$;

CREATE FUNCTION pricing.invalidate_rate_pair_provider_dependents_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, pg_temp
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
BEGIN
    UPDATE pricing.exchange_rate_observations AS observation
    SET status = 'REVOKED',
        revoked_at = v_now
    WHERE observation.rate_pair_id = NEW.id
      AND observation.status = 'ACTIVE';

    UPDATE pricing.rate_provider_runtime_states AS runtime_state
    SET source_status = 'STALE_CONFIG',
        lease_owner = NULL,
        lease_expires_at = NULL,
        next_poll_at = 'infinity'::timestamptz,
        updated_at = v_now
    FROM pricing.rate_provider_pair_configs AS pair_config
    WHERE pair_config.id = runtime_state.provider_pair_config_id
      AND pair_config.rate_pair_id = NEW.id;
    RETURN NULL;
END
$function$;

CREATE FUNCTION pricing.enforce_rate_observation_append_only_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, pg_temp
AS $function$
BEGIN
    IF ROW(
        NEW.id,
        NEW.rate_pair_id,
        NEW.pair_config_version,
        NEW.source_name,
        NEW.trust_domain,
        NEW.source_kind,
        NEW.rate,
        NEW.observed_at,
        NEW.valid_until,
        NEW.evidence,
        NEW.evidence_sha256,
        NEW.created_at,
        NEW.ingestion_origin,
        NEW.provider_id,
        NEW.provider_config_version,
        NEW.provider_endpoint_id,
        NEW.endpoint_config_version,
        NEW.provider_pair_config_id,
        NEW.provider_pair_config_version,
        NEW.external_observation_id_sha256,
        NEW.ingestion_fingerprint_sha256,
        NEW.received_at,
        NEW.legacy_migration_revoked_at
    ) IS DISTINCT FROM ROW(
        OLD.id,
        OLD.rate_pair_id,
        OLD.pair_config_version,
        OLD.source_name,
        OLD.trust_domain,
        OLD.source_kind,
        OLD.rate,
        OLD.observed_at,
        OLD.valid_until,
        OLD.evidence,
        OLD.evidence_sha256,
        OLD.created_at,
        OLD.ingestion_origin,
        OLD.provider_id,
        OLD.provider_config_version,
        OLD.provider_endpoint_id,
        OLD.endpoint_config_version,
        OLD.provider_pair_config_id,
        OLD.provider_pair_config_version,
        OLD.external_observation_id_sha256,
        OLD.ingestion_fingerprint_sha256,
        OLD.received_at,
        OLD.legacy_migration_revoked_at
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'exchange-rate observation evidence is immutable';
    END IF;

    IF OLD.status <> 'ACTIVE'
       OR NEW.status <> 'REVOKED'
       OR OLD.revoked_at IS NOT NULL
       OR NEW.revoked_at IS NULL
    THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE =
                'exchange-rate observation permits only ACTIVE to REVOKED';
    END IF;
    RETURN NEW;
END
$function$;

CREATE FUNCTION pricing.reject_rate_observation_removal_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, pg_temp
AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000',
        MESSAGE = 'exchange-rate observations are append-only evidence';
END
$function$;

CREATE TRIGGER enforce_rate_provider_update
BEFORE UPDATE ON pricing.rate_providers
FOR EACH ROW
EXECUTE FUNCTION pricing.enforce_rate_provider_update_v1();

CREATE TRIGGER invalidate_rate_provider_dependents
AFTER UPDATE ON pricing.rate_providers
FOR EACH ROW
EXECUTE FUNCTION pricing.invalidate_rate_provider_dependents_v1();

CREATE TRIGGER enforce_rate_provider_endpoint_update
BEFORE UPDATE ON pricing.rate_provider_endpoints
FOR EACH ROW
EXECUTE FUNCTION pricing.enforce_rate_provider_endpoint_update_v1();

CREATE TRIGGER invalidate_rate_endpoint_dependents
AFTER UPDATE ON pricing.rate_provider_endpoints
FOR EACH ROW
EXECUTE FUNCTION pricing.invalidate_rate_endpoint_dependents_v1();

CREATE TRIGGER enforce_rate_provider_pair_config
BEFORE INSERT OR UPDATE ON pricing.rate_provider_pair_configs
FOR EACH ROW
EXECUTE FUNCTION pricing.enforce_rate_provider_pair_config_v1();

CREATE TRIGGER reset_rate_provider_pair_runtime
AFTER INSERT OR UPDATE ON pricing.rate_provider_pair_configs
FOR EACH ROW
EXECUTE FUNCTION pricing.reset_rate_provider_pair_runtime_v1();

CREATE TRIGGER invalidate_rate_pair_provider_dependents
AFTER UPDATE ON pricing.exchange_rate_pairs
FOR EACH ROW
WHEN (
    OLD.pricing_currency_id IS DISTINCT FROM NEW.pricing_currency_id
    OR OLD.payment_chain_asset_id IS DISTINCT FROM
       NEW.payment_chain_asset_id
    OR OLD.direction IS DISTINCT FROM NEW.direction
    OR OLD.min_rate IS DISTINCT FROM NEW.min_rate
    OR OLD.max_rate IS DISTINCT FROM NEW.max_rate
    OR OLD.max_quote_age_seconds IS DISTINCT FROM
       NEW.max_quote_age_seconds
    OR OLD.min_source_count IS DISTINCT FROM NEW.min_source_count
    OR OLD.max_source_deviation_bps IS DISTINCT FROM
       NEW.max_source_deviation_bps
    OR OLD.max_total_markup_bps IS DISTINCT FROM
       NEW.max_total_markup_bps
    OR OLD.quote_commit_margin_seconds IS DISTINCT FROM
       NEW.quote_commit_margin_seconds
    OR OLD.status IS DISTINCT FROM NEW.status
    OR OLD.config_version IS DISTINCT FROM NEW.config_version
)
EXECUTE FUNCTION pricing.invalidate_rate_pair_provider_dependents_v1();

CREATE TRIGGER enforce_rate_observation_append_only
BEFORE UPDATE ON pricing.exchange_rate_observations
FOR EACH ROW
EXECUTE FUNCTION pricing.enforce_rate_observation_append_only_v1();

CREATE TRIGGER reject_rate_observation_delete
BEFORE DELETE ON pricing.exchange_rate_observations
FOR EACH ROW
EXECUTE FUNCTION pricing.reject_rate_observation_removal_v1();

CREATE TRIGGER reject_rate_observation_truncate
BEFORE TRUNCATE ON pricing.exchange_rate_observations
FOR EACH STATEMENT
EXECUTE FUNCTION pricing.reject_rate_observation_removal_v1();

-- Atomically leases due sources. This is intentionally not a naked list:
-- multiple ingestor replicas cannot poll the same source generation.
CREATE FUNCTION pricing.claim_due_rate_provider_pairs_v1(
    p_lease_owner uuid,
    p_lease_seconds integer,
    p_limit integer
)
RETURNS TABLE (
    result_provider_pair_config_id uuid,
    result_provider_pair_config_version integer,
    result_provider_id uuid,
    result_provider_config_version integer,
    result_provider_code varchar,
    result_provider_type varchar,
    result_trust_domain varchar,
    result_provider_metadata jsonb,
    result_endpoint_id uuid,
    result_endpoint_config_version integer,
    result_endpoint_code varchar,
    result_endpoint_kind varchar,
    result_endpoint_uri text,
    result_auth_scheme varchar,
    result_credential_secret_ref text,
    result_credential_fingerprint_sha256 bytea,
    result_endpoint_metadata jsonb,
    result_rate_pair_id uuid,
    result_rate_pair_config_version integer,
    result_pricing_currency_code varchar,
    result_pricing_currency_kind varchar,
    result_payment_network varchar,
    result_payment_chain_id varchar,
    result_payment_asset varchar,
    result_payment_token_standard varchar,
    result_payment_contract_address varchar,
    result_payment_asset_decimals smallint,
    result_direction varchar,
    result_source_name varchar,
    result_pair_metadata jsonb,
    result_poll_interval_seconds integer,
    result_connect_timeout_ms integer,
    result_request_timeout_ms integer,
    result_max_response_bytes integer,
    result_max_redirects smallint,
    result_max_observation_age_seconds integer,
    result_max_future_skew_seconds integer,
    result_max_validity_seconds integer,
    result_fixed_rate numeric,
    result_lease_generation bigint,
    result_lease_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, chain, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_zero_uuid constant uuid :=
        '00000000-0000-0000-0000-000000000000'::uuid;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_rate_ingestor',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'rate ingestor runtime role required';
    END IF;

    IF p_lease_owner IS NULL
       OR p_lease_owner = v_zero_uuid
       OR p_lease_seconds IS NULL
       OR p_lease_seconds NOT BETWEEN 5 AND 300
       OR p_limit IS NULL
       OR p_limit NOT BETWEEN 1 AND 100
    THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'invalid rate provider claim parameters';
    END IF;

    RETURN QUERY
    WITH due_source AS MATERIALIZED (
        SELECT runtime_state.provider_pair_config_id
        FROM pricing.rate_provider_runtime_states AS runtime_state
        JOIN pricing.rate_provider_pair_configs AS pair_config
          ON pair_config.id = runtime_state.provider_pair_config_id
        JOIN pricing.rate_providers AS provider
          ON provider.id = pair_config.provider_id
        JOIN pricing.rate_provider_endpoints AS endpoint
          ON endpoint.id = pair_config.provider_endpoint_id
        JOIN pricing.exchange_rate_pairs AS rate_pair
          ON rate_pair.id = pair_config.rate_pair_id
        JOIN pricing.currencies AS pricing_currency
          ON pricing_currency.id = rate_pair.pricing_currency_id
        JOIN chain.chain_assets AS chain_asset
          ON chain_asset.id = rate_pair.payment_chain_asset_id
        JOIN pricing.currencies AS settlement_currency
          ON settlement_currency.id = chain_asset.currency_id
        WHERE runtime_state.provider_pair_config_version =
              pair_config.config_version
          AND runtime_state.source_status NOT IN (
              'DISABLED',
              'STALE_CONFIG'
          )
          AND runtime_state.next_poll_at <= v_now
          AND (
              runtime_state.lease_owner IS NULL
              OR runtime_state.lease_expires_at <= v_now
          )
          AND runtime_state.lease_generation < 9223372036854775807
          AND pair_config.status = 'ACTIVE'
          AND provider.status = 'ACTIVE'
          AND endpoint.status = 'ACTIVE'
          AND rate_pair.status = 'ACTIVE'
          AND pricing_currency.status = 'ACTIVE'
          AND pricing_currency.kind IN ('FIAT', 'CRYPTO')
          AND settlement_currency.status = 'ACTIVE'
          AND settlement_currency.code = 'USDT'
          AND settlement_currency.kind = 'CRYPTO'
          AND provider.config_version =
              pair_config.provider_config_version
          AND endpoint.config_version =
              pair_config.endpoint_config_version
          AND rate_pair.config_version =
              pair_config.rate_pair_config_version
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
            runtime_state.next_poll_at,
            runtime_state.provider_pair_config_id
        FOR UPDATE OF runtime_state SKIP LOCKED
        LIMIT p_limit
    ),
    leased_source AS (
        UPDATE pricing.rate_provider_runtime_states AS runtime_state
        SET lease_owner = p_lease_owner,
            lease_generation = runtime_state.lease_generation + 1,
            lease_expires_at =
                v_now + pg_catalog.make_interval(secs => p_lease_seconds),
            last_claimed_at = v_now,
            source_status = CASE
                WHEN runtime_state.source_status = 'CIRCUIT_OPEN'
                    THEN 'PROBING'
                ELSE runtime_state.source_status
            END,
            updated_at = v_now
        FROM due_source
        WHERE runtime_state.provider_pair_config_id =
              due_source.provider_pair_config_id
        RETURNING
            runtime_state.provider_pair_config_id,
            runtime_state.lease_generation,
            runtime_state.lease_expires_at
    )
    SELECT
        pair_config.id,
        pair_config.config_version,
        provider.id,
        provider.config_version,
        provider.provider_code,
        provider.provider_type,
        provider.trust_domain,
        provider.public_metadata,
        endpoint.id,
        endpoint.config_version,
        endpoint.endpoint_code,
        endpoint.endpoint_kind,
        CASE
            WHEN endpoint.endpoint_kind = 'HTTPS_JSON' THEN
                'https://' || endpoint.host || endpoint.base_path
            ELSE NULL
        END,
        endpoint.auth_scheme,
        endpoint.credential_secret_ref,
        endpoint.credential_fingerprint_sha256,
        endpoint.public_metadata,
        rate_pair.id,
        rate_pair.config_version,
        pricing_currency.code,
        pricing_currency.kind,
        chain_asset.network,
        chain_asset.chain_id,
        chain_asset.asset_code,
        chain_asset.token_standard,
        chain_asset.contract_address,
        chain_asset.decimals,
        rate_pair.direction,
        pair_config.source_name,
        pair_config.public_metadata,
        pair_config.poll_interval_seconds,
        endpoint.connect_timeout_ms,
        endpoint.request_timeout_ms,
        endpoint.max_response_bytes,
        endpoint.max_redirects,
        pair_config.max_observation_age_seconds,
        pair_config.max_future_skew_seconds,
        pair_config.max_validity_seconds,
        pair_config.fixed_rate,
        leased_source.lease_generation,
        leased_source.lease_expires_at
    FROM leased_source
    JOIN pricing.rate_provider_pair_configs AS pair_config
      ON pair_config.id = leased_source.provider_pair_config_id
    JOIN pricing.rate_providers AS provider
      ON provider.id = pair_config.provider_id
    JOIN pricing.rate_provider_endpoints AS endpoint
      ON endpoint.id = pair_config.provider_endpoint_id
    JOIN pricing.exchange_rate_pairs AS rate_pair
      ON rate_pair.id = pair_config.rate_pair_id
    JOIN pricing.currencies AS pricing_currency
      ON pricing_currency.id = rate_pair.pricing_currency_id
    JOIN chain.chain_assets AS chain_asset
      ON chain_asset.id = rate_pair.payment_chain_asset_id
    ORDER BY pair_config.id;
END
$function$;

CREATE FUNCTION pricing.complete_rate_provider_poll_v1(
    p_provider_pair_config_id uuid,
    p_expected_config_version integer,
    p_lease_owner uuid,
    p_lease_generation bigint,
    p_outcome varchar,
    p_error_code varchar,
    p_http_status integer,
    p_latency_ms integer
)
RETURNS TABLE (
    result_status text,
    result_source_status varchar,
    result_consecutive_failures integer,
    result_next_poll_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_state record;
    v_failures integer;
    v_delay_seconds integer;
    v_source_status varchar;
    v_next_poll_at timestamptz;
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_rate_ingestor',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'rate ingestor runtime role required';
    END IF;

    IF p_provider_pair_config_id IS NULL
       OR p_expected_config_version IS NULL
       OR p_expected_config_version < 1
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
           p_http_status IS NOT NULL
           AND p_http_status NOT BETWEEN 100 AND 599
       )
       OR (
           p_outcome = 'SUCCESS'
           AND (
               p_error_code IS NOT NULL
               OR p_http_status IS NOT NULL
                   AND p_http_status NOT BETWEEN 200 AND 299
           )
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
        pair_config.config_version,
        pair_config.poll_interval_seconds,
        pair_config.failure_threshold,
        pair_config.base_backoff_seconds,
        pair_config.max_backoff_seconds,
        runtime_state.provider_pair_config_version,
        runtime_state.source_status,
        runtime_state.consecutive_failures,
        runtime_state.lease_owner,
        runtime_state.lease_generation,
        runtime_state.lease_expires_at
    INTO v_state
    FROM pricing.rate_provider_pair_configs AS pair_config
    JOIN pricing.rate_provider_runtime_states AS runtime_state
      ON runtime_state.provider_pair_config_id = pair_config.id
    WHERE pair_config.id = p_provider_pair_config_id
    FOR UPDATE OF runtime_state;

    IF NOT FOUND
       OR v_state.config_version IS DISTINCT FROM
          p_expected_config_version
       OR v_state.provider_pair_config_version IS DISTINCT FROM
          p_expected_config_version
    THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            NULL::varchar,
            NULL::integer,
            NULL::timestamptz;
        RETURN;
    END IF;

    IF v_state.lease_owner IS DISTINCT FROM p_lease_owner
       OR v_state.lease_generation IS DISTINCT FROM p_lease_generation
       OR v_state.lease_expires_at IS NULL
       OR v_state.lease_expires_at <= v_now
    THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            v_state.source_status::varchar,
            v_state.consecutive_failures,
            NULL::timestamptz;
        RETURN;
    END IF;

    IF p_outcome = 'SUCCESS' THEN
        v_failures := 0;
        v_source_status := 'HEALTHY';
        v_delay_seconds := v_state.poll_interval_seconds;
    ELSE
        v_failures := least(
            v_state.consecutive_failures + 1,
            1000000
        );
        IF p_outcome = 'PERMANENT_FAILURE'
           OR v_failures >= v_state.failure_threshold
        THEN
            v_source_status := 'CIRCUIT_OPEN';
        ELSE
            v_source_status := 'DEGRADED';
        END IF;

        IF p_outcome = 'PERMANENT_FAILURE' THEN
            v_delay_seconds := v_state.max_backoff_seconds;
        ELSE
            v_delay_seconds := least(
                v_state.max_backoff_seconds::numeric,
                v_state.base_backoff_seconds::numeric
                * power(
                    2::numeric,
                    least(v_failures - 1, 30)
                )
            )::integer;
        END IF;
    END IF;

    v_next_poll_at :=
        v_now + pg_catalog.make_interval(secs => v_delay_seconds);

    UPDATE pricing.rate_provider_runtime_states AS runtime_state
    SET source_status = v_source_status,
        consecutive_failures = v_failures,
        next_poll_at = v_next_poll_at,
        lease_owner = NULL,
        lease_expires_at = NULL,
        last_success_at = CASE
            WHEN p_outcome = 'SUCCESS' THEN v_now
            ELSE runtime_state.last_success_at
        END,
        last_failure_at = CASE
            WHEN p_outcome <> 'SUCCESS' THEN v_now
            ELSE runtime_state.last_failure_at
        END,
        last_error_code = CASE
            WHEN p_outcome = 'SUCCESS' THEN NULL
            ELSE p_error_code
        END,
        last_http_status = p_http_status,
        last_latency_ms = p_latency_ms,
        updated_at = v_now
    WHERE runtime_state.provider_pair_config_id =
          p_provider_pair_config_id;

    IF v_source_status = 'CIRCUIT_OPEN' THEN
        UPDATE pricing.exchange_rate_observations AS observation
        SET status = 'REVOKED',
            revoked_at = v_now
        WHERE observation.provider_pair_config_id =
              p_provider_pair_config_id
          AND observation.status = 'ACTIVE';
    END IF;

    RETURN QUERY SELECT
        'COMPLETED'::text,
        v_source_status,
        v_failures,
        v_next_poll_at;
END
$function$;

CREATE FUNCTION pricing.ingest_exchange_rate_observation_v1(
    p_provider_id uuid,
    p_expected_provider_config_version integer,
    p_endpoint_id uuid,
    p_expected_endpoint_config_version integer,
    p_provider_pair_config_id uuid,
    p_expected_provider_pair_config_version integer,
    p_lease_owner uuid,
    p_lease_generation bigint,
    p_external_observation_id varchar,
    p_rate numeric,
    p_observed_at timestamptz,
    p_valid_until timestamptz,
    p_evidence jsonb
)
RETURNS TABLE (
    result_status text,
    result_observation_id uuid,
    result_replayed boolean,
    result_evidence_sha256 bytea
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pricing, chain, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz;
    v_external_id_sha256 bytea;
    v_evidence_sha256 bytea;
    v_fingerprint_sha256 bytea;
    v_existing record;
    v_source record;
    v_observation_id uuid;
    v_source_kind varchar;
    v_zero_uuid constant uuid :=
        '00000000-0000-0000-0000-000000000000'::uuid;
    v_official_contract constant varchar :=
        'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';
    v_official_contract_canonical constant bytea :=
        decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex');
BEGIN
    IF NOT pg_catalog.pg_has_role(
        session_user,
        'w2cpay_rate_ingestor',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501',
            MESSAGE = 'rate ingestor runtime role required';
    END IF;

    IF p_provider_id IS NULL
       OR p_provider_id = v_zero_uuid
       OR p_expected_provider_config_version IS NULL
       OR p_expected_provider_config_version < 1
       OR p_endpoint_id IS NULL
       OR p_endpoint_id = v_zero_uuid
       OR p_expected_endpoint_config_version IS NULL
       OR p_expected_endpoint_config_version < 1
       OR p_provider_pair_config_id IS NULL
       OR p_provider_pair_config_id = v_zero_uuid
       OR p_expected_provider_pair_config_version IS NULL
       OR p_expected_provider_pair_config_version < 1
       OR p_lease_owner IS NULL
       OR p_lease_owner = v_zero_uuid
       OR p_lease_generation IS NULL
       OR p_lease_generation < 1
       OR p_external_observation_id IS NULL
       OR p_external_observation_id <> btrim(p_external_observation_id)
       OR char_length(p_external_observation_id) NOT BETWEEN 1 AND 256
       OR p_external_observation_id ~ '[[:cntrl:]]'
       OR p_rate IS NULL
       OR p_rate <= 0
       OR p_rate >= power(10::numeric, 20)
       OR p_rate <> round(p_rate, 18)
       OR p_observed_at IS NULL
       OR p_valid_until IS NULL
       OR p_valid_until <= p_observed_at
       OR p_evidence IS NULL
       OR jsonb_typeof(p_evidence) <> 'object'
       OR pg_column_size(p_evidence) > 16384
       OR pricing.jsonb_contains_sensitive_key_v1(p_evidence)
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            NULL::uuid,
            false,
            NULL::bytea;
        RETURN;
    END IF;

    v_external_id_sha256 := public.digest(
        pg_catalog.convert_to(p_external_observation_id, 'UTF8'),
        'sha256'
    );
    v_evidence_sha256 := public.digest(
        pg_catalog.convert_to(p_evidence::text, 'UTF8'),
        'sha256'
    );
    v_fingerprint_sha256 := public.digest(
        pg_catalog.convert_to(
            p_provider_id::text || E'\n' ||
            p_expected_provider_config_version::text || E'\n' ||
            p_endpoint_id::text || E'\n' ||
            p_expected_endpoint_config_version::text || E'\n' ||
            p_provider_pair_config_id::text || E'\n' ||
            p_expected_provider_pair_config_version::text || E'\n' ||
            (p_rate::numeric(38,18))::text || E'\n' ||
            pg_catalog.to_char(
                p_observed_at AT TIME ZONE 'UTC',
                'YYYY-MM-DD"T"HH24:MI:SS.US'
            ) || E'Z\n' ||
            pg_catalog.to_char(
                p_valid_until AT TIME ZONE 'UTC',
                'YYYY-MM-DD"T"HH24:MI:SS.US'
            ) || E'Z\n' ||
            pg_catalog.encode(v_evidence_sha256, 'hex'),
            'UTF8'
        ),
        'sha256'
    );

    -- Serialize only one provider-local idempotency key. A hash collision in
    -- this advisory lock can reduce concurrency but cannot defeat the unique
    -- constraint or the full fingerprint comparison below.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            p_provider_pair_config_id::text || ':' ||
            pg_catalog.encode(v_external_id_sha256, 'hex'),
            0
        )
    );

    SELECT
        observation.id,
        observation.ingestion_fingerprint_sha256,
        observation.evidence_sha256,
        observation.status
    INTO v_existing
    FROM pricing.exchange_rate_observations AS observation
    WHERE observation.provider_pair_config_id =
          p_provider_pair_config_id
      AND observation.external_observation_id_sha256 =
          v_external_id_sha256
    FOR SHARE;

    IF FOUND THEN
        IF v_existing.ingestion_fingerprint_sha256 =
           v_fingerprint_sha256
           AND v_existing.status = 'ACTIVE'
        THEN
            RETURN QUERY SELECT
                'REPLAYED'::text,
                v_existing.id,
                true,
                v_existing.evidence_sha256;
        ELSIF v_existing.ingestion_fingerprint_sha256 =
              v_fingerprint_sha256
        THEN
            RETURN QUERY SELECT
                'INELIGIBLE'::text,
                v_existing.id,
                false,
                v_existing.evidence_sha256;
        ELSE
            RETURN QUERY SELECT
                'CONFLICT'::text,
                v_existing.id,
                false,
                v_existing.evidence_sha256;
        END IF;
        RETURN;
    END IF;

    SELECT
        provider.provider_type,
        provider.trust_domain,
        provider.status AS provider_status,
        provider.config_version AS provider_config_version,
        endpoint.status AS endpoint_status,
        endpoint.config_version AS endpoint_config_version,
        endpoint.endpoint_kind,
        pair_config.source_name,
        pair_config.status AS pair_config_status,
        pair_config.config_version AS pair_config_version,
        pair_config.provider_config_version AS bound_provider_version,
        pair_config.endpoint_config_version AS bound_endpoint_version,
        pair_config.rate_pair_config_version AS bound_rate_pair_version,
        pair_config.max_observation_age_seconds,
        pair_config.max_future_skew_seconds,
        pair_config.max_validity_seconds,
        pair_config.fixed_rate,
        rate_pair.id AS rate_pair_id,
        rate_pair.status AS rate_pair_status,
        rate_pair.config_version AS rate_pair_config_version,
        rate_pair.min_rate,
        rate_pair.max_rate,
        rate_pair.max_quote_age_seconds,
        rate_pair.quote_commit_margin_seconds,
        pricing_currency.kind AS pricing_currency_kind,
        pricing_currency.status AS pricing_currency_status,
        chain_asset.network,
        chain_asset.chain_id,
        chain_asset.asset_code,
        chain_asset.token_standard,
        chain_asset.contract_address,
        chain_asset.contract_address_canonical,
        chain_asset.decimals,
        chain_asset.finality_policy,
        chain_asset.status AS chain_asset_status,
        settlement_currency.code AS settlement_currency_code,
        settlement_currency.kind AS settlement_currency_kind,
        settlement_currency.status AS settlement_currency_status,
        runtime_state.provider_pair_config_version AS runtime_version,
        runtime_state.lease_owner,
        runtime_state.lease_generation,
        runtime_state.lease_expires_at
    INTO v_source
    FROM pricing.rate_provider_pair_configs AS pair_config
    JOIN pricing.rate_providers AS provider
      ON provider.id = pair_config.provider_id
    JOIN pricing.rate_provider_endpoints AS endpoint
      ON endpoint.id = pair_config.provider_endpoint_id
     AND endpoint.provider_id = provider.id
    JOIN pricing.exchange_rate_pairs AS rate_pair
      ON rate_pair.id = pair_config.rate_pair_id
    JOIN pricing.currencies AS pricing_currency
      ON pricing_currency.id = rate_pair.pricing_currency_id
    JOIN chain.chain_assets AS chain_asset
      ON chain_asset.id = rate_pair.payment_chain_asset_id
    JOIN pricing.currencies AS settlement_currency
      ON settlement_currency.id = chain_asset.currency_id
    JOIN pricing.rate_provider_runtime_states AS runtime_state
      ON runtime_state.provider_pair_config_id = pair_config.id
    WHERE pair_config.id = p_provider_pair_config_id
      AND provider.id = p_provider_id
      AND endpoint.id = p_endpoint_id
    FOR SHARE OF
        pair_config,
        provider,
        endpoint,
        rate_pair,
        pricing_currency,
        chain_asset,
        settlement_currency
    FOR UPDATE OF runtime_state;

    v_now := clock_timestamp();

    IF NOT FOUND
       OR v_source.provider_status IS DISTINCT FROM 'ACTIVE'
       OR v_source.endpoint_status IS DISTINCT FROM 'ACTIVE'
       OR v_source.pair_config_status IS DISTINCT FROM 'ACTIVE'
       OR v_source.rate_pair_status IS DISTINCT FROM 'ACTIVE'
       OR v_source.pricing_currency_status IS DISTINCT FROM 'ACTIVE'
       OR v_source.chain_asset_status IS DISTINCT FROM 'ACTIVE'
       OR v_source.settlement_currency_status IS DISTINCT FROM 'ACTIVE'
       OR v_source.provider_config_version IS DISTINCT FROM
          p_expected_provider_config_version
       OR v_source.endpoint_config_version IS DISTINCT FROM
          p_expected_endpoint_config_version
       OR v_source.pair_config_version IS DISTINCT FROM
          p_expected_provider_pair_config_version
       OR v_source.bound_provider_version IS DISTINCT FROM
          p_expected_provider_config_version
       OR v_source.bound_endpoint_version IS DISTINCT FROM
          p_expected_endpoint_config_version
       OR v_source.bound_rate_pair_version IS DISTINCT FROM
          v_source.rate_pair_config_version
       OR v_source.runtime_version IS DISTINCT FROM
          p_expected_provider_pair_config_version
       OR v_source.pricing_currency_kind NOT IN ('FIAT', 'CRYPTO')
       OR v_source.network IS DISTINCT FROM 'TRON'
       OR v_source.chain_id IS DISTINCT FROM 'mainnet'
       OR v_source.asset_code IS DISTINCT FROM 'USDT'
       OR v_source.token_standard IS DISTINCT FROM 'TRC20'
       OR v_source.contract_address IS DISTINCT FROM
          v_official_contract
       OR v_source.contract_address_canonical IS DISTINCT FROM
          v_official_contract_canonical
       OR v_source.decimals IS DISTINCT FROM 6
       OR v_source.finality_policy IS DISTINCT FROM 'SOLIDIFIED'
       OR v_source.settlement_currency_code IS DISTINCT FROM 'USDT'
       OR v_source.settlement_currency_kind IS DISTINCT FROM 'CRYPTO'
       OR p_rate < v_source.min_rate
       OR p_rate > v_source.max_rate
       OR (
           v_source.provider_type = 'MARKET_API'
           AND (
               v_source.endpoint_kind <> 'HTTPS_JSON'
               OR v_source.fixed_rate IS NOT NULL
           )
       )
       OR (
           v_source.provider_type = 'MANUAL_FIXED'
           AND (
               v_source.endpoint_kind <> 'INTERNAL_FIXED'
               OR v_source.fixed_rate IS NULL
               OR p_rate IS DISTINCT FROM v_source.fixed_rate
           )
       )
    THEN
        RETURN QUERY SELECT
            'INELIGIBLE'::text,
            NULL::uuid,
            false,
            v_evidence_sha256;
        RETURN;
    END IF;

    IF v_source.lease_owner IS DISTINCT FROM p_lease_owner
       OR v_source.lease_generation IS DISTINCT FROM p_lease_generation
       OR v_source.lease_expires_at IS NULL
       OR v_source.lease_expires_at <= v_now
    THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            NULL::uuid,
            false,
            v_evidence_sha256;
        RETURN;
    END IF;

    IF p_observed_at >
       v_now + pg_catalog.make_interval(
           secs => v_source.max_future_skew_seconds
       )
       OR p_observed_at <
          v_now - pg_catalog.make_interval(
              secs => v_source.max_observation_age_seconds
          )
       OR p_valid_until <=
          v_now + pg_catalog.make_interval(
              secs => v_source.quote_commit_margin_seconds
          )
       OR p_valid_until >
          p_observed_at + pg_catalog.make_interval(
              secs => least(
                  v_source.max_validity_seconds,
                  v_source.max_quote_age_seconds
              )
          )
    THEN
        RETURN QUERY SELECT
            'STALE'::text,
            NULL::uuid,
            false,
            v_evidence_sha256;
        RETURN;
    END IF;

    v_source_kind := CASE v_source.provider_type
        WHEN 'MARKET_API' THEN 'MARKET'
        WHEN 'MANUAL_FIXED' THEN 'MANUAL_FIXED'
    END;
    v_observation_id := infra.uuid_v7();

    BEGIN
        INSERT INTO pricing.exchange_rate_observations (
            id,
            rate_pair_id,
            pair_config_version,
            source_name,
            trust_domain,
            source_kind,
            rate,
            observed_at,
            valid_until,
            evidence,
            evidence_sha256,
            status,
            ingestion_origin,
            provider_id,
            provider_config_version,
            provider_endpoint_id,
            endpoint_config_version,
            provider_pair_config_id,
            provider_pair_config_version,
            external_observation_id_sha256,
            ingestion_fingerprint_sha256,
            received_at
        )
        VALUES (
            v_observation_id,
            v_source.rate_pair_id,
            v_source.rate_pair_config_version,
            v_source.source_name,
            v_source.trust_domain,
            v_source_kind,
            p_rate::numeric(38,18),
            p_observed_at,
            p_valid_until,
            p_evidence,
            v_evidence_sha256,
            'ACTIVE',
            'REGISTERED_PROVIDER',
            p_provider_id,
            p_expected_provider_config_version,
            p_endpoint_id,
            p_expected_endpoint_config_version,
            p_provider_pair_config_id,
            p_expected_provider_pair_config_version,
            v_external_id_sha256,
            v_fingerprint_sha256,
            v_now
        );
    EXCEPTION
        WHEN unique_violation THEN
            RETURN QUERY SELECT
                'CONFLICT'::text,
                NULL::uuid,
                false,
                v_evidence_sha256;
            RETURN;
    END;

    UPDATE pricing.rate_provider_runtime_states AS runtime_state
    SET last_observation_at = CASE
            WHEN runtime_state.last_observation_at IS NULL
                 OR runtime_state.last_observation_at < p_observed_at
                THEN p_observed_at
            ELSE runtime_state.last_observation_at
        END,
        updated_at = clock_timestamp()
    WHERE runtime_state.provider_pair_config_id =
          p_provider_pair_config_id
      AND runtime_state.provider_pair_config_version =
          p_expected_provider_pair_config_version
      AND runtime_state.lease_owner = p_lease_owner
      AND runtime_state.lease_generation = p_lease_generation;

    RETURN QUERY SELECT
        'INGESTED'::text,
        v_observation_id,
        false,
        v_evidence_sha256;
END
$function$;

COMMENT ON TABLE pricing.rate_providers IS
    'Trusted exchange-rate source identity; contains public metadata only';
COMMENT ON TABLE pricing.rate_provider_endpoints IS
    'SSRF-constrained endpoint metadata and external credential references; never credential plaintext';
COMMENT ON COLUMN
    pricing.rate_provider_endpoints.credential_secret_ref IS
    'Opaque reference resolved by the rate-ingestor secret store; never the secret value';
COMMENT ON COLUMN
    pricing.rate_provider_endpoints.credential_fingerprint_sha256 IS
    'Non-verifier rotation fingerprint supplied by deployment tooling; not used to authenticate';
COMMENT ON TABLE pricing.rate_provider_pair_configs IS
    'Version-bound FIAT or CRYPTO pricing source mapped to the fixed v1 USDT-TRC20 settlement asset';
COMMENT ON TABLE pricing.rate_provider_runtime_states IS
    'Lease, health, backoff, and circuit-breaker state writable only through SECURITY DEFINER functions';
COMMENT ON FUNCTION pricing.ingest_exchange_rate_observation_v1(
    uuid, integer, uuid, integer, uuid, integer, uuid, bigint,
    varchar, numeric, timestamptz, timestamptz, jsonb
) IS
    'Idempotent registered-provider observation ingestion; evidence and external ids are hashed server-side';

-- Normalize table and column ACLs after adding observation provenance.
REVOKE ALL PRIVILEGES ON TABLE
    pricing.rate_providers,
    pricing.rate_provider_endpoints,
    pricing.rate_provider_pair_configs,
    pricing.rate_provider_runtime_states,
    pricing.exchange_rate_observations
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_state_owner, w2cpay_readonly, w2cpay_backup;

DO $normalize_rate_ingestion_column_acls$
DECLARE
    v_relation regclass;
    v_columns text;
    v_role text;
BEGIN
    FOREACH v_relation IN ARRAY ARRAY[
        'pricing.rate_providers'::regclass,
        'pricing.rate_provider_endpoints'::regclass,
        'pricing.rate_provider_pair_configs'::regclass,
        'pricing.rate_provider_runtime_states'::regclass,
        'pricing.exchange_rate_observations'::regclass
    ]
    LOOP
        SELECT pg_catalog.string_agg(
            pg_catalog.quote_ident(attribute.attname),
            ', ' ORDER BY attribute.attnum
        )
        INTO v_columns
        FROM pg_catalog.pg_attribute AS attribute
        WHERE attribute.attrelid = v_relation
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped;

        FOREACH v_role IN ARRAY ARRAY[
            'w2cpay_api',
            'w2cpay_auth',
            'w2cpay_bootstrap',
            'w2cpay_watcher',
            'w2cpay_worker',
            'w2cpay_rate_ingestor'
        ]
        LOOP
            EXECUTE pg_catalog.format(
                'REVOKE SELECT (%1$s), INSERT (%1$s), UPDATE (%1$s) ' ||
                'ON TABLE %2$s FROM %3$I',
                v_columns,
                v_relation,
                v_role
            );
        END LOOP;
    END LOOP;
END
$normalize_rate_ingestion_column_acls$;

-- Read-only operators see configuration and health, but not secret
-- references, fingerprints, raw evidence, or external-id digests.
GRANT SELECT (
    id,
    provider_code,
    display_name,
    trust_domain,
    provider_type,
    status,
    status_reason_code,
    config_version,
    public_metadata,
    created_at,
    updated_at,
    status_changed_at
) ON pricing.rate_providers TO w2cpay_readonly;

GRANT SELECT (
    id,
    provider_id,
    endpoint_code,
    endpoint_kind,
    host,
    port,
    base_path,
    auth_scheme,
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
) ON pricing.rate_provider_endpoints TO w2cpay_readonly;

GRANT SELECT (
    id,
    provider_id,
    provider_endpoint_id,
    rate_pair_id,
    provider_config_version,
    endpoint_config_version,
    rate_pair_config_version,
    source_name,
    poll_interval_seconds,
    max_observation_age_seconds,
    max_future_skew_seconds,
    max_validity_seconds,
    failure_threshold,
    base_backoff_seconds,
    max_backoff_seconds,
    fixed_rate,
    status,
    status_reason_code,
    config_version,
    public_metadata,
    created_at,
    updated_at,
    status_changed_at
) ON pricing.rate_provider_pair_configs TO w2cpay_readonly;

GRANT SELECT ON TABLE
    pricing.rate_provider_runtime_states
TO w2cpay_readonly;

GRANT SELECT (
    ingestion_origin,
    provider_id,
    provider_config_version,
    provider_endpoint_id,
    endpoint_config_version,
    provider_pair_config_id,
    provider_pair_config_version,
    received_at
) ON pricing.exchange_rate_observations
TO w2cpay_readonly;

-- State-owner retains its v23 observation read needed by quote validation.
-- It receives no configuration or runtime-state mutation privilege.
GRANT SELECT ON TABLE
    pricing.exchange_rate_observations
TO w2cpay_state_owner;

GRANT SELECT ON TABLE
    pricing.rate_providers,
    pricing.rate_provider_endpoints,
    pricing.rate_provider_pair_configs,
    pricing.rate_provider_runtime_states,
    pricing.exchange_rate_observations
TO w2cpay_backup;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.jsonb_contains_sensitive_key_v1(jsonb),
    pricing.enforce_rate_provider_update_v1(),
    pricing.enforce_rate_provider_endpoint_update_v1(),
    pricing.enforce_rate_provider_pair_config_v1(),
    pricing.invalidate_rate_provider_dependents_v1(),
    pricing.invalidate_rate_endpoint_dependents_v1(),
    pricing.reset_rate_provider_pair_runtime_v1(),
    pricing.invalidate_rate_pair_provider_dependents_v1(),
    pricing.enforce_rate_observation_append_only_v1(),
    pricing.reject_rate_observation_removal_v1(),
    pricing.claim_due_rate_provider_pairs_v1(uuid, integer, integer),
    pricing.complete_rate_provider_poll_v1(
        uuid, integer, uuid, bigint, varchar, varchar, integer, integer
    ),
    pricing.ingest_exchange_rate_observation_v1(
        uuid, integer, uuid, integer, uuid, integer, uuid, bigint,
        varchar, numeric, timestamptz, timestamptz, jsonb
    )
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_state_owner, w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT USAGE ON SCHEMA pricing TO w2cpay_rate_ingestor;

GRANT EXECUTE ON FUNCTION
    pricing.claim_due_rate_provider_pairs_v1(uuid, integer, integer),
    pricing.complete_rate_provider_poll_v1(
        uuid, integer, uuid, bigint, varchar, varchar, integer, integer
    ),
    pricing.ingest_exchange_rate_observation_v1(
        uuid, integer, uuid, integer, uuid, integer, uuid, bigint,
        varchar, numeric, timestamptz, timestamptz, jsonb
    )
TO w2cpay_rate_ingestor;

RESET ROLE;

COMMIT;
