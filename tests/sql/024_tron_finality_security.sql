\set ON_ERROR_STOP on

-- TRON finality provider identity, lease, attestation, quorum, and ACL tests.
-- Run only against an isolated PostgreSQL 16 database migrated through v25.

CREATE FUNCTION pg_temp.assert_true(
    p_condition boolean,
    p_message text
)
RETURNS void
LANGUAGE plpgsql
AS $function$
BEGIN
    IF p_condition IS DISTINCT FROM true THEN
        RAISE EXCEPTION '%', p_message;
    END IF;
END
$function$;

DO $catalog_boundary$
DECLARE
    v_role record;
    v_function regprocedure;
BEGIN
    SELECT
        rolcanlogin,
        rolinherit,
        rolsuper,
        rolcreatedb,
        rolcreaterole,
        rolreplication,
        rolbypassrls,
        rolconnlimit,
        rolpassword
    INTO v_role
    FROM pg_catalog.pg_authid
    WHERE rolname = 'w2cpay_finality_attestor';

    IF NOT FOUND
       OR v_role.rolcanlogin
       OR v_role.rolinherit
       OR v_role.rolsuper
       OR v_role.rolcreatedb
       OR v_role.rolcreaterole
       OR v_role.rolreplication
       OR v_role.rolbypassrls
       OR v_role.rolconnlimit <> -1
       OR v_role.rolpassword IS NOT NULL
       OR (
           SELECT role_state.rolconfig IS DISTINCT FROM
                  ARRAY[
                      'search_path=pg_catalog, chain'
                  ]::text[]
           FROM pg_catalog.pg_roles AS role_state
           WHERE role_state.rolname =
                 'w2cpay_finality_attestor'
       )
    THEN
        RAISE EXCEPTION
            'finality-attestor capability posture is unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_db_role_setting AS setting_state
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = setting_state.setrole
        WHERE role_state.rolname = 'w2cpay_finality_attestor'
          AND setting_state.setdatabase <> 0
    ) THEN
        RAISE EXCEPTION
            'finality-attestor has a database-specific setting';
    END IF;

    IF has_table_privilege(
           'w2cpay_finality_attestor',
           'chain.chain_finality_attestations',
           'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_finality_attestor',
           'chain.chain_finality_probe_states',
           'SELECT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'chain.blockchain_transactions',
           'INSERT'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'chain.blockchain_transactions',
           'UPDATE'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'payments.payment_allocations',
           'INSERT'
       )
    THEN
        RAISE EXCEPTION 'v25 direct table ACL is too broad';
    END IF;

    FOREACH v_function IN ARRAY ARRAY[
        'chain.claim_chain_finality_probes_v1(uuid,integer,integer)'::regprocedure,
        'chain.ingest_chain_finality_attestation_v1(uuid,integer,uuid,bigint,character varying,character varying,character varying,bigint,character varying,bigint,character varying,bigint,character varying,timestamp with time zone,character varying,integer,boolean,bytea,character varying,bytea,bytea,bytea,numeric,bytea,bytea,timestamp with time zone)'::regprocedure,
        'chain.complete_chain_finality_probe_v1(uuid,integer,uuid,bigint,character varying,character varying,integer)'::regprocedure,
        'chain.evaluate_chain_finality_v1(uuid,bigint)'::regprocedure
    ]
    LOOP
        IF (
            SELECT NOT procedure_state.prosecdef
                OR pg_catalog.pg_get_userbyid(
                    procedure_state.proowner
                ) <> 'w2cpay_table_owner'
                OR procedure_state.proconfig IS NULL
                OR NOT (
                    procedure_state.proconfig @>
                    ARRAY['row_security=on']::text[]
                )
            FROM pg_catalog.pg_proc AS procedure_state
            WHERE procedure_state.oid = v_function
        ) THEN
            RAISE EXCEPTION
                'unsafe SECURITY DEFINER posture on %',
                v_function;
        END IF;
    END LOOP;

    IF NOT has_function_privilege(
           'w2cpay_finality_attestor',
           'chain.claim_chain_finality_probes_v1(uuid,integer,integer)'::regprocedure,
           'EXECUTE'
       )
       OR has_function_privilege(
            'w2cpay_watcher',
            'chain.claim_chain_finality_probes_v1(uuid,integer,integer)'::regprocedure,
            'EXECUTE'
        )
       OR NOT has_function_privilege(
            'w2cpay_finality_attestor',
            'chain.ingest_chain_finality_attestation_v1(uuid,integer,uuid,bigint,character varying,character varying,character varying,bigint,character varying,bigint,character varying,bigint,character varying,timestamp with time zone,character varying,integer,boolean,bytea,character varying,bytea,bytea,bytea,numeric,bytea,bytea,timestamp with time zone)'::regprocedure,
            'EXECUTE'
        )
       OR has_function_privilege(
            'public',
            'chain.ingest_chain_finality_attestation_v1(uuid,integer,uuid,bigint,character varying,character varying,character varying,bigint,character varying,bigint,character varying,bigint,character varying,timestamp with time zone,character varying,integer,boolean,bytea,character varying,bytea,bytea,bytea,numeric,bytea,bytea,timestamp with time zone)'::regprocedure,
            'EXECUTE'
        )
       OR NOT has_function_privilege(
           'w2cpay_watcher',
           'chain.evaluate_chain_finality_v1(uuid,bigint)'::regprocedure,
           'EXECUTE'
       )
       OR has_function_privilege(
           'w2cpay_finality_attestor',
           'chain.evaluate_chain_finality_v1(uuid,bigint)'::regprocedure,
           'EXECUTE'
       )
       OR has_function_privilege(
            'public',
            'chain.evaluate_chain_finality_v1(uuid,bigint)'::regprocedure,
            'EXECUTE'
        )
       OR has_function_privilege(
            'public',
            'chain.compute_tron_usdt_transfer_event_fingerprint_v1(character varying,integer,bigint,character varying,timestamp with time zone,bytea,bytea,bytea,numeric)'::regprocedure,
            'EXECUTE'
        )
    THEN
        RAISE EXCEPTION 'v25 function capability split is unsafe';
    END IF;
END
$catalog_boundary$;

SELECT pg_temp.assert_true(
    encode(
        chain.compute_tron_usdt_transfer_event_fingerprint_v1(
            repeat('11', 32),
            0,
            100,
            '0000000000000064' || repeat('22', 24),
            '2027-01-15T08:00:00.000Z',
            decode(
                '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
                'hex'
            ),
            decode(
                '418840e6c55b9ab948a8773d2e7c4ca9c84f2d4b77',
                'hex'
            ),
            decode(
                '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
                'hex'
            ),
            1
        ),
        'hex'
    ) =
        '46269667c6da951415249d0ebc8819442c8a53488d84ef1df7066f5dea2cff24',
    'database fingerprint does not match the Go V1 golden vector'
);

CREATE ROLE w2cpay_finality_a_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS PASSWORD NULL;
CREATE ROLE w2cpay_finality_b_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS PASSWORD NULL;
CREATE ROLE w2cpay_finality_c_login
    LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS PASSWORD NULL;

GRANT w2cpay_finality_attestor
    TO w2cpay_finality_a_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_finality_attestor
    TO w2cpay_finality_b_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
GRANT w2cpay_finality_attestor
    TO w2cpay_finality_c_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;

SELECT date_trunc(
           'milliseconds',
           clock_timestamp() - interval '1 hour'
       )::text AS block_timestamp
\gset fixture_

BEGIN;

SET LOCAL ROLE w2cpay_table_owner;

INSERT INTO pricing.currencies (
    id,
    code,
    kind,
    name,
    symbol,
    display_decimals,
    calculation_decimals,
    status
) VALUES (
    '25000000-0000-7000-8000-000000000001',
    'USDT',
    'CRYPTO',
    'Tether USD',
    'USDT',
    6,
    18,
    'ACTIVE'
);

INSERT INTO chain.chain_assets (
    id,
    currency_id,
    network,
    chain_id,
    asset_code,
    token_standard,
    contract_address,
    contract_address_canonical,
    decimals,
    finality_policy,
    status,
    config_version
) VALUES (
    '25000000-0000-7000-8000-000000000002',
    '25000000-0000-7000-8000-000000000001',
    'TRON',
    'mainnet',
    'USDT',
    'TRC20',
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode(
        '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'hex'
    ),
    6,
    'SOLIDIFIED',
    'ACTIVE',
    1
);

INSERT INTO chain.chain_provider_groups (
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
    config_version
) VALUES
(
    '25000000-0000-7000-8000-000000000101',
    'TRONGRID_MAIN',
    'TRON',
    'mainnet',
    'trongrid',
    'TronGrid',
    'trongrid.io',
    'EXTERNAL_OPERATOR',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'ACTIVE',
    1
),
(
    '25000000-0000-7000-8000-000000000102',
    'SELFHOSTED_A',
    'TRON',
    'mainnet',
    'w2cpay-selfhosted',
    'W2C Self Hosted',
    'node.w2cpay.example',
    'SELF_HOSTED',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    'ACTIVE',
    1
);

DO $wrong_checkpoint_identity_rejected$
BEGIN
    BEGIN
        INSERT INTO chain.chain_provider_groups (
            group_code,
            network,
            chain_id,
            operator_key,
            operator_name,
            trust_domain,
            assurance_type,
            expected_network_identity
        ) VALUES (
            'WRONG_CHECKPOINT',
            'TRON',
            'mainnet',
            'wrong-checkpoint',
            'Wrong Checkpoint',
            'wrong-checkpoint.example',
            'EXTERNAL_OPERATOR',
            'TRON/mainnet#7000000/' || repeat('0', 64)
        );
        RAISE EXCEPTION 'wrong Mainnet checkpoint identity was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;
END
$wrong_checkpoint_identity_rejected$;

DO $runtime_trust_domain_contract$
BEGIN
    BEGIN
        INSERT INTO chain.chain_provider_groups (
            group_code,
            network,
            chain_id,
            operator_key,
            operator_name,
            trust_domain,
            assurance_type,
            expected_network_identity
        ) VALUES (
            'BAD_TRUST_HYPHEN',
            'TRON',
            'mainnet',
            'bad-trust-hyphen',
            'Bad Trust Hyphen',
            'bad.-trust.example',
            'EXTERNAL_OPERATOR',
            'TRON/mainnet#7000000/' ||
                '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'
        );
        RAISE EXCEPTION
            'Go-incompatible trust-domain label was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;

    BEGIN
        INSERT INTO chain.chain_provider_groups (
            group_code,
            network,
            chain_id,
            operator_key,
            operator_name,
            trust_domain,
            assurance_type,
            expected_network_identity
        ) VALUES (
            'BAD_TRUST_LENGTH',
            'TRON',
            'mainnet',
            'bad-trust-length',
            'Bad Trust Length',
            repeat('a', 64) || '.example',
            'EXTERNAL_OPERATOR',
            'TRON/mainnet#7000000/' ||
                '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'
        );
        RAISE EXCEPTION
            'overlength trust-domain label was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;
END
$runtime_trust_domain_contract$;

DO $independence_uniqueness$
BEGIN
    BEGIN
        INSERT INTO chain.chain_provider_groups (
            group_code,
            network,
            chain_id,
            operator_key,
            operator_name,
            trust_domain,
            assurance_type,
            expected_network_identity
        ) VALUES (
            'BAD_DUPLICATE',
            'TRON',
            'mainnet',
            'other-key',
            'Duplicate Trust',
            'trongrid.io',
            'EXTERNAL_OPERATOR',
            'TRON/mainnet#7000000/' ||
                '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'
        );
        RAISE EXCEPTION
            'duplicate trust domain was accepted';
    EXCEPTION
        WHEN unique_violation THEN NULL;
    END;
END
$independence_uniqueness$;

INSERT INTO chain.chain_providers (
    id,
    provider_group_id,
    provider_code,
    display_name,
    provider_type,
    purpose,
    priority,
    status,
    config_version
) VALUES
(
    '25000000-0000-7000-8000-000000000201',
    '25000000-0000-7000-8000-000000000101',
    'TRONGRID_SOLIDITY',
    'TronGrid Solidity API',
    'TRONGRID',
    'FINALITY',
    100,
    'ACTIVE',
    1
),
(
    '25000000-0000-7000-8000-000000000202',
    '25000000-0000-7000-8000-000000000102',
    'SELF_SOLIDITY',
    'Self Hosted Solidity Node',
    'TRON_SOLIDITY_NODE',
    'FINALITY',
    100,
    'ACTIVE',
    1
);

INSERT INTO chain.chain_provider_endpoints (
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
    config_version
) VALUES
(
    '25000000-0000-7000-8000-000000000301',
    '25000000-0000-7000-8000-000000000201',
    'PRIMARY',
    'api.trongrid.io',
    443,
    '/',
    'NONE',
    100,
    1200,
    4200,
    1048576,
    0,
    'ACTIVE',
    1
),
(
    '25000000-0000-7000-8000-000000000302',
    '25000000-0000-7000-8000-000000000202',
    'PRIMARY',
    'node-a.w2cpay.example',
    443,
    '/',
    'NONE',
    100,
    1300,
    4300,
    2097152,
    0,
    'ACTIVE',
    1
);

DO $endpoint_base_path_must_be_root$
BEGIN
    BEGIN
        INSERT INTO chain.chain_provider_endpoints (
            provider_id,
            endpoint_code,
            host,
            port,
            base_path,
            auth_scheme,
            status,
            config_version
        ) VALUES (
            '25000000-0000-7000-8000-000000000201',
            'METHOD_PATH',
            'method-path.w2cpay.example',
            443,
            '/walletsolidity/gettransactioninfobyid',
            'NONE',
            'ACTIVE',
            1
        );
        RAISE EXCEPTION
            'method-specific finality endpoint base path was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;
END
$endpoint_base_path_must_be_root$;

DO $runtime_endpoint_host_contract$
BEGIN
    BEGIN
        INSERT INTO chain.chain_provider_endpoints (
            provider_id,
            endpoint_code,
            host,
            port,
            base_path,
            auth_scheme,
            status,
            config_version
        ) VALUES (
            '25000000-0000-7000-8000-000000000201',
            'BAD_HOST_HYPHEN',
            'api.-invalid.example',
            443,
            '/',
            'NONE',
            'ACTIVE',
            1
        );
        RAISE EXCEPTION
            'Go-incompatible endpoint hostname label was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;

    BEGIN
        INSERT INTO chain.chain_provider_endpoints (
            provider_id,
            endpoint_code,
            host,
            port,
            base_path,
            auth_scheme,
            status,
            config_version
        ) VALUES (
            '25000000-0000-7000-8000-000000000201',
            'BAD_HOST_LENGTH',
            repeat('a', 64) || '.example',
            443,
            '/',
            'NONE',
            'ACTIVE',
            1
        );
        RAISE EXCEPTION
            'overlength endpoint hostname label was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;
END
$runtime_endpoint_host_contract$;

DO $endpoint_authority_independence$
BEGIN
    BEGIN
        INSERT INTO chain.chain_provider_endpoints (
            provider_id,
            endpoint_code,
            host,
            port,
            base_path,
            auth_scheme,
            status,
            config_version
        ) VALUES (
            '25000000-0000-7000-8000-000000000202',
            'DUPLICATE_HOST',
            'api.trongrid.io',
            443,
            '/',
            'NONE',
            'ACTIVE',
            1
        );
        RAISE EXCEPTION
            'one endpoint authority was accepted for two provider groups';
    EXCEPTION
        WHEN unique_violation THEN NULL;
    END;
END
$endpoint_authority_independence$;

DO $endpoint_credential_independence$
BEGIN
    BEGIN
        INSERT INTO chain.chain_provider_endpoints (
            id,
            provider_id,
            endpoint_code,
            host,
            port,
            base_path,
            auth_scheme,
            credential_secret_ref,
            credential_fingerprint_sha256,
            status,
            config_version
        ) VALUES (
            '25000000-0000-7000-8000-000000000351',
            '25000000-0000-7000-8000-000000000201',
            'CREDENTIAL_A',
            'credential-a.w2cpay.example',
            443,
            '/',
            'BEARER_TOKEN',
            'vault://finality/credential-a',
            decode(repeat('55', 32), 'hex'),
            'ACTIVE',
            1
        );

        INSERT INTO chain.chain_provider_endpoints (
            id,
            provider_id,
            endpoint_code,
            host,
            port,
            base_path,
            auth_scheme,
            credential_secret_ref,
            credential_fingerprint_sha256,
            status,
            config_version
        ) VALUES (
            '25000000-0000-7000-8000-000000000352',
            '25000000-0000-7000-8000-000000000202',
            'CREDENTIAL_B',
            'credential-b.w2cpay.example',
            443,
            '/',
            'BEARER_TOKEN',
            'vault://finality/credential-b',
            decode(repeat('55', 32), 'hex'),
            'ACTIVE',
            1
        );
        RAISE EXCEPTION
            'one credential fingerprint was accepted for two groups';
    EXCEPTION
        WHEN unique_violation THEN NULL;
    END;
END
$endpoint_credential_independence$;

DO $authenticated_endpoint_requires_credential_identity$
BEGIN
    BEGIN
        INSERT INTO chain.chain_provider_endpoints (
            provider_id,
            endpoint_code,
            host,
            port,
            base_path,
            auth_scheme,
            status,
            config_version
        ) VALUES (
            '25000000-0000-7000-8000-000000000201',
            'MISSING_CREDENTIAL',
            'missing-credential.w2cpay.example',
            443,
            '/',
            'BEARER_TOKEN',
            'ACTIVE',
            1
        );
        RAISE EXCEPTION
            'authenticated endpoint without credential identity was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;
END
$authenticated_endpoint_requires_credential_identity$;

INSERT INTO chain.chain_finality_policies (
    chain_asset_id,
    policy_version,
    required_independent_groups,
    attestation_max_age_seconds,
    max_future_skew_seconds,
    not_found_solidified_margin_blocks,
    recheck_interval_seconds,
    status
) VALUES (
    '25000000-0000-7000-8000-000000000002',
    1,
    2,
    10,
    30,
    0,
    5,
    'ACTIVE'
);

INSERT INTO chain.chain_finality_attestor_principals (
    login_role_name,
    provider_group_id,
    provider_group_config_version,
    status
) VALUES
(
    'w2cpay_finality_a_login',
    '25000000-0000-7000-8000-000000000101',
    1,
    'ACTIVE'
),
(
    'w2cpay_finality_b_login',
    '25000000-0000-7000-8000-000000000102',
    1,
    'ACTIVE'
);

DO $one_login_one_group$
BEGIN
    BEGIN
        INSERT INTO chain.chain_finality_attestor_principals (
            login_role_name,
            provider_group_id,
            provider_group_config_version,
            status
        ) VALUES (
            'w2cpay_finality_a_login',
            '25000000-0000-7000-8000-000000000102',
            1,
            'ACTIVE'
        );
        RAISE EXCEPTION 'one login was mapped to two groups';
    EXCEPTION
        WHEN unique_violation THEN NULL;
    END;
END
$one_login_one_group$;

RESET ROLE;

DO $principal_status_transition_boundary$
DECLARE
    v_status varchar(20);
BEGIN
    -- Exercise emergency ACTIVE -> REVOKED while the cluster LOGIN no longer
    -- has the posture required for activation.  The sentinel rolls the whole
    -- inner subtransaction back so the principal remains usable by the
    -- attestation fixtures below.
    BEGIN
        ALTER ROLE w2cpay_finality_a_login NOLOGIN NOINHERIT;

        BEGIN
            UPDATE chain.chain_finality_attestor_principals
            SET
                status = 'REVOKED',
                provider_group_config_version = 2
            WHERE login_role_name = 'w2cpay_finality_a_login';
            RAISE EXCEPTION
                'ACTIVE revocation rewrote provider-group history';
        EXCEPTION
            WHEN check_violation THEN NULL;
        END;

        UPDATE chain.chain_finality_attestor_principals
        SET status = 'REVOKED'
        WHERE login_role_name = 'w2cpay_finality_a_login';

        SELECT status
        INTO STRICT v_status
        FROM chain.chain_finality_attestor_principals
        WHERE login_role_name = 'w2cpay_finality_a_login';

        IF v_status <> 'REVOKED' THEN
            RAISE EXCEPTION
                'damaged ACTIVE attestor principal was not revoked';
        END IF;

        BEGIN
            UPDATE chain.chain_finality_attestor_principals
            SET provider_group_config_version = 2
            WHERE login_role_name = 'w2cpay_finality_a_login';
            RAISE EXCEPTION
                'REVOKED no-op update rewrote provider-group history';
        EXCEPTION
            WHEN check_violation THEN NULL;
        END;

        BEGIN
            UPDATE chain.chain_finality_attestor_principals
            SET status = 'ACTIVE'
            WHERE login_role_name = 'w2cpay_finality_a_login';
            RAISE EXCEPTION
                'REVOKED attestor principal was reactivated';
        EXCEPTION
            WHEN check_violation THEN NULL;
        END;

        BEGIN
            UPDATE chain.chain_finality_attestor_principals
            SET status = 'DISABLED'
            WHERE login_role_name = 'w2cpay_finality_a_login';
            RAISE EXCEPTION
                'REVOKED attestor principal left its terminal state';
        EXCEPTION
            WHEN check_violation THEN NULL;
        END;

        RAISE EXCEPTION USING
            ERRCODE = 'ZX001',
            MESSAGE = 'rollback ACTIVE revocation fixture';
    EXCEPTION
        WHEN SQLSTATE 'ZX001' THEN NULL;
    END;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles AS role_state
        WHERE role_state.rolname = 'w2cpay_finality_a_login'
          AND role_state.rolcanlogin
          AND role_state.rolinherit
    ) OR NOT EXISTS (
        SELECT 1
        FROM chain.chain_finality_attestor_principals AS principal
        WHERE principal.login_role_name =
              'w2cpay_finality_a_login'
          AND principal.status = 'ACTIVE'
    ) THEN
        RAISE EXCEPTION
            'ACTIVE revocation fixture did not roll back cleanly';
    END IF;

    -- DISABLED cannot be reactivated through an ordinary row update, but it
    -- must still be possible to terminally revoke it after its LOGIN posture
    -- has been destroyed.
    BEGIN
        UPDATE chain.chain_finality_attestor_principals
        SET status = 'DISABLED'
        WHERE login_role_name = 'w2cpay_finality_a_login';

        BEGIN
            UPDATE chain.chain_finality_attestor_principals
            SET status = 'ACTIVE'
            WHERE login_role_name = 'w2cpay_finality_a_login';
            RAISE EXCEPTION
                'DISABLED attestor principal was reactivated';
        EXCEPTION
            WHEN check_violation THEN NULL;
        END;

        ALTER ROLE w2cpay_finality_a_login NOLOGIN NOINHERIT;

        UPDATE chain.chain_finality_attestor_principals
        SET status = 'REVOKED'
        WHERE login_role_name = 'w2cpay_finality_a_login';

        SELECT status
        INTO STRICT v_status
        FROM chain.chain_finality_attestor_principals
        WHERE login_role_name = 'w2cpay_finality_a_login';

        IF v_status <> 'REVOKED' THEN
            RAISE EXCEPTION
                'damaged DISABLED attestor principal was not revoked';
        END IF;

        RAISE EXCEPTION USING
            ERRCODE = 'ZX002',
            MESSAGE = 'rollback DISABLED revocation fixture';
    EXCEPTION
        WHEN SQLSTATE 'ZX002' THEN NULL;
    END;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles AS role_state
        WHERE role_state.rolname = 'w2cpay_finality_a_login'
          AND role_state.rolcanlogin
          AND role_state.rolinherit
    ) OR NOT EXISTS (
        SELECT 1
        FROM chain.chain_finality_attestor_principals AS principal
        WHERE principal.login_role_name =
              'w2cpay_finality_a_login'
          AND principal.status = 'ACTIVE'
    ) THEN
        RAISE EXCEPTION
            'DISABLED revocation fixture did not roll back cleanly';
    END IF;

    -- An ACTIVE principal may bind only to the current version of an ACTIVE
    -- provider group.  Updating an existing principal to a disabled group's
    -- current version and inserting a fresh identity for that group are both
    -- rejected.  Roll the provider-group fixture back afterward.
    BEGIN
        UPDATE chain.chain_provider_groups
        SET
            status = 'DISABLED',
            status_reason_code = 'TEST_DISABLED',
            config_version = 2
        WHERE id = '25000000-0000-7000-8000-000000000102';

        BEGIN
            UPDATE chain.chain_finality_attestor_principals
            SET
                status = 'ACTIVE',
                provider_group_config_version = 2
            WHERE login_role_name = 'w2cpay_finality_b_login';
            RAISE EXCEPTION
                'principal was activated for a DISABLED provider group';
        EXCEPTION
            WHEN foreign_key_violation THEN NULL;
        END;

        BEGIN
            INSERT INTO chain.chain_finality_attestor_principals (
                login_role_name,
                provider_group_id,
                provider_group_config_version,
                status
            ) VALUES (
                'w2cpay_finality_c_login',
                '25000000-0000-7000-8000-000000000102',
                2,
                'ACTIVE'
            );
            RAISE EXCEPTION
                'principal was inserted for a DISABLED provider group';
        EXCEPTION
            WHEN foreign_key_violation THEN NULL;
        END;

        RAISE EXCEPTION USING
            ERRCODE = 'ZX003',
            MESSAGE = 'rollback DISABLED provider-group fixture';
    EXCEPTION
        WHEN SQLSTATE 'ZX003' THEN NULL;
    END;

    IF NOT EXISTS (
        SELECT 1
        FROM chain.chain_provider_groups AS provider_group
        WHERE provider_group.id =
              '25000000-0000-7000-8000-000000000102'
          AND provider_group.status = 'ACTIVE'
          AND provider_group.config_version = 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_finality_attestor_principals AS principal
        WHERE principal.login_role_name =
              'w2cpay_finality_c_login'
    ) THEN
        RAISE EXCEPTION
            'DISABLED provider-group fixture did not roll back cleanly';
    END IF;
END
$principal_status_transition_boundary$;

SET LOCAL ROLE w2cpay_table_owner;

DO $principal_identity_lifecycle$
BEGIN
    BEGIN
        DELETE FROM chain.chain_finality_attestor_principals
        WHERE login_role_name = 'w2cpay_finality_a_login';
        RAISE EXCEPTION
            'attestor principal identity delete was accepted';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;

    BEGIN
        TRUNCATE TABLE chain.chain_finality_attestor_principals;
        RAISE EXCEPTION
            'attestor principal identity truncate was accepted';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;
END
$principal_identity_lifecycle$;

INSERT INTO chain.blockchain_transactions (
    id,
    network,
    chain_asset_id,
    txid,
    event_index,
    block_number,
    block_hash,
    token_contract,
    from_address,
    to_address,
    from_address_canonical,
    to_address_canonical,
    amount,
    amount_atomic,
    transaction_status,
    confirmation_status,
    finality_status,
    match_status,
    block_timestamp,
    raw_payload
) VALUES (
    '25000000-0000-7000-8000-000000000401',
    'TRON',
    '25000000-0000-7000-8000-000000000002',
    repeat('a', 64),
    0,
    70000000,
    encode(
        int8send(70000000) ||
            decode(repeat('bb', 24), 'hex'),
        'hex'
    ),
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    'TFromAddress',
    'TToAddress',
    decode('41' || repeat('11', 20), 'hex'),
    decode('41' || repeat('22', 20), 'hex'),
    100.000001,
    100000001,
    'SUCCESS',
    'CONFIRMING',
    'PENDING',
    'UNMATCHED',
    :'fixture_block_timestamp'::timestamptz,
    '{}'::jsonb
);

INSERT INTO chain.chain_finality_probe_states (
    blockchain_transaction_id,
    provider_group_id,
    policy_version,
    provider_group_config_version,
    probe_status,
    next_probe_at
) VALUES
(
    '25000000-0000-7000-8000-000000000401',
    '25000000-0000-7000-8000-000000000101',
    1,
    1,
    'READY',
    clock_timestamp()
),
(
    '25000000-0000-7000-8000-000000000401',
    '25000000-0000-7000-8000-000000000102',
    1,
    1,
    'READY',
    clock_timestamp()
);

RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_finality_a_login;

SELECT *
FROM chain.claim_chain_finality_probes_v1(
    '25000000-0000-7000-8000-000000000501',
    120,
    10
)
\gset a_claim_

SELECT pg_temp.assert_true(
    :'a_claim_result_endpoint_url' = 'https://api.trongrid.io/'
    AND :'a_claim_result_trust_domain' = 'trongrid.io'
    AND :'a_claim_result_connect_timeout_ms'::integer = 1200
    AND :'a_claim_result_request_timeout_ms'::integer = 4200
    AND :'a_claim_result_max_response_bytes'::integer = 1048576
    AND :'a_claim_result_max_redirects'::integer = 0,
    'provider A claim returned an unusable or incomplete RPC contract'
);

SELECT clock_timestamp()::text AS observed_at
\gset a_

SELECT *
FROM chain.ingest_chain_finality_attestation_v1(
    :'a_claim_result_blockchain_transaction_id'::uuid,
    :'a_claim_result_policy_version'::integer,
    '25000000-0000-7000-8000-000000000501',
    :'a_claim_result_lease_generation'::bigint,
    'provider-event-a-misbound',
    'NOT_FOUND',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    70000010,
    encode(
        int8send(70000010) ||
            decode(repeat('cc', 24), 'hex'),
        'hex'
    ),
    70000005,
    encode(
        int8send(70000005) ||
            decode(repeat('dd', 24), 'hex'),
        'hex'
    ),
    NULL,
    NULL,
    NULL,
    repeat('9', 64),
    0,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    decode(repeat('30', 32), 'hex'),
    :'a_observed_at'::timestamptz
)
\gset a_misbound_

SELECT *
FROM chain.ingest_chain_finality_attestation_v1(
    :'a_claim_result_blockchain_transaction_id'::uuid,
    :'a_claim_result_policy_version'::integer,
    '25000000-0000-7000-8000-000000000501',
    :'a_claim_result_lease_generation'::bigint,
    'provider-event-a-bad-head-order',
    'NOT_FOUND',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    70000004,
    encode(
        int8send(70000004) ||
            decode(repeat('cc', 24), 'hex'),
        'hex'
    ),
    70000005,
    encode(
        int8send(70000005) ||
            decode(repeat('dd', 24), 'hex'),
        'hex'
    ),
    NULL,
    NULL,
    NULL,
    repeat('a', 64),
    0,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    decode(repeat('30', 32), 'hex'),
    :'a_observed_at'::timestamptz
)
\gset a_bad_head_

SELECT *
FROM chain.ingest_chain_finality_attestation_v1(
    :'a_claim_result_blockchain_transaction_id'::uuid,
    :'a_claim_result_policy_version'::integer,
    '25000000-0000-7000-8000-000000000501',
    :'a_claim_result_lease_generation'::bigint,
    'provider-event-a-1',
    'PRESENT',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    70000010,
    encode(
        int8send(70000010) ||
            decode(repeat('cc', 24), 'hex'),
        'hex'
    ),
    70000005,
    encode(
        int8send(70000005) ||
            decode(repeat('dd', 24), 'hex'),
        'hex'
    ),
    70000000,
    encode(
        int8send(70000000) ||
            decode(repeat('bb', 24), 'hex'),
        'hex'
    ),
    :'fixture_block_timestamp'::timestamptz,
    repeat('a', 64),
    0,
    true,
    decode(
        'ddf252ad1be2c89b69c2b068fc378daa' ||
        '952ba7f163c4a11628f55a4df523b3ef',
        'hex'
    ),
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode(
        '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'hex'
    ),
    decode('41' || repeat('11', 20), 'hex'),
    decode('41' || repeat('22', 20), 'hex'),
    100000001,
    decode(repeat('31', 32), 'hex'),
    decode(repeat('32', 32), 'hex'),
    :'a_observed_at'::timestamptz
)
\gset a_ingest_

SELECT *
FROM chain.ingest_chain_finality_attestation_v1(
    :'a_claim_result_blockchain_transaction_id'::uuid,
    :'a_claim_result_policy_version'::integer,
    '25000000-0000-7000-8000-000000000501',
    :'a_claim_result_lease_generation'::bigint,
    'provider-event-a-1',
    'PRESENT',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    70000010,
    encode(
        int8send(70000010) ||
            decode(repeat('cc', 24), 'hex'),
        'hex'
    ),
    70000005,
    encode(
        int8send(70000005) ||
            decode(repeat('dd', 24), 'hex'),
        'hex'
    ),
    70000000,
    encode(
        int8send(70000000) ||
            decode(repeat('bb', 24), 'hex'),
        'hex'
    ),
    :'fixture_block_timestamp'::timestamptz,
    repeat('a', 64),
    0,
    true,
    decode(
        'ddf252ad1be2c89b69c2b068fc378daa' ||
        '952ba7f163c4a11628f55a4df523b3ef',
        'hex'
    ),
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode(
        '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'hex'
    ),
    decode('41' || repeat('11', 20), 'hex'),
    decode('41' || repeat('22', 20), 'hex'),
    100000001,
    decode(repeat('31', 32), 'hex'),
    decode(repeat('32', 32), 'hex'),
    :'a_observed_at'::timestamptz
)
\gset a_replay_

-- A fresh conflict cannot be hidden by appending a newer matching observation
-- from the same provider group.  The savepoint keeps the happy quorum fixture.
SAVEPOINT all_fresh_conflict;

SELECT *
FROM chain.ingest_chain_finality_attestation_v1(
    :'a_claim_result_blockchain_transaction_id'::uuid,
    :'a_claim_result_policy_version'::integer,
    '25000000-0000-7000-8000-000000000501',
    :'a_claim_result_lease_generation'::bigint,
    'provider-event-a-conflict',
    'PRESENT',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    70000010,
    encode(
        int8send(70000010) ||
            decode(repeat('cc', 24), 'hex'),
        'hex'
    ),
    70000005,
    encode(
        int8send(70000005) ||
            decode(repeat('dd', 24), 'hex'),
        'hex'
    ),
    70000000,
    encode(
        int8send(70000000) ||
            decode(repeat('bb', 24), 'hex'),
        'hex'
    ),
    :'fixture_block_timestamp'::timestamptz,
    repeat('a', 64),
    0,
    true,
    decode(
        'ddf252ad1be2c89b69c2b068fc378daa' ||
        '952ba7f163c4a11628f55a4df523b3ef',
        'hex'
    ),
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode(
        '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'hex'
    ),
    decode('41' || repeat('11', 20), 'hex'),
    decode('41' || repeat('22', 20), 'hex'),
    100000002,
    decode(repeat('33', 32), 'hex'),
    decode(repeat('34', 32), 'hex'),
    :'a_observed_at'::timestamptz - interval '1 millisecond'
)
\gset a_conflict_ingest_

RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT *
FROM chain.evaluate_chain_finality_v1(
    '25000000-0000-7000-8000-000000000401',
    0
)
\gset hidden_conflict_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'a_conflict_ingest_result_status' = 'INGESTED'
    AND :'hidden_conflict_result_status' = 'DECIDED'
    AND :'hidden_conflict_result_decision_status' = 'CONFLICT',
    'newer matching evidence hid an immutable fresh conflict'
);

ROLLBACK TO SAVEPOINT all_fresh_conflict;
RELEASE SAVEPOINT all_fresh_conflict;

SET SESSION AUTHORIZATION w2cpay_finality_a_login;

SELECT *
FROM chain.complete_chain_finality_probe_v1(
    :'a_claim_result_blockchain_transaction_id'::uuid,
    :'a_claim_result_policy_version'::integer,
    '25000000-0000-7000-8000-000000000501',
    :'a_claim_result_lease_generation'::bigint,
    'SUCCESS',
    NULL,
    12
)
\gset a_complete_

SELECT *
FROM chain.complete_chain_finality_probe_v1(
    :'a_claim_result_blockchain_transaction_id'::uuid,
    :'a_claim_result_policy_version'::integer,
    '25000000-0000-7000-8000-000000000501',
    :'a_claim_result_lease_generation'::bigint,
    'SUCCESS',
    NULL,
    12
)
\gset a_stale_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'a_claim_result_provider_group_id'::uuid =
        '25000000-0000-7000-8000-000000000101'::uuid
    AND :'a_misbound_result_status' = 'STALE_CONFIG'
    AND :'a_bad_head_result_status' = 'INVALID_ARGUMENT'
    AND :'a_ingest_result_status' = 'INGESTED'
    AND :'a_replay_result_status' = 'REPLAYED'
    AND :'a_complete_result_status' = 'COMPLETED'
    AND :'a_stale_result_status' = 'STALE_LEASE',
    'group A claim, ingest, replay, or complete failed'
);

SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT *
FROM chain.evaluate_chain_finality_v1(
    '25000000-0000-7000-8000-000000000401',
    0
)
\gset one_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'one_result_status' = 'PENDING'
    AND :'one_result_decision_status' = 'PENDING'
    AND :'one_result_independent_group_count'::integer = 1,
    'one independent group incorrectly satisfied finality'
);

SET SESSION AUTHORIZATION w2cpay_finality_b_login;

SELECT *
FROM chain.claim_chain_finality_probes_v1(
    '25000000-0000-7000-8000-000000000502',
    120,
    10
)
\gset b_claim_

SELECT pg_temp.assert_true(
    :'b_claim_result_endpoint_url' =
        'https://node-a.w2cpay.example/'
    AND :'b_claim_result_trust_domain' = 'node.w2cpay.example'
    AND :'b_claim_result_connect_timeout_ms'::integer = 1300
    AND :'b_claim_result_request_timeout_ms'::integer = 4300
    AND :'b_claim_result_max_response_bytes'::integer = 2097152
    AND :'b_claim_result_max_redirects'::integer = 0,
    'provider B claim returned an unusable or incomplete RPC contract'
);

SELECT clock_timestamp()::text AS observed_at
\gset b_

SELECT *
FROM chain.ingest_chain_finality_attestation_v1(
    :'b_claim_result_blockchain_transaction_id'::uuid,
    :'b_claim_result_policy_version'::integer,
    '25000000-0000-7000-8000-000000000502',
    :'b_claim_result_lease_generation'::bigint,
    'provider-event-b-1',
    'PRESENT',
    'TRON/mainnet#7000000/' ||
        '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5',
    70000020,
    encode(
        int8send(70000020) ||
            decode(repeat('ee', 24), 'hex'),
        'hex'
    ),
    70000008,
    encode(
        int8send(70000008) ||
            decode(repeat('ff', 24), 'hex'),
        'hex'
    ),
    70000000,
    encode(
        int8send(70000000) ||
            decode(repeat('bb', 24), 'hex'),
        'hex'
    ),
    :'fixture_block_timestamp'::timestamptz,
    repeat('a', 64),
    0,
    true,
    decode(
        'ddf252ad1be2c89b69c2b068fc378daa' ||
        '952ba7f163c4a11628f55a4df523b3ef',
        'hex'
    ),
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode(
        '41a614f803b6fd780986a42c78ec9c7f77e6ded13c',
        'hex'
    ),
    decode('41' || repeat('11', 20), 'hex'),
    decode('41' || repeat('22', 20), 'hex'),
    100000001,
    decode(repeat('41', 32), 'hex'),
    decode(repeat('42', 32), 'hex'),
    :'b_observed_at'::timestamptz
)
\gset b_ingest_

SELECT *
FROM chain.complete_chain_finality_probe_v1(
    :'b_claim_result_blockchain_transaction_id'::uuid,
    :'b_claim_result_policy_version'::integer,
    '25000000-0000-7000-8000-000000000502',
    :'b_claim_result_lease_generation'::bigint,
    'SUCCESS',
    NULL,
    15
)
\gset b_complete_

RESET SESSION AUTHORIZATION;

SELECT pg_temp.assert_true(
    :'b_claim_result_provider_group_id'::uuid =
        '25000000-0000-7000-8000-000000000102'::uuid
    AND :'b_ingest_result_status' = 'INGESTED'
    AND :'b_complete_result_status' = 'COMPLETED',
    'group B claim, ingest, or complete failed'
);

SET SESSION AUTHORIZATION w2cpay_watcher;

SELECT *
FROM chain.evaluate_chain_finality_v1(
    '25000000-0000-7000-8000-000000000401',
    :'one_result_decision_version'::bigint
)
\gset two_

RESET SESSION AUTHORIZATION;

SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;

SELECT pg_temp.assert_true(
    :'two_result_status' = 'DECIDED'
    AND :'two_result_decision_status' = 'SATISFIED'
    AND :'two_result_independent_group_count'::integer = 2
    AND (
        SELECT count(*)
        FROM chain.chain_finality_decision_evidence
        WHERE decision_id =
              :'two_result_decision_id'::uuid
    ) = 2
    AND (
        SELECT finality_status = 'SATISFIED'
           AND confirmation_status = 'CONFIRMED'
           AND finality_decision_id =
               :'two_result_decision_id'::uuid
        FROM chain.blockchain_transactions
        WHERE id =
              '25000000-0000-7000-8000-000000000401'
    ),
    'two independent groups did not create a bound SATISFIED decision'
);

-- The attestation may expire after the immutable decision.  Re-validating the
-- already-bound transaction must use fresh-at-decision, not wall-clock-now.
SELECT pg_sleep(11);

UPDATE chain.blockchain_transactions
SET confirmed_at = confirmed_at
WHERE id = '25000000-0000-7000-8000-000000000401';

SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;

DO $stale_evidence_config_fails_closed$
BEGIN
    BEGIN
        UPDATE chain.chain_provider_endpoints
        SET status = 'QUARANTINED',
            status_reason_code = 'TEST_QUARANTINE',
            config_version = config_version + 1
        WHERE id =
              '25000000-0000-7000-8000-000000000301';

        UPDATE chain.blockchain_transactions
        SET confirmed_at = confirmed_at
        WHERE id =
              '25000000-0000-7000-8000-000000000401';

        SET CONSTRAINTS ALL IMMEDIATE;
        RAISE EXCEPTION
            'SATISFIED decision survived stale/quarantined evidence config';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;
END
$stale_evidence_config_fails_closed$;

SET CONSTRAINTS ALL DEFERRED;

DO $append_only_owner_boundary$
BEGIN
    BEGIN
        UPDATE chain.chain_finality_attestations
        SET observed_at = observed_at
        WHERE blockchain_transaction_id =
              '25000000-0000-7000-8000-000000000401';
        RAISE EXCEPTION 'attestation update was accepted';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;

    BEGIN
        DELETE FROM chain.chain_finality_attestations
        WHERE blockchain_transaction_id =
              '25000000-0000-7000-8000-000000000401';
        RAISE EXCEPTION 'attestation delete was accepted';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;

    BEGIN
        TRUNCATE TABLE
            chain.chain_finality_attestations,
            chain.chain_finality_decision_evidence;
        RAISE EXCEPTION 'attestation truncate was accepted';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;

    BEGIN
        DELETE FROM chain.chain_finality_decision_evidence
        WHERE blockchain_transaction_id =
              '25000000-0000-7000-8000-000000000401';
        RAISE EXCEPTION 'decision evidence delete was accepted';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;

    BEGIN
        TRUNCATE TABLE chain.chain_finality_decision_evidence;
        RAISE EXCEPTION 'decision evidence truncate was accepted';
    EXCEPTION
        WHEN object_not_in_prerequisite_state THEN NULL;
    END;
END
$append_only_owner_boundary$;

RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_watcher;

DO $watcher_direct_dml_denial$
BEGIN
    BEGIN
        UPDATE chain.blockchain_transactions
        SET finality_status = 'PENDING'
        WHERE id =
              '25000000-0000-7000-8000-000000000401';
        RAISE EXCEPTION 'watcher direct transaction update succeeded';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$watcher_direct_dml_denial$;

RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION w2cpay_finality_a_login;

DO $attestor_direct_dml_denial$
BEGIN
    BEGIN
        UPDATE chain.chain_finality_probe_states
        SET next_probe_at = clock_timestamp();
        RAISE EXCEPTION 'attestor direct probe update succeeded';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;

    BEGIN
        PERFORM *
        FROM chain.evaluate_chain_finality_v1(
            '25000000-0000-7000-8000-000000000401',
            2
        );
        RAISE EXCEPTION 'attestor executed finality evaluator';
    EXCEPTION
        WHEN insufficient_privilege THEN NULL;
    END;
END
$attestor_direct_dml_denial$;

RESET SESSION AUTHORIZATION;

ROLLBACK;

-- Empty-boundary downgrade is reversible and retains the harmless
-- cluster-scoped capability.  Any persisted v25 row would make down fail.
-- This down/up round trip executes both embedded pg_locks assertions: the
-- downgrade must hold all 11 evidence/settlement tables exclusively, and the
-- upgrade preflight must hold both legacy settlement tables against writers.
\ir ../../migrations/000025_tron_finality_pipeline.down.sql

DO $down_boundary$
BEGIN
    IF to_regclass('chain.chain_provider_groups') IS NOT NULL
       OR to_regclass(
           'chain.chain_finality_attestations'
       ) IS NOT NULL
       OR to_regprocedure(
           'chain.evaluate_chain_finality_v1(uuid,bigint)'
       ) IS NOT NULL
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_roles
           WHERE rolname = 'w2cpay_finality_attestor'
       )
       OR has_schema_privilege(
           'w2cpay_finality_attestor',
           'chain',
           'USAGE'
       )
       OR NOT has_table_privilege(
           'w2cpay_watcher',
           'chain.blockchain_transactions',
           'INSERT'
       )
    THEN
        RAISE EXCEPTION
            'v25 down did not restore its empty v24 boundary';
    END IF;
END
$down_boundary$;

\ir ../../migrations/000025_tron_finality_pipeline.up.sql

DO $up_round_trip$
BEGIN
    IF to_regclass('chain.chain_provider_groups') IS NULL
       OR to_regclass(
           'chain.chain_finality_attestations'
       ) IS NULL
       OR to_regprocedure(
           'chain.evaluate_chain_finality_v1(uuid,bigint)'
       ) IS NULL
       OR NOT has_function_privilege(
           'w2cpay_finality_a_login',
           'chain.claim_chain_finality_probes_v1(uuid,integer,integer)'::regprocedure,
           'EXECUTE'
       )
       OR has_table_privilege(
           'w2cpay_watcher',
           'chain.blockchain_transactions',
           'INSERT'
       )
    THEN
        RAISE EXCEPTION
            'v25 empty down/up round trip did not restore safely';
    END IF;
END
$up_round_trip$;

REVOKE w2cpay_finality_attestor
    FROM w2cpay_finality_a_login;
REVOKE w2cpay_finality_attestor
    FROM w2cpay_finality_b_login;
REVOKE w2cpay_finality_attestor
    FROM w2cpay_finality_c_login;
DROP ROLE w2cpay_finality_a_login;
DROP ROLE w2cpay_finality_b_login;
DROP ROLE w2cpay_finality_c_login;

\echo 'TRON finality SQL security tests passed.'
