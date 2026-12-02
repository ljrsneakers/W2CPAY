\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

-- This file is intentionally separate from provision-runtime-logins.sql.
-- Finality collectors are dynamic, provider-group-scoped identities and must
-- never be collapsed into one shared Watcher or generic runtime LOGIN.
--
-- The shell entrypoint supplies one JSON array through psql's PSTDIN COPY data
-- channel:
-- [
--   {
--     "login_role_name": "w2cpay_finality_operator_a_login",
--     "group_code": "OPERATOR_A",
--     "provider_group_config_version": 1,
--     "password": "<secret>"
--   }
-- ]
--
-- psql output is quiet and COPY data is not part of the SQL statement text or
-- pg_stat_activity.query.  The password is moved into a temporary, non-WAL
-- relation and never persisted in an application table.  The shell entrypoint
-- is the supported way to construct this input.
--
-- This provisioner is pinned to clean schema versions 25 through 29. Versions
-- 27 through 29 retain the exact V25 finality-attestor capability: chain schema
-- USAGE and EXECUTE on the three finality-attestor entrypoints only. Their
-- discovery and finalized-payment matching routines remain independent
-- Watcher/Matcher capabilities and are audited by version-specific read-only
-- gates in the provisioning regression harness.

SET statement_timeout = '60s';
SET lock_timeout = '5s';
SET idle_in_transaction_session_timeout = '30s';
SET password_encryption = 'scram-sha-256';
SET application_name = 'w2cpay/finality-attestor-provision';

-- V1 does not permit two-phase transactions.  A prepared transaction survives
-- ordinary session termination and could otherwise be committed later through
-- a delegated role path after the original collector is revoked.
DO $assert_finality_two_phase_disabled_before_secret_input$
BEGIN
    IF pg_catalog.current_setting(
        'max_prepared_transactions'
    )::integer <> 0 THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality attestor provisioning requires max_prepared_transactions=0';
    END IF;
END
$assert_finality_two_phase_disabled_before_secret_input$;

-- Reject a SET ROLE/CREATEROLE caller before accepting any secret bytes.
DO $assert_direct_superuser_before_secret_input$
DECLARE
    v_is_superuser boolean;
BEGIN
    SELECT role_state.rolsuper
    INTO v_is_superuser
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = session_user;

    IF NOT FOUND
       OR NOT v_is_superuser
       OR current_user <> session_user
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE =
                'finality attestor provisioning requires a direct superuser session';
    END IF;
END
$assert_direct_superuser_before_secret_input$;

-- Defense in depth for installations with broad PostgreSQL statement logging.
-- The secret itself is COPY protocol data, not SQL text.  These settings also
-- prevent a later error from attaching the current SQL statement to server
-- logs.  External packet capture and independently enforced audit extensions
-- remain deployment boundaries and must be protected operationally.
SET log_statement = 'none';
SET log_duration = off;
SET log_min_duration_statement = -1;
SET log_min_duration_sample = -1;
SET log_min_error_statement = 'panic';
SET log_error_verbosity = 'terse';
SET log_parameter_max_length = 0;
SET log_parameter_max_length_on_error = 0;

CREATE TEMPORARY TABLE finality_attestor_document_input (
    document_text text NOT NULL
) ON COMMIT PRESERVE ROWS;

CREATE TEMPORARY TABLE finality_attestor_input (
    login_role_name text PRIMARY KEY,
    group_code text NOT NULL,
    provider_group_config_version integer NOT NULL,
    password text NOT NULL
) ON COMMIT PRESERVE ROWS;

-- Reusable read-only capability verifier.  It runs inside phase A after the
-- committed phase-F fence and phase-Q quiescence, and after all candidate
-- activation changes, but before any of those changes can commit.  It therefore
-- requires both the current-database CONNECT grant and exact manifest membership.
CREATE FUNCTION pg_temp.assert_finality_attestor_capability_v1(
    p_require_database_connect boolean,
    p_require_exact_membership boolean
)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    v_owner_oid oid;
    v_attestor_oid oid;
    v_chain_oid oid;
    v_claim_oid oid;
    v_ingest_oid oid;
    v_complete_oid oid;
    v_evaluate_oid oid;
    v_fingerprint_oid oid;
    v_attestor_functions oid[];
    v_function record;
    v_database_acl_count integer;
BEGIN
    IF p_require_database_connect IS NULL
       OR p_require_exact_membership IS NULL
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'capability verification mode is required';
    END IF;

    SELECT role_state.oid
    INTO v_owner_oid
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = 'w2cpay_table_owner'
      AND NOT role_state.rolcanlogin
      AND NOT role_state.rolinherit
      AND NOT role_state.rolsuper
      AND NOT role_state.rolcreatedb
      AND NOT role_state.rolcreaterole
      AND NOT role_state.rolreplication
      AND NOT role_state.rolbypassrls;

    SELECT role_state.oid
    INTO v_attestor_oid
    FROM pg_catalog.pg_roles AS role_state
    JOIN pg_catalog.pg_authid AS auth_state
      ON auth_state.oid = role_state.oid
    WHERE role_state.rolname = 'w2cpay_finality_attestor'
      AND NOT role_state.rolcanlogin
      AND NOT role_state.rolinherit
      AND NOT role_state.rolsuper
      AND NOT role_state.rolcreatedb
      AND NOT role_state.rolcreaterole
      AND NOT role_state.rolreplication
      AND NOT role_state.rolbypassrls
      AND role_state.rolconnlimit = -1
      AND role_state.rolvaliduntil = 'infinity'::timestamptz
      AND role_state.rolconfig IS NOT DISTINCT FROM
          ARRAY['search_path=pg_catalog, chain']::text[]
      AND auth_state.rolpassword IS NULL;

    SELECT namespace_state.oid
    INTO v_chain_oid
    FROM pg_catalog.pg_namespace AS namespace_state
    WHERE namespace_state.nspname = 'chain';

    v_claim_oid := pg_catalog.to_regprocedure(
        'chain.claim_chain_finality_probes_v1(uuid,integer,integer)'
    )::oid;
    v_ingest_oid := pg_catalog.to_regprocedure(
        'chain.ingest_chain_finality_attestation_v1(uuid,integer,uuid,bigint,character varying,character varying,character varying,bigint,character varying,bigint,character varying,bigint,character varying,timestamp with time zone,character varying,integer,boolean,bytea,character varying,bytea,bytea,bytea,numeric,bytea,bytea,timestamp with time zone)'
    )::oid;
    v_complete_oid := pg_catalog.to_regprocedure(
        'chain.complete_chain_finality_probe_v1(uuid,integer,uuid,bigint,character varying,character varying,integer)'
    )::oid;
    v_evaluate_oid := pg_catalog.to_regprocedure(
        'chain.evaluate_chain_finality_v1(uuid,bigint)'
    )::oid;
    v_fingerprint_oid := pg_catalog.to_regprocedure(
        'chain.compute_tron_usdt_transfer_event_fingerprint_v1(character varying,integer,bigint,character varying,timestamp with time zone,bytea,bytea,bytea,numeric)'
    )::oid;
    v_attestor_functions := ARRAY[
        v_claim_oid,
        v_ingest_oid,
        v_complete_oid
    ];

    IF v_owner_oid IS NULL
       OR v_attestor_oid IS NULL
       OR v_chain_oid IS NULL
       OR pg_catalog.array_position(
           v_attestor_functions,
           NULL::oid
       ) IS NOT NULL
       OR v_evaluate_oid IS NULL
       OR v_fingerprint_oid IS NULL
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality capability identity or routine posture is unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        WHERE membership.member = v_attestor_oid
           OR membership.grantor = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = membership.member
        WHERE membership.roleid = v_attestor_oid
          AND member.rolname !~
              '^w2cpay_finality_[a-z0-9_]{1,48}_login$'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'finality capability membership graph is unsafe';
    END IF;

    IF p_require_exact_membership AND (
        EXISTS (
            SELECT 1
            FROM pg_catalog.pg_auth_members AS membership
            JOIN pg_catalog.pg_roles AS member
              ON member.oid = membership.member
            LEFT JOIN finality_attestor_input AS expected
              ON expected.login_role_name = member.rolname
            WHERE membership.roleid = v_attestor_oid
              AND (
                  expected.login_role_name IS NULL
                  OR NOT member.rolcanlogin
                  OR NOT member.rolinherit
                  OR member.rolsuper
                  OR member.rolcreatedb
                  OR member.rolcreaterole
                  OR member.rolreplication
                  OR member.rolbypassrls
                  OR membership.admin_option
                  OR NOT membership.inherit_option
                  OR membership.set_option
                  OR EXISTS (
                      SELECT 1
                      FROM pg_catalog.pg_auth_members AS other_membership
                      WHERE other_membership.member = member.oid
                        AND other_membership.roleid <> v_attestor_oid
                  )
              )
        )
        OR (
            SELECT count(*)
            FROM pg_catalog.pg_auth_members AS membership
            WHERE membership.roleid = v_attestor_oid
        ) <> (
            SELECT count(*)
            FROM finality_attestor_input
        )
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality capability membership is not the authoritative set';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_namespace AS namespace_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            namespace_state.nspacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
    ) <> 1 OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace AS namespace_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            namespace_state.nspacl
        ) AS privilege_state
        WHERE namespace_state.oid = v_chain_oid
          AND privilege_state.grantee = v_attestor_oid
          AND privilege_state.privilege_type = 'USAGE'
          AND NOT privilege_state.is_grantable
    ) OR pg_catalog.has_schema_privilege(
        v_attestor_oid,
        v_chain_oid,
        'CREATE'
    ) OR pg_catalog.has_schema_privilege(
        v_attestor_oid,
        'public',
        'CREATE'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'finality capability schema boundary is not exact';
    END IF;

    SELECT count(*)
    INTO v_database_acl_count
    FROM pg_catalog.pg_database AS database_state
    CROSS JOIN LATERAL pg_catalog.aclexplode(
        database_state.datacl
    ) AS privilege_state
    WHERE privilege_state.grantee = v_attestor_oid;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database AS database_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            database_state.datacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
          AND (
              database_state.datname <> current_database()
              OR privilege_state.privilege_type <> 'CONNECT'
              OR privilege_state.is_grantable
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database AS database_state
        WHERE database_state.datallowconn
          AND database_state.datname <> current_database()
          AND pg_catalog.has_database_privilege(
              v_attestor_oid,
              database_state.oid,
              'CONNECT'
          )
    ) OR v_database_acl_count > 1
       OR (
           p_require_database_connect
           AND (
               v_database_acl_count <> 1
               OR NOT pg_catalog.has_database_privilege(
                   v_attestor_oid,
                   current_database(),
                   'CONNECT'
               )
           )
       )
       OR pg_catalog.has_database_privilege(
           v_attestor_oid,
           current_database(),
           'CREATE'
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'finality capability database boundary is unsafe';
    END IF;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_proc AS procedure_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            procedure_state.proacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
    ) <> 3 OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            procedure_state.proacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
          AND (
              procedure_state.oid <>
                  ALL(v_attestor_functions)
              OR privilege_state.privilege_type <> 'EXECUTE'
              OR privilege_state.is_grantable
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.unnest(
            v_attestor_functions
        ) AS expected(function_oid)
        WHERE NOT pg_catalog.has_function_privilege(
            v_attestor_oid,
            expected.function_oid,
            'EXECUTE'
        )
    ) OR pg_catalog.has_function_privilege(
        v_attestor_oid,
        v_evaluate_oid,
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'finality capability function ACL is not exact';
    END IF;

    FOR v_function IN
        SELECT *
        FROM (
            VALUES
                (
                    v_claim_oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, pricing, pg_temp',
                        'row_security=on'
                    ]::text[]
                ),
                (
                    v_ingest_oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, pricing, pg_temp',
                        'row_security=on',
                        'TimeZone=UTC'
                    ]::text[]
                ),
                (
                    v_complete_oid,
                    ARRAY[
                        'search_path=pg_catalog, chain, pg_temp',
                        'row_security=on'
                    ]::text[]
                )
        ) AS expected(function_oid, settings)
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_proc AS procedure_state
            JOIN pg_catalog.pg_language AS language_state
              ON language_state.oid = procedure_state.prolang
            WHERE procedure_state.oid = v_function.function_oid
              AND procedure_state.proowner = v_owner_oid
              AND procedure_state.prosecdef
              AND procedure_state.prokind = 'f'
              AND procedure_state.provolatile = 'v'
              AND procedure_state.proconfig IS NOT DISTINCT FROM
                  v_function.settings
              AND language_state.lanname = 'plpgsql'
        ) THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE =
                    'finality runtime function posture is unsafe';
        END IF;
    END LOOP;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure_state
        JOIN pg_catalog.pg_language AS language_state
          ON language_state.oid = procedure_state.prolang
        WHERE procedure_state.oid = v_fingerprint_oid
          AND procedure_state.proowner = v_owner_oid
          AND NOT procedure_state.prosecdef
          AND procedure_state.prokind = 'f'
          AND procedure_state.provolatile = 'i'
          AND procedure_state.proconfig IS NOT DISTINCT FROM
              ARRAY[
                  'search_path=pg_catalog, pg_temp',
                  'TimeZone=UTC'
              ]::text[]
          AND language_state.lanname = 'plpgsql'
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.unnest(
            v_attestor_functions
        ) AS expected(function_oid)
        JOIN pg_catalog.pg_proc AS procedure_state
          ON procedure_state.oid = expected.function_oid
        WHERE pg_catalog.strpos(
            procedure_state.prosrc,
            'session_user'
        ) = 0
           OR pg_catalog.strpos(
               procedure_state.prosrc,
               'w2cpay_finality_attestor'
           ) = 0
           OR pg_catalog.strpos(
               procedure_state.prosrc,
               'chain_finality_attestor_principals'
           ) = 0
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'finality runtime function identity is unsafe';
    END IF;

    -- pg_shdepend is the generic fail-closed inventory for shared and local
    -- objects.  The enumerated ACL checks below prove exact privilege bits,
    -- while this allowlist catches new/shared classes such as parameter ACLs,
    -- foreign servers, FDWs, and tablespaces that an enumerated verifier could
    -- otherwise miss.
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        WHERE dependency.refclassid =
              'pg_catalog.pg_authid'::regclass
          AND dependency.refobjid = v_attestor_oid
          AND NOT (
              dependency.deptype = 'a'
              AND dependency.objsubid = 0
              AND (
                  (
                      dependency.dbid = 0
                      AND dependency.classid =
                          'pg_catalog.pg_database'::regclass
                      AND dependency.objid = (
                          SELECT database_state.oid
                          FROM pg_catalog.pg_database AS database_state
                          WHERE database_state.datname =
                                current_database()
                      )
                  )
                  OR (
                      dependency.dbid = (
                          SELECT database_state.oid
                          FROM pg_catalog.pg_database AS database_state
                          WHERE database_state.datname =
                                current_database()
                      )
                      AND dependency.classid =
                          'pg_catalog.pg_namespace'::regclass
                      AND dependency.objid = v_chain_oid
                  )
                  OR (
                      dependency.dbid = (
                          SELECT database_state.oid
                          FROM pg_catalog.pg_database AS database_state
                          WHERE database_state.datname =
                                current_database()
                      )
                      AND dependency.classid =
                          'pg_catalog.pg_proc'::regclass
                      AND dependency.objid =
                          ANY (v_attestor_functions)
                  )
              )
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            relation_state.relacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            attribute_state.attacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_type AS type_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            type_state.typacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_default_acl AS default_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            default_state.defaclacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_largeobject_metadata AS object_state
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            object_state.lomacl
        ) AS privilege_state
        WHERE privilege_state.grantee = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS relation_state
        WHERE relation_state.relowner = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_type AS type_state
        WHERE type_state.typowner = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_largeobject_metadata AS object_state
        WHERE object_state.lomowner = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database AS database_state
        WHERE database_state.datdba = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS procedure_state
        WHERE procedure_state.proowner = v_attestor_oid
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace AS namespace_state
        WHERE namespace_state.nspowner = v_attestor_oid
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality capability retained ACL, ownership, or default ACL';
    END IF;
END
$function$;

\copy finality_attestor_document_input (document_text) FROM PSTDIN WITH (FORMAT text)

CREATE TEMPORARY TABLE finality_attestor_document (
    document jsonb NOT NULL
) ON COMMIT PRESERVE ROWS;

INSERT INTO finality_attestor_document (document)
SELECT document_text::jsonb
FROM finality_attestor_document_input;

TRUNCATE TABLE finality_attestor_document_input;

CREATE TEMPORARY TABLE finality_attestor_resolved (
    login_role_name text PRIMARY KEY,
    group_code text NOT NULL UNIQUE,
    provider_group_config_version integer NOT NULL,
    provider_group_id uuid NOT NULL UNIQUE,
    operator_key text NOT NULL UNIQUE,
    trust_domain text NOT NULL UNIQUE
) ON COMMIT PRESERVE ROWS;

-- The manifest is the authoritative set of identities that may remain
-- ACTIVE.  This table also captures omitted principals and unregistered
-- capability members so phase F can fence them and phase Q can quiesce them
-- before any desired identity is reactivated in phase A.
CREATE TEMPORARY TABLE finality_attestor_managed_roles (
    login_role_name text PRIMARY KEY,
    desired boolean NOT NULL
) ON COMMIT PRESERVE ROWS;

-- Phase F records connection-boundary drift before removing it.  The committed
-- fence must make reconnect impossible, but an unsafe pre-fence posture still
-- causes phase A to roll back rather than being silently accepted.
CREATE TEMPORARY TABLE finality_attestor_connection_boundary_drift (
    drift_code text PRIMARY KEY
) ON COMMIT PRESERVE ROWS;

-- Provisioning deliberately crosses committed phase-F and phase-Q barriers.
-- Pin the clean schema version observed before phase F, then require the exact
-- same version while phase A holds a table lock.  A concurrent migration may
-- therefore finish before phase A or wait until it commits, but it cannot be
-- interleaved with identity activation unnoticed.
CREATE TEMPORARY TABLE finality_attestor_schema_fence (
    schema_version bigint PRIMARY KEY,
    CONSTRAINT finality_attestor_schema_fence_supported
        CHECK (schema_version IN (25, 26, 27, 28, 29))
) ON COMMIT PRESERVE ROWS;

BEGIN;

LOCK TABLE public.schema_migrations IN SHARE MODE;

DO $assert_provisioning_boundary$
DECLARE
    v_session_role record;
    v_capability_oid oid;
BEGIN
    SELECT
        role_state.rolname,
        role_state.rolsuper
    INTO v_session_role
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = session_user;

    IF NOT FOUND
       OR NOT v_session_role.rolsuper
       OR current_user <> session_user
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE =
                'finality attestor provisioning requires a direct superuser session';
    END IF;

    IF (
        SELECT count(*) <> 1
            OR min(version) NOT IN (25, 26, 27, 28, 29)
            OR bool_or(dirty)
        FROM public.schema_migrations
    ) OR pg_catalog.to_regclass(
        'chain.chain_finality_attestor_principals'
    ) IS NULL
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'database schema is not a supported clean v25 through v29';
    END IF;

    SELECT role_state.oid
    INTO v_capability_oid
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = 'w2cpay_finality_attestor';

    IF NOT FOUND OR v_capability_oid IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'finality attestor capability identity is missing';
    END IF;
END
$assert_provisioning_boundary$;

INSERT INTO finality_attestor_schema_fence (schema_version)
SELECT version
FROM public.schema_migrations;

DO $validate_input_document$
DECLARE
    v_document jsonb;
    v_count integer;
BEGIN
    SELECT document
    INTO STRICT v_document
    FROM finality_attestor_document;

    IF pg_catalog.jsonb_typeof(v_document) <> 'array'
       OR pg_catalog.pg_column_size(v_document) > 65536
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'finality attestor specification must be a bounded array';
    END IF;

    SELECT count(*)
    INTO v_count
    FROM pg_catalog.jsonb_array_elements(v_document);

    IF v_count < 2 OR v_count > 32 THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE =
                'finality attestor specification requires between 2 and 32 entries';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.jsonb_array_elements(v_document) AS item(value)
        WHERE pg_catalog.jsonb_typeof(item.value) <> 'object'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'each finality attestor entry must be an object';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.jsonb_array_elements(v_document) AS item(value)
        WHERE (
            SELECT count(*)
            FROM pg_catalog.jsonb_object_keys(item.value)
        ) <> 4
           OR NOT item.value ?& ARRAY[
               'login_role_name',
               'group_code',
               'provider_group_config_version',
               'password'
           ]
           OR pg_catalog.jsonb_typeof(
               item.value->'login_role_name'
           ) <> 'string'
           OR pg_catalog.jsonb_typeof(
               item.value->'group_code'
           ) <> 'string'
           OR pg_catalog.jsonb_typeof(
               item.value->'provider_group_config_version'
           ) <> 'number'
           OR pg_catalog.jsonb_typeof(
               item.value->'password'
           ) <> 'string'
           OR item.value->>'login_role_name' !~
               '^w2cpay_finality_[a-z0-9_]{1,48}_login$'
           OR pg_catalog.octet_length(
               item.value->>'login_role_name'
           ) > 63
           OR item.value->>'group_code' !~
               '^[A-Z0-9][A-Z0-9_.:-]{1,39}$'
           OR item.value->>'provider_group_config_version' !~
               '^[1-9][0-9]{0,8}$'
           OR item.value->>'password' !~
               '^[A-Za-z0-9._~-]{32,128}$'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'a finality attestor entry is malformed';
    END IF;
END
$validate_input_document$;

INSERT INTO finality_attestor_input (
    login_role_name,
    group_code,
    provider_group_config_version,
    password
)
SELECT
    item.value->>'login_role_name',
    item.value->>'group_code',
    (item.value->>'provider_group_config_version')::integer,
    item.value->>'password'
FROM finality_attestor_document AS specification
CROSS JOIN LATERAL pg_catalog.jsonb_array_elements(
    specification.document
) AS item(value);

DO $assert_input_independence$
DECLARE
    v_count integer;
BEGIN
    SELECT count(*)
    INTO v_count
    FROM finality_attestor_input;

    IF v_count < 2
       OR (
           SELECT count(DISTINCT login_role_name)
           FROM finality_attestor_input
       ) <> v_count
       OR (
           SELECT count(DISTINCT group_code)
           FROM finality_attestor_input
       ) <> v_count
       OR (
           SELECT count(DISTINCT password)
           FROM finality_attestor_input
       ) <> v_count
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE =
                'attestor logins, provider groups, and passwords must be independent';
    END IF;
END
$assert_input_independence$;

INSERT INTO finality_attestor_resolved (
    login_role_name,
    group_code,
    provider_group_config_version,
    provider_group_id,
    operator_key,
    trust_domain
)
SELECT
    specification.login_role_name,
    specification.group_code,
    specification.provider_group_config_version,
    provider_group.id,
    provider_group.operator_key,
    provider_group.trust_domain
FROM finality_attestor_input AS specification
JOIN chain.chain_provider_groups AS provider_group
  ON provider_group.network = 'TRON'
 AND provider_group.chain_id = 'mainnet'
 AND provider_group.group_code = specification.group_code
 AND provider_group.status = 'ACTIVE'
 AND provider_group.config_version =
     specification.provider_group_config_version
FOR UPDATE OF provider_group;

DO $assert_resolved_independence$
DECLARE
    v_input_count integer;
BEGIN
    SELECT count(*) INTO v_input_count
    FROM finality_attestor_input;

    IF (
        SELECT count(*)
        FROM finality_attestor_resolved
    ) <> v_input_count
       OR (
           SELECT count(DISTINCT provider_group_id)
           FROM finality_attestor_resolved
       ) <> v_input_count
       OR (
           SELECT count(DISTINCT operator_key)
           FROM finality_attestor_resolved
       ) <> v_input_count
       OR (
           SELECT count(DISTINCT trust_domain)
           FROM finality_attestor_resolved
       ) <> v_input_count
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'provider groups are missing, stale, inactive, or not independent';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM chain.chain_finality_attestor_principals AS principal
        JOIN finality_attestor_resolved AS desired
          ON desired.login_role_name =
             principal.login_role_name::text
        WHERE principal.provider_group_id <>
              desired.provider_group_id
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE =
                'an attestor login is already bound to another provider group';
    END IF;

    -- REVOKED is terminal and DISABLED requires a separately reviewed
    -- recovery procedure.  An ordinary authoritative manifest may rotate an
    -- existing ACTIVE identity, but it must never revive a non-active one.
    IF EXISTS (
        SELECT 1
        FROM chain.chain_finality_attestor_principals AS principal
        JOIN finality_attestor_resolved AS desired
          ON desired.login_role_name =
             principal.login_role_name::text
        WHERE principal.status <> 'ACTIVE'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'a disabled or revoked attestor identity cannot be reactivated';
    END IF;
END
$assert_resolved_independence$;

-- Lock the current principal set while deriving the authoritative transition.
-- Every omitted principal is terminally revoked before its LOGIN is disabled.
-- Unregistered capability members are disabled as well even though they
-- cannot claim a probe without an ACTIVE principal row.
LOCK TABLE chain.chain_finality_attestor_principals
IN SHARE ROW EXCLUSIVE MODE;

DO $lock_existing_attestor_principals$
BEGIN
    PERFORM principal.login_role_name
    FROM chain.chain_finality_attestor_principals AS principal
    ORDER BY principal.login_role_name
    FOR UPDATE;
END
$lock_existing_attestor_principals$;

INSERT INTO finality_attestor_managed_roles (
    login_role_name,
    desired
)
SELECT input.login_role_name, true
FROM finality_attestor_input AS input
UNION
SELECT principal.login_role_name::text, false
FROM chain.chain_finality_attestor_principals AS principal
WHERE NOT EXISTS (
    SELECT 1
    FROM finality_attestor_input AS input
    WHERE input.login_role_name =
          principal.login_role_name::text
)
UNION
SELECT member.rolname, false
FROM pg_catalog.pg_auth_members AS membership
JOIN pg_catalog.pg_roles AS granted
  ON granted.oid = membership.roleid
JOIN pg_catalog.pg_roles AS member
  ON member.oid = membership.member
WHERE granted.rolname = 'w2cpay_finality_attestor'
  AND member.rolname ~
      '^w2cpay_finality_[a-z0-9_]{1,48}_login$'
  AND NOT EXISTS (
      SELECT 1
      FROM finality_attestor_input AS input
      WHERE input.login_role_name = member.rolname
  )
ON CONFLICT (login_role_name)
DO UPDATE SET desired =
    finality_attestor_managed_roles.desired OR EXCLUDED.desired;

-- Any SUPERUSER/CREATEDB/CREATEROLE/REPLICATION/BYPASSRLS or database owner
-- reachable through an actual INHERIT/SET authority path is a
-- trusted-control-plane compromise, not ordinary collector drift.  Inspect
-- both the incoming session-authorization closure and every role that one of
-- those sessions can inherit or SET.  Capability object ownership is equally
-- unsafe.  Owners retain implicit privileges after REVOKE, while elevated
-- authority can recreate the fence.  Refuse that state explicitly instead of
-- pretending phase F can contain it.
DO $assert_phase_f_control_boundary$
BEGIN
    IF EXISTS (
        WITH RECURSIVE authority_seed(role_oid) AS (
            SELECT role_state.oid
            FROM pg_catalog.pg_roles AS role_state
            WHERE role_state.rolname = 'w2cpay_finality_attestor'

            UNION

            SELECT role_state.oid
            FROM finality_attestor_managed_roles AS managed
            JOIN pg_catalog.pg_roles AS role_state
              ON role_state.rolname = managed.login_role_name
        ),
        incoming_session_authorization(role_oid) AS (
            SELECT seed.role_oid
            FROM authority_seed AS seed

            UNION

            SELECT membership.member
            FROM pg_catalog.pg_auth_members AS membership
            JOIN incoming_session_authorization AS reachable
              ON reachable.role_oid = membership.roleid
            WHERE membership.inherit_option
               OR membership.set_option
        ),
        reachable_authority(role_oid) AS (
            SELECT incoming.role_oid
            FROM incoming_session_authorization AS incoming

            UNION

            SELECT membership.roleid
            FROM pg_catalog.pg_auth_members AS membership
            JOIN reachable_authority AS reachable
              ON reachable.role_oid = membership.member
            WHERE membership.inherit_option
               OR membership.set_option
        )
        SELECT 1
        FROM reachable_authority AS reachable
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = reachable.role_oid
        WHERE role_state.rolsuper
           OR role_state.rolcreatedb
           OR role_state.rolcreaterole
           OR role_state.rolreplication
           OR role_state.rolbypassrls
           OR EXISTS (
               SELECT 1
               FROM pg_catalog.pg_database AS database_state
               WHERE database_state.datdba = reachable.role_oid
           )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        JOIN pg_catalog.pg_roles AS referenced_role
          ON referenced_role.oid = dependency.refobjid
        WHERE dependency.refclassid =
              'pg_catalog.pg_authid'::regclass
          AND dependency.deptype = 'o'
          AND referenced_role.rolname =
              'w2cpay_finality_attestor'
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality attestor trusted control-plane boundary is compromised';
    END IF;
END
$assert_phase_f_control_boundary$;

UPDATE chain.chain_finality_attestor_principals AS principal
SET status = 'REVOKED'
FROM finality_attestor_managed_roles AS managed
WHERE managed.login_role_name =
      principal.login_role_name::text
  AND NOT managed.desired
  AND principal.status <> 'REVOKED';

-- Capture the capability, every managed identity, and every role reachable
-- through any incoming membership edge.  These session-authorizations are
-- terminated after the quiesce commit because pg_stat_activity.usename reports
-- session_user, not inherited or effective role authority.
CREATE TEMPORARY TABLE
finality_attestor_session_authorizations_to_terminate (
    login_role_name text PRIMARY KEY
) ON COMMIT PRESERVE ROWS;

INSERT INTO finality_attestor_session_authorizations_to_terminate (
    login_role_name
)
WITH RECURSIVE set_role_path(role_oid) AS (
    SELECT role_state.oid
    FROM pg_catalog.pg_roles AS role_state
    JOIN finality_attestor_managed_roles AS target
      ON target.login_role_name = role_state.rolname

    UNION

    SELECT role_state.oid
    FROM pg_catalog.pg_roles AS role_state
    WHERE role_state.rolname = 'w2cpay_finality_attestor'

    UNION

    SELECT membership.member
    FROM pg_catalog.pg_auth_members AS membership
    JOIN set_role_path AS parent
      ON parent.role_oid = membership.roleid
)
SELECT role_state.rolname
FROM set_role_path AS reachable
JOIN pg_catalog.pg_roles AS role_state
  ON role_state.oid = reachable.role_oid;

INSERT INTO finality_attestor_connection_boundary_drift (drift_code)
SELECT 'public_connect'
WHERE EXISTS (
    SELECT 1
    FROM pg_catalog.pg_database AS database_state
    WHERE database_state.datallowconn
      AND pg_catalog.has_database_privilege(
          'public',
          database_state.oid,
          'CONNECT'
      )
)
ON CONFLICT (drift_code) DO NOTHING;

INSERT INTO finality_attestor_connection_boundary_drift (drift_code)
SELECT 'capability_cross_database_connect'
WHERE EXISTS (
    SELECT 1
    FROM pg_catalog.pg_database AS database_state
    WHERE database_state.datallowconn
      AND database_state.datname <> current_database()
      AND pg_catalog.has_database_privilege(
          'w2cpay_finality_attestor',
          database_state.oid,
          'CONNECT'
      )
)
ON CONFLICT (drift_code) DO NOTHING;

INSERT INTO finality_attestor_connection_boundary_drift (drift_code)
SELECT 'capability_database_acl'
WHERE EXISTS (
    SELECT 1
    FROM pg_catalog.pg_database AS database_state
    CROSS JOIN LATERAL pg_catalog.aclexplode(
        database_state.datacl
    ) AS privilege_state
    JOIN pg_catalog.pg_roles AS grantee
      ON grantee.oid = privilege_state.grantee
    WHERE grantee.rolname = 'w2cpay_finality_attestor'
      AND (
          database_state.datname <> current_database()
          OR privilege_state.privilege_type <> 'CONNECT'
          OR privilege_state.is_grantable
      )
)
ON CONFLICT (drift_code) DO NOTHING;

INSERT INTO finality_attestor_connection_boundary_drift (drift_code)
SELECT 'managed_database_acl'
WHERE EXISTS (
    SELECT 1
    FROM pg_catalog.pg_database AS database_state
    CROSS JOIN LATERAL pg_catalog.aclexplode(
        database_state.datacl
    ) AS privilege_state
    JOIN pg_catalog.pg_roles AS grantee
      ON grantee.oid = privilege_state.grantee
    JOIN finality_attestor_managed_roles AS managed
      ON managed.login_role_name = grantee.rolname
)
ON CONFLICT (drift_code) DO NOTHING;

-- Phase F is a committed cluster connection fence.  It deliberately avoids
-- pg_authid and pg_db_role_setting so a collector holding either catalog lock
-- through ALTER ROLE CURRENT_USER cannot prevent the fence from committing.
DO $install_phase_f_connection_fence$
DECLARE
    database_state record;
    target record;
BEGIN
    FOR database_state IN
        SELECT database_catalog.datname
        FROM pg_catalog.pg_database AS database_catalog
        WHERE database_catalog.datallowconn
        ORDER BY database_catalog.datname
    LOOP
        EXECUTE pg_catalog.format(
            'REVOKE CONNECT ON DATABASE %I FROM PUBLIC',
            database_state.datname
        );
        EXECUTE pg_catalog.format(
            'REVOKE ALL PRIVILEGES ON DATABASE %I ' ||
            'FROM w2cpay_finality_attestor',
            database_state.datname
        );

        FOR target IN
            SELECT managed.login_role_name
            FROM finality_attestor_managed_roles AS managed
            JOIN pg_catalog.pg_roles AS role_state
              ON role_state.rolname = managed.login_role_name
            ORDER BY managed.login_role_name
        LOOP
            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON DATABASE %I FROM %I',
                database_state.datname,
                target.login_role_name
            );
        END LOOP;
    END LOOP;
END
$install_phase_f_connection_fence$;

-- Remove the capability's ordinary runtime authority in the same committed
-- fence.  An already-SET-ROLE backend must not retain schema/function access
-- while termination is in progress.  Phase A restores only this exact set
-- inside its rollback-safe activation transaction.
REVOKE ALL PRIVILEGES
ON SCHEMA chain
FROM w2cpay_finality_attestor;

REVOKE ALL PRIVILEGES
ON FUNCTION chain.claim_chain_finality_probes_v1(
    uuid,
    integer,
    integer
)
FROM w2cpay_finality_attestor;

REVOKE ALL PRIVILEGES
ON FUNCTION chain.ingest_chain_finality_attestation_v1(
    uuid,
    integer,
    uuid,
    bigint,
    character varying,
    character varying,
    character varying,
    bigint,
    character varying,
    bigint,
    character varying,
    bigint,
    character varying,
    timestamp with time zone,
    character varying,
    integer,
    boolean,
    bytea,
    character varying,
    bytea,
    bytea,
    bytea,
    numeric,
    bytea,
    bytea,
    timestamp with time zone
)
FROM w2cpay_finality_attestor;

REVOKE ALL PRIVILEGES
ON FUNCTION chain.complete_chain_finality_probe_v1(
    uuid,
    integer,
    uuid,
    bigint,
    character varying,
    character varying,
    integer
)
FROM w2cpay_finality_attestor;

-- Remove every incoming, outgoing, or grantor edge involving the capability or
-- a managed identity.  Thus an old backend cannot regain the SECURITY DEFINER
-- capability after the commit.
CREATE FUNCTION pg_temp.remove_finality_attestor_memberships_v1()
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $function$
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
        WHERE EXISTS (
            SELECT 1
            FROM finality_attestor_managed_roles AS target
            WHERE target.login_role_name IN (
                granted.rolname,
                member.rolname,
                grantor.rolname
            )
        )
           OR 'w2cpay_finality_attestor' IN (
               granted.rolname,
               member.rolname,
               grantor.rolname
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

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS auth_member
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = auth_member.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = auth_member.member
        JOIN pg_catalog.pg_roles AS grantor
          ON grantor.oid = auth_member.grantor
        WHERE EXISTS (
            SELECT 1
            FROM finality_attestor_managed_roles AS target
            WHERE target.login_role_name IN (
                granted.rolname,
                member.rolname,
                grantor.rolname
            )
        )
           OR 'w2cpay_finality_attestor' IN (
               granted.rolname,
               member.rolname,
               grantor.rolname
           )
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'could not quiesce every finality attestor role membership';
    END IF;
END
$function$;

SELECT pg_temp.remove_finality_attestor_memberships_v1();

DO $assert_phase_f_connection_fence$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_database AS database_state
        WHERE database_state.datallowconn
          AND (
              pg_catalog.has_database_privilege(
                  'public',
                  database_state.oid,
                  'CONNECT'
              )
              OR pg_catalog.has_database_privilege(
                  'w2cpay_finality_attestor',
                  database_state.oid,
                  'CONNECT'
              )
              OR EXISTS (
                  SELECT 1
                  FROM finality_attestor_managed_roles AS managed
                  JOIN pg_catalog.pg_roles AS role_state
                    ON role_state.rolname = managed.login_role_name
                  WHERE pg_catalog.has_database_privilege(
                      role_state.oid,
                      database_state.oid,
                      'CONNECT'
                  )
              )
          )
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality attestor phase-F connection fence is incomplete';
    END IF;
END
$assert_phase_f_connection_fence$;

COMMIT;

-- Phase F is now committed: neither PUBLIC, the capability, nor a managed
-- identity can open a new connection to any connectable database, and every
-- touching membership is gone.  Snapshot and terminate the old session
-- authorizations before touching role catalogs.  The two-argument PostgreSQL
-- 16 primitive waits for each backend to disappear.
CREATE TEMPORARY TABLE finality_attestor_sessions_to_terminate (
    pid integer PRIMARY KEY,
    backend_start timestamptz NOT NULL
) ON COMMIT PRESERVE ROWS;

INSERT INTO finality_attestor_sessions_to_terminate (pid, backend_start)
SELECT activity.pid, activity.backend_start
FROM pg_catalog.pg_stat_activity AS activity
JOIN finality_attestor_session_authorizations_to_terminate AS target
  ON target.login_role_name = activity.usename
WHERE activity.pid <> pg_catalog.pg_backend_pid();

SELECT COALESCE(
    pg_catalog.bool_and(
        pg_catalog.pg_terminate_backend(target.pid, 5000)
    ),
    true
) AS finality_attestor_sessions_termination_requested
FROM finality_attestor_sessions_to_terminate AS target;

-- Fail closed on a fresh snapshot.  Capability and managed usernames may not
-- reappear at all.  For recursively reached proxy roles, only the exact
-- pre-fence (pid, backend_start) session must disappear: after its membership
-- is committed away, a new independent proxy session carries no authority and
-- must not be able to cause a revocation DoS.
DO $verify_old_attestor_sessions_terminated$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_stat_activity AS activity
        JOIN finality_attestor_session_authorizations_to_terminate AS target
          ON target.login_role_name = activity.usename
        WHERE activity.pid <> pg_catalog.pg_backend_pid()
          AND (
              target.login_role_name = 'w2cpay_finality_attestor'
              OR EXISTS (
                  SELECT 1
                  FROM finality_attestor_managed_roles AS managed
                  WHERE managed.login_role_name =
                        target.login_role_name
              )
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_stat_activity AS activity
        JOIN finality_attestor_sessions_to_terminate AS target
          ON target.pid = activity.pid
         AND target.backend_start = activity.backend_start
        WHERE activity.pid <> pg_catalog.pg_backend_pid()
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'could not terminate every old finality attestor session';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_prepared_xacts AS prepared
        JOIN finality_attestor_session_authorizations_to_terminate AS target
          ON target.login_role_name = prepared.owner
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'a finality attestor identity owns a prepared transaction';
    END IF;
END
$verify_old_attestor_sessions_terminated$;

-- Phase Q runs only after the committed connection fence and termination
-- barrier.  Explicit catalog locks prevent a trusted concurrent role mutation
-- from interleaving with the normalization, while a former collector can no
-- longer reconnect and queue ALTER ROLE CURRENT_USER ahead of this transaction.
BEGIN;

LOCK TABLE pg_catalog.pg_authid
IN SHARE ROW EXCLUSIVE MODE;

LOCK TABLE pg_catalog.pg_db_role_setting
IN SHARE ROW EXCLUSIVE MODE;

LOCK TABLE pg_catalog.pg_auth_members
IN SHARE ROW EXCLUSIVE MODE;

DO $quiesce_capability_role$
DECLARE
    role_setting record;
BEGIN
    ALTER ROLE w2cpay_finality_attestor
        NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
        NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1
        PASSWORD NULL VALID UNTIL 'infinity';
    ALTER ROLE w2cpay_finality_attestor RESET ALL;
    ALTER ROLE w2cpay_finality_attestor
        SET search_path = pg_catalog, chain;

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
            'ALTER ROLE w2cpay_finality_attestor ' ||
            'IN DATABASE %I RESET ALL',
            role_setting.datname
        );
    END LOOP;
END
$quiesce_capability_role$;

DO $quiesce_target_roles$
DECLARE
    target record;
    role_setting record;
BEGIN
    FOR target IN
        SELECT login_role_name, desired
        FROM finality_attestor_managed_roles
        ORDER BY login_role_name
    LOOP
        IF target.desired AND NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_roles AS role_state
            WHERE role_state.rolname = target.login_role_name
        ) THEN
            EXECUTE pg_catalog.format(
                'CREATE ROLE %I NOLOGIN INHERIT NOSUPERUSER ' ||
                'NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS ' ||
                'CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL ''infinity''',
                target.login_role_name
            );
        END IF;

        IF EXISTS (
            SELECT 1
            FROM pg_catalog.pg_roles AS role_state
            WHERE role_state.rolname = target.login_role_name
        ) THEN
            EXECUTE pg_catalog.format(
                'ALTER ROLE %I NOLOGIN INHERIT NOSUPERUSER ' ||
                'NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS ' ||
                'CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL ''infinity''',
                target.login_role_name
            );
            EXECUTE pg_catalog.format(
                'ALTER ROLE %I RESET ALL',
                target.login_role_name
            );

            FOR role_setting IN
                SELECT database_state.datname
                FROM pg_catalog.pg_db_role_setting AS setting_state
                JOIN pg_catalog.pg_roles AS role_state
                  ON role_state.oid = setting_state.setrole
                JOIN pg_catalog.pg_database AS database_state
                  ON database_state.oid = setting_state.setdatabase
                WHERE role_state.rolname = target.login_role_name
                  AND setting_state.setdatabase <> 0
            LOOP
                EXECUTE pg_catalog.format(
                    'ALTER ROLE %I IN DATABASE %I RESET ALL',
                    target.login_role_name,
                    role_setting.datname
                );
            END LOOP;
        END IF;
    END LOOP;
END
$quiesce_target_roles$;

SELECT pg_temp.remove_finality_attestor_memberships_v1();

DO $assert_phase_q_posture$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles AS role_state
        JOIN pg_catalog.pg_authid AS auth_state
          ON auth_state.oid = role_state.oid
        WHERE role_state.rolname = 'w2cpay_finality_attestor'
          AND NOT role_state.rolcanlogin
          AND NOT role_state.rolinherit
          AND NOT role_state.rolsuper
          AND NOT role_state.rolcreatedb
          AND NOT role_state.rolcreaterole
          AND NOT role_state.rolreplication
          AND NOT role_state.rolbypassrls
          AND role_state.rolconnlimit = -1
          AND role_state.rolvaliduntil = 'infinity'::timestamptz
          AND role_state.rolconfig IS NOT DISTINCT FROM
              ARRAY['search_path=pg_catalog, chain']::text[]
          AND auth_state.rolpassword IS NULL
    ) OR EXISTS (
        SELECT 1
        FROM finality_attestor_managed_roles AS managed
        LEFT JOIN pg_catalog.pg_roles AS role_state
          ON role_state.rolname = managed.login_role_name
        LEFT JOIN pg_catalog.pg_authid AS auth_state
          ON auth_state.oid = role_state.oid
        WHERE role_state.oid IS NULL
           OR role_state.rolcanlogin
           OR NOT role_state.rolinherit
           OR role_state.rolsuper
           OR role_state.rolcreatedb
           OR role_state.rolcreaterole
           OR role_state.rolreplication
           OR role_state.rolbypassrls
           OR role_state.rolconnlimit <> -1
           OR role_state.rolvaliduntil <> 'infinity'::timestamptz
           OR role_state.rolconfig IS NOT NULL
           OR auth_state.rolpassword IS NOT NULL
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_db_role_setting AS setting_state
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = setting_state.setrole
        WHERE setting_state.setdatabase <> 0
          AND (
              role_state.rolname = 'w2cpay_finality_attestor'
              OR EXISTS (
                  SELECT 1
                  FROM finality_attestor_managed_roles AS managed
                  WHERE managed.login_role_name = role_state.rolname
              )
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = membership.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = membership.member
        JOIN pg_catalog.pg_roles AS grantor
          ON grantor.oid = membership.grantor
        WHERE 'w2cpay_finality_attestor' IN (
            granted.rolname,
            member.rolname,
            grantor.rolname
        )
           OR EXISTS (
               SELECT 1
               FROM finality_attestor_managed_roles AS managed
               WHERE managed.login_role_name IN (
                   granted.rolname,
                   member.rolname,
                   grantor.rolname
               )
           )
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality attestor phase-Q quiescence is incomplete';
    END IF;
END
$assert_phase_q_posture$;

COMMIT;

-- The phase-F fence remains committed while phase Q commits NOLOGIN and
-- password removal.  A fresh snapshot must still contain no old authority
-- session before phase A is allowed to stage activation.
DO $verify_phase_q_sessions_absent$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_stat_activity AS activity
        JOIN finality_attestor_session_authorizations_to_terminate AS target
          ON target.login_role_name = activity.usename
        WHERE activity.pid <> pg_catalog.pg_backend_pid()
          AND (
              target.login_role_name = 'w2cpay_finality_attestor'
              OR EXISTS (
                  SELECT 1
                  FROM finality_attestor_managed_roles AS managed
                  WHERE managed.login_role_name =
                        target.login_role_name
              )
          )
    ) OR EXISTS (
        SELECT 1
        FROM pg_catalog.pg_prepared_xacts AS prepared
        JOIN finality_attestor_session_authorizations_to_terminate AS target
          ON target.login_role_name = prepared.owner
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality attestor phase-Q session barrier is incomplete';
    END IF;
END
$verify_phase_q_sessions_absent$;

-- Phase A stages all grants, credentials, and LOGIN activation in one
-- transaction.  Any verifier failure rolls those candidate changes back while
-- the committed phase-F and phase-Q barriers remain in force.
BEGIN;

LOCK TABLE public.schema_migrations IN SHARE MODE;

LOCK TABLE chain.chain_finality_attestor_principals
IN SHARE ROW EXCLUSIVE MODE;

DO $reject_recorded_connection_boundary_drift$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM finality_attestor_connection_boundary_drift
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality attestor cluster has cross-database CONNECT exposure';
    END IF;
END
$reject_recorded_connection_boundary_drift$;

-- Reacquire and revalidate every provider-group row after the committed
-- quiesce boundary.  Configuration changes cannot race the activation commit.
DO $reassert_capability_after_quiesce$
DECLARE
    v_capability record;
BEGIN
    SELECT
        role_state.oid,
        role_state.rolcanlogin,
        role_state.rolinherit,
        role_state.rolsuper,
        role_state.rolcreatedb,
        role_state.rolcreaterole,
        role_state.rolreplication,
        role_state.rolbypassrls,
        role_state.rolconnlimit,
        auth_state.rolpassword
    INTO v_capability
    FROM pg_catalog.pg_roles AS role_state
    JOIN pg_catalog.pg_authid AS auth_state
      ON auth_state.oid = role_state.oid
    WHERE role_state.rolname = 'w2cpay_finality_attestor';

    IF (
        SELECT count(*) <> 1
            OR min(version) NOT IN (25, 26, 27, 28, 29)
            OR bool_or(dirty)
            OR min(version) IS DISTINCT FROM (
                SELECT min(schema_version)
                FROM finality_attestor_schema_fence
                HAVING count(*) = 1
            )
        FROM public.schema_migrations
    ) OR NOT FOUND
       OR v_capability.rolcanlogin
       OR v_capability.rolinherit
       OR v_capability.rolsuper
       OR v_capability.rolcreatedb
       OR v_capability.rolcreaterole
       OR v_capability.rolreplication
       OR v_capability.rolbypassrls
       OR v_capability.rolconnlimit <> -1
       OR v_capability.rolpassword IS NOT NULL
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           JOIN pg_catalog.pg_roles AS member
             ON member.oid = membership.member
           WHERE member.oid = v_capability.oid
              OR membership.grantor = v_capability.oid
              OR (
                  granted.oid = v_capability.oid
                  AND NOT EXISTS (
                      SELECT 1
                      FROM finality_attestor_managed_roles AS target
                      WHERE target.login_role_name =
                            member.rolname
                  )
              )
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality attestor capability changed while identities were quiesced';
    END IF;
END
$reassert_capability_after_quiesce$;

TRUNCATE TABLE finality_attestor_resolved;

INSERT INTO finality_attestor_resolved (
    login_role_name,
    group_code,
    provider_group_config_version,
    provider_group_id,
    operator_key,
    trust_domain
)
SELECT
    specification.login_role_name,
    specification.group_code,
    specification.provider_group_config_version,
    provider_group.id,
    provider_group.operator_key,
    provider_group.trust_domain
FROM finality_attestor_input AS specification
JOIN chain.chain_provider_groups AS provider_group
  ON provider_group.network = 'TRON'
 AND provider_group.chain_id = 'mainnet'
 AND provider_group.group_code = specification.group_code
 AND provider_group.status = 'ACTIVE'
 AND provider_group.config_version =
     specification.provider_group_config_version
FOR UPDATE OF provider_group;

DO $reassert_activation_boundary$
DECLARE
    v_count integer;
BEGIN
    SELECT count(*) INTO v_count
    FROM finality_attestor_input;

    PERFORM principal.login_role_name
    FROM chain.chain_finality_attestor_principals AS principal
    ORDER BY principal.login_role_name
    FOR UPDATE;

    IF (
        SELECT count(*)
        FROM finality_attestor_resolved
    ) <> v_count
       OR (
           SELECT count(DISTINCT provider_group_id)
           FROM finality_attestor_resolved
       ) <> v_count
       OR (
           SELECT count(DISTINCT operator_key)
           FROM finality_attestor_resolved
       ) <> v_count
       OR (
           SELECT count(DISTINCT trust_domain)
           FROM finality_attestor_resolved
       ) <> v_count
       OR EXISTS (
           SELECT 1
           FROM chain.chain_finality_attestor_principals AS principal
           JOIN finality_attestor_resolved AS desired
             ON desired.login_role_name =
                principal.login_role_name::text
           WHERE principal.provider_group_id <>
                 desired.provider_group_id
       )
       OR EXISTS (
           SELECT 1
           FROM chain.chain_finality_attestor_principals AS principal
           JOIN finality_attestor_resolved AS desired
             ON desired.login_role_name =
                principal.login_role_name::text
           WHERE principal.status <> 'ACTIVE'
       )
       OR EXISTS (
           SELECT 1
           FROM chain.chain_finality_attestor_principals AS principal
           LEFT JOIN finality_attestor_managed_roles AS managed
             ON managed.login_role_name =
                principal.login_role_name::text
           WHERE managed.login_role_name IS NULL
              OR (
                  NOT managed.desired
                  AND principal.status <> 'REVOKED'
              )
       )
       OR EXISTS (
           SELECT 1
           FROM chain.chain_finality_attestor_principals AS principal
           JOIN finality_attestor_resolved AS desired
             ON desired.provider_group_id =
                principal.provider_group_id
           WHERE principal.status = 'ACTIVE'
             AND principal.login_role_name::text <>
                 desired.login_role_name
       )
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_shdepend AS dependency
           JOIN pg_catalog.pg_roles AS referenced_role
             ON referenced_role.oid = dependency.refobjid
           JOIN finality_attestor_managed_roles AS target
             ON target.login_role_name = referenced_role.rolname
           WHERE dependency.refclassid =
                 'pg_catalog.pg_authid'::regclass
             AND dependency.deptype = 'o'
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality attestor activation boundary changed while quiesced';
    END IF;
END
$reassert_activation_boundary$;

-- Normalize every target LOGIN while it remains disabled.
DO $normalize_target_roles$
DECLARE
    target record;
    role_setting record;
BEGIN
    FOR target IN
        SELECT managed.login_role_name
        FROM finality_attestor_managed_roles AS managed
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.rolname = managed.login_role_name
        ORDER BY managed.login_role_name
    LOOP
        EXECUTE pg_catalog.format(
            'ALTER ROLE %I NOLOGIN INHERIT NOSUPERUSER ' ||
            'NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS ' ||
            'CONNECTION LIMIT -1 PASSWORD NULL VALID UNTIL ''infinity''',
            target.login_role_name
        );
        EXECUTE pg_catalog.format(
            'ALTER ROLE %I RESET ALL',
            target.login_role_name
        );

        FOR role_setting IN
            SELECT database_state.datname
            FROM pg_catalog.pg_db_role_setting AS setting_state
            JOIN pg_catalog.pg_roles AS role_state
              ON role_state.oid = setting_state.setrole
            JOIN pg_catalog.pg_database AS database_state
              ON database_state.oid = setting_state.setdatabase
            WHERE role_state.rolname = target.login_role_name
              AND setting_state.setdatabase <> 0
        LOOP
            EXECUTE pg_catalog.format(
                'ALTER ROLE %I IN DATABASE %I RESET ALL',
                target.login_role_name,
                role_setting.datname
            );
        END LOOP;
    END LOOP;
END
$normalize_target_roles$;

-- Remove every direct ACL in this database.  Any remaining or cross-database
-- ACL is detected through pg_shdepend below and aborts activation.
DO $revoke_target_direct_acl$
DECLARE
    target record;
    namespace_state record;
    column_grant record;
    type_grant record;
    large_object_grant record;
BEGIN
    FOR target IN
        SELECT managed.login_role_name
        FROM finality_attestor_managed_roles AS managed
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.rolname = managed.login_role_name
        ORDER BY managed.login_role_name
    LOOP
        EXECUTE pg_catalog.format(
            'REVOKE ALL PRIVILEGES ON DATABASE %I FROM %I',
            current_database(),
            target.login_role_name
        );

        FOR namespace_state IN
            SELECT namespace_catalog.nspname
            FROM pg_catalog.pg_namespace AS namespace_catalog
            WHERE namespace_catalog.nspname <> 'information_schema'
              AND namespace_catalog.nspname !~ '^pg_'
        LOOP
            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON SCHEMA %I FROM %I',
                namespace_state.nspname,
                target.login_role_name
            );
            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA %I FROM %I',
                namespace_state.nspname,
                target.login_role_name
            );
            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA %I FROM %I',
                namespace_state.nspname,
                target.login_role_name
            );
            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON ALL ROUTINES IN SCHEMA %I FROM %I',
                namespace_state.nspname,
                target.login_role_name
            );
        END LOOP;

        FOR column_grant IN
            SELECT DISTINCT
                namespace_catalog.nspname,
                relation_state.relname,
                attribute_state.attname,
                privilege_state.privilege_type
            FROM pg_catalog.pg_attribute AS attribute_state
            JOIN pg_catalog.pg_class AS relation_state
              ON relation_state.oid = attribute_state.attrelid
            JOIN pg_catalog.pg_namespace AS namespace_catalog
              ON namespace_catalog.oid = relation_state.relnamespace
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                attribute_state.attacl
            ) AS privilege_state
            JOIN pg_catalog.pg_roles AS grantee
              ON grantee.oid = privilege_state.grantee
            WHERE attribute_state.attnum > 0
              AND NOT attribute_state.attisdropped
              AND grantee.rolname = target.login_role_name
        LOOP
            EXECUTE pg_catalog.format(
                'REVOKE %s (%I) ON TABLE %I.%I FROM %I',
                column_grant.privilege_type,
                column_grant.attname,
                column_grant.nspname,
                column_grant.relname,
                target.login_role_name
            );
        END LOOP;

        FOR type_grant IN
            SELECT DISTINCT
                namespace_catalog.nspname,
                type_state.typname
            FROM pg_catalog.pg_type AS type_state
            JOIN pg_catalog.pg_namespace AS namespace_catalog
              ON namespace_catalog.oid = type_state.typnamespace
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                type_state.typacl
            ) AS privilege_state
            JOIN pg_catalog.pg_roles AS grantee
              ON grantee.oid = privilege_state.grantee
            WHERE grantee.rolname = target.login_role_name
              AND type_state.typrelid = 0
        LOOP
            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON TYPE %I.%I FROM %I',
                type_grant.nspname,
                type_grant.typname,
                target.login_role_name
            );
        END LOOP;

        FOR large_object_grant IN
            SELECT DISTINCT object_state.oid
            FROM pg_catalog.pg_largeobject_metadata AS object_state
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                object_state.lomacl
            ) AS privilege_state
            JOIN pg_catalog.pg_roles AS grantee
              ON grantee.oid = privilege_state.grantee
            WHERE grantee.rolname = target.login_role_name
        LOOP
            EXECUTE pg_catalog.format(
                'REVOKE ALL PRIVILEGES ON LARGE OBJECT %s FROM %I',
                large_object_grant.oid,
                target.login_role_name
            );
        END LOOP;
    END LOOP;
END
$revoke_target_direct_acl$;

DO $remove_target_memberships$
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
        WHERE EXISTS (
            SELECT 1
            FROM finality_attestor_managed_roles AS target
            WHERE target.login_role_name IN (
                granted.rolname,
                member.rolname,
                grantor.rolname
            )
        )
           OR 'w2cpay_finality_attestor' IN (
               granted.rolname,
               member.rolname,
               grantor.rolname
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
$remove_target_memberships$;

-- Restore the exact capability ACL that phase F removed.  These grants remain
-- invisible outside phase A until every verifier below succeeds and commits.
GRANT USAGE
ON SCHEMA chain
TO w2cpay_finality_attestor;

GRANT EXECUTE
ON FUNCTION chain.claim_chain_finality_probes_v1(
    uuid,
    integer,
    integer
)
TO w2cpay_finality_attestor;

GRANT EXECUTE
ON FUNCTION chain.ingest_chain_finality_attestation_v1(
    uuid,
    integer,
    uuid,
    bigint,
    character varying,
    character varying,
    character varying,
    bigint,
    character varying,
    bigint,
    character varying,
    bigint,
    character varying,
    timestamp with time zone,
    character varying,
    integer,
    boolean,
    bytea,
    character varying,
    bytea,
    bytea,
    bytea,
    numeric,
    bytea,
    bytea,
    timestamp with time zone
)
TO w2cpay_finality_attestor;

GRANT EXECUTE
ON FUNCTION chain.complete_chain_finality_probe_v1(
    uuid,
    integer,
    uuid,
    bigint,
    character varying,
    character varying,
    integer
)
TO w2cpay_finality_attestor;

-- The database itself is reachable only through the inherited capability.
SELECT pg_catalog.format(
    'REVOKE CONNECT ON DATABASE %I FROM PUBLIC',
    current_database()
) \gexec

SELECT pg_catalog.format(
    'GRANT CONNECT ON DATABASE %I TO w2cpay_finality_attestor',
    current_database()
) \gexec

DO $grant_exact_attestor_membership$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT login_role_name
        FROM finality_attestor_input
        ORDER BY login_role_name
    LOOP
        EXECUTE pg_catalog.format(
            'GRANT w2cpay_finality_attestor TO %I ' ||
            'WITH ADMIN FALSE, INHERIT TRUE, SET FALSE',
            target.login_role_name
        );
        EXECUTE pg_catalog.format(
            'ALTER ROLE %I SET search_path = pg_catalog, chain',
            target.login_role_name
        );
    END LOOP;
END
$grant_exact_attestor_membership$;

DO $assert_no_direct_or_cross_database_acl$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        JOIN pg_catalog.pg_roles AS referenced_role
          ON referenced_role.oid = dependency.refobjid
        JOIN finality_attestor_managed_roles AS target
          ON target.login_role_name = referenced_role.rolname
        WHERE dependency.refclassid =
              'pg_catalog.pg_authid'::regclass
          AND dependency.deptype IN ('a', 'o')
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'a finality attestor LOGIN retains ownership or a direct ACL';
    END IF;
END
$assert_no_direct_or_cross_database_acl$;

-- Install the replacement SCRAM credential and enable LOGIN only after every
-- privilege and configuration check above has succeeded.
DO $activate_target_roles$
DECLARE
    target record;
BEGIN
    FOR target IN
        SELECT login_role_name, password
        FROM finality_attestor_input
        ORDER BY login_role_name
    LOOP
        EXECUTE pg_catalog.format(
            'ALTER ROLE %I PASSWORD %L',
            target.login_role_name,
            target.password
        );
        EXECUTE pg_catalog.format(
            'ALTER ROLE %I LOGIN INHERIT NOSUPERUSER ' ||
            'NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS ' ||
            'CONNECTION LIMIT -1 VALID UNTIL ''infinity''',
            target.login_role_name
        );
    END LOOP;
END
$activate_target_roles$;

SELECT pg_temp.assert_finality_attestor_capability_v1(true, true);

INSERT INTO chain.chain_finality_attestor_principals (
    login_role_name,
    provider_group_id,
    provider_group_config_version,
    status
)
SELECT
    desired.login_role_name::name,
    desired.provider_group_id,
    desired.provider_group_config_version,
    'ACTIVE'
FROM finality_attestor_resolved AS desired
ON CONFLICT (login_role_name)
DO UPDATE SET
    provider_group_config_version =
        EXCLUDED.provider_group_config_version
WHERE chain.chain_finality_attestor_principals.provider_group_id =
      EXCLUDED.provider_group_id
  AND chain.chain_finality_attestor_principals.status = 'ACTIVE';

DO $assert_final_attestor_posture$
DECLARE
    v_target_count integer;
BEGIN
    SELECT count(*) INTO v_target_count
    FROM finality_attestor_input;

    IF (
        SELECT count(*)
        FROM pg_catalog.pg_roles AS role_state
        JOIN pg_catalog.pg_authid AS auth_state
          ON auth_state.oid = role_state.oid
        JOIN finality_attestor_input AS target
          ON target.login_role_name = role_state.rolname
        WHERE role_state.rolcanlogin
          AND role_state.rolinherit
          AND NOT role_state.rolsuper
          AND NOT role_state.rolcreatedb
          AND NOT role_state.rolcreaterole
          AND NOT role_state.rolreplication
          AND NOT role_state.rolbypassrls
          AND role_state.rolconnlimit = -1
          AND auth_state.rolpassword LIKE 'SCRAM-SHA-256$%'
    ) <> v_target_count
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           JOIN pg_catalog.pg_roles AS member
             ON member.oid = membership.member
           JOIN finality_attestor_input AS target
             ON target.login_role_name = member.rolname
           WHERE granted.rolname <>
                 'w2cpay_finality_attestor'
              OR membership.admin_option
              OR NOT membership.inherit_option
              OR membership.set_option
       )
       OR (
           SELECT count(*)
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           JOIN pg_catalog.pg_roles AS member
             ON member.oid = membership.member
           JOIN finality_attestor_input AS target
             ON target.login_role_name = member.rolname
           WHERE granted.rolname =
                 'w2cpay_finality_attestor'
             AND NOT membership.admin_option
             AND membership.inherit_option
             AND NOT membership.set_option
       ) <> v_target_count
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           JOIN pg_catalog.pg_roles AS member
             ON member.oid = membership.member
           JOIN pg_catalog.pg_roles AS grantor
             ON grantor.oid = membership.grantor
           WHERE EXISTS (
               SELECT 1
               FROM finality_attestor_input AS target
               WHERE target.login_role_name IN (
                   granted.rolname,
                   grantor.rolname
               )
           )
       )
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.pg_auth_members AS membership
           JOIN pg_catalog.pg_roles AS granted
             ON granted.oid = membership.roleid
           JOIN pg_catalog.pg_roles AS member
             ON member.oid = membership.member
           JOIN pg_catalog.pg_roles AS grantor
             ON grantor.oid = membership.grantor
           WHERE (
               granted.rolname = 'w2cpay_finality_attestor'
               OR member.rolname = 'w2cpay_finality_attestor'
               OR grantor.rolname = 'w2cpay_finality_attestor'
           )
              AND NOT (
                  granted.rolname = 'w2cpay_finality_attestor'
                  AND member.rolname ~
                      '^w2cpay_finality_[a-z0-9_]{1,48}_login$'
                  AND EXISTS (
                      SELECT 1
                      FROM finality_attestor_input AS expected
                      WHERE expected.login_role_name =
                            member.rolname
                  )
                  AND member.rolcanlogin
                 AND member.rolinherit
                 AND NOT member.rolsuper
                 AND NOT member.rolcreatedb
                 AND NOT member.rolcreaterole
                 AND NOT member.rolreplication
                 AND NOT member.rolbypassrls
                 AND NOT membership.admin_option
                 AND membership.inherit_option
                 AND NOT membership.set_option
             )
       )
       OR (
           SELECT count(*)
           FROM chain.chain_finality_attestor_principals AS principal
           JOIN finality_attestor_resolved AS desired
             ON desired.login_role_name =
                principal.login_role_name::text
            AND desired.provider_group_id =
                principal.provider_group_id
            AND desired.provider_group_config_version =
                principal.provider_group_config_version
           WHERE principal.status = 'ACTIVE'
       ) <> v_target_count
       OR EXISTS (
           SELECT 1
           FROM chain.chain_finality_attestor_principals AS principal
           LEFT JOIN finality_attestor_input AS expected
             ON expected.login_role_name =
                principal.login_role_name::text
           WHERE principal.status = 'ACTIVE'
             AND expected.login_role_name IS NULL
       )
       OR EXISTS (
           SELECT 1
           FROM chain.chain_finality_attestor_principals AS principal
           JOIN finality_attestor_managed_roles AS managed
             ON managed.login_role_name =
                principal.login_role_name::text
           WHERE NOT managed.desired
             AND principal.status <> 'REVOKED'
       )
       OR EXISTS (
           SELECT 1
           FROM finality_attestor_managed_roles AS managed
           JOIN pg_catalog.pg_roles AS role_state
             ON role_state.rolname = managed.login_role_name
           JOIN pg_catalog.pg_authid AS auth_state
             ON auth_state.oid = role_state.oid
           WHERE NOT managed.desired
             AND (
                 role_state.rolcanlogin
                 OR auth_state.rolpassword IS NOT NULL
                 OR EXISTS (
                     SELECT 1
                     FROM pg_catalog.pg_auth_members AS membership
                     WHERE membership.member = role_state.oid
                        OR membership.roleid = role_state.oid
                        OR membership.grantor = role_state.oid
                 )
             )
       )
       OR EXISTS (
           SELECT 1
           FROM finality_attestor_input AS target
           WHERE pg_catalog.has_database_privilege(
               target.login_role_name,
               current_database(),
               'CONNECT WITH GRANT OPTION'
           )
              OR pg_catalog.has_table_privilege(
                  target.login_role_name,
                  'chain.chain_finality_attestor_principals',
                  'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'
              )
       )
       OR pg_catalog.has_database_privilege(
           'public',
           current_database(),
           'CONNECT'
       )
       OR NOT pg_catalog.has_database_privilege(
           'w2cpay_finality_attestor',
           current_database(),
           'CONNECT'
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'finality attestor activation did not produce the exact safe posture';
    END IF;
END
$assert_final_attestor_posture$;

-- Erase plaintext carriers before commit; the temporary table itself is
-- dropped when this psql session exits.
UPDATE finality_attestor_input
SET password = pg_catalog.repeat('x', pg_catalog.length(password));
TRUNCATE TABLE finality_attestor_document;
TRUNCATE TABLE finality_attestor_document_input;

COMMIT;

\set QUIET off
\echo 'W2C Crypto Pay finality attestor LOGIN principals provisioned.'
