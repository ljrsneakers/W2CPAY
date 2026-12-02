\set ON_ERROR_STOP on

DO $test$
DECLARE
    role_name text;
    schema_name text;
    required_table text;
    generated_id uuid;
BEGIN
    FOREACH role_name IN ARRAY ARRAY[
        'w2cpay_table_owner',
        'w2cpay_state_owner',
        'w2cpay_api',
        'w2cpay_auth',
        'w2cpay_bootstrap',
        'w2cpay_watcher',
        'w2cpay_worker',
        'w2cpay_rate_ingestor',
        'w2cpay_readonly',
        'w2cpay_backup'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_roles
            WHERE rolname = role_name
              AND NOT rolcanlogin
              AND NOT rolinherit
              AND NOT rolsuper
              AND NOT rolcreaterole
              AND NOT rolcreatedb
              AND NOT rolreplication
              AND NOT rolbypassrls
              AND rolconnlimit = -1
              AND rolvaliduntil = 'infinity'::timestamptz
        ) THEN
            RAISE EXCEPTION 'required owner/capability role is missing or unsafe: %',
                role_name;
        END IF;
    END LOOP;

    FOREACH role_name IN ARRAY ARRAY[
        'w2cpay_api_login',
        'w2cpay_auth_login',
        'w2cpay_bootstrap_login',
        'w2cpay_watcher_login',
        'w2cpay_worker_login',
        'w2cpay_rate_ingestor_login',
        'w2cpay_readonly_login',
        'w2cpay_backup_login'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_roles
            WHERE rolname = role_name
              AND rolcanlogin
              AND rolinherit
              AND NOT rolsuper
              AND NOT rolcreaterole
              AND NOT rolcreatedb
              AND NOT rolreplication
              AND NOT rolbypassrls
              AND rolconnlimit = CASE
                  WHEN role_name = 'w2cpay_bootstrap_login' THEN 1
                  ELSE -1
              END
              AND rolvaliduntil = 'infinity'::timestamptz
        ) THEN
            RAISE EXCEPTION 'runtime LOGIN role is missing or unsafe: %', role_name;
        END IF;
    END LOOP;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles
        WHERE rolname = 'w2cpay_bootstrap_login'
          AND rolconnlimit = 1
    ) THEN
        RAISE EXCEPTION 'bootstrap LOGIN must have CONNECTION LIMIT 1';
    END IF;

    IF pg_has_role('w2cpay_api_login', 'w2cpay_api', 'MEMBER') IS NOT TRUE
        OR pg_has_role('w2cpay_auth_login', 'w2cpay_auth', 'MEMBER') IS NOT TRUE
        OR pg_has_role('w2cpay_bootstrap_login', 'w2cpay_bootstrap', 'MEMBER') IS NOT TRUE
        OR pg_has_role('w2cpay_watcher_login', 'w2cpay_watcher', 'MEMBER') IS NOT TRUE
        OR pg_has_role('w2cpay_worker_login', 'w2cpay_worker', 'MEMBER') IS NOT TRUE
        OR pg_has_role('w2cpay_rate_ingestor_login', 'w2cpay_rate_ingestor', 'MEMBER') IS NOT TRUE
        OR pg_has_role('w2cpay_readonly_login', 'w2cpay_readonly', 'MEMBER') IS NOT TRUE
        OR pg_has_role('w2cpay_backup_login', 'w2cpay_backup', 'MEMBER') IS NOT TRUE
    THEN
        RAISE EXCEPTION 'runtime LOGIN/capability membership is incomplete';
    END IF;
    IF pg_has_role('w2cpay_api_login', 'w2cpay_api', 'SET')
        OR pg_has_role('w2cpay_auth_login', 'w2cpay_auth', 'SET')
        OR pg_has_role('w2cpay_bootstrap_login', 'w2cpay_bootstrap', 'SET')
        OR pg_has_role('w2cpay_watcher_login', 'w2cpay_watcher', 'SET')
        OR pg_has_role('w2cpay_worker_login', 'w2cpay_worker', 'SET')
        OR pg_has_role('w2cpay_rate_ingestor_login', 'w2cpay_rate_ingestor', 'SET')
        OR pg_has_role('w2cpay_readonly_login', 'w2cpay_readonly', 'SET')
        OR pg_has_role('w2cpay_backup_login', 'w2cpay_backup', 'SET')
    THEN
        RAISE EXCEPTION 'a runtime LOGIN can SET its capability role';
    END IF;

    IF EXISTS (
        WITH expected(member_role, granted_role) AS (
            VALUES
                ('w2cpay_api_login', 'w2cpay_api'),
                ('w2cpay_auth_login', 'w2cpay_auth'),
                ('w2cpay_bootstrap_login', 'w2cpay_bootstrap'),
                ('w2cpay_watcher_login', 'w2cpay_watcher'),
                ('w2cpay_worker_login', 'w2cpay_worker'),
                ('w2cpay_rate_ingestor_login', 'w2cpay_rate_ingestor'),
                ('w2cpay_readonly_login', 'w2cpay_readonly'),
                ('w2cpay_backup_login', 'w2cpay_backup')
        )
        SELECT 1
        FROM expected AS e
        LEFT JOIN pg_catalog.pg_roles AS member
          ON member.rolname = e.member_role
        LEFT JOIN pg_catalog.pg_roles AS granted
          ON granted.rolname = e.granted_role
        LEFT JOIN pg_catalog.pg_auth_members AS am
          ON am.member = member.oid
         AND am.roleid = granted.oid
        WHERE am.roleid IS NULL
           OR am.admin_option
           OR am.inherit_option IS DISTINCT FROM true
           OR am.set_option
    ) OR EXISTS (
        WITH expected(member_role, granted_role) AS (
            VALUES
                ('w2cpay_api_login', 'w2cpay_api'),
                ('w2cpay_auth_login', 'w2cpay_auth'),
                ('w2cpay_bootstrap_login', 'w2cpay_bootstrap'),
                ('w2cpay_watcher_login', 'w2cpay_watcher'),
                ('w2cpay_worker_login', 'w2cpay_worker'),
                ('w2cpay_rate_ingestor_login', 'w2cpay_rate_ingestor'),
                ('w2cpay_readonly_login', 'w2cpay_readonly'),
                ('w2cpay_backup_login', 'w2cpay_backup')
        )
        SELECT 1
        FROM pg_catalog.pg_auth_members AS am
        JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
        JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
        WHERE (
            member.rolname IN (
                'w2cpay_table_owner', 'w2cpay_state_owner',
                'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
                'w2cpay_watcher', 'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_readonly', 'w2cpay_backup',
                'w2cpay_api_login', 'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login', 'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_readonly_login', 'w2cpay_backup_login'
            )
            OR granted.rolname IN (
                'w2cpay_table_owner', 'w2cpay_state_owner',
                'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
                'w2cpay_watcher', 'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_readonly', 'w2cpay_backup',
                'w2cpay_api_login', 'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login', 'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_readonly_login', 'w2cpay_backup_login'
            )
        )
          AND NOT EXISTS (
              SELECT 1
              FROM expected AS e
              WHERE e.member_role = member.rolname
                AND e.granted_role = granted.rolname
          )
    ) OR (
        SELECT count(*)
        FROM pg_catalog.pg_auth_members AS am
        JOIN pg_catalog.pg_roles AS member ON member.oid = am.member
        JOIN pg_catalog.pg_roles AS granted ON granted.oid = am.roleid
        WHERE (
            member.rolname IN (
                'w2cpay_table_owner', 'w2cpay_state_owner',
                'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
                'w2cpay_watcher', 'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_readonly', 'w2cpay_backup',
                'w2cpay_api_login', 'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login', 'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_readonly_login', 'w2cpay_backup_login'
            )
            OR granted.rolname IN (
                'w2cpay_table_owner', 'w2cpay_state_owner',
                'w2cpay_api', 'w2cpay_auth', 'w2cpay_bootstrap',
                'w2cpay_watcher', 'w2cpay_worker',
                'w2cpay_rate_ingestor',
                'w2cpay_readonly', 'w2cpay_backup',
                'w2cpay_api_login', 'w2cpay_auth_login',
                'w2cpay_bootstrap_login',
                'w2cpay_watcher_login', 'w2cpay_worker_login',
                'w2cpay_rate_ingestor_login',
                'w2cpay_readonly_login', 'w2cpay_backup_login'
            )
        )
    ) <> 8 THEN
        RAISE EXCEPTION
            'runtime LOGIN or bootstrap capability membership is broader than expected';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        JOIN pg_catalog.pg_roles AS referenced_role
          ON referenced_role.oid = dependency.refobjid
        WHERE dependency.refclassid = 'pg_catalog.pg_authid'::regclass
          AND dependency.deptype IN ('a', 'o')
          AND referenced_role.rolname IN (
              'w2cpay_api_login', 'w2cpay_auth_login',
              'w2cpay_bootstrap_login',
              'w2cpay_watcher_login', 'w2cpay_worker_login',
              'w2cpay_rate_ingestor_login',
              'w2cpay_readonly_login', 'w2cpay_backup_login'
          )
    ) THEN
        RAISE EXCEPTION
            'a managed runtime LOGIN retains direct ACLs or object ownership';
    END IF;

    FOREACH schema_name IN ARRAY ARRAY[
        'auth', 'merchant', 'pricing', 'wallet',
        'payments', 'chain', 'infra', 'audit'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_namespace
            WHERE nspname = schema_name
              AND nspowner = 'w2cpay_table_owner'::regrole
        ) THEN
            RAISE EXCEPTION 'schema missing or has wrong owner: %', schema_name;
        END IF;
    END LOOP;

    FOREACH required_table IN ARRAY ARRAY[
        'auth.users',
        'auth.auth_sessions',
        'auth.auth_refresh_tokens',
        'auth.mfa_used_timesteps',
        'auth.bootstrap_initialization',
        'merchant.merchants',
        'merchant.stores',
        'merchant.api_keys',
        'pricing.currencies',
        'pricing.exchange_rate_pairs',
        'pricing.exchange_rate_quotes',
        'wallet.wallets',
        'wallet.wallet_compliance_checks',
        'payments.payment_intents',
        'payments.invoices',
        'payments.amount_allocation_buckets',
        'payments.invoice_amount_reservations',
        'payments.invoice_status_history',
        'payments.idempotency_records',
        'infra.outbox_events',
        'audit.audit_logs'
    ]
    LOOP
        IF to_regclass(required_table) IS NULL THEN
            RAISE EXCEPTION 'required table is missing: %', required_table;
        END IF;
    END LOOP;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS c
        WHERE c.oid = 'payments.invoices'::regclass
          AND c.relowner = 'w2cpay_table_owner'::regrole
    ) THEN
        RAISE EXCEPTION 'payments.invoices is not owned by w2cpay_table_owner';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS c
        WHERE c.oid = 'auth.bootstrap_initialization'::regclass
          AND c.relowner = 'w2cpay_table_owner'::regrole
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger
        WHERE tgrelid = 'auth.bootstrap_initialization'::regclass
          AND tgname = 'trg_bootstrap_initialization_immutable'
          AND NOT tgisinternal
    ) THEN
        RAISE EXCEPTION
            'permanent bootstrap singleton table is missing, mutable, or has the wrong owner';
    END IF;

    IF NOT has_table_privilege(
        'w2cpay_state_owner',
        'auth.bootstrap_initialization',
        'SELECT'
    ) OR NOT has_table_privilege(
        'w2cpay_state_owner',
        'auth.bootstrap_initialization',
        'INSERT'
    ) OR has_table_privilege(
        'w2cpay_state_owner',
        'auth.bootstrap_initialization',
        'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
    ) OR has_table_privilege(
        'w2cpay_api_login',
        'auth.bootstrap_initialization',
        'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'
    ) OR has_table_privilege(
        'w2cpay_bootstrap_login',
        'auth.bootstrap_initialization',
        'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'
    ) OR NOT has_table_privilege(
        'w2cpay_backup_login',
        'auth.bootstrap_initialization',
        'SELECT'
    ) THEN
        RAISE EXCEPTION 'bootstrap singleton table privileges are unsafe';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM unnest(ARRAY[
            'payments.cancel_unfunded_invoice(uuid,bigint,uuid,text)'::regprocedure,
            'payments.expire_unfunded_invoice(uuid,bigint,text)'::regprocedure,
            'payments.resolve_manual_review_no_valid_payment(uuid,bigint,uuid,uuid,character varying,text)'::regprocedure
        ]) AS f(function_oid)
        JOIN pg_catalog.pg_proc AS p ON p.oid = f.function_oid
        WHERE p.proowner <> 'w2cpay_state_owner'::regrole
           OR NOT p.prosecdef
           OR NOT EXISTS (
               SELECT 1
               FROM unnest(COALESCE(p.proconfig, ARRAY[]::text[])) AS setting
               WHERE setting LIKE 'search_path=%pg_temp'
           )
    ) THEN
        RAISE EXCEPTION 'a controlled transition function has unsafe owner/SECURITY DEFINER/search_path';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger
        WHERE tgrelid = 'payments.invoices'::regclass
          AND tgname = 'trg_invoices_guard_protected_update'
          AND NOT tgisinternal
    ) OR NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_trigger
        WHERE tgrelid = 'payments.invoices'::regclass
          AND tgname = 'ct_invoices_transition_complete'
          AND NOT tgisinternal
    ) THEN
        RAISE EXCEPTION 'Invoice protection triggers are missing';
    END IF;

    IF pg_has_role('w2cpay_api_login', 'w2cpay_table_owner', 'MEMBER')
        OR pg_has_role('w2cpay_api_login', 'w2cpay_state_owner', 'MEMBER')
        OR pg_has_role('w2cpay_bootstrap_login', 'w2cpay_table_owner', 'MEMBER')
        OR pg_has_role('w2cpay_bootstrap_login', 'w2cpay_state_owner', 'MEMBER')
        OR pg_has_role('w2cpay_watcher_login', 'w2cpay_state_owner', 'MEMBER')
        OR pg_has_role('w2cpay_worker_login', 'w2cpay_state_owner', 'MEMBER')
        OR pg_has_role('w2cpay_rate_ingestor_login', 'w2cpay_state_owner', 'MEMBER')
    THEN
        RAISE EXCEPTION 'a runtime LOGIN is a member of an owner role';
    END IF;

    IF to_regclass('public.schema_migrations') IS NOT NULL
        AND NOT has_table_privilege(
            'w2cpay_backup_login',
            'public.schema_migrations',
            'SELECT'
        )
    THEN
        RAISE EXCEPTION 'backup LOGIN cannot read public.schema_migrations';
    END IF;
    generated_id := infra.uuid_v7();
    IF substr(generated_id::text, 15, 1) <> '7' THEN
        RAISE EXCEPTION 'infra.uuid_v7 did not generate a version 7 UUID: %', generated_id;
    END IF;

    IF has_table_privilege('w2cpay_api_login', 'payments.invoices', 'UPDATE')
        OR has_table_privilege('w2cpay_watcher_login', 'payments.invoices', 'UPDATE')
        OR has_table_privilege('w2cpay_worker_login', 'payments.invoices', 'UPDATE')
        OR has_table_privilege('w2cpay_rate_ingestor_login', 'payments.invoices', 'UPDATE')
    THEN
        RAISE EXCEPTION 'a runtime LOGIN has table-level Invoice UPDATE';
    END IF;

    FOREACH role_name IN ARRAY ARRAY[
        'w2cpay_api_login', 'w2cpay_watcher_login',
        'w2cpay_worker_login', 'w2cpay_rate_ingestor_login'
    ]
    LOOP
        IF has_column_privilege(
            role_name,
            'payments.invoices',
            'status',
            'UPDATE'
        ) OR has_column_privilege(
            role_name,
            'payments.invoices',
            'invoice_version',
            'UPDATE'
        ) OR has_column_privilege(
            role_name,
            'payments.invoices',
            'received_amount_atomic',
            'UPDATE'
        ) THEN
            RAISE EXCEPTION 'runtime LOGIN can update protected Invoice columns: %',
                role_name;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS p
        CROSS JOIN LATERAL aclexplode(
            COALESCE(p.proacl, acldefault('f', p.proowner))
        ) AS a
        WHERE p.oid = 'payments.cancel_unfunded_invoice(uuid,bigint,uuid,text)'::regprocedure
          AND a.grantee = 0
          AND a.privilege_type = 'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'PUBLIC can execute cancel_unfunded_invoice';
    END IF;
END
$test$;

\echo '001_schema_smoke.sql: PASS'
