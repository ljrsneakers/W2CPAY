BEGIN;

-- V35 added funding_outcome to the immutable V28 transition outbox payload,
-- but the deferred V28 invoice assertion continued to compare against the old
-- payload shape.  Patch only the assertion's expected payload.  The exact
-- shape and catalog guards below make any unexpected Schema54 drift fail
-- closed before a replacement definition can commit.
SET ROLE w2cpay_table_owner;

-- Replacing the deferred assertion must not race an invoice transition that
-- started under the old body.  This lock drains writers while retaining
-- ordinary read availability for the short metadata-only migration.
SET LOCAL lock_timeout = '30s';
LOCK TABLE payments.invoices IN SHARE ROW EXCLUSIVE MODE;

DO $preflight$
BEGIN
    IF pg_catalog.has_schema_privilege(
        'w2cpay_state_owner',
        'payments',
        'CREATE'
    )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'V55 refuses pre-existing payments CREATE privilege for state owner';
    END IF;
END
$preflight$;

GRANT CREATE ON SCHEMA payments TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DO $patch$
DECLARE
    v_target constant regprocedure :=
        'payments.assert_v28_invoice_funding_v1()'::regprocedure;
    v_writer constant regprocedure :=
        'payments.record_v28_exact_transition_facts_v1(uuid,character varying,uuid,uuid,character varying,character varying)'::regprocedure;
    v_definition text;
    v_patched_definition text;
    v_writer_definition text;
    v_old_fragment constant text :=
        E'        \'status\', NEW.status,\n        \'invoice_version\', NEW.invoice_version,';
    v_new_fragment constant text :=
        E'        \'status\', NEW.status,\n        \'funding_outcome\', NEW.funding_outcome,\n        \'invoice_version\', NEW.invoice_version,';
    v_writer_fragment constant text :=
        E'        \'status\', v_invoice.status,\n        \'funding_outcome\', v_invoice.funding_outcome,\n        \'invoice_version\', v_invoice.invoice_version,';
    v_schema54_assertion_sha256 constant text :=
        '83554533c2215d890acf8c6282656488ae99d80ad9515d2ba3fc40d2c713a28b';
    v_schema55_assertion_sha256 constant text :=
        'd1a596db6769fb622f45c0738364b3db92b6105601a61a48a37d963b9993862c';
    v_writer_sha256 constant text :=
        '8a01ee024245fbe218acb35b00de232064b06969c5b1f169a21d8dac3a590fb2';
    v_trigger_sha256 constant text :=
        'b3ab00c13b773f5d8cdc6e62aa08584274223601f5955c91c880f2a7fc92b389';
    v_catalog_before jsonb;
    v_catalog_after jsonb;
    v_assertion_acl text;
    v_writer_acl text;
    v_writer_owner text;
    v_trigger_definition text;
    v_trigger_enabled "char";
    v_trigger_deferrable boolean;
    v_trigger_initially_deferred boolean;
    v_trigger_function oid;
BEGIN
    SELECT
        pg_catalog.to_jsonb(procedure_row)
            - 'prosrc'
            - 'prosqlbody'
    INTO STRICT v_catalog_before
    FROM pg_catalog.pg_proc AS procedure_row
    WHERE procedure_row.oid = v_target::oid;

    IF v_catalog_before ->> 'proowner' IS DISTINCT FROM
       (SELECT role_row.oid::text
        FROM pg_catalog.pg_roles AS role_row
        WHERE role_row.rolname = 'w2cpay_state_owner')
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'V55 V28 assertion owner drifted';
    END IF;

    SELECT
        procedure_row.proacl::text
    INTO STRICT v_assertion_acl
    FROM pg_catalog.pg_proc AS procedure_row
    WHERE procedure_row.oid = v_target::oid;

    SELECT
        pg_catalog.pg_get_userbyid(procedure_row.proowner),
        procedure_row.proacl::text
    INTO STRICT v_writer_owner, v_writer_acl
    FROM pg_catalog.pg_proc AS procedure_row
    WHERE procedure_row.oid = v_writer::oid;

    IF v_assertion_acl IS DISTINCT FROM
           '{w2cpay_state_owner=X/w2cpay_state_owner,w2cpay_table_owner=X/w2cpay_state_owner}'
       OR v_writer_owner IS DISTINCT FROM 'w2cpay_state_owner'
       OR v_writer_acl IS DISTINCT FROM
           '{w2cpay_state_owner=X/w2cpay_state_owner}'
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'V55 V28 function owner or EXECUTE ACL drifted';
    END IF;

    SELECT
        pg_catalog.pg_get_triggerdef(trigger_row.oid, true),
        trigger_row.tgenabled,
        trigger_row.tgdeferrable,
        trigger_row.tginitdeferred,
        trigger_row.tgfoid
    INTO STRICT
        v_trigger_definition,
        v_trigger_enabled,
        v_trigger_deferrable,
        v_trigger_initially_deferred,
        v_trigger_function
    FROM pg_catalog.pg_trigger AS trigger_row
    WHERE trigger_row.tgrelid = 'payments.invoices'::regclass
      AND trigger_row.tgname = 'ct_assert_v28_invoice_funding'
      AND NOT trigger_row.tgisinternal;

    v_trigger_definition :=
        pg_catalog.replace(v_trigger_definition, E'\r\n', E'\n');

    IF v_trigger_enabled <> 'O'
       OR NOT v_trigger_deferrable
       OR NOT v_trigger_initially_deferred
       OR v_trigger_function <> v_target::oid
       OR pg_catalog.encode(
            public.digest(
                pg_catalog.convert_to(v_trigger_definition, 'UTF8'),
                'sha256'
            ),
            'hex'
          ) <> v_trigger_sha256
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'V55 V28 deferred invoice trigger ABI drifted';
    END IF;

    SELECT pg_catalog.pg_get_functiondef(v_target)
    INTO STRICT v_definition;
    SELECT pg_catalog.pg_get_functiondef(v_writer)
    INTO STRICT v_writer_definition;

    v_definition := pg_catalog.replace(v_definition, E'\r\n', E'\n');
    v_writer_definition :=
        pg_catalog.replace(v_writer_definition, E'\r\n', E'\n');

    IF pg_catalog.strpos(v_definition, E'\r') <> 0
       OR pg_catalog.strpos(v_writer_definition, E'\r') <> 0
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'V55 V28 function definition contains a bare CR';
    END IF;

    IF pg_catalog.encode(
         public.digest(
             pg_catalog.convert_to(v_definition, 'UTF8'),
             'sha256'
         ),
         'hex'
       ) <> v_schema54_assertion_sha256
       OR pg_catalog.encode(
            public.digest(
                pg_catalog.convert_to(v_writer_definition, 'UTF8'),
                'sha256'
            ),
            'hex'
          ) <> v_writer_sha256
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'V55 V28 source function ABI digest drifted';
    END IF;

    IF (
        pg_catalog.length(v_writer_definition)
        - pg_catalog.length(
            pg_catalog.replace(v_writer_definition, v_writer_fragment, '')
        )
    ) / pg_catalog.length(v_writer_fragment) <> 1
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'V55 requires the exact V35 immutable outbox payload shape';
    END IF;

    IF (
        pg_catalog.length(v_definition)
        - pg_catalog.length(
            pg_catalog.replace(v_definition, v_old_fragment, '')
        )
    ) / pg_catalog.length(v_old_fragment) <> 1
       OR pg_catalog.strpos(v_definition, v_new_fragment) <> 0
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'V55 V28 assertion expected-payload shape drifted';
    END IF;

    v_patched_definition :=
        pg_catalog.replace(v_definition, v_old_fragment, v_new_fragment);
    EXECUTE v_patched_definition;

    SELECT pg_catalog.pg_get_functiondef(v_target)
    INTO STRICT v_patched_definition;
    v_patched_definition :=
        pg_catalog.replace(v_patched_definition, E'\r\n', E'\n');

    IF pg_catalog.strpos(v_patched_definition, E'\r') <> 0
       OR pg_catalog.strpos(v_patched_definition, v_old_fragment) <> 0
       OR (
            pg_catalog.length(v_patched_definition)
            - pg_catalog.length(
                pg_catalog.replace(
                    v_patched_definition,
                    v_new_fragment,
                    ''
                )
            )
          ) / pg_catalog.length(v_new_fragment) <> 1
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'V55 V28 assertion patch verification failed';
    END IF;

    IF pg_catalog.encode(
         public.digest(
             pg_catalog.convert_to(v_patched_definition, 'UTF8'),
             'sha256'
         ),
         'hex'
       ) <> v_schema55_assertion_sha256
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE = 'V55 V28 repaired function ABI digest drifted';
    END IF;

    SELECT
        pg_catalog.to_jsonb(procedure_row)
            - 'prosrc'
            - 'prosqlbody'
    INTO STRICT v_catalog_after
    FROM pg_catalog.pg_proc AS procedure_row
    WHERE procedure_row.oid = v_target::oid;

    IF v_catalog_after IS DISTINCT FROM v_catalog_before
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'V55 changed V28 assertion catalog metadata outside the function body';
    END IF;
END
$patch$;

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA payments FROM w2cpay_state_owner;

DO $postflight$
BEGIN
    IF pg_catalog.has_schema_privilege(
        'w2cpay_state_owner',
        'payments',
        'CREATE'
    )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'V55 failed to remove temporary payments CREATE privilege';
    END IF;
END
$postflight$;

RESET ROLE;

COMMIT;
