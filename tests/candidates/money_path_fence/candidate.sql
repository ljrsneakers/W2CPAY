-- Schema54-only isolated candidate for one canonical money-path transaction fence.
--
-- This overlay DOES NOT patch or authorize any production writer.  The explicit
-- promoter/matcher/finality/reorg/M5 wrappers below operate only on disposable
-- model tables in money_path_fence_candidate.

BEGIN;

CREATE SCHEMA money_path_fence_candidate AUTHORIZATION w2cpay_table_owner;

SET ROLE w2cpay_table_owner;

CREATE TABLE money_path_fence_candidate.assets (
    chain_asset_id uuid PRIMARY KEY,
    network varchar(20) NOT NULL,
    chain_id varchar(64) NOT NULL,
    scope_version bigint NOT NULL DEFAULT 1 CHECK (scope_version >= 1),
    CHECK (network ~ '^[A-Z][A-Z0-9_]{1,19}$'),
    CHECK (chain_id ~ '^[a-z0-9][a-z0-9._:-]{0,63}$'),
    CHECK (chain_asset_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE TABLE money_path_fence_candidate.downstream_rows (
    chain_asset_id uuid NOT NULL REFERENCES money_path_fence_candidate.assets(chain_asset_id),
    row_kind varchar(16) NOT NULL CHECK (row_kind IN ('TRANSACTION', 'INVOICE')),
    mutation_count bigint NOT NULL DEFAULT 0,
    last_actor varchar(16),
    PRIMARY KEY (chain_asset_id, row_kind)
);

CREATE TABLE money_path_fence_candidate.events (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    run_tag varchar(64) NOT NULL,
    actor varchar(16) NOT NULL,
    lock_order varchar(32) NOT NULL,
    stage varchar(16) NOT NULL CHECK (stage IN ('ACQUIRED', 'RE_READ', 'COMPLETED')),
    chain_asset_id uuid NOT NULL,
    fence_key bigint NOT NULL,
    rederived_fence_key bigint NOT NULL,
    scope_version bigint,
    scope_re_read_at timestamptz,
    runtime_generation bigint NOT NULL,
    global_gate_key bigint NOT NULL,
    global_gate_mode varchar(9) NOT NULL CHECK (global_gate_mode IN ('SHARED', 'EXCLUSIVE')),
    backend_pid integer NOT NULL,
    backend_start timestamptz NOT NULL,
    database_oid oid NOT NULL,
    session_user_name name NOT NULL,
    current_user_name name NOT NULL,
    transaction_isolation text NOT NULL,
    transaction_read_only boolean NOT NULL,
    row_security boolean NOT NULL,
    effective_search_path text NOT NULL,
    transaction_id bigint NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE money_path_fence_candidate.assertions (
    assertion_name text PRIMARY KEY,
    passed boolean NOT NULL,
    detail text NOT NULL
);

CREATE TABLE money_path_fence_candidate.batch_events (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    run_tag varchar(64) NOT NULL,
    stage varchar(16) NOT NULL CHECK (stage IN ('ACQUIRED', 'COMPLETED')),
    fence_keys bigint[] NOT NULL,
    chain_asset_ids uuid[] NOT NULL,
    runtime_generation bigint NOT NULL,
    global_gate_key bigint NOT NULL,
    global_gate_mode varchar(9) NOT NULL CHECK (global_gate_mode = 'SHARED'),
    backend_pid integer NOT NULL,
    backend_start timestamptz NOT NULL,
    database_oid oid NOT NULL,
    session_user_name name NOT NULL,
    current_user_name name NOT NULL,
    transaction_isolation text NOT NULL,
    transaction_read_only boolean NOT NULL,
    row_security boolean NOT NULL,
    effective_search_path text NOT NULL,
    transaction_id bigint NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Sequence increments are intentionally non-transactional.  The statement
-- triggers below therefore record a DML *attempt* even if the surrounding
-- scope-drift transaction aborts and rolls back all ordinary table writes.
CREATE SEQUENCE money_path_fence_candidate.dml_attempt_tripwire_seq;

CREATE FUNCTION money_path_fence_candidate.note_dml_attempt_v1()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $function$
BEGIN
    PERFORM pg_catalog.nextval('money_path_fence_candidate.dml_attempt_tripwire_seq'::regclass);
    RETURN NULL;
END
$function$;

CREATE TRIGGER events_dml_attempt_tripwire
BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON money_path_fence_candidate.events
FOR EACH STATEMENT EXECUTE FUNCTION money_path_fence_candidate.note_dml_attempt_v1();

CREATE TRIGGER downstream_dml_attempt_tripwire
BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON money_path_fence_candidate.downstream_rows
FOR EACH STATEMENT EXECUTE FUNCTION money_path_fence_candidate.note_dml_attempt_v1();

INSERT INTO money_path_fence_candidate.assets(chain_asset_id, network, chain_id)
VALUES
    ('11111111-1111-4111-8111-111111111111', 'TRON', 'mainnet'),
    ('22222222-2222-4222-8222-222222222222', 'TRON', 'mainnet');

INSERT INTO money_path_fence_candidate.downstream_rows(chain_asset_id, row_kind)
SELECT a.chain_asset_id, k.row_kind
FROM money_path_fence_candidate.assets a
CROSS JOIN (VALUES ('TRANSACTION'::varchar), ('INVOICE'::varchar)) k(row_kind);

REVOKE ALL ON SCHEMA money_path_fence_candidate FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA money_path_fence_candidate FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA money_path_fence_candidate FROM PUBLIC;
REVOKE ALL ON FUNCTION money_path_fence_candidate.note_dml_attempt_v1() FROM PUBLIC;
GRANT USAGE ON SCHEMA money_path_fence_candidate TO w2cpay_state_owner;
GRANT CREATE ON SCHEMA money_path_fence_candidate TO w2cpay_state_owner;
GRANT SELECT, UPDATE ON money_path_fence_candidate.assets TO w2cpay_state_owner;
GRANT SELECT, UPDATE ON money_path_fence_candidate.downstream_rows TO w2cpay_state_owner;
GRANT INSERT ON money_path_fence_candidate.events TO w2cpay_state_owner;
GRANT INSERT ON money_path_fence_candidate.batch_events TO w2cpay_state_owner;

CREATE FUNCTION infra.money_path_fence_key_v1(
    p_network varchar,
    p_chain_id varchar,
    p_chain_asset_id uuid
)
RETURNS bigint
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    canonical_preimage text;
BEGIN
    IF p_network IS NULL OR p_network !~ '^[A-Z][A-Z0-9_]{1,19}$'
       OR p_network IS DISTINCT FROM upper(p_network COLLATE "C")
       OR p_chain_id IS NULL OR p_chain_id !~ '^[a-z0-9][a-z0-9._:-]{0,63}$'
       OR p_chain_id IS DISTINCT FROM lower(p_chain_id COLLATE "C")
       OR p_chain_asset_id IS NULL
       OR p_chain_asset_id = '00000000-0000-0000-0000-000000000000'::uuid
    THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'invalid canonical money-path fence scope';
    END IF;

    -- The lock identity deliberately excludes mutable network/chain metadata.
    -- Those facts are still validated and must survive the post-fence CAS
    -- re-read, but one asset UUID can never split into old/new advisory keys.
    canonical_preimage := 'W2CPAY_MONEY_PATH_FENCE_V1'
        || '|' || octet_length(p_chain_asset_id::text)::text || ':' || p_chain_asset_id::text;

    -- Fixed namespace and seed are ABI. For one scope, a 64-bit collision only
    -- causes conservative serialization. The batch function rejects a key
    -- collision between distinct scopes before acquiring any lock.
    RETURN pg_catalog.hashtextextended(canonical_preimage, 826366246471880484);
END
$function$;

CREATE FUNCTION infra.money_path_global_gate_key_v1(p_runtime_generation bigint)
RETURNS bigint
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $function$
DECLARE
    canonical_preimage text;
BEGIN
    IF p_runtime_generation IS NULL OR p_runtime_generation < 1 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'invalid money-path runtime generation';
    END IF;
    canonical_preimage := 'W2CPAY_MONEY_PATH_GLOBAL_GATE_V1'
        || '|' || pg_catalog.octet_length(p_runtime_generation::text)::text
        || ':' || p_runtime_generation::text;
    RETURN pg_catalog.hashtextextended(canonical_preimage, 826366246471880484);
END
$function$;

CREATE FUNCTION infra.acquire_money_path_global_gate_v1(
    p_runtime_generation bigint,
    p_gate_mode varchar
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $function$
DECLARE
    k bigint;
BEGIN
    IF p_gate_mode NOT IN ('SHARED', 'EXCLUSIVE') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid money-path global gate mode';
    END IF;
    k := infra.money_path_global_gate_key_v1(p_runtime_generation);
    IF p_gate_mode = 'SHARED' THEN
        PERFORM pg_catalog.pg_advisory_xact_lock_shared(k);
    ELSE
        PERFORM pg_catalog.pg_advisory_xact_lock(k);
    END IF;
    RETURN k;
END
$function$;

CREATE FUNCTION infra.acquire_money_path_fence_v1(
    p_network varchar,
    p_chain_id varchar,
    p_chain_asset_id uuid,
    p_global_gate_key bigint
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $function$
DECLARE
    k bigint;
BEGIN
    IF p_global_gate_key IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'money-path global gate key is required';
    END IF;
    k := infra.money_path_fence_key_v1(p_network, p_chain_id, p_chain_asset_id);
    IF k = p_global_gate_key THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'money-path cross-domain advisory key collision';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_locks l
        WHERE l.locktype = 'advisory'
          AND l.pid = pg_catalog.pg_backend_pid()
          AND l.database = (
              SELECT d.oid FROM pg_catalog.pg_database d
              WHERE d.datname = pg_catalog.current_database()
          )
          AND l.classid::bigint = ((p_global_gate_key >> 32) & 4294967295::bigint)
          AND l.objid::bigint = (p_global_gate_key & 4294967295::bigint)
          AND l.objsubid = 1
          AND l.granted
          AND l.mode IN ('ShareLock', 'ExclusiveLock')
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'money-path global advisory gate is not held by current backend';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(k);
    RETURN k;
END
$function$;

CREATE FUNCTION infra.acquire_money_path_fences_v1(
    p_scopes jsonb,
    p_global_gate_key bigint
)
RETURNS TABLE (
    lock_ordinal integer,
    network varchar,
    chain_id varchar,
    chain_asset_id uuid,
    fence_key bigint
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $function$
DECLARE
    item jsonb;
    item_keys text[];
    item_count integer;
    distinct_count integer;
    n text;
    c text;
    a_text text;
    a uuid;
    k bigint;
    ordinal integer := 0;
BEGIN
    IF p_global_gate_key IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'money-path global gate key is required';
    END IF;
    IF p_scopes IS NULL OR pg_catalog.jsonb_typeof(p_scopes) <> 'array' THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'money-path fence batch must be a JSON array';
    END IF;
    item_count := pg_catalog.jsonb_array_length(p_scopes);
    IF item_count < 1 OR item_count > 16 THEN
        RAISE EXCEPTION USING ERRCODE = '22023',
            MESSAGE = 'money-path fence batch size must be between 1 and 16';
    END IF;

    FOR item IN SELECT value FROM pg_catalog.jsonb_array_elements(p_scopes)
    LOOP
        IF pg_catalog.jsonb_typeof(item) <> 'object' THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid money-path fence batch item';
        END IF;
        SELECT pg_catalog.array_agg(key ORDER BY key COLLATE "C") INTO item_keys
        FROM pg_catalog.jsonb_object_keys(item) key;
        IF item_keys IS DISTINCT FROM ARRAY['chain_asset_id', 'chain_id', 'network']::text[]
           OR pg_catalog.jsonb_typeof(item -> 'network') <> 'string'
           OR pg_catalog.jsonb_typeof(item -> 'chain_id') <> 'string'
           OR pg_catalog.jsonb_typeof(item -> 'chain_asset_id') <> 'string'
           OR (item ->> 'chain_asset_id') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        THEN
            RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid money-path fence batch item';
        END IF;
        PERFORM infra.money_path_fence_key_v1(
            (item ->> 'network')::varchar,
            (item ->> 'chain_id')::varchar,
            (item ->> 'chain_asset_id')::uuid
        );
    END LOOP;

    SELECT count(DISTINCT (value ->> 'network', value ->> 'chain_id', value ->> 'chain_asset_id'))
    INTO distinct_count
    FROM pg_catalog.jsonb_array_elements(p_scopes);
    IF distinct_count <> item_count THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'duplicate money-path fence scope';
    END IF;

    SELECT count(DISTINCT infra.money_path_fence_key_v1(
               (value ->> 'network')::varchar,
               (value ->> 'chain_id')::varchar,
               (value ->> 'chain_asset_id')::uuid))
    INTO distinct_count
    FROM pg_catalog.jsonb_array_elements(p_scopes);
    IF distinct_count <> item_count THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'money-path fence key collision between distinct scopes';
    END IF;

    -- The global prefix and per-asset locks share PostgreSQL's bigint advisory
    -- key space.  Reject any cross-domain collision before the first asset lock
    -- so a shared-global/exclusive-asset upgrade can never deadlock.
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.jsonb_array_elements(p_scopes)
        WHERE infra.money_path_fence_key_v1(
                  (value ->> 'network')::varchar,
                  (value ->> 'chain_id')::varchar,
                  (value ->> 'chain_asset_id')::uuid
              ) = p_global_gate_key
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'money-path cross-domain advisory key collision';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_locks l
        WHERE l.locktype = 'advisory'
          AND l.pid = pg_catalog.pg_backend_pid()
          AND l.database = (
              SELECT d.oid FROM pg_catalog.pg_database d
              WHERE d.datname = pg_catalog.current_database()
          )
          AND l.classid::bigint = ((p_global_gate_key >> 32) & 4294967295::bigint)
          AND l.objid::bigint = (p_global_gate_key & 4294967295::bigint)
          AND l.objsubid = 1
          AND l.granted
          AND l.mode IN ('ShareLock', 'ExclusiveLock')
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'money-path global advisory gate is not held by current backend';
    END IF;

    -- Deadlock freedom is defined by the actual signed bigint lock-key order.
    -- The canonical tuple is a stable tie-break only; collisions are rejected.
    FOR n, c, a_text, k IN
        SELECT value ->> 'network', value ->> 'chain_id', value ->> 'chain_asset_id',
               infra.money_path_fence_key_v1(
                   (value ->> 'network')::varchar,
                   (value ->> 'chain_id')::varchar,
                   (value ->> 'chain_asset_id')::uuid) AS derived_key
        FROM pg_catalog.jsonb_array_elements(p_scopes)
        ORDER BY derived_key ASC,
                 (value ->> 'network') COLLATE "C",
                 (value ->> 'chain_id') COLLATE "C",
                 (value ->> 'chain_asset_id') COLLATE "C"
    LOOP
        a := a_text::uuid;
        ordinal := ordinal + 1;
        lock_ordinal := ordinal;
        network := n::varchar;
        chain_id := c::varchar;
        chain_asset_id := a;
        fence_key := infra.acquire_money_path_fence_v1(
            network, chain_id, chain_asset_id, p_global_gate_key
        );
        IF fence_key <> k THEN
            RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'money-path fence key derivation drift';
        END IF;
        RETURN NEXT;
    END LOOP;
END
$function$;

REVOKE ALL ON FUNCTION infra.money_path_fence_key_v1(varchar, varchar, uuid),
    infra.money_path_global_gate_key_v1(bigint),
    infra.acquire_money_path_global_gate_v1(bigint, varchar),
    infra.acquire_money_path_fence_v1(varchar, varchar, uuid, bigint),
    infra.acquire_money_path_fences_v1(jsonb, bigint)
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap, w2cpay_watcher,
     w2cpay_worker, w2cpay_readonly, w2cpay_backup;

RESET ROLE;
ALTER FUNCTION infra.money_path_fence_key_v1(varchar, varchar, uuid)
    OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.money_path_global_gate_key_v1(bigint)
    OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.acquire_money_path_global_gate_v1(bigint, varchar)
    OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.acquire_money_path_fence_v1(varchar, varchar, uuid, bigint)
    OWNER TO w2cpay_state_owner;
ALTER FUNCTION infra.acquire_money_path_fences_v1(jsonb, bigint)
    OWNER TO w2cpay_state_owner;
SET ROLE w2cpay_table_owner;

-- M46 intentionally does not grant w2cpay_state_owner access to the runtime
-- singleton or assert_runtime_live_v1().  This candidate-prefixed, table-owner
-- command is the sole bridge: it takes the runtime-disposition row lock first,
-- validates LIVE, and discloses only the monotonic generation needed to derive
-- the versioned global advisory gate.
CREATE FUNCTION money_path_fence_candidate.lock_live_runtime_disposition_v1()
RETURNS TABLE (result_disposition text, result_generation bigint)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $function$
BEGIN
    SELECT d.disposition::text, d.generation
    INTO STRICT result_disposition, result_generation
    FROM infra.runtime_disposition_v1 d
    WHERE d.singleton
    FOR SHARE;
    IF result_disposition <> 'LIVE' OR result_generation < 1 THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'money-path runtime disposition is not live';
    END IF;
    RETURN NEXT;
END
$function$;

REVOKE ALL ON FUNCTION money_path_fence_candidate.lock_live_runtime_disposition_v1()
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap, w2cpay_watcher,
     w2cpay_worker, w2cpay_readonly, w2cpay_backup;
GRANT EXECUTE ON FUNCTION money_path_fence_candidate.lock_live_runtime_disposition_v1()
TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

CREATE FUNCTION money_path_fence_candidate.run_path_v1(
    p_run_tag varchar,
    p_actor varchar,
    p_chain_asset_id uuid,
    p_lock_order varchar,
    p_pre_fence_milliseconds integer,
    p_hold_milliseconds integer
)
RETURNS TABLE (
    result_fence_key bigint,
    result_rederived_fence_key bigint,
    result_runtime_generation bigint,
    result_global_gate_key bigint,
    result_global_gate_mode varchar,
    result_scope_version bigint,
    result_scope_re_read_at timestamptz,
    result_backend_pid integer,
    result_backend_start timestamptz,
    result_database_oid oid,
    result_session_user name,
    result_current_user name,
    result_transaction_isolation text,
    result_transaction_read_only boolean,
    result_row_security boolean,
    result_effective_search_path text,
    result_transaction_id bigint
)
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $function$
DECLARE
    runtime_scope record;
    pre_scope money_path_fence_candidate.assets%ROWTYPE;
    locked_scope money_path_fence_candidate.assets%ROWTYPE;
    global_gate_mode varchar(9);
    global_gate_acquired bigint;
    derived_asset_key bigint;
    fence_acquired bigint;
    fence_rederived bigint;
    reread_at timestamptz;
    backend_pid integer;
    backend_start timestamptz;
    database_oid oid;
    session_name name;
    current_name name;
    isolation_name text;
    read_only_value boolean;
    row_security_value boolean;
    search_path_value text;
    txid bigint;
BEGIN
    IF p_run_tag IS NULL OR p_run_tag !~ '^[a-z0-9][a-z0-9_-]{0,63}$'
       OR p_actor NOT IN ('PROMOTER', 'MATCHER', 'FINALITY', 'REORG', 'M5')
       OR p_lock_order NOT IN ('TX_THEN_INVOICE', 'INVOICE_THEN_TX')
       OR p_pre_fence_milliseconds IS NULL OR p_hold_milliseconds IS NULL
       OR p_pre_fence_milliseconds < 0 OR p_pre_fence_milliseconds > 2000
       OR p_hold_milliseconds < 0 OR p_hold_milliseconds > 2000
    THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid money-path model invocation';
    END IF;

    isolation_name := pg_catalog.current_setting('transaction_isolation');
    IF p_actor IN ('REORG', 'M5') AND isolation_name <> 'serializable' THEN
        RAISE EXCEPTION USING ERRCODE = '25001',
            MESSAGE = 'destructive money-path command requires SERIALIZABLE';
    END IF;

    -- Lock protocol order is normative: runtime singleton row first, then the
    -- generation-specific global shared/exclusive gate, then the per-asset
    -- fence.  Ordinary writers share the global prefix; destructive REORG/M5
    -- commands exclude every generation-peer money-path writer.
    SELECT * INTO STRICT runtime_scope
    FROM money_path_fence_candidate.lock_live_runtime_disposition_v1();
    global_gate_mode := CASE WHEN p_actor IN ('REORG', 'M5')
                             THEN 'EXCLUSIVE' ELSE 'SHARED' END;
    global_gate_acquired := infra.acquire_money_path_global_gate_v1(
        runtime_scope.result_generation, global_gate_mode
    );

    -- Resolve scope after the global prefix but without an asset row lock.  The
    -- UUID-derived asset key cannot split when mutable metadata changes.
    SELECT * INTO STRICT pre_scope
    FROM money_path_fence_candidate.assets
    WHERE chain_asset_id = p_chain_asset_id;

    -- Candidate-only test delay makes metadata/CAS drift reproducible.
    -- Production adoption must not add this delay.
    PERFORM pg_catalog.pg_sleep(p_pre_fence_milliseconds::numeric / 1000);
    derived_asset_key := infra.money_path_fence_key_v1(
        pre_scope.network, pre_scope.chain_id, pre_scope.chain_asset_id
    );
    IF derived_asset_key = global_gate_acquired THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'money-path cross-domain advisory key collision';
    END IF;
    fence_acquired := infra.acquire_money_path_fence_v1(
        pre_scope.network, pre_scope.chain_id, pre_scope.chain_asset_id,
        global_gate_acquired
    );
    IF fence_acquired <> derived_asset_key THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'money-path fence key derivation drift';
    END IF;
    SELECT * INTO STRICT locked_scope
    FROM money_path_fence_candidate.assets
    WHERE chain_asset_id = p_chain_asset_id
    FOR SHARE;
    reread_at := pg_catalog.clock_timestamp();

    -- The unfenced resolve is never authorization. Identity and CAS version
    -- must survive the post-fence locked re-read, and the held key must be the
    -- key derived from that locked fact. Fail before any model/event DML.
    fence_rederived := infra.money_path_fence_key_v1(
        locked_scope.network, locked_scope.chain_id, locked_scope.chain_asset_id
    );
    IF locked_scope.chain_asset_id IS DISTINCT FROM pre_scope.chain_asset_id
       OR locked_scope.network IS DISTINCT FROM pre_scope.network
       OR locked_scope.chain_id IS DISTINCT FROM pre_scope.chain_id
       OR locked_scope.scope_version IS DISTINCT FROM pre_scope.scope_version
       OR fence_rederived IS DISTINCT FROM fence_acquired
    THEN
        RAISE EXCEPTION USING ERRCODE = '40001',
            MESSAGE = 'money-path scope changed across fence acquisition';
    END IF;

    txid := pg_catalog.txid_current();
    backend_pid := pg_catalog.pg_backend_pid();
    SELECT a.backend_start INTO STRICT backend_start
    FROM pg_catalog.pg_stat_activity a
    WHERE a.pid = backend_pid;
    SELECT d.oid INTO STRICT database_oid
    FROM pg_catalog.pg_database d
    WHERE d.datname = pg_catalog.current_database();
    session_name := SESSION_USER;
    current_name := CURRENT_USER;
    read_only_value := pg_catalog.current_setting('transaction_read_only')::boolean;
    row_security_value := pg_catalog.current_setting('row_security')::boolean;
    search_path_value := pg_catalog.current_setting('search_path');

    INSERT INTO money_path_fence_candidate.events(
        run_tag, actor, lock_order, stage, chain_asset_id, fence_key, rederived_fence_key,
        runtime_generation, global_gate_key, global_gate_mode,
        backend_pid, backend_start, database_oid, session_user_name, current_user_name,
        transaction_isolation, transaction_read_only, row_security, effective_search_path,
        transaction_id
    ) VALUES (
        p_run_tag, p_actor, p_lock_order, 'ACQUIRED', p_chain_asset_id,
        fence_acquired, fence_rederived, runtime_scope.result_generation,
        global_gate_acquired, global_gate_mode, backend_pid, backend_start, database_oid,
        session_name, current_name, isolation_name, read_only_value, row_security_value,
        search_path_value, txid
    );

    INSERT INTO money_path_fence_candidate.events(
        run_tag, actor, lock_order, stage, chain_asset_id, fence_key, rederived_fence_key,
        scope_version, scope_re_read_at, runtime_generation, global_gate_key, global_gate_mode,
        backend_pid, backend_start, database_oid, session_user_name, current_user_name,
        transaction_isolation, transaction_read_only, row_security, effective_search_path,
        transaction_id
    ) VALUES (
        p_run_tag, p_actor, p_lock_order, 'RE_READ', p_chain_asset_id,
        fence_acquired, fence_rederived, locked_scope.scope_version, reread_at,
        runtime_scope.result_generation, global_gate_acquired, global_gate_mode,
        backend_pid, backend_start, database_oid, session_name, current_name,
        isolation_name, read_only_value, row_security_value, search_path_value, txid
    );

    IF p_lock_order = 'TX_THEN_INVOICE' THEN
        PERFORM 1 FROM money_path_fence_candidate.downstream_rows
        WHERE chain_asset_id = p_chain_asset_id AND row_kind = 'TRANSACTION' FOR UPDATE;
        PERFORM pg_catalog.pg_sleep(p_hold_milliseconds::numeric / 1000);
        PERFORM 1 FROM money_path_fence_candidate.downstream_rows
        WHERE chain_asset_id = p_chain_asset_id AND row_kind = 'INVOICE' FOR UPDATE;
    ELSE
        PERFORM 1 FROM money_path_fence_candidate.downstream_rows
        WHERE chain_asset_id = p_chain_asset_id AND row_kind = 'INVOICE' FOR UPDATE;
        PERFORM pg_catalog.pg_sleep(p_hold_milliseconds::numeric / 1000);
        PERFORM 1 FROM money_path_fence_candidate.downstream_rows
        WHERE chain_asset_id = p_chain_asset_id AND row_kind = 'TRANSACTION' FOR UPDATE;
    END IF;

    UPDATE money_path_fence_candidate.downstream_rows
    SET mutation_count = mutation_count + 1, last_actor = p_actor
    WHERE chain_asset_id = p_chain_asset_id;

    INSERT INTO money_path_fence_candidate.events(
        run_tag, actor, lock_order, stage, chain_asset_id, fence_key, rederived_fence_key,
        scope_version, scope_re_read_at, runtime_generation, global_gate_key, global_gate_mode,
        backend_pid, backend_start, database_oid, session_user_name, current_user_name,
        transaction_isolation, transaction_read_only, row_security, effective_search_path,
        transaction_id
    ) VALUES (
        p_run_tag, p_actor, p_lock_order, 'COMPLETED', p_chain_asset_id,
        fence_acquired, fence_rederived, locked_scope.scope_version, reread_at,
        runtime_scope.result_generation, global_gate_acquired, global_gate_mode,
        backend_pid, backend_start, database_oid, session_name, current_name,
        isolation_name, read_only_value, row_security_value, search_path_value, txid
    );

    RETURN QUERY SELECT fence_acquired, fence_rederived, runtime_scope.result_generation,
        global_gate_acquired, global_gate_mode, locked_scope.scope_version, reread_at,
        backend_pid, backend_start, database_oid, session_name, current_name,
        isolation_name, read_only_value, row_security_value, search_path_value, txid;
END
$function$;

CREATE FUNCTION money_path_fence_candidate.promoter_v1(varchar, uuid, integer)
RETURNS TABLE (fence_key bigint, rederived_fence_key bigint, runtime_generation bigint,
               global_gate_key bigint, global_gate_mode varchar, scope_version bigint,
               scope_re_read_at timestamptz, backend_pid integer, backend_start timestamptz,
               database_oid oid, session_user_name name, current_user_name name,
               transaction_isolation text, transaction_read_only boolean, row_security boolean,
               effective_search_path text, transaction_id bigint)
LANGUAGE sql VOLATILE SECURITY INVOKER PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp SET row_security = on
AS $$ SELECT * FROM money_path_fence_candidate.run_path_v1($1, 'PROMOTER', $2, 'TX_THEN_INVOICE', 0, $3) $$;

CREATE FUNCTION money_path_fence_candidate.matcher_v1(varchar, uuid, integer)
RETURNS TABLE (fence_key bigint, rederived_fence_key bigint, runtime_generation bigint,
               global_gate_key bigint, global_gate_mode varchar, scope_version bigint,
               scope_re_read_at timestamptz, backend_pid integer, backend_start timestamptz,
               database_oid oid, session_user_name name, current_user_name name,
               transaction_isolation text, transaction_read_only boolean, row_security boolean,
               effective_search_path text, transaction_id bigint)
LANGUAGE sql VOLATILE SECURITY INVOKER PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp SET row_security = on
AS $$ SELECT * FROM money_path_fence_candidate.run_path_v1($1, 'MATCHER', $2, 'INVOICE_THEN_TX', 0, $3) $$;

CREATE FUNCTION money_path_fence_candidate.finality_v1(varchar, uuid, integer)
RETURNS TABLE (fence_key bigint, rederived_fence_key bigint, runtime_generation bigint,
               global_gate_key bigint, global_gate_mode varchar, scope_version bigint,
               scope_re_read_at timestamptz, backend_pid integer, backend_start timestamptz,
               database_oid oid, session_user_name name, current_user_name name,
               transaction_isolation text, transaction_read_only boolean, row_security boolean,
               effective_search_path text, transaction_id bigint)
LANGUAGE sql VOLATILE SECURITY INVOKER PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp SET row_security = on
AS $$ SELECT * FROM money_path_fence_candidate.run_path_v1($1, 'FINALITY', $2, 'TX_THEN_INVOICE', 0, $3) $$;

CREATE FUNCTION money_path_fence_candidate.reorg_v1(varchar, uuid, integer)
RETURNS TABLE (fence_key bigint, rederived_fence_key bigint, runtime_generation bigint,
               global_gate_key bigint, global_gate_mode varchar, scope_version bigint,
               scope_re_read_at timestamptz, backend_pid integer, backend_start timestamptz,
               database_oid oid, session_user_name name, current_user_name name,
               transaction_isolation text, transaction_read_only boolean, row_security boolean,
               effective_search_path text, transaction_id bigint)
LANGUAGE sql VOLATILE SECURITY INVOKER PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp SET row_security = on
AS $$ SELECT * FROM money_path_fence_candidate.run_path_v1($1, 'REORG', $2, 'INVOICE_THEN_TX', 0, $3) $$;

CREATE FUNCTION money_path_fence_candidate.m5_v1(varchar, uuid, integer)
RETURNS TABLE (fence_key bigint, rederived_fence_key bigint, runtime_generation bigint,
               global_gate_key bigint, global_gate_mode varchar, scope_version bigint,
               scope_re_read_at timestamptz, backend_pid integer, backend_start timestamptz,
               database_oid oid, session_user_name name, current_user_name name,
               transaction_isolation text, transaction_read_only boolean, row_security boolean,
               effective_search_path text, transaction_id bigint)
LANGUAGE sql VOLATILE SECURITY INVOKER PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp SET row_security = on
AS $$ SELECT * FROM money_path_fence_candidate.run_path_v1($1, 'M5', $2, 'TX_THEN_INVOICE', 0, $3) $$;

CREATE FUNCTION money_path_fence_candidate.scope_drift_probe_v1(varchar, uuid, integer)
RETURNS TABLE (fence_key bigint, rederived_fence_key bigint, runtime_generation bigint,
               global_gate_key bigint, global_gate_mode varchar, scope_version bigint,
               scope_re_read_at timestamptz, backend_pid integer, backend_start timestamptz,
               database_oid oid, session_user_name name, current_user_name name,
               transaction_isolation text, transaction_read_only boolean, row_security boolean,
               effective_search_path text, transaction_id bigint)
LANGUAGE sql VOLATILE SECURITY INVOKER PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp SET row_security = on
AS $$ SELECT * FROM money_path_fence_candidate.run_path_v1($1, 'PROMOTER', $2, 'TX_THEN_INVOICE', $3, 0) $$;

CREATE FUNCTION money_path_fence_candidate.batch_probe_v1(varchar, jsonb, integer)
RETURNS TABLE (fence_keys bigint[], chain_asset_ids uuid[], runtime_generation bigint,
               global_gate_key bigint, global_gate_mode varchar, backend_pid integer,
               backend_start timestamptz, database_oid oid, session_user_name name,
               current_user_name name, transaction_isolation text,
               transaction_read_only boolean, row_security boolean,
               effective_search_path text, transaction_id bigint)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER PARALLEL UNSAFE
SET search_path = pg_catalog, pg_temp SET row_security = on
AS $function$
DECLARE
    runtime_scope record;
    keys bigint[];
    assets uuid[];
    gate_key bigint;
    local_pid integer;
    started_at timestamptz;
    db_oid oid;
    session_name name;
    current_name name;
    isolation_name text;
    read_only_value boolean;
    row_security_value boolean;
    search_path_value text;
    local_txid bigint;
BEGIN
    IF $1 IS NULL OR $1 !~ '^[a-z0-9][a-z0-9_-]{0,63}$' OR $3 IS NULL
       OR $3 < 0 OR $3 > 2000
    THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid batch probe invocation';
    END IF;
    SELECT * INTO STRICT runtime_scope
    FROM money_path_fence_candidate.lock_live_runtime_disposition_v1();
    gate_key := infra.acquire_money_path_global_gate_v1(
        runtime_scope.result_generation, 'SHARED'
    );
    SELECT array_agg(fence_key ORDER BY lock_ordinal),
           array_agg(chain_asset_id ORDER BY lock_ordinal)
    INTO STRICT keys, assets
    FROM infra.acquire_money_path_fences_v1($2, gate_key);
    local_pid := pg_catalog.pg_backend_pid();
    SELECT a.backend_start INTO STRICT started_at
    FROM pg_catalog.pg_stat_activity a WHERE a.pid = local_pid;
    SELECT d.oid INTO STRICT db_oid
    FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database();
    session_name := SESSION_USER;
    current_name := CURRENT_USER;
    isolation_name := pg_catalog.current_setting('transaction_isolation');
    read_only_value := pg_catalog.current_setting('transaction_read_only')::boolean;
    row_security_value := pg_catalog.current_setting('row_security')::boolean;
    search_path_value := pg_catalog.current_setting('search_path');
    local_txid := pg_catalog.txid_current();
    INSERT INTO money_path_fence_candidate.batch_events(
        run_tag,stage,fence_keys,chain_asset_ids,runtime_generation,global_gate_key,
        global_gate_mode,backend_pid,backend_start,database_oid,session_user_name,
        current_user_name,transaction_isolation,transaction_read_only,row_security,
        effective_search_path,transaction_id
    ) VALUES ($1,'ACQUIRED',keys,assets,runtime_scope.result_generation,gate_key,
        'SHARED',local_pid,started_at,db_oid,session_name,current_name,isolation_name,
        read_only_value,row_security_value,search_path_value,local_txid);
    PERFORM pg_catalog.pg_sleep($3::numeric / 1000);
    INSERT INTO money_path_fence_candidate.batch_events(
        run_tag,stage,fence_keys,chain_asset_ids,runtime_generation,global_gate_key,
        global_gate_mode,backend_pid,backend_start,database_oid,session_user_name,
        current_user_name,transaction_isolation,transaction_read_only,row_security,
        effective_search_path,transaction_id
    ) VALUES ($1,'COMPLETED',keys,assets,runtime_scope.result_generation,gate_key,
        'SHARED',local_pid,started_at,db_oid,session_name,current_name,isolation_name,
        read_only_value,row_security_value,search_path_value,local_txid);
    RETURN QUERY SELECT keys,assets,runtime_scope.result_generation,gate_key,
        'SHARED'::varchar,local_pid,started_at,db_oid,session_name,current_name,isolation_name,
        read_only_value,row_security_value,search_path_value,local_txid;
END
$function$;

REVOKE ALL ON FUNCTION money_path_fence_candidate.run_path_v1(varchar, varchar, uuid, varchar, integer, integer),
    money_path_fence_candidate.promoter_v1(varchar, uuid, integer),
    money_path_fence_candidate.matcher_v1(varchar, uuid, integer),
    money_path_fence_candidate.finality_v1(varchar, uuid, integer),
    money_path_fence_candidate.reorg_v1(varchar, uuid, integer),
    money_path_fence_candidate.m5_v1(varchar, uuid, integer),
    money_path_fence_candidate.scope_drift_probe_v1(varchar, uuid, integer),
    money_path_fence_candidate.batch_probe_v1(varchar, jsonb, integer)
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap, w2cpay_watcher,
     w2cpay_worker, w2cpay_readonly, w2cpay_backup;

RESET ROLE;
SET ROLE w2cpay_table_owner;
REVOKE CREATE ON SCHEMA money_path_fence_candidate FROM w2cpay_state_owner;
RESET ROLE;

COMMIT;
