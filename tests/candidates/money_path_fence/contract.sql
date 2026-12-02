\set ON_ERROR_STOP on

DO $contract$
DECLARE
    p record;
    q record;
    fn regprocedure;
    def text;
    got uuid[];
    k1 bigint;
    k2 bigint;
    global_key bigint;
    evidence record;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.schema_migrations WHERE version = 54 AND NOT dirty
    ) THEN
        RAISE EXCEPTION 'candidate requires exact clean Schema54';
    END IF;

    FOR fn IN SELECT x.sig::regprocedure FROM (VALUES
      ('infra.money_path_fence_key_v1(varchar,varchar,uuid)'),
      ('infra.money_path_global_gate_key_v1(bigint)')
    ) x(sig)
    LOOP
        SELECT * INTO STRICT p FROM pg_catalog.pg_proc WHERE oid = fn;
        IF p.proowner <> 'w2cpay_state_owner'::regrole OR p.prosecdef
           OR p.provolatile <> 'i' OR p.proparallel <> 's'
           OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, pg_temp']::text[]
        THEN RAISE EXCEPTION 'key function properties drifted: %', fn; END IF;
    END LOOP;

    FOR fn IN
        SELECT x.sig::regprocedure
        FROM (VALUES
          ('infra.acquire_money_path_fence_v1(varchar,varchar,uuid,bigint)'),
          ('infra.acquire_money_path_global_gate_v1(bigint,varchar)'),
          ('infra.acquire_money_path_fences_v1(jsonb,bigint)'),
          ('money_path_fence_candidate.lock_live_runtime_disposition_v1()')
        ) x(sig)
    LOOP
        SELECT * INTO STRICT p FROM pg_catalog.pg_proc WHERE oid = fn;
        IF (fn = 'money_path_fence_candidate.lock_live_runtime_disposition_v1()'::regprocedure
            AND p.proowner <> 'w2cpay_table_owner'::regrole)
           OR (fn <> 'money_path_fence_candidate.lock_live_runtime_disposition_v1()'::regprocedure
               AND p.proowner <> 'w2cpay_state_owner'::regrole)
           OR NOT p.prosecdef
           OR p.provolatile <> 'v' OR p.proparallel <> 'u'
           OR NOT ('search_path=pg_catalog, pg_temp' = ANY(p.proconfig))
           OR NOT ('row_security=on' = ANY(p.proconfig))
        THEN
            RAISE EXCEPTION 'writer function properties drifted: %', p.oid::regprocedure;
        END IF;
    END LOOP;

    FOR fn IN
        SELECT x.sig::regprocedure FROM (VALUES
          ('money_path_fence_candidate.promoter_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.matcher_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.finality_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.reorg_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.m5_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.scope_drift_probe_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.run_path_v1(varchar,varchar,uuid,varchar,integer,integer)'),
          ('money_path_fence_candidate.batch_probe_v1(varchar,jsonb,integer)')
        ) x(sig)
    LOOP
        SELECT * INTO STRICT p FROM pg_catalog.pg_proc WHERE oid=fn;
        IF p.proowner <> 'w2cpay_state_owner'::regrole OR p.prosecdef
           OR p.provolatile <> 'v' OR p.proparallel <> 'u'
           OR NOT ('search_path=pg_catalog, pg_temp'=ANY(p.proconfig))
           OR NOT ('row_security=on'=ANY(p.proconfig))
        THEN RAISE EXCEPTION 'invoker wrapper properties drifted: %',fn; END IF;
    END LOOP;

    FOR q IN
        SELECT r.rolname, x.sig::regprocedure AS sig
        FROM pg_catalog.pg_roles r
        CROSS JOIN (VALUES
          ('infra.money_path_fence_key_v1(varchar,varchar,uuid)'),
          ('infra.money_path_global_gate_key_v1(bigint)'),
          ('infra.acquire_money_path_global_gate_v1(bigint,varchar)'),
          ('infra.acquire_money_path_fence_v1(varchar,varchar,uuid,bigint)'),
          ('infra.acquire_money_path_fences_v1(jsonb,bigint)'),
          ('money_path_fence_candidate.lock_live_runtime_disposition_v1()'),
          ('money_path_fence_candidate.note_dml_attempt_v1()'),
          ('money_path_fence_candidate.run_path_v1(varchar,varchar,uuid,varchar,integer,integer)'),
          ('money_path_fence_candidate.promoter_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.matcher_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.finality_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.reorg_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.m5_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.scope_drift_probe_v1(varchar,uuid,integer)'),
          ('money_path_fence_candidate.batch_probe_v1(varchar,jsonb,integer)')
        ) x(sig)
        WHERE NOT r.rolsuper
          AND r.oid NOT IN ('w2cpay_state_owner'::regrole, 'w2cpay_table_owner'::regrole)
    LOOP
        IF pg_catalog.has_function_privilege(q.rolname, q.sig, 'EXECUTE') THEN
            RAISE EXCEPTION 'non-owner execute leaked: % %', q.rolname, q.sig;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc f
        CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(f.proacl, pg_catalog.acldefault('f', f.proowner))) a
        WHERE f.oid IN (
          'infra.money_path_fence_key_v1(varchar,varchar,uuid)'::regprocedure,
          'infra.money_path_global_gate_key_v1(bigint)'::regprocedure,
          'infra.acquire_money_path_global_gate_v1(bigint,varchar)'::regprocedure,
          'infra.acquire_money_path_fence_v1(varchar,varchar,uuid,bigint)'::regprocedure,
          'infra.acquire_money_path_fences_v1(jsonb,bigint)'::regprocedure,
          'money_path_fence_candidate.lock_live_runtime_disposition_v1()'::regprocedure,
          'money_path_fence_candidate.note_dml_attempt_v1()'::regprocedure
        ) AND a.grantee = 0 AND a.privilege_type = 'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'PUBLIC execute leaked';
    END IF;

    IF pg_catalog.has_database_privilege('w2cpay_table_owner', pg_catalog.current_database(), 'CREATE')
       OR pg_catalog.has_schema_privilege('w2cpay_state_owner', 'infra', 'CREATE')
       OR pg_catalog.has_schema_privilege('w2cpay_state_owner', 'money_path_fence_candidate', 'CREATE')
       OR pg_catalog.has_schema_privilege('w2cpay_api', 'money_path_fence_candidate', 'USAGE')
       OR pg_catalog.has_table_privilege('w2cpay_worker', 'money_path_fence_candidate.events', 'SELECT')
       OR pg_catalog.has_table_privilege('w2cpay_state_owner', 'infra.runtime_disposition_v1', 'SELECT')
       OR pg_catalog.has_function_privilege('w2cpay_state_owner', 'infra.assert_runtime_live_v1()', 'EXECUTE')
       OR NOT pg_catalog.has_function_privilege('w2cpay_state_owner',
              'money_path_fence_candidate.lock_live_runtime_disposition_v1()', 'EXECUTE')
    THEN
        RAISE EXCEPTION 'candidate ACL boundary drifted';
    END IF;

    k1 := infra.money_path_fence_key_v1(
        'TRON', 'mainnet', '11111111-1111-4111-8111-111111111111'
    );
    k2 := infra.money_path_fence_key_v1(
        'TRON', 'mainnet', '22222222-2222-4222-8222-222222222222'
    );
    IF k1 <> -2170985643691860076::bigint
       OR k1 = k2 OR k1 <> infra.money_path_fence_key_v1(
         'TRON', 'mainnet', '11111111-1111-4111-8111-111111111111'
       ) OR k1 <> infra.money_path_fence_key_v1(
         'ETHEREUM', 'mainnet-1', '11111111-1111-4111-8111-111111111111'
       )
    THEN
        RAISE EXCEPTION 'PG16 golden/stable UUID key contract failed: %', k1;
    END IF;
    SELECT result_generation INTO STRICT global_key
    FROM money_path_fence_candidate.lock_live_runtime_disposition_v1();
    global_key := infra.acquire_money_path_global_gate_v1(global_key, 'SHARED');
    IF global_key = k1 OR global_key = k2
       OR global_key <> infra.money_path_global_gate_key_v1(1)
    THEN RAISE EXCEPTION 'versioned global gate key contract failed'; END IF;

    SELECT pg_catalog.array_agg(chain_asset_id ORDER BY lock_ordinal) INTO got
    FROM infra.acquire_money_path_fences_v1('[
      {"network":"TRON","chain_id":"mainnet","chain_asset_id":"22222222-2222-4222-8222-222222222222"},
      {"network":"TRON","chain_id":"mainnet","chain_asset_id":"11111111-1111-4111-8111-111111111111"}
    ]'::jsonb, global_key);
    IF got IS DISTINCT FROM (
        SELECT pg_catalog.array_agg(a ORDER BY
            infra.money_path_fence_key_v1('TRON','mainnet',a) ASC,
            a::text COLLATE "C")
        FROM unnest(ARRAY[
          '11111111-1111-4111-8111-111111111111'::uuid,
          '22222222-2222-4222-8222-222222222222'::uuid
        ]) a
    ) THEN
        RAISE EXCEPTION 'batch did not use signed lock-key order';
    END IF;

    def := pg_catalog.pg_get_functiondef(
        'infra.acquire_money_path_fence_v1(varchar,varchar,uuid,bigint)'::regprocedure
    );
    IF pg_catalog.strpos(def, 'pg_advisory_xact_lock(k)') = 0
       OR pg_catalog.strpos(def, 'money-path cross-domain advisory key collision') = 0
       OR pg_catalog.strpos(def, 'money-path global advisory gate is not held by current backend') = 0
       OR pg_catalog.strpos(def, 'FROM pg_catalog.pg_locks') = 0
       OR pg_catalog.strpos(def, 'money-path cross-domain advisory key collision') >
          pg_catalog.strpos(def, 'FROM pg_catalog.pg_locks')
       OR pg_catalog.strpos(def, 'FROM pg_catalog.pg_locks') >
          pg_catalog.strpos(def, 'pg_advisory_xact_lock(k)')
       OR pg_catalog.strpos(def, 'pg_advisory_lock(') <> 0
    THEN
        RAISE EXCEPTION 'lock helper is not exclusively transaction-scoped';
    END IF;

    def := pg_catalog.pg_get_functiondef(
        'infra.acquire_money_path_global_gate_v1(bigint,varchar)'::regprocedure
    );
    IF pg_catalog.strpos(def, 'pg_advisory_xact_lock_shared(k)') = 0
       OR pg_catalog.strpos(def, 'pg_advisory_xact_lock(k)') = 0
       OR pg_catalog.strpos(def, 'pg_advisory_lock(') <> 0
    THEN RAISE EXCEPTION 'global gate is not shared/exclusive xact scoped'; END IF;

    def := pg_catalog.pg_get_functiondef(
        'money_path_fence_candidate.lock_live_runtime_disposition_v1()'::regprocedure
    );
    IF pg_catalog.strpos(def, 'infra.runtime_disposition_v1') = 0
       OR pg_catalog.strpos(def, 'FOR SHARE') = 0
       OR pg_catalog.strpos(def, 'result_disposition <> ''LIVE''') = 0
    THEN RAISE EXCEPTION 'runtime-disposition first-lock command drifted'; END IF;

    def := pg_catalog.pg_get_functiondef(
        'infra.acquire_money_path_fences_v1(jsonb,bigint)'::regprocedure
    );
    IF pg_catalog.strpos(def, 'ORDER BY derived_key ASC') = 0
       OR pg_catalog.strpos(def, 'money-path fence key collision between distinct scopes') = 0
       OR pg_catalog.strpos(def, 'money-path cross-domain advisory key collision') = 0
       OR pg_catalog.strpos(def, 'money-path global advisory gate is not held by current backend') = 0
       OR pg_catalog.strpos(def, 'FROM pg_catalog.pg_locks') = 0
       OR pg_catalog.strpos(def, 'money-path cross-domain advisory key collision') >
          pg_catalog.strpos(def, 'FROM pg_catalog.pg_locks')
       OR pg_catalog.strpos(def, 'FROM pg_catalog.pg_locks') >
          pg_catalog.strpos(def, 'FOR n, c, a_text, k IN')
       OR pg_catalog.strpos(def, 'item_count > 16') = 0
    THEN
        RAISE EXCEPTION 'batch sort/bound contract missing';
    END IF;

    def := pg_catalog.pg_get_functiondef(
        'money_path_fence_candidate.run_path_v1(varchar,varchar,uuid,varchar,integer,integer)'::regprocedure
    );
    IF pg_catalog.strpos(def, 'lock_live_runtime_disposition_v1') = 0
       OR pg_catalog.strpos(def, 'acquire_money_path_global_gate_v1') = 0
       OR pg_catalog.strpos(def, 'acquire_money_path_fence_v1') = 0
       OR pg_catalog.strpos(def, 'money-path cross-domain advisory key collision') = 0
       OR pg_catalog.strpos(def, 'SELECT * INTO STRICT locked_scope') = 0
       OR pg_catalog.strpos(def, 'FOR UPDATE') = 0
       OR pg_catalog.strpos(def, 'lock_live_runtime_disposition_v1') > pg_catalog.strpos(def, 'acquire_money_path_global_gate_v1')
       OR pg_catalog.strpos(def, 'acquire_money_path_global_gate_v1') > pg_catalog.strpos(def, 'acquire_money_path_fence_v1')
       OR pg_catalog.strpos(def, 'money-path cross-domain advisory key collision') > pg_catalog.strpos(def, 'acquire_money_path_fence_v1')
       OR pg_catalog.strpos(def, 'acquire_money_path_fence_v1') > pg_catalog.strpos(def, 'SELECT * INTO STRICT locked_scope')
       OR pg_catalog.strpos(def, 'SELECT * INTO STRICT locked_scope') > pg_catalog.strpos(def, 'FOR UPDATE')
       OR pg_catalog.strpos(def, 'money-path scope changed across fence acquisition') = 0
       OR pg_catalog.strpos(def, 'locked_scope.scope_version IS DISTINCT FROM pre_scope.scope_version') = 0
       OR pg_catalog.strpos(def, 'destructive money-path command requires SERIALIZABLE') = 0
       OR pg_catalog.strpos(def, 'FROM pg_catalog.pg_stat_activity') = 0
       OR pg_catalog.strpos(def, 'p_observed_backend_start') <> 0
    THEN
        RAISE EXCEPTION 'global-prefix/per-asset writer source protocol drifted';
    END IF;

    SELECT * INTO STRICT evidence
    FROM money_path_fence_candidate.promoter_v1(
        'static_evidence', '11111111-1111-4111-8111-111111111111', 0
    );
    IF evidence.fence_key <> k1 OR evidence.rederived_fence_key <> evidence.fence_key
       OR evidence.runtime_generation <> 1 OR evidence.global_gate_key <> global_key
       OR evidence.global_gate_mode <> 'SHARED'
       OR evidence.scope_version <> 1
       OR evidence.scope_re_read_at IS NULL OR evidence.backend_pid <> pg_catalog.pg_backend_pid()
       OR evidence.backend_start IS NULL
       OR evidence.database_oid <> (SELECT oid FROM pg_catalog.pg_database
                                     WHERE datname=pg_catalog.current_database())
       OR evidence.session_user_name <> SESSION_USER OR evidence.current_user_name <> CURRENT_USER
       OR evidence.transaction_isolation <> pg_catalog.current_setting('transaction_isolation')
       OR evidence.transaction_read_only <> pg_catalog.current_setting('transaction_read_only')::boolean
       OR NOT evidence.row_security
       OR evidence.effective_search_path <> 'pg_catalog, pg_temp'
       OR evidence.transaction_id <= 0
    THEN
        RAISE EXCEPTION 'post-fence re-read/pinned transaction evidence missing';
    END IF;

    -- Explicitly prove this isolated overlay did not wire the canonical fence
    -- into a known-core Schema54 writer inventory across V25/V27/V28/V29/V37/
    -- V38/V43/V45/V49, including claim/fail/config and request/decide paths.
    IF (SELECT count(*)
        FROM pg_catalog.pg_proc f JOIN pg_catalog.pg_namespace n ON n.oid=f.pronamespace
        WHERE (n.nspname, f.proname) IN (
          ('chain','ingest_chain_finality_attestation_v1'),
          ('chain','evaluate_chain_finality_v1'),
          ('chain','commit_tron_discovery_window_v2'),
          ('chain','insert_tron_dual_source_observations_v2'),
          ('chain','process_pending_finality_for_matcher_v1'),
          ('payments','process_finalized_tron_exact_matches_v1'),
          ('payments','process_paid_reconciliation_v1'),
          ('chain','commit_tron_discovery_promotion_v1'),
          ('chain','approve_revoked_activation_impact_v1'),
          ('chain','execute_blocked_promotion_recovery_v2')
          ,('chain','enforce_chain_finality_config_update_v1')
          ,('chain','enforce_chain_finality_policy_update_v1')
          ,('chain','claim_chain_finality_probes_v1')
          ,('chain','enforce_chain_discovery_cohort_update_v2')
          ,('chain','claim_tron_discovery_window_v2')
          ,('chain','fail_tron_discovery_window_v2')
          ,('chain','claim_tron_discovery_window_v3')
          ,('chain','fail_tron_discovery_window_v3')
          ,('chain','claim_tron_discovery_aggregation_v3')
          ,('chain','commit_tron_discovery_aggregation_v3')
          ,('chain','claim_tron_discovery_promotion_v1')
          ,('chain','revoke_production_activation_v1')
          ,('chain','request_blocked_promotion_recovery_v2')
          ,('chain','decide_blocked_promotion_recovery_v2')
        )) <> 24
    THEN
        RAISE EXCEPTION 'production writer inventory drifted';
    END IF;
    FOR q IN
        SELECT f.oid::regprocedure AS sig
        FROM pg_catalog.pg_proc f JOIN pg_catalog.pg_namespace n ON n.oid=f.pronamespace
        WHERE (n.nspname, f.proname) IN (
          ('chain','ingest_chain_finality_attestation_v1'),
          ('chain','evaluate_chain_finality_v1'),
          ('chain','commit_tron_discovery_window_v2'),
          ('chain','insert_tron_dual_source_observations_v2'),
          ('chain','process_pending_finality_for_matcher_v1'),
          ('payments','process_finalized_tron_exact_matches_v1'),
          ('payments','process_paid_reconciliation_v1'),
          ('chain','commit_tron_discovery_promotion_v1'),
          ('chain','approve_revoked_activation_impact_v1'),
          ('chain','execute_blocked_promotion_recovery_v2')
          ,('chain','enforce_chain_finality_config_update_v1')
          ,('chain','enforce_chain_finality_policy_update_v1')
          ,('chain','claim_chain_finality_probes_v1')
          ,('chain','enforce_chain_discovery_cohort_update_v2')
          ,('chain','claim_tron_discovery_window_v2')
          ,('chain','fail_tron_discovery_window_v2')
          ,('chain','claim_tron_discovery_window_v3')
          ,('chain','fail_tron_discovery_window_v3')
          ,('chain','claim_tron_discovery_aggregation_v3')
          ,('chain','commit_tron_discovery_aggregation_v3')
          ,('chain','claim_tron_discovery_promotion_v1')
          ,('chain','revoke_production_activation_v1')
          ,('chain','request_blocked_promotion_recovery_v2')
          ,('chain','decide_blocked_promotion_recovery_v2')
        )
    LOOP
        IF pg_catalog.strpos(pg_catalog.pg_get_functiondef(q.sig),
                             'acquire_money_path_fence_v1') <> 0
        THEN
            RAISE EXCEPTION 'candidate unexpectedly patched production writer %', q.sig;
        END IF;
    END LOOP;
END
$contract$;

CREATE OR REPLACE FUNCTION pg_temp.expect_state(p_sql text, p_state text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    BEGIN
        EXECUTE p_sql;
        RAISE EXCEPTION 'statement unexpectedly succeeded: %', p_sql;
    EXCEPTION WHEN OTHERS THEN
        IF SQLSTATE <> p_state THEN RAISE; END IF;
    END;
END $$;

SELECT pg_temp.expect_state(
  $$SELECT infra.money_path_fence_key_v1('tron','mainnet','11111111-1111-4111-8111-111111111111')$$,
  '22023');
SELECT pg_temp.expect_state(
  $$SELECT infra.money_path_fence_key_v1('TRON','Mainnet','11111111-1111-4111-8111-111111111111')$$,
  '22023');
SELECT pg_temp.expect_state(
  $$SELECT infra.money_path_fence_key_v1('TRON','mainnet','00000000-0000-0000-0000-000000000000')$$,
  '22023');
SELECT pg_temp.expect_state(
  $$SELECT infra.money_path_global_gate_key_v1(0)$$,
  '22023');
SELECT pg_temp.expect_state(
  $$SELECT infra.acquire_money_path_global_gate_v1(1,'WRITE')$$,
  '22023');
SELECT pg_temp.expect_state(
  $$SELECT * FROM infra.acquire_money_path_fences_v1(
       '[]', infra.money_path_global_gate_key_v1(1))$$,
  '22023');
SELECT pg_temp.expect_state(
  $$SELECT * FROM infra.acquire_money_path_fences_v1('[
    {"network":"TRON","chain_id":"mainnet","chain_asset_id":"11111111-1111-4111-8111-111111111111"},
    {"network":"TRON","chain_id":"mainnet","chain_asset_id":"11111111-1111-4111-8111-111111111111"}
  ]', infra.money_path_global_gate_key_v1(1))$$,
  '22023');
SELECT pg_temp.expect_state(
  $$SELECT * FROM infra.acquire_money_path_fences_v1('[
    {"network":"TRON","chain_id":"mainnet","chain_asset_id":"11111111-1111-4111-8111-111111111111"},
    {"network":"ETHEREUM","chain_id":"mainnet-1","chain_asset_id":"11111111-1111-4111-8111-111111111111"}
  ]', infra.money_path_global_gate_key_v1(1))$$,
  '55000');
SELECT pg_temp.expect_state(
  $$SELECT * FROM infra.acquire_money_path_fences_v1(
    (SELECT jsonb_agg(jsonb_build_object('network','TRON','chain_id','mainnet',
      'chain_asset_id', lpad(to_hex(g),8,'0')||'-0000-4000-8000-000000000001'))
     FROM generate_series(1,17) g), infra.money_path_global_gate_key_v1(1))$$,
  '22023');

-- A trusted owner cannot bypass the runtime/global prefix by invoking an
-- asset helper directly with a merely derived (but unheld) global key.
SELECT pg_temp.expect_state(
  $$SELECT infra.acquire_money_path_fence_v1(
       'TRON','mainnet','11111111-1111-4111-8111-111111111111',
       infra.money_path_global_gate_key_v1(1))$$,
  '55000');
SELECT pg_temp.expect_state(
  $$SELECT * FROM infra.acquire_money_path_fences_v1('[{
       "network":"TRON","chain_id":"mainnet",
       "chain_asset_id":"11111111-1111-4111-8111-111111111111"
     }]', infra.money_path_global_gate_key_v1(1))$$,
  '55000');

-- Simulate a global/asset hash collision with the derived asset key.  Both
-- entry points must fail closed before gate-held validation or any exclusive
-- asset lock, avoiding a shared-to-exclusive upgrade deadlock.
SELECT pg_temp.expect_state(
  $$SELECT infra.acquire_money_path_fence_v1(
       'TRON','mainnet','11111111-1111-4111-8111-111111111111',
       infra.money_path_fence_key_v1(
         'TRON','mainnet','11111111-1111-4111-8111-111111111111'))$$,
  '55000');
SELECT pg_temp.expect_state(
  $$SELECT * FROM infra.acquire_money_path_fences_v1('[{
       "network":"TRON","chain_id":"mainnet",
       "chain_asset_id":"11111111-1111-4111-8111-111111111111"
     }]', infra.money_path_fence_key_v1(
       'TRON','mainnet','11111111-1111-4111-8111-111111111111'))$$,
  '55000');

SELECT pg_temp.expect_state(
  $$SELECT * FROM money_path_fence_candidate.reorg_v1(
    'reorg_nonserial','11111111-1111-4111-8111-111111111111',0)$$,
  '25001');
SELECT pg_temp.expect_state(
  $$SELECT * FROM money_path_fence_candidate.m5_v1(
    'm5_nonserial','11111111-1111-4111-8111-111111111111',0)$$,
  '25001');
SELECT pg_temp.expect_state(
  $$SELECT * FROM infra.acquire_money_path_fences_v1('[{
    "network":"TRON","chain_id":"mainnet",
    "chain_asset_id":"11111111-1111-4111-8111-111111111111","fence_key":1
  }]', infra.money_path_global_gate_key_v1(1))$$,
  '22023');

SELECT 'MONEY_PATH_FENCE_STATIC_CONTRACT_OK|1';
