\set ON_ERROR_STOP on

-- Executable V45 fence for source-rewritten functions. Every section mutates
-- only a disposable database and rolls its fixtures and fault injection back.

-- The V18 registry must drive all four retained STEP_UP entry points. The
-- store.create action was not present in the original V16 literal allowlist.
BEGIN;
SET LOCAL TimeZone = 'UTC';
SET LOCAL ROLE w2cpay_table_owner;

INSERT INTO auth.users (
    id, username, email, password_hash, status, two_factor_enabled,
    failed_login_count, credential_version, created_at, updated_at
) VALUES (
    '45000000-0000-7000-8000-000000000101',
    'v45-step-up-admin', 'v45-step-up-admin@example.invalid', repeat('p', 60),
    'ACTIVE', true, 0, 7, clock_timestamp(), clock_timestamp()
);
INSERT INTO auth.user_mfa_methods (
    id, user_id, method_type, secret_ciphertext, secret_nonce,
    secret_key_version, status, verified_at, created_at, updated_at
) VALUES (
    '45000000-0000-7000-8000-000000000102',
    '45000000-0000-7000-8000-000000000101', 'TOTP',
    decode(repeat('a6', 36), 'hex'), decode(repeat('b6', 12), 'hex'),
    1, 'ACTIVE', clock_timestamp(), clock_timestamp(), clock_timestamp()
);
INSERT INTO auth.auth_sessions (
    id, user_id, family_id, status, created_ip, last_seen_ip,
    mfa_satisfied_at, expires_at, created_at, updated_at
) VALUES (
    '45000000-0000-7000-8000-000000000103',
    '45000000-0000-7000-8000-000000000101',
    '45000000-0000-7000-8000-000000000104', 'ACTIVE',
    '192.0.2.45', '192.0.2.45', clock_timestamp(),
    clock_timestamp() + interval '1 hour', clock_timestamp(), clock_timestamp()
);
RESET ROLE;

CREATE TEMP TABLE v45_admin_results (
    label text PRIMARY KEY,
    result_status text NOT NULL
) ON COMMIT DROP;
GRANT SELECT, INSERT ON v45_admin_results TO w2cpay_auth, w2cpay_state_owner;

SET ROLE w2cpay_auth;
INSERT INTO v45_admin_results
SELECT 'create_allow', result_status
FROM auth.create_admin_step_up_challenge(
    '45000000-0000-7000-8000-000000000101',
    '45000000-0000-7000-8000-000000000103',
    'store.create', 'MERCHANT',
    '45000000-0000-7000-8000-000000000199',
    decode(repeat('10', 32), 'hex'), decode(repeat('20', 32), 'hex'),
    decode(repeat('30', 32), 'hex'), '192.0.2.45', 300, 3
);
RESET ROLE;

-- A false registry is injected transactionally. load must deny the already
-- created challenge; a dead/comment-only helper call would allow it.
GRANT USAGE, CREATE ON SCHEMA auth TO w2cpay_state_owner;
SET ROLE w2cpay_state_owner;
CREATE OR REPLACE FUNCTION auth.is_admin_step_up_action_active(
    p_action_code varchar, p_resource_type varchar
)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp SET row_security = on
AS $function$ SELECT false $function$;
RESET ROLE;

SET ROLE w2cpay_auth;
INSERT INTO v45_admin_results
SELECT 'load_deny', result_status
FROM auth.load_admin_step_up_challenge(
    decode(repeat('20', 32), 'hex'), decode(repeat('30', 32), 'hex'),
    '45000000-0000-7000-8000-000000000101',
    '45000000-0000-7000-8000-000000000103', '192.0.2.45'
);
RESET ROLE;

SET ROLE w2cpay_state_owner;
CREATE OR REPLACE FUNCTION auth.is_admin_step_up_action_active(
    p_action_code varchar, p_resource_type varchar
) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp SET row_security = on
AS $function$
    SELECT EXISTS (
        SELECT 1 FROM auth.admin_step_up_actions AS action
        WHERE action.action_code = p_action_code
          AND action.resource_type = p_resource_type
          AND action.status = 'ACTIVE'
    )
$function$;
RESET ROLE;

SET ROLE w2cpay_auth;
INSERT INTO v45_admin_results
SELECT 'create_allow_after_deny', result_status
FROM auth.create_admin_step_up_challenge(
    '45000000-0000-7000-8000-000000000101',
    '45000000-0000-7000-8000-000000000103',
    'store.create', 'MERCHANT',
    '45000000-0000-7000-8000-000000000199',
    decode(repeat('11', 32), 'hex'), decode(repeat('21', 32), 'hex'),
    decode(repeat('31', 32), 'hex'), '192.0.2.45', 300, 3
);
RESET ROLE;

-- complete calls load first. A stateful registry returns true to load and
-- false to complete's own gate. If either call site is absent, completion is
-- incorrectly allowed and this executable fence fails.
SET ROLE w2cpay_state_owner;
CREATE SEQUENCE auth.v45_step_up_gate_calls START WITH 1 INCREMENT BY 1 MINVALUE 1 NO CYCLE;
CREATE OR REPLACE FUNCTION auth.is_admin_step_up_action_active(
    p_action_code varchar, p_resource_type varchar
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp SET row_security = on
AS $function$
BEGIN
    RETURN nextval('auth.v45_step_up_gate_calls'::regclass) = 1;
END
$function$;
RESET ROLE;

SET ROLE w2cpay_auth;
INSERT INTO v45_admin_results
SELECT 'complete_deny', result_status
FROM auth.complete_admin_step_up_challenge(
    decode(repeat('21', 32), 'hex'), decode(repeat('31', 32), 'hex'),
    '45000000-0000-7000-8000-000000000101',
    '45000000-0000-7000-8000-000000000103', '192.0.2.45',
    floor(extract(epoch FROM statement_timestamp()) / 30)::bigint,
    decode(repeat('41', 32), 'hex'), 120
);
RESET ROLE;

SET ROLE w2cpay_state_owner;
CREATE OR REPLACE FUNCTION auth.is_admin_step_up_action_active(
    p_action_code varchar, p_resource_type varchar
) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, auth, pg_temp SET row_security = on
AS $function$
    SELECT EXISTS (
        SELECT 1 FROM auth.admin_step_up_actions AS action
        WHERE action.action_code = p_action_code
          AND action.resource_type = p_resource_type
          AND action.status = 'ACTIVE'
    )
$function$;
RESET ROLE;

SET ROLE w2cpay_auth;
INSERT INTO v45_admin_results
SELECT 'load_allow', result_status
FROM auth.load_admin_step_up_challenge(
    decode(repeat('21', 32), 'hex'), decode(repeat('31', 32), 'hex'),
    '45000000-0000-7000-8000-000000000101',
    '45000000-0000-7000-8000-000000000103', '192.0.2.45'
);
INSERT INTO v45_admin_results
SELECT 'complete_allow', result_status
FROM auth.complete_admin_step_up_challenge(
    decode(repeat('21', 32), 'hex'), decode(repeat('31', 32), 'hex'),
    '45000000-0000-7000-8000-000000000101',
    '45000000-0000-7000-8000-000000000103', '192.0.2.45',
    floor(extract(epoch FROM statement_timestamp()) / 30)::bigint,
    decode(repeat('41', 32), 'hex'), 120
);
RESET ROLE;

SET ROLE w2cpay_state_owner;
INSERT INTO v45_admin_results
SELECT 'consume_deny', result_status
FROM auth.consume_admin_step_up_grant(
    decode(repeat('41', 32), 'hex'), decode(repeat('31', 32), 'hex'),
    '45000000-0000-7000-8000-000000000101',
    '45000000-0000-7000-8000-000000000103',
    'invoice.manual_confirm', 'INVOICE',
    '45000000-0000-7000-8000-000000000199',
    decode(repeat('11', 32), 'hex'), '192.0.2.45'
);
INSERT INTO v45_admin_results
SELECT 'consume_allow', result_status
FROM auth.consume_admin_step_up_grant(
    decode(repeat('41', 32), 'hex'), decode(repeat('31', 32), 'hex'),
    '45000000-0000-7000-8000-000000000101',
    '45000000-0000-7000-8000-000000000103',
    'store.create', 'MERCHANT',
    '45000000-0000-7000-8000-000000000199',
    decode(repeat('11', 32), 'hex'), '192.0.2.45'
);
RESET ROLE;

DO $admin_assertions$
BEGIN
    IF (SELECT result_status FROM v45_admin_results WHERE label='create_allow') <> 'CREATED'
       OR (SELECT result_status FROM v45_admin_results WHERE label='load_deny') <> 'REJECTED'
       OR (SELECT result_status FROM v45_admin_results WHERE label='create_allow_after_deny') <> 'CREATED'
       OR (SELECT result_status FROM v45_admin_results WHERE label='complete_deny') <> 'REJECTED'
       OR (SELECT result_status FROM v45_admin_results WHERE label='load_allow') <> 'READY'
       OR (SELECT result_status FROM v45_admin_results WHERE label='complete_allow') <> 'COMPLETED'
       OR (SELECT result_status FROM v45_admin_results WHERE label='consume_deny') <> 'INVALID_INPUT'
       OR (SELECT result_status FROM v45_admin_results WHERE label='consume_allow') <> 'AUTHORIZED'
       OR NOT EXISTS (
           SELECT 1 FROM auth.admin_step_up_grants
           WHERE grant_token_hash=decode(repeat('41',32),'hex')
             AND action_code='store.create' AND resource_type='MERCHANT'
             AND status='CONSUMED' AND consumed_at IS NOT NULL
       ) THEN
        RAISE EXCEPTION 'V45 STEP_UP registry executable allow/deny fence failed';
    END IF;
END
$admin_assertions$;
ROLLBACK;

-- The V36 runtime identity call must execute before argument/state handling in
-- all three attestor functions. A transaction-local sentinel makes the call
-- observable without relying on pg_get_functiondef text.
BEGIN;
CREATE ROLE v45_finality_gate_login LOGIN INHERIT NOSUPERUSER NOCREATEDB
    NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL;
GRANT w2cpay_finality_attestor TO v45_finality_gate_login
    WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;
CREATE TEMP TABLE v45_runtime_results(label text PRIMARY KEY, result_status text NOT NULL)
    ON COMMIT DROP;
GRANT SELECT, INSERT ON v45_runtime_results TO v45_finality_gate_login;

SET ROLE w2cpay_table_owner;
CREATE OR REPLACE FUNCTION chain.assert_finality_runtime_identity_v1()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,chain,pg_temp SET row_security=on
AS $function$ BEGIN NULL; END $function$;
RESET ROLE;
SET SESSION AUTHORIZATION v45_finality_gate_login;
DO $claim_validation_after_gate$
BEGIN
    BEGIN
        PERFORM * FROM chain.claim_chain_finality_probes_v1(NULL, 5, 1);
        RAISE EXCEPTION 'claim accepted invalid input after permissive gate';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
END
$claim_validation_after_gate$;
INSERT INTO v45_runtime_results
SELECT 'ingest_validation', result_status
FROM chain.ingest_chain_finality_attestation_v1(
    NULL::uuid,NULL::integer,NULL::uuid,NULL::bigint,
    NULL::varchar,NULL::varchar,NULL::varchar,NULL::bigint,NULL::varchar,
    NULL::bigint,NULL::varchar,NULL::bigint,NULL::varchar,NULL::timestamptz,
    NULL::varchar,NULL::integer,NULL::boolean,NULL::bytea,NULL::varchar,
    NULL::bytea,NULL::bytea,NULL::bytea,NULL::numeric,NULL::bytea,NULL::bytea,
    NULL::timestamptz
);
INSERT INTO v45_runtime_results
SELECT 'complete_validation', result_status
FROM chain.complete_chain_finality_probe_v1(
    NULL::uuid,NULL::integer,NULL::uuid,NULL::bigint,NULL::varchar,NULL::varchar,NULL::integer
);
RESET SESSION AUTHORIZATION;
DO $validation_assertions$
BEGIN
    IF (SELECT result_status FROM v45_runtime_results WHERE label='ingest_validation') <> 'INVALID_ARGUMENT'
       OR (SELECT result_status FROM v45_runtime_results WHERE label='complete_validation') <> 'INVALID_ARGUMENT' THEN
        RAISE EXCEPTION 'V45 finality runtime permissive-gate validation path failed';
    END IF;
END
$validation_assertions$;

SET ROLE w2cpay_table_owner;
CREATE OR REPLACE FUNCTION chain.assert_finality_runtime_identity_v1()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,chain,pg_temp SET row_security=on
AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE='Z4501', MESSAGE='V45_RUNTIME_GATE_SENTINEL';
END
$function$;
RESET ROLE;
SET SESSION AUTHORIZATION v45_finality_gate_login;
DO $runtime_sentinel_calls$
DECLARE observed boolean;
BEGIN
    observed:=false;
    BEGIN PERFORM * FROM chain.claim_chain_finality_probes_v1(NULL,5,1);
    EXCEPTION WHEN SQLSTATE 'Z4501' THEN observed:=true; END;
    IF NOT observed THEN RAISE EXCEPTION 'claim did not execute runtime identity gate'; END IF;

    observed:=false;
    BEGIN PERFORM * FROM chain.ingest_chain_finality_attestation_v1(
        NULL::uuid,NULL::integer,NULL::uuid,NULL::bigint,
        NULL::varchar,NULL::varchar,NULL::varchar,NULL::bigint,NULL::varchar,
        NULL::bigint,NULL::varchar,NULL::bigint,NULL::varchar,NULL::timestamptz,
        NULL::varchar,NULL::integer,NULL::boolean,NULL::bytea,NULL::varchar,
        NULL::bytea,NULL::bytea,NULL::bytea,NULL::numeric,NULL::bytea,NULL::bytea,
        NULL::timestamptz
    ); EXCEPTION WHEN SQLSTATE 'Z4501' THEN observed:=true; END;
    IF NOT observed THEN RAISE EXCEPTION 'ingest did not execute runtime identity gate'; END IF;

    observed:=false;
    BEGIN PERFORM * FROM chain.complete_chain_finality_probe_v1(
        NULL::uuid,NULL::integer,NULL::uuid,NULL::bigint,NULL::varchar,NULL::varchar,NULL::integer
    ); EXCEPTION WHEN SQLSTATE 'Z4501' THEN observed:=true; END;
    IF NOT observed THEN RAISE EXCEPTION 'complete did not execute runtime identity gate'; END IF;
END
$runtime_sentinel_calls$;
RESET SESSION AUTHORIZATION;
ROLLBACK;

-- A valid SATISFIED transaction/decision is staged with no evidence. Replacing
-- the manifest-quorum helper with a sentinel proves the deferred assertion
-- executes that helper; a textual marker in a comment or dead branch cannot pass.
BEGIN;
SET CONSTRAINTS ALL DEFERRED;
SELECT date_trunc('milliseconds',clock_timestamp()-interval '1 hour')::text
    AS block_timestamp \gset v45_
SET LOCAL ROLE w2cpay_table_owner;
INSERT INTO pricing.currencies(
    id,code,kind,name,symbol,display_decimals,calculation_decimals,status
) VALUES(
    '45000000-0000-7000-8000-000000000201','USDT','CRYPTO','V45 Tether','USDT',6,18,'ACTIVE'
);
INSERT INTO chain.chain_assets(
    id,currency_id,network,chain_id,asset_code,token_standard,
    contract_address,contract_address_canonical,decimals,finality_policy,status,config_version
) VALUES(
    '45000000-0000-7000-8000-000000000202',
    '45000000-0000-7000-8000-000000000201','TRON','mainnet','USDT','TRC20',
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex'),6,'SOLIDIFIED','ACTIVE',1
);
INSERT INTO chain.chain_finality_policies(
    chain_asset_id,policy_version,required_independent_groups,
    attestation_max_age_seconds,max_future_skew_seconds,
    not_found_solidified_margin_blocks,recheck_interval_seconds,status
) VALUES(
    '45000000-0000-7000-8000-000000000202',1,2,60,30,0,5,'ACTIVE'
);
INSERT INTO chain.blockchain_transactions(
    id,network,chain_asset_id,txid,event_index,block_number,block_hash,
    token_contract,from_address,to_address,from_address_canonical,to_address_canonical,
    amount,amount_atomic,transaction_status,confirmation_status,finality_status,
    match_status,block_timestamp,raw_payload,confirmed_at
) VALUES(
    '45000000-0000-7000-8000-000000000203','TRON',
    '45000000-0000-7000-8000-000000000202',repeat('c',64),0,71000000,
    encode(int8send(71000000)||decode(repeat('dd',24),'hex'),'hex'),
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t','TFromAddress','TToAddress',
    decode('41'||repeat('11',20),'hex'),decode('41'||repeat('22',20),'hex'),
    100.000001,100000001,'SUCCESS','CONFIRMED','PENDING','UNMATCHED',
    :'v45_block_timestamp'::timestamptz,'{}'::jsonb,clock_timestamp()
);
INSERT INTO chain.chain_finality_decisions(
    id,blockchain_transaction_id,policy_version,required_independent_groups,
    agreed_event_fingerprint_sha256,status,decision_version,decided_at
) VALUES(
    '45000000-0000-7000-8000-000000000204',
    '45000000-0000-7000-8000-000000000203',1,2,
    chain.compute_tron_usdt_transfer_event_fingerprint_v1(
        repeat('c',64),0,71000000,
        encode(int8send(71000000)||decode(repeat('dd',24),'hex'),'hex'),
        :'v45_block_timestamp'::timestamptz,
        decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex'),
        decode('41'||repeat('11',20),'hex'),decode('41'||repeat('22',20),'hex'),100000001
    ),'SATISFIED',1,clock_timestamp()
);
UPDATE chain.blockchain_transactions
SET finality_decision_id='45000000-0000-7000-8000-000000000204',
    finality_status='SATISFIED'
WHERE id='45000000-0000-7000-8000-000000000203';
CREATE OR REPLACE FUNCTION chain.assert_finality_manifest_quorum_v1(p_decision_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,chain,pg_temp SET row_security=on
AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE='Z4502', MESSAGE='V45_MANIFEST_QUORUM_SENTINEL';
END
$function$;
RESET ROLE;

SAVEPOINT v45_decision_gate_attempt;
\set ON_ERROR_STOP off
SET CONSTRAINTS ALL IMMEDIATE;
\set v45_decision_gate_sqlstate :SQLSTATE
\set ON_ERROR_STOP on
ROLLBACK TO SAVEPOINT v45_decision_gate_attempt;
SELECT 1/(CASE WHEN :'v45_decision_gate_sqlstate'='Z4502' THEN 1 ELSE 0 END)
    AS decision_manifest_gate_executed;
ROLLBACK;

-- The V31 materializer must route an explicitly selected non-default endpoint
-- and must not fall back to the default when the selected endpoint is disabled.
BEGIN;
SET session_replication_role=replica;
SET ROLE w2cpay_table_owner;
INSERT INTO merchant.merchants(id,merchant_no,name,status,timezone,default_pricing_currency_id,version)
VALUES('45000000-0000-7000-8000-000000000301','m_v45_fence','V45 Fence','ACTIVE','UTC',
       '45000000-0000-7000-8000-000000000399',1);
INSERT INTO merchant.stores(id,merchant_id,store_no,name,domain,status,default_pricing_currency_id,version)
VALUES('45000000-0000-7000-8000-000000000302','45000000-0000-7000-8000-000000000301',
       's_v45_fence','V45 Fence Store','v45-fence.example.invalid','ACTIVE',
       '45000000-0000-7000-8000-000000000399',1);

INSERT INTO webhook.endpoints(
    id,endpoint_no,merchant_id,store_id,url_normalized,host,status,is_default,
    config_version,activated_at,disabled_at,verified_at,
    verification_evidence_digest,verification_remote_ip
) VALUES
('45000000-0000-7000-8000-000000000305','whep_01K45000000000000000000001',
 '45000000-0000-7000-8000-000000000301','45000000-0000-7000-8000-000000000302',
 'https://default-v45.example.invalid/hook','default-v45.example.invalid','ACTIVE',true,1,
 clock_timestamp()-interval '1 minute',NULL,clock_timestamp()-interval '1 minute',decode(repeat('51',32),'hex'),'203.0.113.45'),
('45000000-0000-7000-8000-000000000306','whep_01K45000000000000000000002',
 '45000000-0000-7000-8000-000000000301','45000000-0000-7000-8000-000000000302',
 'https://selected-v45.example.invalid/hook','selected-v45.example.invalid','ACTIVE',false,1,
 clock_timestamp()-interval '1 minute',NULL,clock_timestamp()-interval '1 minute',decode(repeat('52',32),'hex'),'203.0.113.46'),
('45000000-0000-7000-8000-000000000307','whep_01K45000000000000000000003',
 '45000000-0000-7000-8000-000000000301','45000000-0000-7000-8000-000000000302',
 'https://disabled-v45.example.invalid/hook','disabled-v45.example.invalid','DISABLED',false,1,
 clock_timestamp()-interval '2 minutes',clock_timestamp()-interval '1 minute',clock_timestamp()-interval '2 minutes',decode(repeat('53',32),'hex'),'203.0.113.47');
INSERT INTO webhook.secret_versions(
    endpoint_id,secret_version,envelope_version,secret_ciphertext,secret_nonce,
    secret_key_version,status,valid_from,issuance_id
) VALUES
('45000000-0000-7000-8000-000000000305',1,1,decode(repeat('61',48),'hex'),decode(repeat('71',12),'hex'),1,'CURRENT',clock_timestamp()-interval '1 minute','45000000-0000-7000-8000-000000000315'),
('45000000-0000-7000-8000-000000000306',1,1,decode(repeat('62',48),'hex'),decode(repeat('72',12),'hex'),1,'CURRENT',clock_timestamp()-interval '1 minute','45000000-0000-7000-8000-000000000316'),
('45000000-0000-7000-8000-000000000307',1,1,decode(repeat('63',48),'hex'),decode(repeat('73',12),'hex'),1,'CURRENT',clock_timestamp()-interval '1 minute','45000000-0000-7000-8000-000000000317');

INSERT INTO payments.payment_intents(
    id,payment_id,merchant_id,store_id,external_order_id,pricing_currency_id,
    pricing_currency_code,pricing_amount,request_fingerprint,webhook_endpoint_id
) VALUES
('45000000-0000-7000-8000-000000000303','pi_01K45000000000000000000001',
 '45000000-0000-7000-8000-000000000301','45000000-0000-7000-8000-000000000302',
 'ORDER-V45-ALLOW','45000000-0000-7000-8000-000000000399','USD',1,repeat('a',64),
 '45000000-0000-7000-8000-000000000306'),
('45000000-0000-7000-8000-000000000313','pi_01K45000000000000000000002',
 '45000000-0000-7000-8000-000000000301','45000000-0000-7000-8000-000000000302',
 'ORDER-V45-DENY','45000000-0000-7000-8000-000000000399','USD',2,repeat('b',64),
 '45000000-0000-7000-8000-000000000307');

INSERT INTO payments.invoices(
    id,invoice_no,payment_intent_id,attempt_no,merchant_id,store_id,wallet_id,
    chain_asset_id,network,asset,token_contract,asset_decimals,base_payment_amount,
    expected_payment_amount,base_amount_atomic,expected_amount_atomic,payment_address,
    payment_address_canonical,exchange_rate_quote_id,exchange_rate,rate_source,
    quote_valid_until_at_creation,status,funding_outcome,invoice_version,
    checkout_token_hash,checkout_token_ciphertext,checkout_token_nonce,
    checkout_token_key_version,created_at,expires_at,matching_until,reuse_after
) VALUES
('45000000-0000-7000-8000-000000000304','inv_01K45000000000000000000001',
 '45000000-0000-7000-8000-000000000303',1,'45000000-0000-7000-8000-000000000301',
 '45000000-0000-7000-8000-000000000302','45000000-0000-7000-8000-000000000398',
 '45000000-0000-7000-8000-000000000397','TRON','USDT','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
 6,1,1,1000000,1000000,'T111111111111111111111111111111111',
 decode('411111111111111111111111111111111111111111','hex'),
 '45000000-0000-7000-8000-000000000396',1,'V45_TEST',clock_timestamp()+interval '5 minutes',
 'PENDING','NONE',1,decode(repeat('81',32),'hex'),decode(repeat('82',16),'hex'),
 decode(repeat('83',12),'hex'),1,clock_timestamp(),clock_timestamp()+interval '15 minutes',
 clock_timestamp()+interval '1 day',clock_timestamp()+interval '2 days'),
('45000000-0000-7000-8000-000000000314','inv_01K45000000000000000000002',
 '45000000-0000-7000-8000-000000000313',1,'45000000-0000-7000-8000-000000000301',
 '45000000-0000-7000-8000-000000000302','45000000-0000-7000-8000-000000000388',
 '45000000-0000-7000-8000-000000000387','TRON','USDT','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
 6,2,2,2000000,2000000,'T222222222222222222222222222222222',
 decode('412222222222222222222222222222222222222222','hex'),
 '45000000-0000-7000-8000-000000000386',1,'V45_TEST',clock_timestamp()+interval '5 minutes',
 'PENDING','NONE',1,decode(repeat('91',32),'hex'),decode(repeat('92',16),'hex'),
 decode(repeat('93',12),'hex'),1,clock_timestamp(),clock_timestamp()+interval '15 minutes',
 clock_timestamp()+interval '1 day',clock_timestamp()+interval '2 days');

INSERT INTO infra.outbox_events(
    event_id,aggregate_type,aggregate_id,aggregate_version,event_type,payload,available_at
) VALUES
('evt_45000000000000000000000000000001','INVOICE','45000000-0000-7000-8000-000000000304',1,
 'payment.created',jsonb_build_object('invoice_no','inv_01K45000000000000000000001','status','PENDING'),clock_timestamp()),
('evt_45000000000000000000000000000002','INVOICE','45000000-0000-7000-8000-000000000314',1,
 'payment.created',jsonb_build_object('invoice_no','inv_01K45000000000000000000002','status','PENDING'),clock_timestamp());
RESET ROLE;
SET session_replication_role=origin;

SET ROLE w2cpay_worker;
CREATE TEMP TABLE v45_materialized AS
SELECT materialized_count FROM webhook.materialize_outbox_events_v1(10);
RESET ROLE;
DO $webhook_assertions$
BEGIN
    IF (SELECT materialized_count FROM v45_materialized) <> 1
       OR NOT EXISTS (
           SELECT 1 FROM webhook.events e
           JOIN webhook.deliveries d ON d.webhook_event_id=e.id
           WHERE e.event_id='evt_45000000000000000000000000000001'
             AND d.endpoint_id='45000000-0000-7000-8000-000000000306'
             AND d.callback_url_snapshot='https://selected-v45.example.invalid/hook'
       )
       OR EXISTS (
           SELECT 1 FROM webhook.events e
           JOIN webhook.deliveries d ON d.webhook_event_id=e.id
           WHERE e.event_id='evt_45000000000000000000000000000001'
             AND d.endpoint_id='45000000-0000-7000-8000-000000000305'
       )
       OR EXISTS (
           SELECT 1 FROM webhook.events
           WHERE event_id='evt_45000000000000000000000000000002'
       )
       OR (SELECT state FROM infra.outbox_events
           WHERE event_id='evt_45000000000000000000000000000002') <> 'PENDING' THEN
        RAISE EXCEPTION 'V45 explicit webhook endpoint executable allow/deny fence failed';
    END IF;
END
$webhook_assertions$;
ROLLBACK;

\echo 'V45 V29-to-V45 executable allow/deny fence: PASS'
