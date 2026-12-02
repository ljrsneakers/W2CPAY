\set ON_ERROR_STOP on

-- ISOLATED CANDIDATE ONLY. Install after exact-ledger V2 and HA-fence PG V3.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
DO $do$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_promotion_v3_owner') THEN
    CREATE ROLE w2cpay_fa_promotion_v3_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_promotion_v3_runtime') THEN
    CREATE ROLE w2cpay_fa_promotion_v3_runtime LOGIN PASSWORD 'candidate-promotion-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_promotion_v3_resolver') THEN
    CREATE ROLE w2cpay_fa_promotion_v3_resolver LOGIN PASSWORD 'candidate-promotion-resolver-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END $do$;

GRANT USAGE,CREATE ON SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 TO w2cpay_fa_promotion_v3_owner;
GRANT SELECT ON w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3 TO w2cpay_fa_promotion_v3_owner;
GRANT SELECT,UPDATE(authorization_generation) ON w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations TO w2cpay_fa_promotion_v3_owner;

SET ROLE w2cpay_fa_exact_pg_v2_owner;
GRANT UPDATE(singleton,cluster_epoch,authorization_generation,changed_at) ON w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3 TO w2cpay_fa_promotion_v3_owner;
RESET ROLE;

SET ROLE w2cpay_fa_promotion_v3_owner;
SET search_path=pg_catalog;

CREATE TABLE w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3(
  witness_key_id text PRIMARY KEY CHECK(witness_key_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  key_generation bigint UNIQUE NOT NULL CHECK(key_generation BETWEEN 1 AND 9223372036854775807),
  ed25519_public_key bytea UNIQUE NOT NULL CHECK(octet_length(ed25519_public_key)=32),
  public_key_sha256 text UNIQUE NOT NULL CHECK(public_key_sha256 ~ '^[0-9a-f]{64}$'),
  active boolean NOT NULL
);
INSERT INTO w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3 VALUES
 ('witness.key.1',1,decode(repeat('11',32),'hex'),repeat('b',64),true);

CREATE TABLE w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3(
  advance_request_sha256 text PRIMARY KEY CHECK(advance_request_sha256 ~ '^[0-9a-f]{64}$'),
  deployment_root_id text NOT NULL,
  principal_id text NOT NULL,
  external_incarnation bigint NOT NULL,
  previous_cluster_epoch bigint NOT NULL,
  new_cluster_epoch bigint UNIQUE NOT NULL,
  previous_authorization_generation bigint NOT NULL,
  new_authorization_generation bigint UNIQUE NOT NULL,
  witness_key_id text NOT NULL REFERENCES w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3(witness_key_id),
  advance_request_raw bytea NOT NULL,
  receipt_raw bytea UNIQUE NOT NULL,
  committed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3(
  expected_root text,expected_principal text,external_incarnation bigint,previous_epoch bigint,new_epoch bigint,
  previous_generation bigint,new_generation bigint,restore_manifest_sha256 text,request_raw bytea
) RETURNS TABLE(deployment_root_id text,current_cluster_epoch bigint,current_authorization_generation bigint,witness_key_id text,ed25519_public_key bytea,database_now_unix_micros bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE fence w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3%ROWTYPE;
DECLARE key_row w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3%ROWTYPE;
DECLARE request_json jsonb;
BEGIN
  IF session_user <> 'w2cpay_fa_promotion_v3_runtime' OR expected_principal !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR external_incarnation<1 OR new_epoch<=previous_epoch OR new_generation<=previous_generation OR restore_manifest_sha256 !~ '^[0-9a-f]{64}$' OR octet_length(request_raw)>32768 THEN RAISE EXCEPTION USING ERRCODE='P3101',MESSAGE='advance selector conflict'; END IF;
  request_json:=convert_from(request_raw,'UTF8')::jsonb;
  IF request_json->>'schema'<>'w2cpay.finality-anchor-witness-generation-advance.v3' OR request_json->>'deployment_root_id'<>expected_root OR request_json->>'principal_id'<>expected_principal OR (request_json->>'external_incarnation')::bigint<>external_incarnation OR (request_json->>'previous_cluster_epoch')::bigint<>previous_epoch OR (request_json->>'new_cluster_epoch')::bigint<>new_epoch OR (request_json->>'previous_authorization_generation')::bigint<>previous_generation OR (request_json->>'new_authorization_generation')::bigint<>new_generation OR request_json->>'restore_manifest_sha256'<>restore_manifest_sha256 THEN RAISE EXCEPTION USING ERRCODE='P3101',MESSAGE='advance request mismatch'; END IF;
  SELECT * INTO STRICT fence FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3 WHERE singleton FOR UPDATE;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations WHERE principal_id=expected_principal AND authorization_generation=previous_generation AND active FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P3101',MESSAGE='principal generation stale'; END IF;
  IF fence.deployment_root_id<>expected_root OR fence.cluster_epoch<>previous_epoch OR fence.authorization_generation<>previous_generation THEN RAISE EXCEPTION USING ERRCODE='P3101',MESSAGE='advance state stale'; END IF;
  SELECT * INTO STRICT key_row FROM w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3 WHERE active ORDER BY key_generation DESC LIMIT 1 FOR SHARE;
  RETURN QUERY SELECT fence.deployment_root_id,fence.cluster_epoch,fence.authorization_generation,key_row.witness_key_id,key_row.ed25519_public_key,(extract(epoch from clock_timestamp())*1000000)::bigint;
END $fn$;

CREATE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2.persist_generation_advance_receipt_v3(
 expected_root text,expected_principal text,external_incarnation bigint,previous_epoch bigint,new_epoch bigint,previous_generation bigint,new_generation bigint,
 request_sha256 text,request_raw bytea,expected_key text,receipt_raw bytea
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE fence w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3%ROWTYPE;
DECLARE receipt_json jsonb;
BEGIN
 IF session_user<>'w2cpay_fa_promotion_v3_runtime' OR request_sha256 !~ '^[0-9a-f]{64}$' OR octet_length(request_raw)>32768 OR octet_length(receipt_raw)>32768 THEN RAISE EXCEPTION USING ERRCODE='P3101',MESSAGE='receipt selector conflict'; END IF;
 IF encode(public.digest(convert_to('W2CPAY_WITNESS_GENERATION_ADVANCE_REQUEST_V3','UTF8')||request_raw,'sha256'),'hex')<>request_sha256 THEN RAISE EXCEPTION USING ERRCODE='P3101',MESSAGE='request digest mismatch'; END IF;
 receipt_json:=convert_from(receipt_raw,'UTF8')::jsonb;
 IF receipt_json->>'schema'<>'w2cpay.finality-anchor-witness-generation-advance-receipt.v3' OR receipt_json->>'witness_key_id'<>expected_key OR receipt_json->>'advance_request_sha256'<>request_sha256 THEN RAISE EXCEPTION USING ERRCODE='P3101',MESSAGE='receipt mismatch'; END IF;
 SELECT * INTO STRICT fence FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3 WHERE singleton FOR UPDATE;
 IF fence.deployment_root_id<>expected_root OR fence.cluster_epoch<>previous_epoch OR fence.authorization_generation<>previous_generation THEN RAISE EXCEPTION USING ERRCODE='P3101',MESSAGE='advance changed'; END IF;
 INSERT INTO w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3 VALUES(request_sha256,expected_root,expected_principal,external_incarnation,previous_epoch,new_epoch,previous_generation,new_generation,expected_key,request_raw,receipt_raw,clock_timestamp());
 PERFORM set_config('w2cpay.ha_fence_advance_v3','on',true);
 UPDATE w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3 SET cluster_epoch=new_epoch,authorization_generation=new_generation,changed_at=clock_timestamp() WHERE singleton;
 UPDATE w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations SET authorization_generation=new_generation WHERE principal_id=expected_principal AND authorization_generation=previous_generation;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P3101',MESSAGE='principal generation changed'; END IF;
 RETURN true;
END $fn$;

CREATE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2.resolve_generation_advance_v3(expected_root text,expected_request_sha256 text,expected_request_raw bytea)
RETURNS TABLE(disposition text,witness_key_id text,ed25519_public_key bytea,receipt_raw bytea,database_now_unix_micros bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE stored w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3%ROWTYPE;
DECLARE key_row w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3%ROWTYPE;
BEGIN
 IF session_user<>'w2cpay_fa_promotion_v3_resolver' OR expected_request_sha256 !~ '^[0-9a-f]{64}$' OR octet_length(expected_request_raw)>32768 OR encode(public.digest(convert_to('W2CPAY_WITNESS_GENERATION_ADVANCE_REQUEST_V3','UTF8')||expected_request_raw,'sha256'),'hex')<>expected_request_sha256 THEN RAISE EXCEPTION USING ERRCODE='P3101',MESSAGE='resolution selector conflict'; END IF;
 SELECT * INTO stored FROM w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3 WHERE advance_request_sha256=expected_request_sha256 FOR SHARE;
 IF NOT FOUND THEN RETURN QUERY SELECT 'MISSING'::text,NULL::text,NULL::bytea,NULL::bytea,(extract(epoch from clock_timestamp())*1000000)::bigint; RETURN; END IF;
 IF stored.deployment_root_id<>expected_root OR stored.advance_request_raw<>expected_request_raw THEN RETURN QUERY SELECT 'CONFLICT'::text,NULL::text,NULL::bytea,NULL::bytea,(extract(epoch from clock_timestamp())*1000000)::bigint; RETURN; END IF;
 SELECT * INTO STRICT key_row FROM w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3 WHERE witness_generation_keys_v3.witness_key_id=stored.witness_key_id FOR SHARE;
 RETURN QUERY SELECT 'EXACT'::text,stored.witness_key_id,key_row.ed25519_public_key,stored.receipt_raw,(extract(epoch from clock_timestamp())*1000000)::bigint;
END $fn$;

REVOKE ALL ON TABLE w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3,w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3 FROM w2cpay_fa_promotion_v3_runtime;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3(text,text,bigint,bigint,bigint,bigint,bigint,text,bytea),w2cpay_finality_anchor_exact_ledger_pg_v2.persist_generation_advance_receipt_v3(text,text,bigint,bigint,bigint,bigint,bigint,text,bytea,text,bytea),w2cpay_finality_anchor_exact_ledger_pg_v2.resolve_generation_advance_v3(text,text,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3(text,text,bigint,bigint,bigint,bigint,bigint,text,bytea),w2cpay_finality_anchor_exact_ledger_pg_v2.persist_generation_advance_receipt_v3(text,text,bigint,bigint,bigint,bigint,bigint,text,bytea,text,bytea) FROM w2cpay_fa_promotion_v3_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3(text,text,bigint,bigint,bigint,bigint,bigint,text,bytea) TO w2cpay_fa_promotion_v3_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2.persist_generation_advance_receipt_v3(text,text,bigint,bigint,bigint,bigint,bigint,text,bytea,text,bytea) TO w2cpay_fa_promotion_v3_runtime;
RESET ROLE;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 TO w2cpay_fa_promotion_v3_runtime;
REVOKE ALL ON TABLE w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3,w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3 FROM w2cpay_fa_promotion_v3_resolver;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 TO w2cpay_fa_promotion_v3_resolver;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2.resolve_generation_advance_v3(text,text,bytea) TO w2cpay_fa_promotion_v3_resolver;
RESET search_path;
