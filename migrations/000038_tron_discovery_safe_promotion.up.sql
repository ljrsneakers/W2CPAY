BEGIN;

DO $do$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='w2cpay_discovery_promoter') THEN
  CREATE ROLE w2cpay_discovery_promoter NOLOGIN;
 END IF;
END $do$;

SET ROLE w2cpay_table_owner;

CREATE TABLE chain.chain_discovery_promoter_bindings_v1(
 login_role_name name PRIMARY KEY,
 promoter_identity_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(promoter_identity_sha256)=32),
 deployment_control_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(deployment_control_sha256)=32),
 created_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE chain.chain_discovery_promotions_v1(
 id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
 aggregation_id uuid NOT NULL UNIQUE REFERENCES chain.chain_discovery_aggregations_v3(id) ON DELETE RESTRICT,
 lease_owner uuid NOT NULL,
 lease_generation bigint NOT NULL DEFAULT 1 CHECK(lease_generation>=1),
 lease_expires_at timestamptz NOT NULL,
 status varchar(16) NOT NULL CHECK(status IN('LEASED','PROMOTED','BLOCKED')),
 promoted_count bigint CHECK(promoted_count IS NULL OR promoted_count>=0),
 promoted_through_block bigint,
 first_block_hash char(64),
 last_block_hash char(64),
 result_sha256 bytea CHECK(result_sha256 IS NULL OR octet_length(result_sha256)=32),
 blocked_reason_code varchar(32),
 blocked_evidence_sha256 bytea CHECK(blocked_evidence_sha256 IS NULL OR octet_length(blocked_evidence_sha256)=32),
 created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 promoted_at timestamptz,
 CONSTRAINT ck_chain_discovery_promotion_state_v1 CHECK(
  (status='LEASED' AND promoted_count IS NULL AND promoted_through_block IS NULL AND first_block_hash IS NULL AND last_block_hash IS NULL AND result_sha256 IS NULL AND promoted_at IS NULL AND blocked_reason_code IS NULL AND blocked_evidence_sha256 IS NULL)
  OR
  (status='PROMOTED' AND promoted_count IS NOT NULL AND promoted_through_block IS NOT NULL AND first_block_hash ~ '^[0-9a-f]{64}$' AND last_block_hash ~ '^[0-9a-f]{64}$' AND result_sha256 IS NOT NULL AND promoted_at IS NOT NULL AND blocked_reason_code IS NULL AND blocked_evidence_sha256 IS NULL)
  OR
  (status='BLOCKED' AND promoted_count IS NULL AND promoted_through_block IS NULL AND first_block_hash IS NULL AND last_block_hash IS NULL AND result_sha256 IS NULL AND promoted_at IS NULL AND blocked_reason_code IS NOT NULL AND blocked_reason_code ~ '^[A-Z0-9_]{1,32}$' AND blocked_evidence_sha256 IS NOT NULL)
 )
);

CREATE TABLE chain.chain_discovery_transaction_provenance_v1(
 blockchain_transaction_id uuid PRIMARY KEY REFERENCES chain.blockchain_transactions(id) ON DELETE RESTRICT,
 aggregation_id uuid NOT NULL REFERENCES chain.chain_discovery_aggregations_v3(id) ON DELETE RESTRICT,
 source_a_observation_id uuid NOT NULL REFERENCES chain.chain_discovery_observations_v3(id) ON DELETE RESTRICT,
 source_b_observation_id uuid NOT NULL REFERENCES chain.chain_discovery_observations_v3(id) ON DELETE RESTRICT,
 canonical_evidence_sha256 bytea NOT NULL CHECK(octet_length(canonical_evidence_sha256)=32),
 created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 UNIQUE(aggregation_id,blockchain_transaction_id),
 CHECK(source_a_observation_id<>source_b_observation_id)
);

ALTER TABLE chain.blockchain_transactions
 ADD COLUMN canonical_evidence_digest_sha256 bytea,
 DROP CONSTRAINT ck_blockchain_transaction_discovery_v2,
 ADD CONSTRAINT ck_blockchain_transaction_discovery_v3 CHECK(
  (discovery_contract_version IS NULL AND discovery_provider_group_id IS NULL AND discovery_provider_group_config_version IS NULL AND discovery_provider_id IS NULL AND discovery_provider_config_version IS NULL AND discovery_endpoint_id IS NULL AND discovery_endpoint_config_version IS NULL AND discovery_event_fingerprint_sha256 IS NULL AND raw_response_digest_sha256 IS NULL AND canonical_evidence_digest_sha256 IS NULL AND last_seen_at IS NULL)
  OR
  (discovery_contract_version IN(1,2) AND discovery_provider_group_id IS NOT NULL AND discovery_provider_group_config_version>=1 AND discovery_provider_id IS NOT NULL AND discovery_provider_config_version>=1 AND discovery_endpoint_id IS NOT NULL AND discovery_endpoint_config_version>=1 AND octet_length(discovery_event_fingerprint_sha256)=32 AND octet_length(raw_response_digest_sha256)=32 AND canonical_evidence_digest_sha256 IS NULL AND last_seen_at>=first_seen_at)
  OR
  (discovery_contract_version=3 AND discovery_provider_group_id IS NOT NULL AND discovery_provider_group_config_version>=1 AND discovery_provider_id IS NOT NULL AND discovery_provider_config_version>=1 AND discovery_endpoint_id IS NOT NULL AND discovery_endpoint_config_version>=1 AND octet_length(discovery_event_fingerprint_sha256)=32 AND raw_response_digest_sha256 IS NULL AND octet_length(canonical_evidence_digest_sha256)=32 AND last_seen_at>=first_seen_at)
 );

CREATE FUNCTION chain.reject_discovery_promotion_fact_mutation_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery promotion evidence is immutable'; END $$;
CREATE TRIGGER discovery_promoter_binding_immutable BEFORE UPDATE OR DELETE ON chain.chain_discovery_promoter_bindings_v1 FOR EACH ROW EXECUTE FUNCTION chain.reject_discovery_promotion_fact_mutation_v1();
CREATE TRIGGER discovery_promoter_binding_no_truncate BEFORE TRUNCATE ON chain.chain_discovery_promoter_bindings_v1 FOR EACH STATEMENT EXECUTE FUNCTION chain.reject_discovery_promotion_fact_mutation_v1();
CREATE TRIGGER discovery_transaction_provenance_immutable BEFORE UPDATE OR DELETE ON chain.chain_discovery_transaction_provenance_v1 FOR EACH ROW EXECUTE FUNCTION chain.reject_discovery_promotion_fact_mutation_v1();
CREATE TRIGGER discovery_transaction_provenance_no_truncate BEFORE TRUNCATE ON chain.chain_discovery_transaction_provenance_v1 FOR EACH STATEMENT EXECUTE FUNCTION chain.reject_discovery_promotion_fact_mutation_v1();

CREATE FUNCTION chain.assert_discovery_promoter_identity_v1() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$
BEGIN
 IF current_user<>'w2cpay_table_owner' OR NOT pg_has_role(session_user,'w2cpay_discovery_promoter','MEMBER') OR NOT EXISTS(SELECT 1 FROM chain.chain_discovery_promoter_bindings_v1 WHERE login_role_name=session_user) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unverified discovery promoter identity';
 END IF;
END $$;

CREATE FUNCTION chain.parse_tron_discovery_timestamp_v3(p_value text) RETURNS timestamptz
LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $$
DECLARE v timestamptz;
BEGIN
 IF p_value IS NULL OR p_value !~ '^[0-9]{4}-(0[1-9]|1[0-2])-([0-2][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?Z$' THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid canonical RFC3339 UTC timestamp'; END IF;
 v:=p_value::timestamptz;
 IF to_char(v,'YYYY-MM-DD"T"HH24:MI:SS')<>substring(p_value from 1 for 19) THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='nonexistent calendar timestamp'; END IF;
 RETURN v;
END $$;

CREATE FUNCTION chain.claim_tron_discovery_promotion_v1(p_owner uuid,p_lease_seconds integer)
RETURNS TABLE(result_promotion_id uuid,result_aggregation_id uuid,result_lease_generation bigint,result_lease_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$
DECLARE p chain.chain_discovery_promotions_v1%ROWTYPE; aid uuid;
BEGIN
 PERFORM chain.assert_discovery_promoter_identity_v1();
 IF p_lease_seconds NOT BETWEEN 5 AND 300 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid promotion lease'; END IF;
 SELECT * INTO p FROM chain.chain_discovery_promotions_v1 WHERE status='LEASED' AND lease_expires_at<=clock_timestamp() ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1;
 IF FOUND THEN
  UPDATE chain.chain_discovery_promotions_v1 SET lease_owner=p_owner,lease_generation=lease_generation+1,lease_expires_at=clock_timestamp()+make_interval(secs=>p_lease_seconds) WHERE id=p.id RETURNING * INTO p;
 ELSE
  SELECT a.id INTO aid FROM chain.chain_discovery_aggregations_v3 a LEFT JOIN chain.chain_discovery_promotions_v1 done ON done.aggregation_id=a.id WHERE a.status='COMMITTED' AND done.id IS NULL AND NOT EXISTS(SELECT 1 FROM chain.chain_discovery_aggregations_v3 earlier LEFT JOIN chain.chain_discovery_promotions_v1 ep ON ep.aggregation_id=earlier.id AND ep.status='PROMOTED' WHERE earlier.chain_asset_id=a.chain_asset_id AND earlier.status='COMMITTED' AND earlier.scan_from_block<a.scan_from_block AND ep.id IS NULL) ORDER BY a.scan_from_block FOR UPDATE OF a SKIP LOCKED LIMIT 1;
  IF aid IS NULL THEN RETURN; END IF;
  INSERT INTO chain.chain_discovery_promotions_v1(aggregation_id,lease_owner,lease_expires_at,status) VALUES(aid,p_owner,clock_timestamp()+make_interval(secs=>p_lease_seconds),'LEASED') RETURNING * INTO p;
 END IF;
 RETURN QUERY SELECT p.id,p.aggregation_id,p.lease_generation,p.lease_expires_at;
END $$;

CREATE FUNCTION chain.commit_tron_discovery_promotion_v1(p_promotion_id uuid,p_owner uuid,p_generation bigint)
RETURNS TABLE(result_status text,result_inserted_count bigint,result_existing_count bigint,result_promoted_through_block bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,wallet,pg_temp AS $$
DECLARE p chain.chain_discovery_promotions_v1%ROWTYPE; ag chain.chain_discovery_aggregations_v3%ROWTYPE; a chain.chain_discovery_observations_v3%ROWTYPE; b chain.chain_discovery_observations_v3%ROWTYPE; asset chain.chain_assets%ROWTYPE; policy chain.chain_finality_policies%ROWTYPE; e jsonb; bl jsonb; prev jsonb; tx chain.blockchain_transactions%ROWTYPE; evidence bytea; event_fp bytea; inserted bigint:=0; existing bigint:=0; tc bigint; tf bytea; block_ts timestamptz; first_hash text; last_hash text; prior record;
BEGIN
 PERFORM chain.assert_discovery_promoter_identity_v1();
 BEGIN
 SELECT * INTO STRICT p FROM chain.chain_discovery_promotions_v1 WHERE id=p_promotion_id AND lease_owner=p_owner AND lease_generation=p_generation AND status='LEASED' AND lease_expires_at>clock_timestamp() FOR UPDATE;
 SELECT * INTO STRICT ag FROM chain.chain_discovery_aggregations_v3 WHERE id=p.aggregation_id AND status='COMMITTED' FOR SHARE;
 SELECT * INTO STRICT a FROM chain.chain_discovery_observations_v3 WHERE id=ag.source_a_observation_id;
 SELECT * INTO STRICT b FROM chain.chain_discovery_observations_v3 WHERE id=ag.source_b_observation_id;
 IF a.manifest<>b.manifest OR a.events<>b.events OR a.chain_asset_id<>ag.chain_asset_id OR b.chain_asset_id<>ag.chain_asset_id OR a.scan_from_block<>ag.scan_from_block OR b.scan_from_block<>ag.scan_from_block OR a.scan_through_block<>ag.scan_through_block OR b.scan_through_block<>ag.scan_through_block THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='committed aggregation evidence conflict'; END IF;
 IF (a.manifest->>'scan_from_block')::bigint<>ag.scan_from_block OR (a.manifest->>'scan_through_block')::bigint<>ag.scan_through_block THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='aggregation manifest range conflict'; END IF;
 IF EXISTS(SELECT 1 FROM chain.chain_provider_manifests m LEFT JOIN chain.chain_provider_manifest_revocations r ON r.provider_manifest_id=m.id WHERE m.id IN(a.provider_manifest_id,b.provider_manifest_id) AND (r.provider_manifest_id IS NOT NULL OR m.valid_until<=statement_timestamp())) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='promotion source manifest revoked or expired'; END IF;
 -- The asset row is the stable per-chain transaction lock.  Concurrent
 -- promoters for this asset serialize before re-reading predecessor state.
 SELECT * INTO STRICT asset FROM chain.chain_assets WHERE id=ag.chain_asset_id AND network='TRON' AND chain_id='mainnet' AND asset_code='USDT' AND token_standard='TRC20' AND contract_address='TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t' AND decimals=6 AND status='ACTIVE' FOR UPDATE;
 SELECT * INTO STRICT policy FROM chain.chain_finality_policies WHERE chain_asset_id=asset.id AND status='ACTIVE';
 SELECT count(*),public.digest(coalesce(string_agg(id::text||':'||version::text,',' ORDER BY id),''),'sha256') INTO tc,tf FROM wallet.wallets WHERE chain_asset_id=asset.id AND status='ACTIVE';
 IF NOT EXISTS(SELECT 1 FROM chain.chain_discovery_windows_v3 wa JOIN chain.chain_discovery_windows_v3 wb ON wb.id=b.window_id WHERE wa.id=a.window_id AND wa.target_count=tc AND wb.target_count=tc AND wa.target_fingerprint_sha256=tf AND wb.target_fingerprint_sha256=tf) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='promotion target snapshot is stale'; END IF;
 IF jsonb_array_length(a.manifest->'blocks')<>ag.scan_through_block-ag.scan_from_block+1 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='promotion block range incomplete'; END IF;
 prev:=NULL;
 FOR bl IN SELECT value FROM jsonb_array_elements(a.manifest->'blocks') ORDER BY (value->>'number')::bigint LOOP
  IF NOT bl ?& ARRAY['number','hash','parent_hash','timestamp'] OR bl-ARRAY['number','hash','parent_hash','timestamp']::text[]<>'{}'::jsonb OR (bl->>'number')!~'^[0-9]{1,18}$' OR (bl->>'hash')!~'^[0-9a-f]{64}$' OR (bl->>'parent_hash')!~'^[0-9a-f]{64}$' OR substring(decode(bl->>'hash','hex') FROM 1 FOR 8)<>int8send((bl->>'number')::bigint) THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid canonical block evidence'; END IF;
  block_ts:=chain.parse_tron_discovery_timestamp_v3(bl->>'timestamp');
  IF block_ts>clock_timestamp()+interval '1 minute' OR (prev IS NOT NULL AND ((bl->>'number')::bigint<>(prev->>'number')::bigint+1 OR bl->>'parent_hash'<>prev->>'hash' OR block_ts<chain.parse_tron_discovery_timestamp_v3(prev->>'timestamp'))) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='non-contiguous canonical block chain'; END IF;
  prev:=bl;
 END LOOP;
 SELECT x.value->>'hash' INTO first_hash FROM jsonb_array_elements(a.manifest->'blocks') x ORDER BY (x.value->>'number')::bigint LIMIT 1;
 last_hash:=prev->>'hash';
 SELECT pp.promoted_through_block,pp.last_block_hash INTO prior FROM chain.chain_discovery_promotions_v1 pp JOIN chain.chain_discovery_aggregations_v3 pa ON pa.id=pp.aggregation_id WHERE pa.chain_asset_id=ag.chain_asset_id AND pp.status='PROMOTED' AND pp.promoted_through_block<ag.scan_from_block ORDER BY pp.promoted_through_block DESC LIMIT 1 FOR SHARE;
 IF FOUND THEN
  IF prior.promoted_through_block<>ag.scan_from_block-1 OR (SELECT x.value->>'parent_hash' FROM jsonb_array_elements(a.manifest->'blocks') x ORDER BY (x.value->>'number')::bigint LIMIT 1)<>prior.last_block_hash THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='promotion chain gap or parent conflict'; END IF;
 ELSE
  IF ag.scan_from_block<>(SELECT min(start_block_number) FROM chain.chain_scan_cursors WHERE chain_asset_id=ag.chain_asset_id) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='first promotion does not start at trusted checkpoint'; END IF;
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(a.events->'transfers') x GROUP BY x->>'txid',x->>'event_index' HAVING count(*)>1) THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='duplicate canonical transfer event'; END IF;
 FOR e IN SELECT value FROM jsonb_array_elements(a.events->'transfers') LOOP
  IF NOT e ?& ARRAY['block_number','txid','event_index','contract','from','to','amount_atomic','from_address_canonical','to_address_canonical','transaction_status'] OR e - ARRAY['block_number','txid','event_index','contract','from','to','amount_atomic','from_address_canonical','to_address_canonical','transaction_status']::text[] <> '{}'::jsonb OR (e->>'txid')!~'^[0-9a-f]{64}$' OR (e->>'event_index')!~'^(0|[1-9][0-9]{0,9})$' OR (e->>'event_index')::numeric>2147483647 OR (e->>'block_number')!~'^[1-9][0-9]{0,17}$' OR (e->>'amount_atomic')!~'^[1-9][0-9]{0,25}$' OR (e->>'from')!~'^T[1-9A-HJ-NP-Za-km-z]{33}$' OR (e->>'to')!~'^T[1-9A-HJ-NP-Za-km-z]{33}$' OR (e->>'from_address_canonical')!~'^41[0-9a-f]{40}$' OR (e->>'to_address_canonical')!~'^41[0-9a-f]{40}$' OR e->>'transaction_status'<>'SUCCESS' OR e->>'contract'<>asset.contract_address THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid canonical transfer evidence'; END IF;
  SELECT value INTO STRICT bl FROM jsonb_array_elements(a.manifest->'blocks') WHERE (value->>'number')::bigint=(e->>'block_number')::bigint;
  IF NOT EXISTS(SELECT 1 FROM wallet.wallets w WHERE w.chain_asset_id=asset.id AND w.status='ACTIVE' AND w.address=e->>'to' AND w.address_canonical=decode(e->>'to_address_canonical','hex')) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='transfer destination is not in fenced target snapshot'; END IF;
  evidence:=public.digest(convert_to(e::text,'UTF8')||decode(bl->>'hash','hex')||a.payload_sha256||b.payload_sha256,'sha256');
  event_fp:=chain.compute_tron_usdt_transfer_event_fingerprint_v1(e->>'txid',(e->>'event_index')::integer,(e->>'block_number')::bigint,bl->>'hash',chain.parse_tron_discovery_timestamp_v3(bl->>'timestamp'),asset.contract_address_canonical,decode(e->>'from_address_canonical','hex'),decode(e->>'to_address_canonical','hex'),(e->>'amount_atomic')::numeric);
  SELECT * INTO tx FROM chain.blockchain_transactions WHERE network='TRON' AND txid=e->>'txid' AND event_index=(e->>'event_index')::integer FOR UPDATE;
  IF FOUND THEN
   IF tx.chain_asset_id<>asset.id OR tx.block_number<>(e->>'block_number')::bigint OR tx.block_hash<>bl->>'hash' OR tx.token_contract<>asset.contract_address OR tx.from_address<>e->>'from' OR tx.to_address<>e->>'to' OR tx.from_address_canonical<>decode(e->>'from_address_canonical','hex') OR tx.to_address_canonical<>decode(e->>'to_address_canonical','hex') OR tx.amount_atomic<>(e->>'amount_atomic')::numeric OR tx.transaction_status<>'SUCCESS' OR tx.canonical_evidence_digest_sha256 IS DISTINCT FROM evidence THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='existing chain transaction conflicts with promotion evidence'; END IF;
   existing:=existing+1;
  ELSE
   INSERT INTO chain.blockchain_transactions(network,chain_asset_id,txid,event_index,block_number,block_hash,token_contract,from_address,to_address,from_address_canonical,to_address_canonical,amount,amount_atomic,transaction_status,confirmation_status,finality_status,match_status,block_timestamp,raw_payload,discovery_contract_version,discovery_provider_group_id,discovery_provider_group_config_version,discovery_provider_id,discovery_provider_config_version,discovery_endpoint_id,discovery_endpoint_config_version,discovery_event_fingerprint_sha256,raw_response_digest_sha256,canonical_evidence_digest_sha256,first_seen_at,created_at,last_seen_at)
   SELECT 'TRON',asset.id,e->>'txid',(e->>'event_index')::integer,(e->>'block_number')::bigint,bl->>'hash',asset.contract_address,e->>'from',e->>'to',decode(e->>'from_address_canonical','hex'),decode(e->>'to_address_canonical','hex'),(e->>'amount_atomic')::numeric/power(10::numeric,asset.decimals),(e->>'amount_atomic')::numeric,'SUCCESS','OBSERVED','PENDING','UNMATCHED',chain.parse_tron_discovery_timestamp_v3(bl->>'timestamp'),jsonb_build_object('discovery_contract_version',3,'aggregation_id',ag.id),3,wa.provider_group_id,wa.provider_group_config_version,wa.provider_id,wa.provider_config_version,wa.endpoint_id,wa.endpoint_config_version,event_fp,NULL,evidence,statement_timestamp(),statement_timestamp(),statement_timestamp()
   FROM chain.chain_discovery_windows_v3 wa WHERE wa.id=a.window_id RETURNING * INTO tx;
   inserted:=inserted+1;
  END IF;
  INSERT INTO chain.chain_finality_probe_states(blockchain_transaction_id,provider_group_id,policy_version,provider_group_config_version,probe_status,next_probe_at,updated_at) SELECT tx.id,g.id,policy.policy_version,g.config_version,'READY',clock_timestamp(),clock_timestamp() FROM chain.chain_provider_groups g WHERE g.network='TRON' AND g.chain_id='mainnet' AND g.status='ACTIVE' AND EXISTS(SELECT 1 FROM chain.chain_providers cp JOIN chain.chain_provider_endpoints ce ON ce.provider_id=cp.id WHERE cp.provider_group_id=g.id AND cp.status='ACTIVE' AND cp.purpose IN('FINALITY','BOTH') AND ce.status='ACTIVE') ON CONFLICT DO NOTHING;
  INSERT INTO chain.chain_discovery_transaction_provenance_v1(blockchain_transaction_id,aggregation_id,source_a_observation_id,source_b_observation_id,canonical_evidence_sha256) VALUES(tx.id,ag.id,a.id,b.id,evidence) ON CONFLICT(blockchain_transaction_id) DO NOTHING;
  IF NOT EXISTS(SELECT 1 FROM chain.chain_discovery_transaction_provenance_v1 q WHERE q.blockchain_transaction_id=tx.id AND q.aggregation_id=ag.id AND q.source_a_observation_id=a.id AND q.source_b_observation_id=b.id AND q.canonical_evidence_sha256=evidence) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='transaction provenance conflict'; END IF;
 END LOOP;
 UPDATE chain.chain_discovery_promotions_v1 SET status='PROMOTED',promoted_count=inserted+existing,promoted_through_block=ag.scan_through_block,first_block_hash=first_hash,last_block_hash=last_hash,result_sha256=public.digest(ag.result_sha256||int8send(inserted)||int8send(existing),'sha256'),promoted_at=clock_timestamp() WHERE id=p.id;
 RETURN QUERY SELECT 'PROMOTED',inserted,existing,ag.scan_through_block;
 EXCEPTION WHEN data_exception OR object_not_in_prerequisite_state THEN
  UPDATE chain.chain_discovery_promotions_v1 SET status='BLOCKED',blocked_reason_code='INVALID_OR_CONFLICTING_EVIDENCE',blocked_evidence_sha256=public.digest(convert_to(p_promotion_id::text||':'||SQLSTATE,'UTF8'),'sha256'),lease_expires_at=clock_timestamp() WHERE id=p_promotion_id AND lease_owner=p_owner AND lease_generation=p_generation AND status='LEASED';
  IF NOT FOUND THEN RAISE; END IF;
  RETURN QUERY SELECT 'BLOCKED',0::bigint,0::bigint,NULL::bigint;
 END;
END $$;

REVOKE ALL ON chain.chain_discovery_promoter_bindings_v1,chain.chain_discovery_promotions_v1,chain.chain_discovery_transaction_provenance_v1 FROM PUBLIC,w2cpay_discovery_promoter,w2cpay_discovery_aggregator,w2cpay_discovery_collector,w2cpay_api,w2cpay_worker,w2cpay_watcher;
GRANT SELECT ON chain.chain_discovery_promoter_bindings_v1,chain.chain_discovery_promotions_v1,chain.chain_discovery_transaction_provenance_v1 TO w2cpay_backup;
REVOKE ALL ON FUNCTION chain.assert_discovery_promoter_identity_v1(),chain.reject_discovery_promotion_fact_mutation_v1(),chain.parse_tron_discovery_timestamp_v3(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION chain.claim_tron_discovery_promotion_v1(uuid,integer),chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint) TO w2cpay_discovery_promoter;
GRANT USAGE ON SCHEMA chain TO w2cpay_discovery_promoter;

RESET ROLE;
COMMIT;
