BEGIN;

DO $do$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='w2cpay_discovery_collector') THEN CREATE ROLE w2cpay_discovery_collector NOLOGIN; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='w2cpay_discovery_aggregator') THEN CREATE ROLE w2cpay_discovery_aggregator NOLOGIN; END IF;
END $do$;

SET ROLE w2cpay_table_owner;

CREATE TABLE chain.chain_discovery_collector_bindings_v3(
 login_role_name name PRIMARY KEY, collector_slot varchar(1) NOT NULL UNIQUE CHECK(collector_slot IN('A','B')),
 provider_group_id uuid NOT NULL UNIQUE REFERENCES chain.chain_provider_groups(id) ON DELETE RESTRICT,
 provider_manifest_id uuid NOT NULL UNIQUE REFERENCES chain.chain_provider_manifests(id) ON DELETE RESTRICT,
 collector_identity_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(collector_identity_sha256)=32),
 credential_fingerprint_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(credential_fingerprint_sha256)=32),
 deployment_control_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(deployment_control_sha256)=32),
 status varchar(16) NOT NULL CHECK(status IN('ACTIVE','DISABLED','REVOKED')),
 created_at timestamptz NOT NULL DEFAULT statement_timestamp(), updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 CHECK(updated_at>=created_at)
);

CREATE TABLE chain.chain_discovery_windows_v3(
 id uuid PRIMARY KEY DEFAULT infra.uuid_v7(), chain_asset_id uuid NOT NULL REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
 provider_group_id uuid NOT NULL REFERENCES chain.chain_provider_groups(id) ON DELETE RESTRICT,
 provider_manifest_id uuid NOT NULL REFERENCES chain.chain_provider_manifests(id) ON DELETE RESTRICT,
 provider_group_config_version integer NOT NULL CHECK(provider_group_config_version>=1),
 provider_id uuid NOT NULL REFERENCES chain.chain_providers(id) ON DELETE RESTRICT,
 provider_config_version integer NOT NULL CHECK(provider_config_version>=1),
 endpoint_id uuid NOT NULL REFERENCES chain.chain_provider_endpoints(id) ON DELETE RESTRICT,
 endpoint_config_version integer NOT NULL CHECK(endpoint_config_version>=1),
 endpoint_credential_fingerprint_sha256 bytea CHECK(endpoint_credential_fingerprint_sha256 IS NULL OR octet_length(endpoint_credential_fingerprint_sha256)=32),
 collector_login_role name NOT NULL, scan_from_block bigint NOT NULL CHECK(scan_from_block>=0), scan_through_block bigint NOT NULL,
 lease_owner uuid NOT NULL, lease_generation bigint NOT NULL DEFAULT 1, lease_expires_at timestamptz NOT NULL,
 target_count bigint NOT NULL, target_fingerprint_sha256 bytea NOT NULL CHECK(octet_length(target_fingerprint_sha256)=32),
 status varchar(16) NOT NULL CHECK(status IN('LEASED','SUBMITTED','FAILED','AGGREGATED','QUARANTINED')),
 next_retry_at timestamptz, created_at timestamptz NOT NULL DEFAULT statement_timestamp(), updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 UNIQUE(chain_asset_id,provider_group_id,scan_from_block,scan_through_block), CHECK(scan_through_block>=scan_from_block)
);

CREATE TABLE chain.chain_discovery_observations_v3(
 id uuid PRIMARY KEY DEFAULT infra.uuid_v7(), window_id uuid NOT NULL UNIQUE REFERENCES chain.chain_discovery_windows_v3(id) ON DELETE RESTRICT,
 chain_asset_id uuid NOT NULL REFERENCES chain.chain_assets(id) ON DELETE RESTRICT, provider_group_id uuid NOT NULL REFERENCES chain.chain_provider_groups(id) ON DELETE RESTRICT,
 provider_manifest_id uuid NOT NULL REFERENCES chain.chain_provider_manifests(id) ON DELETE RESTRICT, collector_login_role name NOT NULL,
 scan_from_block bigint NOT NULL, scan_through_block bigint NOT NULL, manifest jsonb NOT NULL, events jsonb NOT NULL,
 payload_sha256 bytea NOT NULL CHECK(octet_length(payload_sha256)=32), observed_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 UNIQUE(chain_asset_id,provider_group_id,scan_from_block,scan_through_block), UNIQUE(provider_group_id,payload_sha256), CHECK(jsonb_typeof(manifest)='object' AND jsonb_typeof(events)='object' AND jsonb_typeof(manifest->'blocks')='array' AND jsonb_typeof(events->'transfers')='array')
);

CREATE TABLE chain.chain_discovery_aggregations_v3(
 id uuid PRIMARY KEY DEFAULT infra.uuid_v7(), chain_asset_id uuid NOT NULL REFERENCES chain.chain_assets(id) ON DELETE RESTRICT,
 scan_from_block bigint NOT NULL, scan_through_block bigint NOT NULL,
 source_a_observation_id uuid NOT NULL UNIQUE REFERENCES chain.chain_discovery_observations_v3(id) ON DELETE RESTRICT,
 source_b_observation_id uuid NOT NULL UNIQUE REFERENCES chain.chain_discovery_observations_v3(id) ON DELETE RESTRICT,
 lease_owner uuid NOT NULL, lease_generation bigint NOT NULL DEFAULT 1, lease_expires_at timestamptz NOT NULL,
 status varchar(16) NOT NULL CHECK(status IN('LEASED','COMMITTED','CONFLICT')),
 result_sha256 bytea, created_at timestamptz NOT NULL DEFAULT statement_timestamp(), committed_at timestamptz,
 UNIQUE(chain_asset_id,scan_from_block,scan_through_block), CHECK(source_a_observation_id<>source_b_observation_id)
);
CREATE TABLE chain.chain_discovery_aggregator_bindings_v3(login_role_name name PRIMARY KEY,aggregator_identity_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(aggregator_identity_sha256)=32),deployment_control_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(deployment_control_sha256)=32),created_at timestamptz NOT NULL DEFAULT statement_timestamp());

CREATE FUNCTION chain.reject_discovery_v3_identity_mutation() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP IN('DELETE','TRUNCATE') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery identity history is immutable'; END IF;
 IF NEW.login_role_name IS DISTINCT FROM OLD.login_role_name OR NEW.collector_slot IS DISTINCT FROM OLD.collector_slot OR NEW.provider_group_id IS DISTINCT FROM OLD.provider_group_id OR NEW.provider_manifest_id IS DISTINCT FROM OLD.provider_manifest_id OR NEW.collector_identity_sha256 IS DISTINCT FROM OLD.collector_identity_sha256 OR NEW.credential_fingerprint_sha256 IS DISTINCT FROM OLD.credential_fingerprint_sha256 OR NEW.deployment_control_sha256 IS DISTINCT FROM OLD.deployment_control_sha256 OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery collector identity cannot be rebound'; END IF;
 IF (OLD.status='DISABLED' AND NEW.status='ACTIVE') OR (OLD.status='REVOKED' AND NEW.status<>'REVOKED') THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='discovery collector cannot be reactivated'; END IF;
 IF NEW.updated_at<=OLD.updated_at AND NEW.status IS DISTINCT FROM OLD.status THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='non-monotonic binding update'; END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION chain.assert_tron_discovery_collector_runtime_v3(p_expected_slot varchar) RETURNS TABLE(result_login_role_name text,result_slot varchar)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$ DECLARE b chain.chain_discovery_collector_bindings_v3; BEGIN b:=chain.assert_discovery_collector_identity_v3(); IF p_expected_slot NOT IN('A','B') OR b.collector_slot<>p_expected_slot THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery collector slot mismatch'; END IF; RETURN QUERY SELECT session_user::text,b.collector_slot; END $$;
CREATE TRIGGER discovery_v3_binding_history BEFORE UPDATE OR DELETE ON chain.chain_discovery_collector_bindings_v3 FOR EACH ROW EXECUTE FUNCTION chain.reject_discovery_v3_identity_mutation();
CREATE TRIGGER discovery_v3_binding_no_truncate BEFORE TRUNCATE ON chain.chain_discovery_collector_bindings_v3 FOR EACH STATEMENT EXECUTE FUNCTION chain.reject_discovery_v3_identity_mutation();

CREATE FUNCTION chain.reject_discovery_v3_fact_mutation() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ BEGIN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery observation is immutable'; END $$;
CREATE FUNCTION chain.enforce_discovery_v3_snapshot_fence() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,wallet,pg_temp AS $$
DECLARE w chain.chain_discovery_windows_v3%ROWTYPE; tc bigint; tf bytea; wa chain.chain_discovery_windows_v3%ROWTYPE; wb chain.chain_discovery_windows_v3%ROWTYPE;
BEGIN
 IF TG_TABLE_NAME='chain_discovery_observations_v3' THEN
  SELECT * INTO STRICT w FROM chain.chain_discovery_windows_v3 WHERE id=NEW.window_id;
  SELECT count(*),public.digest(coalesce(string_agg(id::text||':'||version::text,',' ORDER BY id),''),'sha256') INTO tc,tf FROM wallet.wallets WHERE chain_asset_id=w.chain_asset_id AND status='ACTIVE';
  IF tc<>w.target_count OR tf<>w.target_fingerprint_sha256 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='discovery target snapshot changed before submit'; END IF;
 ELSE
  SELECT ww.* INTO STRICT wa FROM chain.chain_discovery_observations_v3 o JOIN chain.chain_discovery_windows_v3 ww ON ww.id=o.window_id WHERE o.id=NEW.source_a_observation_id;
  SELECT ww.* INTO STRICT wb FROM chain.chain_discovery_observations_v3 o JOIN chain.chain_discovery_windows_v3 ww ON ww.id=o.window_id WHERE o.id=NEW.source_b_observation_id;
  IF wa.target_count<>wb.target_count OR wa.target_fingerprint_sha256<>wb.target_fingerprint_sha256 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='independent observations used different target snapshots'; END IF;
 END IF; RETURN NEW;
END $$;
CREATE TRIGGER discovery_v3_observation_immutable BEFORE UPDATE OR DELETE ON chain.chain_discovery_observations_v3 FOR EACH ROW EXECUTE FUNCTION chain.reject_discovery_v3_fact_mutation();
CREATE TRIGGER discovery_v3_observation_no_truncate BEFORE TRUNCATE ON chain.chain_discovery_observations_v3 FOR EACH STATEMENT EXECUTE FUNCTION chain.reject_discovery_v3_fact_mutation();
CREATE TRIGGER discovery_v3_observation_snapshot BEFORE INSERT ON chain.chain_discovery_observations_v3 FOR EACH ROW EXECUTE FUNCTION chain.enforce_discovery_v3_snapshot_fence();
CREATE TRIGGER discovery_v3_aggregation_snapshot BEFORE INSERT ON chain.chain_discovery_aggregations_v3 FOR EACH ROW EXECUTE FUNCTION chain.enforce_discovery_v3_snapshot_fence();
CREATE TRIGGER discovery_v3_aggregator_binding_immutable BEFORE UPDATE OR DELETE ON chain.chain_discovery_aggregator_bindings_v3 FOR EACH ROW EXECUTE FUNCTION chain.reject_discovery_v3_fact_mutation();
CREATE TRIGGER discovery_v3_aggregator_binding_no_truncate BEFORE TRUNCATE ON chain.chain_discovery_aggregator_bindings_v3 FOR EACH STATEMENT EXECUTE FUNCTION chain.reject_discovery_v3_fact_mutation();

CREATE FUNCTION chain.assert_discovery_collector_identity_v3() RETURNS chain.chain_discovery_collector_bindings_v3 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$
DECLARE b chain.chain_discovery_collector_bindings_v3;
BEGIN
 IF NOT pg_has_role(session_user,'w2cpay_discovery_collector','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery collector runtime role required'; END IF;
 SELECT x.* INTO b FROM chain.chain_discovery_collector_bindings_v3 x JOIN chain.chain_provider_manifests m ON m.id=x.provider_manifest_id AND m.provider_group_id=x.provider_group_id LEFT JOIN chain.chain_provider_manifest_revocations r ON r.provider_manifest_id=m.id WHERE x.login_role_name=session_user AND x.status='ACTIVE' AND r.provider_manifest_id IS NULL AND m.approved_at<=statement_timestamp() AND m.valid_until>statement_timestamp();
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unverified discovery collector identity'; END IF; RETURN b;
END $$;

CREATE FUNCTION chain.list_tron_discovery_targets_v3(p_window_id uuid,p_lease_owner uuid,p_lease_generation bigint) RETURNS TABLE(result_wallet_id uuid,result_address varchar,result_address_canonical bytea,result_wallet_version bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,wallet,pg_temp AS $$ DECLARE b chain.chain_discovery_collector_bindings_v3; w chain.chain_discovery_windows_v3%ROWTYPE; BEGIN b:=chain.assert_discovery_collector_identity_v3(); SELECT * INTO STRICT w FROM chain.chain_discovery_windows_v3 WHERE id=p_window_id AND provider_group_id=b.provider_group_id AND collector_login_role=session_user AND lease_owner=p_lease_owner AND lease_generation=p_lease_generation AND status='LEASED' AND lease_expires_at>clock_timestamp(); RETURN QUERY SELECT id,address,address_canonical,version FROM wallet.wallets WHERE chain_asset_id=w.chain_asset_id AND status='ACTIVE' ORDER BY id; END $$;

CREATE FUNCTION chain.fail_tron_discovery_window_v3(p_window_id uuid,p_lease_owner uuid,p_lease_generation bigint,p_error_code varchar,p_error_detail_sha256 bytea) RETURNS TABLE(result_status text,result_next_retry_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$ DECLARE b chain.chain_discovery_collector_bindings_v3; nr timestamptz:=clock_timestamp()+interval '30 seconds'; BEGIN b:=chain.assert_discovery_collector_identity_v3(); IF p_error_code!~'^[A-Z0-9_.:-]{1,64}$' OR octet_length(p_error_detail_sha256)<>32 THEN RAISE EXCEPTION USING ERRCODE='22023'; END IF; UPDATE chain.chain_discovery_windows_v3 SET status='FAILED',next_retry_at=nr,lease_expires_at=clock_timestamp(),updated_at=clock_timestamp() WHERE id=p_window_id AND provider_group_id=b.provider_group_id AND collector_login_role=session_user AND lease_owner=p_lease_owner AND lease_generation=p_lease_generation AND status='LEASED'; IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='exact collector lease required'; END IF; RETURN QUERY SELECT 'FAILED',nr; END $$;

CREATE FUNCTION chain.claim_tron_discovery_window_v3(p_scanner_name varchar,p_lease_owner uuid,p_lease_seconds integer,p_requested_block_count integer)
RETURNS TABLE(result_status text,result_window_id uuid,result_chain_asset_id uuid,result_lease_generation bigint,result_scan_from_block bigint,result_scan_through_block bigint,result_provider_group_id uuid,result_provider_group_config_version integer,result_provider_id uuid,result_provider_config_version integer,result_endpoint_id uuid,result_endpoint_config_version integer,result_endpoint_url text,result_connect_timeout_ms integer,result_request_timeout_ms integer,result_max_response_bytes integer,result_max_redirects smallint,result_auth_scheme varchar,result_credential_secret_ref text,result_credential_fingerprint_sha256 bytea,result_expected_network_identity varchar,result_target_count bigint,result_target_fingerprint_sha256 bytea,result_lease_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,wallet,pg_temp AS $$
DECLARE b chain.chain_discovery_collector_bindings_v3; a chain.chain_assets%ROWTYPE; w chain.chain_discovery_windows_v3%ROWTYPE; p record; tc bigint; tf bytea; start_block bigint;
BEGIN
 b:=chain.assert_discovery_collector_identity_v3();
 IF p_scanner_name<>'TRON_USDT_INDEPENDENT_V3' OR p_lease_seconds NOT BETWEEN 5 AND 300 OR p_requested_block_count NOT BETWEEN 1 AND 1000 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid discovery claim'; END IF;
 SELECT * INTO STRICT a FROM chain.chain_assets WHERE network='TRON' AND chain_id='mainnet' AND asset_code='USDT' AND token_standard='TRC20' AND contract_address='TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t' AND status='ACTIVE';
 SELECT g.config_version group_version,pr.id provider_id,pr.config_version provider_version,e.id endpoint_id,e.config_version endpoint_version,format('https://%s:%s%s',e.host,e.port,e.base_path) endpoint_url,e.connect_timeout_ms,e.request_timeout_ms,e.max_response_bytes,e.max_redirects,e.auth_scheme,e.credential_secret_ref,e.credential_fingerprint_sha256,g.expected_network_identity INTO STRICT p FROM chain.chain_provider_groups g JOIN chain.chain_providers pr ON pr.provider_group_id=g.id AND pr.status='ACTIVE' AND pr.purpose IN('DISCOVERY','BOTH') JOIN chain.chain_provider_endpoints e ON e.provider_id=pr.id AND e.status='ACTIVE' AND e.auth_scheme='NONE' AND e.credential_secret_ref IS NULL AND e.credential_fingerprint_sha256 IS NULL WHERE g.id=b.provider_group_id ORDER BY pr.priority DESC,e.priority DESC LIMIT 1;
 SELECT count(*),public.digest(coalesce(string_agg(id::text||':'||version::text,',' ORDER BY id),''),'sha256') INTO tc,tf FROM wallet.wallets WHERE chain_asset_id=a.id AND status='ACTIVE';
 SELECT coalesce(max(scan_through_block)+1,(SELECT min(start_block_number) FROM chain.chain_scan_cursors WHERE chain_asset_id=a.id)) INTO start_block FROM chain.chain_discovery_windows_v3 WHERE chain_asset_id=a.id AND provider_group_id=b.provider_group_id AND status IN('SUBMITTED','AGGREGATED');
 IF start_block IS NULL OR start_block<1 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='trusted discovery start block is not configured'; END IF;
 INSERT INTO chain.chain_discovery_windows_v3(chain_asset_id,provider_group_id,provider_manifest_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,endpoint_credential_fingerprint_sha256,collector_login_role,scan_from_block,scan_through_block,lease_owner,lease_expires_at,target_count,target_fingerprint_sha256,status)
 VALUES(a.id,b.provider_group_id,b.provider_manifest_id,p.group_version,p.provider_id,p.provider_version,p.endpoint_id,p.endpoint_version,p.credential_fingerprint_sha256,session_user,start_block,start_block+p_requested_block_count-1,p_lease_owner,clock_timestamp()+make_interval(secs=>p_lease_seconds),tc,tf,'LEASED')
 ON CONFLICT(chain_asset_id,provider_group_id,scan_from_block,scan_through_block) DO UPDATE SET lease_owner=EXCLUDED.lease_owner,lease_generation=chain.chain_discovery_windows_v3.lease_generation+1,lease_expires_at=EXCLUDED.lease_expires_at,updated_at=clock_timestamp() WHERE chain.chain_discovery_windows_v3.status IN('LEASED','FAILED') AND chain.chain_discovery_windows_v3.lease_expires_at<=clock_timestamp() AND (chain.chain_discovery_windows_v3.next_retry_at IS NULL OR chain.chain_discovery_windows_v3.next_retry_at<=clock_timestamp()) RETURNING * INTO w;
 IF w.id IS NULL THEN RETURN; END IF;
 RETURN QUERY SELECT 'CLAIMED',w.id,a.id,w.lease_generation,w.scan_from_block,w.scan_through_block,b.provider_group_id,p.group_version,p.provider_id,p.provider_version,p.endpoint_id,p.endpoint_version,p.endpoint_url,p.connect_timeout_ms,p.request_timeout_ms,p.max_response_bytes,p.max_redirects,p.auth_scheme,p.credential_secret_ref,p.credential_fingerprint_sha256,p.expected_network_identity,tc,tf,w.lease_expires_at;
END $$;

CREATE FUNCTION chain.submit_tron_discovery_observation_v3(p_window_id uuid,p_lease_owner uuid,p_lease_generation bigint,p_manifest jsonb,p_events jsonb,p_observed_at timestamptz) RETURNS TABLE(result_observation_id uuid,result_status text,result_provider_group_id uuid,result_scan_from_block bigint,result_scan_through_block bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$
DECLARE b chain.chain_discovery_collector_bindings_v3; w chain.chain_discovery_windows_v3%ROWTYPE; oid uuid; computed bytea; block_count bigint;
BEGIN
 b:=chain.assert_discovery_collector_identity_v3();
 IF jsonb_typeof(p_manifest)<>'object' OR jsonb_typeof(p_events)<>'object' OR jsonb_typeof(p_manifest->'blocks')<>'array' OR jsonb_typeof(p_events->'transfers')<>'array' OR p_observed_at>clock_timestamp()+interval '1 minute' THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid discovery observation'; END IF;
 SELECT * INTO STRICT w FROM chain.chain_discovery_windows_v3 WHERE id=p_window_id AND provider_group_id=b.provider_group_id AND provider_manifest_id=b.provider_manifest_id AND collector_login_role=session_user AND lease_owner=p_lease_owner AND lease_generation=p_lease_generation AND status='LEASED' AND lease_expires_at>clock_timestamp() FOR UPDATE;
 IF NOT EXISTS(SELECT 1 FROM chain.chain_provider_groups g JOIN chain.chain_providers p ON p.id=w.provider_id AND p.provider_group_id=g.id JOIN chain.chain_provider_endpoints e ON e.id=w.endpoint_id AND e.provider_id=p.id WHERE g.id=w.provider_group_id AND g.config_version=w.provider_group_config_version AND g.status='ACTIVE' AND p.config_version=w.provider_config_version AND p.status='ACTIVE' AND e.config_version=w.endpoint_config_version AND e.status='ACTIVE' AND e.auth_scheme='NONE' AND e.credential_secret_ref IS NULL AND e.credential_fingerprint_sha256 IS NOT DISTINCT FROM w.endpoint_credential_fingerprint_sha256) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='discovery provider snapshot changed before submit'; END IF;
 IF (p_manifest->>'scan_from_block')::bigint<>w.scan_from_block OR (p_manifest->>'scan_through_block')::bigint<>w.scan_through_block THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='canonical observation window mismatch'; END IF;
 SELECT count(DISTINCT (x->>'number')::bigint) INTO block_count FROM jsonb_array_elements(p_manifest->'blocks') x WHERE (x->>'number')~'^[0-9]+$' AND (x->>'number')::bigint BETWEEN w.scan_from_block AND w.scan_through_block;
 IF block_count<>w.scan_through_block-w.scan_from_block+1 OR jsonb_array_length(p_manifest->'blocks')<>block_count THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='canonical block manifest is incomplete'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_events->'transfers') e WHERE (e->>'block_number')!~'^[0-9]+$' OR (e->>'block_number')::bigint NOT BETWEEN w.scan_from_block AND w.scan_through_block) THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='canonical transfer outside window'; END IF;
 computed:=public.digest(convert_to(p_manifest::text,'UTF8')||decode('00','hex')||convert_to(p_events::text,'UTF8'),'sha256');
 INSERT INTO chain.chain_discovery_observations_v3(window_id,chain_asset_id,provider_group_id,provider_manifest_id,collector_login_role,scan_from_block,scan_through_block,manifest,events,payload_sha256,observed_at) VALUES(w.id,w.chain_asset_id,b.provider_group_id,b.provider_manifest_id,session_user,w.scan_from_block,w.scan_through_block,p_manifest,p_events,computed,p_observed_at) RETURNING id INTO oid;
 UPDATE chain.chain_discovery_windows_v3 SET status='SUBMITTED',updated_at=clock_timestamp() WHERE id=w.id;
 RETURN QUERY SELECT oid,'SUBMITTED',b.provider_group_id,w.scan_from_block,w.scan_through_block;
END $$;

CREATE FUNCTION chain.assert_discovery_aggregator_identity_v3() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$
BEGIN
 IF NOT pg_has_role(session_user,'w2cpay_discovery_aggregator','MEMBER') OR NOT EXISTS(SELECT 1 FROM chain.chain_discovery_aggregator_bindings_v3 WHERE login_role_name=session_user) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unverified secretless discovery aggregator identity';
 END IF;
END $$;

CREATE FUNCTION chain.claim_tron_discovery_aggregation_v3(p_aggregator_id uuid,p_lease_seconds integer) RETURNS TABLE(result_aggregation_id uuid,result_chain_asset_id uuid,result_scan_from_block bigint,result_scan_through_block bigint,result_source_a_observation_id uuid,result_source_b_observation_id uuid,result_lease_generation bigint,result_lease_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$
DECLARE ag chain.chain_discovery_aggregations_v3%ROWTYPE; x record;
BEGIN
 PERFORM chain.assert_discovery_aggregator_identity_v3();
 IF p_lease_seconds NOT BETWEEN 5 AND 300 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid aggregation lease'; END IF;
 SELECT * INTO ag FROM chain.chain_discovery_aggregations_v3 WHERE status='LEASED' AND lease_expires_at<=clock_timestamp() ORDER BY scan_from_block FOR UPDATE SKIP LOCKED LIMIT 1;
 IF FOUND THEN
  UPDATE chain.chain_discovery_aggregations_v3 SET lease_owner=p_aggregator_id,lease_generation=lease_generation+1,lease_expires_at=clock_timestamp()+make_interval(secs=>p_lease_seconds) WHERE id=ag.id RETURNING * INTO ag;
  RETURN QUERY SELECT ag.id,ag.chain_asset_id,ag.scan_from_block,ag.scan_through_block,ag.source_a_observation_id,ag.source_b_observation_id,ag.lease_generation,ag.lease_expires_at; RETURN;
 END IF;
 SELECT a.id aid,b.id bid,a.chain_asset_id,a.scan_from_block,a.scan_through_block INTO x
 FROM chain.chain_discovery_observations_v3 a JOIN chain.chain_discovery_observations_v3 b ON b.chain_asset_id=a.chain_asset_id AND b.scan_from_block=a.scan_from_block AND b.scan_through_block=a.scan_through_block AND b.provider_group_id<>a.provider_group_id
 JOIN chain.chain_provider_manifests ma ON ma.id=a.provider_manifest_id JOIN chain.chain_provider_manifests mb ON mb.id=b.provider_manifest_id AND mb.operator_identity_sha256<>ma.operator_identity_sha256 AND mb.trust_root_sha256<>ma.trust_root_sha256 AND mb.infrastructure_control_sha256<>ma.infrastructure_control_sha256
 LEFT JOIN chain.chain_provider_manifest_revocations ra ON ra.provider_manifest_id=ma.id LEFT JOIN chain.chain_provider_manifest_revocations rb ON rb.provider_manifest_id=mb.id
 LEFT JOIN chain.chain_discovery_aggregations_v3 done ON done.chain_asset_id=a.chain_asset_id AND done.scan_from_block=a.scan_from_block AND done.scan_through_block=a.scan_through_block
 WHERE a.id<b.id AND ra.provider_manifest_id IS NULL AND rb.provider_manifest_id IS NULL AND ma.valid_until>statement_timestamp() AND mb.valid_until>statement_timestamp() AND done.id IS NULL ORDER BY a.scan_from_block LIMIT 1 FOR UPDATE OF a,b SKIP LOCKED;
 IF NOT FOUND THEN RETURN; END IF;
 INSERT INTO chain.chain_discovery_aggregations_v3(chain_asset_id,scan_from_block,scan_through_block,source_a_observation_id,source_b_observation_id,lease_owner,lease_expires_at,status) VALUES(x.chain_asset_id,x.scan_from_block,x.scan_through_block,x.aid,x.bid,p_aggregator_id,clock_timestamp()+make_interval(secs=>p_lease_seconds),'LEASED') RETURNING * INTO ag;
 RETURN QUERY SELECT ag.id,ag.chain_asset_id,ag.scan_from_block,ag.scan_through_block,ag.source_a_observation_id,ag.source_b_observation_id,ag.lease_generation,ag.lease_expires_at;
END $$;

CREATE FUNCTION chain.commit_tron_discovery_aggregation_v3(p_aggregation_id uuid,p_aggregator_id uuid,p_lease_generation bigint) RETURNS TABLE(result_status text,result_transaction_count bigint,result_manual_review_count bigint,result_committed_through_block bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$
DECLARE ag chain.chain_discovery_aggregations_v3%ROWTYPE; a chain.chain_discovery_observations_v3%ROWTYPE; b chain.chain_discovery_observations_v3%ROWTYPE; ok boolean; n bigint;
BEGIN
 PERFORM chain.assert_discovery_aggregator_identity_v3();
 SELECT * INTO STRICT ag FROM chain.chain_discovery_aggregations_v3 WHERE id=p_aggregation_id AND lease_owner=p_aggregator_id AND lease_generation=p_lease_generation AND status='LEASED' AND lease_expires_at>clock_timestamp() FOR UPDATE;
 SELECT * INTO STRICT a FROM chain.chain_discovery_observations_v3 WHERE id=ag.source_a_observation_id; SELECT * INTO STRICT b FROM chain.chain_discovery_observations_v3 WHERE id=ag.source_b_observation_id;
 IF EXISTS(SELECT 1 FROM chain.chain_provider_manifests m LEFT JOIN chain.chain_provider_manifest_revocations r ON r.provider_manifest_id=m.id WHERE m.id IN(a.provider_manifest_id,b.provider_manifest_id) AND (r.provider_manifest_id IS NOT NULL OR m.valid_until<=statement_timestamp())) THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='provider manifest revoked or expired after aggregation claim'; END IF;
 ok:=(a.manifest=b.manifest AND a.events=b.events); n:=jsonb_array_length(a.events->'transfers');
 UPDATE chain.chain_discovery_aggregations_v3 SET status=CASE WHEN ok THEN 'COMMITTED' ELSE 'CONFLICT' END,result_sha256=public.digest(a.payload_sha256||b.payload_sha256,'sha256'),committed_at=clock_timestamp() WHERE id=ag.id;
 UPDATE chain.chain_discovery_windows_v3 SET status=CASE WHEN ok THEN 'AGGREGATED' ELSE 'QUARANTINED' END,updated_at=clock_timestamp() WHERE id IN(a.window_id,b.window_id);
 RETURN QUERY SELECT CASE WHEN ok THEN 'COMMITTED' ELSE 'CONFLICT' END,n,CASE WHEN ok THEN 0 ELSE 1 END::bigint,CASE WHEN ok THEN ag.scan_through_block ELSE NULL END;
END $$;

REVOKE ALL ON chain.chain_discovery_collector_bindings_v3,chain.chain_discovery_aggregator_bindings_v3,chain.chain_discovery_windows_v3,chain.chain_discovery_observations_v3,chain.chain_discovery_aggregations_v3 FROM PUBLIC,w2cpay_discovery_collector,w2cpay_discovery_aggregator,w2cpay_watcher,w2cpay_api,w2cpay_worker;
GRANT SELECT ON chain.chain_discovery_collector_bindings_v3,chain.chain_discovery_windows_v3,chain.chain_discovery_observations_v3,chain.chain_discovery_aggregations_v3 TO w2cpay_backup;
REVOKE ALL ON FUNCTION chain.assert_discovery_collector_identity_v3(),chain.assert_discovery_aggregator_identity_v3(),chain.reject_discovery_v3_identity_mutation(),chain.reject_discovery_v3_fact_mutation(),chain.enforce_discovery_v3_snapshot_fence() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION chain.assert_tron_discovery_collector_runtime_v3(varchar),chain.claim_tron_discovery_window_v3(varchar,uuid,integer,integer),chain.list_tron_discovery_targets_v3(uuid,uuid,bigint),chain.submit_tron_discovery_observation_v3(uuid,uuid,bigint,jsonb,jsonb,timestamptz),chain.fail_tron_discovery_window_v3(uuid,uuid,bigint,varchar,bytea) TO w2cpay_discovery_collector;
GRANT EXECUTE ON FUNCTION chain.claim_tron_discovery_aggregation_v3(uuid,integer),chain.commit_tron_discovery_aggregation_v3(uuid,uuid,bigint) TO w2cpay_discovery_aggregator;
GRANT USAGE ON SCHEMA chain TO w2cpay_discovery_collector,w2cpay_discovery_aggregator;

RESET ROLE;
COMMIT;
