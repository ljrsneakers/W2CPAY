BEGIN;
SET ROLE w2cpay_table_owner;

ALTER TABLE chain.chain_discovery_promotions_v1 ADD COLUMN activation_attestation_id uuid REFERENCES chain.chain_production_activation_attestations_v1(id) ON DELETE RESTRICT;
ALTER TABLE chain.chain_discovery_transaction_provenance_v1 ADD COLUMN activation_attestation_id uuid REFERENCES chain.chain_production_activation_attestations_v1(id) ON DELETE RESTRICT,
 ADD COLUMN activation_attribution varchar(16) NOT NULL DEFAULT 'AMBIGUOUS' CHECK(activation_attribution IN('EXACT','AMBIGUOUS'));
CREATE TABLE chain.chain_activation_provenance_candidates_v1(
 provenance_transaction_id uuid NOT NULL REFERENCES chain.chain_discovery_transaction_provenance_v1(blockchain_transaction_id) ON DELETE RESTRICT,
 activation_attestation_id uuid NOT NULL REFERENCES chain.chain_production_activation_attestations_v1(id) ON DELETE RESTRICT,
 candidate_reason varchar(32) NOT NULL CHECK(candidate_reason IN('HISTORICAL_PAIR_TIME_OVERLAP','LIVE_COMMIT_EXACT')),
 created_at timestamptz NOT NULL DEFAULT statement_timestamp(),PRIMARY KEY(provenance_transaction_id,activation_attestation_id)
);

DROP FUNCTION chain.assert_activation_pair_for_money_path_v1(uuid,uuid,uuid,uuid);
CREATE FUNCTION chain.assert_activation_pair_for_money_path_v1(p_group_a uuid,p_manifest_a uuid,p_group_b uuid,p_manifest_b uuid) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$DECLARE aid uuid;bid uuid;cnt integer;BEGIN
 aid:=chain.assert_independent_discovery_activation_v1(p_group_a,p_manifest_a);bid:=chain.assert_independent_discovery_activation_v1(p_group_b,p_manifest_b);IF aid<>bid THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='money-path sources do not share one active activation';END IF;
 SELECT count(*),(array_agg(a.id ORDER BY a.id))[1] INTO cnt,aid FROM chain.chain_production_activation_attestations_v1 a JOIN chain.chain_activation_requests_v1 r ON r.id=a.request_id AND r.status='ATTESTED' LEFT JOIN chain.chain_production_activation_revocations_v1 rv ON rv.attestation_id=a.id
 WHERE rv.id IS NULL AND statement_timestamp() BETWEEN a.valid_from AND a.valid_until AND a.provider_group_a_id=p_group_a AND a.provider_manifest_a_id=p_manifest_a AND a.provider_group_b_id=p_group_b AND a.provider_manifest_b_id=p_manifest_b;
 IF cnt<>1 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE=CASE WHEN cnt=0 THEN 'active production activation required' ELSE 'ambiguous overlapping production activations' END;END IF;RETURN aid;END$$;

CREATE FUNCTION chain.bind_live_activation_provenance_v1() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$DECLARE ag chain.chain_discovery_aggregations_v3%ROWTYPE;oa chain.chain_discovery_observations_v3%ROWTYPE;ob chain.chain_discovery_observations_v3%ROWTYPE;aid uuid;BEGIN
 SELECT * INTO STRICT ag FROM chain.chain_discovery_aggregations_v3 WHERE id=NEW.aggregation_id;SELECT * INTO STRICT oa FROM chain.chain_discovery_observations_v3 WHERE id=NEW.source_a_observation_id;SELECT * INTO STRICT ob FROM chain.chain_discovery_observations_v3 WHERE id=NEW.source_b_observation_id;
 aid:=chain.assert_activation_pair_for_money_path_v1(oa.provider_group_id,oa.provider_manifest_id,ob.provider_group_id,ob.provider_manifest_id);NEW.activation_attestation_id:=aid;NEW.activation_attribution:='EXACT';RETURN NEW;END$$;
CREATE TRIGGER bind_live_activation_provenance BEFORE INSERT ON chain.chain_discovery_transaction_provenance_v1 FOR EACH ROW EXECUTE FUNCTION chain.bind_live_activation_provenance_v1();
CREATE FUNCTION chain.bind_live_promotion_activation_v1() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,chain,pg_temp AS $$DECLARE ag chain.chain_discovery_aggregations_v3%ROWTYPE;oa chain.chain_discovery_observations_v3%ROWTYPE;ob chain.chain_discovery_observations_v3%ROWTYPE;BEGIN
 IF NEW.status='PROMOTED' AND OLD.status<>'PROMOTED' THEN SELECT * INTO STRICT ag FROM chain.chain_discovery_aggregations_v3 WHERE id=NEW.aggregation_id;SELECT * INTO STRICT oa FROM chain.chain_discovery_observations_v3 WHERE id=ag.source_a_observation_id;SELECT * INTO STRICT ob FROM chain.chain_discovery_observations_v3 WHERE id=ag.source_b_observation_id;NEW.activation_attestation_id:=chain.assert_activation_pair_for_money_path_v1(oa.provider_group_id,oa.provider_manifest_id,ob.provider_group_id,ob.provider_manifest_id);END IF;RETURN NEW;END$$;
CREATE TRIGGER bind_live_promotion_activation BEFORE UPDATE OF status ON chain.chain_discovery_promotions_v1 FOR EACH ROW EXECUTE FUNCTION chain.bind_live_promotion_activation_v1();

-- Historical candidates are evidence, not invented attribution. Zero or many remain AMBIGUOUS.
INSERT INTO chain.chain_activation_provenance_candidates_v1(provenance_transaction_id,activation_attestation_id,candidate_reason)
SELECT p.blockchain_transaction_id,a.id,'HISTORICAL_PAIR_TIME_OVERLAP' FROM chain.chain_discovery_transaction_provenance_v1 p JOIN chain.chain_discovery_observations_v3 oa ON oa.id=p.source_a_observation_id JOIN chain.chain_discovery_observations_v3 ob ON ob.id=p.source_b_observation_id JOIN chain.blockchain_transactions t ON t.id=p.blockchain_transaction_id JOIN chain.chain_production_activation_attestations_v1 a ON a.provider_group_a_id=oa.provider_group_id AND a.provider_manifest_a_id=oa.provider_manifest_id AND a.provider_group_b_id=ob.provider_group_id AND a.provider_manifest_b_id=ob.provider_manifest_id AND t.block_timestamp BETWEEN a.valid_from AND a.valid_until;
ALTER TABLE chain.chain_discovery_transaction_provenance_v1 ADD CONSTRAINT ck_activation_attribution_exact CHECK((activation_attribution='EXACT' AND activation_attestation_id IS NOT NULL) OR (activation_attribution='AMBIGUOUS' AND activation_attestation_id IS NULL));
CREATE FUNCTION chain.guard_activation_provenance_candidate_v1() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$BEGIN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='activation provenance candidate is immutable';END$$;
CREATE TRIGGER activation_candidate_immutable BEFORE UPDATE OR DELETE ON chain.chain_activation_provenance_candidates_v1 FOR EACH ROW EXECUTE FUNCTION chain.guard_activation_provenance_candidate_v1();CREATE TRIGGER activation_candidate_no_truncate BEFORE TRUNCATE ON chain.chain_activation_provenance_candidates_v1 FOR EACH STATEMENT EXECUTE FUNCTION chain.guard_activation_provenance_candidate_v1();
REVOKE ALL ON chain.chain_activation_provenance_candidates_v1 FROM PUBLIC,w2cpay_api,w2cpay_worker,w2cpay_watcher,w2cpay_discovery_promoter;GRANT SELECT ON chain.chain_activation_provenance_candidates_v1 TO w2cpay_backup;REVOKE ALL ON FUNCTION chain.bind_live_activation_provenance_v1(),chain.bind_live_promotion_activation_v1(),chain.assert_activation_pair_for_money_path_v1(uuid,uuid,uuid,uuid) FROM PUBLIC;
RESET ROLE;COMMIT;
