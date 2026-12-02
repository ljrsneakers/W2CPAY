\set ON_ERROR_STOP on
\set sql049_continue 1
\ir 049_production_activation_attestation.sql
\unset sql049_continue
INSERT INTO auth.users(id,username,email,password_hash,two_factor_enabled) VALUES('50100000-0000-7000-8000-000000000001','sql050_revoker','revoker@sql050.invalid',repeat('r',32),true);
CREATE ROLE sql050_revoker LOGIN;GRANT w2cpay_activation_revoker TO sql050_revoker;
SET ROLE w2cpay_table_owner;
DO $$BEGIN BEGIN INSERT INTO chain.chain_activation_revoker_bindings_v1(login_role_name,user_id,identity_sha256) VALUES('sql049_requester','50100000-0000-7000-8000-000000000001',decode(repeat('af',32),'hex'));RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='participant login rebound as revoker';EXCEPTION WHEN insufficient_privilege THEN NULL;END;END$$;
INSERT INTO chain.chain_activation_revoker_bindings_v1(login_role_name,user_id,identity_sha256) VALUES('sql050_revoker','50100000-0000-7000-8000-000000000001',decode(repeat('a1',32),'hex'));
DO $$BEGIN BEGIN INSERT INTO chain.chain_activation_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES('sql050_revoker','49100000-0000-7000-8000-000000000001','REQUESTER',decode(repeat('ae',32),'hex'));RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='revoker login rebound as participant';EXCEPTION WHEN insufficient_privilege THEN NULL;END;BEGIN INSERT INTO chain.chain_activation_principals_v1(login_role_name,user_id,duty,identity_sha256) VALUES('sql050_other','50100000-0000-7000-8000-000000000001','REQUESTER',decode(repeat('ad',32),'hex'));RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='revoker user rebound as participant';EXCEPTION WHEN insufficient_privilege THEN NULL;END;END$$;
RESET ROLE;
DO $$BEGIN IF has_table_privilege('sql050_revoker','chain.chain_production_activation_attestations_v1','SELECT') OR has_table_privilege('sql050_revoker','chain.chain_production_activation_revocations_v1','INSERT') OR has_table_privilege('sql050_revoker','payments.invoices','UPDATE') THEN RAISE EXCEPTION 'revoker has direct table privilege';END IF;END$$;
SET SESSION AUTHORIZATION sql049_verifier;CREATE TEMP TABLE sql050_health_before AS SELECT * FROM chain.production_activation_health_v1(:'verifier_attestation');RESET SESSION AUTHORIZATION;
DO $$BEGIN IF NOT EXISTS(SELECT 1 FROM sql050_health_before WHERE result_status IN('ACTIVE','EXPIRING') AND result_remaining_seconds>0) THEN RAISE EXCEPTION 'fresh attestation health invalid';END IF;END$$;
SAVEPOINT sql050_invalidated;SET ROLE w2cpay_table_owner;INSERT INTO chain.chain_provider_manifest_revocations(provider_manifest_id,reason_code,evidence_sha256) VALUES('49100000-0000-7000-8000-00000000003a','SQL050_HEALTH',decode(repeat('ad',32),'hex'));RESET ROLE;
SET SESSION AUTHORIZATION sql049_verifier;CREATE TEMP TABLE sql050_health_invalidated AS SELECT * FROM chain.production_activation_health_v1(:'verifier_attestation');RESET SESSION AUTHORIZATION;
DO $$BEGIN IF NOT EXISTS(SELECT 1 FROM sql050_health_invalidated WHERE result_status='INVALIDATED') THEN RAISE EXCEPTION 'dependency drift did not invalidate activation health';END IF;END$$;
DO $$DECLARE a text;p text;BEGIN BEGIN PERFORM chain.assert_activation_pair_for_money_path_v1('49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a','49100000-0000-7000-8000-00000000000b','49100000-0000-7000-8000-00000000003b');RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='money path accepted revoked manifest';EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL;END;a:=pg_get_functiondef('chain.commit_tron_discovery_aggregation_v3(uuid,uuid,bigint)'::regprocedure);p:=pg_get_functiondef('chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)'::regprocedure);IF a NOT LIKE '%assert_activation_pair_for_money_path_v1%' OR p NOT LIKE '%assert_activation_pair_for_money_path_v1%' THEN RAISE EXCEPTION 'aggregation/promotion commit activation gates missing';END IF;END$$;
ROLLBACK TO SAVEPOINT sql050_invalidated;
SET SESSION AUTHORIZATION sql050_revoker;
SELECT result_revocation_id revocation_id,result_status revoke_status FROM chain.revoke_production_activation_v1(:'verifier_attestation','independent emergency production revocation',decode(repeat('b1',32),'hex'),decode(repeat('b2',32),'hex')) \gset
SELECT * FROM chain.revoke_production_activation_v1(:'verifier_attestation','independent emergency production revocation',decode(repeat('b1',32),'hex'),decode(repeat('b2',32),'hex'));
RESET SESSION AUTHORIZATION;
DO $$BEGIN IF (SELECT count(*) FROM chain.chain_production_activation_revocations_v1)<>1 THEN RAISE EXCEPTION 'revocation idempotency failed';END IF;BEGIN UPDATE chain.chain_production_activation_revocations_v1 SET reason='forged revocation reason';RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='revocation mutation accepted';EXCEPTION WHEN insufficient_privilege THEN NULL;END;END$$;
SET SESSION AUTHORIZATION sql049_verifier;CREATE TEMP TABLE sql050_health_after AS SELECT * FROM chain.production_activation_health_v1(:'verifier_attestation');RESET SESSION AUTHORIZATION;
DO $$BEGIN IF NOT EXISTS(SELECT 1 FROM sql050_health_after WHERE result_status='REVOKED') THEN RAISE EXCEPTION 'health did not expose revocation';END IF;BEGIN PERFORM chain.assert_independent_discovery_activation_v1('49100000-0000-7000-8000-00000000000a','49100000-0000-7000-8000-00000000003a');RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='claim assertion accepted revoked attestation';EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL;END;END$$;
\set ON_ERROR_ROLLBACK on
\set ON_ERROR_STOP off
SET SESSION AUTHORIZATION sql049_verifier;SELECT * FROM chain.verify_production_activation_v1(:'verifier_attestation',decode(substring(:'verifier_fingerprint' from 3),'hex'),decode(substring(:'verifier_report' from 3),'hex'));RESET SESSION AUTHORIZATION;
\set ON_ERROR_STOP on
\set ON_ERROR_ROLLBACK off
SET ROLE w2cpay_table_owner;UPDATE chain.chain_activation_revoker_bindings_v1 SET status='REVOKED',updated_at=clock_timestamp()+interval '1 millisecond' WHERE login_role_name='sql050_revoker';RESET ROLE;
\set ON_ERROR_ROLLBACK on
\set ON_ERROR_STOP off
SET SESSION AUTHORIZATION sql050_revoker;SELECT * FROM chain.revoke_production_activation_v1(:'verifier_attestation','second revocation must not run',decode(repeat('c1',32),'hex'),decode(repeat('c2',32),'hex'));RESET SESSION AUTHORIZATION;
\set ON_ERROR_STOP on
\set ON_ERROR_ROLLBACK off
\if :{?sql050_continue}
\else
ROLLBACK;
\endif
\echo 'SQL050 activation revocation health: PASS'
