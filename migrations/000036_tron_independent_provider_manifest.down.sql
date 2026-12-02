BEGIN;
SET ROLE w2cpay_table_owner;

DO $restore_runtime$
DECLARE rec record; definition text; marker text:=E'\n\n    PERFORM chain.assert_finality_runtime_identity_v1();';
BEGIN
 FOR rec IN SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='chain' AND p.proname IN('claim_chain_finality_probes_v1','ingest_chain_finality_attestation_v1','complete_chain_finality_probe_v1')
 LOOP
  SELECT pg_get_functiondef(rec.oid) INTO definition;
  IF (length(definition)-length(replace(definition,marker,'')))/length(marker)<>1 THEN
   RAISE EXCEPTION 'unexpected V36 runtime function shape: %',rec.oid::regprocedure;
  END IF;
  EXECUTE replace(definition,marker,'');
 END LOOP;
END $restore_runtime$;
DO $restore_assertion$
DECLARE definition text; marker text:=E'    PERFORM chain.assert_finality_manifest_quorum_v1(v_decision.id);\n\n';
BEGIN
 SELECT pg_get_functiondef('chain.assert_chain_finality_decision_v1()'::regprocedure) INTO definition;
 IF (length(definition)-length(replace(definition,marker,'')))/length(marker)<>1 THEN
  RAISE EXCEPTION 'unexpected V36 assertion shape';
 END IF;
 EXECUTE replace(definition,marker,'');
END $restore_assertion$;

DROP FUNCTION chain.assert_finality_manifest_quorum_v1(uuid);
DROP FUNCTION chain.assert_finality_runtime_identity_v1();
DROP TRIGGER reject_collector_binding_truncate ON chain.chain_finality_collector_bindings;
DROP TRIGGER enforce_collector_binding_history ON chain.chain_finality_collector_bindings;
DROP FUNCTION chain.enforce_collector_binding_history_v1();
DROP TRIGGER reject_provider_revocation_truncate ON chain.chain_provider_manifest_revocations;
DROP TRIGGER reject_provider_revocation_mutation ON chain.chain_provider_manifest_revocations;
DROP TRIGGER reject_provider_manifest_truncate ON chain.chain_provider_manifests;
DROP TRIGGER reject_provider_manifest_mutation ON chain.chain_provider_manifests;
DROP FUNCTION chain.reject_provider_identity_mutation_v1();
DROP TABLE chain.chain_finality_collector_bindings;
DROP TABLE chain.chain_provider_manifest_revocations;
DROP TABLE chain.chain_provider_manifests;
RESET ROLE;
COMMIT;
