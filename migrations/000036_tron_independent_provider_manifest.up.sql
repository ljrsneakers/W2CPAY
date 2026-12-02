BEGIN;

SET ROLE w2cpay_table_owner;

CREATE TABLE chain.chain_provider_manifests (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    provider_group_id uuid NOT NULL UNIQUE REFERENCES chain.chain_provider_groups(id) ON DELETE RESTRICT,
    provider_group_config_version integer NOT NULL CHECK(provider_group_config_version>=1),
    manifest_version integer NOT NULL CHECK(manifest_version>=1),
    operator_identity_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(operator_identity_sha256)=32),
    trust_root_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(trust_root_sha256)=32),
    infrastructure_control_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(infrastructure_control_sha256)=32),
    manifest_payload_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(manifest_payload_sha256)=32),
    approval_evidence_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(approval_evidence_sha256)=32),
    approved_at timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE(provider_group_id,manifest_version),
    CHECK(approved_at<=created_at AND valid_until>created_at)
);

CREATE TABLE chain.chain_provider_manifest_revocations (
    provider_manifest_id uuid PRIMARY KEY REFERENCES chain.chain_provider_manifests(id) ON DELETE RESTRICT,
    reason_code varchar(64) NOT NULL CHECK(reason_code~'^[A-Z0-9][A-Z0-9_.:-]{0,63}$'),
    evidence_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(evidence_sha256)=32),
    revoked_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE chain.chain_finality_collector_bindings (
    login_role_name name PRIMARY KEY REFERENCES chain.chain_finality_attestor_principals(login_role_name) ON DELETE RESTRICT,
    provider_group_id uuid NOT NULL UNIQUE REFERENCES chain.chain_provider_groups(id) ON DELETE RESTRICT,
    provider_group_config_version integer NOT NULL CHECK(provider_group_config_version>=1),
    provider_manifest_id uuid NOT NULL UNIQUE REFERENCES chain.chain_provider_manifests(id) ON DELETE RESTRICT,
    provider_manifest_version integer NOT NULL CHECK(provider_manifest_version>=1),
    collector_identity_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(collector_identity_sha256)=32),
    credential_fingerprint_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(credential_fingerprint_sha256)=32),
    deployment_control_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(deployment_control_sha256)=32),
    status varchar(16) NOT NULL CHECK(status IN('ACTIVE','DISABLED','REVOKED')),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK(updated_at>=created_at)
);

CREATE FUNCTION chain.reject_provider_identity_mutation_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='provider identity evidence is immutable';
END $f$;
CREATE TRIGGER reject_provider_manifest_mutation BEFORE UPDATE OR DELETE ON chain.chain_provider_manifests
 FOR EACH ROW EXECUTE FUNCTION chain.reject_provider_identity_mutation_v1();
CREATE TRIGGER reject_provider_manifest_truncate BEFORE TRUNCATE ON chain.chain_provider_manifests
 FOR EACH STATEMENT EXECUTE FUNCTION chain.reject_provider_identity_mutation_v1();
CREATE TRIGGER reject_provider_revocation_mutation BEFORE UPDATE OR DELETE ON chain.chain_provider_manifest_revocations
 FOR EACH ROW EXECUTE FUNCTION chain.reject_provider_identity_mutation_v1();
CREATE TRIGGER reject_provider_revocation_truncate BEFORE TRUNCATE ON chain.chain_provider_manifest_revocations
 FOR EACH STATEMENT EXECUTE FUNCTION chain.reject_provider_identity_mutation_v1();

CREATE FUNCTION chain.enforce_collector_binding_history_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF TG_OP IN ('DELETE','TRUNCATE') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='collector binding history is immutable';
 END IF;
 IF NEW.login_role_name IS DISTINCT FROM OLD.login_role_name
  OR NEW.provider_group_id IS DISTINCT FROM OLD.provider_group_id
  OR NEW.provider_group_config_version IS DISTINCT FROM OLD.provider_group_config_version
  OR NEW.provider_manifest_id IS DISTINCT FROM OLD.provider_manifest_id
  OR NEW.provider_manifest_version IS DISTINCT FROM OLD.provider_manifest_version
  OR NEW.collector_identity_sha256 IS DISTINCT FROM OLD.collector_identity_sha256
  OR NEW.credential_fingerprint_sha256 IS DISTINCT FROM OLD.credential_fingerprint_sha256
  OR NEW.deployment_control_sha256 IS DISTINCT FROM OLD.deployment_control_sha256
  OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='collector identity binding cannot be rebound';
 END IF;
 IF (OLD.status='DISABLED' AND NEW.status='ACTIVE')
  OR (OLD.status='REVOKED' AND NEW.status<>'REVOKED') THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='collector binding cannot be reactivated';
 END IF;
 IF NEW.updated_at<OLD.updated_at
  OR (NEW.status IS DISTINCT FROM OLD.status AND NEW.updated_at<=OLD.updated_at) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='collector binding status transition needs monotonic time';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER enforce_collector_binding_history BEFORE UPDATE OR DELETE
 ON chain.chain_finality_collector_bindings FOR EACH ROW
 EXECUTE FUNCTION chain.enforce_collector_binding_history_v1();
CREATE TRIGGER reject_collector_binding_truncate BEFORE TRUNCATE
 ON chain.chain_finality_collector_bindings FOR EACH STATEMENT
 EXECUTE FUNCTION chain.enforce_collector_binding_history_v1();

CREATE FUNCTION chain.assert_finality_runtime_identity_v1() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,chain,pg_temp SET row_security=on AS $f$
DECLARE n integer;
BEGIN
 SELECT count(*) INTO n
 FROM chain.chain_finality_attestor_principals p
 JOIN chain.chain_finality_collector_bindings b
   ON b.login_role_name=p.login_role_name AND b.provider_group_id=p.provider_group_id
  AND b.provider_group_config_version=p.provider_group_config_version AND b.status='ACTIVE'
 JOIN chain.chain_provider_groups g ON g.id=p.provider_group_id AND g.status='ACTIVE'
  AND g.config_version=p.provider_group_config_version
 JOIN chain.chain_provider_manifests m ON m.id=b.provider_manifest_id
  AND m.provider_group_id=g.id AND m.provider_group_config_version=g.config_version
  AND m.manifest_version=b.provider_manifest_version
 LEFT JOIN chain.chain_provider_manifest_revocations r ON r.provider_manifest_id=m.id
 JOIN pg_catalog.pg_roles role_state ON role_state.rolname=p.login_role_name AND role_state.rolcanlogin
 JOIN pg_catalog.pg_roles capability ON capability.rolname='w2cpay_finality_attestor'
 JOIN pg_catalog.pg_auth_members membership ON membership.roleid=capability.oid
  AND membership.member=role_state.oid AND membership.inherit_option
  AND NOT membership.set_option AND NOT membership.admin_option
 WHERE p.login_role_name=session_user AND p.status='ACTIVE'
   AND r.provider_manifest_id IS NULL AND m.approved_at<=statement_timestamp()
   AND m.valid_until>statement_timestamp();
 IF n<>1 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='unverified finality collector identity'; END IF;
END $f$;

CREATE FUNCTION chain.assert_finality_manifest_quorum_v1(p_decision_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,chain,pg_temp SET row_security=on AS $f$
DECLARE d chain.chain_finality_decisions%ROWTYPE; groups integer; operators integer;
 roots integer; controls integer; collectors integer;
BEGIN
 SELECT * INTO STRICT d FROM chain.chain_finality_decisions WHERE id=p_decision_id;
 SELECT count(DISTINCT e.provider_group_id),count(DISTINCT m.operator_identity_sha256),
   count(DISTINCT m.trust_root_sha256),count(DISTINCT m.infrastructure_control_sha256),
   count(DISTINCT b.deployment_control_sha256)
 INTO groups,operators,roots,controls,collectors
 FROM chain.chain_finality_decision_evidence e
 JOIN chain.chain_finality_attestations a ON a.id=e.attestation_id
  AND a.blockchain_transaction_id=e.blockchain_transaction_id
  AND a.provider_group_id=e.provider_group_id
 JOIN chain.chain_provider_manifests m ON m.provider_group_id=a.provider_group_id
  AND m.provider_group_config_version=a.provider_group_config_version
 JOIN chain.chain_finality_collector_bindings b ON b.login_role_name=a.attestor_principal_name
  AND b.provider_group_id=a.provider_group_id AND b.provider_manifest_id=m.id
  AND b.provider_manifest_version=m.manifest_version AND b.status='ACTIVE'
 LEFT JOIN chain.chain_provider_manifest_revocations r ON r.provider_manifest_id=m.id
 WHERE e.decision_id=d.id AND e.blockchain_transaction_id=d.blockchain_transaction_id
  AND e.event_fingerprint_sha256=d.agreed_event_fingerprint_sha256
  AND m.approved_at<=d.decided_at AND m.valid_until>d.decided_at
  AND r.provider_manifest_id IS NULL;
 IF least(groups,operators,roots,controls,collectors)<d.required_independent_groups THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='finality quorum lacks independently approved provider manifests';
 END IF;
END $f$;

-- Runtime entry points must derive the identity from session_user and pass the
-- immutable owner-approved binding before touching a lease or attestation.
DO $patch_runtime$
DECLARE rec record; definition text; marker text; replacement text;
BEGIN
 marker:=E'    IF NOT pg_catalog.pg_has_role(\n        session_user,\n        \'w2cpay_finality_attestor\',\n        \'MEMBER\'\n    ) THEN\n        RAISE EXCEPTION USING ERRCODE = \'42501\',\n            MESSAGE = \'finality attestor runtime role required\';\n    END IF;';
 replacement:=marker||E'\n\n    PERFORM chain.assert_finality_runtime_identity_v1();';
 FOR rec IN SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='chain' AND p.proname IN('claim_chain_finality_probes_v1','ingest_chain_finality_attestation_v1','complete_chain_finality_probe_v1')
 LOOP
  SELECT pg_get_functiondef(rec.oid) INTO definition;
  IF (length(definition)-length(replace(definition,marker,'')))/length(marker)<>1 THEN
   RAISE EXCEPTION 'unexpected finality runtime function shape: %',rec.oid::regprocedure;
  END IF;
  EXECUTE replace(definition,marker,replacement);
 END LOOP;
END $patch_runtime$;

DO $patch_decision_assertion$
DECLARE definition text; marker text;
BEGIN
 SELECT pg_get_functiondef('chain.assert_chain_finality_decision_v1()'::regprocedure) INTO definition;
 marker:=E'    IF v_evidence_count <\n       v_decision.required_independent_groups';
 IF (length(definition)-length(replace(definition,marker,'')))/length(marker)<>1 THEN
  RAISE EXCEPTION 'unexpected finality assertion shape';
 END IF;
 EXECUTE replace(definition,marker,E'    PERFORM chain.assert_finality_manifest_quorum_v1(v_decision.id);\n\n'||marker);
END $patch_decision_assertion$;

REVOKE ALL ON chain.chain_provider_manifests,chain.chain_provider_manifest_revocations,
 chain.chain_finality_collector_bindings FROM PUBLIC,w2cpay_finality_attestor,w2cpay_watcher,
 w2cpay_worker,w2cpay_api,w2cpay_state_owner;
GRANT SELECT ON chain.chain_provider_manifests,chain.chain_provider_manifest_revocations,
 chain.chain_finality_collector_bindings TO w2cpay_backup;
REVOKE ALL ON FUNCTION chain.assert_finality_runtime_identity_v1(),
 chain.assert_finality_manifest_quorum_v1(uuid),chain.reject_provider_identity_mutation_v1(),
 chain.enforce_collector_binding_history_v1()
 FROM PUBLIC,w2cpay_finality_attestor,w2cpay_watcher,w2cpay_worker,w2cpay_api;

RESET ROLE;
COMMIT;
