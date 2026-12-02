-- Schema56 source unit: protected Dispatch owner-to-owner endpoint projection.
-- Install after Intent owner entries and Dispatch relations. It exposes no
-- runtime LOGIN surface and performs no write.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_dispatch_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_pg_v2._v28_exact_paid_current_endpoint_source_v1(
  requested_durable_intent_sha256 text,
  requested_intent_id text,
  requested_effect_id text,
  requested_principal_id text,
  requested_witness_namespace text,
  requested_operation text,
  requested_idempotency_key text,
  requested_mutation_request_sha256 text,
  requested_endpoint_manifest_sha256 text,
  requested_policy_revision bigint
) RETURNS TABLE (
  durable_intent_sha256 text,
  intent_id text,
  effect_id text,
  principal_id text,
  witness_namespace text,
  operation text,
  idempotency_key text,
  mutation_request_sha256 text,
  endpoint_manifest_sha256 text,
  policy_revision bigint,
  canonical_intent_raw bytea,
  canonical_request_raw bytea,
  current_witness_policy_sha256 text,
  current_principal_binding_sha256 text,
  https_authority text,
  server_name text,
  alpn text,
  server_spki_sha256 text,
  server_ca_bundle_sha256 text,
  server_ca_generation bigint,
  client_principal_id text,
  client_certificate_spki_sha256 text,
  client_spki_mapping_generation bigint,
  manifest_witness_namespace text,
  manifest_witness_policy_sha256 text,
  prepare_path text,
  finalize_path text,
  resolve_path text,
  manifest_raw bytea,
  manifest_sha256 text,
  canonical_server_ca_bundle_raw bytea,
  credential_locator text,
  mapping_principal_id text,
  mapping_generation bigint,
  mapping_client_spki_sha256 text,
  client_certificate_chain_der bytea[]
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE authority record;
DECLARE ca_material
  w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials%ROWTYPE;
DECLARE current_mapping
  w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings%ROWTYPE;
DECLARE credential
  w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations%ROWTYPE;
BEGIN
  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_intent_pg_v2._dispatch_authority_source_v2(
    requested_durable_intent_sha256,
    requested_intent_id,
    requested_effect_id,
    requested_principal_id,
    requested_witness_namespace,
    requested_operation,
    requested_idempotency_key,
    requested_mutation_request_sha256,
    requested_endpoint_manifest_sha256,
    requested_policy_revision
  );

  SELECT * INTO STRICT ca_material
  FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials AS c
  WHERE c.server_ca_generation = authority.server_ca_generation
    AND c.server_ca_bundle_sha256 = authority.server_ca_bundle_sha256
  FOR SHARE;
  SELECT * INTO STRICT current_mapping
  FROM
    w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings AS m
  WHERE m.principal_id = requested_principal_id
  FOR SHARE;
  SELECT * INTO STRICT credential
  FROM
    w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations AS g
  WHERE g.principal_id = current_mapping.principal_id
    AND g.mapping_generation = current_mapping.mapping_generation
    AND g.client_certificate_spki_sha256 =
      current_mapping.client_certificate_spki_sha256
  FOR SHARE;

  IF ca_material.server_ca_bundle_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
         ca_material.canonical_server_ca_bundle_raw
       )
     OR current_mapping.active IS NOT TRUE
     OR current_mapping.mapping_generation IS DISTINCT FROM
          authority.client_spki_mapping_generation
     OR current_mapping.client_certificate_spki_sha256 IS DISTINCT FROM
          authority.client_certificate_spki_sha256
     OR credential.principal_id IS DISTINCT FROM requested_principal_id
     OR NOT
       w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(
         credential.client_certificate_chain_der
       ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002',
      MESSAGE = 'current endpoint material conflict';
  END IF;

  RETURN QUERY SELECT
    authority.durable_intent_sha256,
    authority.intent_id,
    authority.effect_id,
    authority.principal_id,
    authority.witness_namespace,
    authority.operation,
    authority.idempotency_key,
    authority.mutation_request_sha256,
    authority.endpoint_manifest_sha256,
    authority.policy_revision,
    authority.canonical_intent_raw,
    authority.canonical_request_raw,
    authority.current_witness_policy_sha256,
    authority.current_principal_binding_sha256,
    authority.https_authority,
    authority.server_name,
    authority.alpn,
    authority.server_spki_sha256,
    authority.server_ca_bundle_sha256,
    authority.server_ca_generation,
    authority.client_principal_id,
    authority.client_certificate_spki_sha256,
    authority.client_spki_mapping_generation,
    authority.manifest_witness_namespace,
    authority.manifest_witness_policy_sha256,
    authority.prepare_path,
    authority.finalize_path,
    authority.resolve_path,
    authority.manifest_raw,
    authority.manifest_sha256,
    ca_material.canonical_server_ca_bundle_raw,
    credential.credential_locator::text,
    current_mapping.principal_id::text,
    current_mapping.mapping_generation,
    current_mapping.client_certificate_spki_sha256::text,
    credential.client_certificate_chain_der;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2._v28_exact_paid_current_endpoint_source_v1(text, text, text, text, text, text, text, text, text, bigint)
FROM PUBLIC;

GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_dispatch_pg_v2
TO w2cpay_fa_fence_owner, w2cpay_fa_workflow_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2._v28_exact_paid_current_endpoint_source_v1(text, text, text, text, text, text, text, text, text, bigint)
TO w2cpay_fa_fence_owner, w2cpay_fa_workflow_owner;
