-- Schema56 source unit: owner-only endpoint dispatch authority relations.
-- It must be installed after schema56_intent_authority_relations_v1.sql in the
-- same migration transaction. It creates no fixture row or runtime grant.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

-- Only the dispatch owner receives the cross-owner dependencies needed to own
-- its foreign keys and validate immutable material. LOGIN roles receive none.
SET LOCAL ROLE w2cpay_fa_intent_owner;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
TO w2cpay_fa_dispatch_owner;

GRANT USAGE ON DOMAIN
  w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2
TO w2cpay_fa_dispatch_owner;

GRANT REFERENCES ON TABLE
  w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations,
  w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
TO w2cpay_fa_dispatch_owner;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(bytea)
TO w2cpay_fa_dispatch_owner;

SET LOCAL ROLE w2cpay_fa_dispatch_owner;

CREATE DOMAIN w2cpay_finality_anchor_witness_dispatch_pg_v2.credential_locator_v2
AS text
CHECK (
  pg_catalog.length(VALUE) BETWEEN 3 AND 256
  AND VALUE ~ '^[a-z0-9][a-z0-9._-]+$'
);

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(
  certificate_chain bytea[]
) RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SET search_path = pg_catalog
AS $function$
DECLARE certificate_der bytea;
DECLARE total_bytes bigint := 0;
BEGIN
  IF pg_catalog.array_ndims(certificate_chain) IS DISTINCT FROM 1
     OR pg_catalog.cardinality(certificate_chain) NOT BETWEEN 1 AND 16
     OR pg_catalog.array_position(certificate_chain, NULL::bytea) IS NOT NULL THEN
    RETURN false;
  END IF;
  FOREACH certificate_der IN ARRAY certificate_chain LOOP
    IF pg_catalog.octet_length(certificate_der) NOT BETWEEN 1 AND 262144 THEN
      RETURN false;
    END IF;
    total_bytes := total_bytes + pg_catalog.octet_length(certificate_der);
    IF total_bytes > 262144 THEN
      RETURN false;
    END IF;
  END LOOP;
  RETURN true;
END
$function$;

CREATE TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  runtime_mode text NOT NULL CHECK (runtime_mode = 'DISPATCHER'),
  active boolean NOT NULL DEFAULT true
);

CREATE TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials (
  server_ca_generation bigint NOT NULL
    CHECK (server_ca_generation BETWEEN 1 AND 9223372036854775807),
  server_ca_bundle_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  canonical_server_ca_bundle_raw bytea NOT NULL
    CHECK (
      pg_catalog.octet_length(canonical_server_ca_bundle_raw) BETWEEN 2 AND 262144
    ),
  PRIMARY KEY (server_ca_generation, server_ca_bundle_sha256),
  FOREIGN KEY (server_ca_generation, server_ca_bundle_sha256)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations (
      server_ca_generation,
      server_ca_bundle_sha256
    ),
  CHECK (
    server_ca_bundle_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        canonical_server_ca_bundle_raw
      )
  )
);

CREATE TABLE
w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations (
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  mapping_generation bigint NOT NULL
    CHECK (mapping_generation BETWEEN 1 AND 9223372036854775807),
  client_certificate_spki_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  client_certificate_chain_der bytea[] NOT NULL
    CHECK (
      w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(
        client_certificate_chain_der
      )
    ),
  credential_locator
    w2cpay_finality_anchor_witness_dispatch_pg_v2.credential_locator_v2 NOT NULL UNIQUE,
  PRIMARY KEY (principal_id, mapping_generation, client_certificate_spki_sha256),
  FOREIGN KEY (principal_id)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots (principal_id)
);

CREATE TABLE
w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings (
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  mapping_generation bigint NOT NULL
    CHECK (mapping_generation BETWEEN 1 AND 9223372036854775807),
  client_certificate_spki_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  active boolean NOT NULL DEFAULT true,
  FOREIGN KEY (principal_id, mapping_generation, client_certificate_spki_sha256)
    REFERENCES
      w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations (
        principal_id,
        mapping_generation,
        client_certificate_spki_sha256
      )
);

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $function$
BEGIN
  RAISE EXCEPTION USING ERRCODE = 'P2002',
    MESSAGE = pg_catalog.format('%I.%I is immutable', TG_TABLE_SCHEMA, TG_TABLE_NAME);
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_pg_v2._protected_mapping_rotation_v2()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $function$
BEGIN
  IF TG_OP <> 'UPDATE'
     OR pg_catalog.current_setting(
       'w2cpay.witness_credential_rotation_pg_v2',
       true
     ) IS DISTINCT FROM 'on'
     OR NEW.principal_id IS DISTINCT FROM OLD.principal_id
     OR OLD.active IS NOT TRUE
     OR NEW.active IS NOT TRUE
     OR NEW.mapping_generation <= OLD.mapping_generation THEN
    RAISE EXCEPTION USING ERRCODE = 'P2302',
      MESSAGE = 'direct client mapping change is forbidden';
  END IF;
  RETURN NEW;
END
$function$;

CREATE TRIGGER immutable_server_ca_materials
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();

CREATE TRIGGER no_truncate_server_ca_materials
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();

CREATE TRIGGER immutable_client_credential_generations
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();

CREATE TRIGGER no_truncate_client_credential_generations
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();

CREATE TRIGGER protected_current_client_spki_mappings
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
FOR EACH ROW
EXECUTE FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2._protected_mapping_rotation_v2();

CREATE TRIGGER no_truncate_current_client_spki_mappings
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();

REVOKE ALL ON DOMAIN
  w2cpay_finality_anchor_witness_dispatch_pg_v2.credential_locator_v2
FROM PUBLIC;

REVOKE ALL ON TABLE
  w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings,
  w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials,
  w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations,
  w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
FROM PUBLIC;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(bytea[]),
  w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2(),
  w2cpay_finality_anchor_witness_dispatch_pg_v2._protected_mapping_rotation_v2()
FROM PUBLIC;
