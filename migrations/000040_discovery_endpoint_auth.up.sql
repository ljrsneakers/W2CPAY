BEGIN;SET ROLE w2cpay_table_owner;
ALTER TABLE chain.chain_discovery_windows_v3
 ADD COLUMN endpoint_auth_scheme varchar(32),ADD COLUMN endpoint_credential_secret_ref text,
 ADD CONSTRAINT ck_discovery_v3_endpoint_auth_snapshot CHECK(
  (endpoint_auth_scheme IS NULL AND endpoint_credential_secret_ref IS NULL AND endpoint_credential_fingerprint_sha256 IS NULL)
  OR (endpoint_auth_scheme='NONE' AND endpoint_credential_secret_ref IS NULL AND endpoint_credential_fingerprint_sha256 IS NULL)
  OR (endpoint_auth_scheme='API_KEY_HEADER' AND endpoint_credential_secret_ref IS NOT NULL AND endpoint_credential_secret_ref=btrim(endpoint_credential_secret_ref) AND char_length(endpoint_credential_secret_ref) BETWEEN 8 AND 255 AND endpoint_credential_secret_ref~'^[a-z][a-z0-9+.-]*://[A-Za-z0-9._~:/@-]+$' AND endpoint_credential_secret_ref!~'[[:space:]?#&]' AND endpoint_credential_fingerprint_sha256 IS NOT NULL AND octet_length(endpoint_credential_fingerprint_sha256)=32)
 );

DO $patch$ DECLARE d text;n text;BEGIN
 d:=pg_get_functiondef('chain.claim_tron_discovery_window_v3(character varying,uuid,integer,integer)'::regprocedure);
 n:=replace(d,$old$e.auth_scheme='NONE' AND e.credential_secret_ref IS NULL AND e.credential_fingerprint_sha256 IS NULL$old$,$new$((e.auth_scheme='NONE' AND e.credential_secret_ref IS NULL AND e.credential_fingerprint_sha256 IS NULL) OR (e.auth_scheme='API_KEY_HEADER' AND e.credential_secret_ref IS NOT NULL AND e.credential_secret_ref=btrim(e.credential_secret_ref) AND char_length(e.credential_secret_ref) BETWEEN 8 AND 255 AND e.credential_secret_ref~'^[a-z][a-z0-9+.-]*://[A-Za-z0-9._~:/@-]+$' AND e.credential_secret_ref!~'[[:space:]?#&]' AND e.credential_fingerprint_sha256 IS NOT NULL AND octet_length(e.credential_fingerprint_sha256)=32))$new$);
 n:=replace(n,'endpoint_id,endpoint_config_version,endpoint_credential_fingerprint_sha256,collector_login_role','endpoint_id,endpoint_config_version,endpoint_auth_scheme,endpoint_credential_secret_ref,endpoint_credential_fingerprint_sha256,collector_login_role');
 n:=replace(n,'p.endpoint_id,p.endpoint_version,p.credential_fingerprint_sha256,session_user','p.endpoint_id,p.endpoint_version,p.auth_scheme,p.credential_secret_ref,p.credential_fingerprint_sha256,session_user');
 IF n=d OR n NOT LIKE '%API_KEY_HEADER%' OR n NOT LIKE '%endpoint_credential_secret_ref%' THEN RAISE EXCEPTION 'claim discovery auth patch failed';END IF;EXECUTE n;
 d:=pg_get_functiondef('chain.submit_tron_discovery_observation_v3(uuid,uuid,bigint,jsonb,jsonb,timestamp with time zone)'::regprocedure);
 n:=replace(d,$old$e.auth_scheme='NONE' AND e.credential_secret_ref IS NULL AND e.credential_fingerprint_sha256 IS NOT DISTINCT FROM w.endpoint_credential_fingerprint_sha256$old$,$new$e.auth_scheme=w.endpoint_auth_scheme AND e.credential_secret_ref IS NOT DISTINCT FROM w.endpoint_credential_secret_ref AND e.credential_fingerprint_sha256 IS NOT DISTINCT FROM w.endpoint_credential_fingerprint_sha256 AND ((e.auth_scheme='NONE' AND e.credential_secret_ref IS NULL AND e.credential_fingerprint_sha256 IS NULL) OR (e.auth_scheme='API_KEY_HEADER' AND e.credential_secret_ref IS NOT NULL AND e.credential_secret_ref=btrim(e.credential_secret_ref) AND char_length(e.credential_secret_ref) BETWEEN 8 AND 255 AND e.credential_secret_ref~'^[a-z][a-z0-9+.-]*://[A-Za-z0-9._~:/@-]+$' AND e.credential_secret_ref!~'[[:space:]?#&]' AND e.credential_fingerprint_sha256 IS NOT NULL AND octet_length(e.credential_fingerprint_sha256)=32))$new$);
 IF n=d OR n NOT LIKE '%endpoint_credential_secret_ref%' OR n NOT LIKE '%API_KEY_HEADER%' THEN RAISE EXCEPTION 'submit discovery auth patch failed';END IF;EXECUTE n;
END $patch$;
COMMENT ON COLUMN chain.chain_discovery_windows_v3.endpoint_credential_secret_ref IS 'Opaque secret-manager reference only; secret material is forbidden.';
RESET ROLE;COMMIT;
