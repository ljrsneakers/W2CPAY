-- Security-sensitive downgrade. Provider configuration and registered
-- observations are financial evidence and are never deleted by a downgrade.
-- The cluster-scoped capability and its exact runtime membership survive;
-- only database-local v24 privileges and objects are removed.

BEGIN;

SET ROLE w2cpay_table_owner;

DO $preserve_v24_rate_evidence$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pricing.exchange_rate_observations AS observation
        WHERE observation.ingestion_origin = 'REGISTERED_PROVIDER'
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM pricing.rate_providers
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM pricing.rate_provider_endpoints
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM pricing.rate_provider_pair_configs
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM pricing.rate_provider_runtime_states
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'refusing to remove persisted trusted-rate configuration or evidence';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pricing.exchange_rate_observations AS observation
        WHERE observation.legacy_migration_revoked_at IS NOT NULL
          AND (
              observation.ingestion_origin <> 'LEGACY'
              OR observation.status <> 'REVOKED'
              OR observation.revoked_at IS DISTINCT FROM
                 observation.legacy_migration_revoked_at
          )
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'legacy rate evidence changed after v24 migration; refusing unsafe downgrade';
    END IF;
END
$preserve_v24_rate_evidence$;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.claim_due_rate_provider_pairs_v1(uuid, integer, integer),
    pricing.complete_rate_provider_poll_v1(
        uuid, integer, uuid, bigint, varchar, varchar, integer, integer
    ),
    pricing.ingest_exchange_rate_observation_v1(
        uuid, integer, uuid, integer, uuid, integer, uuid, bigint,
        varchar, numeric, timestamptz, timestamptz, jsonb
    )
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_state_owner, w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION pricing.ingest_exchange_rate_observation_v1(
    uuid, integer, uuid, integer, uuid, integer, uuid, bigint,
    varchar, numeric, timestamptz, timestamptz, jsonb
);
DROP FUNCTION pricing.complete_rate_provider_poll_v1(
    uuid, integer, uuid, bigint, varchar, varchar, integer, integer
);
DROP FUNCTION pricing.claim_due_rate_provider_pairs_v1(
    uuid, integer, integer
);

DROP TRIGGER reject_rate_observation_truncate
    ON pricing.exchange_rate_observations;
DROP TRIGGER reject_rate_observation_delete
    ON pricing.exchange_rate_observations;
DROP TRIGGER enforce_rate_observation_append_only
    ON pricing.exchange_rate_observations;
DROP TRIGGER invalidate_rate_pair_provider_dependents
    ON pricing.exchange_rate_pairs;
DROP TRIGGER reset_rate_provider_pair_runtime
    ON pricing.rate_provider_pair_configs;
DROP TRIGGER enforce_rate_provider_pair_config
    ON pricing.rate_provider_pair_configs;
DROP TRIGGER invalidate_rate_endpoint_dependents
    ON pricing.rate_provider_endpoints;
DROP TRIGGER enforce_rate_provider_endpoint_update
    ON pricing.rate_provider_endpoints;
DROP TRIGGER invalidate_rate_provider_dependents
    ON pricing.rate_providers;
DROP TRIGGER enforce_rate_provider_update
    ON pricing.rate_providers;

DROP FUNCTION pricing.reject_rate_observation_removal_v1();
DROP FUNCTION pricing.enforce_rate_observation_append_only_v1();
DROP FUNCTION pricing.invalidate_rate_pair_provider_dependents_v1();
DROP FUNCTION pricing.reset_rate_provider_pair_runtime_v1();
DROP FUNCTION pricing.invalidate_rate_endpoint_dependents_v1();
DROP FUNCTION pricing.invalidate_rate_provider_dependents_v1();
DROP FUNCTION pricing.enforce_rate_provider_pair_config_v1();
DROP FUNCTION pricing.enforce_rate_provider_endpoint_update_v1();
DROP FUNCTION pricing.enforce_rate_provider_update_v1();

DROP INDEX pricing.ix_rate_observations_registered_source;

ALTER TABLE pricing.exchange_rate_observations
    DROP CONSTRAINT ck_rate_observation_registered_evidence,
    DROP CONSTRAINT ck_rate_observation_ingestion_origin,
    DROP CONSTRAINT uq_rate_observation_external_id,
    DROP CONSTRAINT fk_rate_observation_registered_source;

-- Restore only observations that this exact migration invalidated and that
-- have not changed since. Already-revoked legacy rows remain revoked.
UPDATE pricing.exchange_rate_observations AS observation
SET status = 'ACTIVE',
    revoked_at = NULL
WHERE observation.legacy_migration_revoked_at IS NOT NULL
  AND observation.status = 'REVOKED'
  AND observation.revoked_at =
      observation.legacy_migration_revoked_at;

ALTER TABLE pricing.exchange_rate_observations
    DROP COLUMN legacy_migration_revoked_at,
    DROP COLUMN received_at,
    DROP COLUMN ingestion_fingerprint_sha256,
    DROP COLUMN external_observation_id_sha256,
    DROP COLUMN provider_pair_config_version,
    DROP COLUMN provider_pair_config_id,
    DROP COLUMN endpoint_config_version,
    DROP COLUMN provider_endpoint_id,
    DROP COLUMN provider_config_version,
    DROP COLUMN provider_id,
    DROP COLUMN ingestion_origin,
    ADD CONSTRAINT uq_exchange_rate_observation UNIQUE (
        rate_pair_id,
        pair_config_version,
        source_name,
        observed_at
    );

DROP TABLE pricing.rate_provider_runtime_states;
DROP TABLE pricing.rate_provider_pair_configs;
DROP TABLE pricing.rate_provider_endpoints;
DROP TABLE pricing.rate_providers;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.jsonb_contains_sensitive_key_v1(jsonb)
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_state_owner, w2cpay_readonly, w2cpay_backup
CASCADE;
DROP FUNCTION pricing.jsonb_contains_sensitive_key_v1(jsonb);

REVOKE USAGE ON SCHEMA pricing FROM w2cpay_rate_ingestor;

RESET ROLE;

ALTER ROLE w2cpay_rate_ingestor
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL
    VALID UNTIL 'infinity';
ALTER ROLE w2cpay_rate_ingestor RESET ALL;

DO $reset_rate_ingestor_database_settings$
DECLARE
    role_setting record;
BEGIN
    FOR role_setting IN
        SELECT database_state.datname
        FROM pg_catalog.pg_db_role_setting AS setting_state
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = setting_state.setrole
        JOIN pg_catalog.pg_database AS database_state
          ON database_state.oid = setting_state.setdatabase
        WHERE role_state.rolname = 'w2cpay_rate_ingestor'
          AND setting_state.setdatabase <> 0
    LOOP
        EXECUTE pg_catalog.format(
            'ALTER ROLE w2cpay_rate_ingestor IN DATABASE %I RESET ALL',
            role_setting.datname
        );
    END LOOP;
END
$reset_rate_ingestor_database_settings$;

ALTER ROLE w2cpay_rate_ingestor SET search_path = pg_catalog, pricing;

COMMIT;
