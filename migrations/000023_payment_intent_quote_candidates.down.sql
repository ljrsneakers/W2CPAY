-- Remove only the v23 authoritative quote fence and its evidence relations.
-- Existing immutable quotes and PaymentIntent evidence remain intact.

BEGIN;

SET ROLE w2cpay_table_owner;
GRANT CREATE ON SCHEMA pricing, payments TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.create_payment_intent_v1(
        uuid, uuid, uuid, bigint, bigint, bigint, varchar,
        bytea, character, uuid, bigint,
        uuid, varchar, uuid, varchar, uuid, varchar,
        varchar, numeric, varchar, varchar, varchar, varchar, text, integer,
        jsonb, inet, uuid, integer, numeric, varchar, jsonb,
        timestamptz, timestamptz, timestamptz,
        integer, integer, integer, varchar, numeric,
        bytea, bytea, bytea, integer
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION payments.create_payment_intent_v1(
    uuid, uuid, uuid, bigint, bigint, bigint, varchar,
    bytea, character, uuid, bigint,
    uuid, varchar, uuid, varchar, uuid, varchar,
    varchar, numeric, varchar, varchar, varchar, varchar, text, integer,
    jsonb, inet, uuid, integer, numeric, varchar, jsonb,
    timestamptz, timestamptz, timestamptz,
    integer, integer, integer, varchar, numeric,
    bytea, bytea, bytea, integer
);

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.prepare_payment_intent_quote_candidate_v1(
        uuid, uuid, bigint, bigint, varchar, numeric, varchar, varchar
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION pricing.prepare_payment_intent_quote_candidate_v1(
    uuid, uuid, bigint, bigint, varchar, numeric, varchar, varchar
);

ALTER FUNCTION payments.create_payment_intent_unverified_v1(
    uuid, uuid, uuid, bigint, bigint, bigint, varchar,
    bytea, character, uuid, bigint,
    uuid, varchar, uuid, varchar, uuid, varchar,
    varchar, numeric, varchar, varchar, varchar, varchar, text, integer,
    jsonb, inet, uuid, integer, numeric, varchar, jsonb,
    timestamptz, timestamptz, timestamptz,
    integer, integer, integer, varchar, numeric,
    bytea, bytea, bytea, integer
)
RENAME TO create_payment_intent_v1;

REVOKE ALL PRIVILEGES ON FUNCTION
    payments.create_payment_intent_v1(
        uuid, uuid, uuid, bigint, bigint, bigint, varchar,
        bytea, character, uuid, bigint,
        uuid, varchar, uuid, varchar, uuid, varchar,
        varchar, numeric, varchar, varchar, varchar, varchar, text, integer,
        jsonb, inet, uuid, integer, numeric, varchar, jsonb,
        timestamptz, timestamptz, timestamptz,
        integer, integer, integer, varchar, numeric,
        bytea, bytea, bytea, integer
    )
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
    payments.create_payment_intent_v1(
        uuid, uuid, uuid, bigint, bigint, bigint, varchar,
        bytea, character, uuid, bigint,
        uuid, varchar, uuid, varchar, uuid, varchar,
        varchar, numeric, varchar, varchar, varchar, varchar, text, integer,
        jsonb, inet, uuid, integer, numeric, varchar, jsonb,
        timestamptz, timestamptz, timestamptz,
        integer, integer, integer, varchar, numeric,
        bytea, bytea, bytea, integer
    )
TO w2cpay_api;

RESET ROLE;
SET ROLE w2cpay_table_owner;

DO $preserve_rate_evidence$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pricing.exchange_rate_observations
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM pricing.payment_intent_quote_candidates
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'refusing to remove persisted quote-candidate evidence';
    END IF;
END
$preserve_rate_evidence$;

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.lock_payment_intent_quote_dependencies_v1(uuid)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION pricing.lock_payment_intent_quote_dependencies_v1(uuid);

REVOKE ALL PRIVILEGES ON FUNCTION
    pricing.purge_expired_payment_intent_quote_candidates_v1(integer)
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup
CASCADE;

DROP FUNCTION
    pricing.purge_expired_payment_intent_quote_candidates_v1(integer);

REVOKE USAGE ON SCHEMA pricing FROM w2cpay_worker;

DROP TABLE pricing.payment_intent_quote_candidates;
DROP TABLE pricing.exchange_rate_observations;

REVOKE CREATE ON SCHEMA pricing, payments FROM w2cpay_state_owner;

RESET ROLE;

COMMIT;
