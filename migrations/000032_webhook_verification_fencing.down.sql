BEGIN;
DROP FUNCTION IF EXISTS webhook.fail_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,varchar);
DROP FUNCTION IF EXISTS webhook.complete_endpoint_verification_v2(uuid,uuid,bigint,uuid,bigint,bytea,bytea,bytea,inet,inet);
DROP FUNCTION IF EXISTS webhook.claim_endpoint_verification_v2(uuid,integer);
DROP FUNCTION IF EXISTS webhook.request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer);
SET ROLE w2cpay_table_owner;
DROP INDEX IF EXISTS webhook.ix_webhook_verification_claim_v2;
ALTER TABLE webhook.verification_attempts DROP CONSTRAINT IF EXISTS ck_webhook_verification_lifecycle;
ALTER TABLE webhook.verification_attempts DROP CONSTRAINT IF EXISTS ck_webhook_verification_failure;
ALTER TABLE webhook.verification_attempts DROP CONSTRAINT IF EXISTS ck_webhook_verification_lease;
ALTER TABLE webhook.verification_attempts DROP CONSTRAINT IF EXISTS ck_webhook_verification_challenge_envelope;
ALTER TABLE webhook.verification_attempts DROP COLUMN IF EXISTS failed_at,DROP COLUMN IF EXISTS failure_code,
 DROP COLUMN IF EXISTS locked_until,DROP COLUMN IF EXISTS lease_generation,DROP COLUMN IF EXISTS lease_owner,
 DROP COLUMN IF EXISTS challenge_key_version,DROP COLUMN IF EXISTS challenge_nonce,DROP COLUMN IF EXISTS challenge_ciphertext;
ALTER TABLE webhook.verification_attempts ADD CONSTRAINT ck_webhook_verification_lifecycle CHECK (
 (status='PENDING' AND evidence_digest IS NULL AND resolved_ip IS NULL AND remote_ip IS NULL AND verified_at IS NULL AND consumed_at IS NULL)
 OR (status='VERIFIED' AND evidence_digest IS NOT NULL AND resolved_ip IS NOT NULL AND remote_ip IS NOT NULL AND verified_at IS NOT NULL AND consumed_at IS NULL)
 OR (status='FAILED' AND consumed_at IS NULL)
 OR (status='CONSUMED' AND evidence_digest IS NOT NULL AND resolved_ip IS NOT NULL AND remote_ip IS NOT NULL AND verified_at IS NOT NULL AND consumed_at IS NOT NULL));
RESET ROLE;
GRANT EXECUTE ON FUNCTION webhook.request_endpoint_verification_v1(uuid,varchar,uuid,uuid,bigint,bytea,bytea,integer) TO w2cpay_api;
GRANT EXECUTE ON FUNCTION webhook.complete_endpoint_verification_v1(uuid,uuid,bigint,bytea,bytea,bytea,inet,inet) TO w2cpay_worker;
COMMIT;
