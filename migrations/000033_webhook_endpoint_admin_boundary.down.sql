BEGIN;
SET ROLE w2cpay_table_owner;
REVOKE EXECUTE ON FUNCTION webhook.admin_request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar),webhook.resolve_verified_endpoint_v2(uuid,uuid,varchar,uuid,bigint) FROM w2cpay_api;
DROP FUNCTION webhook.disable_endpoint_v2(varchar,uuid,uuid,bigint,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar);
DROP FUNCTION webhook.rotate_endpoint_secret_v2(varchar,uuid,uuid,bigint,integer,uuid,integer,bytea,bytea,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar);
DROP FUNCTION webhook.activate_endpoint_v2(varchar,uuid,uuid,bigint,uuid,bytea,bytea,bigint,timestamptz,timestamptz,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar);
DROP FUNCTION webhook.create_endpoint_v2(uuid,varchar,uuid,uuid,text,varchar,text,boolean,text,uuid,bytea,bytea,integer,uuid,uuid,varchar,bytea,bytea,bytea,bytea,inet,varchar);
DROP FUNCTION webhook.admin_endpoint_command_v2(varchar,uuid,varchar,uuid,uuid,text,varchar,text,boolean,bigint,integer,uuid,bytea,bytea,bigint,timestamptz,timestamptz,uuid,integer,bytea,bytea,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar);
DROP FUNCTION webhook.resolve_verified_endpoint_v2(uuid,uuid,varchar,uuid,bigint);
DROP FUNCTION webhook.admin_request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer,uuid,uuid,text,varchar,bytea,bytea,bytea,bytea,inet,varchar);
DROP TABLE webhook.admin_verification_snapshots;
DROP FUNCTION webhook.resolve_endpoint_v2(uuid,uuid,varchar);
DROP FUNCTION webhook.resolve_endpoint_step_up_v1(varchar,varchar,varchar,boolean,uuid[]);
DROP FUNCTION webhook.endpoint_projection_v2(uuid);
DELETE FROM auth.admin_step_up_actions WHERE action_code LIKE 'webhook.endpoint.%';
ALTER TABLE auth.admin_step_up_grants DROP CONSTRAINT ck_admin_step_up_grants_registry;
ALTER TABLE auth.admin_step_up_grants ADD CONSTRAINT ck_admin_step_up_grants_registry CHECK(
 (action_code='invoice.resolve_no_valid_payment' AND resource_type='INVOICE') OR (action_code='merchant.create' AND resource_type='MERCHANT_COLLECTION')
 OR (action_code IN('store.create','merchant.update_configuration','merchant.activate') AND resource_type='MERCHANT')
 OR (action_code IN('store.update_configuration','store.activate','api_key.create') AND resource_type='STORE') OR (action_code='api_key.revoke' AND resource_type='API_KEY'));
ALTER TABLE infra.admin_command_response_snapshots DROP CONSTRAINT ck_admin_command_response_snapshots_payload,DROP CONSTRAINT ck_admin_command_response_snapshots_resource;
DROP FUNCTION infra.is_valid_admin_tenant_response_snapshot(varchar,jsonb);
ALTER FUNCTION infra.is_valid_admin_tenant_response_snapshot_v20(varchar,jsonb) RENAME TO is_valid_admin_tenant_response_snapshot;
ALTER TABLE infra.admin_command_response_snapshots ADD CONSTRAINT ck_admin_command_response_snapshots_resource CHECK(resource_type IN('MERCHANT','STORE','API_KEY')),
 ADD CONSTRAINT ck_admin_command_response_snapshots_payload CHECK(infra.is_valid_admin_tenant_response_snapshot(resource_type,response_payload));
ALTER TABLE infra.admin_command_idempotency DROP CONSTRAINT ck_admin_command_idempotency_resource;
ALTER TABLE infra.admin_command_idempotency ADD CONSTRAINT ck_admin_command_idempotency_resource CHECK(resource_type IN('MERCHANT','STORE','API_KEY'));
ALTER TABLE webhook.verification_attempts DROP CONSTRAINT ck_webhook_verification_challenge_envelope;
ALTER TABLE webhook.verification_attempts ADD CONSTRAINT ck_webhook_verification_challenge_envelope CHECK(challenge_ciphertext IS NOT NULL AND octet_length(challenge_ciphertext) BETWEEN 32 AND 272 AND challenge_nonce IS NOT NULL AND octet_length(challenge_nonce)=12 AND challenge_key_version>=1);
ALTER TABLE webhook.secret_versions DROP CONSTRAINT ck_webhook_secret_issuance,DROP CONSTRAINT uq_webhook_secret_issuance,DROP COLUMN issuance_id;
ALTER TABLE webhook.endpoints DROP COLUMN description;
GRANT EXECUTE ON FUNCTION webhook.request_endpoint_verification_v2(uuid,varchar,uuid,uuid,bigint,bytea,bytea,bytea,bytea,integer,integer),webhook.create_endpoint_v1(uuid,varchar,uuid,uuid,text,varchar,bytea,bytea,integer,uuid,uuid,text,inet,varchar,varchar),webhook.activate_endpoint_v1(varchar,uuid,uuid,bigint,uuid,uuid,uuid,text,inet,varchar,varchar),webhook.rotate_endpoint_secret_v1(varchar,uuid,uuid,bigint,bytea,bytea,integer,integer,uuid,uuid,text,inet,varchar,varchar),webhook.disable_endpoint_v1(varchar,uuid,uuid,bigint,uuid,uuid,text,inet,varchar,varchar) TO w2cpay_api;
RESET ROLE;
COMMIT;
