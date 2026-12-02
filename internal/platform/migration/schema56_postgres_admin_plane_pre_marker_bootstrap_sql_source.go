package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

const (
	schema56PostgresAdminPlanePreMarkerBootstrapSchema   = "w2cpay_migration_admin"
	schema56PostgresAdminPlanePreMarkerBootstrapRelation = "w2cpay_migration_admin.admin_plane_crash_records_v1"

	schema56PostgresAdminPlanePreMarkerBootstrapSQLSourceDomain = "w2cpay/schema56/admin-plane/pre-marker-bootstrap-sql-source/v1"

	// Updated only together with the complete registry below. The digest is
	// deliberately compiled into the binary so neither a caller nor a file can
	// substitute bootstrap DDL at runtime.
	schema56PostgresAdminPlanePreMarkerBootstrapSQLSourceApprovedSHA256 = "7ca31222c423444d0dd150abae427f73842341f43a5e75e24bbfd91dc7b26858"
)

var errSchema56PostgresAdminPlanePreMarkerBootstrapSQLSource = errors.New(
	"schema56 PostgreSQL admin-plane pre-marker bootstrap SQL source refused",
)

const schema56PostgresAdminPlanePreMarkerBootstrapCreateSchemaSQL = `
CREATE SCHEMA w2cpay_migration_admin AUTHORIZATION w2cpay_owner`

const schema56PostgresAdminPlanePreMarkerBootstrapRevokeSchemaSQL = `
REVOKE ALL ON SCHEMA w2cpay_migration_admin FROM PUBLIC`

const schema56PostgresAdminPlanePreMarkerBootstrapCreateRelationSQL = `
CREATE TABLE w2cpay_migration_admin.admin_plane_crash_records_v1 (
	selector_sha256 bytea NOT NULL
		CONSTRAINT admin_plane_crash_records_v1_selector_octets CHECK (pg_catalog.octet_length(selector_sha256) = 32),
	stopped_receipt_sha256 bytea NOT NULL
		CONSTRAINT admin_plane_crash_records_v1_stopped_receipt_octets CHECK (pg_catalog.octet_length(stopped_receipt_sha256) = 32),
	manifest_sha256 bytea NOT NULL
		CONSTRAINT admin_plane_crash_records_v1_manifest_octets CHECK (pg_catalog.octet_length(manifest_sha256) = 32),
	phase smallint NOT NULL
		CONSTRAINT admin_plane_crash_records_v1_phase_range CHECK (phase BETWEEN 1 AND 3),
	record_raw bytea NOT NULL
		CONSTRAINT admin_plane_crash_records_v1_record_raw_octets CHECK (pg_catalog.octet_length(record_raw) = 614),
	record_sha256 bytea NOT NULL
		CONSTRAINT admin_plane_crash_records_v1_record_octets CHECK (pg_catalog.octet_length(record_sha256) = 32),
	prior_record_sha256 bytea NOT NULL
		CONSTRAINT admin_plane_crash_records_v1_prior_octets CHECK (pg_catalog.octet_length(prior_record_sha256) = 32),
	CONSTRAINT admin_plane_crash_records_v1_key_phase_pkey PRIMARY KEY
		(selector_sha256, stopped_receipt_sha256, manifest_sha256, phase),
	CONSTRAINT admin_plane_crash_records_v1_record_sha256_key UNIQUE (record_sha256)
)`

const schema56PostgresAdminPlanePreMarkerBootstrapEnableRLSSQL = `
ALTER TABLE w2cpay_migration_admin.admin_plane_crash_records_v1 ENABLE ROW LEVEL SECURITY`

const schema56PostgresAdminPlanePreMarkerBootstrapForceRLSSQL = `
ALTER TABLE w2cpay_migration_admin.admin_plane_crash_records_v1 FORCE ROW LEVEL SECURITY`

const schema56PostgresAdminPlanePreMarkerBootstrapCreatePolicySQL = `
CREATE POLICY admin_plane_crash_records_v1_migration_owner_only
	ON w2cpay_migration_admin.admin_plane_crash_records_v1
	AS PERMISSIVE
	FOR ALL
	TO w2cpay_owner
	USING (CURRENT_USER = 'w2cpay_owner'::name)
	WITH CHECK (CURRENT_USER = 'w2cpay_owner'::name)`

const schema56PostgresAdminPlanePreMarkerBootstrapRevokeRelationSQL = `
REVOKE ALL ON TABLE w2cpay_migration_admin.admin_plane_crash_records_v1 FROM PUBLIC`

const schema56PostgresAdminPlanePreMarkerBootstrapSetSynchronousCommitSQL = `
SET LOCAL synchronous_commit = 'on'`

// ACCESS SHARE is the strongest marker lock available to the stopped migration
// owner under the classifier's deliberate read-only marker ACL. The enclosing
// external lease, ALLOW_CONNECTIONS=false fence and exact backend drain exclude
// concurrent migration writers; this lock additionally prevents relation DDL
// for the lifetime of the atomic bootstrap transaction.
const schema56PostgresAdminPlanePreMarkerBootstrapLockMarkerSQL = `
LOCK TABLE public.schema_migrations IN ACCESS SHARE MODE`

const schema56PostgresAdminPlanePreMarkerBootstrapExistenceSQL = `
SELECT
	pg_catalog.to_regnamespace($1::text) IS NOT NULL,
	pg_catalog.to_regclass($2::text) IS NOT NULL`

// This query rejects partial, renamed or privilege-broadened catalog state.
// It checks the permanent relation, exact owner, seven fixed columns, primary
// and unique indexes, seven named checks, one owner-only policy,
// forced RLS, no triggers and no ACL entry for any non-owner principal.
const schema56PostgresAdminPlanePreMarkerBootstrapCatalogSQL = `
WITH namespace_row AS (
	SELECT namespace.oid, namespace.nspowner, namespace.nspacl
	FROM pg_catalog.pg_namespace AS namespace
	WHERE namespace.nspname = 'w2cpay_migration_admin'
), relation_row AS (
	SELECT relation.oid, relation.relowner, relation.relacl,
		relation.relkind, relation.relpersistence, relation.relrowsecurity,
		relation.relforcerowsecurity, relation.relreplident
	FROM pg_catalog.pg_class AS relation
	JOIN namespace_row AS namespace ON namespace.oid = relation.relnamespace
	WHERE relation.relname = 'admin_plane_crash_records_v1'
), columns_exact AS (
	SELECT count(*) = 7 AND bool_and(CASE attribute.attnum
		WHEN 1 THEN attribute.attname = 'selector_sha256' AND attribute.atttypid = 'bytea'::regtype AND attribute.attnotnull AND attribute.atthasdef = false
		WHEN 2 THEN attribute.attname = 'stopped_receipt_sha256' AND attribute.atttypid = 'bytea'::regtype AND attribute.attnotnull AND attribute.atthasdef = false
		WHEN 3 THEN attribute.attname = 'manifest_sha256' AND attribute.atttypid = 'bytea'::regtype AND attribute.attnotnull AND attribute.atthasdef = false
		WHEN 4 THEN attribute.attname = 'phase' AND attribute.atttypid = 'smallint'::regtype AND attribute.attnotnull AND attribute.atthasdef = false
		WHEN 5 THEN attribute.attname = 'record_raw' AND attribute.atttypid = 'bytea'::regtype AND attribute.attnotnull AND attribute.atthasdef = false
		WHEN 6 THEN attribute.attname = 'record_sha256' AND attribute.atttypid = 'bytea'::regtype AND attribute.attnotnull AND attribute.atthasdef = false
		WHEN 7 THEN attribute.attname = 'prior_record_sha256' AND attribute.atttypid = 'bytea'::regtype AND attribute.attnotnull AND attribute.atthasdef = false
		ELSE false END) AS exact
	FROM relation_row AS relation
	JOIN pg_catalog.pg_attribute AS attribute ON attribute.attrelid = relation.oid
	WHERE attribute.attnum > 0 AND NOT attribute.attisdropped
), constraints_exact AS (
	SELECT count(*) = 9
		AND count(*) FILTER (WHERE constraint_row.conname = 'admin_plane_crash_records_v1_key_phase_pkey' AND constraint_row.contype = 'p' AND constraint_row.conkey = ARRAY[1,2,3,4]::smallint[]) = 1
		AND count(*) FILTER (WHERE constraint_row.conname = 'admin_plane_crash_records_v1_record_sha256_key' AND constraint_row.contype = 'u' AND constraint_row.conkey = ARRAY[6]::smallint[]) = 1
		AND count(*) FILTER (WHERE constraint_row.conname = 'admin_plane_crash_records_v1_selector_octets' AND constraint_row.contype = 'c' AND pg_catalog.pg_get_constraintdef(constraint_row.oid, true) = 'CHECK (octet_length(selector_sha256) = 32)') = 1
		AND count(*) FILTER (WHERE constraint_row.conname = 'admin_plane_crash_records_v1_stopped_receipt_octets' AND constraint_row.contype = 'c' AND pg_catalog.pg_get_constraintdef(constraint_row.oid, true) = 'CHECK (octet_length(stopped_receipt_sha256) = 32)') = 1
		AND count(*) FILTER (WHERE constraint_row.conname = 'admin_plane_crash_records_v1_manifest_octets' AND constraint_row.contype = 'c' AND pg_catalog.pg_get_constraintdef(constraint_row.oid, true) = 'CHECK (octet_length(manifest_sha256) = 32)') = 1
		AND count(*) FILTER (WHERE constraint_row.conname = 'admin_plane_crash_records_v1_phase_range' AND constraint_row.contype = 'c' AND pg_catalog.pg_get_constraintdef(constraint_row.oid, true) = 'CHECK (phase >= 1 AND phase <= 3)') = 1
		AND count(*) FILTER (WHERE constraint_row.conname = 'admin_plane_crash_records_v1_record_raw_octets' AND constraint_row.contype = 'c' AND pg_catalog.pg_get_constraintdef(constraint_row.oid, true) = 'CHECK (octet_length(record_raw) = 614)') = 1
		AND count(*) FILTER (WHERE constraint_row.conname = 'admin_plane_crash_records_v1_record_octets' AND constraint_row.contype = 'c' AND pg_catalog.pg_get_constraintdef(constraint_row.oid, true) = 'CHECK (octet_length(record_sha256) = 32)') = 1
		AND count(*) FILTER (WHERE constraint_row.conname = 'admin_plane_crash_records_v1_prior_octets' AND constraint_row.contype = 'c' AND pg_catalog.pg_get_constraintdef(constraint_row.oid, true) = 'CHECK (octet_length(prior_record_sha256) = 32)') = 1 AS exact
	FROM relation_row AS relation
	JOIN pg_catalog.pg_constraint AS constraint_row ON constraint_row.conrelid = relation.oid
), indexes_exact AS (
	SELECT count(*) = 2
		AND bool_and(index_row.indisvalid AND index_row.indisready AND index_row.indisunique)
		AND count(*) FILTER (WHERE index_row.indisprimary AND index_row.indkey = '1 2 3 4'::int2vector) = 1
		AND count(*) FILTER (WHERE NOT index_row.indisprimary AND index_row.indkey = '6'::int2vector) = 1 AS exact
	FROM relation_row AS relation
	JOIN pg_catalog.pg_index AS index_row ON index_row.indrelid = relation.oid
), policies_exact AS (
	SELECT count(*) = 1
		AND bool_and(policy.polname = 'admin_plane_crash_records_v1_migration_owner_only'
			AND policy.polpermissive
			AND policy.polcmd = '*'
			AND policy.polroles = ARRAY['w2cpay_owner'::regrole::oid]
			AND pg_catalog.pg_get_expr(policy.polqual, policy.polrelid) = '(CURRENT_USER = ''w2cpay_owner''::name)'
			AND pg_catalog.pg_get_expr(policy.polwithcheck, policy.polrelid) = '(CURRENT_USER = ''w2cpay_owner''::name)') AS exact
	FROM relation_row AS relation
	JOIN pg_catalog.pg_policy AS policy ON policy.polrelid = relation.oid
)
SELECT
	(SELECT count(*) FROM namespace_row) = 1
	AND (SELECT pg_catalog.pg_get_userbyid(nspowner) = 'w2cpay_owner' FROM namespace_row)
	AND NOT EXISTS (
		SELECT 1 FROM namespace_row AS namespace,
		LATERAL pg_catalog.aclexplode(COALESCE(namespace.nspacl, pg_catalog.acldefault('n', namespace.nspowner))) AS acl
		WHERE acl.grantee <> namespace.nspowner
	)
	AND (SELECT count(*) FROM relation_row) = 1
	AND (SELECT pg_catalog.pg_get_userbyid(relowner) = 'w2cpay_owner'
		AND relkind = 'r' AND relpersistence = 'p'
		AND relrowsecurity AND relforcerowsecurity AND relreplident = 'd'
		FROM relation_row)
	AND NOT EXISTS (
		SELECT 1 FROM relation_row AS relation,
		LATERAL pg_catalog.aclexplode(COALESCE(relation.relacl, pg_catalog.acldefault('r', relation.relowner))) AS acl
		WHERE acl.grantee <> relation.relowner
	)
	AND (SELECT exact FROM columns_exact)
	AND (SELECT exact FROM constraints_exact)
	AND (SELECT exact FROM indexes_exact)
	AND (SELECT exact FROM policies_exact)
	AND NOT EXISTS (
		SELECT 1 FROM relation_row AS relation
		JOIN pg_catalog.pg_trigger AS trigger_row ON trigger_row.tgrelid = relation.oid
		WHERE NOT trigger_row.tgisinternal
	)`

const schema56PostgresAdminPlanePreMarkerBootstrapInsertSQL = `
INSERT INTO w2cpay_migration_admin.admin_plane_crash_records_v1 (
	selector_sha256, stopped_receipt_sha256, manifest_sha256, phase,
	record_raw, record_sha256, prior_record_sha256
) VALUES ($1::bytea, $2::bytea, $3::bytea, $4::smallint, $5::bytea, $6::bytea, $7::bytea)`

const schema56PostgresAdminPlanePreMarkerBootstrapLoadSQL = `
SELECT record_raw
FROM w2cpay_migration_admin.admin_plane_crash_records_v1
WHERE selector_sha256 = $1::bytea
	AND stopped_receipt_sha256 = $2::bytea
	AND manifest_sha256 = $3::bytea
ORDER BY phase`

func schema56PostgresAdminPlanePreMarkerBootstrapSQLSource() [13]string {
	return [13]string{
		schema56PostgresAdminPlanePreMarkerBootstrapSetSynchronousCommitSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapLockMarkerSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapExistenceSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapCreateSchemaSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapRevokeSchemaSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapCreateRelationSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapEnableRLSSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapForceRLSSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapCreatePolicySQL,
		schema56PostgresAdminPlanePreMarkerBootstrapRevokeRelationSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapCatalogSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapInsertSQL,
		schema56PostgresAdminPlanePreMarkerBootstrapLoadSQL,
	}
}

func schema56PostgresAdminPlanePreMarkerBootstrapSQLSourceSHA256() [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlanePreMarkerBootstrapSQLSourceDomain)
	for _, statement := range schema56PostgresAdminPlanePreMarkerBootstrapSQLSource() {
		schema56PostgresAdminPlaneCrashWriteString(hash, statement)
	}
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneRequireApprovedPreMarkerBootstrapSQLSource() error {
	digest := schema56PostgresAdminPlanePreMarkerBootstrapSQLSourceSHA256()
	if hex.EncodeToString(digest[:]) != schema56PostgresAdminPlanePreMarkerBootstrapSQLSourceApprovedSHA256 {
		return errSchema56PostgresAdminPlanePreMarkerBootstrapSQLSource
	}
	return nil
}
