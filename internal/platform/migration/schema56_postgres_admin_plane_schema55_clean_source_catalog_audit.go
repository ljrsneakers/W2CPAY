package migration

import (
	"context"
	"crypto/sha256"
	"errors"
)

const (
	schema56PostgresAdminPlaneCleanSourceCatalogAuditVersion = "schema55-clean-source-catalog-audit-v1"
	schema56PostgresAdminPlaneCleanSourceCatalogAuditDomain  = "w2cpay/schema56/admin-plane/schema55/clean-source-catalog-audit/v1"
	schema56PostgresAdminPlaneCleanSourceCatalogRawWidth     = 5

	schema56PostgresAdminPlaneSchema55MigrationUpSHA256   = "c069e83fa24451b92b637a434537817aae4cf80e46e061d926d41699a8ffa772"
	schema56PostgresAdminPlaneSchema55MigrationDownSHA256 = "8e042655c6bdd1750e46e6f288d9a74c6d0fec11e810fc0d84e973394efc6a2f"
	schema56PostgresAdminPlaneSchema55CatalogSHA256       = "5a8f975684e5474cf7f5f3af6580d3db8e0e03abc086cbcfca81e613b5ed2129"
)

var errSchema56PostgresAdminPlaneCleanSourceCatalogAudit = errors.New(
	"schema56 PostgreSQL admin-plane clean Schema55 source/catalog audit refused",
)

type schema56PostgresAdminPlaneCleanSourceCatalogAuditTransaction interface {
	loadCleanSourceCatalogRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

// The source bytes are code-owned constants. The live database independently
// proves the single clean marker and the exact catalog result of those bytes.
// Missing catalog objects fail at query evaluation; coordinated metadata/body
// drift produces <MISMATCH> and is rejected by the Go comparator.
func schema56PostgresAdminPlaneCleanSourceCatalogAuditSQL() string {
	return `
WITH marker AS (
	SELECT count(*) AS row_count, max(version) AS version, bool_or(dirty) AS dirty
	FROM public.schema_migrations
), assertion AS (
	SELECT
		pg_catalog.pg_get_userbyid(procedure_row.proowner) AS owner,
		procedure_row.proacl::text AS acl,
		pg_catalog.encode(public.digest(pg_catalog.convert_to(
			pg_catalog.replace(pg_catalog.pg_get_functiondef(procedure_row.oid),E'\r\n',E'\n'),
			'UTF8'),'sha256'),'hex') AS definition_sha256
	FROM pg_catalog.pg_proc AS procedure_row
	WHERE procedure_row.oid='payments.assert_v28_invoice_funding_v1()'::regprocedure
), writer AS (
	SELECT
		pg_catalog.pg_get_userbyid(procedure_row.proowner) AS owner,
		procedure_row.proacl::text AS acl,
		pg_catalog.encode(public.digest(pg_catalog.convert_to(
			pg_catalog.replace(pg_catalog.pg_get_functiondef(procedure_row.oid),E'\r\n',E'\n'),
			'UTF8'),'sha256'),'hex') AS definition_sha256
	FROM pg_catalog.pg_proc AS procedure_row
	WHERE procedure_row.oid=
		'payments.record_v28_exact_transition_facts_v1(uuid,character varying,uuid,uuid,character varying,character varying)'::regprocedure
), exact_trigger AS (
	SELECT
		trigger_row.tgenabled::text AS enabled,
		trigger_row.tgdeferrable AS is_deferrable,
		trigger_row.tginitdeferred AS is_initially_deferred,
		trigger_row.tgfoid AS function_oid,
		pg_catalog.encode(public.digest(pg_catalog.convert_to(
			pg_catalog.replace(pg_catalog.pg_get_triggerdef(trigger_row.oid,true),E'\r\n',E'\n'),
			'UTF8'),'sha256'),'hex') AS definition_sha256
	FROM pg_catalog.pg_trigger AS trigger_row
	WHERE trigger_row.tgrelid='payments.invoices'::regclass
	  AND trigger_row.tgname='ct_assert_v28_invoice_funding'
	  AND NOT trigger_row.tgisinternal
), catalog AS (
	SELECT CASE WHEN
		(SELECT count(*) FROM assertion)=1
		AND (SELECT owner FROM assertion)='w2cpay_state_owner'
		AND (SELECT acl FROM assertion)=
			'{w2cpay_state_owner=X/w2cpay_state_owner,w2cpay_table_owner=X/w2cpay_state_owner}'
		AND (SELECT definition_sha256 FROM assertion)=
			'd1a596db6769fb622f45c0738364b3db92b6105601a61a48a37d963b9993862c'
		AND (SELECT count(*) FROM writer)=1
		AND (SELECT owner FROM writer)='w2cpay_state_owner'
		AND (SELECT acl FROM writer)='{w2cpay_state_owner=X/w2cpay_state_owner}'
		AND (SELECT definition_sha256 FROM writer)=
			'8a01ee024245fbe218acb35b00de232064b06969c5b1f169a21d8dac3a590fb2'
		AND (SELECT count(*) FROM exact_trigger)=1
		AND (SELECT enabled FROM exact_trigger)='O'
		AND (SELECT is_deferrable FROM exact_trigger)
		AND (SELECT is_initially_deferred FROM exact_trigger)
		AND (SELECT function_oid FROM exact_trigger)=
			'payments.assert_v28_invoice_funding_v1()'::regprocedure::oid
		AND (SELECT definition_sha256 FROM exact_trigger)=
			'b3ab00c13b773f5d8cdc6e62aa08584274223601f5955c91c880f2a7fc92b389'
		AND NOT pg_catalog.has_schema_privilege('w2cpay_state_owner','payments','CREATE')
	THEN '` + schema56PostgresAdminPlaneSchema55CatalogSHA256 + `'
	ELSE '<MISMATCH>' END AS catalog_sha256
)
SELECT
	CASE WHEN marker.row_count=1 AND marker.version=55 THEN '55' ELSE '<MISMATCH>' END,
	CASE WHEN marker.row_count=1 AND marker.dirty=false THEN 'false' ELSE '<MISMATCH>' END,
	'` + schema56PostgresAdminPlaneSchema55MigrationUpSHA256 + `',
	'` + schema56PostgresAdminPlaneSchema55MigrationDownSHA256 + `',
	catalog.catalog_sha256
FROM marker CROSS JOIN catalog`
}

func schema56PostgresAdminPlaneAuditCleanSourceCatalog(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneCleanSourceCatalogAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneCleanSourceCatalogAudit
	}
	rows, err := transaction.loadCleanSourceCatalogRows(
		ctx, capability, schema56PostgresAdminPlaneCleanSourceCatalogAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneCleanSourceCatalogAudit
	}
	return schema56PostgresAdminPlaneClassifyCleanSourceCatalogRows(rows)
}

func schema56PostgresAdminPlaneClassifyCleanSourceCatalogRows(rows [][]string) ([sha256.Size]byte, error) {
	if len(rows) != 1 || len(rows[0]) != schema56PostgresAdminPlaneCleanSourceCatalogRawWidth {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneCleanSourceCatalogAudit
	}
	want := [schema56PostgresAdminPlaneCleanSourceCatalogRawWidth]string{
		"55",
		"false",
		schema56PostgresAdminPlaneSchema55MigrationUpSHA256,
		schema56PostgresAdminPlaneSchema55MigrationDownSHA256,
		schema56PostgresAdminPlaneSchema55CatalogSHA256,
	}
	for index, value := range want {
		if rows[0][index] != value {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneCleanSourceCatalogAudit
		}
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneCleanSourceCatalogAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneCleanSourceCatalogAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}
