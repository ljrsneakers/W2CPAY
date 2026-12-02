package m55startupgate

import (
	"reflect"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

type factsColumn struct {
	ordinal uint8
	name    string
	pgOID   uint32
	goDest  string
}

var factsABI = [...]factsColumn{
	{1, "session_login", pgtype.TextOID, "*string"},
	{2, "current_role", pgtype.TextOID, "*string"},
	{3, "database_name", pgtype.TextOID, "*string"},
	{4, "database_oid", pgtype.Int8OID, "*int64"},
	{5, "server_major", pgtype.Int4OID, "*int32"},
	{6, "in_recovery", pgtype.BoolOID, "*bool"},
	{7, "transaction_read_only", pgtype.BoolOID, "*bool"},
	{8, "search_path", pgtype.TextOID, "*string"},
	{9, "application_name", pgtype.TextOID, "*string"},
	{10, "system_identifier", pgtype.Int8OID, "*int64"},
	{11, "timeline_id", pgtype.Int4OID, "*int32"},
	{12, "previous_timeline_id", pgtype.Int4OID, "*int32"},
	{13, "tls_in_use", pgtype.BoolOID, "*bool"},
	{14, "cluster_identity", pgtype.UUIDOID, "*pgtype.UUID"},
	{15, "deployment_epoch", pgtype.Int8OID, "*int64"},
	{16, "catalog_version", pgtype.Int4OID, "*int32"},
	{17, "identity_observed_at", pgtype.TimestamptzOID, "*time.Time"},
	{18, "membership_count", pgtype.Int8OID, "*int64"},
	{19, "role_graph_ok", pgtype.BoolOID, "*bool"},
	{20, "function_catalog_ok", pgtype.BoolOID, "*bool"},
	{21, "acl_surface_ok", pgtype.BoolOID, "*bool"},
	{22, "catalog_digest", pgtype.ByteaOID, "*[]uint8"},
	{23, "acl_digest", pgtype.ByteaOID, "*[]uint8"},
	{24, "default_transaction_read_only", pgtype.BoolOID, "*bool"},
	{25, "timezone", pgtype.TextOID, "*string"},
	{26, "datestyle", pgtype.TextOID, "*string"},
	{27, "client_encoding", pgtype.TextOID, "*string"},
	{28, "row_security", pgtype.TextOID, "*string"},
	{29, "statement_timeout", pgtype.TextOID, "*string"},
	{30, "lock_timeout", pgtype.TextOID, "*string"},
	{31, "idle_in_transaction_session_timeout", pgtype.TextOID, "*string"},
}

func validateFactsABI(fields []pgconn.FieldDescription) bool {
	if len(fields) != len(factsABI) {
		return false
	}
	for i, field := range fields {
		want := factsABI[i]
		if int(want.ordinal) != i+1 || field.Name != want.name || field.DataTypeOID != want.pgOID {
			return false
		}
	}
	return true
}

type factsScanner interface{ Scan(...any) error }

type factsRows interface {
	FieldDescriptions() []pgconn.FieldDescription
	Next() bool
	Scan(...any) error
	Err() error
}

func readFactsRows(rows factsRows) (facts, bool) {
	if rows == nil || !validateFactsABI(rows.FieldDescriptions()) || !rows.Next() {
		return facts{}, false
	}
	f, ok := scanFactsRow(rows)
	if !ok || rows.Next() || rows.Err() != nil {
		return facts{}, false
	}
	return f, true
}

func scanFactsRow(row factsScanner) (facts, bool) {
	var f facts
	var identity pgtype.UUID
	var catalog, acl []byte
	dest := []any{&f.session, &f.current, &f.database, &f.databaseOID, &f.serverMajor, &f.recovery, &f.readOnly, &f.searchPath, &f.application, &f.systemID, &f.timeline, &f.previousTimeline, &f.tls, &identity, &f.epoch, &f.catalogVersion, &f.observedAt, &f.membershipCount, &f.roleGraphOK, &f.functionCatalogOK, &f.aclSurfaceOK, &catalog, &acl, &f.defaultReadOnly, &f.timeZone, &f.dateStyle, &f.clientEncoding, &f.rowSecurity, &f.statementTimeout, &f.lockTimeout, &f.idleTxTimeout}
	if len(dest) != len(factsABI) {
		return facts{}, false
	}
	for i := range dest {
		if reflect.TypeOf(dest[i]).String() != factsABI[i].goDest {
			return facts{}, false
		}
	}
	if row == nil || row.Scan(dest...) != nil || !identity.Valid || len(catalog) != 32 || len(acl) != 32 {
		clear(catalog)
		clear(acl)
		return facts{}, false
	}
	f.clusterID = identity.Bytes
	copy(f.catalogDigest[:], catalog)
	copy(f.aclDigest[:], acl)
	clear(catalog)
	clear(acl)
	return f, true
}
