package migration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strconv"
)

const (
	schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditVersion  = "schema55-external-current-primary-binding-audit-v1"
	schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditDomain   = "w2cpay/schema56/admin-plane/schema55/external-current-primary-binding-audit/v1"
	schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditRawWidth = 3
)

var errSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingAudit = errors.New(
	"schema56 PostgreSQL admin-plane external current-primary binding audit refused",
)

type schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditTransaction interface {
	loadExternalCurrentPrimaryIdentityRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

// The database name and OID remain observations. They become usable only when
// the pinned physical connection reports the same cluster system identifier,
// OID and name selected by the external root, while its callback lifetime is
// still open.
func schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditSQL() string {
	return `
SELECT control.system_identifier::text,database.oid::text,database.datname::text
FROM pg_catalog.pg_control_system() AS control
JOIN pg_catalog.pg_database AS database ON database.datname = pg_catalog.current_database()
ORDER BY control.system_identifier,database.oid,database.datname`
}

func schema56PostgresAdminPlaneAuditExternalCurrentPrimaryBinding(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	transaction schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, lease) != nil ||
		!lease.lifetime.isOpen() {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingAudit
	}
	rows, err := transaction.loadExternalCurrentPrimaryIdentityRows(
		ctx, capability, schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditSQL(),
	)
	if err != nil || !lease.lifetime.isOpen() {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingAudit
	}
	return schema56PostgresAdminPlaneClassifyExternalCurrentPrimaryBindingRows(selector, lease, rows)
}

func schema56PostgresAdminPlaneClassifyExternalCurrentPrimaryBindingRows(
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	rows [][]string,
) ([sha256.Size]byte, error) {
	if schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, lease) != nil ||
		!lease.lifetime.isOpen() || len(rows) != 1 ||
		len(rows[0]) != schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditRawWidth {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingAudit
	}
	row := rows[0]
	oid, err := strconv.ParseUint(row[1], 10, 32)
	if err != nil || oid == 0 || strconv.FormatUint(oid, 10) != row[1] ||
		row[0] != selector.clusterSystemID || uint32(oid) != selector.targetDatabaseOID ||
		row[2] != selector.targetDatabaseName || row[0] != lease.clusterSystemID ||
		uint32(oid) != lease.targetDatabaseOID || row[2] != lease.targetDatabaseName {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingAudit
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditVersion)
	_, _ = hash.Write(selector.deploymentRootSHA256[:])
	_, _ = hash.Write(lease.leaseID[:])
	_, _ = hash.Write(lease.factsSHA256[:])
	schema56PostgresAdminPlaneCrashWriteString(hash, row[0])
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], oid)
	_, _ = hash.Write(number[:])
	schema56PostgresAdminPlaneCrashWriteString(hash, row[2])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}
