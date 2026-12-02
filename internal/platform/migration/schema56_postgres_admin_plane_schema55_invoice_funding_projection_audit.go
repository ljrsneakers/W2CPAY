package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"math/big"
	"regexp"
	"strconv"
)

const (
	schema56PostgresAdminPlaneInvoiceFundingProjectionAuditVersion = "schema55-invoice-funding-projection-audit-v1"
	schema56PostgresAdminPlaneInvoiceFundingProjectionAuditDomain  = "w2cpay/schema56/admin-plane/schema55/invoice-funding-projection-audit/v1"
	schema56PostgresAdminPlaneInvoiceFundingProjectionRawWidth     = 9
)

var errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit = errors.New(
	"schema56 PostgreSQL admin-plane invoice funding projection audit refused",
)

var schema56PostgresAdminPlaneInvoiceFundingAtomicPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,77})$`)

type schema56PostgresAdminPlaneInvoiceFundingProjectionAuditTransaction interface {
	loadInvoiceFundingProjectionRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

// The query recomputes funding from all confirmed Allocations. It does not use
// a cached Invoice amount as an input to the sum and preserves every Invoice,
// including the zero-allocation state, through the LEFT JOIN.
func schema56PostgresAdminPlaneInvoiceFundingProjectionAuditSQL() string {
	return `
SELECT
	invoice.id::text,
	invoice.expected_amount_atomic::text,
	invoice.confirmed_amount_atomic::text,
	invoice.received_amount_atomic::text,
	COALESCE(sum(allocation.allocated_amount_atomic)
		FILTER (WHERE allocation.status = 'CONFIRMED'),0)::text,
	invoice.funding_outcome::text,
	invoice.status::text,
	CASE WHEN invoice.review_required THEN 'true' ELSE 'false' END,
	invoice.invoice_version::text
FROM payments.invoices AS invoice
LEFT JOIN payments.payment_allocations AS allocation
  ON allocation.invoice_id = invoice.id
GROUP BY invoice.id
ORDER BY invoice.id`
}

func schema56PostgresAdminPlaneAuditInvoiceFundingProjection(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneInvoiceFundingProjectionAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit
	}
	rows, err := transaction.loadInvoiceFundingProjectionRows(
		ctx, capability, schema56PostgresAdminPlaneInvoiceFundingProjectionAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit
	}
	return schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows(rows)
}

func schema56PostgresAdminPlaneClassifyInvoiceFundingProjectionRows(
	rows [][]string,
) ([sha256.Size]byte, error) {
	previous := ""
	for _, row := range rows {
		invoiceID, err := schema56PostgresAdminPlaneValidateInvoiceFundingProjectionRow(row)
		if err != nil || (previous != "" && previous >= invoiceID) {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit
		}
		previous = invoiceID
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneInvoiceFundingProjectionAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneInvoiceFundingProjectionAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneValidateInvoiceFundingProjectionRow(row []string) (string, error) {
	if len(row) != schema56PostgresAdminPlaneInvoiceFundingProjectionRawWidth ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[0]) ||
		!schema56PostgresAdminPlaneInvoiceFundingAtomicPattern.MatchString(row[1]) || row[1] == "0" ||
		!schema56PostgresAdminPlaneInvoiceFundingAtomicPattern.MatchString(row[2]) ||
		!schema56PostgresAdminPlaneInvoiceFundingAtomicPattern.MatchString(row[3]) ||
		!schema56PostgresAdminPlaneInvoiceFundingAtomicPattern.MatchString(row[4]) ||
		(row[7] != "true" && row[7] != "false") {
		return "", errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit
	}
	expected, expectedOK := new(big.Int).SetString(row[1], 10)
	confirmed, confirmedOK := new(big.Int).SetString(row[2], 10)
	received, receivedOK := new(big.Int).SetString(row[3], 10)
	allocationSum, allocationOK := new(big.Int).SetString(row[4], 10)
	version, versionErr := strconv.ParseUint(row[8], 10, 63)
	if !expectedOK || !confirmedOK || !receivedOK || !allocationOK ||
		versionErr != nil || strconv.FormatUint(version, 10) != row[8] || version < 1 ||
		confirmed.Cmp(allocationSum) != 0 || received.Cmp(allocationSum) != 0 {
		return "", errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit
	}
	if allocationSum.Sign() == 0 {
		if row[5] != "NONE" || !schema56PostgresAdminPlaneValidUnfundedInvoiceState(row[6], row[7], version) {
			return "", errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit
		}
		return row[0], nil
	}
	if allocationSum.Cmp(expected) != 0 || row[5] != "EXACT" ||
		!schema56PostgresAdminPlaneValidFundedInvoiceState(row[6], row[7], version) {
		return "", errSchema56PostgresAdminPlaneInvoiceFundingProjectionAudit
	}
	return row[0], nil
}

func schema56PostgresAdminPlaneValidUnfundedInvoiceState(status, review string, version uint64) bool {
	switch status {
	case "PENDING":
		return review == "false" && version >= 1
	case "EXPIRED", "CANCELLED":
		return review == "false" && version >= 2
	case "MANUAL_REVIEW":
		return review == "true" && version >= 2
	default:
		return false
	}
}

func schema56PostgresAdminPlaneValidFundedInvoiceState(status, review string, version uint64) bool {
	switch status {
	case "DETECTED":
		return review == "false" && version >= 2
	case "CONFIRMING":
		return review == "false" && version >= 3
	case "PAID":
		return review == "false" && version >= 4
	case "MANUAL_REVIEW":
		return review == "true" && version >= 5
	default:
		return false
	}
}
