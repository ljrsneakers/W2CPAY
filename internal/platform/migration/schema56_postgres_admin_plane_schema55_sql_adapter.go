package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
)

var errSchema56PostgresAdminPlaneSchema55SQLAdapter = errors.New(
	"schema56 PostgreSQL admin-plane Schema55 SQL adapter refused",
)

// This adapter owns neither a connection nor a transaction boundary. It can
// only read through the exact already-pinned C1 transaction that constructed
// it, and each loader accepts only its code-owned SQL statement and row width.
type schema56PostgresAdminPlaneSchema55SQLAdapter struct {
	transaction schema56PostgresAdminPlaneAuthorityReadTransaction
	capability  *schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState
}

var _ schema56PostgresAdminPlaneSchema55RestoreActivationAuditTransaction = (*schema56PostgresAdminPlaneSchema55SQLAdapter)(nil)

func newSchema56PostgresAdminPlaneSchema55SQLAdapter(
	transaction schema56PostgresAdminPlaneAuthorityReadTransaction,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
) (*schema56PostgresAdminPlaneSchema55SQLAdapter, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(transaction) || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) {
		return nil, errSchema56PostgresAdminPlaneSchema55SQLAdapter
	}
	return &schema56PostgresAdminPlaneSchema55SQLAdapter{
		transaction: transaction,
		capability:  capability.state,
	}, nil
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadRows(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
	expectedQuery string,
	width int,
) (result [][]string, resultErr error) {
	if adapter == nil || schema56PostgresExternalAdminPlaneNilInterface(adapter.transaction) ||
		ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state != adapter.capability || query != expectedQuery || width < 1 {
		return nil, errSchema56PostgresAdminPlaneSchema55SQLAdapter
	}
	rows, err := adapter.transaction.QueryContext(ctx, expectedQuery)
	if err != nil || schema56PostgresExternalAdminPlaneNilInterface(rows) {
		return nil, errSchema56PostgresAdminPlaneSchema55SQLAdapter
	}
	defer func() {
		if err := rows.Close(); err != nil {
			result = nil
			resultErr = errSchema56PostgresAdminPlaneSchema55SQLAdapter
		}
	}()
	columns, err := rows.Columns()
	if err != nil || len(columns) != width {
		return nil, errSchema56PostgresAdminPlaneSchema55SQLAdapter
	}
	result = make([][]string, 0)
	for rows.Next() {
		values := make([]sql.NullString, width)
		destinations := make([]any, width)
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, errSchema56PostgresAdminPlaneSchema55SQLAdapter
		}
		row := make([]string, width)
		for index, value := range values {
			if !value.Valid {
				return nil, errSchema56PostgresAdminPlaneSchema55SQLAdapter
			}
			row[index] = value.String
		}
		result = append(result, row)
	}
	if rows.Err() != nil {
		return nil, errSchema56PostgresAdminPlaneSchema55SQLAdapter
	}
	return result, nil
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadExternalCurrentPrimaryIdentityRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditSQL(), schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadRestoreManifestGenerationRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneRestoreManifestGenerationAuditSQL(), schema56PostgresAdminPlaneRestoreManifestGenerationAuditRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadCleanSourceCatalogRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneCleanSourceCatalogAuditSQL(), schema56PostgresAdminPlaneCleanSourceCatalogRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadV2AuthoritativeTransferRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneV2AuthoritativeTransferAuditSQL(), schema56PostgresAdminPlaneV2AuthoritativeTransferRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadV3AuthorityRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneV3AuthorityAuditSQL(), schema56PostgresAdminPlaneV3AuthorityRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadCompetingSplitAuthorityRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneCompetingSplitAuthorityAuditSQL(), schema56PostgresAdminPlaneCompetingSplitAuthorityRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadAllocationGlobalOwnershipRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneAllocationOwnershipAuditSQL(), schema56PostgresAdminPlaneAllocationRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadUnallocatedPositiveAuthorityRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneUnallocatedAuthorityAuditSQL(), schema56PostgresAdminPlaneUnallocatedAuthorityRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadInvoiceFundingProjectionRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneInvoiceFundingProjectionAuditSQL(), schema56PostgresAdminPlaneInvoiceFundingProjectionRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadInvoiceHistoryPaidGenerationRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditSQL(), schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadPaidOutboxEffectRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlanePaidOutboxEffectAuditSQL(), schema56PostgresAdminPlanePaidOutboxEffectRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadM29ManualReviewRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneM29ManualReviewAuditSQL(), schema56PostgresAdminPlaneM29ManualReviewRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadFulfillmentHoldACKRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneFulfillmentHoldACKAuditSQL(), schema56PostgresAdminPlaneFulfillmentHoldACKRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadDeliveryIrreversibilityRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneDeliveryIrreversibilityAuditSQL(), schema56PostgresAdminPlaneDeliveryIrreversibilityRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadImmutableMatchingWindowRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneImmutableMatchingWindowAuditSQL(), schema56PostgresAdminPlaneImmutableMatchingWindowRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadActivationRevocationImpactRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneActivationRevocationImpactAuditSQL(), schema56PostgresAdminPlaneActivationRevocationImpactAuditRawWidth)
}

func (adapter *schema56PostgresAdminPlaneSchema55SQLAdapter) loadRecoveryV2AuthorityRows(
	ctx context.Context, capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability, query string,
) ([][]string, error) {
	return adapter.loadRows(ctx, capability, query, schema56PostgresAdminPlaneRecoveryV2AuthorityAuditSQL(), schema56PostgresAdminPlaneRecoveryV2AuthorityAuditRawWidth)
}
