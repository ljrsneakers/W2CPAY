package migration

import (
	"context"
	"crypto/sha256"
	"errors"
)

const (
	schema56PostgresAdminPlaneSchema55BusinessFingerprintVersion = "schema55-business-fingerprint-v1"
	schema56PostgresAdminPlaneSchema55BusinessFingerprintDomain  = "w2cpay/schema56/admin-plane/schema55/business-fingerprint/v1"
)

var errSchema56PostgresAdminPlaneSchema55BusinessFingerprint = errors.New(
	"schema56 PostgreSQL admin-plane Schema55 business fingerprint refused",
)

// This interface can only be satisfied by a transaction-scoped implementation
// of all thirteen executable audit domains. It accepts no rows, SQL, digests or
// decisions from its caller.
type schema56PostgresAdminPlaneSchema55BusinessFingerprintTransaction interface {
	schema56PostgresAdminPlaneCleanSourceCatalogAuditTransaction
	schema56PostgresAdminPlaneV2AuthoritativeTransferAuditTransaction
	schema56PostgresAdminPlaneV3AuthorityAuditTransaction
	schema56PostgresAdminPlaneCompetingSplitAuthorityAuditTransaction
	schema56PostgresAdminPlaneAllocationOwnershipAuditTransaction
	schema56PostgresAdminPlaneUnallocatedAuthorityAuditTransaction
	schema56PostgresAdminPlaneInvoiceFundingProjectionAuditTransaction
	schema56PostgresAdminPlaneInvoiceHistoryPaidGenerationAuditTransaction
	schema56PostgresAdminPlanePaidOutboxEffectAuditTransaction
	schema56PostgresAdminPlaneM29ManualReviewAuditTransaction
	schema56PostgresAdminPlaneFulfillmentHoldACKAuditTransaction
	schema56PostgresAdminPlaneDeliveryIrreversibilityAuditTransaction
	schema56PostgresAdminPlaneImmutableMatchingWindowAuditTransaction
}

type schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents struct {
	cleanSource          [sha256.Size]byte
	v2Authority          [sha256.Size]byte
	v3Authority          [sha256.Size]byte
	competingAuthority   [sha256.Size]byte
	allocationOwnership  [sha256.Size]byte
	unallocatedAuthority [sha256.Size]byte
	invoiceFunding       [sha256.Size]byte
	invoiceHistory       [sha256.Size]byte
	paidOutbox           [sha256.Size]byte
	manualReview         [sha256.Size]byte
	fulfillment          [sha256.Size]byte
	delivery             [sha256.Size]byte
	matchingWindow       [sha256.Size]byte
}

func schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneSchema55BusinessFingerprintTransaction,
) ([sha256.Size]byte, error) {
	components, err := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprintComponents(
		ctx,
		capability,
		transaction,
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	return schema56PostgresAdminPlaneComposeSchema55BusinessFingerprint(components)
}

func schema56PostgresAdminPlaneAuditSchema55BusinessFingerprintComponents(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneSchema55BusinessFingerprintTransaction,
) (schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}

	cleanSource, err := schema56PostgresAdminPlaneAuditCleanSourceCatalog(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	v2Authority, err := schema56PostgresAdminPlaneAuditV2AuthoritativeTransfers(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	v3Authority, err := schema56PostgresAdminPlaneAuditV3Authority(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	competingAuthority, err := schema56PostgresAdminPlaneAuditCompetingSplitAuthority(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	allocationOwnership, err := schema56PostgresAdminPlaneAuditAllocationGlobalOwnership(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	unallocatedAuthority, err := schema56PostgresAdminPlaneAuditUnallocatedPositiveAuthority(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	invoiceFunding, err := schema56PostgresAdminPlaneAuditInvoiceFundingProjection(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	invoiceHistory, err := schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	paidOutbox, err := schema56PostgresAdminPlaneAuditPaidOutboxEffect(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	manualReview, err := schema56PostgresAdminPlaneAuditM29ManualReview(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	fulfillment, err := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	delivery, err := schema56PostgresAdminPlaneAuditDeliveryIrreversibility(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	matchingWindow, err := schema56PostgresAdminPlaneAuditImmutableMatchingWindow(ctx, capability, transaction)
	if err != nil {
		return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	return schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{
		cleanSource:          cleanSource,
		v2Authority:          v2Authority,
		v3Authority:          v3Authority,
		competingAuthority:   competingAuthority,
		allocationOwnership:  allocationOwnership,
		unallocatedAuthority: unallocatedAuthority,
		invoiceFunding:       invoiceFunding,
		invoiceHistory:       invoiceHistory,
		paidOutbox:           paidOutbox,
		manualReview:         manualReview,
		fulfillment:          fulfillment,
		delivery:             delivery,
		matchingWindow:       matchingWindow,
	}, nil
}

func schema56PostgresAdminPlaneComposeSchema55BusinessFingerprint(
	components schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents,
) ([sha256.Size]byte, error) {
	if components.cleanSource == ([sha256.Size]byte{}) ||
		components.v2Authority == ([sha256.Size]byte{}) ||
		components.v3Authority == ([sha256.Size]byte{}) ||
		components.competingAuthority == ([sha256.Size]byte{}) ||
		components.allocationOwnership == ([sha256.Size]byte{}) ||
		components.unallocatedAuthority == ([sha256.Size]byte{}) ||
		components.invoiceFunding == ([sha256.Size]byte{}) ||
		components.invoiceHistory == ([sha256.Size]byte{}) ||
		components.paidOutbox == ([sha256.Size]byte{}) ||
		components.manualReview == ([sha256.Size]byte{}) ||
		components.fulfillment == ([sha256.Size]byte{}) ||
		components.delivery == ([sha256.Size]byte{}) ||
		components.matchingWindow == ([sha256.Size]byte{}) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneSchema55BusinessFingerprint
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneSchema55BusinessFingerprintDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneSchema55BusinessFingerprintVersion)
	contract := schema56PostgresAdminPlaneSchema55AuditContractSHA256()
	_, _ = hash.Write(contract[:])
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "clean55-source-catalog-and-marker", components.cleanSource)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "v2-authoritative-transfer", components.v2Authority)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "v3-provenance-aggregation-promotion-activation", components.v3Authority)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "competing-and-split-authority", components.competingAuthority)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "allocation-global-ownership", components.allocationOwnership)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "unallocated-positive-authority", components.unallocatedAuthority)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "invoice-funding-projection", components.invoiceFunding)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "invoice-history-and-paid-generation", components.invoiceHistory)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "paid-outbox-and-effect", components.paidOutbox)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "m29-finding-and-manual-review", components.manualReview)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "fulfillment-hold-and-ack", components.fulfillment)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "delivery-irreversibility-and-uncertainty", components.delivery)
	schema56PostgresAdminPlaneWriteSchema55BusinessDomain(hash, "immutable-matching-window", components.matchingWindow)
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneWriteSchema55BusinessDomain(
	hash interface{ Write([]byte) (int, error) },
	domain string,
	digest [sha256.Size]byte,
) {
	schema56PostgresAdminPlaneCrashWriteString(hash, domain)
	_, _ = hash.Write(digest[:])
}

var errSchema56PostgresAdminPlaneTargetBusinessAudit = errors.New(
	"schema56 PostgreSQL admin-plane target business audit refused",
)

// Schema56 installs authority infrastructure but does not rewrite pre-existing
// payment rows. Re-execute all twelve live business domains from the stopped55
// fingerprint and compose them with the approved Schema55 source component.
// The separate target-catalog audit proves the intentional DDL/ACL delta.
func schema56PostgresAdminPlaneAuditTargetBusiness(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneSchema55BusinessFingerprintTransaction,
	stoppedBusinessSHA256 [sha256.Size]byte,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) ||
		stoppedBusinessSHA256 == ([sha256.Size]byte{}) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	cleanSource, err := schema56PostgresAdminPlaneClassifyCleanSourceCatalogRows(
		[][]string{schema56PostgresAdminPlaneTargetBusinessApprovedCleanSourceRow()},
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	components := schema56PostgresAdminPlaneSchema55BusinessFingerprintComponents{cleanSource: cleanSource}
	if components.v2Authority, err = schema56PostgresAdminPlaneAuditV2AuthoritativeTransfers(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	if components.v3Authority, err = schema56PostgresAdminPlaneAuditV3Authority(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	if components.competingAuthority, err = schema56PostgresAdminPlaneAuditCompetingSplitAuthority(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	if components.allocationOwnership, err = schema56PostgresAdminPlaneAuditAllocationGlobalOwnership(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	if components.unallocatedAuthority, err = schema56PostgresAdminPlaneAuditUnallocatedPositiveAuthority(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	if components.invoiceFunding, err = schema56PostgresAdminPlaneAuditInvoiceFundingProjection(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	if components.invoiceHistory, err = schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	if components.paidOutbox, err = schema56PostgresAdminPlaneAuditPaidOutboxEffect(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	if components.manualReview, err = schema56PostgresAdminPlaneAuditM29ManualReview(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	if components.fulfillment, err = schema56PostgresAdminPlaneAuditFulfillmentHoldACK(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	if components.delivery, err = schema56PostgresAdminPlaneAuditDeliveryIrreversibility(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	if components.matchingWindow, err = schema56PostgresAdminPlaneAuditImmutableMatchingWindow(ctx, capability, transaction); err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	fingerprint, err := schema56PostgresAdminPlaneComposeSchema55BusinessFingerprint(components)
	if err != nil || fingerprint != stoppedBusinessSHA256 {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneTargetBusinessAudit
	}
	return fingerprint, nil
}

func schema56PostgresAdminPlaneTargetBusinessApprovedCleanSourceRow() []string {
	return []string{
		"55",
		"false",
		schema56PostgresAdminPlaneSchema55MigrationUpSHA256,
		schema56PostgresAdminPlaneSchema55MigrationDownSHA256,
		schema56PostgresAdminPlaneSchema55CatalogSHA256,
	}
}
