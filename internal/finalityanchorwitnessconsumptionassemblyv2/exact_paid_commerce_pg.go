package finalityanchorwitnessconsumptionassemblyv2

import (
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// These statements are the production, typed row ABI for the exact-paid
// commerce family. Eligibility remains a Go-side decision over the complete
// locked rows; SQL only identifies and locks the immutable scalar keys.
const exactPaidWalletQueryV1 = `SELECT
  wallet_row.id,
  wallet_row.merchant_id,
  wallet_row.chain_asset_id,
  wallet_row.network,
  wallet_row.asset,
  wallet_row.address,
  wallet_row.address_canonical,
  wallet_row.label,
  wallet_row.priority,
  wallet_row.status,
  wallet_row.health_status,
  wallet_row.ownership_status,
  wallet_row.ownership_verified_at,
  wallet_row.ownership_method,
  wallet_row.compliance_status,
  wallet_row.compliance_checked_at,
  wallet_row.compliance_valid_until,
  wallet_row.quarantined_at,
  wallet_row.quarantine_reason,
  wallet_row.daily_limit,
  wallet_row.minimum_amount,
  wallet_row.maximum_amount,
  wallet_row.max_pending_count,
  wallet_row.current_pending_count,
  wallet_row.assignment_sequence,
  wallet_row.version,
  wallet_row.last_assigned_at,
  wallet_row.health_checked_at,
  wallet_row.created_at,
  wallet_row.updated_at
FROM wallet.wallets AS wallet_row
WHERE wallet_row.id = $1
ORDER BY wallet_row.id
FOR UPDATE OF wallet_row`

const exactPaidWalletComplianceQueryV1 = `SELECT
  compliance_check.id,
  compliance_check.wallet_id,
  compliance_check.check_type,
  compliance_check.result,
  compliance_check.provider,
  compliance_check.trust_domain,
  compliance_check.block_number,
  compliance_check.block_hash,
  compliance_check.evidence_hash,
  compliance_check.checked_at,
  compliance_check.valid_until,
  compliance_check.error_code,
  compliance_check.created_at
FROM wallet.wallet_compliance_checks AS compliance_check
WHERE compliance_check.wallet_id = $1
ORDER BY compliance_check.checked_at DESC, compliance_check.id DESC
LIMIT 1
FOR SHARE OF compliance_check`

const exactPaidStoreWalletQueryV1 = `SELECT
  store_wallet.store_id,
  store_wallet.wallet_id,
  store_wallet.status,
  store_wallet.created_at
FROM wallet.store_wallets AS store_wallet
WHERE store_wallet.store_id = $1
  AND store_wallet.wallet_id = $2
ORDER BY store_wallet.store_id, store_wallet.wallet_id
FOR SHARE OF store_wallet`

const exactPaidStoreQueryV1 = `SELECT
  store_record.id,
  store_record.merchant_id,
  store_record.store_no,
  store_record.name,
  store_record.domain,
  store_record.status,
  store_record.success_url,
  store_record.cancel_url,
  store_record.logo_url,
  store_record.default_pricing_currency_id,
  store_record.matching_mode,
  store_record.invoice_ttl_seconds,
  store_record.late_payment_window_seconds,
  store_record.markup_bps,
  store_record.checkout_settings,
  store_record.created_at,
  store_record.updated_at,
  store_record.version
FROM merchant.stores AS store_record
WHERE store_record.id = $1
ORDER BY store_record.id
FOR SHARE OF store_record`

const exactPaidMerchantQueryV1 = `SELECT
  merchant_record.id,
  merchant_record.merchant_no,
  merchant_record.name,
  merchant_record.status,
  merchant_record.timezone,
  merchant_record.default_pricing_currency_id,
  merchant_record.default_markup_bps,
  merchant_record.created_at,
  merchant_record.updated_at,
  merchant_record.version
FROM merchant.merchants AS merchant_record
WHERE merchant_record.id = $1
ORDER BY merchant_record.id
FOR SHARE OF merchant_record`

type exactPaidWalletRawV1 struct {
	ID, MerchantID, ChainAssetID              pgtype.UUID
	Network, Asset, Address                   string
	AddressCanonical                          []byte
	Label                                     pgtype.Text
	Priority                                  int32
	Status, HealthStatus, OwnershipStatus     string
	OwnershipVerifiedAt                       pgtype.Timestamptz
	OwnershipMethod                           pgtype.Text
	ComplianceStatus                          string
	ComplianceCheckedAt, ComplianceValidUntil pgtype.Timestamptz
	QuarantinedAt                             pgtype.Timestamptz
	QuarantineReason                          pgtype.Text
	DailyLimit, MinimumAmount, MaximumAmount  pgtype.Numeric
	MaxPendingCount, CurrentPendingCount      int32
	AssignmentSequence, Version               int64
	LastAssignedAt, HealthCheckedAt           pgtype.Timestamptz
	CreatedAt, UpdatedAt                      time.Time
}

type exactPaidWalletComplianceRawV1 struct {
	ID, WalletID          pgtype.UUID
	CheckType, Result     string
	Provider, TrustDomain string
	BlockNumber           pgtype.Int8
	BlockHash             pgtype.Text
	EvidenceHash          []byte
	CheckedAt, ValidUntil time.Time
	ErrorCode             pgtype.Text
	CreatedAt             time.Time
}

type exactPaidStoreWalletRawV1 struct {
	StoreID, WalletID pgtype.UUID
	Status            string
	CreatedAt         time.Time
}

type exactPaidStoreRawV1 struct {
	ID, MerchantID, DefaultPricingCurrencyID               pgtype.UUID
	StoreNo, Name, Domain, Status                          string
	SuccessURL, CancelURL, LogoURL                         pgtype.Text
	MatchingMode                                           string
	InvoiceTTLSeconds, LatePaymentWindowSeconds, MarkupBPS int32
	CheckoutSettings                                       []byte
	CreatedAt, UpdatedAt                                   time.Time
	Version                                                int64
}

type exactPaidMerchantRawV1 struct {
	ID, DefaultPricingCurrencyID       pgtype.UUID
	MerchantNo, Name, Status, Timezone string
	DefaultMarkupBPS                   int32
	CreatedAt, UpdatedAt               time.Time
	Version                            int64
}

func scanExactPaidWalletRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidWalletRawV1, error) {
	var value exactPaidWalletRawV1
	err := row.Scan(
		&value.ID, &value.MerchantID, &value.ChainAssetID, &value.Network,
		&value.Asset, &value.Address, &value.AddressCanonical, &value.Label,
		&value.Priority, &value.Status, &value.HealthStatus, &value.OwnershipStatus,
		&value.OwnershipVerifiedAt, &value.OwnershipMethod, &value.ComplianceStatus,
		&value.ComplianceCheckedAt, &value.ComplianceValidUntil, &value.QuarantinedAt,
		&value.QuarantineReason, &value.DailyLimit, &value.MinimumAmount,
		&value.MaximumAmount, &value.MaxPendingCount, &value.CurrentPendingCount,
		&value.AssignmentSequence, &value.Version, &value.LastAssignedAt,
		&value.HealthCheckedAt, &value.CreatedAt, &value.UpdatedAt,
	)
	return value, err
}

func scanExactPaidWalletComplianceRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidWalletComplianceRawV1, error) {
	var value exactPaidWalletComplianceRawV1
	err := row.Scan(
		&value.ID, &value.WalletID, &value.CheckType, &value.Result,
		&value.Provider, &value.TrustDomain, &value.BlockNumber, &value.BlockHash,
		&value.EvidenceHash, &value.CheckedAt, &value.ValidUntil, &value.ErrorCode,
		&value.CreatedAt,
	)
	return value, err
}

func scanExactPaidStoreWalletRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidStoreWalletRawV1, error) {
	var value exactPaidStoreWalletRawV1
	err := row.Scan(&value.StoreID, &value.WalletID, &value.Status, &value.CreatedAt)
	return value, err
}

func scanExactPaidStoreRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidStoreRawV1, error) {
	var value exactPaidStoreRawV1
	err := row.Scan(
		&value.ID, &value.MerchantID, &value.StoreNo, &value.Name,
		&value.Domain, &value.Status, &value.SuccessURL, &value.CancelURL,
		&value.LogoURL, &value.DefaultPricingCurrencyID, &value.MatchingMode,
		&value.InvoiceTTLSeconds, &value.LatePaymentWindowSeconds, &value.MarkupBPS,
		&value.CheckoutSettings, &value.CreatedAt, &value.UpdatedAt, &value.Version,
	)
	return value, err
}

func scanExactPaidMerchantRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidMerchantRawV1, error) {
	var value exactPaidMerchantRawV1
	err := row.Scan(
		&value.ID, &value.MerchantNo, &value.Name, &value.Status, &value.Timezone,
		&value.DefaultPricingCurrencyID, &value.DefaultMarkupBPS, &value.CreatedAt,
		&value.UpdatedAt, &value.Version,
	)
	return value, err
}
