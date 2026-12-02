package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidPostLockCommerceInvoiceRereadCandidateA25V1 = "A25_PROGRESS_TEST_ONLY_A11_A13_NO_RELOCK_COMMERCE_INVOICE_REREAD_V1"

const exactPaidLegacyMatchEvidenceRereadQueryCandidateA25V1 = `SELECT
  payments.compute_finalized_exact_match_evidence_v1($1, $2, $3, $4, $5, $6) AS match_evidence_sha256
ORDER BY match_evidence_sha256`

const exactPaidWalletRereadQueryCandidateA25V1 = `SELECT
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
ORDER BY wallet_row.id`

const exactPaidWalletComplianceRereadQueryCandidateA25V1 = `SELECT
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
LIMIT 1`

const exactPaidStoreWalletRereadQueryCandidateA25V1 = `SELECT
  store_wallet.store_id,
  store_wallet.wallet_id,
  store_wallet.status,
  store_wallet.created_at
FROM wallet.store_wallets AS store_wallet
WHERE store_wallet.store_id = $1
  AND store_wallet.wallet_id = $2
ORDER BY store_wallet.store_id, store_wallet.wallet_id`

const exactPaidStoreRereadQueryCandidateA25V1 = `SELECT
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
ORDER BY store_record.id`

const exactPaidMerchantRereadQueryCandidateA25V1 = `SELECT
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
ORDER BY merchant_record.id`

const exactPaidPaymentIntentRereadQueryCandidateA25V1 = `SELECT
  intent_state.id,
  intent_state.payment_id,
  intent_state.merchant_id,
  intent_state.store_id,
  intent_state.external_order_id,
  intent_state.pricing_currency_id,
  intent_state.pricing_currency_code,
  intent_state.pricing_amount,
  intent_state.description,
  intent_state.return_url,
  intent_state.metadata,
  intent_state.current_invoice_id,
  intent_state.invoice_attempt_count,
  intent_state.request_fingerprint,
  intent_state.created_at,
  intent_state.updated_at,
  intent_state.webhook_endpoint_id
FROM payments.payment_intents AS intent_state
WHERE intent_state.id = $1
ORDER BY intent_state.id`

const exactPaidInvoiceRereadQueryCandidateA25V1 = `SELECT
  invoice_state.id,
  invoice_state.invoice_no,
  invoice_state.payment_intent_id,
  invoice_state.attempt_no,
  invoice_state.supersedes_invoice_id,
  invoice_state.reissue_reason,
  invoice_state.merchant_id,
  invoice_state.store_id,
  invoice_state.wallet_id,
  invoice_state.chain_asset_id,
  invoice_state.network,
  invoice_state.asset,
  invoice_state.token_contract,
  invoice_state.asset_decimals,
  invoice_state.base_payment_amount,
  invoice_state.expected_payment_amount,
  invoice_state.received_payment_amount,
  invoice_state.confirmed_payment_amount,
  invoice_state.base_amount_atomic,
  invoice_state.expected_amount_atomic,
  invoice_state.received_amount_atomic,
  invoice_state.confirmed_amount_atomic,
  invoice_state.payment_address,
  invoice_state.payment_address_canonical,
  invoice_state.exchange_rate_quote_id,
  invoice_state.exchange_rate,
  invoice_state.rate_source,
  invoice_state.quote_valid_until_at_creation,
  invoice_state.status,
  invoice_state.funding_outcome,
  invoice_state.review_required,
  invoice_state.invoice_version,
  invoice_state.checkout_token_hash,
  invoice_state.checkout_token_ciphertext,
  invoice_state.checkout_token_nonce,
  invoice_state.checkout_token_key_version,
  invoice_state.client_ip,
  invoice_state.metadata_snapshot,
  invoice_state.created_at,
  invoice_state.detected_at,
  invoice_state.paid_at,
  invoice_state.expires_at,
  invoice_state.expired_at,
  invoice_state.cancelled_at,
  invoice_state.matching_until,
  invoice_state.reuse_after,
  invoice_state.updated_at
FROM payments.invoices AS invoice_state
WHERE invoice_state.id = $1
ORDER BY invoice_state.id`

const exactPaidReservationRereadQueryCandidateA25V1 = `SELECT
  reservation_state.id,
  reservation_state.invoice_id,
  reservation_state.store_id,
  reservation_state.wallet_id,
  reservation_state.chain_asset_id,
  reservation_state.base_amount_atomic,
  reservation_state.expected_amount_atomic,
  reservation_state.base_bucket_id,
  reservation_state.suffix_config_version,
  reservation_state.suffix_units,
  reservation_state.suffix_scale,
  reservation_state.reserved_at,
  reservation_state.expires_at,
  reservation_state.reuse_after,
  reservation_state.released_at,
  reservation_state.release_reason
FROM payments.invoice_amount_reservations AS reservation_state
WHERE reservation_state.id = $1
ORDER BY reservation_state.id`

const exactPaidSuffixPolicyRereadQueryCandidateA25V1 = `SELECT
  suffix_policy.id,
  suffix_policy.store_id,
  suffix_policy.chain_asset_id,
  suffix_policy.config_version,
  suffix_policy.suffix_min_atomic,
  suffix_policy.suffix_max_atomic,
  suffix_policy.suffix_step_atomic,
  suffix_policy.soft_limit,
  suffix_policy.hard_limit,
  suffix_policy.status,
  suffix_policy.created_at,
  suffix_policy.updated_at
FROM payments.store_amount_suffix_policies AS suffix_policy
WHERE suffix_policy.store_id = $1
  AND suffix_policy.chain_asset_id = $2
  AND suffix_policy.config_version = $3
ORDER BY suffix_policy.id`

type exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1 struct {
	Discovery                 exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1
	Wallet                    exactPaidWalletRawCandidateA11V1
	Compliance                exactPaidWalletComplianceRawCandidateA11V1
	StoreWallet               exactPaidStoreWalletRawCandidateA16V1
	Store                     exactPaidStoreRawCandidateA11V1
	Merchant                  exactPaidMerchantRawCandidateA11V1
	Intent                    exactPaidPaymentIntentRawCandidateA12V1
	Invoice                   exactPaidInvoiceRawCandidateA12V1
	Reservation               exactPaidReservationRawCandidateA13V1
	SuffixPolicy              exactPaidSuffixPolicyRawCandidateA13V1
	LegacyMatchEvidenceSHA256 []byte
}

var errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1 = errors.New("exact-paid A25 post-lock A11-A13 commerce/invoice reread invariant")

func exactPaidA10PrefixFromDiscoveryCandidateA25V1(value exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1) exactPaidA10RetainedPrefixV1 {
	groupIDs := []string{exactPaidUUIDTextCandidateA8V1(value.ObservationA.ProviderGroupID), exactPaidUUIDTextCandidateA8V1(value.ObservationB.ProviderGroupID)}
	manifestIDs := []string{exactPaidUUIDTextCandidateA8V1(value.ObservationA.ProviderManifestID), exactPaidUUIDTextCandidateA8V1(value.ObservationB.ProviderManifestID)}
	sort.Strings(groupIDs)
	sort.Strings(manifestIDs)
	return exactPaidA10RetainedPrefixV1{
		Provenance: value.Provenance, Aggregation: value.Aggregation, Promotion: value.Promotion,
		ObservationA: value.ObservationA, ObservationB: value.ObservationB,
		GroupIDs: groupIDs, ManifestIDs: manifestIDs,
	}
}

func validateExactPaidPostLockCommerceInvoiceRereadCandidateA25V1(
	locked exactPaidBusinessRootHandleCandidateA22ResultV1,
	authority exactPaidPostLockAuthorityRereadCandidateA25ResultV1,
	value exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1,
) error {
	oldA13 := locked.Prefix.Money.A15.A14.A13
	oldA12 := oldA13.A12
	oldA11 := oldA12.A11
	a11Keys := exactPaidCandidateKeysA11V1{
		TransactionID: exactPaidUUIDTextCandidateA8V1(value.Discovery.Head.Transaction.ID),
		InvoiceID:     exactPaidUUIDTextCandidateA8V1(oldA12.Invoice.ID), WalletID: exactPaidUUIDTextCandidateA8V1(oldA11.Wallet.ID),
		ComplianceCheckID: exactPaidUUIDTextCandidateA8V1(oldA11.Compliance.ID), StoreID: exactPaidUUIDTextCandidateA8V1(oldA11.Store.ID),
		MerchantID: exactPaidUUIDTextCandidateA8V1(oldA11.Merchant.ID),
	}
	a10 := exactPaidA10PrefixFromDiscoveryCandidateA25V1(value.Discovery)
	a11 := exactPaidA11RetainedPrefixV1{
		A10: a10, Attestation: value.Discovery.Attestation, Request: value.Discovery.Request,
		Wallet: value.Wallet, Compliance: value.Compliance, StoreWallet: value.StoreWallet,
		Store: value.Store, Merchant: value.Merchant,
	}
	a12Keys := exactPaidCandidateKeysA12V1{A11: a11Keys, PaymentIntentID: exactPaidUUIDTextCandidateA8V1(oldA12.Intent.ID)}
	a12 := exactPaidA12RetainedPrefixV1{A11: a11, Intent: value.Intent, Invoice: value.Invoice}
	a13Keys := exactPaidCandidateKeysA13V1{A12: a12Keys, ReservationID: exactPaidUUIDTextCandidateA8V1(oldA13.Reservation.ID)}
	if exactPaidValidateA11BindingsV1(a11Keys, value.Wallet, value.Compliance, value.Store, value.Merchant) != nil ||
		exactPaidValidateA16StoreWalletBindingV1(a11Keys, value.StoreWallet) != nil ||
		exactPaidValidateA12BindingsV1(a12Keys, a11, value.Intent, value.Invoice) != nil ||
		exactPaidValidateA13BindingsV1(a13Keys, a12, value.Reservation, value.SuffixPolicy) != nil ||
		!value.Wallet.ChainAssetID.Valid || value.Wallet.ChainAssetID.Bytes != value.Discovery.Head.Asset.ID.Bytes ||
		!value.Invoice.ChainAssetID.Valid || value.Invoice.ChainAssetID.Bytes != value.Discovery.Head.Asset.ID.Bytes ||
		len(value.LegacyMatchEvidenceSHA256) != 32 || bytes.Equal(value.LegacyMatchEvidenceSHA256, make([]byte, 32)) {
		return errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	envelope, envelopeErr := parseCanonicalExactPaidProtectedEffectEnvelopeV1(authority.Carrier.PayloadRaw)
	if envelopeErr != nil {
		return errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	locator, locatorErr := envelope.locatorV1()
	if locatorErr != nil {
		return errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	locatorFields, locatorFieldsErr := locator.fieldsV1()
	if locatorFieldsErr != nil || !value.Invoice.ID.Valid || [16]byte(locatorFields.InvoiceID) != value.Invoice.ID.Bytes ||
		locatorFields.ExpectedInvoiceVersion != value.Invoice.InvoiceVersion {
		return errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	return nil
}

func acquireExactPaidPostLockCommerceInvoiceRereadCandidateA25V1(
	ctx context.Context,
	transaction pgx.Tx,
	locked exactPaidBusinessRootHandleCandidateA22ResultV1,
	authority exactPaidPostLockAuthorityRereadCandidateA25ResultV1,
	discovery exactPaidPostLockDiscoveryActivationRereadCandidateA25ResultV1,
) (exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1, error) {
	oldA13 := locked.Prefix.Money.A15.A14.A13
	oldA12 := oldA13.A12
	oldA11 := oldA12.A11
	if !oldA11.Wallet.ID.Valid || !oldA11.Store.ID.Valid || !oldA12.Intent.ID.Valid || !oldA13.Reservation.ID.Valid {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	wallet, err := scanExactPaidWalletRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletRereadQueryCandidateA25V1, oldA11.Wallet.ID))
	if err != nil || !wallet.ID.Valid || wallet.ID.Bytes != oldA11.Wallet.ID.Bytes {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	compliance, err := scanExactPaidWalletComplianceRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletComplianceRereadQueryCandidateA25V1, wallet.ID))
	if err != nil || !compliance.ID.Valid || !oldA11.Compliance.ID.Valid || compliance.ID.Bytes != oldA11.Compliance.ID.Bytes {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	storeWallet, err := scanExactPaidStoreWalletRawCandidateA16V1(transaction.QueryRow(ctx, exactPaidStoreWalletRereadQueryCandidateA25V1, oldA11.Store.ID, wallet.ID))
	if err != nil {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, err
	}
	store, err := scanExactPaidStoreRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidStoreRereadQueryCandidateA25V1, oldA11.Store.ID))
	if err != nil || !store.ID.Valid || store.ID.Bytes != oldA11.Store.ID.Bytes || !store.MerchantID.Valid ||
		!wallet.MerchantID.Valid || wallet.MerchantID.Bytes != store.MerchantID.Bytes {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	merchant, err := scanExactPaidMerchantRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidMerchantRereadQueryCandidateA25V1, store.MerchantID))
	if err != nil || !merchant.ID.Valid || !oldA11.Merchant.ID.Valid || merchant.ID.Bytes != oldA11.Merchant.ID.Bytes {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	intent, err := scanExactPaidPaymentIntentRawCandidateA12V1(transaction.QueryRow(ctx, exactPaidPaymentIntentRereadQueryCandidateA25V1, oldA12.Intent.ID))
	if err != nil || !intent.ID.Valid || intent.ID.Bytes != oldA12.Intent.ID.Bytes || !intent.CurrentInvoiceID.Valid {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	envelope, envelopeErr := parseCanonicalExactPaidProtectedEffectEnvelopeV1(authority.Carrier.PayloadRaw)
	if envelopeErr != nil {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	locator, locatorErr := envelope.locatorV1()
	if locatorErr != nil {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	locatorFields, locatorFieldsErr := locator.fieldsV1()
	if locatorFieldsErr != nil {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	if [16]byte(locatorFields.InvoiceID) != intent.CurrentInvoiceID.Bytes || !oldA12.Invoice.ID.Valid ||
		intent.CurrentInvoiceID.Bytes != oldA12.Invoice.ID.Bytes {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	invoiceLocator := pgtype.UUID{Bytes: intent.CurrentInvoiceID.Bytes, Valid: true}
	invoice, err := scanExactPaidInvoiceRawCandidateA12V1(transaction.QueryRow(ctx, exactPaidInvoiceRereadQueryCandidateA25V1, invoiceLocator))
	if err != nil || !invoice.ID.Valid || invoice.ID.Bytes != invoiceLocator.Bytes || !oldA12.Invoice.ID.Valid || invoice.ID.Bytes != oldA12.Invoice.ID.Bytes {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	reservation, err := scanExactPaidReservationRawCandidateA13V1(transaction.QueryRow(ctx, exactPaidReservationRereadQueryCandidateA25V1, oldA13.Reservation.ID))
	if err != nil || !reservation.ID.Valid || reservation.ID.Bytes != oldA13.Reservation.ID.Bytes {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	suffixPolicy, err := scanExactPaidSuffixPolicyRawCandidateA13V1(transaction.QueryRow(ctx, exactPaidSuffixPolicyRereadQueryCandidateA25V1, reservation.StoreID, reservation.ChainAssetID, reservation.SuffixConfigVersion))
	if err != nil {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, err
	}
	var legacyMatchEvidence []byte
	legacy := discovery.LegacyDiscovery
	if err = transaction.QueryRow(ctx, exactPaidLegacyMatchEvidenceRereadQueryCandidateA25V1,
		discovery.Head.Transaction.ID, invoice.ID, reservation.ID, discovery.Head.FinalityDecision.ID,
		legacy.Batch.BatchID, compliance.ID,
	).Scan(&legacyMatchEvidence); err != nil {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, err
	}
	result := exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{
		Discovery: discovery, Wallet: wallet, Compliance: compliance, StoreWallet: storeWallet,
		Store: store, Merchant: merchant, Intent: intent, Invoice: invoice,
		Reservation: reservation, SuffixPolicy: suffixPolicy, LegacyMatchEvidenceSHA256: legacyMatchEvidence,
	}
	if validateExactPaidPostLockCommerceInvoiceRereadCandidateA25V1(locked, authority, result) != nil {
		return exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1{}, errExactPaidPostLockCommerceInvoiceRereadCandidateA25V1
	}
	return result, nil
}

func TestExactPaidPostLockCommerceInvoiceRereadCandidateA25ShapeV1(t *testing.T) {
	if exactPaidPostLockCommerceInvoiceRereadCandidateA25V1 != "A25_PROGRESS_TEST_ONLY_A11_A13_NO_RELOCK_COMMERCE_INVOICE_REREAD_V1" {
		t.Fatal("candidate A25 A11-A13 identity drifted")
	}
	queries := map[string]string{
		"wallet": exactPaidWalletRereadQueryCandidateA25V1, "compliance": exactPaidWalletComplianceRereadQueryCandidateA25V1,
		"store-wallet": exactPaidStoreWalletRereadQueryCandidateA25V1, "store": exactPaidStoreRereadQueryCandidateA25V1,
		"merchant": exactPaidMerchantRereadQueryCandidateA25V1, "intent": exactPaidPaymentIntentRereadQueryCandidateA25V1,
		"invoice": exactPaidInvoiceRereadQueryCandidateA25V1, "reservation": exactPaidReservationRereadQueryCandidateA25V1,
		"suffix-policy":         exactPaidSuffixPolicyRereadQueryCandidateA25V1,
		"legacy-match-evidence": exactPaidLegacyMatchEvidenceRereadQueryCandidateA25V1,
	}
	for name, query := range queries {
		lower := strings.ToLower(query)
		for _, forbidden := range []string{"select *", " for update", " for share", "clock_timestamp", "statement_timestamp", "current_timestamp", "insert ", "update ", "delete ", "execute ", "format("} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A25 %s query contains forbidden post-lock mechanism %q", name, forbidden)
			}
		}
		if strings.Count(query, "ORDER BY") != 1 {
			t.Fatalf("candidate A25 %s query lost deterministic ordering", name)
		}
	}
	wantDigests := map[string]string{
		"wallet":                "fac7deffd3a6edc6bed0e3b59d1b5346d360fb98ab2c6458dc477ca53caa7cb5",
		"compliance":            "36b2bafddedf70d9246a701d558e672c4964b255ee175fbc756950f2e872e4ab",
		"store-wallet":          "658c16052287f523756726e38a2ce85e0cc4f31710ea90377b410b936d40140b",
		"store":                 "a7c41ef8a5e10a03a1fbd1511360f7d2c685dd1e6b0fe564dc163232a9b2c1b5",
		"merchant":              "9e7796462c74d1d6a5032d9a7607d87c7ffdd0d5438c22a73a1f1cd769752ff9",
		"intent":                "366718513171526bdff83abb2ef32fca1c6577d50d8e28780ad3f93da2414145",
		"invoice":               "5270cc04e63f8114c3eb22e112de841ae2d3fa1b30d2ad72765876488e2cf2e9",
		"reservation":           "abba2af1ab5e665360ffa8a11409f292ac7918ff48a7ab3fcb974377a4eaed75",
		"suffix-policy":         "788a3571ed4c814d0c78d3f80619008e8a0b8c8724299e4261129ccc2b4a8c92",
		"legacy-match-evidence": "16a2e10cfe8b63f20bde7b3016117603a329d7288323801315020a20003dd293",
	}
	for name, query := range queries {
		if got := exactPaidRawQueryDigestCandidateA22V1(query); got != wantDigests[name] {
			t.Fatalf("candidate A25 %s query digest drifted: got %s want %s", name, got, wantDigests[name])
		}
	}
}

func TestExactPaidPostLockCommerceInvoiceRereadCandidateA25SourceOrderV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_commerce_invoice_reread_pg_candidate_a25_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "acquireExactPaidPostLockCommerceInvoiceRereadCandidateA25V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"exactPaidWalletRereadQueryCandidateA25V1", "exactPaidWalletComplianceRereadQueryCandidateA25V1",
		"exactPaidStoreWalletRereadQueryCandidateA25V1", "exactPaidStoreRereadQueryCandidateA25V1",
		"exactPaidMerchantRereadQueryCandidateA25V1", "exactPaidPaymentIntentRereadQueryCandidateA25V1",
		"exactPaidInvoiceRereadQueryCandidateA25V1", "exactPaidReservationRereadQueryCandidateA25V1",
		"exactPaidSuffixPolicyRereadQueryCandidateA25V1", "exactPaidLegacyMatchEvidenceRereadQueryCandidateA25V1",
		"validateExactPaidPostLockCommerceInvoiceRereadCandidateA25V1",
	)
	for _, forbidden := range []string{
		"exactPaidAcquireA11RetainedPrefixV1", "exactPaidAcquireA12RetainedPrefixV1", "exactPaidAcquireA13RetainedPrefixV1",
		"projectExactPaidPostLockSourceCandidateA23V1", "clock_timestamp", ".Exec(", ".Commit(", "strings.Replace",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A25 commerce/invoice contains forbidden relock/stale/write mechanism %q", forbidden)
		}
	}
}

func TestExactPaidPostLockCommerceInvoiceRereadCandidateA25PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_POST_LOCK_COMMERCE_INVOICE_REREAD_A25_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 post-lock A11-A13 reread A25 runtime DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA21V1(t, ctx, connection)
	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	locked, err := acquireExactPaidBusinessRootHandleCandidateA22V1(t, ctx, transaction, keys, "root.finality.primary")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := acquireExactPaidPostLockAuthorityRereadCandidateA25V1(ctx, transaction, locked)
	if err != nil {
		t.Fatal(err)
	}
	head, err := acquireExactPaidPostLockMoneyHeadRereadCandidateA25V1(ctx, transaction, locked, authority)
	if err != nil {
		t.Fatal(err)
	}
	discovery, err := acquireExactPaidPostLockDiscoveryActivationRereadCandidateA25V1(ctx, transaction, locked, head)
	if err != nil {
		t.Fatal(err)
	}
	old := &locked.Prefix.Money.A15.A14.A13
	old.A12.A11.Wallet.Status = "STALE"
	old.A12.A11.Compliance.Result = "STALE"
	old.A12.Invoice.Status = "STALE"
	old.Reservation.ReleaseReason = pgtype.Text{String: "STALE", Valid: true}
	result, err := acquireExactPaidPostLockCommerceInvoiceRereadCandidateA25V1(ctx, transaction, locked, authority, discovery)
	if err != nil {
		t.Fatal(err)
	}
	if result.Wallet.Status == "STALE" || result.Compliance.Result == "STALE" || result.Invoice.Status == "STALE" ||
		(result.Reservation.ReleaseReason.Valid && result.Reservation.ReleaseReason.String == "STALE") {
		t.Fatalf("candidate A25 A11-A13 projected stale A22 facts: %+v", result)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_COMMERCE_INVOICE_A11_A13_REREAD_A25_PG16_OK|1")
}

func TestExactPaidPostLockCommerceInvoiceRereadCandidateA25RemainsTestOnlyV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, forbidden := range []string{exactPaidPostLockCommerceInvoiceRereadCandidateA25V1, "W2CPAY_EXACT_PAID_POST_LOCK_COMMERCE_INVOICE_REREAD_A25_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A25 A11-A13 reread acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
