package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Candidate A11 is a new test-only proposal for the already ordered
// wallet-compliance-store-merchant family. Its IDs are immutable scalar keys
// from the candidate pre-read. No query decides eligibility.
const exactPaidWalletRawQueryCandidateA11V1 = `SELECT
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

const exactPaidWalletComplianceRawQueryCandidateA11V1 = `SELECT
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

const exactPaidStoreRawQueryCandidateA11V1 = `SELECT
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

const exactPaidMerchantRawQueryCandidateA11V1 = `SELECT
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

type exactPaidWalletRawCandidateA11V1 struct {
	ID                   pgtype.UUID
	MerchantID           pgtype.UUID
	ChainAssetID         pgtype.UUID
	Network              string
	Asset                string
	Address              string
	AddressCanonical     []byte
	Label                pgtype.Text
	Priority             int32
	Status               string
	HealthStatus         string
	OwnershipStatus      string
	OwnershipVerifiedAt  pgtype.Timestamptz
	OwnershipMethod      pgtype.Text
	ComplianceStatus     string
	ComplianceCheckedAt  pgtype.Timestamptz
	ComplianceValidUntil pgtype.Timestamptz
	QuarantinedAt        pgtype.Timestamptz
	QuarantineReason     pgtype.Text
	DailyLimit           pgtype.Numeric
	MinimumAmount        pgtype.Numeric
	MaximumAmount        pgtype.Numeric
	MaxPendingCount      int32
	CurrentPendingCount  int32
	AssignmentSequence   int64
	Version              int64
	LastAssignedAt       pgtype.Timestamptz
	HealthCheckedAt      pgtype.Timestamptz
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

type exactPaidWalletComplianceRawCandidateA11V1 struct {
	ID           pgtype.UUID
	WalletID     pgtype.UUID
	CheckType    string
	Result       string
	Provider     string
	TrustDomain  string
	BlockNumber  pgtype.Int8
	BlockHash    pgtype.Text
	EvidenceHash []byte
	CheckedAt    time.Time
	ValidUntil   time.Time
	ErrorCode    pgtype.Text
	CreatedAt    time.Time
}

type exactPaidStoreRawCandidateA11V1 struct {
	ID                       pgtype.UUID
	MerchantID               pgtype.UUID
	StoreNo                  string
	Name                     string
	Domain                   string
	Status                   string
	SuccessURL               pgtype.Text
	CancelURL                pgtype.Text
	LogoURL                  pgtype.Text
	DefaultPricingCurrencyID pgtype.UUID
	MatchingMode             string
	InvoiceTTLSeconds        int32
	LatePaymentWindowSeconds int32
	MarkupBPS                int32
	CheckoutSettings         []byte
	CreatedAt                time.Time
	UpdatedAt                time.Time
	Version                  int64
}

type exactPaidMerchantRawCandidateA11V1 struct {
	ID                       pgtype.UUID
	MerchantNo               string
	Name                     string
	Status                   string
	Timezone                 string
	DefaultPricingCurrencyID pgtype.UUID
	DefaultMarkupBPS         int32
	CreatedAt                time.Time
	UpdatedAt                time.Time
	Version                  int64
}

type exactPaidRawScannerCandidateA11V1 interface{ Scan(...any) error }

func scanExactPaidWalletRawCandidateA11V1(row exactPaidRawScannerCandidateA11V1) (exactPaidWalletRawCandidateA11V1, error) {
	var value exactPaidWalletRawCandidateA11V1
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

func scanExactPaidWalletComplianceRawCandidateA11V1(row exactPaidRawScannerCandidateA11V1) (exactPaidWalletComplianceRawCandidateA11V1, error) {
	var value exactPaidWalletComplianceRawCandidateA11V1
	err := row.Scan(
		&value.ID, &value.WalletID, &value.CheckType, &value.Result,
		&value.Provider, &value.TrustDomain, &value.BlockNumber, &value.BlockHash,
		&value.EvidenceHash, &value.CheckedAt, &value.ValidUntil,
		&value.ErrorCode, &value.CreatedAt,
	)
	return value, err
}

func scanExactPaidStoreRawCandidateA11V1(row exactPaidRawScannerCandidateA11V1) (exactPaidStoreRawCandidateA11V1, error) {
	var value exactPaidStoreRawCandidateA11V1
	err := row.Scan(
		&value.ID, &value.MerchantID, &value.StoreNo, &value.Name,
		&value.Domain, &value.Status, &value.SuccessURL, &value.CancelURL,
		&value.LogoURL, &value.DefaultPricingCurrencyID, &value.MatchingMode,
		&value.InvoiceTTLSeconds, &value.LatePaymentWindowSeconds,
		&value.MarkupBPS, &value.CheckoutSettings, &value.CreatedAt,
		&value.UpdatedAt, &value.Version,
	)
	return value, err
}

func scanExactPaidMerchantRawCandidateA11V1(row exactPaidRawScannerCandidateA11V1) (exactPaidMerchantRawCandidateA11V1, error) {
	var value exactPaidMerchantRawCandidateA11V1
	err := row.Scan(
		&value.ID, &value.MerchantNo, &value.Name, &value.Status,
		&value.Timezone, &value.DefaultPricingCurrencyID, &value.DefaultMarkupBPS,
		&value.CreatedAt, &value.UpdatedAt, &value.Version,
	)
	return value, err
}

type exactPaidRawScanShapeCandidateA11V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA11V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A11 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A11 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidWalletComplianceStoreMerchantPGRawABICandidateA11ShapeV1(t *testing.T) {
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	textPointer := reflect.TypeOf((*pgtype.Text)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	timestamptzPointer := reflect.TypeOf((*pgtype.Timestamptz)(nil))
	numericPointer := reflect.TypeOf((*pgtype.Numeric)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	int8Pointer := reflect.TypeOf((*pgtype.Int8)(nil))
	walletWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, stringPointer, stringPointer,
		stringPointer, bytesPointer, textPointer, int32Pointer, stringPointer,
		stringPointer, stringPointer, timestamptzPointer, textPointer, stringPointer,
		timestamptzPointer, timestamptzPointer, timestamptzPointer, textPointer,
		numericPointer, numericPointer, numericPointer, int32Pointer, int32Pointer,
		int64Pointer, int64Pointer, timestamptzPointer, timestamptzPointer,
		timePointer, timePointer,
	}
	complianceWant := []reflect.Type{
		uuidPointer, uuidPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, int8Pointer, textPointer, bytesPointer, timePointer,
		timePointer, textPointer, timePointer,
	}
	storeWant := []reflect.Type{
		uuidPointer, uuidPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, textPointer, textPointer, textPointer, uuidPointer,
		stringPointer, int32Pointer, int32Pointer, int32Pointer, bytesPointer,
		timePointer, timePointer, int64Pointer,
	}
	merchantWant := []reflect.Type{
		uuidPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		uuidPointer, int32Pointer, timePointer, timePointer, int64Pointer,
	}
	if len(walletWant) != 30 || len(complianceWant) != 13 || len(storeWant) != 18 || len(merchantWant) != 10 {
		t.Fatal("candidate A11 physical type inventory lost its 30/13/18/10 shape")
	}
	if _, err := scanExactPaidWalletRawCandidateA11V1(exactPaidRawScanShapeCandidateA11V1{want: walletWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidWalletComplianceRawCandidateA11V1(exactPaidRawScanShapeCandidateA11V1{want: complianceWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidStoreRawCandidateA11V1(exactPaidRawScanShapeCandidateA11V1{want: storeWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidMerchantRawCandidateA11V1(exactPaidRawScanShapeCandidateA11V1{want: merchantWant}); err != nil {
		t.Fatal(err)
	}
	queries := []struct {
		family, query, from, where, orderLock, wantDigest string
	}{
		{"WALLET", exactPaidWalletRawQueryCandidateA11V1, "FROM wallet.wallets AS wallet_row", "WHERE wallet_row.id = $1", "ORDER BY wallet_row.id\nFOR UPDATE OF wallet_row", "9f4859b6214a8da6ff90fbdf4fb8d7d1222a13bce649cdaf6ad15e37b2ab30e4"},
		{"COMPLIANCE", exactPaidWalletComplianceRawQueryCandidateA11V1, "FROM wallet.wallet_compliance_checks AS compliance_check", "WHERE compliance_check.wallet_id = $1", "ORDER BY compliance_check.checked_at DESC, compliance_check.id DESC\nLIMIT 1\nFOR SHARE OF compliance_check", "08df44b6f3e876264cadd981aac121cd63e210220bfbbe50c76fe3bdc725dc39"},
		{"STORE", exactPaidStoreRawQueryCandidateA11V1, "FROM merchant.stores AS store_record", "WHERE store_record.id = $1", "ORDER BY store_record.id\nFOR SHARE OF store_record", "e20d2b373caade003d85b390312bd48f4d040033194fe5003d98cbadda4e0f73"},
		{"MERCHANT", exactPaidMerchantRawQueryCandidateA11V1, "FROM merchant.merchants AS merchant_record", "WHERE merchant_record.id = $1", "ORDER BY merchant_record.id\nFOR SHARE OF merchant_record", "47460d4242490740b3693ac8f61d98e077fede358d2fa3b3ff21742acd0e8686"},
	}
	for _, item := range queries {
		lower := strings.ToLower(item.query)
		for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", " join ", " any(", "unnest(", "clock_timestamp", "statement_timestamp", "current_timestamp", " status =", " with ", "checked_at >", "valid_until >"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A11 %s query contains forbidden mechanism %q", item.family, forbidden)
			}
		}
		for _, required := range []string{item.from, item.where, item.orderLock} {
			if !strings.Contains(item.query, required) {
				t.Fatalf("candidate A11 %s query lost %q", item.family, required)
			}
		}
		if strings.Count(item.query, "$1") != 1 || strings.Contains(item.query, "$2") {
			t.Fatalf("candidate A11 %s query parameter shape drifted", item.family)
		}
		if got := exactPaidRawQueryDigestCandidateA11V1(item.family, item.query); got != item.wantDigest {
			t.Fatalf("candidate A11 %s query digest drifted: got %s want %s", item.family, got, item.wantDigest)
		}
	}
}

func exactPaidRawQueryDigestCandidateA11V1(family, query string) string {
	prefix := "W2CPAY_V28_EXACT_PAID_RAW_QUERY_A11_" + family + "_V1\x00"
	digest := sha256.Sum256(append([]byte(prefix), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

type exactPaidCandidateKeysA11V1 struct {
	TransactionID     string
	InvoiceID         string
	WalletID          string
	ComplianceCheckID string
	StoreID           string
	MerchantID        string
}

func exactPaidPreReadCandidateKeysA11V1(t *testing.T, ctx context.Context, connection *pgx.Conn) exactPaidCandidateKeysA11V1 {
	t.Helper()
	var value exactPaidCandidateKeysA11V1
	if err := connection.QueryRow(ctx, `SELECT id::text FROM chain.blockchain_transactions WHERE txid=repeat('6',64) AND event_index=0`).Scan(&value.TransactionID); err != nil {
		t.Fatalf("candidate A11 transaction pre-read failed: %v", err)
	}
	if err := connection.QueryRow(ctx, `SELECT id::text,wallet_id::text,store_id::text,merchant_id::text
FROM payments.invoices WHERE invoice_no='inv_01K07100000000000000000000'`).Scan(&value.InvoiceID, &value.WalletID, &value.StoreID, &value.MerchantID); err != nil {
		t.Fatalf("candidate A11 invoice scalar pre-read failed: %v", err)
	}
	if err := connection.QueryRow(ctx, `SELECT id::text FROM wallet.wallet_compliance_checks
WHERE wallet_id=$1 ORDER BY checked_at DESC,id DESC LIMIT 1`, value.WalletID).Scan(&value.ComplianceCheckID); err != nil {
		t.Fatalf("candidate A11 latest compliance pre-read failed: %v", err)
	}
	return value
}

var errExactPaidA11BindingV1 = errors.New("exact-paid A11 commerce binding is incomplete or spliced")

func exactPaidValidateA11WalletComplianceBindingsV1(keys exactPaidCandidateKeysA11V1, wallet exactPaidWalletRawCandidateA11V1, compliance exactPaidWalletComplianceRawCandidateA11V1) error {
	if exactPaidUUIDTextCandidateA8V1(wallet.ID) != keys.WalletID ||
		exactPaidUUIDTextCandidateA8V1(compliance.ID) != keys.ComplianceCheckID ||
		!compliance.WalletID.Valid || compliance.WalletID.Bytes != wallet.ID.Bytes {
		return errExactPaidA11BindingV1
	}
	return nil
}

func exactPaidValidateA11StoreMerchantBindingsV1(keys exactPaidCandidateKeysA11V1, wallet exactPaidWalletRawCandidateA11V1, store exactPaidStoreRawCandidateA11V1, merchant exactPaidMerchantRawCandidateA11V1) error {
	if exactPaidUUIDTextCandidateA8V1(store.ID) != keys.StoreID ||
		exactPaidUUIDTextCandidateA8V1(merchant.ID) != keys.MerchantID ||
		!wallet.MerchantID.Valid || wallet.MerchantID.Bytes != merchant.ID.Bytes ||
		!store.MerchantID.Valid || store.MerchantID.Bytes != merchant.ID.Bytes {
		return errExactPaidA11BindingV1
	}
	return nil
}

func exactPaidValidateA11BindingsV1(keys exactPaidCandidateKeysA11V1, wallet exactPaidWalletRawCandidateA11V1, compliance exactPaidWalletComplianceRawCandidateA11V1, store exactPaidStoreRawCandidateA11V1, merchant exactPaidMerchantRawCandidateA11V1) error {
	if err := exactPaidValidateA11WalletComplianceBindingsV1(keys, wallet, compliance); err != nil {
		return err
	}
	return exactPaidValidateA11StoreMerchantBindingsV1(keys, wallet, store, merchant)
}

type exactPaidA11WalletCompliancePrefixV1 struct {
	A10         exactPaidA10RetainedPrefixV1
	Attestation exactPaidActivationAttestationRawCandidateA10V1
	Request     exactPaidActivationRequestRawCandidateA10V1
	Wallet      exactPaidWalletRawCandidateA11V1
	Compliance  exactPaidWalletComplianceRawCandidateA11V1
}

type exactPaidA11StoreMerchantSuffixV1 struct {
	Store    exactPaidStoreRawCandidateA11V1
	Merchant exactPaidMerchantRawCandidateA11V1
}

type exactPaidA11RetainedPrefixV1 struct {
	A10         exactPaidA10RetainedPrefixV1
	Attestation exactPaidActivationAttestationRawCandidateA10V1
	Request     exactPaidActivationRequestRawCandidateA10V1
	Wallet      exactPaidWalletRawCandidateA11V1
	Compliance  exactPaidWalletComplianceRawCandidateA11V1
	StoreWallet exactPaidStoreWalletRawCandidateA16V1
	Store       exactPaidStoreRawCandidateA11V1
	Merchant    exactPaidMerchantRawCandidateA11V1
}

func exactPaidAcquireA11WalletCompliancePrefixV1(t *testing.T, ctx context.Context, transaction pgx.Tx, keys exactPaidCandidateKeysA11V1) exactPaidA11WalletCompliancePrefixV1 {
	t.Helper()
	prefix := exactPaidAcquireA10RetainedPrefixV1(t, ctx, transaction, keys.TransactionID)
	attestation, err := scanExactPaidActivationAttestationRawCandidateA10V1(transaction.QueryRow(ctx, exactPaidActivationAttestationRawQueryCandidateA10V1, prefix.Provenance.ActivationAttestationID))
	if err != nil {
		t.Fatal(err)
	}
	request, err := scanExactPaidActivationRequestRawCandidateA10V1(transaction.QueryRow(ctx, exactPaidActivationRequestRawQueryCandidateA10V1, attestation.RequestID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA10BindingsV1(prefix, attestation, request); err != nil {
		t.Fatal(err)
	}
	wallet, err := scanExactPaidWalletRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletRawQueryCandidateA11V1, keys.WalletID))
	if err != nil {
		t.Fatal(err)
	}
	compliance, err := scanExactPaidWalletComplianceRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletComplianceRawQueryCandidateA11V1, exactPaidUUIDTextCandidateA8V1(wallet.ID)))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA11WalletComplianceBindingsV1(keys, wallet, compliance); err != nil {
		t.Fatal(err)
	}
	return exactPaidA11WalletCompliancePrefixV1{
		A10: prefix, Attestation: attestation, Request: request,
		Wallet: wallet, Compliance: compliance,
	}
}

func exactPaidAcquireA11StoreMerchantSuffixV1(t *testing.T, ctx context.Context, transaction pgx.Tx, keys exactPaidCandidateKeysA11V1, wallet exactPaidWalletRawCandidateA11V1) exactPaidA11StoreMerchantSuffixV1 {
	t.Helper()
	store, err := scanExactPaidStoreRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidStoreRawQueryCandidateA11V1, keys.StoreID))
	if err != nil {
		t.Fatal(err)
	}
	merchant, err := scanExactPaidMerchantRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidMerchantRawQueryCandidateA11V1, keys.MerchantID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA11StoreMerchantBindingsV1(keys, wallet, store, merchant); err != nil {
		t.Fatal(err)
	}
	return exactPaidA11StoreMerchantSuffixV1{Store: store, Merchant: merchant}
}

func exactPaidAcquireA11RetainedPrefixV1(t *testing.T, ctx context.Context, transaction pgx.Tx, keys exactPaidCandidateKeysA11V1) exactPaidA11RetainedPrefixV1 {
	t.Helper()
	prefix := exactPaidAcquireA11WalletCompliancePrefixV1(t, ctx, transaction, keys)
	storeWallet, err := scanExactPaidStoreWalletRawCandidateA16V1(transaction.QueryRow(ctx, exactPaidStoreWalletRawQueryCandidateA16V1, keys.StoreID, keys.WalletID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA16StoreWalletBindingV1(keys, storeWallet); err != nil {
		t.Fatal(err)
	}
	suffix := exactPaidAcquireA11StoreMerchantSuffixV1(t, ctx, transaction, keys, prefix.Wallet)
	return exactPaidA11RetainedPrefixV1{
		A10: prefix.A10, Attestation: prefix.Attestation, Request: prefix.Request,
		Wallet: prefix.Wallet, Compliance: prefix.Compliance, StoreWallet: storeWallet,
		Store: suffix.Store, Merchant: suffix.Merchant,
	}
}

func exactPaidAssertA11WalletBlocksComplianceInsertV1(t *testing.T, ctx context.Context, dsn, walletID, complianceID string) {
	t.Helper()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	transaction, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	if _, err = transaction.Exec(ctx, `SET LOCAL lock_timeout = '250ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = transaction.Exec(ctx, `INSERT INTO wallet.wallet_compliance_checks(
  id,wallet_id,check_type,result,provider,trust_domain,block_number,block_hash,
  evidence_hash,checked_at,valid_until,error_code)
SELECT 'f8110000-0000-7000-8000-000000000001',$1,check_type,result,provider,trust_domain,
  block_number,block_hash,evidence_hash,checked_at+interval '1 second',valid_until+interval '1 second',error_code
FROM wallet.wallet_compliance_checks WHERE id=$2`, walletID, complianceID)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A11 expected wallet FK compliance-insert lock timeout, got %v", err)
	}
}

func exactPaidAssertA11ForUpdateBlockedV1(t *testing.T, ctx context.Context, dsn, relation, id string) {
	t.Helper()
	allowed := map[string]bool{
		"wallet.wallets":                  true,
		"wallet.wallet_compliance_checks": true,
		"merchant.stores":                 true,
		"merchant.merchants":              true,
	}
	if !allowed[relation] {
		t.Fatalf("candidate A11 lock proof relation is not allow-listed: %s", relation)
	}
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	transaction, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	if _, err = transaction.Exec(ctx, `SET LOCAL lock_timeout = '250ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = transaction.Exec(ctx, "SELECT 1 FROM "+relation+" WHERE id=$1 FOR UPDATE", id)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A11 expected %s FOR UPDATE lock timeout, got %v", relation, err)
	}
}

func TestExactPaidWalletComplianceStoreMerchantPGRawABICandidateA11PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_WALLET_COMPLIANCE_STORE_MERCHANT_RAW_ABI_A11_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 commerce candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA11V1(t, ctx, connection)
	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = transaction.Rollback(context.Background())
		}
	}()
	var recovery bool
	var isolation string
	if err = transaction.QueryRow(ctx, `SELECT pg_is_in_recovery(), current_setting('transaction_isolation')`).Scan(&recovery, &isolation); err != nil {
		t.Fatal(err)
	}
	if recovery || isolation != "serializable" {
		t.Fatalf("candidate A11 is not on current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}

	exactPaidAssertA8CatalogV1(t, transaction, "wallet.wallets", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"merchant_id", "uuid", "NOT_NULL"}, {"chain_asset_id", "uuid", "NOT_NULL"}, {"network", "character varying(20)", "NOT_NULL"},
		{"asset", "character varying(20)", "NOT_NULL"}, {"address", "character varying(96)", "NOT_NULL"}, {"address_canonical", "bytea", "NOT_NULL"}, {"label", "character varying(120)", "NULLABLE"},
		{"priority", "integer", "NOT_NULL"}, {"status", "character varying(20)", "NOT_NULL"}, {"health_status", "character varying(20)", "NOT_NULL"}, {"ownership_status", "character varying(20)", "NOT_NULL"},
		{"ownership_verified_at", "timestamp with time zone", "NULLABLE"}, {"ownership_method", "character varying(32)", "NULLABLE"}, {"compliance_status", "character varying(20)", "NOT_NULL"}, {"compliance_checked_at", "timestamp with time zone", "NULLABLE"},
		{"compliance_valid_until", "timestamp with time zone", "NULLABLE"}, {"quarantined_at", "timestamp with time zone", "NULLABLE"}, {"quarantine_reason", "text", "NULLABLE"}, {"daily_limit", "numeric(38,18)", "NULLABLE"},
		{"minimum_amount", "numeric(38,18)", "NULLABLE"}, {"maximum_amount", "numeric(38,18)", "NULLABLE"}, {"max_pending_count", "integer", "NOT_NULL"}, {"current_pending_count", "integer", "NOT_NULL"},
		{"assignment_sequence", "bigint", "NOT_NULL"}, {"version", "bigint", "NOT_NULL"}, {"last_assigned_at", "timestamp with time zone", "NULLABLE"}, {"health_checked_at", "timestamp with time zone", "NULLABLE"},
		{"created_at", "timestamp with time zone", "NOT_NULL"}, {"updated_at", "timestamp with time zone", "NOT_NULL"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "wallet.wallet_compliance_checks", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"wallet_id", "uuid", "NOT_NULL"}, {"check_type", "character varying(32)", "NOT_NULL"}, {"result", "character varying(20)", "NOT_NULL"},
		{"provider", "character varying(80)", "NOT_NULL"}, {"trust_domain", "character varying(120)", "NOT_NULL"}, {"block_number", "bigint", "NULLABLE"}, {"block_hash", "character varying(128)", "NULLABLE"},
		{"evidence_hash", "bytea", "NULLABLE"}, {"checked_at", "timestamp with time zone", "NOT_NULL"}, {"valid_until", "timestamp with time zone", "NOT_NULL"}, {"error_code", "character varying(64)", "NULLABLE"},
		{"created_at", "timestamp with time zone", "NOT_NULL"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "merchant.stores", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"merchant_id", "uuid", "NOT_NULL"}, {"store_no", "character varying(32)", "NOT_NULL"}, {"name", "character varying(160)", "NOT_NULL"},
		{"domain", "character varying(253)", "NOT_NULL"}, {"status", "character varying(20)", "NOT_NULL"}, {"success_url", "text", "NULLABLE"}, {"cancel_url", "text", "NULLABLE"},
		{"logo_url", "text", "NULLABLE"}, {"default_pricing_currency_id", "uuid", "NOT_NULL"}, {"matching_mode", "character varying(24)", "NOT_NULL"}, {"invoice_ttl_seconds", "integer", "NOT_NULL"},
		{"late_payment_window_seconds", "integer", "NOT_NULL"}, {"markup_bps", "integer", "NOT_NULL"}, {"checkout_settings", "jsonb", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"},
		{"updated_at", "timestamp with time zone", "NOT_NULL"}, {"version", "bigint", "NOT_NULL"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "merchant.merchants", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"merchant_no", "character varying(32)", "NOT_NULL"}, {"name", "character varying(160)", "NOT_NULL"}, {"status", "character varying(20)", "NOT_NULL"},
		{"timezone", "character varying(64)", "NOT_NULL"}, {"default_pricing_currency_id", "uuid", "NOT_NULL"}, {"default_markup_bps", "integer", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"},
		{"updated_at", "timestamp with time zone", "NOT_NULL"}, {"version", "bigint", "NOT_NULL"},
	})

	prefix := exactPaidAcquireA10RetainedPrefixV1(t, ctx, transaction, keys.TransactionID)
	attestation, err := scanExactPaidActivationAttestationRawCandidateA10V1(transaction.QueryRow(ctx, exactPaidActivationAttestationRawQueryCandidateA10V1, prefix.Provenance.ActivationAttestationID))
	if err != nil {
		t.Fatal(err)
	}
	request, err := scanExactPaidActivationRequestRawCandidateA10V1(transaction.QueryRow(ctx, exactPaidActivationRequestRawQueryCandidateA10V1, attestation.RequestID))
	if err != nil || exactPaidValidateA10BindingsV1(prefix, attestation, request) != nil {
		t.Fatalf("candidate A11 did not retain A10 activation locks: err=%v", err)
	}
	wallet, err := scanExactPaidWalletRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletRawQueryCandidateA11V1, keys.WalletID))
	if err != nil {
		t.Fatal(err)
	}
	compliance, err := scanExactPaidWalletComplianceRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletComplianceRawQueryCandidateA11V1, exactPaidUUIDTextCandidateA8V1(wallet.ID)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = transaction.Exec(ctx, `SAVEPOINT a11_equal_checked_at`); err != nil {
		t.Fatal(err)
	}
	if _, err = transaction.Exec(ctx, `INSERT INTO wallet.wallet_compliance_checks(
  id,wallet_id,check_type,result,provider,trust_domain,block_number,block_hash,
  evidence_hash,checked_at,valid_until,error_code)
SELECT 'f8110000-0000-7000-8000-000000000002',wallet_id,check_type,result,provider,
  trust_domain,block_number,block_hash,evidence_hash,checked_at,valid_until,error_code
FROM wallet.wallet_compliance_checks WHERE id=$1`, keys.ComplianceCheckID); err != nil {
		t.Fatal(err)
	}
	tieWinner, err := scanExactPaidWalletComplianceRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletComplianceRawQueryCandidateA11V1, exactPaidUUIDTextCandidateA8V1(wallet.ID)))
	if err != nil || exactPaidUUIDTextCandidateA8V1(tieWinner.ID) != "f8110000-0000-7000-8000-000000000002" {
		t.Fatalf("candidate A11 same-time larger UUID did not become latest: value=%+v err=%v", tieWinner, err)
	}
	if _, err = transaction.Exec(ctx, `ROLLBACK TO SAVEPOINT a11_equal_checked_at`); err != nil {
		t.Fatal(err)
	}
	store, err := scanExactPaidStoreRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidStoreRawQueryCandidateA11V1, keys.StoreID))
	if err != nil {
		t.Fatal(err)
	}
	merchant, err := scanExactPaidMerchantRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidMerchantRawQueryCandidateA11V1, keys.MerchantID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA11BindingsV1(keys, wallet, compliance, store, merchant); err != nil {
		t.Fatal(err)
	}
	if !wallet.ChainAssetID.Valid || wallet.Network != "TRON" || wallet.Asset != "USDT" || wallet.Address == "" || len(wallet.AddressCanonical) != 21 ||
		wallet.Label.Valid || wallet.Priority != 0 || wallet.Status != "ACTIVE" || wallet.HealthStatus != "HEALTHY" || wallet.OwnershipStatus != "VERIFIED" ||
		!wallet.OwnershipVerifiedAt.Valid || !wallet.OwnershipMethod.Valid || wallet.OwnershipMethod.String != "SIGNATURE" || wallet.ComplianceStatus != "CLEAR" ||
		!wallet.ComplianceCheckedAt.Valid || !wallet.ComplianceValidUntil.Valid || wallet.QuarantinedAt.Valid || wallet.QuarantineReason.Valid ||
		!wallet.DailyLimit.Valid || !wallet.MinimumAmount.Valid || !wallet.MaximumAmount.Valid || wallet.MaxPendingCount != 100 || wallet.CurrentPendingCount != 1 ||
		wallet.AssignmentSequence != 1 || wallet.Version != 2 || !wallet.LastAssignedAt.Valid || wallet.HealthCheckedAt.Valid || wallet.CreatedAt.IsZero() || wallet.UpdatedAt.IsZero() {
		t.Fatalf("candidate A11 wallet lost a physical cell: %+v", wallet)
	}
	if compliance.CheckType != "TETHER_BLACKLIST" || compliance.Result != "CLEAR" || compliance.Provider != "SQL071_COMPLIANCE" ||
		compliance.TrustDomain != "compliance.sql071.invalid" || !compliance.BlockNumber.Valid || compliance.BlockNumber.Int64 != 98000000 ||
		!compliance.BlockHash.Valid || len(compliance.EvidenceHash) != sha256.Size || compliance.CheckedAt.IsZero() ||
		!compliance.ValidUntil.After(compliance.CheckedAt) || compliance.ErrorCode.Valid || compliance.CreatedAt.IsZero() {
		t.Fatalf("candidate A11 compliance check lost a physical cell: %+v", compliance)
	}
	if store.StoreNo != "SQL071" || store.Name != "SQL071" || store.Domain != "sql071.invalid" || store.Status != "ACTIVE" ||
		store.SuccessURL.Valid || store.CancelURL.Valid || store.LogoURL.Valid || !store.DefaultPricingCurrencyID.Valid ||
		store.MatchingMode != "SHARED_EXACT" || store.InvoiceTTLSeconds != 900 || store.LatePaymentWindowSeconds != 86400 ||
		store.MarkupBPS != 0 || store.CheckoutSettings == nil || store.CreatedAt.IsZero() || store.UpdatedAt.IsZero() || store.Version != 1 {
		t.Fatalf("candidate A11 store lost a physical cell: %+v", store)
	}
	if merchant.MerchantNo != "SQL071" || merchant.Name != "SQL071" || merchant.Status != "ACTIVE" || merchant.Timezone != "UTC" ||
		!merchant.DefaultPricingCurrencyID.Valid || merchant.DefaultMarkupBPS != 0 || merchant.CreatedAt.IsZero() || merchant.UpdatedAt.IsZero() || merchant.Version != 1 ||
		merchant.DefaultPricingCurrencyID.Bytes != store.DefaultPricingCurrencyID.Bytes {
		t.Fatalf("candidate A11 merchant lost a physical cell: %+v", merchant)
	}

	missingID := "f8110000-0000-7000-8000-0000000000ff"
	for name, scanErr := range map[string]error{
		"wallet": func() error {
			_, e := scanExactPaidWalletRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletRawQueryCandidateA11V1, missingID))
			return e
		}(),
		"compliance": func() error {
			_, e := scanExactPaidWalletComplianceRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletComplianceRawQueryCandidateA11V1, missingID))
			return e
		}(),
		"store": func() error {
			_, e := scanExactPaidStoreRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidStoreRawQueryCandidateA11V1, missingID))
			return e
		}(),
		"merchant": func() error {
			_, e := scanExactPaidMerchantRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidMerchantRawQueryCandidateA11V1, missingID))
			return e
		}(),
	} {
		if !errors.Is(scanErr, pgx.ErrNoRows) {
			t.Fatalf("candidate A11 missing %s did not fail closed: %v", name, scanErr)
		}
	}
	splicedStore := store
	splicedStore.MerchantID = pgtype.UUID{Bytes: exactPaidUUIDBytesCandidateA4V1(t, missingID), Valid: true}
	if !errors.Is(exactPaidValidateA11BindingsV1(keys, wallet, compliance, splicedStore, merchant), errExactPaidA11BindingV1) {
		t.Fatal("candidate A11 accepted a cross-merchant Store splice")
	}
	splicedCompliance := compliance
	splicedCompliance.ID = pgtype.UUID{Bytes: exactPaidUUIDBytesCandidateA4V1(t, missingID), Valid: true}
	if !errors.Is(exactPaidValidateA11BindingsV1(keys, wallet, splicedCompliance, store, merchant), errExactPaidA11BindingV1) {
		t.Fatal("candidate A11 accepted a latest-compliance candidate mismatch")
	}

	exactPaidAssertA11ForUpdateBlockedV1(t, ctx, dsn, "wallet.wallets", keys.WalletID)
	exactPaidAssertA11WalletBlocksComplianceInsertV1(t, ctx, dsn, keys.WalletID, keys.ComplianceCheckID)
	exactPaidAssertA11ForUpdateBlockedV1(t, ctx, dsn, "wallet.wallet_compliance_checks", keys.ComplianceCheckID)
	exactPaidAssertA11ForUpdateBlockedV1(t, ctx, dsn, "merchant.stores", keys.StoreID)
	exactPaidAssertA11ForUpdateBlockedV1(t, ctx, dsn, "merchant.merchants", keys.MerchantID)

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var wallets, checks, stores, merchants, allocations int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM wallet.wallets WHERE id=$1),
  (SELECT count(*) FROM wallet.wallet_compliance_checks WHERE wallet_id=$1),
  (SELECT count(*) FROM merchant.stores WHERE id=$2),
  (SELECT count(*) FROM merchant.merchants WHERE id=$3),
  (SELECT count(*) FROM payments.payment_allocations)`, keys.WalletID, keys.StoreID, keys.MerchantID).Scan(&wallets, &checks, &stores, &merchants, &allocations); err != nil {
		t.Fatal(err)
	}
	if wallets != 1 || checks != 1 || stores != 1 || merchants != 1 || allocations != 0 {
		t.Fatalf("candidate A11 changed its legal read-only fixture: wallets=%d checks=%d stores=%d merchants=%d allocations=%d", wallets, checks, stores, merchants, allocations)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_WALLET_COMPLIANCE_STORE_MERCHANT_RAW_ABI_A11_PG16_OK|1")
}

func TestExactPaidWalletComplianceStoreMerchantPGRawABICandidateA11RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A11 raw ABI candidate changed a production approval")
	}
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
			for _, forbidden := range []string{
				"exactPaidWalletRawQueryCandidateA11V1",
				"exactPaidWalletComplianceRawQueryCandidateA11V1",
				"exactPaidStoreRawQueryCandidateA11V1",
				"exactPaidMerchantRawQueryCandidateA11V1",
				"W2CPAY_EXACT_PAID_WALLET_COMPLIANCE_STORE_MERCHANT_RAW_ABI_A11_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A11 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
