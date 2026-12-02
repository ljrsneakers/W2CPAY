package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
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

// Candidate A5 freezes two separate observations so the code-owned lock order
// cannot be hidden by a join plan: transaction FOR UPDATE, then its current
// chain-asset policy FOR SHARE. It makes no finality or payment decision.
const exactPaidTransactionRawQueryCandidateA5V1 = `SELECT
  id,
  network,
  chain_asset_id,
  txid,
  event_index,
  block_number,
  block_hash,
  token_contract,
  from_address,
  to_address,
  from_address_canonical,
  to_address_canonical,
  amount,
  amount_atomic,
  transaction_status,
  confirmation_status,
  finality_status,
  match_status,
  block_timestamp,
  raw_payload,
  first_seen_at,
  confirmed_at,
  created_at,
  finality_decision_id,
  discovery_contract_version,
  discovery_provider_group_id,
  discovery_provider_group_config_version,
  discovery_provider_id,
  discovery_provider_config_version,
  discovery_endpoint_id,
  discovery_endpoint_config_version,
  discovery_event_fingerprint_sha256,
  raw_response_digest_sha256,
  last_seen_at,
  canonical_evidence_digest_sha256
FROM chain.blockchain_transactions
WHERE id = $1
ORDER BY id
FOR UPDATE`

const exactPaidFinalityPolicyRawQueryCandidateA5V1 = `SELECT
  chain_asset_id,
  policy_version,
  required_independent_groups,
  attestation_max_age_seconds,
  max_future_skew_seconds,
  not_found_solidified_margin_blocks,
  recheck_interval_seconds,
  failure_threshold,
  base_backoff_seconds,
  max_backoff_seconds,
  status,
  updated_at
FROM chain.chain_finality_policies
WHERE chain_asset_id = $1
ORDER BY chain_asset_id
FOR SHARE`

type exactPaidTransactionRawCandidateA5V1 struct {
	ID                              pgtype.UUID
	Network                         string
	ChainAssetID                    pgtype.UUID
	TxID                            string
	EventIndex                      int32
	BlockNumber                     int64
	BlockHash                       string
	TokenContract                   string
	FromAddress                     string
	ToAddress                       string
	FromAddressCanonical            []byte
	ToAddressCanonical              []byte
	Amount                          pgtype.Numeric
	AmountAtomic                    pgtype.Numeric
	TransactionStatus               string
	ConfirmationStatus              string
	FinalityStatus                  string
	MatchStatus                     string
	BlockTimestamp                  time.Time
	RawPayload                      []byte
	FirstSeenAt                     time.Time
	ConfirmedAt                     pgtype.Timestamptz
	CreatedAt                       time.Time
	FinalityDecisionID              pgtype.UUID
	DiscoveryContractVersion        pgtype.Int2
	DiscoveryProviderGroupID        pgtype.UUID
	DiscoveryProviderGroupVersion   pgtype.Int4
	DiscoveryProviderID             pgtype.UUID
	DiscoveryProviderVersion        pgtype.Int4
	DiscoveryEndpointID             pgtype.UUID
	DiscoveryEndpointVersion        pgtype.Int4
	DiscoveryEventFingerprintSHA256 []byte
	RawResponseDigestSHA256         []byte
	LastSeenAt                      pgtype.Timestamptz
	CanonicalEvidenceDigestSHA256   []byte
}

type exactPaidFinalityPolicyRawCandidateA5V1 struct {
	ChainAssetID                   pgtype.UUID
	PolicyVersion                  int32
	RequiredIndependentGroups      int16
	AttestationMaxAgeSeconds       int32
	MaxFutureSkewSeconds           int32
	NotFoundSolidifiedMarginBlocks int32
	RecheckIntervalSeconds         int32
	FailureThreshold               int16
	BaseBackoffSeconds             int32
	MaxBackoffSeconds              int32
	Status                         string
	UpdatedAt                      time.Time
}

type exactPaidRawScannerCandidateA5V1 interface {
	Scan(...any) error
}

func scanExactPaidTransactionRawCandidateA5V1(row exactPaidRawScannerCandidateA5V1) (exactPaidTransactionRawCandidateA5V1, error) {
	var value exactPaidTransactionRawCandidateA5V1
	err := row.Scan(
		&value.ID, &value.Network, &value.ChainAssetID, &value.TxID,
		&value.EventIndex, &value.BlockNumber, &value.BlockHash, &value.TokenContract,
		&value.FromAddress, &value.ToAddress, &value.FromAddressCanonical, &value.ToAddressCanonical,
		&value.Amount, &value.AmountAtomic, &value.TransactionStatus, &value.ConfirmationStatus,
		&value.FinalityStatus, &value.MatchStatus, &value.BlockTimestamp, &value.RawPayload,
		&value.FirstSeenAt, &value.ConfirmedAt, &value.CreatedAt, &value.FinalityDecisionID,
		&value.DiscoveryContractVersion, &value.DiscoveryProviderGroupID,
		&value.DiscoveryProviderGroupVersion, &value.DiscoveryProviderID,
		&value.DiscoveryProviderVersion, &value.DiscoveryEndpointID,
		&value.DiscoveryEndpointVersion, &value.DiscoveryEventFingerprintSHA256,
		&value.RawResponseDigestSHA256, &value.LastSeenAt, &value.CanonicalEvidenceDigestSHA256,
	)
	return value, err
}

func scanExactPaidFinalityPolicyRawCandidateA5V1(row exactPaidRawScannerCandidateA5V1) (exactPaidFinalityPolicyRawCandidateA5V1, error) {
	var value exactPaidFinalityPolicyRawCandidateA5V1
	err := row.Scan(
		&value.ChainAssetID, &value.PolicyVersion, &value.RequiredIndependentGroups,
		&value.AttestationMaxAgeSeconds, &value.MaxFutureSkewSeconds,
		&value.NotFoundSolidifiedMarginBlocks, &value.RecheckIntervalSeconds,
		&value.FailureThreshold, &value.BaseBackoffSeconds, &value.MaxBackoffSeconds,
		&value.Status, &value.UpdatedAt,
	)
	return value, err
}

type exactPaidRawScanShapeCandidateA5V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA5V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A5 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A5 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidTransactionPolicyPGRawABICandidateA5ShapeV1(t *testing.T) {
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int16Pointer := reflect.TypeOf((*int16)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	numericPointer := reflect.TypeOf((*pgtype.Numeric)(nil))
	int2Pointer := reflect.TypeOf((*pgtype.Int2)(nil))
	int4Pointer := reflect.TypeOf((*pgtype.Int4)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	timestamptzPointer := reflect.TypeOf((*pgtype.Timestamptz)(nil))
	transactionWant := []reflect.Type{
		uuidPointer, stringPointer, uuidPointer, stringPointer, int32Pointer, int64Pointer,
		stringPointer, stringPointer, stringPointer, stringPointer, bytesPointer, bytesPointer,
		numericPointer, numericPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		timePointer, bytesPointer, timePointer, timestamptzPointer, timePointer, uuidPointer,
		int2Pointer, uuidPointer, int4Pointer, uuidPointer, int4Pointer, uuidPointer, int4Pointer,
		bytesPointer, bytesPointer, timestamptzPointer, bytesPointer,
	}
	if len(transactionWant) != 35 {
		t.Fatalf("candidate A5 transaction type inventory has %d cells, want 35", len(transactionWant))
	}
	if _, err := scanExactPaidTransactionRawCandidateA5V1(exactPaidRawScanShapeCandidateA5V1{want: transactionWant}); err != nil {
		t.Fatal(err)
	}
	policyWant := []reflect.Type{
		uuidPointer, int32Pointer, int16Pointer, int32Pointer, int32Pointer, int32Pointer,
		int32Pointer, int16Pointer, int32Pointer, int32Pointer, stringPointer, timePointer,
	}
	if len(policyWant) != 12 {
		t.Fatalf("candidate A5 policy type inventory has %d cells, want 12", len(policyWant))
	}
	if _, err := scanExactPaidFinalityPolicyRawCandidateA5V1(exactPaidRawScanShapeCandidateA5V1{want: policyWant}); err != nil {
		t.Fatal(err)
	}

	for name, query := range map[string]string{
		"transaction": exactPaidTransactionRawQueryCandidateA5V1,
		"policy":      exactPaidFinalityPolicyRawQueryCandidateA5V1,
	} {
		lower := strings.ToLower(query)
		for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", " execute ", "format(", " join ", "with "} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A5 %s query contains forbidden mechanism %q", name, forbidden)
			}
		}
		if strings.Count(query, "$1") != 1 {
			t.Fatalf("candidate A5 %s query lost its sole UUID lookup", name)
		}
	}
	for _, required := range []string{"FROM chain.blockchain_transactions", "WHERE id = $1", "ORDER BY id", "FOR UPDATE"} {
		if !strings.Contains(exactPaidTransactionRawQueryCandidateA5V1, required) {
			t.Fatalf("candidate A5 transaction query lost %q", required)
		}
	}
	for _, required := range []string{"FROM chain.chain_finality_policies", "WHERE chain_asset_id = $1", "ORDER BY chain_asset_id", "FOR SHARE"} {
		if !strings.Contains(exactPaidFinalityPolicyRawQueryCandidateA5V1, required) {
			t.Fatalf("candidate A5 policy query lost %q", required)
		}
	}
	if got, want := exactPaidRawQueryDigestCandidateA5V1("TRANSACTION", exactPaidTransactionRawQueryCandidateA5V1), "676a0416bb742ea31147478b157871b04021ac3886ad9fdd33c55a96005747a8"; got != want {
		t.Fatalf("candidate A5 transaction query digest drifted: got %s want %s", got, want)
	}
	if got, want := exactPaidRawQueryDigestCandidateA5V1("POLICY", exactPaidFinalityPolicyRawQueryCandidateA5V1), "2a23e03dc5a44e3263f55a84bd81f60ffec12f76a119316dbb5085e2e0914029"; got != want {
		t.Fatalf("candidate A5 policy query digest drifted: got %s want %s", got, want)
	}
}

func exactPaidRawQueryDigestCandidateA5V1(kind, query string) string {
	digest := sha256.Sum256(append([]byte("W2CPAY_V28_EXACT_PAID_RAW_QUERY_A5_"+kind+"_V1\x00"), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

func exactPaidNumericEqualsCandidateA5V1(value pgtype.Numeric, numerator, denominator int64) bool {
	if !value.Valid || value.Int == nil || value.NaN || value.InfinityModifier != pgtype.Finite {
		return false
	}
	result := new(big.Rat).SetInt(value.Int)
	power := new(big.Int)
	if value.Exp < 0 {
		power.Exp(big.NewInt(10), big.NewInt(-int64(value.Exp)), nil)
		result.Quo(result, new(big.Rat).SetInt(power))
	} else {
		power.Exp(big.NewInt(10), big.NewInt(int64(value.Exp)), nil)
		result.Mul(result, new(big.Rat).SetInt(power))
	}
	return result.Cmp(big.NewRat(numerator, denominator)) == 0
}

func exactPaidAssertA5CatalogV1(t *testing.T, transaction pgx.Tx, relation string, expected [][3]string) {
	t.Helper()
	rows, err := transaction.Query(context.Background(), `SELECT attribute.attname,
  pg_catalog.format_type(attribute.atttypid, attribute.atttypmod), attribute.attnotnull
FROM pg_catalog.pg_attribute AS attribute
WHERE attribute.attrelid = $1::regclass
  AND attribute.attnum > 0 AND NOT attribute.attisdropped
ORDER BY attribute.attnum`, relation)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	index := 0
	for rows.Next() {
		var name, typeName string
		var notNull bool
		if err = rows.Scan(&name, &typeName, &notNull); err != nil {
			t.Fatal(err)
		}
		if index >= len(expected) || name != expected[index][0] || typeName != expected[index][1] ||
			(notNull && expected[index][2] != "NOT_NULL") || (!notNull && expected[index][2] != "NULLABLE") {
			t.Fatalf("candidate A5 %s catalog drift at column %d: %s %s notNull=%v", relation, index+1, name, typeName, notNull)
		}
		index++
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if index != len(expected) {
		t.Fatalf("candidate A5 %s has %d columns, want %d", relation, index, len(expected))
	}
}

func exactPaidAssertA5UpdateBlockedV1(t *testing.T, ctx context.Context, dsn, statement string, argument any) {
	t.Helper()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	tx, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, `SET LOCAL lock_timeout = '250ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, statement, argument)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A5 expected lock timeout, got %v", err)
	}
}

func exactPaidCleanupA5FixtureV1(ctx context.Context, connection *pgx.Conn, transactionID, assetID, currencyID string) error {
	for _, item := range []struct {
		statement string
		argument  string
	}{
		{`DELETE FROM chain.blockchain_transactions WHERE id=$1`, transactionID},
		{`DELETE FROM chain.chain_finality_policies WHERE chain_asset_id=$1`, assetID},
		{`DELETE FROM chain.chain_assets WHERE id=$1`, assetID},
		{`DELETE FROM pricing.currencies WHERE id=$1`, currencyID},
	} {
		if _, err := connection.Exec(ctx, item.statement, item.argument); err != nil {
			return err
		}
	}
	return nil
}

func TestExactPaidTransactionPolicyPGRawABICandidateA5PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_TRANSACTION_POLICY_RAW_ABI_A5_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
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
		t.Fatalf("candidate A5 is not on current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}

	exactPaidAssertA5CatalogV1(t, transaction, "chain.blockchain_transactions", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"network", "character varying(20)", "NOT_NULL"},
		{"chain_asset_id", "uuid", "NOT_NULL"}, {"txid", "character(64)", "NOT_NULL"},
		{"event_index", "integer", "NOT_NULL"}, {"block_number", "bigint", "NOT_NULL"},
		{"block_hash", "character varying(128)", "NOT_NULL"}, {"token_contract", "character varying(96)", "NOT_NULL"},
		{"from_address", "character varying(96)", "NOT_NULL"}, {"to_address", "character varying(96)", "NOT_NULL"},
		{"from_address_canonical", "bytea", "NOT_NULL"}, {"to_address_canonical", "bytea", "NOT_NULL"},
		{"amount", "numeric(38,18)", "NOT_NULL"}, {"amount_atomic", "numeric(78,0)", "NOT_NULL"},
		{"transaction_status", "character varying(20)", "NOT_NULL"}, {"confirmation_status", "character varying(20)", "NOT_NULL"},
		{"finality_status", "character varying(20)", "NOT_NULL"}, {"match_status", "character varying(24)", "NOT_NULL"},
		{"block_timestamp", "timestamp with time zone", "NOT_NULL"}, {"raw_payload", "jsonb", "NOT_NULL"},
		{"first_seen_at", "timestamp with time zone", "NOT_NULL"}, {"confirmed_at", "timestamp with time zone", "NULLABLE"},
		{"created_at", "timestamp with time zone", "NOT_NULL"}, {"finality_decision_id", "uuid", "NULLABLE"},
		{"discovery_contract_version", "smallint", "NULLABLE"}, {"discovery_provider_group_id", "uuid", "NULLABLE"},
		{"discovery_provider_group_config_version", "integer", "NULLABLE"}, {"discovery_provider_id", "uuid", "NULLABLE"},
		{"discovery_provider_config_version", "integer", "NULLABLE"}, {"discovery_endpoint_id", "uuid", "NULLABLE"},
		{"discovery_endpoint_config_version", "integer", "NULLABLE"}, {"discovery_event_fingerprint_sha256", "bytea", "NULLABLE"},
		{"raw_response_digest_sha256", "bytea", "NULLABLE"}, {"last_seen_at", "timestamp with time zone", "NULLABLE"},
		{"canonical_evidence_digest_sha256", "bytea", "NULLABLE"},
	})
	exactPaidAssertA5CatalogV1(t, transaction, "chain.chain_finality_policies", [][3]string{
		{"chain_asset_id", "uuid", "NOT_NULL"}, {"policy_version", "integer", "NOT_NULL"},
		{"required_independent_groups", "smallint", "NOT_NULL"}, {"attestation_max_age_seconds", "integer", "NOT_NULL"},
		{"max_future_skew_seconds", "integer", "NOT_NULL"}, {"not_found_solidified_margin_blocks", "integer", "NOT_NULL"},
		{"recheck_interval_seconds", "integer", "NOT_NULL"}, {"failure_threshold", "smallint", "NOT_NULL"},
		{"base_backoff_seconds", "integer", "NOT_NULL"}, {"max_backoff_seconds", "integer", "NOT_NULL"},
		{"status", "character varying(20)", "NOT_NULL"}, {"updated_at", "timestamp with time zone", "NOT_NULL"},
	})
	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true

	currencyID := "28000000-0000-7000-8000-000000000a51"
	assetID := "28000000-0000-7000-8000-000000000a52"
	transactionID := "28000000-0000-7000-8000-000000000a53"
	blockTimestamp := time.Date(2026, 8, 22, 11, 12, 13, 123456000, time.UTC)
	policyUpdatedAt := blockTimestamp.Add(time.Second)
	fromCanonical := append([]byte{0x41}, bytes.Repeat([]byte{0x51}, 20)...)
	toCanonical := append([]byte{0x41}, bytes.Repeat([]byte{0x52}, 20)...)
	setup, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	setupClosed := false
	defer func() {
		if !setupClosed {
			_ = setup.Rollback(context.Background())
		}
	}()
	if _, err = setup.Exec(ctx, `INSERT INTO pricing.currencies(id,code,kind,name,display_decimals,calculation_decimals) VALUES($1,'A5T','CRYPTO','A5 transaction policy',6,6)`, currencyID); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_assets(id,currency_id,network,chain_id,asset_code,token_standard,contract_address,contract_address_canonical,decimals,finality_policy,status,config_version) VALUES($1,$2,'TRON','mainnet','A5T','TRC20','TA5TransactionPolicyAddress',$3,6,'SOLIDIFIED','ACTIVE',1)`, assetID, currencyID, append([]byte{0x41}, bytes.Repeat([]byte{0x50}, 20)...)); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_finality_policies(chain_asset_id,policy_version,required_independent_groups,attestation_max_age_seconds,max_future_skew_seconds,not_found_solidified_margin_blocks,recheck_interval_seconds,failure_threshold,base_backoff_seconds,max_backoff_seconds,status,updated_at) VALUES($1,7,3,600,45,12,9,4,11,900,'ACTIVE',$2)`, assetID, policyUpdatedAt); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.blockchain_transactions(id,network,chain_asset_id,txid,event_index,block_number,block_hash,token_contract,from_address,to_address,from_address_canonical,to_address_canonical,amount,amount_atomic,transaction_status,confirmation_status,finality_status,match_status,block_timestamp,raw_payload,first_seen_at,confirmed_at,created_at) VALUES($1,'TRON',$2,$3,2,71000000,$4,'TA5TransactionPolicyAddress','TA5From','TA5To',$5,$6,1.250000000000000000,1250000,'SUCCESS','CONFIRMED','PENDING','UNMATCHED',$7,'{"source":"a5"}'::jsonb,$8,$9,$10)`, transactionID, assetID, strings.Repeat("a", 64), strings.Repeat("b", 64), fromCanonical, toCanonical, blockTimestamp, blockTimestamp.Add(time.Second), blockTimestamp.Add(2*time.Second), blockTimestamp.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = setup.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	setupClosed = true
	cleanupNeeded := true
	defer func() {
		if cleanupNeeded {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cleanupCancel()
			_ = exactPaidCleanupA5FixtureV1(cleanupCtx, connection, transactionID, assetID, currencyID)
		}
	}()

	transaction, err = connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	closed = false

	transactionValue, err := scanExactPaidTransactionRawCandidateA5V1(transaction.QueryRow(ctx, exactPaidTransactionRawQueryCandidateA5V1, transactionID))
	if err != nil {
		t.Fatal(err)
	}
	policyValue, err := scanExactPaidFinalityPolicyRawCandidateA5V1(transaction.QueryRow(ctx, exactPaidFinalityPolicyRawQueryCandidateA5V1, assetID))
	if err != nil {
		t.Fatal(err)
	}
	if !transactionValue.ID.Valid || transactionValue.ID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, transactionID) ||
		!transactionValue.ChainAssetID.Valid || transactionValue.ChainAssetID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, assetID) ||
		transactionValue.Network != "TRON" || strings.TrimSpace(transactionValue.TxID) != strings.Repeat("a", 64) ||
		transactionValue.EventIndex != 2 || transactionValue.BlockNumber != 71000000 || transactionValue.BlockHash != strings.Repeat("b", 64) ||
		!bytes.Equal(transactionValue.FromAddressCanonical, fromCanonical) || !bytes.Equal(transactionValue.ToAddressCanonical, toCanonical) ||
		!exactPaidNumericEqualsCandidateA5V1(transactionValue.Amount, 5, 4) ||
		!exactPaidNumericEqualsCandidateA5V1(transactionValue.AmountAtomic, 1250000, 1) ||
		transactionValue.TransactionStatus != "SUCCESS" || transactionValue.ConfirmationStatus != "CONFIRMED" ||
		transactionValue.FinalityStatus != "PENDING" || transactionValue.MatchStatus != "UNMATCHED" ||
		!transactionValue.BlockTimestamp.Equal(blockTimestamp) || !bytes.Equal(transactionValue.RawPayload, []byte(`{"source": "a5"}`)) ||
		!transactionValue.ConfirmedAt.Valid || !transactionValue.ConfirmedAt.Time.Equal(blockTimestamp.Add(2*time.Second)) ||
		transactionValue.FinalityDecisionID.Valid || transactionValue.DiscoveryContractVersion.Valid ||
		transactionValue.DiscoveryProviderGroupID.Valid || transactionValue.DiscoveryProviderGroupVersion.Valid ||
		transactionValue.DiscoveryProviderID.Valid || transactionValue.DiscoveryProviderVersion.Valid ||
		transactionValue.DiscoveryEndpointID.Valid || transactionValue.DiscoveryEndpointVersion.Valid ||
		transactionValue.DiscoveryEventFingerprintSHA256 != nil || transactionValue.RawResponseDigestSHA256 != nil ||
		transactionValue.LastSeenAt.Valid || transactionValue.CanonicalEvidenceDigestSHA256 != nil {
		t.Fatalf("candidate A5 transaction scan lost a physical cell binding: %+v", transactionValue)
	}
	if !policyValue.ChainAssetID.Valid || policyValue.ChainAssetID.Bytes != transactionValue.ChainAssetID.Bytes ||
		policyValue.PolicyVersion != 7 || policyValue.RequiredIndependentGroups != 3 ||
		policyValue.AttestationMaxAgeSeconds != 600 || policyValue.MaxFutureSkewSeconds != 45 ||
		policyValue.NotFoundSolidifiedMarginBlocks != 12 || policyValue.RecheckIntervalSeconds != 9 ||
		policyValue.FailureThreshold != 4 || policyValue.BaseBackoffSeconds != 11 ||
		policyValue.MaxBackoffSeconds != 900 || policyValue.Status != "ACTIVE" || !policyValue.UpdatedAt.Equal(policyUpdatedAt) {
		t.Fatalf("candidate A5 policy scan lost a physical cell binding: %+v", policyValue)
	}
	if _, err = scanExactPaidTransactionRawCandidateA5V1(transaction.QueryRow(ctx, exactPaidTransactionRawQueryCandidateA5V1, "28000000-0000-7000-8000-000000000aff")); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("candidate A5 missing transaction did not fail closed: %v", err)
	}
	if _, err = scanExactPaidFinalityPolicyRawCandidateA5V1(transaction.QueryRow(ctx, exactPaidFinalityPolicyRawQueryCandidateA5V1, "28000000-0000-7000-8000-000000000afe")); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("candidate A5 missing policy did not fail closed: %v", err)
	}
	exactPaidAssertA5UpdateBlockedV1(t, ctx, dsn, `UPDATE chain.blockchain_transactions SET match_status=match_status WHERE id=$1`, transactionID)
	exactPaidAssertA5UpdateBlockedV1(t, ctx, dsn, `UPDATE chain.chain_finality_policies SET status=status WHERE chain_asset_id=$1`, assetID)

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	if err = exactPaidCleanupA5FixtureV1(ctx, connection, transactionID, assetID, currencyID); err != nil {
		t.Fatal(err)
	}
	cleanupNeeded = false
	var residue int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM chain.blockchain_transactions WHERE id=$1) +
  (SELECT count(*) FROM chain.chain_finality_policies WHERE chain_asset_id=$2) +
  (SELECT count(*) FROM chain.chain_assets WHERE id=$2) +
  (SELECT count(*) FROM pricing.currencies WHERE id=$3)`, transactionID, assetID, currencyID).Scan(&residue); err != nil {
		t.Fatal(err)
	}
	if residue != 0 {
		t.Fatalf("candidate A5 rollback proof left %d fixture rows", residue)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_TRANSACTION_POLICY_RAW_ABI_A5_PG16_OK|1")
}

func TestExactPaidTransactionPolicyPGRawABICandidateA5RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A5 raw ABI candidate changed a production approval")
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
				"exactPaidTransactionRawQueryCandidateA5V1",
				"exactPaidFinalityPolicyRawQueryCandidateA5V1",
				"scanExactPaidTransactionRawCandidateA5V1",
				"scanExactPaidFinalityPolicyRawCandidateA5V1",
				"W2CPAY_EXACT_PAID_TRANSACTION_POLICY_RAW_ABI_A5_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A5 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
