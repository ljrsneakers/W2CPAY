package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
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
	"github.com/jackc/pgx/v5/pgtype"
)

// Candidate A4 freezes only the complete physical chain.chain_assets row.
// It does not select BusinessRoot, a transaction, a finality decision, a
// fresh/replay path, or any downstream money/Invoice family.
const exactPaidChainAssetRawQueryCandidateA4V1 = `SELECT
  id,
  currency_id,
  network,
  chain_id,
  asset_code,
  token_standard,
  contract_address,
  contract_address_canonical,
  decimals,
  finality_policy,
  status,
  config_version,
  created_at,
  updated_at
FROM chain.chain_assets
WHERE id = $1
ORDER BY id
FOR SHARE`

type exactPaidChainAssetRawCandidateA4V1 struct {
	ID                       pgtype.UUID
	CurrencyID               pgtype.UUID
	Network                  string
	ChainID                  string
	AssetCode                string
	TokenStandard            string
	ContractAddress          string
	ContractAddressCanonical []byte
	Decimals                 int16
	FinalityPolicy           string
	Status                   string
	ConfigVersion            int32
	CreatedAt                time.Time
	UpdatedAt                time.Time
}

type exactPaidRawScannerCandidateA4V1 interface {
	Scan(...any) error
}

func scanExactPaidChainAssetRawCandidateA4V1(row exactPaidRawScannerCandidateA4V1) (exactPaidChainAssetRawCandidateA4V1, error) {
	var value exactPaidChainAssetRawCandidateA4V1
	err := row.Scan(
		&value.ID,
		&value.CurrencyID,
		&value.Network,
		&value.ChainID,
		&value.AssetCode,
		&value.TokenStandard,
		&value.ContractAddress,
		&value.ContractAddressCanonical,
		&value.Decimals,
		&value.FinalityPolicy,
		&value.Status,
		&value.ConfigVersion,
		&value.CreatedAt,
		&value.UpdatedAt,
	)
	return value, err
}

type exactPaidRawScanShapeCandidateA4V1 struct {
	want []reflect.Type
}

func (value exactPaidRawScanShapeCandidateA4V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A4 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A4 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidChainAssetPGRawABICandidateA4ShapeV1(t *testing.T) {
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int16Pointer := reflect.TypeOf((*int16)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	want := []reflect.Type{
		uuidPointer, uuidPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		bytesPointer, int16Pointer, stringPointer, stringPointer, int32Pointer,
		timePointer, timePointer,
	}
	if len(want) != 14 {
		t.Fatalf("candidate A4 type inventory has %d cells, want 14", len(want))
	}
	if _, err := scanExactPaidChainAssetRawCandidateA4V1(exactPaidRawScanShapeCandidateA4V1{want: want}); err != nil {
		t.Fatal(err)
	}

	lower := strings.ToLower(exactPaidChainAssetRawQueryCandidateA4V1)
	for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", "execute ", "format("} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("candidate A4 query contains forbidden projection mechanism %q", forbidden)
		}
	}
	for _, required := range []string{
		"FROM chain.chain_assets",
		"WHERE id = $1",
		"ORDER BY id",
		"FOR SHARE",
	} {
		if !strings.Contains(exactPaidChainAssetRawQueryCandidateA4V1, required) {
			t.Fatalf("candidate A4 query lost required exact-row fragment %q", required)
		}
	}
	if strings.Count(exactPaidChainAssetRawQueryCandidateA4V1, "$1") != 1 {
		t.Fatal("candidate A4 query lost its sole chain-asset UUID lookup")
	}
	if got, wantDigest := exactPaidRawQueryDigestCandidateA4V1(exactPaidChainAssetRawQueryCandidateA4V1), "fa7bee407b2d55f13ebdfb231a75526e8af00abdbe53ecead5ca74168f9d078c"; got != wantDigest {
		t.Fatalf("chain-asset raw query digest drifted: got %s want %s", got, wantDigest)
	}
}

func exactPaidRawQueryDigestCandidateA4V1(query string) string {
	digest := sha256.Sum256(append([]byte("W2CPAY_V28_EXACT_PAID_RAW_QUERY_A4_V1\x00"), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

func exactPaidUUIDBytesCandidateA4V1(t *testing.T, value string) [16]byte {
	t.Helper()
	raw, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || len(raw) != 16 {
		t.Fatalf("invalid candidate A4 UUID %q", value)
	}
	var result [16]byte
	copy(result[:], raw)
	return result
}

func TestExactPaidChainAssetPGRawABICandidateA4PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_CHAIN_ASSET_RAW_ABI_A4_ADMIN_DSN")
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
		t.Fatalf("candidate A4 proof is not on a current-primary SERIALIZABLE transaction: recovery=%v isolation=%s", recovery, isolation)
	}

	expectedColumns := []struct {
		name     string
		typeName string
	}{
		{"id", "uuid"},
		{"currency_id", "uuid"},
		{"network", "character varying(20)"},
		{"chain_id", "character varying(64)"},
		{"asset_code", "character varying(20)"},
		{"token_standard", "character varying(20)"},
		{"contract_address", "character varying(96)"},
		{"contract_address_canonical", "bytea"},
		{"decimals", "smallint"},
		{"finality_policy", "character varying(24)"},
		{"status", "character varying(20)"},
		{"config_version", "integer"},
		{"created_at", "timestamp with time zone"},
		{"updated_at", "timestamp with time zone"},
	}
	rows, err := transaction.Query(ctx, `SELECT attribute.attname, pg_catalog.format_type(attribute.atttypid, attribute.atttypmod), attribute.attnotnull
FROM pg_catalog.pg_attribute AS attribute
WHERE attribute.attrelid = 'chain.chain_assets'::regclass
  AND attribute.attnum > 0 AND NOT attribute.attisdropped
ORDER BY attribute.attnum`)
	if err != nil {
		t.Fatal(err)
	}
	columnIndex := 0
	for rows.Next() {
		var name, typeName string
		var notNull bool
		if err = rows.Scan(&name, &typeName, &notNull); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if columnIndex >= len(expectedColumns) || name != expectedColumns[columnIndex].name ||
			typeName != expectedColumns[columnIndex].typeName || !notNull {
			rows.Close()
			t.Fatalf("candidate A4 physical catalog drift at column %d: %s %s notNull=%v", columnIndex+1, name, typeName, notNull)
		}
		columnIndex++
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	if columnIndex != len(expectedColumns) {
		t.Fatalf("candidate A4 physical catalog has %d columns, want %d", columnIndex, len(expectedColumns))
	}

	currencyID := "28000000-0000-7000-8000-000000000a41"
	assetID := "28000000-0000-7000-8000-000000000a42"
	canonicalAddress := []byte{0x41, 0xa6, 0x14, 0xf8, 0x03, 0xb6, 0xfd, 0x78, 0x09, 0x86, 0xa4, 0x2c, 0x78, 0xec, 0x9c, 0x7f, 0x77, 0xe6, 0xde, 0xd1, 0x3c}
	createdAt := time.Date(2026, 8, 22, 10, 11, 12, 123456000, time.UTC)
	updatedAt := createdAt.Add(time.Second)
	if _, err = transaction.Exec(ctx, `INSERT INTO pricing.currencies(id,code,kind,name,display_decimals,calculation_decimals) VALUES($1,'A4T','CRYPTO','A4 chain asset',6,6)`, currencyID); err != nil {
		t.Fatal(err)
	}
	if _, err = transaction.Exec(ctx, `INSERT INTO chain.chain_assets(
id,currency_id,network,chain_id,asset_code,token_standard,contract_address,contract_address_canonical,
decimals,finality_policy,status,config_version,created_at,updated_at)
VALUES($1,$2,'TRON','mainnet','A4T','TRC20','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',$3,6,'SOLIDIFIED','ACTIVE',7,$4,$5)`,
		assetID, currencyID, canonicalAddress, createdAt, updatedAt); err != nil {
		t.Fatal(err)
	}

	value, err := scanExactPaidChainAssetRawCandidateA4V1(transaction.QueryRow(ctx, exactPaidChainAssetRawQueryCandidateA4V1, assetID))
	if err != nil {
		t.Fatal(err)
	}
	if !value.ID.Valid || value.ID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, assetID) ||
		!value.CurrencyID.Valid || value.CurrencyID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, currencyID) ||
		value.Network != "TRON" || value.ChainID != "mainnet" || value.AssetCode != "A4T" ||
		value.TokenStandard != "TRC20" || value.ContractAddress != "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t" ||
		!bytes.Equal(value.ContractAddressCanonical, canonicalAddress) || value.Decimals != 6 ||
		value.FinalityPolicy != "SOLIDIFIED" || value.Status != "ACTIVE" || value.ConfigVersion != 7 ||
		!value.CreatedAt.Equal(createdAt) || !value.UpdatedAt.Equal(updatedAt) {
		t.Fatalf("candidate A4 raw scan lost an exact chain-asset physical cell binding: %+v", value)
	}

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var residue int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM chain.chain_assets WHERE id=$1) +
  (SELECT count(*) FROM pricing.currencies WHERE id=$2)`, assetID, currencyID).Scan(&residue); err != nil {
		t.Fatal(err)
	}
	if residue != 0 {
		t.Fatalf("candidate A4 rollback proof left %d fixture rows", residue)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_CHAIN_ASSET_RAW_ABI_A4_PG16_OK|1")
}

func TestExactPaidChainAssetPGRawABICandidateA4RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A4 raw ABI candidate changed a production approval")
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
				"exactPaidChainAssetRawQueryCandidateA4V1",
				"scanExactPaidChainAssetRawCandidateA4V1",
				"W2CPAY_EXACT_PAID_CHAIN_ASSET_RAW_ABI_A4_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A4 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
