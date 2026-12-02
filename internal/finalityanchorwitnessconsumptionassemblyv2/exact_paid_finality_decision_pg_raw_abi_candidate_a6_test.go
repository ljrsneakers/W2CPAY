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

// Candidate A6 freezes only the exact finality-decision row following A5.
// Evidence, policy snapshots, attestations, providers and every downstream
// family remain separate observations with their own later lock positions.
const exactPaidFinalityDecisionRawQueryCandidateA6V1 = `SELECT
  id,
  blockchain_transaction_id,
  policy_version,
  required_independent_groups,
  agreed_event_fingerprint_sha256,
  status,
  reason_code,
  decision_version,
  decided_at,
  revoked_at,
  created_at,
  updated_at
FROM chain.chain_finality_decisions
WHERE id = $1
ORDER BY id
FOR UPDATE`

type exactPaidFinalityDecisionRawCandidateA6V1 struct {
	ID                           pgtype.UUID
	BlockchainTransactionID      pgtype.UUID
	PolicyVersion                int32
	RequiredIndependentGroups    int16
	AgreedEventFingerprintSHA256 []byte
	Status                       string
	ReasonCode                   pgtype.Text
	DecisionVersion              int64
	DecidedAt                    pgtype.Timestamptz
	RevokedAt                    pgtype.Timestamptz
	CreatedAt                    time.Time
	UpdatedAt                    time.Time
}

type exactPaidRawScannerCandidateA6V1 interface {
	Scan(...any) error
}

func scanExactPaidFinalityDecisionRawCandidateA6V1(row exactPaidRawScannerCandidateA6V1) (exactPaidFinalityDecisionRawCandidateA6V1, error) {
	var value exactPaidFinalityDecisionRawCandidateA6V1
	err := row.Scan(
		&value.ID, &value.BlockchainTransactionID, &value.PolicyVersion,
		&value.RequiredIndependentGroups, &value.AgreedEventFingerprintSHA256,
		&value.Status, &value.ReasonCode, &value.DecisionVersion,
		&value.DecidedAt, &value.RevokedAt, &value.CreatedAt, &value.UpdatedAt,
	)
	return value, err
}

type exactPaidRawScanShapeCandidateA6V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA6V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A6 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A6 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidFinalityDecisionPGRawABICandidateA6ShapeV1(t *testing.T) {
	want := []reflect.Type{
		reflect.TypeOf((*pgtype.UUID)(nil)), reflect.TypeOf((*pgtype.UUID)(nil)),
		reflect.TypeOf((*int32)(nil)), reflect.TypeOf((*int16)(nil)),
		reflect.TypeOf((*[]byte)(nil)), reflect.TypeOf((*string)(nil)),
		reflect.TypeOf((*pgtype.Text)(nil)), reflect.TypeOf((*int64)(nil)),
		reflect.TypeOf((*pgtype.Timestamptz)(nil)), reflect.TypeOf((*pgtype.Timestamptz)(nil)),
		reflect.TypeOf((*time.Time)(nil)), reflect.TypeOf((*time.Time)(nil)),
	}
	if len(want) != 12 {
		t.Fatalf("candidate A6 type inventory has %d cells, want 12", len(want))
	}
	if _, err := scanExactPaidFinalityDecisionRawCandidateA6V1(exactPaidRawScanShapeCandidateA6V1{want: want}); err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(exactPaidFinalityDecisionRawQueryCandidateA6V1)
	for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", " execute ", "format(", " join ", "with "} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("candidate A6 query contains forbidden mechanism %q", forbidden)
		}
	}
	for _, required := range []string{
		"FROM chain.chain_finality_decisions",
		"WHERE id = $1",
		"ORDER BY id",
		"FOR UPDATE",
	} {
		if !strings.Contains(exactPaidFinalityDecisionRawQueryCandidateA6V1, required) {
			t.Fatalf("candidate A6 query lost %q", required)
		}
	}
	if strings.Count(exactPaidFinalityDecisionRawQueryCandidateA6V1, "$1") != 1 ||
		strings.Contains(exactPaidFinalityDecisionRawQueryCandidateA6V1, "$2") {
		t.Fatal("candidate A6 query lost its sole frozen finality-decision scope")
	}
	if got, wantDigest := exactPaidRawQueryDigestCandidateA6V1(exactPaidFinalityDecisionRawQueryCandidateA6V1), "3551905b55a3f6bfb6faaa75c9c563ff776ba50d00d6091f949115838282b14e"; got != wantDigest {
		t.Fatalf("candidate A6 query digest drifted: got %s want %s", got, wantDigest)
	}
}

func exactPaidRawQueryDigestCandidateA6V1(query string) string {
	digest := sha256.Sum256(append([]byte("W2CPAY_V28_EXACT_PAID_RAW_QUERY_A6_V1\x00"), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

func exactPaidAssertA6CatalogV1(t *testing.T, transaction pgx.Tx) {
	t.Helper()
	expected := [][3]string{
		{"id", "uuid", "NOT_NULL"},
		{"blockchain_transaction_id", "uuid", "NOT_NULL"},
		{"policy_version", "integer", "NOT_NULL"},
		{"required_independent_groups", "smallint", "NOT_NULL"},
		{"agreed_event_fingerprint_sha256", "bytea", "NULLABLE"},
		{"status", "character varying(20)", "NOT_NULL"},
		{"reason_code", "character varying(64)", "NULLABLE"},
		{"decision_version", "bigint", "NOT_NULL"},
		{"decided_at", "timestamp with time zone", "NULLABLE"},
		{"revoked_at", "timestamp with time zone", "NULLABLE"},
		{"created_at", "timestamp with time zone", "NOT_NULL"},
		{"updated_at", "timestamp with time zone", "NOT_NULL"},
	}
	rows, err := transaction.Query(context.Background(), `SELECT attribute.attname,
  pg_catalog.format_type(attribute.atttypid, attribute.atttypmod), attribute.attnotnull
FROM pg_catalog.pg_attribute AS attribute
WHERE attribute.attrelid = 'chain.chain_finality_decisions'::regclass
  AND attribute.attnum > 0 AND NOT attribute.attisdropped
ORDER BY attribute.attnum`)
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
			t.Fatalf("candidate A6 catalog drift at column %d: %s %s notNull=%v", index+1, name, typeName, notNull)
		}
		index++
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if index != len(expected) {
		t.Fatalf("candidate A6 catalog has %d columns, want %d", index, len(expected))
	}
}

func exactPaidAssertA6DecisionUpdateBlockedV1(t *testing.T, ctx context.Context, dsn, decisionID string) {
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
	_, err = transaction.Exec(ctx, `UPDATE chain.chain_finality_decisions SET updated_at=updated_at WHERE id=$1`, decisionID)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A6 expected decision lock timeout, got %v", err)
	}
}

func exactPaidCleanupA6FixtureV1(ctx context.Context, connection *pgx.Conn, decisionID, transactionID, assetID, currencyID string) error {
	for _, item := range []struct {
		statement string
		argument  string
	}{
		{`DELETE FROM chain.chain_finality_decisions WHERE id=$1`, decisionID},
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

func TestExactPaidFinalityDecisionPGRawABICandidateA6PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_FINALITY_DECISION_RAW_ABI_A6_ADMIN_DSN")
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

	currencyID := "28000000-0000-7000-8000-000000000a61"
	assetID := "28000000-0000-7000-8000-000000000a62"
	transactionID := "28000000-0000-7000-8000-000000000a63"
	decisionID := "28000000-0000-7000-8000-000000000a64"
	createdAt := time.Date(2026, 8, 22, 12, 13, 14, 123456000, time.UTC)
	updatedAt := createdAt.Add(time.Second)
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
	if _, err = setup.Exec(ctx, `INSERT INTO pricing.currencies(id,code,kind,name,display_decimals,calculation_decimals) VALUES($1,'A6T','CRYPTO','A6 finality decision',6,6)`, currencyID); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_assets(id,currency_id,network,chain_id,asset_code,token_standard,contract_address,contract_address_canonical,decimals,finality_policy,status,config_version) VALUES($1,$2,'TRON','mainnet','A6T','TRC20','TA6FinalityDecisionAddress',decode('41'||repeat('60',20),'hex'),6,'SOLIDIFIED','ACTIVE',1)`, assetID, currencyID); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_finality_policies(chain_asset_id,policy_version,required_independent_groups) VALUES($1,9,3)`, assetID); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.blockchain_transactions(id,network,chain_asset_id,txid,event_index,block_number,block_hash,token_contract,from_address,to_address,from_address_canonical,to_address_canonical,amount,amount_atomic,transaction_status,confirmation_status,finality_status,match_status,block_timestamp,raw_payload,first_seen_at,created_at) VALUES($1,'TRON',$2,repeat('c',64),3,72000000,repeat('d',64),'TA6FinalityDecisionAddress','TA6From','TA6To',decode('41'||repeat('61',20),'hex'),decode('41'||repeat('62',20),'hex'),2.5,2500000,'SUCCESS','CONFIRMED','PENDING','UNMATCHED',$3,'{"source":"a6"}'::jsonb,$4,$5)`, transactionID, assetID, createdAt.Add(-time.Minute), createdAt.Add(-30*time.Second), createdAt); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_finality_decisions(id,blockchain_transaction_id,policy_version,required_independent_groups,status,decision_version,created_at,updated_at) VALUES($1,$2,9,3,'PENDING',7,$3,$4)`, decisionID, transactionID, createdAt, updatedAt); err != nil {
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
			_ = exactPaidCleanupA6FixtureV1(cleanupCtx, connection, decisionID, transactionID, assetID, currencyID)
		}
	}()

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
		t.Fatalf("candidate A6 is not on current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}
	exactPaidAssertA6CatalogV1(t, transaction)
	value, err := scanExactPaidFinalityDecisionRawCandidateA6V1(transaction.QueryRow(ctx, exactPaidFinalityDecisionRawQueryCandidateA6V1, decisionID))
	if err != nil {
		t.Fatal(err)
	}
	if !value.ID.Valid || value.ID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, decisionID) ||
		!value.BlockchainTransactionID.Valid || value.BlockchainTransactionID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, transactionID) ||
		value.PolicyVersion != 9 || value.RequiredIndependentGroups != 3 ||
		value.AgreedEventFingerprintSHA256 != nil || value.Status != "PENDING" || value.ReasonCode.Valid ||
		value.DecisionVersion != 7 || value.DecidedAt.Valid || value.RevokedAt.Valid ||
		!value.CreatedAt.Equal(createdAt) || !value.UpdatedAt.Equal(updatedAt) {
		t.Fatalf("candidate A6 scan lost a physical cell binding: %+v", value)
	}
	if _, err = scanExactPaidFinalityDecisionRawCandidateA6V1(transaction.QueryRow(ctx, exactPaidFinalityDecisionRawQueryCandidateA6V1, "28000000-0000-7000-8000-000000000aff")); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("candidate A6 missing decision did not fail closed: %v", err)
	}
	exactPaidAssertA6DecisionUpdateBlockedV1(t, ctx, dsn, decisionID)
	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	if err = exactPaidCleanupA6FixtureV1(ctx, connection, decisionID, transactionID, assetID, currencyID); err != nil {
		t.Fatal(err)
	}
	cleanupNeeded = false
	var residue int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM chain.chain_finality_decisions WHERE id=$1) +
  (SELECT count(*) FROM chain.blockchain_transactions WHERE id=$2) +
  (SELECT count(*) FROM chain.chain_finality_policies WHERE chain_asset_id=$3) +
  (SELECT count(*) FROM chain.chain_assets WHERE id=$3) +
  (SELECT count(*) FROM pricing.currencies WHERE id=$4)`, decisionID, transactionID, assetID, currencyID).Scan(&residue); err != nil {
		t.Fatal(err)
	}
	if residue != 0 {
		t.Fatalf("candidate A6 cleanup left %d fixture rows", residue)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_FINALITY_DECISION_RAW_ABI_A6_PG16_OK|1")
}

func TestExactPaidFinalityDecisionPGRawABICandidateA6RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A6 raw ABI candidate changed a production approval")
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
				"exactPaidFinalityDecisionRawQueryCandidateA6V1",
				"scanExactPaidFinalityDecisionRawCandidateA6V1",
				"W2CPAY_EXACT_PAID_FINALITY_DECISION_RAW_ABI_A6_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A6 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
