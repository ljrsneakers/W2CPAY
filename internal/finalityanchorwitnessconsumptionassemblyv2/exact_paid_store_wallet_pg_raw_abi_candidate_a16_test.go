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

// Candidate A16 is an unapproved, test-only placement probe for the Store to
// Wallet mapping omitted by A11. It reads the complete Schema54 row by the
// protected scalar pair, without deciding eligibility in SQL.
const exactPaidStoreWalletRawQueryCandidateA16V1 = `SELECT
  store_wallet.store_id,
  store_wallet.wallet_id,
  store_wallet.status,
  store_wallet.created_at
FROM wallet.store_wallets AS store_wallet
WHERE store_wallet.store_id = $1
  AND store_wallet.wallet_id = $2
ORDER BY store_wallet.store_id, store_wallet.wallet_id
FOR SHARE OF store_wallet`

type exactPaidStoreWalletRawCandidateA16V1 struct {
	StoreID   pgtype.UUID
	WalletID  pgtype.UUID
	Status    string
	CreatedAt time.Time
}

type exactPaidRawScannerCandidateA16V1 interface{ Scan(...any) error }

func scanExactPaidStoreWalletRawCandidateA16V1(row exactPaidRawScannerCandidateA16V1) (exactPaidStoreWalletRawCandidateA16V1, error) {
	var value exactPaidStoreWalletRawCandidateA16V1
	err := row.Scan(&value.StoreID, &value.WalletID, &value.Status, &value.CreatedAt)
	return value, err
}

type exactPaidRawScanShapeCandidateA16V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA16V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A16 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A16 raw scan destination type drift")
		}
	}
	return nil
}

func exactPaidRawQueryDigestCandidateA16V1(query string) string {
	prefix := "W2CPAY_V28_EXACT_PAID_RAW_QUERY_A16_STORE_WALLET_V1\x00"
	digest := sha256.Sum256(append([]byte(prefix), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

var errExactPaidA16StoreWalletBindingV1 = errors.New("exact-paid A16 StoreWallet binding is missing, inactive, or spliced")

func exactPaidValidateA16StoreWalletBindingV1(keys exactPaidCandidateKeysA11V1, value exactPaidStoreWalletRawCandidateA16V1) error {
	if exactPaidUUIDTextCandidateA8V1(value.StoreID) != keys.StoreID ||
		exactPaidUUIDTextCandidateA8V1(value.WalletID) != keys.WalletID ||
		value.Status != "ACTIVE" || value.CreatedAt.IsZero() {
		return errExactPaidA16StoreWalletBindingV1
	}
	return nil
}

func TestExactPaidStoreWalletPGRawABICandidateA16ShapeV1(t *testing.T) {
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	want := []reflect.Type{uuidPointer, uuidPointer, stringPointer, timePointer}
	if _, err := scanExactPaidStoreWalletRawCandidateA16V1(exactPaidRawScanShapeCandidateA16V1{want: want}); err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(exactPaidStoreWalletRawQueryCandidateA16V1)
	for _, forbidden := range []string{
		"select *", "::text", "row_to_json", "json_build", " join ", " any(",
		"unnest(", "clock_timestamp", "statement_timestamp", "current_timestamp",
		" status =", "skip locked", "nowait", "limit ", " with ",
	} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("candidate A16 StoreWallet query contains forbidden mechanism %q", forbidden)
		}
	}
	for _, required := range []string{
		"FROM wallet.store_wallets AS store_wallet",
		"WHERE store_wallet.store_id = $1\n  AND store_wallet.wallet_id = $2",
		"ORDER BY store_wallet.store_id, store_wallet.wallet_id\nFOR SHARE OF store_wallet",
	} {
		if !strings.Contains(exactPaidStoreWalletRawQueryCandidateA16V1, required) {
			t.Fatalf("candidate A16 StoreWallet query lost %q", required)
		}
	}
	if strings.Count(exactPaidStoreWalletRawQueryCandidateA16V1, "$1") != 1 ||
		strings.Count(exactPaidStoreWalletRawQueryCandidateA16V1, "$2") != 1 ||
		strings.Contains(exactPaidStoreWalletRawQueryCandidateA16V1, "$3") {
		t.Fatal("candidate A16 StoreWallet query parameter shape drifted")
	}
	if got := exactPaidRawQueryDigestCandidateA16V1(exactPaidStoreWalletRawQueryCandidateA16V1); got != "7c3039023cbb569b23acbd8a7f71ead1e74c2a9a498411c009e280cd695130f5" {
		t.Fatalf("candidate A16 StoreWallet query digest drifted: got %s", got)
	}
}

func exactPaidAssertA16MappingMutationBlockedV1(t *testing.T, ctx context.Context, dsn, storeID, walletID, statement string) {
	t.Helper()
	if statement != "UPDATE" && statement != "DELETE" {
		t.Fatalf("candidate A16 mutation proof is not allow-listed: %s", statement)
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
	if statement == "UPDATE" {
		_, err = transaction.Exec(ctx, `UPDATE wallet.store_wallets SET status='DISABLED' WHERE store_id=$1 AND wallet_id=$2`, storeID, walletID)
	} else {
		_, err = transaction.Exec(ctx, `DELETE FROM wallet.store_wallets WHERE store_id=$1 AND wallet_id=$2`, storeID, walletID)
	}
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A16 expected StoreWallet %s lock timeout, got %v", statement, err)
	}
}

func exactPaidAssertA16AdmissionWriterComposableV1(t *testing.T, ctx context.Context, dsn string, matcher pgx.Tx, keys exactPaidCandidateKeysA11V1) (exactPaidStoreRawCandidateA11V1, exactPaidMerchantRawCandidateA11V1) {
	t.Helper()
	admissionConnection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admissionConnection.Close(context.Background())
	admission, err := admissionConnection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer admission.Rollback(context.Background())
	if _, err = admission.Exec(ctx, `SET LOCAL statement_timeout = '2s'`); err != nil {
		t.Fatal(err)
	}
	// Migration 22 locks Merchant, then Store, before selecting a Wallet with
	// FOR UPDATE SKIP LOCKED through wallet.store_wallets.
	if err = admission.QueryRow(ctx, `SELECT id FROM merchant.merchants WHERE id=$1 FOR SHARE`, keys.MerchantID).Scan(new(pgtype.UUID)); err != nil {
		t.Fatal(err)
	}
	if err = admission.QueryRow(ctx, `SELECT id FROM merchant.stores WHERE id=$1 AND merchant_id=$2 FOR SHARE`, keys.StoreID, keys.MerchantID).Scan(new(pgtype.UUID)); err != nil {
		t.Fatal(err)
	}
	rows, err := admission.Query(ctx, `SELECT wallet_row.id
FROM wallet.wallets AS wallet_row
JOIN wallet.store_wallets AS store_wallet
  ON store_wallet.wallet_id=wallet_row.id
 AND store_wallet.store_id=$1
 AND store_wallet.status='ACTIVE'
WHERE wallet_row.id=$2
ORDER BY wallet_row.id
FOR UPDATE OF wallet_row SKIP LOCKED`, keys.StoreID, keys.WalletID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if rows.Next() {
		t.Fatal("candidate A16 admission shape did not skip the matcher-locked Wallet")
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	// These are the next A11 locks. SHARE/SHARE compatibility is the reason
	// this exact two-session interleaving has no Store/Wallet wait cycle.
	store, err := scanExactPaidStoreRawCandidateA11V1(matcher.QueryRow(ctx, exactPaidStoreRawQueryCandidateA11V1, keys.StoreID))
	if err != nil {
		t.Fatal(err)
	}
	merchant, err := scanExactPaidMerchantRawCandidateA11V1(matcher.QueryRow(ctx, exactPaidMerchantRawQueryCandidateA11V1, keys.MerchantID))
	if err != nil {
		t.Fatal(err)
	}
	if err = admission.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return store, merchant
}

func TestExactPaidStoreWalletPGRawABICandidateA16PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_STORE_WALLET_RAW_ABI_A16_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 StoreWallet candidate DSN is not set")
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
		t.Fatalf("candidate A16 is not current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}

	exactPaidAssertA8CatalogV1(t, transaction, "wallet.store_wallets", [][3]string{
		{"store_id", "uuid", "NOT_NULL"},
		{"wallet_id", "uuid", "NOT_NULL"},
		{"status", "character varying(20)", "NOT_NULL"},
		{"created_at", "timestamp with time zone", "NOT_NULL"},
	})
	wallet, err := scanExactPaidWalletRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletRawQueryCandidateA11V1, keys.WalletID))
	if err != nil {
		t.Fatal(err)
	}
	compliance, err := scanExactPaidWalletComplianceRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletComplianceRawQueryCandidateA11V1, keys.WalletID))
	if err != nil {
		t.Fatal(err)
	}
	value, err := scanExactPaidStoreWalletRawCandidateA16V1(transaction.QueryRow(ctx, exactPaidStoreWalletRawQueryCandidateA16V1, keys.StoreID, keys.WalletID))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA16StoreWalletBindingV1(keys, value); err != nil {
		t.Fatal(err)
	}
	if exactPaidUUIDTextCandidateA8V1(wallet.ID) != keys.WalletID || exactPaidUUIDTextCandidateA8V1(compliance.WalletID) != keys.WalletID {
		t.Fatal("candidate A16 did not retain the Wallet/latest-compliance prefix")
	}

	exactPaidAssertA16MappingMutationBlockedV1(t, ctx, dsn, keys.StoreID, keys.WalletID, "UPDATE")
	exactPaidAssertA16MappingMutationBlockedV1(t, ctx, dsn, keys.StoreID, keys.WalletID, "DELETE")
	store, merchant := exactPaidAssertA16AdmissionWriterComposableV1(t, ctx, dsn, transaction, keys)
	if err = exactPaidValidateA11BindingsV1(keys, wallet, compliance, store, merchant); err != nil {
		t.Fatal(err)
	}

	_, err = scanExactPaidStoreWalletRawCandidateA16V1(transaction.QueryRow(ctx, exactPaidStoreWalletRawQueryCandidateA16V1, "71000000-0000-7000-8000-0000000000ff", keys.WalletID))
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("candidate A16 missing exact mapping did not fail closed: %v", err)
	}
	spliced := value
	spliced.WalletID = pgtype.UUID{}
	if !errors.Is(exactPaidValidateA16StoreWalletBindingV1(keys, spliced), errExactPaidA16StoreWalletBindingV1) {
		t.Fatal("candidate A16 accepted a spliced StoreWallet row")
	}
	if _, err = transaction.Exec(ctx, `UPDATE wallet.store_wallets SET status='DISABLED' WHERE store_id=$1 AND wallet_id=$2`, keys.StoreID, keys.WalletID); err != nil {
		t.Fatal(err)
	}
	disabled, err := scanExactPaidStoreWalletRawCandidateA16V1(transaction.QueryRow(ctx, exactPaidStoreWalletRawQueryCandidateA16V1, keys.StoreID, keys.WalletID))
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(exactPaidValidateA16StoreWalletBindingV1(keys, disabled), errExactPaidA16StoreWalletBindingV1) {
		t.Fatal("candidate A16 accepted a DISABLED StoreWallet row")
	}

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var activeCount int
	if err = connection.QueryRow(ctx, `SELECT count(*)::integer FROM wallet.store_wallets WHERE store_id=$1 AND wallet_id=$2 AND status='ACTIVE'`, keys.StoreID, keys.WalletID).Scan(&activeCount); err != nil {
		t.Fatal(err)
	}
	if activeCount != 1 {
		t.Fatalf("candidate A16 changed its legal fixture: active StoreWallet rows=%d", activeCount)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_STORE_WALLET_RAW_ABI_A16_PG16_OK|1")
}

func TestExactPaidStoreWalletPGRawABICandidateA16RemainsUnplacedAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("unplaced A16 raw ABI candidate changed a production approval")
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
				"exactPaidStoreWalletRawQueryCandidateA16V1",
				"W2CPAY_EXACT_PAID_STORE_WALLET_RAW_ABI_A16_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("unplaced A16 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
