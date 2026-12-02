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

// Candidate A13 is a new test-only proposal for the already ordered
// reservation-and-suffix-policy family. The Reservation UUID comes from the
// protected candidate pre-read. The policy key comes only from that locked row.
const exactPaidReservationRawQueryCandidateA13V1 = `SELECT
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
ORDER BY reservation_state.id
FOR UPDATE OF reservation_state`

const exactPaidSuffixPolicyRawQueryCandidateA13V1 = `SELECT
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
ORDER BY suffix_policy.id
FOR SHARE OF suffix_policy`

type exactPaidReservationRawCandidateA13V1 struct {
	ID                   pgtype.UUID
	InvoiceID            pgtype.UUID
	StoreID              pgtype.UUID
	WalletID             pgtype.UUID
	ChainAssetID         pgtype.UUID
	BaseAmountAtomic     pgtype.Numeric
	ExpectedAmountAtomic pgtype.Numeric
	BaseBucketID         pgtype.UUID
	SuffixConfigVersion  int64
	SuffixUnits          int32
	SuffixScale          int16
	ReservedAt           time.Time
	ExpiresAt            time.Time
	ReuseAfter           time.Time
	ReleasedAt           pgtype.Timestamptz
	ReleaseReason        pgtype.Text
}

type exactPaidSuffixPolicyRawCandidateA13V1 struct {
	ID               pgtype.UUID
	StoreID          pgtype.UUID
	ChainAssetID     pgtype.UUID
	ConfigVersion    int64
	SuffixMinAtomic  pgtype.Numeric
	SuffixMaxAtomic  pgtype.Numeric
	SuffixStepAtomic pgtype.Numeric
	SoftLimit        int32
	HardLimit        int32
	Status           string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

type exactPaidRawScannerCandidateA13V1 interface{ Scan(...any) error }

func scanExactPaidReservationRawCandidateA13V1(row exactPaidRawScannerCandidateA13V1) (exactPaidReservationRawCandidateA13V1, error) {
	var value exactPaidReservationRawCandidateA13V1
	err := row.Scan(
		&value.ID, &value.InvoiceID, &value.StoreID, &value.WalletID,
		&value.ChainAssetID, &value.BaseAmountAtomic, &value.ExpectedAmountAtomic,
		&value.BaseBucketID, &value.SuffixConfigVersion, &value.SuffixUnits,
		&value.SuffixScale, &value.ReservedAt, &value.ExpiresAt,
		&value.ReuseAfter, &value.ReleasedAt, &value.ReleaseReason,
	)
	return value, err
}

func scanExactPaidSuffixPolicyRawCandidateA13V1(row exactPaidRawScannerCandidateA13V1) (exactPaidSuffixPolicyRawCandidateA13V1, error) {
	var value exactPaidSuffixPolicyRawCandidateA13V1
	err := row.Scan(
		&value.ID, &value.StoreID, &value.ChainAssetID, &value.ConfigVersion,
		&value.SuffixMinAtomic, &value.SuffixMaxAtomic, &value.SuffixStepAtomic,
		&value.SoftLimit, &value.HardLimit, &value.Status,
		&value.CreatedAt, &value.UpdatedAt,
	)
	return value, err
}

type exactPaidRawScanShapeCandidateA13V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA13V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A13 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A13 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidReservationSuffixPolicyPGRawABICandidateA13ShapeV1(t *testing.T) {
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	numericPointer := reflect.TypeOf((*pgtype.Numeric)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	int16Pointer := reflect.TypeOf((*int16)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	timestamptzPointer := reflect.TypeOf((*pgtype.Timestamptz)(nil))
	textPointer := reflect.TypeOf((*pgtype.Text)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	reservationWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, uuidPointer, uuidPointer,
		numericPointer, numericPointer, uuidPointer, int64Pointer, int32Pointer,
		int16Pointer, timePointer, timePointer, timePointer,
		timestamptzPointer, textPointer,
	}
	policyWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, int64Pointer,
		numericPointer, numericPointer, numericPointer,
		int32Pointer, int32Pointer, stringPointer, timePointer, timePointer,
	}
	if len(reservationWant) != 16 || len(policyWant) != 12 {
		t.Fatal("candidate A13 physical type inventory lost its 16/12 shape")
	}
	if _, err := scanExactPaidReservationRawCandidateA13V1(exactPaidRawScanShapeCandidateA13V1{want: reservationWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidSuffixPolicyRawCandidateA13V1(exactPaidRawScanShapeCandidateA13V1{want: policyWant}); err != nil {
		t.Fatal(err)
	}
	queries := []struct {
		family, query, from, where, orderLock, wantDigest string
		parameterCount                                    int
	}{
		{"RESERVATION", exactPaidReservationRawQueryCandidateA13V1, "FROM payments.invoice_amount_reservations AS reservation_state", "WHERE reservation_state.id = $1", "ORDER BY reservation_state.id\nFOR UPDATE OF reservation_state", "6c1bf8c07d88f4d6ab51280cc638d04168a779443ef2d29974d1a73fefcd9296", 1},
		{"SUFFIX_POLICY", exactPaidSuffixPolicyRawQueryCandidateA13V1, "FROM payments.store_amount_suffix_policies AS suffix_policy", "WHERE suffix_policy.store_id = $1\n  AND suffix_policy.chain_asset_id = $2\n  AND suffix_policy.config_version = $3", "ORDER BY suffix_policy.id\nFOR SHARE OF suffix_policy", "f85bdfa36e08025fb23585bb1241a63f259dea9c3110598efcea526e15dc18c1", 3},
	}
	for _, item := range queries {
		lower := strings.ToLower(item.query)
		for _, forbidden := range []string{
			"select *", "::text", "row_to_json", "json_build", " join ", " any(",
			"unnest(", "clock_timestamp", "statement_timestamp", "current_timestamp",
			" status =", "released_at is null", "wallet_id =", "invoice_id =", " with ",
			"skip locked", "nowait", "limit 1",
		} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A13 %s query contains forbidden mechanism %q", item.family, forbidden)
			}
		}
		for _, required := range []string{item.from, item.where, item.orderLock} {
			if !strings.Contains(item.query, required) {
				t.Fatalf("candidate A13 %s query lost %q", item.family, required)
			}
		}
		for index := 1; index <= item.parameterCount; index++ {
			if strings.Count(item.query, "$"+string(rune('0'+index))) != 1 {
				t.Fatalf("candidate A13 %s query parameter $%d drifted", item.family, index)
			}
		}
		if strings.Contains(item.query, "$"+string(rune('1'+item.parameterCount))) {
			t.Fatalf("candidate A13 %s query gained an extra parameter", item.family)
		}
		if got := exactPaidRawQueryDigestCandidateA13V1(item.family, item.query); got != item.wantDigest {
			t.Fatalf("candidate A13 %s query digest drifted: got %s want %s", item.family, got, item.wantDigest)
		}
	}
}

func exactPaidRawQueryDigestCandidateA13V1(family, query string) string {
	prefix := "W2CPAY_V28_EXACT_PAID_RAW_QUERY_A13_" + family + "_V1\x00"
	digest := sha256.Sum256(append([]byte(prefix), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

type exactPaidCandidateKeysA13V1 struct {
	A12           exactPaidCandidateKeysA12V1
	ReservationID string
}

func exactPaidPreReadCandidateKeysA13V1(t *testing.T, ctx context.Context, connection *pgx.Conn) exactPaidCandidateKeysA13V1 {
	t.Helper()
	value := exactPaidCandidateKeysA13V1{A12: exactPaidPreReadCandidateKeysA12V1(t, ctx, connection)}
	if err := connection.QueryRow(ctx, `SELECT id::text FROM payments.invoice_amount_reservations WHERE invoice_id=$1`, value.A12.A11.InvoiceID).Scan(&value.ReservationID); err != nil {
		t.Fatalf("candidate A13 Reservation scalar pre-read failed: %v", err)
	}
	return value
}

var errExactPaidA13BindingV1 = errors.New("exact-paid A13 Reservation/suffix-policy binding is incomplete or spliced")

func exactPaidNumericEqualCandidateA13V1(left, right pgtype.Numeric) bool {
	leftValue, leftErr := left.Value()
	rightValue, rightErr := right.Value()
	return leftErr == nil && rightErr == nil && reflect.DeepEqual(leftValue, rightValue)
}

func exactPaidValidateA13BindingsV1(keys exactPaidCandidateKeysA13V1, prefix exactPaidA12RetainedPrefixV1, reservation exactPaidReservationRawCandidateA13V1, policy exactPaidSuffixPolicyRawCandidateA13V1) error {
	if exactPaidUUIDTextCandidateA8V1(reservation.ID) != keys.ReservationID ||
		!reservation.InvoiceID.Valid || reservation.InvoiceID.Bytes != prefix.Invoice.ID.Bytes ||
		!reservation.StoreID.Valid || reservation.StoreID.Bytes != prefix.A11.Store.ID.Bytes ||
		!reservation.WalletID.Valid || reservation.WalletID.Bytes != prefix.A11.Wallet.ID.Bytes ||
		!reservation.ChainAssetID.Valid || reservation.ChainAssetID.Bytes != prefix.A11.Wallet.ChainAssetID.Bytes ||
		!policy.StoreID.Valid || policy.StoreID.Bytes != reservation.StoreID.Bytes ||
		!policy.ChainAssetID.Valid || policy.ChainAssetID.Bytes != reservation.ChainAssetID.Bytes ||
		policy.ConfigVersion != reservation.SuffixConfigVersion ||
		!exactPaidNumericEqualCandidateA13V1(reservation.BaseAmountAtomic, prefix.Invoice.BaseAmountAtomic) ||
		!exactPaidNumericEqualCandidateA13V1(reservation.ExpectedAmountAtomic, prefix.Invoice.ExpectedAmountAtomic) {
		return errExactPaidA13BindingV1
	}
	return nil
}

type exactPaidA13RetainedPrefixV1 struct {
	A12         exactPaidA12RetainedPrefixV1
	Reservation exactPaidReservationRawCandidateA13V1
	Policy      exactPaidSuffixPolicyRawCandidateA13V1
}

func exactPaidAcquireA13RetainedPrefixV1(t *testing.T, ctx context.Context, transaction pgx.Tx, keys exactPaidCandidateKeysA13V1) exactPaidA13RetainedPrefixV1 {
	t.Helper()
	prefix := exactPaidAcquireA12RetainedPrefixV1(t, ctx, transaction, keys.A12)
	reservation, err := scanExactPaidReservationRawCandidateA13V1(transaction.QueryRow(ctx, exactPaidReservationRawQueryCandidateA13V1, keys.ReservationID))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := scanExactPaidSuffixPolicyRawCandidateA13V1(transaction.QueryRow(ctx, exactPaidSuffixPolicyRawQueryCandidateA13V1, reservation.StoreID, reservation.ChainAssetID, reservation.SuffixConfigVersion))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA13BindingsV1(keys, prefix, reservation, policy); err != nil {
		t.Fatal(err)
	}
	return exactPaidA13RetainedPrefixV1{A12: prefix, Reservation: reservation, Policy: policy}
}

func exactPaidAssertA13ForUpdateBlockedV1(t *testing.T, ctx context.Context, dsn, relation, id string) {
	t.Helper()
	if relation != "payments.invoice_amount_reservations" {
		t.Fatalf("candidate A13 lock proof relation is not allow-listed: %s", relation)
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
		t.Fatalf("candidate A13 expected %s FOR UPDATE lock timeout, got %v", relation, err)
	}
}

func exactPaidAssertA13PolicyUpdateBlockedV1(t *testing.T, ctx context.Context, dsn, id string) {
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
	_, err = transaction.Exec(ctx, `UPDATE payments.store_amount_suffix_policies SET status='DISABLED' WHERE id=$1`, id)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A13 expected suffix-policy UPDATE lock timeout, got %v", err)
	}
}

func TestExactPaidReservationSuffixPolicyPGRawABICandidateA13PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_RESERVATION_SUFFIX_POLICY_RAW_ABI_A13_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 Reservation/suffix-policy candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA13V1(t, ctx, connection)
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
		t.Fatalf("candidate A13 is not on current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}

	exactPaidAssertA8CatalogV1(t, transaction, "payments.invoice_amount_reservations", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"invoice_id", "uuid", "NOT_NULL"}, {"store_id", "uuid", "NOT_NULL"}, {"wallet_id", "uuid", "NOT_NULL"},
		{"chain_asset_id", "uuid", "NOT_NULL"}, {"base_amount_atomic", "numeric(78,0)", "NOT_NULL"}, {"expected_amount_atomic", "numeric(78,0)", "NOT_NULL"}, {"base_bucket_id", "uuid", "NOT_NULL"},
		{"suffix_config_version", "bigint", "NOT_NULL"}, {"suffix_units", "integer", "NOT_NULL"}, {"suffix_scale", "smallint", "NOT_NULL"}, {"reserved_at", "timestamp with time zone", "NOT_NULL"},
		{"expires_at", "timestamp with time zone", "NOT_NULL"}, {"reuse_after", "timestamp with time zone", "NOT_NULL"}, {"released_at", "timestamp with time zone", "NULLABLE"}, {"release_reason", "character varying(64)", "NULLABLE"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "payments.store_amount_suffix_policies", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"store_id", "uuid", "NOT_NULL"}, {"chain_asset_id", "uuid", "NOT_NULL"}, {"config_version", "bigint", "NOT_NULL"},
		{"suffix_min_atomic", "numeric(78,0)", "NOT_NULL"}, {"suffix_max_atomic", "numeric(78,0)", "NOT_NULL"}, {"suffix_step_atomic", "numeric(78,0)", "NOT_NULL"}, {"soft_limit", "integer", "NOT_NULL"},
		{"hard_limit", "integer", "NOT_NULL"}, {"status", "character varying(20)", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"}, {"updated_at", "timestamp with time zone", "NOT_NULL"},
	})

	prefix := exactPaidAcquireA12RetainedPrefixV1(t, ctx, transaction, keys.A12)
	reservation, err := scanExactPaidReservationRawCandidateA13V1(transaction.QueryRow(ctx, exactPaidReservationRawQueryCandidateA13V1, keys.ReservationID))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := scanExactPaidSuffixPolicyRawCandidateA13V1(transaction.QueryRow(ctx, exactPaidSuffixPolicyRawQueryCandidateA13V1, reservation.StoreID, reservation.ChainAssetID, reservation.SuffixConfigVersion))
	if err != nil {
		t.Fatal(err)
	}
	if err = exactPaidValidateA13BindingsV1(keys, prefix, reservation, policy); err != nil {
		t.Fatal(err)
	}
	if !exactPaidNumericPositiveCandidateA12V1(reservation.BaseAmountAtomic) || !exactPaidNumericPositiveCandidateA12V1(reservation.ExpectedAmountAtomic) ||
		!reservation.BaseBucketID.Valid || reservation.SuffixConfigVersion != 1 || reservation.SuffixUnits != 0 || reservation.SuffixScale != 6 ||
		reservation.ReservedAt.IsZero() || reservation.ExpiresAt.IsZero() || reservation.ReuseAfter.IsZero() || reservation.ReleasedAt.Valid || reservation.ReleaseReason.Valid {
		t.Fatalf("candidate A13 Reservation lost a physical cell: %+v", reservation)
	}
	if !exactPaidNumericPositiveCandidateA12V1(policy.SuffixMinAtomic) || !exactPaidNumericPositiveCandidateA12V1(policy.SuffixMaxAtomic) ||
		!exactPaidNumericPositiveCandidateA12V1(policy.SuffixStepAtomic) || policy.ConfigVersion != 1 || policy.SoftLimit != 2 || policy.HardLimit != 3 ||
		policy.Status != "ACTIVE" || policy.CreatedAt.IsZero() || policy.UpdatedAt.IsZero() {
		t.Fatalf("candidate A13 suffix policy lost a physical cell: %+v", policy)
	}

	missingID := "f8130000-0000-7000-8000-0000000000ff"
	if _, err = scanExactPaidReservationRawCandidateA13V1(transaction.QueryRow(ctx, exactPaidReservationRawQueryCandidateA13V1, missingID)); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("candidate A13 missing Reservation did not fail closed: %v", err)
	}
	if _, err = scanExactPaidSuffixPolicyRawCandidateA13V1(transaction.QueryRow(ctx, exactPaidSuffixPolicyRawQueryCandidateA13V1, missingID, reservation.ChainAssetID, reservation.SuffixConfigVersion)); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("candidate A13 missing suffix policy did not fail closed: %v", err)
	}
	splicedReservation := reservation
	splicedReservation.InvoiceID = pgtype.UUID{Bytes: exactPaidUUIDBytesCandidateA4V1(t, missingID), Valid: true}
	if !errors.Is(exactPaidValidateA13BindingsV1(keys, prefix, splicedReservation, policy), errExactPaidA13BindingV1) {
		t.Fatal("candidate A13 accepted a cross-Invoice Reservation splice")
	}
	splicedPolicy := policy
	splicedPolicy.ConfigVersion++
	if !errors.Is(exactPaidValidateA13BindingsV1(keys, prefix, reservation, splicedPolicy), errExactPaidA13BindingV1) {
		t.Fatal("candidate A13 accepted a suffix-policy version splice")
	}

	exactPaidAssertA13ForUpdateBlockedV1(t, ctx, dsn, "payments.invoice_amount_reservations", keys.ReservationID)
	exactPaidAssertA13PolicyUpdateBlockedV1(t, ctx, dsn, exactPaidUUIDTextCandidateA8V1(policy.ID))

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var reservations, policies, allocations int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM payments.invoice_amount_reservations WHERE id=$1),
  (SELECT count(*) FROM payments.store_amount_suffix_policies WHERE id=$2),
  (SELECT count(*) FROM payments.payment_allocations)`, keys.ReservationID, exactPaidUUIDTextCandidateA8V1(policy.ID)).Scan(&reservations, &policies, &allocations); err != nil {
		t.Fatal(err)
	}
	if reservations != 1 || policies != 1 || allocations != 0 {
		t.Fatalf("candidate A13 changed its legal read-only fixture: reservations=%d policies=%d allocations=%d", reservations, policies, allocations)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_RESERVATION_SUFFIX_POLICY_RAW_ABI_A13_PG16_OK|1")
}

func TestExactPaidReservationSuffixPolicyPGRawABICandidateA13RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A13 raw ABI candidate changed a production approval")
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
				"exactPaidReservationRawQueryCandidateA13V1",
				"exactPaidSuffixPolicyRawQueryCandidateA13V1",
				"W2CPAY_EXACT_PAID_RESERVATION_SUFFIX_POLICY_RAW_ABI_A13_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A13 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
