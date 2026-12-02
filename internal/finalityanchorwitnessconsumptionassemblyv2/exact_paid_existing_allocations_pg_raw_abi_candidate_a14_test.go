package finalityanchorwitnessconsumptionassemblyv2

import (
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
	"github.com/jackc/pgx/v5/pgtype"
)

// Candidate A14 is a new test-only proposal for the already ordered existing
// Allocation-set family. The Invoice UUID comes only from the retained A13
// prefix. No lifecycle predicate may hide an Allocation from the aggregate.
const exactPaidExistingAllocationsRawQueryCandidateA14V1 = `SELECT
  allocation_state.id,
  allocation_state.invoice_id,
  allocation_state.blockchain_transaction_id,
  allocation_state.allocated_amount_atomic,
  allocation_state.match_method,
  allocation_state.status,
  allocation_state.created_at,
  allocation_state.updated_at,
  allocation_state.finality_decision_id,
  allocation_state.reservation_id,
  allocation_state.discovery_batch_id,
  allocation_state.wallet_compliance_check_id,
  allocation_state.match_contract_version,
  allocation_state.match_evidence_sha256,
  allocation_state.confirmed_at,
  allocation_state.allocation_sequence,
  allocation_state.eligibility_class,
  allocation_state.idempotency_key_sha256,
  allocation_state.cumulative_evidence_sha256,
  allocation_state.discovery_evidence_contract_version,
  allocation_state.discovery_provenance_transaction_id,
  allocation_state.discovery_aggregation_id,
  allocation_state.discovery_promotion_id,
  allocation_state.activation_attestation_id
FROM payments.payment_allocations AS allocation_state
WHERE allocation_state.invoice_id = $1
ORDER BY allocation_state.allocation_sequence NULLS FIRST,
  allocation_state.id
FOR UPDATE OF allocation_state`

type exactPaidAllocationRawCandidateA14V1 struct {
	ID                               pgtype.UUID
	InvoiceID                        pgtype.UUID
	BlockchainTransactionID          pgtype.UUID
	AllocatedAmountAtomic            pgtype.Numeric
	MatchMethod                      string
	Status                           string
	CreatedAt                        time.Time
	UpdatedAt                        time.Time
	FinalityDecisionID               pgtype.UUID
	ReservationID                    pgtype.UUID
	DiscoveryBatchID                 pgtype.UUID
	WalletComplianceCheckID          pgtype.UUID
	MatchContractVersion             pgtype.Int2
	MatchEvidenceSHA256              []byte
	ConfirmedAt                      pgtype.Timestamptz
	AllocationSequence               pgtype.Int8
	EligibilityClass                 pgtype.Text
	IdempotencyKeySHA256             []byte
	CumulativeEvidenceSHA256         []byte
	DiscoveryEvidenceContractVersion pgtype.Int2
	DiscoveryProvenanceTransactionID pgtype.UUID
	DiscoveryAggregationID           pgtype.UUID
	DiscoveryPromotionID             pgtype.UUID
	ActivationAttestationID          pgtype.UUID
}

type exactPaidRawScannerCandidateA14V1 interface{ Scan(...any) error }

func scanExactPaidAllocationRawCandidateA14V1(row exactPaidRawScannerCandidateA14V1) (exactPaidAllocationRawCandidateA14V1, error) {
	var value exactPaidAllocationRawCandidateA14V1
	err := row.Scan(
		&value.ID, &value.InvoiceID, &value.BlockchainTransactionID,
		&value.AllocatedAmountAtomic, &value.MatchMethod, &value.Status,
		&value.CreatedAt, &value.UpdatedAt, &value.FinalityDecisionID,
		&value.ReservationID, &value.DiscoveryBatchID,
		&value.WalletComplianceCheckID, &value.MatchContractVersion,
		&value.MatchEvidenceSHA256, &value.ConfirmedAt,
		&value.AllocationSequence, &value.EligibilityClass,
		&value.IdempotencyKeySHA256, &value.CumulativeEvidenceSHA256,
		&value.DiscoveryEvidenceContractVersion,
		&value.DiscoveryProvenanceTransactionID,
		&value.DiscoveryAggregationID, &value.DiscoveryPromotionID,
		&value.ActivationAttestationID,
	)
	return value, err
}

func scanExactPaidAllocationSetRawCandidateA14V1(rows pgx.Rows) ([]exactPaidAllocationRawCandidateA14V1, error) {
	defer rows.Close()
	var values []exactPaidAllocationRawCandidateA14V1
	for rows.Next() {
		value, err := scanExactPaidAllocationRawCandidateA14V1(rows)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return values, nil
}

func sumExactPaidAllocationSetAfterLockCandidateA14V1(values []exactPaidAllocationRawCandidateA14V1) (*big.Int, error) {
	total := new(big.Int)
	for _, value := range values {
		if !value.AllocatedAmountAtomic.Valid || value.AllocatedAmountAtomic.Int == nil ||
			value.AllocatedAmountAtomic.NaN || value.AllocatedAmountAtomic.InfinityModifier != pgtype.Finite ||
			value.AllocatedAmountAtomic.Exp != 0 {
			return nil, errors.New("exact-paid A14 Allocation amount is not a finite integer")
		}
		total.Add(total, value.AllocatedAmountAtomic.Int)
	}
	return total, nil
}

type exactPaidRawScanShapeCandidateA14V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA14V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A14 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A14 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidExistingAllocationsPGRawABICandidateA14ShapeV1(t *testing.T) {
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	numericPointer := reflect.TypeOf((*pgtype.Numeric)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	int2Pointer := reflect.TypeOf((*pgtype.Int2)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	timestamptzPointer := reflect.TypeOf((*pgtype.Timestamptz)(nil))
	int8Pointer := reflect.TypeOf((*pgtype.Int8)(nil))
	textPointer := reflect.TypeOf((*pgtype.Text)(nil))
	want := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, numericPointer,
		stringPointer, stringPointer, timePointer, timePointer,
		uuidPointer, uuidPointer, uuidPointer, uuidPointer,
		int2Pointer, bytesPointer, timestamptzPointer, int8Pointer,
		textPointer, bytesPointer, bytesPointer, int2Pointer,
		uuidPointer, uuidPointer, uuidPointer, uuidPointer,
	}
	if len(want) != 24 {
		t.Fatal("candidate A14 physical type inventory lost its 24-column shape")
	}
	if _, err := scanExactPaidAllocationRawCandidateA14V1(exactPaidRawScanShapeCandidateA14V1{want: want}); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"select *", "::text", "row_to_json", "json_build", " join ", " any(",
		"unnest(", "clock_timestamp", "statement_timestamp", "current_timestamp",
		"skip locked", "nowait", "limit ", "match_contract_version =",
		"allocation_sequence =", "blockchain_transaction_id =",
		"allocated_amount_atomic =", "status =", " with ",
	} {
		if strings.Contains(strings.ToLower(exactPaidExistingAllocationsRawQueryCandidateA14V1), forbidden) {
			t.Fatalf("candidate A14 query contains forbidden mechanism %q", forbidden)
		}
	}
	for _, required := range []string{
		"FROM payments.payment_allocations AS allocation_state",
		"WHERE allocation_state.invoice_id = $1",
		"ORDER BY allocation_state.allocation_sequence NULLS FIRST,\n  allocation_state.id\nFOR UPDATE OF allocation_state",
	} {
		if !strings.Contains(exactPaidExistingAllocationsRawQueryCandidateA14V1, required) {
			t.Fatalf("candidate A14 query lost %q", required)
		}
	}
	if strings.Count(exactPaidExistingAllocationsRawQueryCandidateA14V1, "$1") != 1 || strings.Contains(exactPaidExistingAllocationsRawQueryCandidateA14V1, "$2") {
		t.Fatal("candidate A14 query parameter shape drifted")
	}
	if got := exactPaidRawQueryDigestCandidateA14V1(exactPaidExistingAllocationsRawQueryCandidateA14V1); got != "e9516224c107a3e20ae7286f713b58dee832cfbef4cf85590f3b5767588ef86d" {
		t.Fatalf("candidate A14 query digest drifted: got %s", got)
	}
}

func exactPaidRawQueryDigestCandidateA14V1(query string) string {
	prefix := "W2CPAY_V28_EXACT_PAID_RAW_QUERY_A14_EXISTING_ALLOCATIONS_V1\x00"
	digest := sha256.Sum256(append([]byte(prefix), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

type exactPaidA14RetainedPrefixV1 struct {
	A13         exactPaidA13RetainedPrefixV1
	Allocations []exactPaidAllocationRawCandidateA14V1
	Total       *big.Int
}

func exactPaidAcquireA14RetainedPrefixV1(t *testing.T, ctx context.Context, transaction pgx.Tx, keys exactPaidCandidateKeysA13V1) exactPaidA14RetainedPrefixV1 {
	t.Helper()
	prefix := exactPaidAcquireA13RetainedPrefixV1(t, ctx, transaction, keys)
	rows, err := transaction.Query(ctx, exactPaidExistingAllocationsRawQueryCandidateA14V1, prefix.A12.Invoice.ID)
	if err != nil {
		t.Fatal(err)
	}
	allocations, err := scanExactPaidAllocationSetRawCandidateA14V1(rows)
	if err != nil {
		t.Fatal(err)
	}
	total, err := sumExactPaidAllocationSetAfterLockCandidateA14V1(allocations)
	if err != nil {
		t.Fatal(err)
	}
	return exactPaidA14RetainedPrefixV1{A13: prefix, Allocations: allocations, Total: total}
}

func exactPaidAssertA14PredicateLockV1(t *testing.T, ctx context.Context, transaction pgx.Tx) {
	t.Helper()
	var count int
	if err := transaction.QueryRow(ctx, `SELECT count(*)::integer
FROM pg_catalog.pg_locks AS lock_state
WHERE lock_state.pid = pg_catalog.pg_backend_pid()
  AND lock_state.mode = 'SIReadLock'
  AND lock_state.relation IN (
    SELECT 'payments.payment_allocations'::regclass::oid
    UNION
    SELECT index_state.indexrelid
    FROM pg_catalog.pg_index AS index_state
    WHERE index_state.indrelid = 'payments.payment_allocations'::regclass
  )`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count < 1 {
		t.Fatal("candidate A14 empty Allocation set acquired no observable predicate lock")
	}
}

func TestExactPaidExistingAllocationsPGRawABICandidateA14PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_EXISTING_ALLOCATIONS_RAW_ABI_A14_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 existing-Allocation candidate DSN is not set")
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
		t.Fatalf("candidate A14 is not on current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}

	exactPaidAssertA8CatalogV1(t, transaction, "payments.payment_allocations", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"invoice_id", "uuid", "NOT_NULL"}, {"blockchain_transaction_id", "uuid", "NOT_NULL"}, {"allocated_amount_atomic", "numeric(78,0)", "NOT_NULL"},
		{"match_method", "character varying(24)", "NOT_NULL"}, {"status", "character varying(20)", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"}, {"updated_at", "timestamp with time zone", "NOT_NULL"},
		{"finality_decision_id", "uuid", "NULLABLE"}, {"reservation_id", "uuid", "NULLABLE"}, {"discovery_batch_id", "uuid", "NULLABLE"}, {"wallet_compliance_check_id", "uuid", "NULLABLE"},
		{"match_contract_version", "smallint", "NULLABLE"}, {"match_evidence_sha256", "bytea", "NULLABLE"}, {"confirmed_at", "timestamp with time zone", "NULLABLE"}, {"allocation_sequence", "bigint", "NULLABLE"},
		{"eligibility_class", "character varying(20)", "NULLABLE"}, {"idempotency_key_sha256", "bytea", "NULLABLE"}, {"cumulative_evidence_sha256", "bytea", "NULLABLE"}, {"discovery_evidence_contract_version", "smallint", "NULLABLE"},
		{"discovery_provenance_transaction_id", "uuid", "NULLABLE"}, {"discovery_aggregation_id", "uuid", "NULLABLE"}, {"discovery_promotion_id", "uuid", "NULLABLE"}, {"activation_attestation_id", "uuid", "NULLABLE"},
	})

	prefix := exactPaidAcquireA13RetainedPrefixV1(t, ctx, transaction, keys)
	rows, err := transaction.Query(ctx, exactPaidExistingAllocationsRawQueryCandidateA14V1, prefix.A12.Invoice.ID)
	if err != nil {
		t.Fatal(err)
	}
	allocations, err := scanExactPaidAllocationSetRawCandidateA14V1(rows)
	if err != nil {
		t.Fatal(err)
	}
	if len(allocations) != 0 {
		t.Fatalf("candidate A14 SQL071 fresh path expected zero Allocations, got %d", len(allocations))
	}
	exactPaidAssertA14PredicateLockV1(t, ctx, transaction)
	total, err := sumExactPaidAllocationSetAfterLockCandidateA14V1(allocations)
	if err != nil {
		t.Fatal(err)
	}
	if total.Sign() != 0 {
		t.Fatalf("candidate A14 empty-set aggregate is not zero: %s", total)
	}

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var allocationsAfter int
	if err = connection.QueryRow(ctx, `SELECT count(*)::integer FROM payments.payment_allocations`).Scan(&allocationsAfter); err != nil {
		t.Fatal(err)
	}
	if allocationsAfter != 0 {
		t.Fatalf("candidate A14 changed its legal read-only fixture: allocations=%d", allocationsAfter)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_EXISTING_ALLOCATIONS_RAW_ABI_A14_PG16_OK|1")
}

func TestExactPaidExistingAllocationsPGRawABICandidateA14RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A14 raw ABI candidate changed a production approval")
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
				"exactPaidExistingAllocationsRawQueryCandidateA14V1",
				"W2CPAY_EXACT_PAID_EXISTING_ALLOCATIONS_RAW_ABI_A14_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A14 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
