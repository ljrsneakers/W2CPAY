package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

const exactPaidOwnerIdentityGeneratorCandidateA28V1 = "A28_TEST_ONLY_ONE_QUERY_CRYPTOGRAPHIC_OWNER_IDENTITIES_V1"

const exactPaidOwnerIdentityGeneratorQueryCandidateA28V1 = `SELECT
  pg_catalog.gen_random_uuid() AS allocation_id,
  pg_catalog.gen_random_uuid() AS history_detected_id,
  pg_catalog.gen_random_uuid() AS history_confirming_id,
  pg_catalog.gen_random_uuid() AS history_paid_id,
  pg_catalog.gen_random_uuid() AS outbox_detected_id,
  pg_catalog.gen_random_uuid() AS outbox_confirming_id,
  pg_catalog.gen_random_uuid() AS outbox_paid_id,
  'evt_' || pg_catalog.encode(public.gen_random_bytes(16), 'hex') AS event_detected_id,
  'evt_' || pg_catalog.encode(public.gen_random_bytes(16), 'hex') AS event_confirming_id,
  'evt_' || pg_catalog.encode(public.gen_random_bytes(16), 'hex') AS event_paid_id,
  pg_catalog.gen_random_uuid() AS hold_id,
  'fack_' || pg_catalog.encode(public.gen_random_bytes(32), 'hex') AS fulfillment_ack_id`

type exactPaidOwnerIdentityGeneratorCandidateA28ResultV1 struct {
	Clocked             exactPaidPostLockOwnerClockCandidateA26ResultV1
	Bundle              exactPaidOwnerIdentityBundleCandidateA27FieldsV1
	IdentitiesAcquired  bool
	RemainingOwnerSlots []string
}

var errExactPaidOwnerIdentityGeneratorCandidateA28V1 = errors.New("exact-paid A28 owner identity generator invariant")

func validateExactPaidOwnerIdentityGeneratorCandidateA28V1(
	value exactPaidOwnerIdentityGeneratorCandidateA28ResultV1,
) error {
	if validateExactPaidPostLockOwnerClockCandidateA26V1(value.Clocked) != nil {
		return errExactPaidOwnerIdentityGeneratorCandidateA28V1
	}
	if !value.IdentitiesAcquired {
		if value.Bundle != (exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}) ||
			value.Clocked.Projection.Decision == exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 ||
			!reflect.DeepEqual(value.RemainingOwnerSlots, value.Clocked.RemainingOwnerSlots) {
			return errExactPaidOwnerIdentityGeneratorCandidateA28V1
		}
		return nil
	}
	if value.Clocked.Projection.Decision != exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 ||
		!value.Clocked.ClockAcquired || len(value.RemainingOwnerSlots) != 0 ||
		validateExactPaidOwnerIdentityBundleCandidateA27V1(value.Clocked, value.Bundle) != nil ||
		!exactPaidOwnerIdentityBundleUsesUUIDV4CandidateA28V1(value.Bundle) {
		return errExactPaidOwnerIdentityGeneratorCandidateA28V1
	}
	return nil
}

func acquireExactPaidOwnerIdentityBundleCandidateA28V1(
	ctx context.Context,
	transaction pgx.Tx,
	clocked exactPaidPostLockOwnerClockCandidateA26ResultV1,
) (exactPaidOwnerIdentityGeneratorCandidateA28ResultV1, error) {
	if validateExactPaidPostLockOwnerClockCandidateA26V1(clocked) != nil {
		return exactPaidOwnerIdentityGeneratorCandidateA28ResultV1{}, errExactPaidOwnerIdentityGeneratorCandidateA28V1
	}
	result := exactPaidOwnerIdentityGeneratorCandidateA28ResultV1{
		Clocked: clocked, RemainingOwnerSlots: append([]string(nil), clocked.RemainingOwnerSlots...),
	}
	if clocked.Projection.Decision != exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 {
		if validateExactPaidOwnerIdentityGeneratorCandidateA28V1(result) != nil {
			return exactPaidOwnerIdentityGeneratorCandidateA28ResultV1{}, errExactPaidOwnerIdentityGeneratorCandidateA28V1
		}
		return result, nil
	}

	var allocationID, detectedHistoryID, confirmingHistoryID, paidHistoryID pgtype.UUID
	var detectedOutboxID, confirmingOutboxID, paidOutboxID, holdID pgtype.UUID
	var detectedEventID, confirmingEventID, paidEventID, fulfillmentAckID string
	err := transaction.QueryRow(ctx, exactPaidOwnerIdentityGeneratorQueryCandidateA28V1).Scan(
		&allocationID,
		&detectedHistoryID, &confirmingHistoryID, &paidHistoryID,
		&detectedOutboxID, &confirmingOutboxID, &paidOutboxID,
		&detectedEventID, &confirmingEventID, &paidEventID,
		&holdID, &fulfillmentAckID,
	)
	if err != nil {
		return exactPaidOwnerIdentityGeneratorCandidateA28ResultV1{}, err
	}
	bundle, err := exactPaidOwnerIdentityBundleFromRawCandidateA28V1(
		allocationID,
		detectedHistoryID, confirmingHistoryID, paidHistoryID,
		detectedOutboxID, confirmingOutboxID, paidOutboxID,
		detectedEventID, confirmingEventID, paidEventID,
		holdID, fulfillmentAckID,
	)
	if err != nil {
		return exactPaidOwnerIdentityGeneratorCandidateA28ResultV1{}, errExactPaidOwnerIdentityGeneratorCandidateA28V1
	}
	result.Bundle = bundle
	result.IdentitiesAcquired = true
	result.RemainingOwnerSlots = nil
	if validateExactPaidOwnerIdentityGeneratorCandidateA28V1(result) != nil {
		return exactPaidOwnerIdentityGeneratorCandidateA28ResultV1{}, errExactPaidOwnerIdentityGeneratorCandidateA28V1
	}
	return result, nil
}

func exactPaidOwnerIdentityBundleFromRawCandidateA28V1(
	allocationID pgtype.UUID,
	detectedHistoryID pgtype.UUID,
	confirmingHistoryID pgtype.UUID,
	paidHistoryID pgtype.UUID,
	detectedOutboxID pgtype.UUID,
	confirmingOutboxID pgtype.UUID,
	paidOutboxID pgtype.UUID,
	detectedEventID string,
	confirmingEventID string,
	paidEventID string,
	holdID pgtype.UUID,
	fulfillmentAckID string,
) (exactPaidOwnerIdentityBundleCandidateA27FieldsV1, error) {
	rawUUIDs := [...]pgtype.UUID{
		allocationID,
		detectedHistoryID, confirmingHistoryID, paidHistoryID,
		detectedOutboxID, confirmingOutboxID, paidOutboxID,
		holdID,
	}
	projected := make([]schema56projection.UUID, len(rawUUIDs))
	for index, raw := range rawUUIDs {
		if !raw.Valid {
			return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}, errExactPaidOwnerIdentityGeneratorCandidateA28V1
		}
		projected[index] = schema56projection.UUID(raw.Bytes)
	}
	return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{
		AllocationID:      projected[0],
		DetectedHistoryID: projected[1], ConfirmingHistoryID: projected[2], PaidHistoryID: projected[3],
		DetectedOutboxID: projected[4], ConfirmingOutboxID: projected[5], PaidOutboxID: projected[6],
		DetectedEventID: detectedEventID, ConfirmingEventID: confirmingEventID, PaidEventID: paidEventID,
		HoldID: projected[7], FulfillmentAckID: fulfillmentAckID,
	}, nil
}

func exactPaidOwnerIdentityBundleUsesUUIDV4CandidateA28V1(
	bundle exactPaidOwnerIdentityBundleCandidateA27FieldsV1,
) bool {
	identities := [...]schema56projection.UUID{
		bundle.AllocationID,
		bundle.DetectedHistoryID, bundle.ConfirmingHistoryID, bundle.PaidHistoryID,
		bundle.DetectedOutboxID, bundle.ConfirmingOutboxID, bundle.PaidOutboxID,
		bundle.HoldID,
	}
	for _, identity := range identities {
		if !identity.Valid() || identity[6]>>4 != 4 {
			return false
		}
	}
	return true
}

type exactPaidOwnerIdentityCountingTxCandidateA28V1 struct {
	pgx.Tx
	Queries []string
}

func (transaction *exactPaidOwnerIdentityCountingTxCandidateA28V1) QueryRow(
	ctx context.Context,
	sql string,
	args ...any,
) pgx.Row {
	transaction.Queries = append(transaction.Queries, sql)
	return transaction.Tx.QueryRow(ctx, sql, args...)
}

var errExactPaidOwnerIdentityProbeCandidateA28V1 = errors.New("exact-paid A28 identity query probe")

type exactPaidOwnerIdentityErrorRowCandidateA28V1 struct{}

func (exactPaidOwnerIdentityErrorRowCandidateA28V1) Scan(...any) error {
	return errExactPaidOwnerIdentityProbeCandidateA28V1
}

type exactPaidOwnerIdentityFailingTxCandidateA28V1 struct {
	pgx.Tx
	Calls int
}

func (transaction *exactPaidOwnerIdentityFailingTxCandidateA28V1) QueryRow(
	context.Context,
	string,
	...any,
) pgx.Row {
	transaction.Calls++
	return exactPaidOwnerIdentityErrorRowCandidateA28V1{}
}

func TestExactPaidOwnerIdentityGeneratorCandidateA28ShapeV1(t *testing.T) {
	if exactPaidOwnerIdentityGeneratorCandidateA28V1 != "A28_TEST_ONLY_ONE_QUERY_CRYPTOGRAPHIC_OWNER_IDENTITIES_V1" {
		t.Fatal("candidate A28 identity drifted")
	}
	if got := exactPaidRawQueryDigestCandidateA22V1(exactPaidOwnerIdentityGeneratorQueryCandidateA28V1); got != "1e44d3ede2b060004f846936ef3eaf22708ef365bbf8ff4f1d5524e8c1f882f3" {
		t.Fatalf("candidate A28 identity query digest drifted: %s", got)
	}
	query := exactPaidOwnerIdentityGeneratorQueryCandidateA28V1
	if strings.Count(query, "pg_catalog.gen_random_uuid()") != 8 ||
		strings.Count(query, "public.gen_random_bytes(16)") != 3 ||
		strings.Count(query, "public.gen_random_bytes(32)") != 1 {
		t.Fatal("candidate A28 lost the exact cryptographic identity inventory")
	}
	for _, forbidden := range []string{
		"clock_timestamp", "statement_timestamp", "transaction_timestamp", "current_timestamp", "uuid_v7", "DEFAULT",
		"INSERT ", "UPDATE ", "DELETE ", "CREATE ", "ALTER ", "DROP ",
	} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("candidate A28 query contains forbidden clock/default/write mechanism %q", forbidden)
		}
	}
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, query,
		"AS allocation_id",
		"AS history_detected_id", "AS history_confirming_id", "AS history_paid_id",
		"AS outbox_detected_id", "AS outbox_confirming_id", "AS outbox_paid_id",
		"AS event_detected_id", "AS event_confirming_id", "AS event_paid_id",
		"AS hold_id", "AS fulfillment_ack_id",
	)
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_owner_identity_generator_pg_candidate_a28_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "acquireExactPaidOwnerIdentityBundleCandidateA28V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"validateExactPaidPostLockOwnerClockCandidateA26V1",
		"exactPaidOwnerIdentityGeneratorQueryCandidateA28V1",
		"exactPaidOwnerIdentityBundleFromRawCandidateA28V1",
	)
	if strings.Count(source, "validateExactPaidOwnerIdentityGeneratorCandidateA28V1") != 2 {
		t.Fatal("candidate A28 lost containment or fresh result validation")
	}
	for _, forbidden := range []string{
		"time.Now(", ".Exec(", ".Query(", ".Commit(", "buildV28ExactPaidGenerationPlanV1", "INSERT ", "UPDATE ", "DELETE ",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A28 acquisition contains forbidden retry/write/materializer mechanism %q", forbidden)
		}
	}
}

func TestExactPaidOwnerIdentityGeneratorCandidateA28RequiresFreshClockAndUUIDV4V1(t *testing.T) {
	clocked, bundle := exactPaidOwnerIdentityBundleFixtureCandidateA27V1(t)
	result := exactPaidOwnerIdentityGeneratorCandidateA28ResultV1{
		Clocked: clocked, Bundle: bundle, IdentitiesAcquired: true,
	}
	if !errors.Is(validateExactPaidOwnerIdentityGeneratorCandidateA28V1(result), errExactPaidOwnerIdentityGeneratorCandidateA28V1) {
		t.Fatal("candidate A28 accepted the A27 fixture's non-v4 UUIDs as generated identities")
	}
	for _, change := range []func(*exactPaidOwnerIdentityGeneratorCandidateA28ResultV1){
		func(value *exactPaidOwnerIdentityGeneratorCandidateA28ResultV1) { value.IdentitiesAcquired = false },
		func(value *exactPaidOwnerIdentityGeneratorCandidateA28ResultV1) {
			value.RemainingOwnerSlots = []string{"allocation_id"}
		},
		func(value *exactPaidOwnerIdentityGeneratorCandidateA28ResultV1) { value.Clocked.ClockAcquired = false },
	} {
		value := result
		change(&value)
		if !errors.Is(validateExactPaidOwnerIdentityGeneratorCandidateA28V1(value), errExactPaidOwnerIdentityGeneratorCandidateA28V1) {
			t.Fatal("candidate A28 accepted an incomplete generated result")
		}
	}
}

func TestExactPaidOwnerIdentityGeneratorCandidateA28PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_OWNER_IDENTITY_GENERATOR_A28_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 owner identity generator A28 runtime DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())

	var uuidNamespace, uuidVolatility, uuidExtension string
	var uuidExecutable bool
	if err = connection.QueryRow(ctx, `
SELECT namespace_state.nspname, procedure_state.provolatile::text,
       COALESCE(extension_state.extname, ''),
       pg_catalog.has_function_privilege(current_user, procedure_state.oid, 'EXECUTE')
FROM pg_catalog.pg_proc AS procedure_state
JOIN pg_catalog.pg_namespace AS namespace_state ON namespace_state.oid = procedure_state.pronamespace
LEFT JOIN pg_catalog.pg_depend AS dependency_state
  ON dependency_state.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass
 AND dependency_state.objid = procedure_state.oid
 AND dependency_state.deptype = 'e'
LEFT JOIN pg_catalog.pg_extension AS extension_state ON extension_state.oid = dependency_state.refobjid
WHERE procedure_state.oid = 'pg_catalog.gen_random_uuid()'::pg_catalog.regprocedure`).Scan(
		&uuidNamespace, &uuidVolatility, &uuidExtension, &uuidExecutable,
	); err != nil {
		t.Fatal(err)
	}
	var bytesNamespace, bytesVolatility, bytesExtension string
	var bytesExecutable bool
	if err = connection.QueryRow(ctx, `
SELECT namespace_state.nspname, procedure_state.provolatile::text,
       COALESCE(extension_state.extname, ''),
       pg_catalog.has_function_privilege(current_user, procedure_state.oid, 'EXECUTE')
FROM pg_catalog.pg_proc AS procedure_state
JOIN pg_catalog.pg_namespace AS namespace_state ON namespace_state.oid = procedure_state.pronamespace
LEFT JOIN pg_catalog.pg_depend AS dependency_state
  ON dependency_state.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass
 AND dependency_state.objid = procedure_state.oid
 AND dependency_state.deptype = 'e'
LEFT JOIN pg_catalog.pg_extension AS extension_state ON extension_state.oid = dependency_state.refobjid
WHERE procedure_state.oid = 'public.gen_random_bytes(integer)'::pg_catalog.regprocedure`).Scan(
		&bytesNamespace, &bytesVolatility, &bytesExtension, &bytesExecutable,
	); err != nil {
		t.Fatal(err)
	}
	if uuidNamespace != "pg_catalog" || uuidVolatility != "v" || uuidExtension != "" || !uuidExecutable ||
		bytesNamespace != "public" || bytesVolatility != "v" || bytesExtension != "pgcrypto" || !bytesExecutable {
		t.Fatalf("candidate A28 random-source catalog drifted: uuid=%s/%s/%s/%t bytes=%s/%s/%s/%t",
			uuidNamespace, uuidVolatility, uuidExtension, uuidExecutable,
			bytesNamespace, bytesVolatility, bytesExtension, bytesExecutable)
	}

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
	complete, err := acquireExactPaidPostLockCompleteRereadCandidateA25V1(ctx, transaction, locked)
	if err != nil {
		t.Fatal(err)
	}
	clocked, err := acquireExactPaidPostLockOwnerClockCandidateA26V1(ctx, transaction, complete)
	if err != nil {
		t.Fatal(err)
	}

	failing := &exactPaidOwnerIdentityFailingTxCandidateA28V1{Tx: transaction}
	if _, identityErr := acquireExactPaidOwnerIdentityBundleCandidateA28V1(ctx, failing, clocked); !errors.Is(identityErr, errExactPaidOwnerIdentityProbeCandidateA28V1) || failing.Calls != 1 {
		t.Fatalf("candidate A28 retried or hid identity-query failure: calls=%d err=%v", failing.Calls, identityErr)
	}
	counting := &exactPaidOwnerIdentityCountingTxCandidateA28V1{Tx: transaction}
	generated, err := acquireExactPaidOwnerIdentityBundleCandidateA28V1(ctx, counting, clocked)
	if err != nil {
		t.Fatal(err)
	}
	if !generated.IdentitiesAcquired || len(generated.RemainingOwnerSlots) != 0 ||
		len(counting.Queries) != 1 || counting.Queries[0] != exactPaidOwnerIdentityGeneratorQueryCandidateA28V1 ||
		validateExactPaidOwnerIdentityBundleCandidateA27V1(clocked, generated.Bundle) != nil ||
		!exactPaidOwnerIdentityBundleUsesUUIDV4CandidateA28V1(generated.Bundle) {
		t.Fatalf("candidate A28 did not acquire one complete owner bundle: result=%+v queries=%v", generated, counting.Queries)
	}
	materialized, err := materializeExactPaidGenerationCandidateA30V1(complete, generated)
	if err != nil {
		t.Fatal(err)
	}
	if materialized.Fields.Allocation.DiscoveryBatchID.Value != materialized.Projection.DiscoveryBatchID ||
		!materialized.Fields.Allocation.MatchEvidenceSHA256.Valid ||
		materialized.Plan.WriteOrder != exactPaidGenerationWriteOrderV1 {
		t.Fatal("candidate A30 did not materialize the real V28 batch/evidence grouped plan")
	}
	joined, err := validateExactPaidAuthoritativeFreshJoinCandidateA32V1(
		locked, complete, materialized, exactPaidLockedFactsTraceFixtureV1(materialized.Fields),
	)
	if err != nil {
		t.Fatal(err)
	}
	path, receiptRaw, _, commitRequired, writeOrder, err := joined.snapshotV1()
	if err != nil || path != exactPaidAuthoritativeConsumptionFreshCandidateA32V1 || len(receiptRaw) == 0 ||
		!commitRequired || !reflect.DeepEqual(writeOrder, exactPaidGenerationWriteOrderV1[:]) {
		t.Fatalf("candidate A32 did not join real A25/A30 authority: path=%d receipt=%d commit=%t writes=%v err=%v",
			path, len(receiptRaw), commitRequired, writeOrder, err)
	}
	splicedLocked := locked
	splicedLocked.Anchor = exactPaidSealedAuthorityAnchorV1{}
	if _, spliceErr := validateExactPaidAuthoritativeFreshJoinCandidateA32V1(
		splicedLocked, complete, materialized, exactPaidLockedFactsTraceFixtureV1(materialized.Fields),
	); !errors.Is(spliceErr, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1) {
		t.Fatalf("candidate A32 accepted an initial-A22/final-A25 splice: %v", spliceErr)
	}
	splicedProjection := materialized
	splicedProjection.Projection = exactPaidPostLockSourceProjectionCandidateA23V1{}
	if _, spliceErr := validateExactPaidAuthoritativeFreshJoinCandidateA32V1(
		locked, complete, splicedProjection, exactPaidLockedFactsTraceFixtureV1(materialized.Fields),
	); !errors.Is(spliceErr, errExactPaidAuthoritativeConsumptionJoinCandidateA32V1) {
		t.Fatalf("candidate A32 accepted an A25/A30 projection splice: %v", spliceErr)
	}

	containedClocked := exactPaidPostLockOwnerClockCandidateA26ResultV1{
		Projection: clocked.Projection, RemainingOwnerSlots: exactPaidRemainingOwnerSlotsCandidateA26V1(false),
	}
	containedClocked.Projection.Decision = exactPaidPostLockContainmentRequiredCandidateA23V1
	containedTx := &exactPaidOwnerIdentityCountingTxCandidateA28V1{Tx: transaction}
	contained, err := acquireExactPaidOwnerIdentityBundleCandidateA28V1(ctx, containedTx, containedClocked)
	if err != nil || contained.IdentitiesAcquired || len(containedTx.Queries) != 0 || len(contained.RemainingOwnerSlots) != 13 {
		t.Fatalf("candidate A28 generated identities for containment: result=%+v queries=%v err=%v", contained, containedTx.Queries, err)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_OWNER_IDENTITY_GENERATOR_A28_PG16_OK|1")
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_GENERATION_MATERIALIZER_A30_PG16_OK|1")
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_AUTHORITATIVE_CONSUMPTION_JOIN_A32_PG16_OK|1")
}

func TestExactPaidOwnerIdentityGeneratorCandidateA28RemainsTestOnlyV1(t *testing.T) {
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
			for _, forbidden := range []string{exactPaidOwnerIdentityGeneratorCandidateA28V1, "W2CPAY_EXACT_PAID_OWNER_IDENTITY_GENERATOR_A28_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A28 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
