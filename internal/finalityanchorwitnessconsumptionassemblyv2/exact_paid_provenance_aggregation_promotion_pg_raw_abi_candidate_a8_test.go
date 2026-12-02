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

// Candidate A8 freezes only three sequential raw observations. The caller's
// sole root scope is the already-locked blockchain transaction UUID. Each
// later UUID is taken from the preceding scanned row, never from the caller.
const exactPaidProvenanceRawQueryCandidateA8V1 = `SELECT
  provenance.blockchain_transaction_id,
  provenance.aggregation_id,
  provenance.source_a_observation_id,
  provenance.source_b_observation_id,
  provenance.canonical_evidence_sha256,
  provenance.created_at,
  provenance.activation_attestation_id,
  provenance.activation_attribution
FROM chain.chain_discovery_transaction_provenance_v1 AS provenance
WHERE provenance.blockchain_transaction_id = $1
ORDER BY provenance.blockchain_transaction_id
FOR SHARE OF provenance`

const exactPaidAggregationRawQueryCandidateA8V1 = `SELECT
  aggregation.id,
  aggregation.chain_asset_id,
  aggregation.scan_from_block,
  aggregation.scan_through_block,
  aggregation.source_a_observation_id,
  aggregation.source_b_observation_id,
  aggregation.lease_owner,
  aggregation.lease_generation,
  aggregation.lease_expires_at,
  aggregation.status,
  aggregation.result_sha256,
  aggregation.created_at,
  aggregation.committed_at
FROM chain.chain_discovery_aggregations_v3 AS aggregation
WHERE aggregation.id = $1
ORDER BY aggregation.id
FOR SHARE OF aggregation`

const exactPaidPromotionRawQueryCandidateA8V1 = `SELECT
  promotion.id,
  promotion.aggregation_id,
  promotion.lease_owner,
  promotion.lease_generation,
  promotion.lease_expires_at,
  promotion.status,
  promotion.promoted_count,
  promotion.promoted_through_block,
  promotion.first_block_hash,
  promotion.last_block_hash,
  promotion.result_sha256,
  promotion.blocked_reason_code,
  promotion.blocked_evidence_sha256,
  promotion.created_at,
  promotion.promoted_at,
  promotion.abandoned_at,
  promotion.recovery_request_id,
  promotion.activation_attestation_id,
  promotion.recovery_v2_request_id
FROM chain.chain_discovery_promotions_v1 AS promotion
WHERE promotion.aggregation_id = $1
ORDER BY promotion.id
FOR SHARE OF promotion`

type exactPaidProvenanceRawCandidateA8V1 struct {
	BlockchainTransactionID pgtype.UUID
	AggregationID           pgtype.UUID
	SourceAObservationID    pgtype.UUID
	SourceBObservationID    pgtype.UUID
	CanonicalEvidenceSHA256 []byte
	CreatedAt               time.Time
	ActivationAttestationID pgtype.UUID
	ActivationAttribution   string
}

type exactPaidAggregationRawCandidateA8V1 struct {
	ID                   pgtype.UUID
	ChainAssetID         pgtype.UUID
	ScanFromBlock        int64
	ScanThroughBlock     int64
	SourceAObservationID pgtype.UUID
	SourceBObservationID pgtype.UUID
	LeaseOwner           pgtype.UUID
	LeaseGeneration      int64
	LeaseExpiresAt       time.Time
	Status               string
	ResultSHA256         []byte
	CreatedAt            time.Time
	CommittedAt          pgtype.Timestamptz
}

type exactPaidPromotionRawCandidateA8V1 struct {
	ID                      pgtype.UUID
	AggregationID           pgtype.UUID
	LeaseOwner              pgtype.UUID
	LeaseGeneration         int64
	LeaseExpiresAt          time.Time
	Status                  string
	PromotedCount           pgtype.Int8
	PromotedThroughBlock    pgtype.Int8
	FirstBlockHash          pgtype.Text
	LastBlockHash           pgtype.Text
	ResultSHA256            []byte
	BlockedReasonCode       pgtype.Text
	BlockedEvidenceSHA256   []byte
	CreatedAt               time.Time
	PromotedAt              pgtype.Timestamptz
	AbandonedAt             pgtype.Timestamptz
	RecoveryRequestID       pgtype.UUID
	ActivationAttestationID pgtype.UUID
	RecoveryV2RequestID     pgtype.UUID
}

type exactPaidRawScannerCandidateA8V1 interface{ Scan(...any) error }

func scanExactPaidProvenanceRawCandidateA8V1(row exactPaidRawScannerCandidateA8V1) (exactPaidProvenanceRawCandidateA8V1, error) {
	var value exactPaidProvenanceRawCandidateA8V1
	err := row.Scan(
		&value.BlockchainTransactionID, &value.AggregationID,
		&value.SourceAObservationID, &value.SourceBObservationID,
		&value.CanonicalEvidenceSHA256, &value.CreatedAt,
		&value.ActivationAttestationID, &value.ActivationAttribution,
	)
	return value, err
}

func scanExactPaidAggregationRawCandidateA8V1(row exactPaidRawScannerCandidateA8V1) (exactPaidAggregationRawCandidateA8V1, error) {
	var value exactPaidAggregationRawCandidateA8V1
	err := row.Scan(
		&value.ID, &value.ChainAssetID, &value.ScanFromBlock,
		&value.ScanThroughBlock, &value.SourceAObservationID,
		&value.SourceBObservationID, &value.LeaseOwner,
		&value.LeaseGeneration, &value.LeaseExpiresAt, &value.Status,
		&value.ResultSHA256, &value.CreatedAt, &value.CommittedAt,
	)
	return value, err
}

func scanExactPaidPromotionRawCandidateA8V1(row exactPaidRawScannerCandidateA8V1) (exactPaidPromotionRawCandidateA8V1, error) {
	var value exactPaidPromotionRawCandidateA8V1
	err := row.Scan(
		&value.ID, &value.AggregationID, &value.LeaseOwner,
		&value.LeaseGeneration, &value.LeaseExpiresAt, &value.Status,
		&value.PromotedCount, &value.PromotedThroughBlock,
		&value.FirstBlockHash, &value.LastBlockHash, &value.ResultSHA256,
		&value.BlockedReasonCode, &value.BlockedEvidenceSHA256,
		&value.CreatedAt, &value.PromotedAt, &value.AbandonedAt,
		&value.RecoveryRequestID, &value.ActivationAttestationID,
		&value.RecoveryV2RequestID,
	)
	return value, err
}

type exactPaidRawScanShapeCandidateA8V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA8V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A8 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A8 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidProvenanceAggregationPromotionPGRawABICandidateA8ShapeV1(t *testing.T) {
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	int8Pointer := reflect.TypeOf((*pgtype.Int8)(nil))
	textPointer := reflect.TypeOf((*pgtype.Text)(nil))
	timestamptzPointer := reflect.TypeOf((*pgtype.Timestamptz)(nil))
	provenanceWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, uuidPointer, bytesPointer,
		timePointer, uuidPointer, stringPointer,
	}
	aggregationWant := []reflect.Type{
		uuidPointer, uuidPointer, int64Pointer, int64Pointer, uuidPointer,
		uuidPointer, uuidPointer, int64Pointer, timePointer, stringPointer,
		bytesPointer, timePointer, timestamptzPointer,
	}
	promotionWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, int64Pointer, timePointer,
		stringPointer, int8Pointer, int8Pointer, textPointer, textPointer,
		bytesPointer, textPointer, bytesPointer, timePointer, timestamptzPointer,
		timestamptzPointer, uuidPointer, uuidPointer, uuidPointer,
	}
	if len(provenanceWant) != 8 || len(aggregationWant) != 13 || len(promotionWant) != 19 {
		t.Fatal("candidate A8 physical type inventory lost its 8/13/19 shape")
	}
	if _, err := scanExactPaidProvenanceRawCandidateA8V1(exactPaidRawScanShapeCandidateA8V1{want: provenanceWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidAggregationRawCandidateA8V1(exactPaidRawScanShapeCandidateA8V1{want: aggregationWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidPromotionRawCandidateA8V1(exactPaidRawScanShapeCandidateA8V1{want: promotionWant}); err != nil {
		t.Fatal(err)
	}

	queries := []struct {
		family     string
		query      string
		from       string
		where      string
		lock       string
		wantDigest string
	}{
		{"PROVENANCE", exactPaidProvenanceRawQueryCandidateA8V1, "FROM chain.chain_discovery_transaction_provenance_v1 AS provenance", "WHERE provenance.blockchain_transaction_id = $1", "FOR SHARE OF provenance", "1e06e9cb31c1068ccd6f005b9d6a6b43128b9c0495ac41bccdac5c421cd155b0"},
		{"AGGREGATION", exactPaidAggregationRawQueryCandidateA8V1, "FROM chain.chain_discovery_aggregations_v3 AS aggregation", "WHERE aggregation.id = $1", "FOR SHARE OF aggregation", "77092a4174fbf6a17b701bccf35f576a01be2ba1aa125dc6e52bf87ad432e0c3"},
		{"PROMOTION", exactPaidPromotionRawQueryCandidateA8V1, "FROM chain.chain_discovery_promotions_v1 AS promotion", "WHERE promotion.aggregation_id = $1", "FOR SHARE OF promotion", "1b02d725fb9e14a13198dfbd60b374f18c5271427fc7ae77743c0b6dcab0a383"},
	}
	for _, item := range queries {
		lower := strings.ToLower(item.query)
		for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", " join ", " in (", " any(", "unnest(", "clock_timestamp", "statement_timestamp", "current_timestamp", " status =", " with "} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A8 %s query contains forbidden mechanism %q", item.family, forbidden)
			}
		}
		for _, required := range []string{item.from, item.where, item.lock} {
			if !strings.Contains(item.query, required) {
				t.Fatalf("candidate A8 %s query lost %q", item.family, required)
			}
		}
		if strings.Count(item.query, "$1") != 1 || strings.Contains(item.query, "$2") {
			t.Fatalf("candidate A8 %s query lost its sole chained UUID scope", item.family)
		}
		if got := exactPaidRawQueryDigestCandidateA8V1(item.family, item.query); got != item.wantDigest {
			t.Fatalf("candidate A8 %s query digest drifted: got %s want %s", item.family, got, item.wantDigest)
		}
	}
}

func exactPaidRawQueryDigestCandidateA8V1(family, query string) string {
	prefix := "W2CPAY_V28_EXACT_PAID_RAW_QUERY_A8_" + family + "_V1\x00"
	digest := sha256.Sum256(append([]byte(prefix), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

func exactPaidAssertA8CatalogV1(t *testing.T, transaction pgx.Tx, relation string, expected [][3]string) {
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
			t.Fatalf("candidate A8 catalog drift for %s column %d: %s %s notNull=%v", relation, index+1, name, typeName, notNull)
		}
		index++
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if index != len(expected) {
		t.Fatalf("candidate A8 catalog %s has %d columns, want %d", relation, index, len(expected))
	}
}

func exactPaidAssertA8ForUpdateBlockedV1(t *testing.T, ctx context.Context, dsn, relation, predicate, id string) {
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
	statement := "SELECT 1 FROM chain." + relation + " WHERE " + predicate + "=$1 FOR UPDATE"
	_, err = transaction.Exec(ctx, statement, id)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A8 expected %s row-lock timeout, got %v", relation, err)
	}
}

func TestExactPaidProvenanceAggregationPromotionPGRawABICandidateA8PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_PROVENANCE_AGGREGATION_PROMOTION_RAW_ABI_A8_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 provenance/aggregation/promotion candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())

	var transactionID string
	if err = connection.QueryRow(ctx, `SELECT id::text FROM chain.blockchain_transactions WHERE txid=repeat('6',64) AND event_index=0`).Scan(&transactionID); err != nil {
		t.Fatalf("candidate A8 legal SQL069 V3 fixture is unavailable: %v", err)
	}
	assetID := "68000000-0000-7000-8000-000000000002"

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
		t.Fatalf("candidate A8 is not on current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}

	exactPaidAssertA8CatalogV1(t, transaction, "chain.chain_discovery_transaction_provenance_v1", [][3]string{
		{"blockchain_transaction_id", "uuid", "NOT_NULL"}, {"aggregation_id", "uuid", "NOT_NULL"},
		{"source_a_observation_id", "uuid", "NOT_NULL"}, {"source_b_observation_id", "uuid", "NOT_NULL"},
		{"canonical_evidence_sha256", "bytea", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"},
		{"activation_attestation_id", "uuid", "NULLABLE"}, {"activation_attribution", "character varying(16)", "NOT_NULL"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "chain.chain_discovery_aggregations_v3", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"chain_asset_id", "uuid", "NOT_NULL"}, {"scan_from_block", "bigint", "NOT_NULL"},
		{"scan_through_block", "bigint", "NOT_NULL"}, {"source_a_observation_id", "uuid", "NOT_NULL"}, {"source_b_observation_id", "uuid", "NOT_NULL"},
		{"lease_owner", "uuid", "NOT_NULL"}, {"lease_generation", "bigint", "NOT_NULL"}, {"lease_expires_at", "timestamp with time zone", "NOT_NULL"},
		{"status", "character varying(16)", "NOT_NULL"}, {"result_sha256", "bytea", "NULLABLE"}, {"created_at", "timestamp with time zone", "NOT_NULL"},
		{"committed_at", "timestamp with time zone", "NULLABLE"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "chain.chain_discovery_promotions_v1", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"aggregation_id", "uuid", "NOT_NULL"}, {"lease_owner", "uuid", "NOT_NULL"},
		{"lease_generation", "bigint", "NOT_NULL"}, {"lease_expires_at", "timestamp with time zone", "NOT_NULL"}, {"status", "character varying(16)", "NOT_NULL"},
		{"promoted_count", "bigint", "NULLABLE"}, {"promoted_through_block", "bigint", "NULLABLE"}, {"first_block_hash", "character(64)", "NULLABLE"},
		{"last_block_hash", "character(64)", "NULLABLE"}, {"result_sha256", "bytea", "NULLABLE"}, {"blocked_reason_code", "character varying(32)", "NULLABLE"},
		{"blocked_evidence_sha256", "bytea", "NULLABLE"}, {"created_at", "timestamp with time zone", "NOT_NULL"}, {"promoted_at", "timestamp with time zone", "NULLABLE"},
		{"abandoned_at", "timestamp with time zone", "NULLABLE"}, {"recovery_request_id", "uuid", "NULLABLE"}, {"activation_attestation_id", "uuid", "NULLABLE"},
		{"recovery_v2_request_id", "uuid", "NULLABLE"},
	})

	lockedTransaction, err := scanExactPaidTransactionRawCandidateA5V1(transaction.QueryRow(ctx, exactPaidTransactionRawQueryCandidateA5V1, transactionID))
	if err != nil || !lockedTransaction.ID.Valid || lockedTransaction.ID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, transactionID) {
		t.Fatalf("candidate A8 did not establish its transaction root lock: value=%+v err=%v", lockedTransaction, err)
	}
	provenance, err := scanExactPaidProvenanceRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidProvenanceRawQueryCandidateA8V1, transactionID))
	if err != nil {
		t.Fatal(err)
	}
	aggregation, err := scanExactPaidAggregationRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidAggregationRawQueryCandidateA8V1, provenance.AggregationID))
	if err != nil {
		t.Fatal(err)
	}
	promotion, err := scanExactPaidPromotionRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidPromotionRawQueryCandidateA8V1, aggregation.ID))
	if err != nil {
		t.Fatal(err)
	}
	if !provenance.BlockchainTransactionID.Valid || provenance.BlockchainTransactionID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, transactionID) ||
		!provenance.AggregationID.Valid || !provenance.SourceAObservationID.Valid || !provenance.SourceBObservationID.Valid ||
		provenance.SourceAObservationID.Bytes == provenance.SourceBObservationID.Bytes || len(provenance.CanonicalEvidenceSHA256) != sha256.Size ||
		provenance.CreatedAt.IsZero() || !provenance.ActivationAttestationID.Valid || provenance.ActivationAttribution != "EXACT" {
		t.Fatalf("candidate A8 provenance scan lost a physical cell: %+v", provenance)
	}
	if !aggregation.ID.Valid || aggregation.ID.Bytes != provenance.AggregationID.Bytes ||
		!aggregation.ChainAssetID.Valid || aggregation.ChainAssetID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, assetID) ||
		aggregation.ScanFromBlock != 98000000 || aggregation.ScanThroughBlock != 98000000 ||
		!aggregation.SourceAObservationID.Valid || aggregation.SourceAObservationID.Bytes != provenance.SourceAObservationID.Bytes ||
		!aggregation.SourceBObservationID.Valid || aggregation.SourceBObservationID.Bytes != provenance.SourceBObservationID.Bytes ||
		!aggregation.LeaseOwner.Valid || aggregation.LeaseOwner.Bytes != exactPaidUUIDBytesCandidateA4V1(t, "68000000-0000-7000-8000-0000000000c1") || aggregation.LeaseGeneration < 1 ||
		aggregation.LeaseExpiresAt.IsZero() || aggregation.Status != "COMMITTED" || len(aggregation.ResultSHA256) != sha256.Size ||
		aggregation.CreatedAt.IsZero() || !aggregation.CommittedAt.Valid || aggregation.CommittedAt.Time.IsZero() {
		t.Fatalf("candidate A8 aggregation scan lost a physical cell: %+v", aggregation)
	}
	wantBlockHash := "0000000005d75c80" + strings.Repeat("a", 48)
	if !promotion.ID.Valid || !promotion.AggregationID.Valid || promotion.AggregationID.Bytes != aggregation.ID.Bytes ||
		!promotion.LeaseOwner.Valid || promotion.LeaseOwner.Bytes != exactPaidUUIDBytesCandidateA4V1(t, "68000000-0000-7000-8000-0000000000d1") || promotion.LeaseGeneration < 1 ||
		promotion.LeaseExpiresAt.IsZero() || promotion.Status != "PROMOTED" || !promotion.PromotedCount.Valid || promotion.PromotedCount.Int64 != 1 ||
		!promotion.PromotedThroughBlock.Valid || promotion.PromotedThroughBlock.Int64 != 98000000 || !promotion.FirstBlockHash.Valid || promotion.FirstBlockHash.String != wantBlockHash ||
		!promotion.LastBlockHash.Valid || promotion.LastBlockHash.String != wantBlockHash || len(promotion.ResultSHA256) != sha256.Size ||
		promotion.BlockedReasonCode.Valid || promotion.BlockedEvidenceSHA256 != nil || promotion.CreatedAt.IsZero() || !promotion.PromotedAt.Valid || promotion.PromotedAt.Time.IsZero() ||
		promotion.AbandonedAt.Valid || promotion.RecoveryRequestID.Valid || !promotion.ActivationAttestationID.Valid || promotion.ActivationAttestationID.Bytes != provenance.ActivationAttestationID.Bytes || promotion.RecoveryV2RequestID.Valid {
		t.Fatalf("candidate A8 promotion scan lost a physical cell: %+v", promotion)
	}

	missingID := "28000000-0000-7000-8000-000000000aff"
	if _, missingErr := scanExactPaidProvenanceRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidProvenanceRawQueryCandidateA8V1, missingID)); !errors.Is(missingErr, pgx.ErrNoRows) {
		t.Fatalf("candidate A8 missing provenance did not fail closed: %v", missingErr)
	}
	if _, missingErr := scanExactPaidAggregationRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidAggregationRawQueryCandidateA8V1, missingID)); !errors.Is(missingErr, pgx.ErrNoRows) {
		t.Fatalf("candidate A8 missing aggregation did not fail closed: %v", missingErr)
	}
	if _, missingErr := scanExactPaidPromotionRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidPromotionRawQueryCandidateA8V1, missingID)); !errors.Is(missingErr, pgx.ErrNoRows) {
		t.Fatalf("candidate A8 missing promotion did not fail closed: %v", missingErr)
	}
	exactPaidAssertA8ForUpdateBlockedV1(t, ctx, dsn, "chain_discovery_transaction_provenance_v1", "blockchain_transaction_id", transactionID)
	exactPaidAssertA8ForUpdateBlockedV1(t, ctx, dsn, "chain_discovery_aggregations_v3", "id", exactPaidUUIDTextCandidateA8V1(aggregation.ID))
	exactPaidAssertA8ForUpdateBlockedV1(t, ctx, dsn, "chain_discovery_promotions_v1", "id", exactPaidUUIDTextCandidateA8V1(promotion.ID))

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var authoritativeRows, allocationRows int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM chain.chain_discovery_transaction_provenance_v1 WHERE blockchain_transaction_id=$1) +
  (SELECT count(*) FROM chain.chain_discovery_aggregations_v3 WHERE id=$2) +
  (SELECT count(*) FROM chain.chain_discovery_promotions_v1 WHERE id=$3),
  (SELECT count(*) FROM payments.payment_allocations)`, transactionID, exactPaidUUIDTextCandidateA8V1(aggregation.ID), exactPaidUUIDTextCandidateA8V1(promotion.ID)).Scan(&authoritativeRows, &allocationRows); err != nil {
		t.Fatal(err)
	}
	if authoritativeRows != 3 || allocationRows != 0 {
		t.Fatalf("candidate A8 changed its legal read-only fixture: authority=%d allocations=%d", authoritativeRows, allocationRows)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_PROVENANCE_AGGREGATION_PROMOTION_RAW_ABI_A8_PG16_OK|1")
}

func exactPaidUUIDTextCandidateA8V1(value pgtype.UUID) string {
	if !value.Valid {
		return ""
	}
	b := value.Bytes
	return hex.EncodeToString(b[0:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" +
		hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" + hex.EncodeToString(b[10:16])
}

func TestExactPaidProvenanceAggregationPromotionPGRawABICandidateA8RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A8 raw ABI candidate changed a production approval")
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
				"exactPaidProvenanceRawQueryCandidateA8V1",
				"exactPaidAggregationRawQueryCandidateA8V1",
				"exactPaidPromotionRawQueryCandidateA8V1",
				"W2CPAY_EXACT_PAID_PROVENANCE_AGGREGATION_PROMOTION_RAW_ABI_A8_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A8 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
