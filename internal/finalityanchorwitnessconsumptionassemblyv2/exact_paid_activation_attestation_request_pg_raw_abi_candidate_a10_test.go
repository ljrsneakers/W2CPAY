package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Candidate A10 is a new test-only proposal for the already ordered
// activation-attestation-and-request family. The attestation UUID is accepted
// only after the retained A8 provenance and promotion rows agree. The request
// UUID comes only from the scanned attestation.
const exactPaidActivationAttestationRawQueryCandidateA10V1 = `SELECT
  activation_attestation.id,
  activation_attestation.request_id,
  activation_attestation.provider_group_a_id,
  activation_attestation.provider_manifest_a_id,
  activation_attestation.provider_group_b_id,
  activation_attestation.provider_manifest_b_id,
  activation_attestation.independence_claim_sha256,
  activation_attestation.infrastructure_evidence_sha256,
  activation_attestation.test_report_sha256,
  activation_attestation.security_approval_id,
  activation_attestation.operations_approval_id,
  activation_attestation.valid_from,
  activation_attestation.valid_until,
  activation_attestation.created_at
FROM chain.chain_production_activation_attestations_v1 AS activation_attestation
WHERE activation_attestation.id = $1
ORDER BY activation_attestation.id
FOR UPDATE OF activation_attestation`

const exactPaidActivationRequestRawQueryCandidateA10V1 = `SELECT
  activation_request.id,
  activation_request.provider_group_a_id,
  activation_request.provider_manifest_a_id,
  activation_request.provider_group_b_id,
  activation_request.provider_manifest_b_id,
  activation_request.legal_entity_a_sha256,
  activation_request.legal_entity_b_sha256,
  activation_request.asn_a,
  activation_request.asn_b,
  activation_request.cloud_account_a_sha256,
  activation_request.cloud_account_b_sha256,
  activation_request.cloud_region_a,
  activation_request.cloud_region_b,
  activation_request.egress_ip_a,
  activation_request.egress_ip_b,
  activation_request.node_backend_a_sha256,
  activation_request.node_backend_b_sha256,
  activation_request.infrastructure_evidence_sha256,
  activation_request.test_report_sha256,
  activation_request.requester_user_id,
  activation_request.requester_login_role,
  activation_request.idempotency_key_sha256,
  activation_request.request_fingerprint_sha256,
  activation_request.status,
  activation_request.valid_from,
  activation_request.valid_until,
  activation_request.created_at
FROM chain.chain_activation_requests_v1 AS activation_request
WHERE activation_request.id = $1
ORDER BY activation_request.id
FOR UPDATE OF activation_request`

type exactPaidActivationAttestationRawCandidateA10V1 struct {
	ID                           pgtype.UUID
	RequestID                    pgtype.UUID
	ProviderGroupAID             pgtype.UUID
	ProviderManifestAID          pgtype.UUID
	ProviderGroupBID             pgtype.UUID
	ProviderManifestBID          pgtype.UUID
	IndependenceClaimSHA256      []byte
	InfrastructureEvidenceSHA256 []byte
	TestReportSHA256             []byte
	SecurityApprovalID           pgtype.UUID
	OperationsApprovalID         pgtype.UUID
	ValidFrom                    time.Time
	ValidUntil                   time.Time
	CreatedAt                    time.Time
}

type exactPaidActivationRequestRawCandidateA10V1 struct {
	ID                           pgtype.UUID
	ProviderGroupAID             pgtype.UUID
	ProviderManifestAID          pgtype.UUID
	ProviderGroupBID             pgtype.UUID
	ProviderManifestBID          pgtype.UUID
	LegalEntityASHA256           []byte
	LegalEntityBSHA256           []byte
	ASNA                         int64
	ASNB                         int64
	CloudAccountASHA256          []byte
	CloudAccountBSHA256          []byte
	CloudRegionA                 string
	CloudRegionB                 string
	EgressIPA                    netip.Addr
	EgressIPB                    netip.Addr
	NodeBackendASHA256           []byte
	NodeBackendBSHA256           []byte
	InfrastructureEvidenceSHA256 []byte
	TestReportSHA256             []byte
	RequesterUserID              pgtype.UUID
	RequesterLoginRole           string
	IdempotencyKeySHA256         []byte
	RequestFingerprintSHA256     []byte
	Status                       string
	ValidFrom                    time.Time
	ValidUntil                   time.Time
	CreatedAt                    time.Time
}

type exactPaidRawScannerCandidateA10V1 interface{ Scan(...any) error }

func scanExactPaidActivationAttestationRawCandidateA10V1(row exactPaidRawScannerCandidateA10V1) (exactPaidActivationAttestationRawCandidateA10V1, error) {
	var value exactPaidActivationAttestationRawCandidateA10V1
	err := row.Scan(
		&value.ID, &value.RequestID, &value.ProviderGroupAID,
		&value.ProviderManifestAID, &value.ProviderGroupBID,
		&value.ProviderManifestBID, &value.IndependenceClaimSHA256,
		&value.InfrastructureEvidenceSHA256, &value.TestReportSHA256,
		&value.SecurityApprovalID, &value.OperationsApprovalID,
		&value.ValidFrom, &value.ValidUntil, &value.CreatedAt,
	)
	return value, err
}

func scanExactPaidActivationRequestRawCandidateA10V1(row exactPaidRawScannerCandidateA10V1) (exactPaidActivationRequestRawCandidateA10V1, error) {
	var value exactPaidActivationRequestRawCandidateA10V1
	err := row.Scan(
		&value.ID, &value.ProviderGroupAID, &value.ProviderManifestAID,
		&value.ProviderGroupBID, &value.ProviderManifestBID,
		&value.LegalEntityASHA256, &value.LegalEntityBSHA256,
		&value.ASNA, &value.ASNB, &value.CloudAccountASHA256,
		&value.CloudAccountBSHA256, &value.CloudRegionA, &value.CloudRegionB,
		&value.EgressIPA, &value.EgressIPB, &value.NodeBackendASHA256,
		&value.NodeBackendBSHA256, &value.InfrastructureEvidenceSHA256,
		&value.TestReportSHA256, &value.RequesterUserID,
		&value.RequesterLoginRole, &value.IdempotencyKeySHA256,
		&value.RequestFingerprintSHA256, &value.Status, &value.ValidFrom,
		&value.ValidUntil, &value.CreatedAt,
	)
	return value, err
}

type exactPaidRawScanShapeCandidateA10V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA10V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A10 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A10 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidActivationAttestationRequestPGRawABICandidateA10ShapeV1(t *testing.T) {
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	ipPointer := reflect.TypeOf((*netip.Addr)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	attestationWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, uuidPointer, uuidPointer,
		uuidPointer, bytesPointer, bytesPointer, bytesPointer, uuidPointer,
		uuidPointer, timePointer, timePointer, timePointer,
	}
	requestWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, uuidPointer, uuidPointer,
		bytesPointer, bytesPointer, int64Pointer, int64Pointer, bytesPointer,
		bytesPointer, stringPointer, stringPointer, ipPointer, ipPointer,
		bytesPointer, bytesPointer, bytesPointer, bytesPointer, uuidPointer,
		stringPointer, bytesPointer, bytesPointer, stringPointer, timePointer,
		timePointer, timePointer,
	}
	if len(attestationWant) != 14 || len(requestWant) != 27 {
		t.Fatal("candidate A10 physical type inventory lost its 14/27 shape")
	}
	if _, err := scanExactPaidActivationAttestationRawCandidateA10V1(exactPaidRawScanShapeCandidateA10V1{want: attestationWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidActivationRequestRawCandidateA10V1(exactPaidRawScanShapeCandidateA10V1{want: requestWant}); err != nil {
		t.Fatal(err)
	}

	queries := []struct {
		family     string
		query      string
		from       string
		where      string
		orderLock  string
		wantDigest string
	}{
		{"ACTIVATION_ATTESTATION", exactPaidActivationAttestationRawQueryCandidateA10V1, "FROM chain.chain_production_activation_attestations_v1 AS activation_attestation", "WHERE activation_attestation.id = $1", "ORDER BY activation_attestation.id\nFOR UPDATE OF activation_attestation", "ec3a0773c4494ba88149f52c2b84d4cf00df1017d4d60461dd02d594693f5a2a"},
		{"ACTIVATION_REQUEST", exactPaidActivationRequestRawQueryCandidateA10V1, "FROM chain.chain_activation_requests_v1 AS activation_request", "WHERE activation_request.id = $1", "ORDER BY activation_request.id\nFOR UPDATE OF activation_request", "afdc8dbe8c78b3a1549dca0572e43ffe06432ba3655fb3799d91dae97b694b1c"},
	}
	for _, item := range queries {
		lower := strings.ToLower(item.query)
		for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", " join ", " any(", "unnest(", "clock_timestamp", "statement_timestamp", "current_timestamp", " status =", " with ", " revocation"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A10 %s query contains forbidden mechanism %q", item.family, forbidden)
			}
		}
		for _, required := range []string{item.from, item.where, item.orderLock} {
			if !strings.Contains(item.query, required) {
				t.Fatalf("candidate A10 %s query lost %q", item.family, required)
			}
		}
		if strings.Count(item.query, "$1") != 1 || strings.Contains(item.query, "$2") {
			t.Fatalf("candidate A10 %s query parameter shape drifted", item.family)
		}
		if got := exactPaidRawQueryDigestCandidateA10V1(item.family, item.query); got != item.wantDigest {
			t.Fatalf("candidate A10 %s query digest drifted: got %s want %s", item.family, got, item.wantDigest)
		}
	}
}

func exactPaidRawQueryDigestCandidateA10V1(family, query string) string {
	prefix := "W2CPAY_V28_EXACT_PAID_RAW_QUERY_A10_" + family + "_V1\x00"
	digest := sha256.Sum256(append([]byte(prefix), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

type exactPaidA10RetainedPrefixV1 struct {
	Provenance   exactPaidProvenanceRawCandidateA8V1
	Aggregation  exactPaidAggregationRawCandidateA8V1
	Promotion    exactPaidPromotionRawCandidateA8V1
	ObservationA exactPaidObservationRawCandidateA9V1
	ObservationB exactPaidObservationRawCandidateA9V1
	GroupIDs     []string
	ManifestIDs  []string
}

func exactPaidAcquireA10RetainedPrefixV1(t *testing.T, ctx context.Context, transaction pgx.Tx, transactionID string) exactPaidA10RetainedPrefixV1 {
	t.Helper()
	lockedTransaction, err := scanExactPaidTransactionRawCandidateA5V1(transaction.QueryRow(ctx, exactPaidTransactionRawQueryCandidateA5V1, transactionID))
	if err != nil || !lockedTransaction.ID.Valid || exactPaidUUIDTextCandidateA8V1(lockedTransaction.ID) != transactionID {
		t.Fatalf("candidate A10 did not establish its A5 root lock: value=%+v err=%v", lockedTransaction, err)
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
	if err != nil || !provenance.AggregationID.Valid || provenance.AggregationID.Bytes != aggregation.ID.Bytes ||
		!promotion.AggregationID.Valid || promotion.AggregationID.Bytes != aggregation.ID.Bytes ||
		!provenance.SourceAObservationID.Valid || provenance.SourceAObservationID.Bytes != aggregation.SourceAObservationID.Bytes ||
		!provenance.SourceBObservationID.Valid || provenance.SourceBObservationID.Bytes != aggregation.SourceBObservationID.Bytes ||
		!provenance.ActivationAttestationID.Valid || !promotion.ActivationAttestationID.Valid ||
		provenance.ActivationAttestationID.Bytes != promotion.ActivationAttestationID.Bytes {
		t.Fatalf("candidate A10 retained A8 chain is incomplete or spliced: provenance=%+v aggregation=%+v promotion=%+v err=%v", provenance, aggregation, promotion, err)
	}
	observationA, err := scanExactPaidObservationRawCandidateA9V1(transaction.QueryRow(ctx, exactPaidObservationARawQueryCandidateA9V1, aggregation.SourceAObservationID))
	if err != nil {
		t.Fatal(err)
	}
	observationB, err := scanExactPaidObservationRawCandidateA9V1(transaction.QueryRow(ctx, exactPaidObservationBRawQueryCandidateA9V1, aggregation.SourceBObservationID))
	if err != nil {
		t.Fatal(err)
	}
	if !observationA.ID.Valid || observationA.ID.Bytes != aggregation.SourceAObservationID.Bytes ||
		!observationB.ID.Valid || observationB.ID.Bytes != aggregation.SourceBObservationID.Bytes ||
		!observationA.ProviderGroupID.Valid || !observationB.ProviderGroupID.Valid ||
		!observationA.ProviderManifestID.Valid || !observationB.ProviderManifestID.Valid {
		t.Fatal("candidate A10 retained A9 observation chain is incomplete or spliced")
	}
	groupIDs := []string{exactPaidUUIDTextCandidateA8V1(observationA.ProviderGroupID), exactPaidUUIDTextCandidateA8V1(observationB.ProviderGroupID)}
	manifestIDs := []string{exactPaidUUIDTextCandidateA8V1(observationA.ProviderManifestID), exactPaidUUIDTextCandidateA8V1(observationB.ProviderManifestID)}
	sort.Strings(groupIDs)
	sort.Strings(manifestIDs)
	if _, err = exactPaidQueryA9ProviderGroupsV1(ctx, transaction, groupIDs[0], groupIDs[1]); err != nil {
		t.Fatal(err)
	}
	if _, err = exactPaidQueryA9ProviderManifestsV1(ctx, transaction, manifestIDs[0], manifestIDs[1]); err != nil {
		t.Fatal(err)
	}
	return exactPaidA10RetainedPrefixV1{
		Provenance: provenance, Aggregation: aggregation, Promotion: promotion,
		ObservationA: observationA, ObservationB: observationB,
		GroupIDs: groupIDs, ManifestIDs: manifestIDs,
	}
}

var errExactPaidA10BindingV1 = errors.New("exact-paid A10 activation binding is incomplete or spliced")

func exactPaidValidateA10BindingsV1(prefix exactPaidA10RetainedPrefixV1, attestation exactPaidActivationAttestationRawCandidateA10V1, request exactPaidActivationRequestRawCandidateA10V1) error {
	if !attestation.ID.Valid || attestation.ID.Bytes != prefix.Provenance.ActivationAttestationID.Bytes ||
		attestation.ID.Bytes != prefix.Promotion.ActivationAttestationID.Bytes ||
		!attestation.RequestID.Valid || !request.ID.Valid || attestation.RequestID.Bytes != request.ID.Bytes ||
		!attestation.ProviderGroupAID.Valid || attestation.ProviderGroupAID.Bytes != prefix.ObservationA.ProviderGroupID.Bytes ||
		!attestation.ProviderManifestAID.Valid || attestation.ProviderManifestAID.Bytes != prefix.ObservationA.ProviderManifestID.Bytes ||
		!attestation.ProviderGroupBID.Valid || attestation.ProviderGroupBID.Bytes != prefix.ObservationB.ProviderGroupID.Bytes ||
		!attestation.ProviderManifestBID.Valid || attestation.ProviderManifestBID.Bytes != prefix.ObservationB.ProviderManifestID.Bytes ||
		!request.ProviderGroupAID.Valid || request.ProviderGroupAID.Bytes != attestation.ProviderGroupAID.Bytes ||
		!request.ProviderManifestAID.Valid || request.ProviderManifestAID.Bytes != attestation.ProviderManifestAID.Bytes ||
		!request.ProviderGroupBID.Valid || request.ProviderGroupBID.Bytes != attestation.ProviderGroupBID.Bytes ||
		!request.ProviderManifestBID.Valid || request.ProviderManifestBID.Bytes != attestation.ProviderManifestBID.Bytes ||
		!bytes.Equal(attestation.IndependenceClaimSHA256, request.RequestFingerprintSHA256) ||
		!bytes.Equal(attestation.InfrastructureEvidenceSHA256, request.InfrastructureEvidenceSHA256) ||
		!bytes.Equal(attestation.TestReportSHA256, request.TestReportSHA256) {
		return errExactPaidA10BindingV1
	}
	return nil
}

func exactPaidAssertA10ManifestBlocksActivationRequestV1(t *testing.T, ctx context.Context, dsn, requestID string) {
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
	_, err = transaction.Exec(ctx, `INSERT INTO chain.chain_activation_requests_v1(
  id,provider_group_a_id,provider_manifest_a_id,provider_group_b_id,provider_manifest_b_id,
  legal_entity_a_sha256,legal_entity_b_sha256,asn_a,asn_b,cloud_account_a_sha256,cloud_account_b_sha256,
  cloud_region_a,cloud_region_b,egress_ip_a,egress_ip_b,node_backend_a_sha256,node_backend_b_sha256,
  infrastructure_evidence_sha256,test_report_sha256,requester_user_id,requester_login_role,
  idempotency_key_sha256,request_fingerprint_sha256,status,valid_from,valid_until,created_at)
SELECT 'f8100000-0000-7000-8000-000000000001',provider_group_a_id,provider_manifest_a_id,
  provider_group_b_id,provider_manifest_b_id,legal_entity_a_sha256,legal_entity_b_sha256,asn_a,asn_b,
  cloud_account_a_sha256,cloud_account_b_sha256,cloud_region_a,cloud_region_b,egress_ip_a,egress_ip_b,
  node_backend_a_sha256,node_backend_b_sha256,infrastructure_evidence_sha256,test_report_sha256,
  requester_user_id,requester_login_role,decode(repeat('a1',32),'hex'),request_fingerprint_sha256,
  status,valid_from,valid_until,created_at
FROM chain.chain_activation_requests_v1 WHERE id=$1`, requestID)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A10 expected manifest FK activation-request lock timeout, got %v", err)
	}
}

func exactPaidAssertA10AttestationBlocksRevocationV1(t *testing.T, ctx context.Context, dsn, attestationID, requestID string) {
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
	_, err = transaction.Exec(ctx, `INSERT INTO chain.chain_production_activation_revocations_v1(
  attestation_id,revoker_user_id,revoker_login_role,reason,evidence_sha256,
  idempotency_key_sha256,request_fingerprint_sha256)
SELECT $1,requester_user_id,requester_login_role,'A10 retained attestation lock proof',
  decode(repeat('a2',32),'hex'),decode(repeat('a3',32),'hex'),decode(repeat('a4',32),'hex')
FROM chain.chain_activation_requests_v1 WHERE id=$2`, attestationID, requestID)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A10 expected activation-revocation FK lock timeout, got %v", err)
	}
}

func TestExactPaidActivationAttestationRequestPGRawABICandidateA10PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_ACTIVATION_ATTESTATION_REQUEST_RAW_ABI_A10_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 activation candidate DSN is not set")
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
		t.Fatalf("candidate A10 legal SQL069 V3 fixture is unavailable: %v", err)
	}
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
		t.Fatalf("candidate A10 is not on current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}
	exactPaidAssertA8CatalogV1(t, transaction, "chain.chain_production_activation_attestations_v1", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"request_id", "uuid", "NOT_NULL"}, {"provider_group_a_id", "uuid", "NOT_NULL"},
		{"provider_manifest_a_id", "uuid", "NOT_NULL"}, {"provider_group_b_id", "uuid", "NOT_NULL"}, {"provider_manifest_b_id", "uuid", "NOT_NULL"},
		{"independence_claim_sha256", "bytea", "NOT_NULL"}, {"infrastructure_evidence_sha256", "bytea", "NOT_NULL"}, {"test_report_sha256", "bytea", "NOT_NULL"},
		{"security_approval_id", "uuid", "NOT_NULL"}, {"operations_approval_id", "uuid", "NOT_NULL"}, {"valid_from", "timestamp with time zone", "NOT_NULL"},
		{"valid_until", "timestamp with time zone", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "chain.chain_activation_requests_v1", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"provider_group_a_id", "uuid", "NOT_NULL"}, {"provider_manifest_a_id", "uuid", "NOT_NULL"},
		{"provider_group_b_id", "uuid", "NOT_NULL"}, {"provider_manifest_b_id", "uuid", "NOT_NULL"}, {"legal_entity_a_sha256", "bytea", "NOT_NULL"},
		{"legal_entity_b_sha256", "bytea", "NOT_NULL"}, {"asn_a", "bigint", "NOT_NULL"}, {"asn_b", "bigint", "NOT_NULL"},
		{"cloud_account_a_sha256", "bytea", "NOT_NULL"}, {"cloud_account_b_sha256", "bytea", "NOT_NULL"}, {"cloud_region_a", "character varying(64)", "NOT_NULL"},
		{"cloud_region_b", "character varying(64)", "NOT_NULL"}, {"egress_ip_a", "inet", "NOT_NULL"}, {"egress_ip_b", "inet", "NOT_NULL"},
		{"node_backend_a_sha256", "bytea", "NOT_NULL"}, {"node_backend_b_sha256", "bytea", "NOT_NULL"}, {"infrastructure_evidence_sha256", "bytea", "NOT_NULL"},
		{"test_report_sha256", "bytea", "NOT_NULL"}, {"requester_user_id", "uuid", "NOT_NULL"}, {"requester_login_role", "name", "NOT_NULL"},
		{"idempotency_key_sha256", "bytea", "NOT_NULL"}, {"request_fingerprint_sha256", "bytea", "NOT_NULL"}, {"status", "character varying(16)", "NOT_NULL"},
		{"valid_from", "timestamp with time zone", "NOT_NULL"}, {"valid_until", "timestamp with time zone", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"},
	})

	prefix := exactPaidAcquireA10RetainedPrefixV1(t, ctx, transaction, transactionID)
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
	if len(attestation.IndependenceClaimSHA256) != sha256.Size || len(attestation.InfrastructureEvidenceSHA256) != sha256.Size ||
		len(attestation.TestReportSHA256) != sha256.Size || !attestation.SecurityApprovalID.Valid || !attestation.OperationsApprovalID.Valid ||
		attestation.SecurityApprovalID.Bytes == attestation.OperationsApprovalID.Bytes || attestation.ValidFrom.IsZero() ||
		!attestation.ValidUntil.After(attestation.ValidFrom) || attestation.CreatedAt.IsZero() {
		t.Fatalf("candidate A10 attestation lost a physical cell: %+v", attestation)
	}
	for index, digest := range [][]byte{
		request.LegalEntityASHA256, request.LegalEntityBSHA256, request.CloudAccountASHA256,
		request.CloudAccountBSHA256, request.NodeBackendASHA256, request.NodeBackendBSHA256,
		request.InfrastructureEvidenceSHA256, request.TestReportSHA256, request.IdempotencyKeySHA256,
		request.RequestFingerprintSHA256,
	} {
		if len(digest) != sha256.Size {
			t.Fatalf("candidate A10 request digest %d lost its physical value", index)
		}
	}
	if request.ASNA != 64500 || request.ASNB != 64501 || request.CloudRegionA != "us-east-1" || request.CloudRegionB != "eu-west-1" ||
		request.EgressIPA != netip.MustParseAddr("198.51.100.10") || request.EgressIPB != netip.MustParseAddr("203.0.113.10") ||
		!request.RequesterUserID.Valid || request.RequesterLoginRole != "sql049_requester" || request.Status != "ATTESTED" ||
		request.ValidFrom.IsZero() || !request.ValidUntil.After(request.ValidFrom) || request.CreatedAt.IsZero() ||
		!request.ValidUntil.Equal(attestation.ValidUntil) {
		t.Fatalf("candidate A10 request lost a physical cell: %+v", request)
	}

	missingID := "f8100000-0000-7000-8000-0000000000ff"
	if _, missingErr := scanExactPaidActivationAttestationRawCandidateA10V1(transaction.QueryRow(ctx, exactPaidActivationAttestationRawQueryCandidateA10V1, missingID)); !errors.Is(missingErr, pgx.ErrNoRows) {
		t.Fatalf("candidate A10 missing attestation did not fail closed: %v", missingErr)
	}
	if _, missingErr := scanExactPaidActivationRequestRawCandidateA10V1(transaction.QueryRow(ctx, exactPaidActivationRequestRawQueryCandidateA10V1, missingID)); !errors.Is(missingErr, pgx.ErrNoRows) {
		t.Fatalf("candidate A10 missing request did not fail closed: %v", missingErr)
	}
	splicedRequest := request
	splicedRequest.ProviderManifestAID = request.ProviderManifestBID
	if !errors.Is(exactPaidValidateA10BindingsV1(prefix, attestation, splicedRequest), errExactPaidA10BindingV1) {
		t.Fatal("candidate A10 accepted a cross-slot request splice")
	}

	attestationID := exactPaidUUIDTextCandidateA8V1(attestation.ID)
	requestID := exactPaidUUIDTextCandidateA8V1(request.ID)
	exactPaidAssertA10ManifestBlocksActivationRequestV1(t, ctx, dsn, requestID)
	exactPaidAssertA8ForUpdateBlockedV1(t, ctx, dsn, "chain_production_activation_attestations_v1", "id", attestationID)
	exactPaidAssertA10AttestationBlocksRevocationV1(t, ctx, dsn, attestationID, requestID)
	exactPaidAssertA8ForUpdateBlockedV1(t, ctx, dsn, "chain_activation_requests_v1", "id", requestID)

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var requests, attestations, activationRevocations, manifestRevocations, allocations int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM chain.chain_activation_requests_v1),
  (SELECT count(*) FROM chain.chain_production_activation_attestations_v1),
  (SELECT count(*) FROM chain.chain_production_activation_revocations_v1),
  (SELECT count(*) FROM chain.chain_provider_manifest_revocations),
  (SELECT count(*) FROM payments.payment_allocations)`).Scan(&requests, &attestations, &activationRevocations, &manifestRevocations, &allocations); err != nil {
		t.Fatal(err)
	}
	if requests != 1 || attestations != 1 || activationRevocations != 0 || manifestRevocations != 0 || allocations != 0 {
		t.Fatalf("candidate A10 changed its legal read-only fixture: requests=%d attestations=%d activation_revocations=%d manifest_revocations=%d allocations=%d", requests, attestations, activationRevocations, manifestRevocations, allocations)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_ACTIVATION_ATTESTATION_REQUEST_RAW_ABI_A10_PG16_OK|1")
}

func TestExactPaidActivationAttestationRequestPGRawABICandidateA10RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A10 raw ABI candidate changed a production approval")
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
				"exactPaidActivationAttestationRawQueryCandidateA10V1",
				"exactPaidActivationRequestRawQueryCandidateA10V1",
				"W2CPAY_EXACT_PAID_ACTIVATION_ATTESTATION_REQUEST_RAW_ABI_A10_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A10 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
