package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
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
)

const exactPaidPostLockEvidenceSupplementCandidateA24V1 = "A24_TEST_ONLY_POST_LOCK_NO_RELOCK_QUORUM_CONTRADICTION_REVOCATION_V1"

const exactPaidQuorumEvidenceRereadQueryCandidateA24V1 = `SELECT
  evidence.decision_id,
  evidence.blockchain_transaction_id,
  evidence.provider_group_id,
  evidence.attestation_id,
  evidence.event_fingerprint_sha256,
  evidence.created_at,
  attestation.blockchain_transaction_id,
  attestation.provider_group_id,
  attestation.provider_group_config_version,
  attestation.provider_id,
  attestation.provider_config_version,
  attestation.endpoint_id,
  attestation.endpoint_config_version,
  attestation.observation_result,
  attestation.solidified_head_number,
  attestation.transaction_block_number,
  attestation.receipt_success,
  attestation.event_fingerprint_sha256,
  attestation.valid_until,
  attestation.created_at
FROM chain.chain_finality_decision_evidence AS evidence
JOIN chain.chain_finality_attestations AS attestation
  ON attestation.id = evidence.attestation_id
 AND attestation.blockchain_transaction_id = evidence.blockchain_transaction_id
 AND attestation.provider_group_id = evidence.provider_group_id
WHERE evidence.decision_id = $1
ORDER BY evidence.provider_group_id, evidence.attestation_id`

const exactPaidTransactionAttestationRereadQueryCandidateA24V1 = `SELECT
  attestation.id,
  attestation.observation_result,
  attestation.receipt_success,
  attestation.event_fingerprint_sha256,
  attestation.solidified_head_number,
  attestation.created_at
FROM chain.chain_finality_attestations AS attestation
WHERE attestation.blockchain_transaction_id = $1
  AND attestation.created_at >= $2
ORDER BY attestation.id`

const exactPaidManifestRevocationRereadQueryCandidateA24V1 = `SELECT
  revocation.provider_manifest_id,
  revocation.reason_code,
  revocation.evidence_sha256,
  revocation.revoked_at
FROM chain.chain_provider_manifest_revocations AS revocation
WHERE revocation.provider_manifest_id IN ($1, $2)
ORDER BY revocation.provider_manifest_id`

const exactPaidActivationRevocationRereadQueryCandidateA24V1 = `SELECT
  revocation.id,
  revocation.attestation_id,
  revocation.revoker_user_id,
  revocation.revoker_login_role::text,
  revocation.reason,
  revocation.evidence_sha256,
  revocation.idempotency_key_sha256,
  revocation.request_fingerprint_sha256,
  revocation.revoked_at
FROM chain.chain_production_activation_revocations_v1 AS revocation
WHERE revocation.attestation_id = $1
ORDER BY revocation.id`

type exactPaidQuorumEvidenceRawCandidateA24V1 struct {
	DecisionID                  pgtype.UUID
	EvidenceTransactionID       pgtype.UUID
	EvidenceProviderGroupID     pgtype.UUID
	AttestationID               pgtype.UUID
	EvidenceEventFingerprint    []byte
	EvidenceCreatedAt           time.Time
	AttestationTransactionID    pgtype.UUID
	AttestationProviderGroupID  pgtype.UUID
	ProviderGroupConfigVersion  int32
	ProviderID                  pgtype.UUID
	ProviderConfigVersion       int32
	EndpointID                  pgtype.UUID
	EndpointConfigVersion       int32
	ObservationResult           string
	SolidifiedHeadNumber        int64
	TransactionBlockNumber      pgtype.Int8
	ReceiptSuccess              pgtype.Bool
	AttestationEventFingerprint []byte
	AttestationValidUntil       time.Time
	AttestationCreatedAt        time.Time
}

type exactPaidTransactionAttestationRawCandidateA24V1 struct {
	ID                   pgtype.UUID
	ObservationResult    string
	ReceiptSuccess       pgtype.Bool
	EventFingerprint     []byte
	SolidifiedHeadNumber int64
	CreatedAt            time.Time
}

type exactPaidManifestRevocationRawCandidateA24V1 struct {
	ProviderManifestID pgtype.UUID
	ReasonCode         string
	EvidenceSHA256     []byte
	RevokedAt          time.Time
}

type exactPaidActivationRevocationRawCandidateA24V1 struct {
	ID                       pgtype.UUID
	AttestationID            pgtype.UUID
	RevokerUserID            pgtype.UUID
	RevokerLoginRole         string
	Reason                   string
	EvidenceSHA256           []byte
	IdempotencyKeySHA256     []byte
	RequestFingerprintSHA256 []byte
	RevokedAt                time.Time
}

type exactPaidPostLockEvidenceSupplementCandidateA24ResultV1 struct {
	Projection            exactPaidPostLockSourceProjectionCandidateA23V1
	Quorum                []exactPaidQuorumEvidenceRawCandidateA24V1
	TransactionEvidence   []exactPaidTransactionAttestationRawCandidateA24V1
	ManifestRevocations   []exactPaidManifestRevocationRawCandidateA24V1
	ActivationRevocations []exactPaidActivationRevocationRawCandidateA24V1
}

var errExactPaidPostLockEvidenceSupplementCandidateA24V1 = errors.New("exact-paid A24 post-lock evidence supplement invariant")

type exactPaidRawScannerCandidateA24V1 interface{ Scan(...any) error }

func scanExactPaidQuorumEvidenceRawCandidateA24V1(row exactPaidRawScannerCandidateA24V1) (exactPaidQuorumEvidenceRawCandidateA24V1, error) {
	var value exactPaidQuorumEvidenceRawCandidateA24V1
	err := row.Scan(
		&value.DecisionID, &value.EvidenceTransactionID, &value.EvidenceProviderGroupID,
		&value.AttestationID, &value.EvidenceEventFingerprint, &value.EvidenceCreatedAt,
		&value.AttestationTransactionID, &value.AttestationProviderGroupID,
		&value.ProviderGroupConfigVersion, &value.ProviderID, &value.ProviderConfigVersion,
		&value.EndpointID, &value.EndpointConfigVersion, &value.ObservationResult,
		&value.SolidifiedHeadNumber, &value.TransactionBlockNumber, &value.ReceiptSuccess,
		&value.AttestationEventFingerprint, &value.AttestationValidUntil, &value.AttestationCreatedAt,
	)
	return value, err
}

func scanExactPaidTransactionAttestationRawCandidateA24V1(row exactPaidRawScannerCandidateA24V1) (exactPaidTransactionAttestationRawCandidateA24V1, error) {
	var value exactPaidTransactionAttestationRawCandidateA24V1
	err := row.Scan(&value.ID, &value.ObservationResult, &value.ReceiptSuccess, &value.EventFingerprint,
		&value.SolidifiedHeadNumber, &value.CreatedAt)
	return value, err
}

func scanExactPaidManifestRevocationRawCandidateA24V1(row exactPaidRawScannerCandidateA24V1) (exactPaidManifestRevocationRawCandidateA24V1, error) {
	var value exactPaidManifestRevocationRawCandidateA24V1
	err := row.Scan(&value.ProviderManifestID, &value.ReasonCode, &value.EvidenceSHA256, &value.RevokedAt)
	return value, err
}

func scanExactPaidActivationRevocationRawCandidateA24V1(row exactPaidRawScannerCandidateA24V1) (exactPaidActivationRevocationRawCandidateA24V1, error) {
	var value exactPaidActivationRevocationRawCandidateA24V1
	err := row.Scan(&value.ID, &value.AttestationID, &value.RevokerUserID, &value.RevokerLoginRole,
		&value.Reason, &value.EvidenceSHA256, &value.IdempotencyKeySHA256,
		&value.RequestFingerprintSHA256, &value.RevokedAt)
	return value, err
}

func queryExactPaidA24SetV1[T any](rows pgx.Rows, scan func(exactPaidRawScannerCandidateA24V1) (T, error)) ([]T, error) {
	defer rows.Close()
	var values []T
	for rows.Next() {
		value, err := scan(rows)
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

func exactPaidContainsProviderGroupCandidateA24V1(values []exactPaidProviderGroupRawCandidateA7V1, id pgtype.UUID, version int32) bool {
	for _, value := range values {
		if value.ID.Valid && value.ID.Bytes == id.Bytes && value.Status == "ACTIVE" && value.ConfigVersion == version {
			return true
		}
	}
	return false
}

func exactPaidContainsProviderCandidateA24V1(values []exactPaidProviderRawCandidateA7V1, id, groupID pgtype.UUID, version int32) bool {
	for _, value := range values {
		if value.ID.Valid && value.ID.Bytes == id.Bytes && value.ProviderGroupID.Valid && value.ProviderGroupID.Bytes == groupID.Bytes &&
			value.Status == "ACTIVE" && value.ConfigVersion == version {
			return true
		}
	}
	return false
}

func exactPaidContainsEndpointCandidateA24V1(values []exactPaidProviderEndpointRawCandidateA7V1, id, providerID pgtype.UUID, version int32) bool {
	for _, value := range values {
		if value.ID.Valid && value.ID.Bytes == id.Bytes && value.ProviderID.Valid && value.ProviderID.Bytes == providerID.Bytes &&
			value.Status == "ACTIVE" && value.ConfigVersion == version {
			return true
		}
	}
	return false
}

func validateExactPaidPostLockEvidenceSupplementCandidateA24V1(
	locked exactPaidBusinessRootHandleCandidateA22ResultV1,
	quorum []exactPaidQuorumEvidenceRawCandidateA24V1,
	transactionEvidence []exactPaidTransactionAttestationRawCandidateA24V1,
	manifestRevocations []exactPaidManifestRevocationRawCandidateA24V1,
	activationRevocations []exactPaidActivationRevocationRawCandidateA24V1,
) (exactPaidPostLockSourceProjectionCandidateA23V1, error) {
	projection, err := projectExactPaidPostLockSourceCandidateA23V1(locked)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockEvidenceSupplementCandidateA24V1
	}
	money := locked.Prefix.Money
	decision := money.FinalityDecision
	transaction := money.Transaction
	if !decision.ID.Valid || !decision.DecidedAt.Valid || len(decision.AgreedEventFingerprintSHA256) != 32 ||
		len(quorum) != int(decision.RequiredIndependentGroups) || len(quorum) != 2 {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockEvidenceSupplementCandidateA24V1
	}
	groups := map[[16]byte]bool{}
	attestations := map[[16]byte]bool{}
	for _, value := range quorum {
		if !value.DecisionID.Valid || value.DecisionID.Bytes != decision.ID.Bytes ||
			!value.EvidenceTransactionID.Valid || value.EvidenceTransactionID.Bytes != transaction.ID.Bytes ||
			!value.AttestationTransactionID.Valid || value.AttestationTransactionID.Bytes != transaction.ID.Bytes ||
			!value.EvidenceProviderGroupID.Valid || !value.AttestationProviderGroupID.Valid ||
			value.EvidenceProviderGroupID.Bytes != value.AttestationProviderGroupID.Bytes ||
			!value.AttestationID.Valid || groups[value.EvidenceProviderGroupID.Bytes] || attestations[value.AttestationID.Bytes] ||
			!bytes.Equal(value.EvidenceEventFingerprint, decision.AgreedEventFingerprintSHA256) ||
			!bytes.Equal(value.AttestationEventFingerprint, decision.AgreedEventFingerprintSHA256) ||
			value.ObservationResult != "PRESENT" || !value.ReceiptSuccess.Valid || !value.ReceiptSuccess.Bool ||
			!value.TransactionBlockNumber.Valid || value.TransactionBlockNumber.Int64 != transaction.BlockNumber ||
			value.SolidifiedHeadNumber < value.TransactionBlockNumber.Int64 ||
			!value.AttestationValidUntil.After(decision.DecidedAt.Time) ||
			!exactPaidContainsProviderGroupCandidateA24V1(money.ProviderGroups, value.EvidenceProviderGroupID, value.ProviderGroupConfigVersion) ||
			!exactPaidContainsProviderCandidateA24V1(money.Providers, value.ProviderID, value.EvidenceProviderGroupID, value.ProviderConfigVersion) ||
			!exactPaidContainsEndpointCandidateA24V1(money.ProviderEndpoints, value.EndpointID, value.ProviderID, value.EndpointConfigVersion) {
			return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockEvidenceSupplementCandidateA24V1
		}
		groups[value.EvidenceProviderGroupID.Bytes] = true
		attestations[value.AttestationID.Bytes] = true
	}

	containment := len(manifestRevocations) != 0 || len(activationRevocations) != 0
	for _, value := range transactionEvidence {
		if !value.ID.Valid || value.CreatedAt.Before(decision.DecidedAt.Time) {
			return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockEvidenceSupplementCandidateA24V1
		}
		switch value.ObservationResult {
		case "PRESENT":
			if !value.ReceiptSuccess.Valid || !value.ReceiptSuccess.Bool ||
				!bytes.Equal(value.EventFingerprint, decision.AgreedEventFingerprintSHA256) {
				containment = true
			}
		case "NOT_FOUND":
			if value.SolidifiedHeadNumber >= transaction.BlockNumber+int64(money.FinalityPolicy.NotFoundSolidifiedMarginBlocks) {
				containment = true
			}
		default:
			return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockEvidenceSupplementCandidateA24V1
		}
	}
	if containment {
		projection.Decision = exactPaidPostLockContainmentRequiredCandidateA23V1
	}
	return projection, nil
}

func acquireExactPaidPostLockEvidenceSupplementCandidateA24V1(
	ctx context.Context,
	transaction pgx.Tx,
	locked exactPaidBusinessRootHandleCandidateA22ResultV1,
) (exactPaidPostLockEvidenceSupplementCandidateA24ResultV1, error) {
	money := locked.Prefix.Money
	a11 := money.A15.A14.A13.A12.A11
	if !money.FinalityDecision.ID.Valid || !money.FinalityDecision.DecidedAt.Valid || !money.Transaction.ID.Valid ||
		len(a11.A10.ManifestIDs) != 2 || !a11.Attestation.ID.Valid {
		return exactPaidPostLockEvidenceSupplementCandidateA24ResultV1{}, errExactPaidPostLockEvidenceSupplementCandidateA24V1
	}
	rows, err := transaction.Query(ctx, exactPaidQuorumEvidenceRereadQueryCandidateA24V1, money.FinalityDecision.ID)
	if err != nil {
		return exactPaidPostLockEvidenceSupplementCandidateA24ResultV1{}, err
	}
	quorum, err := queryExactPaidA24SetV1(rows, scanExactPaidQuorumEvidenceRawCandidateA24V1)
	if err != nil {
		return exactPaidPostLockEvidenceSupplementCandidateA24ResultV1{}, err
	}
	rows, err = transaction.Query(ctx, exactPaidTransactionAttestationRereadQueryCandidateA24V1, money.Transaction.ID, money.FinalityDecision.DecidedAt.Time)
	if err != nil {
		return exactPaidPostLockEvidenceSupplementCandidateA24ResultV1{}, err
	}
	transactionEvidence, err := queryExactPaidA24SetV1(rows, scanExactPaidTransactionAttestationRawCandidateA24V1)
	if err != nil {
		return exactPaidPostLockEvidenceSupplementCandidateA24ResultV1{}, err
	}
	rows, err = transaction.Query(ctx, exactPaidManifestRevocationRereadQueryCandidateA24V1, a11.A10.ManifestIDs[0], a11.A10.ManifestIDs[1])
	if err != nil {
		return exactPaidPostLockEvidenceSupplementCandidateA24ResultV1{}, err
	}
	manifestRevocations, err := queryExactPaidA24SetV1(rows, scanExactPaidManifestRevocationRawCandidateA24V1)
	if err != nil {
		return exactPaidPostLockEvidenceSupplementCandidateA24ResultV1{}, err
	}
	rows, err = transaction.Query(ctx, exactPaidActivationRevocationRereadQueryCandidateA24V1, a11.Attestation.ID)
	if err != nil {
		return exactPaidPostLockEvidenceSupplementCandidateA24ResultV1{}, err
	}
	activationRevocations, err := queryExactPaidA24SetV1(rows, scanExactPaidActivationRevocationRawCandidateA24V1)
	if err != nil {
		return exactPaidPostLockEvidenceSupplementCandidateA24ResultV1{}, err
	}
	projection, err := validateExactPaidPostLockEvidenceSupplementCandidateA24V1(
		locked, quorum, transactionEvidence, manifestRevocations, activationRevocations,
	)
	if err != nil {
		return exactPaidPostLockEvidenceSupplementCandidateA24ResultV1{}, err
	}
	return exactPaidPostLockEvidenceSupplementCandidateA24ResultV1{
		Projection: projection, Quorum: quorum, TransactionEvidence: transactionEvidence,
		ManifestRevocations: manifestRevocations, ActivationRevocations: activationRevocations,
	}, nil
}

type exactPaidRawScanShapeCandidateA24V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA24V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errExactPaidPostLockEvidenceSupplementCandidateA24V1
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errExactPaidPostLockEvidenceSupplementCandidateA24V1
		}
	}
	return nil
}

func TestExactPaidPostLockEvidenceSupplementCandidateA24ShapeV1(t *testing.T) {
	if exactPaidPostLockEvidenceSupplementCandidateA24V1 != "A24_TEST_ONLY_POST_LOCK_NO_RELOCK_QUORUM_CONTRADICTION_REVOCATION_V1" {
		t.Fatal("candidate A24 identity drifted")
	}
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	int8Pointer := reflect.TypeOf((*pgtype.Int8)(nil))
	boolPointer := reflect.TypeOf((*pgtype.Bool)(nil))
	quorumWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, uuidPointer, bytesPointer, timePointer,
		uuidPointer, uuidPointer, int32Pointer, uuidPointer, int32Pointer, uuidPointer,
		int32Pointer, stringPointer, int64Pointer, int8Pointer, boolPointer, bytesPointer,
		timePointer, timePointer,
	}
	if _, err := scanExactPaidQuorumEvidenceRawCandidateA24V1(exactPaidRawScanShapeCandidateA24V1{want: quorumWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidTransactionAttestationRawCandidateA24V1(exactPaidRawScanShapeCandidateA24V1{want: []reflect.Type{
		uuidPointer, stringPointer, boolPointer, bytesPointer, int64Pointer, timePointer,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidManifestRevocationRawCandidateA24V1(exactPaidRawScanShapeCandidateA24V1{want: []reflect.Type{
		uuidPointer, stringPointer, bytesPointer, timePointer,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidActivationRevocationRawCandidateA24V1(exactPaidRawScanShapeCandidateA24V1{want: []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, stringPointer, stringPointer, bytesPointer, bytesPointer, bytesPointer, timePointer,
	}}); err != nil {
		t.Fatal(err)
	}
	for name, query := range map[string]string{
		"quorum":                   exactPaidQuorumEvidenceRereadQueryCandidateA24V1,
		"transaction-attestations": exactPaidTransactionAttestationRereadQueryCandidateA24V1,
		"manifest-revocations":     exactPaidManifestRevocationRereadQueryCandidateA24V1,
		"activation-revocations":   exactPaidActivationRevocationRereadQueryCandidateA24V1,
	} {
		lower := strings.ToLower(query)
		for _, forbidden := range []string{"select *", " for update", " for share", "clock_timestamp", "statement_timestamp", "current_timestamp", "insert ", "update ", "delete ", "execute ", "format("} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A24 %s query contains forbidden post-lock mechanism %q", name, forbidden)
			}
		}
		if strings.Count(query, "ORDER BY") != 1 {
			t.Fatalf("candidate A24 %s query lost deterministic ordering", name)
		}
	}
	wantDigests := map[string]string{
		"quorum":                   "f914043f1b52cfd532cd4b3bd51e8a7f9d963e0c03a741f6f85dbb23538aaf5d",
		"transaction-attestations": "18918d20a860feb1e1d23484be51fb56c1586ab64b389e44c40420cba6d16869",
		"manifest-revocations":     "baadaec43864744ac724f2f2d67eb81cbb4eb093b52e38285a1688a084ee6414",
		"activation-revocations":   "8c4255696ddda58e130b4bd77a83ac16d24e746b39ba6322a0c66457a318e59c",
	}
	queries := map[string]string{
		"quorum":                   exactPaidQuorumEvidenceRereadQueryCandidateA24V1,
		"transaction-attestations": exactPaidTransactionAttestationRereadQueryCandidateA24V1,
		"manifest-revocations":     exactPaidManifestRevocationRereadQueryCandidateA24V1,
		"activation-revocations":   exactPaidActivationRevocationRereadQueryCandidateA24V1,
	}
	for name, query := range queries {
		if got := exactPaidRawQueryDigestCandidateA22V1(query); got != wantDigests[name] {
			t.Fatalf("candidate A24 %s query digest drifted: got %s want %s", name, got, wantDigests[name])
		}
	}
}

func TestExactPaidPostLockEvidenceSupplementCandidateA24SourceOrderV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_evidence_supplement_pg_candidate_a24_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "acquireExactPaidPostLockEvidenceSupplementCandidateA24V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"exactPaidQuorumEvidenceRereadQueryCandidateA24V1",
		"exactPaidTransactionAttestationRereadQueryCandidateA24V1",
		"exactPaidManifestRevocationRereadQueryCandidateA24V1",
		"exactPaidActivationRevocationRereadQueryCandidateA24V1",
		"validateExactPaidPostLockEvidenceSupplementCandidateA24V1",
	)
	for _, forbidden := range []string{"acquireExactPaidBusinessRootHandleCandidateA22V1", "exactPaidAcquireStoredConsumedA21V1", "clock_timestamp", ".Exec(", ".Commit("} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A24 post-lock supplement contains forbidden relock/write mechanism %q", forbidden)
		}
	}
}

func TestExactPaidPostLockEvidenceSupplementCandidateA24PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_POST_LOCK_EVIDENCE_SUPPLEMENT_A24_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 post-lock evidence supplement A24 runtime DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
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
	result, err := acquireExactPaidPostLockEvidenceSupplementCandidateA24V1(ctx, transaction, locked)
	if err != nil {
		t.Fatal(err)
	}
	if result.Projection.Decision != exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 || len(result.Quorum) != 2 ||
		len(result.TransactionEvidence) != 0 || len(result.ManifestRevocations) != 0 || len(result.ActivationRevocations) != 0 {
		t.Fatalf("candidate A24 did not retain exact fresh evidence/absence facts: %+v", result)
	}

	badQuorum := append([]exactPaidQuorumEvidenceRawCandidateA24V1(nil), result.Quorum...)
	badQuorum[0].EvidenceEventFingerprint = bytes.Repeat([]byte{0xff}, 32)
	if _, err = validateExactPaidPostLockEvidenceSupplementCandidateA24V1(locked, badQuorum, result.TransactionEvidence, nil, nil); !errors.Is(err, errExactPaidPostLockEvidenceSupplementCandidateA24V1) {
		t.Fatalf("candidate A24 accepted quorum fingerprint splice: %v", err)
	}
	contradiction := []exactPaidTransactionAttestationRawCandidateA24V1{{
		ID: result.Quorum[0].AttestationID, ObservationResult: "PRESENT",
		ReceiptSuccess:       pgtype.Bool{Bool: false, Valid: true},
		EventFingerprint:     result.Quorum[0].AttestationEventFingerprint,
		SolidifiedHeadNumber: result.Quorum[0].SolidifiedHeadNumber,
		CreatedAt:            locked.Prefix.Money.FinalityDecision.DecidedAt.Time,
	}}
	contained, err := validateExactPaidPostLockEvidenceSupplementCandidateA24V1(locked, result.Quorum, contradiction, nil, nil)
	if err != nil || contained.Decision != exactPaidPostLockContainmentRequiredCandidateA23V1 {
		t.Fatalf("candidate A24 did not contain contradictory attestation: decision=%d err=%v", contained.Decision, err)
	}
	revocation := []exactPaidManifestRevocationRawCandidateA24V1{{ProviderManifestID: locked.Prefix.Money.ProviderManifests[0].ID}}
	contained, err = validateExactPaidPostLockEvidenceSupplementCandidateA24V1(locked, result.Quorum, result.TransactionEvidence, revocation, nil)
	if err != nil || contained.Decision != exactPaidPostLockContainmentRequiredCandidateA23V1 {
		t.Fatalf("candidate A24 did not contain manifest revocation: decision=%d err=%v", contained.Decision, err)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_EVIDENCE_SUPPLEMENT_A24_PG16_OK|1")
}

func TestExactPaidPostLockEvidenceSupplementCandidateA24RemainsTestOnlyV1(t *testing.T) {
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
			for _, forbidden := range []string{exactPaidPostLockEvidenceSupplementCandidateA24V1, "W2CPAY_EXACT_PAID_POST_LOCK_EVIDENCE_SUPPLEMENT_A24_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A24 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
