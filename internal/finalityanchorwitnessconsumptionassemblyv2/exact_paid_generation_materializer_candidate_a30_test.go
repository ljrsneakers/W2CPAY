package finalityanchorwitnessconsumptionassemblyv2

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

const exactPaidGenerationMaterializerCandidateA30V1 = "A30_TEST_ONLY_A25_A28_TO_FROZEN_V28_GROUPED_PLAN_V1"

type exactPaidGenerationMaterializerCandidateA30ResultV1 struct {
	Projection exactPaidPostLockSourceProjectionCandidateA23V1
	Business   exactPaidGenerationBusinessFieldsV1
	Fields     exactPaidGenerationPlanFieldsV1
	Plan       exactPaidGenerationPlanV1
}

var errExactPaidGenerationMaterializerCandidateA30V1 = errors.New("exact-paid A30 generation materializer invariant")

func exactPaidProjectionDigestCandidateA30V1(value string) (schema56projection.Digest, error) {
	var digest schema56projection.Digest
	if len(value) != hex.EncodedLen(len(digest)) {
		return digest, errExactPaidGenerationMaterializerCandidateA30V1
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != len(digest) {
		return digest, errExactPaidGenerationMaterializerCandidateA30V1
	}
	copy(digest[:], decoded)
	if digest == (schema56projection.Digest{}) {
		return schema56projection.Digest{}, errExactPaidGenerationMaterializerCandidateA30V1
	}
	return digest, nil
}

func materializeExactPaidGenerationCandidateA30V1(
	complete exactPaidPostLockCompleteRereadCandidateA25ResultV1,
	generated exactPaidOwnerIdentityGeneratorCandidateA28ResultV1,
) (exactPaidGenerationMaterializerCandidateA30ResultV1, error) {
	if validateExactPaidOwnerIdentityGeneratorCandidateA28V1(generated) != nil || !generated.IdentitiesAcquired {
		return exactPaidGenerationMaterializerCandidateA30ResultV1{}, fmt.Errorf("%w: generated identities", errExactPaidGenerationMaterializerCandidateA30V1)
	}
	projection, err := projectExactPaidPostLockSourceFromA25CandidateA23V2(complete)
	if err != nil || !reflect.DeepEqual(projection, generated.Clocked.Projection) {
		return exactPaidGenerationMaterializerCandidateA30ResultV1{}, fmt.Errorf("%w: A25 projection equality", errExactPaidGenerationMaterializerCandidateA30V1)
	}
	matchEvidence, err := exactPaidProjectionDigestCandidateA30V1(projection.MatchEvidenceSHA256)
	if err != nil {
		return exactPaidGenerationMaterializerCandidateA30ResultV1{}, fmt.Errorf("%w: match evidence", err)
	}
	business, err := exactPaidGenerationBusinessWithClockCandidateA30V1(
		projection, generated.Clocked.OwnerClock, generated.Bundle, matchEvidence,
	)
	if err != nil {
		return exactPaidGenerationMaterializerCandidateA30ResultV1{}, fmt.Errorf("%w: business fields", err)
	}
	fields, err := mapV28ExactPaidSealedEffectInvoiceV1(business, complete.Authority.Anchor)
	if err != nil {
		return exactPaidGenerationMaterializerCandidateA30ResultV1{}, fmt.Errorf("%w: sealed authority mapper", errExactPaidGenerationMaterializerCandidateA30V1)
	}
	if _, err = schema56projection.EncodeV28ExactPaidInvoicePairV1(fields.InvoiceBefore, fields.InvoicePaid); err != nil {
		return exactPaidGenerationMaterializerCandidateA30ResultV1{}, fmt.Errorf("%w: invoice codec", errExactPaidGenerationMaterializerCandidateA30V1)
	}
	if _, err = schema56projection.EncodeLegacyV28ExactPaidAllocationV1(fields.Allocation); err != nil {
		return exactPaidGenerationMaterializerCandidateA30ResultV1{}, fmt.Errorf("%w: allocation codec", errExactPaidGenerationMaterializerCandidateA30V1)
	}
	if _, err = schema56projection.EncodeV28ExactPaidHistorySetV1(fields.History); err != nil {
		return exactPaidGenerationMaterializerCandidateA30ResultV1{}, fmt.Errorf("%w: history codec", errExactPaidGenerationMaterializerCandidateA30V1)
	}
	if _, err = schema56projection.EncodeV28ExactPaidOutboxSetV1(fields.Outbox); err != nil {
		return exactPaidGenerationMaterializerCandidateA30ResultV1{}, fmt.Errorf("%w: outbox codec", errExactPaidGenerationMaterializerCandidateA30V1)
	}
	if _, err = schema56projection.EncodeV28ExactPaidHoldCreationV1(fields.Hold); err != nil {
		return exactPaidGenerationMaterializerCandidateA30ResultV1{}, fmt.Errorf("%w: hold codec", errExactPaidGenerationMaterializerCandidateA30V1)
	}
	plan, err := buildV28ExactPaidGenerationPlanV1(fields)
	if err != nil {
		return exactPaidGenerationMaterializerCandidateA30ResultV1{}, fmt.Errorf("%w: grouped plan", errExactPaidGenerationMaterializerCandidateA30V1)
	}
	return exactPaidGenerationMaterializerCandidateA30ResultV1{
		Projection: projection, Business: business, Fields: fields, Plan: plan,
	}, nil
}

func exactPaidGenerationBusinessWithClockCandidateA30V1(
	projection exactPaidPostLockSourceProjectionCandidateA23V1,
	ownerTime time.Time,
	bundle exactPaidOwnerIdentityBundleCandidateA27FieldsV1,
	matchEvidence schema56projection.Digest,
) (exactPaidGenerationBusinessFieldsV1, error) {
	if projection.Decision != exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 ||
		!projection.DiscoveryBatchID.Valid() || projection.TransactionAmountAtomic == "" ||
		projection.TransactionAmountAtomic != projection.InvoiceBefore.ExpectedAmountAtomic ||
		ownerTime.IsZero() || ownerTime.Location() != time.UTC || ownerTime.Nanosecond()%1000 != 0 ||
		projection.BlockTimestamp.IsZero() || projection.TransactionFirstSeenAt.IsZero() ||
		projection.BlockTimestamp.After(projection.TransactionFirstSeenAt) || projection.TransactionFirstSeenAt.After(ownerTime) {
		return exactPaidGenerationBusinessFieldsV1{}, errExactPaidGenerationMaterializerCandidateA30V1
	}
	before := projection.InvoiceBefore
	paid := before
	paid.PaymentAddressCanonical = append([]byte(nil), before.PaymentAddressCanonical...)
	paid.ReceivedPaymentAmount = paid.ExpectedPaymentAmount
	paid.ConfirmedPaymentAmount = paid.ExpectedPaymentAmount
	paid.ReceivedAmountAtomic = paid.ExpectedAmountAtomic
	paid.ConfirmedAmountAtomic = paid.ExpectedAmountAtomic
	paid.Status = "PAID"
	paid.FundingOutcome = "EXACT"
	paid.InvoiceVersion = before.InvoiceVersion + 3
	paid.DetectedAt = schema56projection.OptionalTimestamp{Value: ownerTime, Valid: true}
	paid.PaidAt = schema56projection.OptionalTimestamp{Value: ownerTime, Valid: true}
	paid.UpdatedAt = ownerTime

	allocation := schema56projection.Allocation{
		ID: bundle.AllocationID, InvoiceID: before.ID,
		BlockchainTransactionID: projection.BlockchainTransactionID,
		Network:                 before.Network, TxID: projection.TxID, EventIndex: projection.EventIndex,
		AllocatedAmountAtomic:   projection.TransactionAmountAtomic,
		TransactionAmountAtomic: projection.TransactionAmountAtomic,
		MatchMethod:             "EXACT_AMOUNT", Status: "CONFIRMED", MatchContractVersion: 1,
		ReservationID:           projection.ReservationID,
		DiscoveryBatchID:        schema56projection.OptionalUUID{Value: projection.DiscoveryBatchID, Valid: true},
		FinalityDecisionID:      projection.FinalityDecisionID,
		WalletComplianceCheckID: projection.WalletComplianceCheckID,
		MatchEvidenceSHA256:     schema56projection.OptionalDigest{Value: matchEvidence, Valid: true},
		ConfirmedAt:             ownerTime, CreatedAt: ownerTime,
	}
	history := schema56projection.ExactPaidHistorySetFieldsV1{
		DetectedHistoryID: bundle.DetectedHistoryID, ConfirmingHistoryID: bundle.ConfirmingHistoryID,
		PaidHistoryID: bundle.PaidHistoryID, InvoiceID: before.ID,
		PredecessorStatus: before.Status, PreviousInvoiceVersion: before.InvoiceVersion,
		AllocationID: bundle.AllocationID, BlockchainTransactionID: projection.BlockchainTransactionID,
		FinalityDecisionID: projection.FinalityDecisionID, DiscoveryBatchID: projection.DiscoveryBatchID,
		WalletComplianceCheckID: projection.WalletComplianceCheckID,
		AmountAtomic:            projection.TransactionAmountAtomic, TxID: projection.TxID,
		EventIndex: projection.EventIndex, BlockNumber: projection.BlockNumber,
		BlockTimestamp: projection.BlockTimestamp, TransactionFirstSeenAt: projection.TransactionFirstSeenAt,
		InvoiceExpiresAt: before.ExpiresAt, OwnerTime: ownerTime,
	}
	outbox := schema56projection.ExactPaidOutboxSetFieldsV1{
		DetectedOutboxID: bundle.DetectedOutboxID, ConfirmingOutboxID: bundle.ConfirmingOutboxID,
		PaidOutboxID: bundle.PaidOutboxID, DetectedEventID: bundle.DetectedEventID,
		ConfirmingEventID: bundle.ConfirmingEventID, PaidEventID: bundle.PaidEventID,
		InvoiceID: before.ID, PaymentID: projection.PaymentID, InvoiceNo: before.InvoiceNo,
		OrderID: projection.ExternalOrderID, PreviousInvoiceVersion: before.InvoiceVersion,
		Network: before.Network, Asset: before.Asset, TokenContract: before.TokenContract,
		Address: before.PaymentAddress, ExpectedAmountAtomic: before.ExpectedAmountAtomic,
		TxID: projection.TxID, EventIndex: projection.EventIndex, BlockNumber: projection.BlockNumber,
		BlockTimestamp: projection.BlockTimestamp, OwnerTime: ownerTime,
	}
	hold := schema56projection.ExactPaidHoldCreationFieldsV1{
		HoldID: bundle.HoldID, AckID: bundle.FulfillmentAckID, InvoiceID: before.ID,
		MerchantID: before.MerchantID, StoreID: before.StoreID,
		PaidInvoiceVersion: paid.InvoiceVersion, OwnerTime: ownerTime,
	}
	business := exactPaidGenerationBusinessFieldsV1{
		InvoiceBefore: before, InvoicePaid: paid, Allocation: allocation,
		History: history, Outbox: outbox, Hold: hold,
	}
	probe := exactPaidGenerationPlanFieldsV1{
		Authority: exactPaidGenerationAuthorityV1{
			PaymentIntentID: before.PaymentIntentID, ReservationID: projection.ReservationID,
			PaymentID: projection.PaymentID, OrderID: projection.ExternalOrderID,
		},
		InvoiceBefore: before, InvoicePaid: paid, Allocation: allocation,
		History: history, Outbox: outbox, Hold: hold,
	}
	if !sameExactPaidGenerationFactsV1(probe) {
		return exactPaidGenerationBusinessFieldsV1{}, errExactPaidGenerationMaterializerCandidateA30V1
	}
	return business, nil
}

func TestExactPaidGenerationMaterializerCandidateA30ShapeV1(t *testing.T) {
	if exactPaidGenerationMaterializerCandidateA30V1 != "A30_TEST_ONLY_A25_A28_TO_FROZEN_V28_GROUPED_PLAN_V1" {
		t.Fatal("candidate A30 identity drifted")
	}
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_generation_materializer_candidate_a30_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "materializeExactPaidGenerationCandidateA30V1")
	for _, required := range []string{
		"projectExactPaidPostLockSourceFromA25CandidateA23V2", "reflect.DeepEqual",
		"mapV28ExactPaidSealedEffectInvoiceV1", "buildV28ExactPaidGenerationPlanV1",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("candidate A30 lost materializer anchor %q", required)
		}
	}
	for _, forbidden := range []string{"QueryRow(", ".Query(", ".Exec(", "time.Now(", "INSERT ", "UPDATE ", "DELETE ", ".Commit("} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A30 materializer contains write/clock/retry mechanism %q", forbidden)
		}
	}
}

func TestExactPaidGenerationMaterializerCandidateA30BusinessFixtureV1(t *testing.T) {
	fixture := exactPaidGenerationPlanFixtureV1(t)
	clocked, bundle := exactPaidOwnerIdentityBundleFixtureCandidateA27V1(t)
	digest, err := exactPaidProjectionDigestCandidateA30V1(clocked.Projection.MatchEvidenceSHA256)
	if err != nil {
		t.Fatal(err)
	}
	business, err := exactPaidGenerationBusinessWithClockCandidateA30V1(clocked.Projection, clocked.OwnerClock, bundle, digest)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(business, exactPaidGenerationBusinessFieldsFromPlanV1(fixture)) {
		t.Fatal("candidate A30 did not materialize the frozen grouped-plan business fields")
	}
}

func TestExactPaidGenerationMaterializerCandidateA30RemainsTestOnlyV1(t *testing.T) {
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
			if strings.Contains(string(raw), exactPaidGenerationMaterializerCandidateA30V1) {
				t.Fatalf("test-only A30 acquired a production consumer: %s", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
