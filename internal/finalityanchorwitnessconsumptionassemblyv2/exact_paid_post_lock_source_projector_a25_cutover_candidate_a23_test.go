package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const exactPaidPostLockSourceProjectorA25CutoverCandidateA23V2 = "A23_TEST_ONLY_A25_COMPLETE_RAW_TO_SOURCE_PROJECTION_V2"

func exactPaidA22StructuralViewFromPostLockRereadCandidateA23V2(
	input exactPaidPostLockCompleteRereadCandidateA25ResultV1,
) exactPaidBusinessRootHandleCandidateA22ResultV1 {
	authority := input.Authority
	effects := input.Collisions.Effects
	commerce := effects.Commerce
	discovery := commerce.Discovery
	head := discovery.Head
	a10 := exactPaidA10PrefixFromDiscoveryCandidateA25V1(discovery)
	a11 := exactPaidA11RetainedPrefixV1{
		A10: a10, Attestation: discovery.Attestation, Request: discovery.Request,
		Wallet: commerce.Wallet, Compliance: commerce.Compliance, StoreWallet: commerce.StoreWallet,
		Store: commerce.Store, Merchant: commerce.Merchant,
	}
	a12 := exactPaidA12RetainedPrefixV1{A11: a11, Intent: commerce.Intent, Invoice: commerce.Invoice}
	a13 := exactPaidA13RetainedPrefixV1{A12: a12, Reservation: commerce.Reservation, Policy: commerce.SuffixPolicy}
	a14 := exactPaidA14RetainedPrefixV1{A13: a13, Allocations: effects.Allocations, Total: effects.Total}
	a15 := exactPaidA15RetainedPrefixV1{
		A14: a14, Attempts: effects.Attempts, Deliveries: effects.Deliveries,
		Outbox: effects.Outbox, Holds: effects.Holds,
	}
	money := exactPaidCompleteMoneyPrefixA19V1{
		Asset: head.Asset, Transaction: head.Transaction, FinalityPolicy: head.FinalityPolicy,
		FinalityDecision: head.FinalityDecision, ProviderGroups: head.ProviderGroups,
		Providers: head.Providers, ProviderEndpoints: head.ProviderEndpoints,
		LegacyDiscovery:   discovery.LegacyDiscovery,
		ObservationGroups: discovery.ObservationGroups, ProviderManifests: discovery.ProviderManifests,
		A15: a15,
	}
	return exactPaidBusinessRootHandleCandidateA22ResultV1{
		Binding: authority.Binding,
		Prefix: exactPaidAuthorityMoneyPrefixA20V1{
			OwnerSource: authority.OwnerSource, Carrier: authority.Carrier,
			Admission: authority.Admission, Money: money,
		},
		Anchor: authority.Anchor, Session: authority.Session,
	}
}

func exactPaidPostLockSupplementRequiresContainmentCandidateA23V2(
	input exactPaidPostLockCompleteRereadCandidateA25ResultV1,
) (bool, error) {
	collisions := input.Collisions
	discovery := collisions.Effects.Commerce.Discovery
	head := discovery.Head
	decision := head.FinalityDecision
	transaction := head.Transaction
	if !decision.ID.Valid || !decision.DecidedAt.Valid || !transaction.ID.Valid {
		return false, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	containment := len(discovery.ManifestRevocations) != 0 || len(discovery.ActivationRevocations) != 0 ||
		len(discovery.SamePairRevocations) != 0 || exactPaidHasCompetingActivationCandidateA25V1(discovery) ||
		len(collisions.History) != 0 || len(collisions.Outbox) != 0
	for _, value := range head.TransactionEvidence {
		if !value.ID.Valid || value.CreatedAt.Before(decision.DecidedAt.Time) {
			return false, errExactPaidPostLockSourceProjectorCandidateA23V1
		}
		switch value.ObservationResult {
		case "PRESENT":
			if !value.ReceiptSuccess.Valid || !value.ReceiptSuccess.Bool ||
				!bytes.Equal(value.EventFingerprint, decision.AgreedEventFingerprintSHA256) {
				containment = true
			}
		case "NOT_FOUND":
			if value.SolidifiedHeadNumber >= transaction.BlockNumber+int64(head.FinalityPolicy.NotFoundSolidifiedMarginBlocks) {
				containment = true
			}
		default:
			return false, errExactPaidPostLockSourceProjectorCandidateA23V1
		}
	}
	return containment, nil
}

func projectExactPaidPostLockSourceFromA25CandidateA23V2(
	input exactPaidPostLockCompleteRereadCandidateA25ResultV1,
) (exactPaidPostLockSourceProjectionCandidateA23V1, error) {
	structuralView := exactPaidA22StructuralViewFromPostLockRereadCandidateA23V2(input)
	if validateExactPaidPostLockCompleteRereadCandidateA25V1(structuralView, input) != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	projection, err := projectExactPaidPostLockSourceCandidateA23V1(structuralView)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	containment, err := exactPaidPostLockSupplementRequiresContainmentCandidateA23V2(input)
	if err != nil {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	if containment {
		projection.Decision = exactPaidPostLockContainmentRequiredCandidateA23V1
		return projection, nil
	}
	if len(input.Collisions.Effects.Commerce.LegacyMatchEvidenceSHA256) != 32 {
		return exactPaidPostLockSourceProjectionCandidateA23V1{}, errExactPaidPostLockSourceProjectorCandidateA23V1
	}
	projection.MatchEvidenceSHA256 = hex.EncodeToString(input.Collisions.Effects.Commerce.LegacyMatchEvidenceSHA256)
	return projection, nil
}

func TestExactPaidPostLockSourceProjectorA25CutoverCandidateA23ShapeV2(t *testing.T) {
	if exactPaidPostLockSourceProjectorA25CutoverCandidateA23V2 != "A23_TEST_ONLY_A25_COMPLETE_RAW_TO_SOURCE_PROJECTION_V2" {
		t.Fatal("candidate A23 A25-cutover identity drifted")
	}
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_source_projector_a25_cutover_candidate_a23_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "projectExactPaidPostLockSourceFromA25CandidateA23V2")
	for _, forbidden := range []string{
		"QueryRow(", ".Query(", ".Exec(", "clock_timestamp", "statement_timestamp", "time.Now(",
		"gen_random_uuid", "buildV28ExactPaidGenerationPlanV1", "INSERT ", "UPDATE ", "DELETE ",
		".Commit(", "go func(", "acquireExactPaidBusinessRootHandleCandidateA22V1",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A23 A25-cutover projector contains forbidden mechanism %q", forbidden)
		}
	}
	for _, required := range []string{
		"exactPaidA22StructuralViewFromPostLockRereadCandidateA23V2",
		"validateExactPaidPostLockCompleteRereadCandidateA25V1",
		"exactPaidPostLockSupplementRequiresContainmentCandidateA23V2",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("candidate A23 A25-cutover projector lost anchor %q", required)
		}
	}
}

func TestExactPaidPostLockSourceProjectorA25CutoverCandidateA23PG16V2(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_A25_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 A23-from-A25 source projector runtime DSN is not set")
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
	complete, err := acquireExactPaidPostLockCompleteRereadCandidateA25V1(ctx, transaction, locked)
	if err != nil {
		t.Fatal(err)
	}
	locked.Binding.BusinessRootID = "stale.root.must.not.project"
	locked.Prefix.Money.A15.A14.A13.A12.Invoice.Status = "EXPIRED"
	projection, err := projectExactPaidPostLockSourceFromA25CandidateA23V2(complete)
	if err != nil {
		t.Fatal(err)
	}
	if projection.Decision != exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 ||
		projection.BusinessRootID == locked.Binding.BusinessRootID || projection.InvoiceBefore.Status != "PENDING" ||
		projection.TransactionAmountAtomic != projection.InvoiceBefore.ExpectedAmountAtomic ||
		!projection.DiscoveryBatchID.Valid() || len(projection.MatchEvidenceSHA256) != 64 ||
		len(projection.MissingOwnerSlots) != len(exactPaidMissingOwnerSlotsCandidateA23V1) {
		t.Fatalf("candidate A23 did not cut over to the complete A25 result: %+v", projection)
	}

	spliced := complete
	spliced.Collisions.Effects.Commerce.Discovery.Head.Transaction.ID.Bytes[0] ^= 0xff
	if _, spliceErr := projectExactPaidPostLockSourceFromA25CandidateA23V2(spliced); !errors.Is(spliceErr, errExactPaidPostLockSourceProjectorCandidateA23V1) {
		t.Fatalf("candidate A23 accepted an A25 transaction splice: %v", spliceErr)
	}
	terminal := complete
	terminal.Collisions.Effects.Commerce.Invoice.Status = "EXPIRED"
	contained, err := projectExactPaidPostLockSourceFromA25CandidateA23V2(terminal)
	if err != nil || contained.Decision != exactPaidPostLockContainmentRequiredCandidateA23V1 {
		t.Fatalf("candidate A23 did not contain terminal A25 Invoice: decision=%d err=%v", contained.Decision, err)
	}
	collision := complete
	invoice := collision.Collisions.Effects.Commerce.Invoice
	collision.Collisions.History = []exactPaidInvoiceStatusHistoryRawCandidateA25V1{{
		ID: invoice.ID, InvoiceID: invoice.ID, InvoiceVersion: collision.Collisions.TargetVersions[0],
	}}
	contained, err = projectExactPaidPostLockSourceFromA25CandidateA23V2(collision)
	if err != nil || contained.Decision != exactPaidPostLockContainmentRequiredCandidateA23V1 {
		t.Fatalf("candidate A23 did not contain target-generation collision: decision=%d err=%v", contained.Decision, err)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_A25_CUTOVER_PG16_OK|1")
}

func TestExactPaidPostLockSourceProjectorA25CutoverCandidateA23RemainsTestOnlyV2(t *testing.T) {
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
			for _, forbidden := range []string{exactPaidPostLockSourceProjectorA25CutoverCandidateA23V2, "W2CPAY_EXACT_PAID_POST_LOCK_SOURCE_PROJECTOR_A23_A25_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A23 A25-cutover projector acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
