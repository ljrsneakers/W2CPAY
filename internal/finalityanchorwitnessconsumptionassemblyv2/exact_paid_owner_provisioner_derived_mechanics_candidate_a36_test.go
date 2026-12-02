package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"
	"strings"
	"testing"

	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const exactPaidOwnerProvisionerDerivedMechanicsCandidateA36V1 = "A36_TEST_ONLY_A35_DERIVED_MECHANICS_OWNER_PROVISIONER_BINDING_V1"

// exactPaidOwnerProvisionerDerivedMechanicsStarterCandidateA36V1 upgrades the
// A1 state-machine candidate without changing its transaction order. It owns
// the mechanics decision: the loaded A1 columns must equal the A35 code-owned
// derivation before admission, money or carrier work can continue.
type exactPaidOwnerProvisionerDerivedMechanicsStarterCandidateA36V1 struct {
	next exactPaidOwnerProvisionerCandidateA1StarterV1
}

func (value exactPaidOwnerProvisionerDerivedMechanicsStarterCandidateA36V1) BeginPinnedCurrentPrimarySerializableOwnerV1(
	ctx context.Context,
	lookup exactPaidOwnerProvisionerCandidateA1LookupV1,
) (exactPaidOwnerProvisionerCandidateA1TransactionV1, error) {
	tx, err := value.next.BeginPinnedCurrentPrimarySerializableOwnerV1(ctx, lookup)
	if err != nil || tx == nil {
		return nil, err
	}
	return &exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1{next: tx}, nil
}

type exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1 struct {
	next   exactPaidOwnerProvisionerCandidateA1TransactionV1
	handle workflow.EffectHandleV2
}

func (value *exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1) LockBusinessRootBindingV1(
	ctx context.Context,
	lookup exactPaidOwnerProvisionerCandidateA1LookupV1,
) (workflow.EffectHandleV2, error) {
	handle, err := value.next.LockBusinessRootBindingV1(ctx, lookup)
	if err == nil {
		value.handle = handle
	}
	return handle, err
}

func (value *exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1) LockCreationSourceV1(
	ctx context.Context,
) (exactPaidOwnerProvisionerCandidateA1SourceV1, error) {
	source, err := value.next.LockCreationSourceV1(ctx)
	if err != nil {
		return exactPaidOwnerProvisionerCandidateA1SourceV1{}, err
	}
	derived, deriveErr := deriveExactPaidOwnerMechanicsCandidateA35V1(value.handle, source.Durable)
	if deriveErr != nil || !exactPaidA1SameMechanicsObservationV1(source.Mechanics, derived) {
		return exactPaidOwnerProvisionerCandidateA1SourceV1{}, errExactPaidOwnerProvisionerCandidateA1ConflictV1
	}
	return exactPaidOwnerProvisionerCandidateA1SourceV1{Durable: source.Durable, Mechanics: derived}, nil
}

func (value *exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1) LockAdmissionConsumptionV1(
	ctx context.Context,
	source exactPaidOwnerProvisionerCandidateA1SourceV1,
) error {
	return value.next.LockAdmissionConsumptionV1(ctx, source)
}

func (value *exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1) LockMoneyAndInvoicePredecessorV1(
	ctx context.Context,
	source exactPaidOwnerProvisionerCandidateA1SourceV1,
) (exactPaidProtectedInvoiceLocatorFieldsV1, error) {
	return value.next.LockMoneyAndInvoicePredecessorV1(ctx, source)
}

func (value *exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1) LoadCarrierByEffectV1(
	ctx context.Context,
	effectID string,
) (exactPaidOwnerProvisionerCandidateA1CarrierRowV1, bool, error) {
	return value.next.LoadCarrierByEffectV1(ctx, effectID)
}

func (value *exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1) NextProtectedOutboxIDV1(
	ctx context.Context,
	effectID string,
	intentID string,
) (string, error) {
	return value.next.NextProtectedOutboxIDV1(ctx, effectID, intentID)
}

func (value *exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1) InsertExactCarrierV1(
	ctx context.Context,
	row exactPaidOwnerProvisionerCandidateA1CarrierRowV1,
) error {
	return value.next.InsertExactCarrierV1(ctx, row)
}

func (value *exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1) CommitV1(ctx context.Context) error {
	return value.next.CommitV1(ctx)
}

func (value *exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1) RollbackV1(ctx context.Context) error {
	return value.next.RollbackV1(ctx)
}

func exactPaidOwnerProvisionerDerivedMechanicsFixtureCandidateA36V1(
	t *testing.T,
) *exactPaidOwnerProvisionerCandidateA1FakeStarterV1 {
	t.Helper()
	fixture := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	derived, err := deriveExactPaidOwnerMechanicsCandidateA35V1(fixture.tx.handle, fixture.tx.source.Durable)
	if err != nil {
		t.Fatal(err)
	}
	fixture.tx.source.Mechanics = derived
	return fixture
}

func TestExactPaidOwnerProvisionerDerivedMechanicsCandidateA36FreshReplayV1(t *testing.T) {
	lookup := exactPaidOwnerProvisionerCandidateA1LookupV1{
		BusinessRootID: "root.finality.primary", EffectID: strings.Repeat("e", 64),
	}
	fresh := exactPaidOwnerProvisionerDerivedMechanicsFixtureCandidateA36V1(t)
	starter := exactPaidOwnerProvisionerDerivedMechanicsStarterCandidateA36V1{next: fresh}
	if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), starter, lookup); got != exactPaidOwnerProvisionerCandidateA1KnownNewV1 {
		t.Fatalf("fresh status=%s", got)
	}
	envelope, err := parseCanonicalExactPaidProtectedEffectEnvelopeV1(fresh.tx.inserted.PayloadRaw)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := envelope.effectPayloadV1()
	if err != nil {
		t.Fatal(err)
	}
	fields, err := payload.FieldsV2()
	if err != nil || fields.OperationID != exactPaidOwnerDerivedMechanicsOperationCandidateA35V1 ||
		fields.TargetAggregateID != exactPaidOwnerDerivedMechanicsTargetPrefixA35V1+lookup.EffectID ||
		fields.ExpectedAggregateVersion != 1 || fields.NextAggregateVersion != 2 {
		t.Fatalf("fresh carrier did not contain A35 mechanics: %+v err=%v", fields, err)
	}

	replay := exactPaidOwnerProvisionerDerivedMechanicsFixtureCandidateA36V1(t)
	replay.tx.existing = fresh.tx.inserted
	replay.tx.found = true
	replayStarter := exactPaidOwnerProvisionerDerivedMechanicsStarterCandidateA36V1{next: replay}
	if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), replayStarter, lookup); got != exactPaidOwnerProvisionerCandidateA1ExistingExactV1 {
		t.Fatalf("replay status=%s", got)
	}
}

func TestExactPaidOwnerProvisionerDerivedMechanicsCandidateA36RejectsStoredOrCallerDriftV1(t *testing.T) {
	lookup := exactPaidOwnerProvisionerCandidateA1LookupV1{
		BusinessRootID: "root.finality.primary", EffectID: strings.Repeat("e", 64),
	}
	mutations := map[string]func(*exactPaidA1MechanicsObservationV1){
		"operation": func(value *exactPaidA1MechanicsObservationV1) { value.OperationID = "operation.caller.selected" },
		"target":    func(value *exactPaidA1MechanicsObservationV1) { value.TargetAggregateID = "journal.caller.selected" },
		"version": func(value *exactPaidA1MechanicsObservationV1) {
			value.ExpectedAggregateVersion = 7
			value.NextAggregateVersion = 8
		},
		"before state": func(value *exactPaidA1MechanicsObservationV1) {
			value.ExpectedAggregateStateSHA256 = strings.Repeat("1", 64)
		},
		"after state": func(value *exactPaidA1MechanicsObservationV1) {
			value.NextAggregateStateSHA256 = strings.Repeat("2", 64)
		},
		"inactive": func(value *exactPaidA1MechanicsObservationV1) { value.Active = false },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := exactPaidOwnerProvisionerDerivedMechanicsFixtureCandidateA36V1(t)
			mutate(&candidate.tx.source.Mechanics)
			starter := exactPaidOwnerProvisionerDerivedMechanicsStarterCandidateA36V1{next: candidate}
			if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), starter, lookup); got != exactPaidOwnerProvisionerCandidateA1ConflictV1 {
				t.Fatalf("drift status=%s", got)
			}
			joined := strings.Join(candidate.calls, ",")
			if joined != "begin-pinned-current-primary-serializable-owner,lock-business-root-binding,lock-creation-source,rollback" {
				t.Fatalf("drift crossed source boundary: %s", joined)
			}
			if len(candidate.tx.inserted.PayloadRaw) != 0 {
				t.Fatal("drift inserted a carrier")
			}
		})
	}
}

func TestExactPaidOwnerProvisionerDerivedMechanicsCandidateA36RemainsTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) {
		t.Fatal("A36 candidate changed a production authority approval")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_OWNER_PROVISIONER_DERIVED_MECHANICS_A36_OK|1")
}

var _ exactPaidOwnerProvisionerCandidateA1StarterV1 = exactPaidOwnerProvisionerDerivedMechanicsStarterCandidateA36V1{}
var _ exactPaidOwnerProvisionerCandidateA1TransactionV1 = (*exactPaidOwnerProvisionerDerivedMechanicsTransactionCandidateA36V1)(nil)
