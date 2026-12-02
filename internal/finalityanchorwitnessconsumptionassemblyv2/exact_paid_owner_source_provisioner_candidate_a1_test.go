package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	intent "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

var (
	errExactPaidOwnerProvisionerCandidateA1ConflictV1      = errors.New("finality authority exact-paid owner provisioner candidate A1 conflict")
	errExactPaidOwnerProvisionerCandidateA1UnavailableV1   = errors.New("finality authority exact-paid owner provisioner candidate A1 unavailable")
	errExactPaidOwnerProvisionerCandidateA1CommitUnknownV1 = errors.New("finality authority exact-paid owner provisioner candidate A1 commit unknown")
	errExactPaidOwnerProvisionerCandidateA1ProvenUnsentV1  = errors.New("finality authority exact-paid owner provisioner candidate A1 commit proven unsent")
)

type exactPaidOwnerProvisionerCandidateA1StatusV1 string

const (
	exactPaidOwnerProvisionerCandidateA1KnownNewV1      exactPaidOwnerProvisionerCandidateA1StatusV1 = "KNOWN_NEW"
	exactPaidOwnerProvisionerCandidateA1ExistingExactV1 exactPaidOwnerProvisionerCandidateA1StatusV1 = "EXISTING_EXACT"
	exactPaidOwnerProvisionerCandidateA1ConflictV1      exactPaidOwnerProvisionerCandidateA1StatusV1 = "CONFLICT"
	exactPaidOwnerProvisionerCandidateA1UnavailableV1   exactPaidOwnerProvisionerCandidateA1StatusV1 = "UNAVAILABLE"
	exactPaidOwnerProvisionerCandidateA1UnknownV1       exactPaidOwnerProvisionerCandidateA1StatusV1 = "UNKNOWN"
)

type exactPaidOwnerProvisionerCandidateA1LookupV1 struct {
	BusinessRootID string
	EffectID       string
}

type exactPaidOwnerProvisionerCandidateA1SourceV1 struct {
	Durable   intent.DurableIntentV2
	Mechanics exactPaidA1MechanicsObservationV1
}

type exactPaidOwnerProvisionerCandidateA1CarrierRowV1 struct {
	EffectID      string
	IntentID      string
	OutboxID      string
	PayloadRaw    []byte
	PayloadSHA256 string
}

type exactPaidOwnerProvisionerCandidateA1StarterV1 interface {
	BeginPinnedCurrentPrimarySerializableOwnerV1(context.Context, exactPaidOwnerProvisionerCandidateA1LookupV1) (exactPaidOwnerProvisionerCandidateA1TransactionV1, error)
}

type exactPaidOwnerProvisionerCandidateA1TransactionV1 interface {
	LockBusinessRootBindingV1(context.Context, exactPaidOwnerProvisionerCandidateA1LookupV1) (workflow.EffectHandleV2, error)
	LockCreationSourceV1(context.Context) (exactPaidOwnerProvisionerCandidateA1SourceV1, error)
	LockAdmissionConsumptionV1(context.Context, exactPaidOwnerProvisionerCandidateA1SourceV1) error
	LockMoneyAndInvoicePredecessorV1(context.Context, exactPaidOwnerProvisionerCandidateA1SourceV1) (exactPaidProtectedInvoiceLocatorFieldsV1, error)
	LoadCarrierByEffectV1(context.Context, string) (exactPaidOwnerProvisionerCandidateA1CarrierRowV1, bool, error)
	NextProtectedOutboxIDV1(context.Context, string, string) (string, error)
	InsertExactCarrierV1(context.Context, exactPaidOwnerProvisionerCandidateA1CarrierRowV1) error
	CommitV1(context.Context) error
	RollbackV1(context.Context) error
}

// runExactPaidOwnerSourceProvisionerCandidateA1V1 is deliberately test-only.
// It models one owner attempt without defining a production Store, SQL row
// ABI, role, grant, migration, command or retry loop.
func runExactPaidOwnerSourceProvisionerCandidateA1V1(
	ctx context.Context,
	starter exactPaidOwnerProvisionerCandidateA1StarterV1,
	lookup exactPaidOwnerProvisionerCandidateA1LookupV1,
) (status exactPaidOwnerProvisionerCandidateA1StatusV1) {
	status = exactPaidOwnerProvisionerCandidateA1UnavailableV1
	if ctx == nil || starter == nil || !exactPaidIdentifierV1.MatchString(lookup.BusinessRootID) ||
		!exactPaidDigestV1.MatchString(lookup.EffectID) {
		return exactPaidOwnerProvisionerCandidateA1ConflictV1
	}
	if ctx.Err() != nil {
		return exactPaidOwnerProvisionerCandidateA1UnavailableV1
	}
	tx, err := starter.BeginPinnedCurrentPrimarySerializableOwnerV1(ctx, lookup)
	if err != nil || tx == nil {
		return exactPaidOwnerProvisionerCandidateA1UnavailableV1
	}
	closed := false
	defer func() {
		if !closed && tx.RollbackV1(context.WithoutCancel(ctx)) != nil {
			status = exactPaidOwnerProvisionerCandidateA1UnknownV1
		}
	}()

	handle, err := tx.LockBusinessRootBindingV1(ctx, lookup)
	if err != nil {
		return exactPaidOwnerProvisionerCandidateA1ClassifyPreCommitV1(err)
	}
	source, err := tx.LockCreationSourceV1(ctx)
	if err != nil {
		return exactPaidOwnerProvisionerCandidateA1ClassifyPreCommitV1(err)
	}
	if err = tx.LockAdmissionConsumptionV1(ctx, source); err != nil {
		return exactPaidOwnerProvisionerCandidateA1ClassifyPreCommitV1(err)
	}
	lockedInvoice, err := tx.LockMoneyAndInvoicePredecessorV1(ctx, source)
	if err != nil {
		return exactPaidOwnerProvisionerCandidateA1ClassifyPreCommitV1(err)
	}
	envelope, sourceFields, err := buildExactPaidOwnerSourceEnvelopeCandidateA1V1(lookup, handle, source, lockedInvoice)
	if err != nil {
		return exactPaidOwnerProvisionerCandidateA1ConflictV1
	}
	envelopeRaw, rawErr := envelope.canonicalCopyV1()
	envelopeSHA256, shaErr := envelope.sha256V1()
	if rawErr != nil || shaErr != nil {
		return exactPaidOwnerProvisionerCandidateA1ConflictV1
	}

	existing, found, err := tx.LoadCarrierByEffectV1(ctx, sourceFields.EffectID)
	if err != nil {
		return exactPaidOwnerProvisionerCandidateA1ClassifyPreCommitV1(err)
	}
	if found {
		if !exactPaidOwnerProvisionerCandidateA1CarrierExactV1(
			existing, sourceFields.EffectID, sourceFields.IntentID, envelopeRaw, envelopeSHA256,
		) {
			return exactPaidOwnerProvisionerCandidateA1ConflictV1
		}
		return exactPaidOwnerProvisionerCandidateA1CommitV1(ctx, tx, &closed, exactPaidOwnerProvisionerCandidateA1ExistingExactV1)
	}

	outboxID, err := tx.NextProtectedOutboxIDV1(ctx, sourceFields.EffectID, sourceFields.IntentID)
	if err != nil {
		return exactPaidOwnerProvisionerCandidateA1ClassifyPreCommitV1(err)
	}
	if !exactPaidIdentifierV1.MatchString(outboxID) {
		return exactPaidOwnerProvisionerCandidateA1ConflictV1
	}
	row := exactPaidOwnerProvisionerCandidateA1CarrierRowV1{
		EffectID: sourceFields.EffectID, IntentID: sourceFields.IntentID, OutboxID: outboxID,
		PayloadRaw: append([]byte(nil), envelopeRaw...), PayloadSHA256: envelopeSHA256,
	}
	if err = tx.InsertExactCarrierV1(ctx, row); err != nil {
		return exactPaidOwnerProvisionerCandidateA1ClassifyPreCommitV1(err)
	}
	return exactPaidOwnerProvisionerCandidateA1CommitV1(ctx, tx, &closed, exactPaidOwnerProvisionerCandidateA1KnownNewV1)
}

func buildExactPaidOwnerSourceEnvelopeCandidateA1V1(
	lookup exactPaidOwnerProvisionerCandidateA1LookupV1,
	handle workflow.EffectHandleV2,
	source exactPaidOwnerProvisionerCandidateA1SourceV1,
	lockedInvoice exactPaidProtectedInvoiceLocatorFieldsV1,
) (exactPaidProtectedEffectEnvelopeV1, workflow.EffectPayloadFieldsV2, error) {
	root, effectID, handleErr := handle.FieldsV2()
	durableFields, durableErr := source.Durable.FieldsV2()
	durableSHA256, durableSHAErr := source.Durable.SHA256V2()
	if handleErr != nil || durableErr != nil || durableSHAErr != nil || root != lookup.BusinessRootID ||
		!exactPaidA1ConstantStringV1(effectID, lookup.EffectID) ||
		lockedInvoice.IntentID != durableFields.IntentID {
		return exactPaidProtectedEffectEnvelopeV1{}, workflow.EffectPayloadFieldsV2{}, errExactPaidOwnerProvisionerCandidateA1ConflictV1
	}
	fields := workflow.EffectPayloadFieldsV2{
		Schema: workflow.EffectPayloadSchemaV2, BusinessRootID: root,
		EffectID: effectID, IntentID: durableFields.IntentID,
		DurableIntentSHA256: durableSHA256, MutationRequestSHA256: durableFields.MutationRequestSHA256,
		OperationID: source.Mechanics.OperationID, OperationKind: workflow.EffectOperationV2,
		TargetAggregateID:            source.Mechanics.TargetAggregateID,
		ExpectedAggregateVersion:     source.Mechanics.ExpectedAggregateVersion,
		ExpectedAggregateStateSHA256: source.Mechanics.ExpectedAggregateStateSHA256,
		NextAggregateVersion:         source.Mechanics.NextAggregateVersion,
		NextAggregateStateSHA256:     source.Mechanics.NextAggregateStateSHA256,
	}
	payload, err := workflow.NewEffectPayloadV2(fields)
	if err != nil || validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(
		handle, source.Durable, payload, source.Mechanics,
	) != nil {
		return exactPaidProtectedEffectEnvelopeV1{}, workflow.EffectPayloadFieldsV2{}, errExactPaidOwnerProvisionerCandidateA1ConflictV1
	}
	locator, err := newExactPaidProtectedInvoiceLocatorV1(lockedInvoice)
	if err != nil {
		return exactPaidProtectedEffectEnvelopeV1{}, workflow.EffectPayloadFieldsV2{}, errExactPaidOwnerProvisionerCandidateA1ConflictV1
	}
	envelope, err := newExactPaidProtectedEffectEnvelopeV1(payload, locator)
	if err != nil {
		return exactPaidProtectedEffectEnvelopeV1{}, workflow.EffectPayloadFieldsV2{}, errExactPaidOwnerProvisionerCandidateA1ConflictV1
	}
	return envelope, fields, nil
}

func exactPaidOwnerProvisionerCandidateA1CarrierExactV1(
	row exactPaidOwnerProvisionerCandidateA1CarrierRowV1,
	effectID, intentID string,
	payloadRaw []byte,
	payloadSHA256 string,
) bool {
	parsed, parseErr := parseCanonicalExactPaidProtectedEffectEnvelopeV1(row.PayloadRaw)
	parsedRaw, rawErr := parsed.canonicalCopyV1()
	parsedSHA256, shaErr := parsed.sha256V1()
	return parseErr == nil && rawErr == nil && shaErr == nil &&
		exactPaidA1ConstantStringV1(row.EffectID, effectID) && row.IntentID == intentID &&
		exactPaidIdentifierV1.MatchString(row.OutboxID) &&
		bytes.Equal(parsedRaw, row.PayloadRaw) && bytes.Equal(row.PayloadRaw, payloadRaw) &&
		exactPaidA1ConstantStringV1(parsedSHA256, row.PayloadSHA256) &&
		exactPaidA1ConstantStringV1(row.PayloadSHA256, payloadSHA256)
}

func exactPaidOwnerProvisionerCandidateA1CommitV1(
	ctx context.Context,
	tx exactPaidOwnerProvisionerCandidateA1TransactionV1,
	closed *bool,
	success exactPaidOwnerProvisionerCandidateA1StatusV1,
) exactPaidOwnerProvisionerCandidateA1StatusV1 {
	*closed = true
	err := tx.CommitV1(ctx)
	if err == nil {
		return success
	}
	if errors.Is(err, errExactPaidOwnerProvisionerCandidateA1ProvenUnsentV1) {
		return exactPaidOwnerProvisionerCandidateA1UnavailableV1
	}
	return exactPaidOwnerProvisionerCandidateA1UnknownV1
}

func exactPaidOwnerProvisionerCandidateA1ClassifyPreCommitV1(err error) exactPaidOwnerProvisionerCandidateA1StatusV1 {
	if errors.Is(err, errExactPaidOwnerProvisionerCandidateA1ConflictV1) {
		return exactPaidOwnerProvisionerCandidateA1ConflictV1
	}
	return exactPaidOwnerProvisionerCandidateA1UnavailableV1
}

type exactPaidOwnerProvisionerCandidateA1FakeStarterV1 struct {
	tx    *exactPaidOwnerProvisionerCandidateA1FakeTransactionV1
	err   error
	calls []string
}

func (value *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) BeginPinnedCurrentPrimarySerializableOwnerV1(
	_ context.Context,
	_ exactPaidOwnerProvisionerCandidateA1LookupV1,
) (exactPaidOwnerProvisionerCandidateA1TransactionV1, error) {
	value.calls = append(value.calls, "begin-pinned-current-primary-serializable-owner")
	if value.tx != nil {
		value.tx.calls = &value.calls
	}
	return value.tx, value.err
}

type exactPaidOwnerProvisionerCandidateA1FakeTransactionV1 struct {
	calls         *[]string
	handle        workflow.EffectHandleV2
	source        exactPaidOwnerProvisionerCandidateA1SourceV1
	lockedInvoice exactPaidProtectedInvoiceLocatorFieldsV1
	existing      exactPaidOwnerProvisionerCandidateA1CarrierRowV1
	found         bool
	nextOutboxID  string
	inserted      exactPaidOwnerProvisionerCandidateA1CarrierRowV1
	errors        map[string]error
}

func (value *exactPaidOwnerProvisionerCandidateA1FakeTransactionV1) callV1(name string) error {
	*value.calls = append(*value.calls, name)
	return value.errors[name]
}

func (value *exactPaidOwnerProvisionerCandidateA1FakeTransactionV1) LockBusinessRootBindingV1(context.Context, exactPaidOwnerProvisionerCandidateA1LookupV1) (workflow.EffectHandleV2, error) {
	return value.handle, value.callV1("lock-business-root-binding")
}

func (value *exactPaidOwnerProvisionerCandidateA1FakeTransactionV1) LockCreationSourceV1(context.Context) (exactPaidOwnerProvisionerCandidateA1SourceV1, error) {
	return value.source, value.callV1("lock-creation-source")
}

func (value *exactPaidOwnerProvisionerCandidateA1FakeTransactionV1) LockAdmissionConsumptionV1(context.Context, exactPaidOwnerProvisionerCandidateA1SourceV1) error {
	return value.callV1("lock-admission-consumption")
}

func (value *exactPaidOwnerProvisionerCandidateA1FakeTransactionV1) LockMoneyAndInvoicePredecessorV1(context.Context, exactPaidOwnerProvisionerCandidateA1SourceV1) (exactPaidProtectedInvoiceLocatorFieldsV1, error) {
	return value.lockedInvoice, value.callV1("lock-money-and-invoice-predecessor")
}

func (value *exactPaidOwnerProvisionerCandidateA1FakeTransactionV1) LoadCarrierByEffectV1(context.Context, string) (exactPaidOwnerProvisionerCandidateA1CarrierRowV1, bool, error) {
	return value.existing, value.found, value.callV1("load-carrier-by-effect")
}

func (value *exactPaidOwnerProvisionerCandidateA1FakeTransactionV1) NextProtectedOutboxIDV1(context.Context, string, string) (string, error) {
	return value.nextOutboxID, value.callV1("next-protected-outbox-id")
}

func (value *exactPaidOwnerProvisionerCandidateA1FakeTransactionV1) InsertExactCarrierV1(_ context.Context, row exactPaidOwnerProvisionerCandidateA1CarrierRowV1) error {
	value.inserted = row
	return value.callV1("insert-exact-carrier")
}

func (value *exactPaidOwnerProvisionerCandidateA1FakeTransactionV1) CommitV1(context.Context) error {
	return value.callV1("commit")
}

func (value *exactPaidOwnerProvisionerCandidateA1FakeTransactionV1) RollbackV1(context.Context) error {
	return value.callV1("rollback")
}

func TestExactPaidOwnerSourceProvisionerCandidateA1FreshAndReplayV1(t *testing.T) {
	starter := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	lookup := exactPaidOwnerProvisionerCandidateA1LookupV1{BusinessRootID: "root.finality.primary", EffectID: strings.Repeat("e", 64)}
	if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), starter, lookup); got != exactPaidOwnerProvisionerCandidateA1KnownNewV1 {
		t.Fatalf("fresh status = %s", got)
	}
	wantFreshCalls := "begin-pinned-current-primary-serializable-owner,lock-business-root-binding,lock-creation-source,lock-admission-consumption,lock-money-and-invoice-predecessor,load-carrier-by-effect,next-protected-outbox-id,insert-exact-carrier,commit"
	if got := strings.Join(starter.calls, ","); got != wantFreshCalls {
		t.Fatalf("fresh call order = %s", got)
	}

	replay := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	replay.tx.existing = starter.tx.inserted
	replay.tx.found = true
	if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), replay, lookup); got != exactPaidOwnerProvisionerCandidateA1ExistingExactV1 {
		t.Fatalf("replay status = %s", got)
	}
	wantReplayCalls := "begin-pinned-current-primary-serializable-owner,lock-business-root-binding,lock-creation-source,lock-admission-consumption,lock-money-and-invoice-predecessor,load-carrier-by-effect,commit"
	if got := strings.Join(replay.calls, ","); got != wantReplayCalls {
		t.Fatalf("replay call order = %s", got)
	}
}

func TestExactPaidOwnerSourceProvisionerCandidateA1RejectsSplicesAndMalformedCarrierV1(t *testing.T) {
	lookup := exactPaidOwnerProvisionerCandidateA1LookupV1{BusinessRootID: "root.finality.primary", EffectID: strings.Repeat("e", 64)}
	baseline := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), baseline, lookup); got != exactPaidOwnerProvisionerCandidateA1KnownNewV1 {
		t.Fatal(got)
	}
	validRow := baseline.tx.inserted

	cases := map[string]func(*exactPaidOwnerProvisionerCandidateA1FakeStarterV1){
		"business root": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) {
			v.tx.handle, _ = workflow.NewEffectHandleV2("root.other", strings.Repeat("e", 64))
		},
		"handle effect": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) {
			v.tx.handle, _ = workflow.NewEffectHandleV2("root.finality.primary", strings.Repeat("d", 64))
		},
		"durable intent": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) {
			other := exactPaidA1ConformanceFixture(t, "intent.other", strings.Repeat("d", 64))
			v.tx.source.Durable = other.durable
		},
		"inactive A1": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) { v.tx.source.Mechanics.Active = false },
		"cross Invoice intent": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) {
			v.tx.lockedInvoice.IntentID = "intent.other"
		},
		"carrier effect": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) {
			v.tx.existing.EffectID = strings.Repeat("d", 64)
		},
		"carrier intent": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) { v.tx.existing.IntentID = "intent.other" },
		"carrier outbox": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) { v.tx.existing.OutboxID = "BAD" },
		"carrier digest": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) {
			v.tx.existing.PayloadSHA256 = strings.Repeat("0", 64)
		},
		"malformed self-hashed carrier": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) {
			v.tx.existing.PayloadRaw = append([]byte(nil), v.tx.existing.PayloadRaw...)
			v.tx.existing.PayloadRaw[4] ^= 1
			v.tx.existing.PayloadSHA256 = exactPaidA1DigestV1(v.tx.existing.PayloadRaw)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
			candidate.tx.existing = validRow
			candidate.tx.found = true
			mutate(candidate)
			if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), candidate, lookup); got != exactPaidOwnerProvisionerCandidateA1ConflictV1 {
				t.Fatalf("status = %s", got)
			}
			if strings.Count(strings.Join(candidate.calls, ","), "rollback") != 1 || strings.Contains(strings.Join(candidate.calls, ","), "commit") {
				t.Fatalf("conflict completion drifted: %v", candidate.calls)
			}
		})
	}
}

func TestExactPaidOwnerSourceProvisionerCandidateA1PreCommitFailuresDoNotRetryV1(t *testing.T) {
	lookup := exactPaidOwnerProvisionerCandidateA1LookupV1{BusinessRootID: "root.finality.primary", EffectID: strings.Repeat("e", 64)}
	for name, configure := range map[string]func(*exactPaidOwnerProvisionerCandidateA1FakeStarterV1){
		"missing source": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) {
			v.tx.errors["lock-creation-source"] = errExactPaidOwnerProvisionerCandidateA1UnavailableV1
		},
		"duplicate carrier": func(v *exactPaidOwnerProvisionerCandidateA1FakeStarterV1) {
			v.tx.errors["insert-exact-carrier"] = errExactPaidOwnerProvisionerCandidateA1ConflictV1
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
			configure(candidate)
			want := exactPaidOwnerProvisionerCandidateA1UnavailableV1
			if name == "duplicate carrier" {
				want = exactPaidOwnerProvisionerCandidateA1ConflictV1
			}
			if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), candidate, lookup); got != want {
				t.Fatalf("status = %s want %s", got, want)
			}
			joined := strings.Join(candidate.calls, ",")
			if strings.Count(joined, "begin-pinned-current-primary-serializable-owner") != 1 ||
				strings.Count(joined, "rollback") != 1 || strings.Contains(joined, "commit") {
				t.Fatalf("precommit failure retried or committed: %v", candidate.calls)
			}
		})
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	starter := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(canceled, starter, lookup); got != exactPaidOwnerProvisionerCandidateA1UnavailableV1 || len(starter.calls) != 0 {
		t.Fatalf("canceled attempt entered transaction: status=%s calls=%v", got, starter.calls)
	}
}

func TestExactPaidOwnerSourceProvisionerCandidateA1CommitClassificationAndFreshResolutionV1(t *testing.T) {
	lookup := exactPaidOwnerProvisionerCandidateA1LookupV1{BusinessRootID: "root.finality.primary", EffectID: strings.Repeat("e", 64)}
	unknown := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	unknown.tx.errors["commit"] = errExactPaidOwnerProvisionerCandidateA1CommitUnknownV1
	if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), unknown, lookup); got != exactPaidOwnerProvisionerCandidateA1UnknownV1 {
		t.Fatalf("commit acknowledgement loss status = %s", got)
	}
	if strings.Count(strings.Join(unknown.calls, ","), "begin-pinned-current-primary-serializable-owner") != 1 ||
		strings.Contains(strings.Join(unknown.calls, ","), "rollback") {
		t.Fatalf("unknown commit retried or rolled back: %v", unknown.calls)
	}

	resolve := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	resolve.tx.existing = unknown.tx.inserted
	resolve.tx.found = true
	if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), resolve, lookup); got != exactPaidOwnerProvisionerCandidateA1ExistingExactV1 {
		t.Fatalf("fresh resolution status = %s", got)
	}

	provenUnsent := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	provenUnsent.tx.errors["commit"] = errExactPaidOwnerProvisionerCandidateA1ProvenUnsentV1
	if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), provenUnsent, lookup); got != exactPaidOwnerProvisionerCandidateA1UnavailableV1 {
		t.Fatalf("proven-unsent status = %s", got)
	}

	rollbackUnknown := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	rollbackUnknown.tx.errors["lock-money-and-invoice-predecessor"] = errExactPaidOwnerProvisionerCandidateA1UnavailableV1
	rollbackUnknown.tx.errors["rollback"] = errExactPaidOwnerProvisionerCandidateA1CommitUnknownV1
	if got := runExactPaidOwnerSourceProvisionerCandidateA1V1(context.Background(), rollbackUnknown, lookup); got != exactPaidOwnerProvisionerCandidateA1UnknownV1 {
		t.Fatalf("rollback acknowledgement loss status = %s", got)
	}
}

func TestExactPaidOwnerSourceProvisionerCandidateA1RemainsTestOnlyAndUnapprovedV1(t *testing.T) {
	if !errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) {
		t.Fatal("candidate state machine changed a production approval")
	}
	root := assemblyRepositoryRootV2(t)
	symbol := "runExactPaidOwnerSourceProvisionerCandidateA1V1"
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") || !strings.HasSuffix(path, ".go") {
				return walkErr
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			if strings.Contains(string(raw), symbol) {
				t.Fatalf("test-only owner provisioner acquired a production consumer: %s", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func exactPaidOwnerProvisionerCandidateA1FixtureV1(t *testing.T) *exactPaidOwnerProvisionerCandidateA1FakeStarterV1 {
	t.Helper()
	fixture := exactPaidA1ConformanceFixture(t, "intent.candidate.a1", strings.Repeat("e", 64))
	return &exactPaidOwnerProvisionerCandidateA1FakeStarterV1{tx: &exactPaidOwnerProvisionerCandidateA1FakeTransactionV1{
		handle: fixture.handle,
		source: exactPaidOwnerProvisionerCandidateA1SourceV1{
			Durable: fixture.durable, Mechanics: fixture.mechanics,
		},
		lockedInvoice: exactPaidProtectedInvoiceLocatorFieldsV1{
			IntentID:               fixture.mechanics.IntentID,
			InvoiceID:              mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000602"),
			ExpectedInvoiceVersion: 7,
		},
		nextOutboxID: "outbox.candidate.a1",
		errors:       map[string]error{},
	}}
}
