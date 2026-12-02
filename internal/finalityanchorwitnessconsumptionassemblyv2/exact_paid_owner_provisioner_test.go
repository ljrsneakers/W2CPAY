package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type exactPaidOwnerProvisionerStarterFakeV1 struct {
	tx    *exactPaidOwnerProvisionerTransactionFakeV1
	err   error
	calls []string
}

func (fake *exactPaidOwnerProvisionerStarterFakeV1) beginPinnedCurrentPrimarySerializableOwnerV1(
	context.Context,
	exactPaidOwnerLookupV1,
) (exactPaidOwnerProvisionerTransactionV1, error) {
	fake.calls = append(fake.calls, "begin-pinned-current-primary-serializable-owner")
	if fake.tx != nil {
		fake.tx.calls = &fake.calls
	}
	return fake.tx, fake.err
}

type exactPaidOwnerProvisionerTransactionFakeV1 struct {
	calls         *[]string
	handle        exactPaidEffectHandleV1
	source        exactPaidOwnerSourceV1
	lockedInvoice exactPaidProtectedInvoiceLocatorFieldsV1
	existing      exactPaidOwnerCarrierRowV1
	found         bool
	nextOutboxID  string
	inserted      exactPaidOwnerCarrierRowV1
	errors        map[string]error
}

func (fake *exactPaidOwnerProvisionerTransactionFakeV1) callV1(name string) error {
	*fake.calls = append(*fake.calls, name)
	return fake.errors[name]
}

func (fake *exactPaidOwnerProvisionerTransactionFakeV1) lockBusinessRootBindingV1(
	context.Context, exactPaidOwnerLookupV1,
) (exactPaidEffectHandleV1, error) {
	return fake.handle, fake.callV1("lock-business-root-binding")
}

func (fake *exactPaidOwnerProvisionerTransactionFakeV1) lockCreationSourceV1(
	context.Context, exactPaidEffectHandleV1,
) (exactPaidOwnerSourceV1, error) {
	return fake.source, fake.callV1("lock-creation-source")
}

func (fake *exactPaidOwnerProvisionerTransactionFakeV1) lockAdmissionConsumptionV1(
	context.Context, exactPaidOwnerSourceV1,
) error {
	return fake.callV1("lock-admission-consumption")
}

func (fake *exactPaidOwnerProvisionerTransactionFakeV1) lockMoneyAndInvoicePredecessorV1(
	context.Context, exactPaidOwnerSourceV1,
) (exactPaidProtectedInvoiceLocatorFieldsV1, error) {
	return fake.lockedInvoice, fake.callV1("lock-money-and-invoice-predecessor")
}

func (fake *exactPaidOwnerProvisionerTransactionFakeV1) loadCarrierByEffectV1(
	context.Context, string,
) (exactPaidOwnerCarrierRowV1, bool, error) {
	return fake.existing, fake.found, fake.callV1("load-carrier-by-effect")
}

func (fake *exactPaidOwnerProvisionerTransactionFakeV1) nextProtectedOutboxIDV1(
	context.Context, string, string,
) (string, error) {
	return fake.nextOutboxID, fake.callV1("next-protected-outbox-id")
}

func (fake *exactPaidOwnerProvisionerTransactionFakeV1) insertExactCarrierV1(
	_ context.Context, row exactPaidOwnerCarrierRowV1,
) error {
	fake.inserted = row
	return fake.callV1("insert-exact-carrier")
}

func (fake *exactPaidOwnerProvisionerTransactionFakeV1) commitV1(context.Context) error {
	return fake.callV1("commit")
}

func (fake *exactPaidOwnerProvisionerTransactionFakeV1) rollbackV1(context.Context) error {
	return fake.callV1("rollback")
}

func productionExactPaidOwnerProvisionerFixtureV1(t *testing.T) *exactPaidOwnerProvisionerStarterFakeV1 {
	t.Helper()
	candidate := exactPaidOwnerProvisionerCandidateA1FixtureV1(t)
	mechanics, err := deriveExactPaidOwnerMechanicsV1(candidate.tx.handle, candidate.tx.source.Durable)
	if err != nil {
		t.Fatal(err)
	}
	return &exactPaidOwnerProvisionerStarterFakeV1{tx: &exactPaidOwnerProvisionerTransactionFakeV1{
		handle:        exactPaidEffectHandleV1{handle: candidate.tx.handle},
		source:        exactPaidOwnerSourceV1{durable: candidate.tx.source.Durable, mechanics: mechanics},
		lockedInvoice: candidate.tx.lockedInvoice,
		nextOutboxID:  "outbox.production.v1",
		errors:        map[string]error{},
	}}
}

func TestExactPaidProductionOwnerProvisionerFreshAndReplayV1(t *testing.T) {
	lookup := exactPaidOwnerLookupV1{businessRootID: "root.finality.primary", effectID: strings.Repeat("e", 64)}
	fresh := productionExactPaidOwnerProvisionerFixtureV1(t)
	if got := runExactPaidOwnerProvisionerV1(context.Background(), fresh, lookup); got != exactPaidOwnerProvisionerKnownNewV1 {
		t.Fatalf("fresh status = %s", got)
	}
	wantFresh := "begin-pinned-current-primary-serializable-owner,lock-business-root-binding,lock-creation-source,lock-admission-consumption,lock-money-and-invoice-predecessor,load-carrier-by-effect,next-protected-outbox-id,insert-exact-carrier,commit"
	if got := strings.Join(fresh.calls, ","); got != wantFresh {
		t.Fatalf("fresh call order = %s", got)
	}

	replay := productionExactPaidOwnerProvisionerFixtureV1(t)
	replay.tx.existing = fresh.tx.inserted
	replay.tx.found = true
	if got := runExactPaidOwnerProvisionerV1(context.Background(), replay, lookup); got != exactPaidOwnerProvisionerExistingExactV1 {
		t.Fatalf("replay status = %s", got)
	}
	wantReplay := "begin-pinned-current-primary-serializable-owner,lock-business-root-binding,lock-creation-source,lock-admission-consumption,lock-money-and-invoice-predecessor,load-carrier-by-effect,commit"
	if got := strings.Join(replay.calls, ","); got != wantReplay {
		t.Fatalf("replay call order = %s", got)
	}
}

func TestExactPaidProductionOwnerProvisionerSeparatesCommitOutcomesV1(t *testing.T) {
	lookup := exactPaidOwnerLookupV1{businessRootID: "root.finality.primary", effectID: strings.Repeat("e", 64)}
	for name, test := range map[string]struct {
		err  error
		want exactPaidOwnerProvisionerStatusV1
	}{
		"proven unsent": {err: errExactPaidOwnerProvisionerProvenUnsentV1, want: exactPaidOwnerProvisionerUnavailableV1},
		"ambiguous":     {err: errors.New("transport lost after send"), want: exactPaidOwnerProvisionerUnknownV1},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := productionExactPaidOwnerProvisionerFixtureV1(t)
			fixture.tx.errors["commit"] = test.err
			if got := runExactPaidOwnerProvisionerV1(context.Background(), fixture, lookup); got != test.want {
				t.Fatalf("status = %s want %s", got, test.want)
			}
			if strings.Contains(strings.Join(fixture.calls, ","), "rollback") {
				t.Fatal("commit outcome was followed by an unsafe rollback classification")
			}
		})
	}
}

func TestExactPaidProductionOwnerProvisionerRollbackAmbiguityOverridesPrecommitResultV1(t *testing.T) {
	fixture := productionExactPaidOwnerProvisionerFixtureV1(t)
	fixture.tx.errors["lock-creation-source"] = errExactPaidOwnerProvisionerConflictV1
	fixture.tx.errors["rollback"] = errors.New("rollback acknowledgement lost")
	lookup := exactPaidOwnerLookupV1{businessRootID: "root.finality.primary", effectID: strings.Repeat("e", 64)}
	if got := runExactPaidOwnerProvisionerV1(context.Background(), fixture, lookup); got != exactPaidOwnerProvisionerUnknownV1 {
		t.Fatalf("status = %s", got)
	}
}
