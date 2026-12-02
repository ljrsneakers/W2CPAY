package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"

	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

var (
	errExactPaidOwnerProvisionerConflictV1     = errors.New("exact-paid owner provisioner conflict")
	errExactPaidOwnerProvisionerProvenUnsentV1 = errors.New("exact-paid owner provisioner commit proven unsent")
)

type exactPaidOwnerProvisionerStatusV1 string

const (
	exactPaidOwnerProvisionerKnownNewV1      exactPaidOwnerProvisionerStatusV1 = "KNOWN_NEW"
	exactPaidOwnerProvisionerExistingExactV1 exactPaidOwnerProvisionerStatusV1 = "EXISTING_EXACT"
	exactPaidOwnerProvisionerConflictV1      exactPaidOwnerProvisionerStatusV1 = "CONFLICT"
	exactPaidOwnerProvisionerUnavailableV1   exactPaidOwnerProvisionerStatusV1 = "UNAVAILABLE"
	exactPaidOwnerProvisionerUnknownV1       exactPaidOwnerProvisionerStatusV1 = "UNKNOWN"
)

type exactPaidOwnerProvisionerStarterV1 interface {
	beginPinnedCurrentPrimarySerializableOwnerV1(
		context.Context,
		exactPaidOwnerLookupV1,
	) (exactPaidOwnerProvisionerTransactionV1, error)
}

type exactPaidOwnerProvisionerTransactionV1 interface {
	lockBusinessRootBindingV1(context.Context, exactPaidOwnerLookupV1) (exactPaidEffectHandleV1, error)
	lockCreationSourceV1(context.Context, exactPaidEffectHandleV1) (exactPaidOwnerSourceV1, error)
	lockAdmissionConsumptionV1(context.Context, exactPaidOwnerSourceV1) error
	lockMoneyAndInvoicePredecessorV1(context.Context, exactPaidOwnerSourceV1) (exactPaidProtectedInvoiceLocatorFieldsV1, error)
	loadCarrierByEffectV1(context.Context, string) (exactPaidOwnerCarrierRowV1, bool, error)
	nextProtectedOutboxIDV1(context.Context, string, string) (string, error)
	insertExactCarrierV1(context.Context, exactPaidOwnerCarrierRowV1) error
	commitV1(context.Context) error
	rollbackV1(context.Context) error
}

// exactPaidEffectHandleV1 prevents the provisioner interface from accepting a
// caller-fabricated raw locator while keeping the underlying workflow handle
// sealed by its package constructor.
type exactPaidEffectHandleV1 struct {
	handle workflow.EffectHandleV2
}

// runExactPaidOwnerProvisionerV1 owns one provisioning attempt. It never
// retries. UNKNOWN requires a later fresh invocation, which re-locks and
// resolves the permanent carrier row before generating another identity.
func runExactPaidOwnerProvisionerV1(
	ctx context.Context,
	starter exactPaidOwnerProvisionerStarterV1,
	lookup exactPaidOwnerLookupV1,
) (status exactPaidOwnerProvisionerStatusV1) {
	status = exactPaidOwnerProvisionerUnavailableV1
	if ctx == nil || starter == nil || !exactPaidIdentifierV1.MatchString(lookup.businessRootID) ||
		!exactPaidDigestV1.MatchString(lookup.effectID) {
		return exactPaidOwnerProvisionerConflictV1
	}
	if ctx.Err() != nil {
		return exactPaidOwnerProvisionerUnavailableV1
	}
	tx, err := starter.beginPinnedCurrentPrimarySerializableOwnerV1(ctx, lookup)
	if err != nil || tx == nil {
		return exactPaidOwnerProvisionerUnavailableV1
	}
	closed := false
	defer func() {
		if !closed && tx.rollbackV1(context.WithoutCancel(ctx)) != nil {
			status = exactPaidOwnerProvisionerUnknownV1
		}
	}()

	sealedHandle, err := tx.lockBusinessRootBindingV1(ctx, lookup)
	if err != nil {
		return exactPaidOwnerProvisionerClassifyPreCommitV1(err)
	}
	root, effectID, err := sealedHandle.handle.FieldsV2()
	if err != nil || root != lookup.businessRootID || !exactPaidConstantStringV1(effectID, lookup.effectID) {
		return exactPaidOwnerProvisionerConflictV1
	}
	source, err := tx.lockCreationSourceV1(ctx, sealedHandle)
	if err != nil {
		return exactPaidOwnerProvisionerClassifyPreCommitV1(err)
	}
	if err = tx.lockAdmissionConsumptionV1(ctx, source); err != nil {
		return exactPaidOwnerProvisionerClassifyPreCommitV1(err)
	}
	lockedInvoice, err := tx.lockMoneyAndInvoicePredecessorV1(ctx, source)
	if err != nil {
		return exactPaidOwnerProvisionerClassifyPreCommitV1(err)
	}

	envelope, fields, err := buildExactPaidOwnerSourceEnvelopeV1(
		lookup, sealedHandle.handle, source, lockedInvoice,
	)
	if err != nil {
		return exactPaidOwnerProvisionerConflictV1
	}
	envelopeRaw, rawErr := envelope.canonicalCopyV1()
	envelopeSHA256, shaErr := envelope.sha256V1()
	if rawErr != nil || shaErr != nil {
		return exactPaidOwnerProvisionerConflictV1
	}

	existing, found, err := tx.loadCarrierByEffectV1(ctx, fields.EffectID)
	if err != nil {
		return exactPaidOwnerProvisionerClassifyPreCommitV1(err)
	}
	if found {
		if !exactPaidOwnerCarrierExactV1(
			existing, fields.EffectID, fields.IntentID, envelopeRaw, envelopeSHA256,
		) {
			return exactPaidOwnerProvisionerConflictV1
		}
		return exactPaidOwnerProvisionerCommitV1(
			ctx, tx, &closed, exactPaidOwnerProvisionerExistingExactV1,
		)
	}

	outboxID, err := tx.nextProtectedOutboxIDV1(ctx, fields.EffectID, fields.IntentID)
	if err != nil {
		return exactPaidOwnerProvisionerClassifyPreCommitV1(err)
	}
	if !exactPaidIdentifierV1.MatchString(outboxID) {
		return exactPaidOwnerProvisionerConflictV1
	}
	row := exactPaidOwnerCarrierRowV1{
		effectID: fields.EffectID, intentID: fields.IntentID, outboxID: outboxID,
		payloadRaw: append([]byte(nil), envelopeRaw...), payloadSHA256: envelopeSHA256,
	}
	if err = tx.insertExactCarrierV1(ctx, row); err != nil {
		return exactPaidOwnerProvisionerClassifyPreCommitV1(err)
	}
	return exactPaidOwnerProvisionerCommitV1(
		ctx, tx, &closed, exactPaidOwnerProvisionerKnownNewV1,
	)
}

func exactPaidOwnerProvisionerCommitV1(
	ctx context.Context,
	tx exactPaidOwnerProvisionerTransactionV1,
	closed *bool,
	success exactPaidOwnerProvisionerStatusV1,
) exactPaidOwnerProvisionerStatusV1 {
	*closed = true
	err := tx.commitV1(ctx)
	if err == nil {
		return success
	}
	if errors.Is(err, errExactPaidOwnerProvisionerProvenUnsentV1) {
		return exactPaidOwnerProvisionerUnavailableV1
	}
	return exactPaidOwnerProvisionerUnknownV1
}

func exactPaidOwnerProvisionerClassifyPreCommitV1(err error) exactPaidOwnerProvisionerStatusV1 {
	if errors.Is(err, errExactPaidOwnerProvisionerConflictV1) {
		return exactPaidOwnerProvisionerConflictV1
	}
	return exactPaidOwnerProvisionerUnavailableV1
}
