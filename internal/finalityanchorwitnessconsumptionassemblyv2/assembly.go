package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
)

var ErrAssemblyInvariantV2 = errors.New("witness consumption assembly invariant")

type AdmissionResolverV2 interface {
	ResolveConsumption(
		context.Context,
		finalityanchorwitnessadmissionv2.IntentHandleV2,
		finalityanchorwitnessadmissionv2.ExpectedConsumptionV2,
	) finalityanchorwitnessadmissionv2.ConsumptionResolutionV2
}

type FenceTerminalizerV2 interface {
	ResolveConsumption(
		context.Context,
		finalityanchorwitnessadmissionv2.StoredConsumptionV2,
	) finalityanchorwitnessdispatchfencev2.ConsumptionResultV2
}

type CompletionStatusV2 string

const (
	CompletionRolledBackResolveOnlyV2 CompletionStatusV2 = "ROLLED_BACK_RESOLVE_ONLY"
	CompletionKnownNewV2              CompletionStatusV2 = "KNOWN_NEW_CONSUMED"
	CompletionExistingExactV2         CompletionStatusV2 = "EXISTING_EXACT_CONSUMED"
	CompletionConflictManualV2        CompletionStatusV2 = "CONFLICT_MANUAL"
	CompletionUnavailableV2           CompletionStatusV2 = "UNAVAILABLE"
	CompletionUnknownV2               CompletionStatusV2 = "UNKNOWN"
)

type AssemblerV2 struct {
	admission AdmissionResolverV2
	fence     FenceTerminalizerV2
}

type CompletionV2 struct {
	status   CompletionStatusV2
	record   finalityanchorexactledgerv2.RecordV2
	consumed finalityanchorwitnessdispatchfencev2.ConsumedFenceV2
	seal     string
}

var _ AdmissionResolverV2 = (*finalityanchorwitnessadmissionv2.ConsumptionResolverV2)(nil)
var _ FenceTerminalizerV2 = (*finalityanchorwitnessdispatchfencev2.ConsumptionResolverV2)(nil)

func NewAssemblerV2(admission AdmissionResolverV2, fence FenceTerminalizerV2) (*AssemblerV2, error) {
	if admission == nil || fence == nil {
		return nil, ErrAssemblyInvariantV2
	}
	return &AssemblerV2{admission: admission, fence: fence}, nil
}

// Complete resolves admission once and terminalizes the exact authoritative
// outcome once. It never retries either operation and never accepts caller-
// supplied StoredConsumptionV2 bytes.
func (assembler *AssemblerV2) Complete(
	ctx context.Context,
	handle finalityanchorwitnessadmissionv2.IntentHandleV2,
	expected finalityanchorwitnessadmissionv2.ExpectedConsumptionV2,
) CompletionV2 {
	if assembler == nil || assembler.admission == nil || assembler.fence == nil ||
		ctx == nil || ctx.Err() != nil {
		return newCompletionV2(CompletionUnavailableV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	}
	admissionResult := assembler.admission.ResolveConsumption(ctx, handle, expected)
	admissionStatus, admissionErr := admissionResult.StatusV2()
	if admissionErr != nil {
		return newCompletionV2(CompletionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	}
	switch admissionStatus {
	case finalityanchorwitnessadmissionv2.ResolutionRolledBackResolveOnlyV2:
		record, err := admissionResult.RecordForLocalAdmissionV2()
		if err != nil {
			return newCompletionV2(CompletionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
		}
		return newCompletionV2(CompletionRolledBackResolveOnlyV2, record, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	case finalityanchorwitnessadmissionv2.ResolutionConflictManualV2:
		return newCompletionV2(CompletionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	case finalityanchorwitnessadmissionv2.ResolutionUnavailableV2:
		return newCompletionV2(CompletionUnavailableV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	case finalityanchorwitnessadmissionv2.ResolutionUnknownV2:
		return newCompletionV2(CompletionUnknownV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	case finalityanchorwitnessadmissionv2.ResolutionExactConsumedV2:
	default:
		return newCompletionV2(CompletionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	}
	stored, storedErr := admissionResult.StoredOutcomeV2()
	if storedErr != nil {
		return newCompletionV2(CompletionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	}
	fenceResult := assembler.fence.ResolveConsumption(ctx, stored)
	fenceStatus, fenceErr := fenceResult.StatusV2()
	if fenceErr != nil {
		return newCompletionV2(CompletionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	}
	switch fenceStatus {
	case finalityanchorwitnessdispatchfencev2.ConsumptionKnownNewV2,
		finalityanchorwitnessdispatchfencev2.ConsumptionExistingExactV2:
		consumed, err := fenceResult.ConsumedFenceV2()
		if err != nil {
			return newCompletionV2(CompletionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
		}
		status := CompletionKnownNewV2
		if fenceStatus == finalityanchorwitnessdispatchfencev2.ConsumptionExistingExactV2 {
			status = CompletionExistingExactV2
		}
		return newCompletionV2(status, finalityanchorexactledgerv2.RecordV2{}, consumed)
	case finalityanchorwitnessdispatchfencev2.ConsumptionUnavailableV2:
		return newCompletionV2(CompletionUnavailableV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	case finalityanchorwitnessdispatchfencev2.ConsumptionUnknownV2:
		return newCompletionV2(CompletionUnknownV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	default:
		return newCompletionV2(CompletionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{})
	}
}

func newCompletionV2(
	status CompletionStatusV2,
	record finalityanchorexactledgerv2.RecordV2,
	consumed finalityanchorwitnessdispatchfencev2.ConsumedFenceV2,
) CompletionV2 {
	material := completionMaterialV2(status, record, consumed)
	if material == nil {
		return CompletionV2{}
	}
	digest := sha256.Sum256(material)
	return CompletionV2{status: status, record: record, consumed: consumed, seal: hex.EncodeToString(digest[:])}
}

func completionMaterialV2(
	status CompletionStatusV2,
	record finalityanchorexactledgerv2.RecordV2,
	consumed finalityanchorwitnessdispatchfencev2.ConsumedFenceV2,
) []byte {
	material := []byte("W2CPAY_WITNESS_CONSUMPTION_ASSEMBLY_V2\x00" + string(status) + "\x00")
	switch status {
	case CompletionRolledBackResolveOnlyV2:
		raw, err := record.CanonicalCopyV2()
		if err != nil {
			return nil
		}
		if _, err = consumed.CanonicalCopyV2(); err == nil {
			return nil
		}
		return append(material, raw...)
	case CompletionKnownNewV2, CompletionExistingExactV2:
		raw, err := consumed.CanonicalCopyV2()
		if err != nil {
			return nil
		}
		if _, err = record.CanonicalCopyV2(); err == nil {
			return nil
		}
		return append(material, raw...)
	case CompletionConflictManualV2, CompletionUnavailableV2, CompletionUnknownV2:
		if _, err := record.CanonicalCopyV2(); err == nil {
			return nil
		}
		if _, err := consumed.CanonicalCopyV2(); err == nil {
			return nil
		}
		return material
	default:
		return nil
	}
}

func (value CompletionV2) validateV2() error {
	material := completionMaterialV2(value.status, value.record, value.consumed)
	if material == nil {
		return ErrAssemblyInvariantV2
	}
	digest := sha256.Sum256(material)
	if subtle.ConstantTimeCompare([]byte(value.seal), []byte(hex.EncodeToString(digest[:]))) != 1 {
		return ErrAssemblyInvariantV2
	}
	return nil
}

func (value CompletionV2) StatusV2() (CompletionStatusV2, error) {
	if err := value.validateV2(); err != nil {
		return "", err
	}
	return value.status, nil
}

func (value CompletionV2) RecordForLocalAdmissionV2() (finalityanchorexactledgerv2.RecordV2, error) {
	if value.validateV2() != nil || value.status != CompletionRolledBackResolveOnlyV2 {
		return finalityanchorexactledgerv2.RecordV2{}, ErrAssemblyInvariantV2
	}
	raw, _ := value.record.CanonicalCopyV2()
	return finalityanchorexactledgerv2.ParseCanonicalRecordV2(raw)
}

func (value CompletionV2) ConsumedFenceV2() (finalityanchorwitnessdispatchfencev2.ConsumedFenceV2, error) {
	if value.validateV2() != nil ||
		(value.status != CompletionKnownNewV2 && value.status != CompletionExistingExactV2) {
		return finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, ErrAssemblyInvariantV2
	}
	armed, err := value.consumed.ArmedFenceV2()
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, ErrAssemblyInvariantV2
	}
	raw, _ := value.consumed.CanonicalCopyV2()
	return finalityanchorwitnessdispatchfencev2.ParseCanonicalConsumedFenceV2(armed, raw)
}
