package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

type outputV1 struct {
	RequestBase64          string `json:"request_base64"`
	RecordBase64           string `json:"record_base64"`
	BeforeStateBase64      string `json:"before_state_base64"`
	AfterStateBase64       string `json:"after_state_base64"`
	ManifestBase64         string `json:"manifest_base64"`
	DurableIntentBase64    string `json:"durable_intent_base64"`
	PrincipalBindingSHA256 string `json:"principal_binding_sha256"`
	LockedIntentSHA256     string `json:"locked_intent_sha256"`
	FenceSpecBase64        string `json:"fence_spec_base64"`
	ArmedFenceBase64       string `json:"armed_fence_base64"`
	MechanicsOperationID   string `json:"mechanics_operation_id"`
	MechanicsTargetID      string `json:"mechanics_target_id"`
	MechanicsBeforeSHA256  string `json:"mechanics_before_sha256"`
	MechanicsAfterSHA256   string `json:"mechanics_after_sha256"`
}

type intentStoreV1 struct {
	authority finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2
}

type intentTransactionV1 struct {
	authority finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2
}

type armStoreV1 struct {
	authority finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2
}

type armTransactionV1 struct {
	authority finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2
}

func (store armStoreV1) WithLinearizableFenceArm(
	ctx context.Context,
	_ finalityanchorwitnessdispatchfencev2.FenceSpecV2,
	fn func(finalityanchorwitnessdispatchfencev2.ArmTransactionV2) error,
) error {
	if ctx == nil || ctx.Err() != nil || fn == nil {
		return context.Canceled
	}
	return fn(armTransactionV1{authority: store.authority})
}

func (tx armTransactionV1) LoadCurrentArmAuthorityForUpdate(
	context.Context,
	finalityanchorwitnessdispatchfencev2.FenceSpecV2,
) (finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2, error) {
	return tx.authority, nil
}

func (armTransactionV1) InsertOrLoadArmedFence(
	_ context.Context,
	value finalityanchorwitnessdispatchfencev2.ArmedFenceV2,
) (finalityanchorwitnessdispatchfencev2.ArmSlotV2, error) {
	return finalityanchorwitnessdispatchfencev2.NewKnownNewArmedSlotV2(value)
}

func (store intentStoreV1) WithLinearizableIntentCreation(
	ctx context.Context,
	_ finalityanchorwitnessintentv2.IntentSpecV2,
	fn func(finalityanchorwitnessintentv2.TransactionV2) error,
) error {
	if ctx == nil || ctx.Err() != nil || fn == nil {
		return context.Canceled
	}
	return fn(intentTransactionV1{authority: store.authority})
}

func (tx intentTransactionV1) LoadCurrentIntentAuthorityForUpdate(
	context.Context,
	finalityanchorwitnessintentv2.IntentSpecV2,
) (finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2, error) {
	return tx.authority, nil
}

func (intentTransactionV1) InsertOrLoadResolveOnlyIntent(
	_ context.Context,
	value finalityanchorwitnessintentv2.DurableIntentV2,
) (finalityanchorwitnessintentv2.IntentSlotV2, error) {
	return finalityanchorwitnessintentv2.NewKnownNewIntentSlotV2(value)
}

func main() {
	fixture, err := finalityv5fixture.BuildExactLedgerPrepareRecord(
		time.Date(2026, 8, 26, 0, 0, 0, 0, time.UTC),
		"principal.writer.schema56",
		"idempotency.writer.schema56",
		"namespace.writer.schema56",
	)
	if err != nil {
		panic(err)
	}
	recordRaw, err := fixture.Record.CanonicalCopyV2()
	if err != nil {
		panic(err)
	}
	manifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(
		finalityanchorwitnessintentv2.EndpointManifestFieldsV2{
			HTTPSAuthority: "writer.example:443", ServerName: "writer.example",
			ALPN:                        finalityanchorwitnessintentv2.RequiredALPNV2,
			ServerSPKISHA256:            strings.Repeat("2", 64),
			ServerCABundleSHA256:        digestV1([]byte{0x0d, 0x0e}),
			ServerCAGeneration:          1,
			ClientPrincipalID:           "principal.writer.schema56",
			ClientCertificateSPKISHA256: strings.Repeat("3", 64),
			ClientSPKIMappingGeneration: 1,
			WitnessNamespace:            "namespace.writer.schema56",
			WitnessPolicySHA256:         strings.Repeat("f", 64),
			PreparePath:                 finalityanchorwitnessintentv2.RequiredPreparePathV2,
			FinalizePath:                finalityanchorwitnessintentv2.RequiredFinalizePathV2,
			ResolvePath:                 finalityanchorwitnessintentv2.RequiredResolvePathV2,
		},
	)
	if err != nil {
		panic(err)
	}
	manifestRaw, err := manifest.CanonicalCopyV2()
	if err != nil {
		panic(err)
	}
	requestSHA, err := finalityanchorexactresultv2.MutationRequestSHA256(fixture.CanonicalRequestRaw)
	if err != nil {
		panic(err)
	}
	spec, err := finalityanchorwitnessintentv2.NewIntentSpecV2(
		finalityanchorwitnessintentv2.IntentSpecFieldsV2{
			IntentID: "intent.writer.schema56", EffectID: strings.Repeat("d", 64),
			PrincipalID: "principal.writer.schema56", CanonicalRequestRaw: fixture.CanonicalRequestRaw,
		},
	)
	if err != nil {
		panic(err)
	}
	authority, err := finalityanchorwitnessintentv2.NewProtectedIntentAuthorityV2(
		finalityanchorwitnessintentv2.ProtectedIntentAuthorityFieldsV2{
			PrincipalID: "principal.writer.schema56", AuthorizedEffectID: strings.Repeat("d", 64),
			AuthorizedStateNamespace:         "namespace.writer.schema56",
			AuthorizedPrincipalBindingSHA256: fixture.PrincipalBinding,
			AllowedOperation:                 finalityanchorexactresultv2.OperationPrepare,
			AuthorizedIdempotencyKey:         "idempotency.writer.schema56",
			AuthorizedMutationRequestSHA256:  requestSHA,
			CurrentPolicyRevision:            1, CurrentWitnessPolicySHA256: strings.Repeat("f", 64),
			EndpointManifest: manifest,
		},
	)
	if err != nil {
		panic(err)
	}
	creator, err := finalityanchorwitnessintentv2.NewCreatorV2(intentStoreV1{authority: authority})
	if err != nil {
		panic(err)
	}
	durable, err := creator.Create(context.Background(), spec).IntentV2()
	if err != nil {
		panic(err)
	}
	durableRaw, err := durable.CanonicalCopyV2()
	if err != nil {
		panic(err)
	}
	durableSHA, err := durable.SHA256V2()
	if err != nil {
		panic(err)
	}
	manifestSHA, err := manifest.SHA256V2()
	if err != nil {
		panic(err)
	}
	recordSHA, err := fixture.Record.SHA256V2()
	if err != nil {
		panic(err)
	}
	locked, err := finalityanchorwitnessadmissionv2.NewLockedConsumptionIntentV2(
		finalityanchorwitnessadmissionv2.LockedConsumptionIntentFieldsV2{
			IntentID: "intent.writer.schema56", DurableIntentSHA256: durableSHA,
			EffectID: strings.Repeat("d", 64), PrincipalID: "principal.writer.schema56",
			StateNamespace: "namespace.writer.schema56", Operation: "prepare",
			IdempotencyKey:      "idempotency.writer.schema56",
			CanonicalRequestRaw: fixture.CanonicalRequestRaw, MutationRequestSHA256: requestSHA,
			ObservedRecordRaw: recordRaw, ObservedRecordSHA256: recordSHA,
			Phase:                       finalityanchorwitnessintentv2.IntentPhaseResolveOnlyV2,
			WitnessEndpointPolicySHA256: strings.Repeat("f", 64), WitnessPolicyRevision: 1,
		},
	)
	if err != nil {
		panic(err)
	}
	lockedSHA, err := locked.SHA256V2()
	if err != nil {
		panic(err)
	}
	selector := finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2{
		DurableIntentSHA256: durableSHA, IntentID: "intent.writer.schema56",
		EffectID: strings.Repeat("d", 64), PrincipalID: "principal.writer.schema56",
		WitnessNamespace: "namespace.writer.schema56", Operation: "prepare",
		IdempotencyKey: "idempotency.writer.schema56", MutationRequestSHA256: requestSHA,
		WitnessEndpointManifestSHA256: manifestSHA, WitnessPolicyRevision: 1,
	}
	fenceSpec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(selector)
	if err != nil {
		panic(err)
	}
	armAuthority, err := finalityanchorwitnessdispatchfencev2.NewProtectedArmAuthorityV2(
		finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityFieldsV2{
			DurableIntentSHA256: durableSHA, IntentID: "intent.writer.schema56",
			EffectID: strings.Repeat("d", 64), PrincipalID: "principal.writer.schema56",
			WitnessNamespace: "namespace.writer.schema56", Operation: "prepare",
			IdempotencyKey: "idempotency.writer.schema56", MutationRequestSHA256: requestSHA,
			WitnessEndpointManifestSHA256: manifestSHA, WitnessPolicyRevision: 1,
			CurrentWitnessPolicySHA256: strings.Repeat("f", 64),
		},
	)
	if err != nil {
		panic(err)
	}
	armEngine, err := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(armStoreV1{authority: armAuthority})
	if err != nil {
		panic(err)
	}
	armed, err := armEngine.Arm(context.Background(), fenceSpec).ArmedFenceV2()
	if err != nil {
		panic(err)
	}
	fenceSpecRaw, err := fenceSpec.CanonicalCopyV2()
	if err != nil {
		panic(err)
	}
	armedRaw, err := armed.CanonicalCopyV2()
	if err != nil {
		panic(err)
	}
	mechanicsTarget := "effect.v28." + strings.Repeat("d", 64)
	mechanicsBefore := mechanicsStateV1(
		"before", "root.finality.primary", strings.Repeat("d", 64),
		"intent.writer.schema56", durableSHA, requestSHA,
	)
	mechanicsAfter := mechanicsStateV1(
		"after", "root.finality.primary", strings.Repeat("d", 64),
		"intent.writer.schema56", durableSHA, requestSHA,
	)
	value := outputV1{
		RequestBase64:          base64.StdEncoding.EncodeToString(fixture.CanonicalRequestRaw),
		RecordBase64:           base64.StdEncoding.EncodeToString(recordRaw),
		BeforeStateBase64:      base64.StdEncoding.EncodeToString(fixture.BeforeStateRaw),
		AfterStateBase64:       base64.StdEncoding.EncodeToString(fixture.AfterStateRaw),
		ManifestBase64:         base64.StdEncoding.EncodeToString(manifestRaw),
		DurableIntentBase64:    base64.StdEncoding.EncodeToString(durableRaw),
		PrincipalBindingSHA256: fixture.PrincipalBinding,
		LockedIntentSHA256:     lockedSHA,
		FenceSpecBase64:        base64.StdEncoding.EncodeToString(fenceSpecRaw),
		ArmedFenceBase64:       base64.StdEncoding.EncodeToString(armedRaw),
		MechanicsOperationID:   "operation.v28.exact-paid",
		MechanicsTargetID:      mechanicsTarget,
		MechanicsBeforeSHA256:  mechanicsBefore,
		MechanicsAfterSHA256:   mechanicsAfter,
	}
	if err = json.NewEncoder(os.Stdout).Encode(value); err != nil {
		panic(err)
	}
}

func digestV1(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func mechanicsStateV1(label string, fields ...string) string {
	hash := sha256.New()
	writeMechanicsV1(hash, "W2CPAY_V28_EXACT_PAID_OWNER_DERIVED_GENERIC_MECHANICS_A35\x00")
	writeMechanicsV1(hash, label)
	for _, field := range fields {
		writeMechanicsV1(hash, field)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func writeMechanicsV1(hash interface{ Write([]byte) (int, error) }, value string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = hash.Write(length[:])
	_, _ = hash.Write([]byte(value))
}
