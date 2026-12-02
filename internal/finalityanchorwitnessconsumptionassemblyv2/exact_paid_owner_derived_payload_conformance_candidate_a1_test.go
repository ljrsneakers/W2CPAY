package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	exactresult "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	intent "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

var errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1 = errors.New("finality authority exact-paid owner-derived payload candidate A1 conformance invariant")

const exactPaidA1MaximumMechanicsVersionV1 uint64 = 9223372036854775807

type exactPaidA1MechanicsObservationV1 struct {
	EffectID                     string
	IntentID                     string
	OperationID                  string
	TargetAggregateID            string
	ExpectedAggregateVersion     uint64
	ExpectedAggregateStateSHA256 string
	NextAggregateVersion         uint64
	NextAggregateStateSHA256     string
	Active                       bool
}

// validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1 is deliberately
// test-only and error-only. It proves comparator agreement without creating a
// production import, payload, locator, envelope, carrier row or permit.
func validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(
	handle workflow.EffectHandleV2,
	durable intent.DurableIntentV2,
	payload workflow.EffectPayloadV2,
	mechanics exactPaidA1MechanicsObservationV1,
) error {
	businessRootID, handleEffectID, handleErr := handle.FieldsV2()
	durableFields, durableErr := durable.FieldsV2()
	durableSHA256, durableSHAErr := durable.SHA256V2()
	payloadFields, payloadErr := payload.FieldsV2()
	if handleErr != nil || durableErr != nil || durableSHAErr != nil || payloadErr != nil || !mechanics.Active ||
		mechanics.ExpectedAggregateVersion == 0 || mechanics.ExpectedAggregateVersion >= exactPaidA1MaximumMechanicsVersionV1 ||
		mechanics.NextAggregateVersion != mechanics.ExpectedAggregateVersion+1 ||
		mechanics.NextAggregateVersion > exactPaidA1MaximumMechanicsVersionV1 ||
		!exactPaidA1ConstantStringV1(mechanics.ExpectedAggregateStateSHA256, payloadFields.ExpectedAggregateStateSHA256) ||
		!exactPaidA1ConstantStringV1(mechanics.NextAggregateStateSHA256, payloadFields.NextAggregateStateSHA256) ||
		exactPaidA1ConstantStringV1(mechanics.ExpectedAggregateStateSHA256, mechanics.NextAggregateStateSHA256) {
		return errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1
	}
	if payloadFields.Schema != workflow.EffectPayloadSchemaV2 ||
		payloadFields.OperationKind != workflow.EffectOperationV2 ||
		payloadFields.BusinessRootID != businessRootID ||
		!exactPaidA1ConstantStringV1(payloadFields.EffectID, handleEffectID) ||
		!exactPaidA1ConstantStringV1(payloadFields.EffectID, durableFields.EffectID) ||
		!exactPaidA1ConstantStringV1(payloadFields.EffectID, mechanics.EffectID) ||
		payloadFields.IntentID != durableFields.IntentID || payloadFields.IntentID != mechanics.IntentID ||
		!exactPaidA1ConstantStringV1(payloadFields.DurableIntentSHA256, durableSHA256) ||
		!exactPaidA1ConstantStringV1(payloadFields.MutationRequestSHA256, durableFields.MutationRequestSHA256) ||
		payloadFields.OperationID != mechanics.OperationID ||
		payloadFields.TargetAggregateID != mechanics.TargetAggregateID ||
		payloadFields.ExpectedAggregateVersion != mechanics.ExpectedAggregateVersion ||
		payloadFields.NextAggregateVersion != mechanics.NextAggregateVersion {
		return errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1
	}
	return nil
}

// validateV28ExactPaidOwnerDerivedPayloadCandidateA1FreshReplayParityV1 is
// deliberately test-only and error-only. It requires two independently valid
// comparator sets to resolve to one canonical payload and one mechanics
// observation without choosing either path as authority.
func validateV28ExactPaidOwnerDerivedPayloadCandidateA1FreshReplayParityV1(
	handle workflow.EffectHandleV2,
	durable intent.DurableIntentV2,
	freshPayload workflow.EffectPayloadV2,
	freshMechanics exactPaidA1MechanicsObservationV1,
	replayPayload workflow.EffectPayloadV2,
	replayMechanics exactPaidA1MechanicsObservationV1,
) error {
	if validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(handle, durable, freshPayload, freshMechanics) != nil ||
		validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(handle, durable, replayPayload, replayMechanics) != nil {
		return errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1
	}
	freshRaw, freshErr := freshPayload.CanonicalCopyV2()
	replayRaw, replayErr := replayPayload.CanonicalCopyV2()
	if freshErr != nil || replayErr != nil ||
		len(freshRaw) != len(replayRaw) || subtle.ConstantTimeCompare(freshRaw, replayRaw) != 1 ||
		!exactPaidA1SameMechanicsObservationV1(freshMechanics, replayMechanics) {
		return errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1
	}
	return nil
}

func exactPaidA1SameMechanicsObservationV1(left, right exactPaidA1MechanicsObservationV1) bool {
	return left.Active == right.Active &&
		left.ExpectedAggregateVersion == right.ExpectedAggregateVersion &&
		left.NextAggregateVersion == right.NextAggregateVersion &&
		exactPaidA1ConstantStringV1(left.EffectID, right.EffectID) &&
		exactPaidA1ConstantStringV1(left.IntentID, right.IntentID) &&
		exactPaidA1ConstantStringV1(left.OperationID, right.OperationID) &&
		exactPaidA1ConstantStringV1(left.TargetAggregateID, right.TargetAggregateID) &&
		exactPaidA1ConstantStringV1(left.ExpectedAggregateStateSHA256, right.ExpectedAggregateStateSHA256) &&
		exactPaidA1ConstantStringV1(left.NextAggregateStateSHA256, right.NextAggregateStateSHA256)
}

func exactPaidA1ConstantStringV1(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

type exactPaidA1ConformanceFixtureV1 struct {
	handle    workflow.EffectHandleV2
	durable   intent.DurableIntentV2
	payload   workflow.EffectPayloadV2
	mechanics exactPaidA1MechanicsObservationV1
}

type exactPaidA1DurableIntentDocumentFixtureV1 struct {
	Schema                        string `json:"schema"`
	Phase                         string `json:"phase"`
	IntentID                      string `json:"intent_id"`
	EffectID                      string `json:"effect_id"`
	PrincipalID                   string `json:"principal_id"`
	StateNamespace                string `json:"state_namespace"`
	Operation                     string `json:"operation"`
	IdempotencyKey                string `json:"idempotency_key"`
	MutationRequestSHA256         string `json:"mutation_request_sha256"`
	MutationRequestBase64         string `json:"mutation_request_base64"`
	WitnessEndpointManifestSHA256 string `json:"witness_endpoint_manifest_sha256"`
	WitnessPolicyRevision         uint64 `json:"witness_policy_revision"`
}

func TestExactPaidOwnerDerivedPayloadCandidateA1ConformanceAcceptsOnlyExactComparatorsV1(t *testing.T) {
	fixture := exactPaidA1ConformanceFixture(t, "intent.candidate.a1", strings.Repeat("e", 64))
	if err := validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(
		fixture.handle, fixture.durable, fixture.payload, fixture.mechanics,
	); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) {
		t.Fatal("A1 conformance oracle incorrectly approved an owner-derived source")
	}
	if !errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) {
		t.Fatal("A1 conformance oracle incorrectly approved a provisioner")
	}
}

func TestExactPaidOwnerDerivedPayloadCandidateA1ConformanceRejectsSplicesV1(t *testing.T) {
	baseline := exactPaidA1ConformanceFixture(t, "intent.candidate.a1", strings.Repeat("e", 64))

	t.Run("zero comparators", func(t *testing.T) {
		for _, candidate := range []exactPaidA1ConformanceFixtureV1{
			{durable: baseline.durable, payload: baseline.payload, mechanics: baseline.mechanics},
			{handle: baseline.handle, payload: baseline.payload, mechanics: baseline.mechanics},
			{handle: baseline.handle, durable: baseline.durable, mechanics: baseline.mechanics},
		} {
			if err := validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(candidate.handle, candidate.durable, candidate.payload, candidate.mechanics); !errors.Is(err, errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1) {
				t.Fatalf("zero comparator accepted: %v", err)
			}
		}
	})

	t.Run("handle root and effect", func(t *testing.T) {
		for _, pair := range [][2]string{{"root.other", strings.Repeat("e", 64)}, {"root.finality.primary", strings.Repeat("d", 64)}} {
			handle, err := workflow.NewEffectHandleV2(pair[0], pair[1])
			if err != nil {
				t.Fatal(err)
			}
			if err = validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(handle, baseline.durable, baseline.payload, baseline.mechanics); !errors.Is(err, errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1) {
				t.Fatalf("handle splice accepted: %v", err)
			}
		}
	})

	t.Run("durable intent and effect", func(t *testing.T) {
		for _, pair := range [][2]string{{"intent.other.a1", strings.Repeat("e", 64)}, {"intent.candidate.a1", strings.Repeat("d", 64)}} {
			other := exactPaidA1ConformanceFixture(t, pair[0], pair[1])
			if err := validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(baseline.handle, other.durable, baseline.payload, baseline.mechanics); !errors.Is(err, errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1) {
				t.Fatalf("durable splice accepted: %v", err)
			}
		}
	})

	payloadCases := map[string]func(*workflow.EffectPayloadFieldsV2){
		"root":             func(v *workflow.EffectPayloadFieldsV2) { v.BusinessRootID = "root.other" },
		"effect":           func(v *workflow.EffectPayloadFieldsV2) { v.EffectID = strings.Repeat("d", 64) },
		"intent":           func(v *workflow.EffectPayloadFieldsV2) { v.IntentID = "intent.other.a1" },
		"durable digest":   func(v *workflow.EffectPayloadFieldsV2) { v.DurableIntentSHA256 = strings.Repeat("c", 64) },
		"mutation digest":  func(v *workflow.EffectPayloadFieldsV2) { v.MutationRequestSHA256 = strings.Repeat("b", 64) },
		"operation":        func(v *workflow.EffectPayloadFieldsV2) { v.OperationID = "operation.other" },
		"target":           func(v *workflow.EffectPayloadFieldsV2) { v.TargetAggregateID = "journal.other" },
		"expected version": func(v *workflow.EffectPayloadFieldsV2) { v.ExpectedAggregateVersion = 8; v.NextAggregateVersion = 9 },
		"expected state":   func(v *workflow.EffectPayloadFieldsV2) { v.ExpectedAggregateStateSHA256 = strings.Repeat("3", 64) },
		"next state":       func(v *workflow.EffectPayloadFieldsV2) { v.NextAggregateStateSHA256 = strings.Repeat("4", 64) },
	}
	for name, mutate := range payloadCases {
		t.Run("payload "+name, func(t *testing.T) {
			fields, err := baseline.payload.FieldsV2()
			if err != nil {
				t.Fatal(err)
			}
			mutate(&fields)
			payload, err := workflow.NewEffectPayloadV2(fields)
			if err != nil {
				t.Fatal(err)
			}
			if err = validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(baseline.handle, baseline.durable, payload, baseline.mechanics); !errors.Is(err, errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1) {
				t.Fatalf("payload splice accepted: %v", err)
			}
		})
	}

	mechanicsCases := map[string]func(*exactPaidA1MechanicsObservationV1){
		"inactive":     func(v *exactPaidA1MechanicsObservationV1) { v.Active = false },
		"effect":       func(v *exactPaidA1MechanicsObservationV1) { v.EffectID = strings.Repeat("d", 64) },
		"intent":       func(v *exactPaidA1MechanicsObservationV1) { v.IntentID = "intent.other.a1" },
		"operation":    func(v *exactPaidA1MechanicsObservationV1) { v.OperationID = "operation.other" },
		"target":       func(v *exactPaidA1MechanicsObservationV1) { v.TargetAggregateID = "journal.other" },
		"zero version": func(v *exactPaidA1MechanicsObservationV1) { v.ExpectedAggregateVersion = 0 },
		"version step": func(v *exactPaidA1MechanicsObservationV1) { v.NextAggregateVersion++ },
		"equal states": func(v *exactPaidA1MechanicsObservationV1) {
			v.NextAggregateStateSHA256 = v.ExpectedAggregateStateSHA256
		},
		"expected state": func(v *exactPaidA1MechanicsObservationV1) { v.ExpectedAggregateStateSHA256 = strings.Repeat("3", 64) },
		"next state":     func(v *exactPaidA1MechanicsObservationV1) { v.NextAggregateStateSHA256 = strings.Repeat("4", 64) },
	}
	for name, mutate := range mechanicsCases {
		t.Run("mechanics "+name, func(t *testing.T) {
			candidate := baseline.mechanics
			mutate(&candidate)
			if err := validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(baseline.handle, baseline.durable, baseline.payload, candidate); !errors.Is(err, errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1) {
				t.Fatalf("mechanics splice accepted: %v", err)
			}
		})
	}
}

func TestExactPaidOwnerDerivedPayloadCandidateA1FreshReplayParityV1(t *testing.T) {
	baseline := exactPaidA1ConformanceFixture(t, "intent.candidate.a1", strings.Repeat("e", 64))
	if err := validateV28ExactPaidOwnerDerivedPayloadCandidateA1FreshReplayParityV1(
		baseline.handle, baseline.durable,
		baseline.payload, baseline.mechanics,
		baseline.payload, baseline.mechanics,
	); err != nil {
		t.Fatal(err)
	}

	if err := validateV28ExactPaidOwnerDerivedPayloadCandidateA1FreshReplayParityV1(
		baseline.handle, baseline.durable,
		baseline.payload, baseline.mechanics,
		workflow.EffectPayloadV2{}, baseline.mechanics,
	); !errors.Is(err, errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1) {
		t.Fatalf("zero replay payload accepted: %v", err)
	}

	parityCases := map[string]func(*workflow.EffectPayloadFieldsV2, *exactPaidA1MechanicsObservationV1){
		"operation": func(payload *workflow.EffectPayloadFieldsV2, mechanics *exactPaidA1MechanicsObservationV1) {
			payload.OperationID = "operation.replay.other"
			mechanics.OperationID = payload.OperationID
		},
		"target": func(payload *workflow.EffectPayloadFieldsV2, mechanics *exactPaidA1MechanicsObservationV1) {
			payload.TargetAggregateID = "journal.replay.other"
			mechanics.TargetAggregateID = payload.TargetAggregateID
		},
		"expected and next versions": func(payload *workflow.EffectPayloadFieldsV2, mechanics *exactPaidA1MechanicsObservationV1) {
			payload.ExpectedAggregateVersion = 17
			payload.NextAggregateVersion = 18
			mechanics.ExpectedAggregateVersion = payload.ExpectedAggregateVersion
			mechanics.NextAggregateVersion = payload.NextAggregateVersion
		},
		"expected state": func(payload *workflow.EffectPayloadFieldsV2, mechanics *exactPaidA1MechanicsObservationV1) {
			payload.ExpectedAggregateStateSHA256 = strings.Repeat("3", 64)
			mechanics.ExpectedAggregateStateSHA256 = payload.ExpectedAggregateStateSHA256
		},
		"next state": func(payload *workflow.EffectPayloadFieldsV2, mechanics *exactPaidA1MechanicsObservationV1) {
			payload.NextAggregateStateSHA256 = strings.Repeat("4", 64)
			mechanics.NextAggregateStateSHA256 = payload.NextAggregateStateSHA256
		},
	}
	for name, mutate := range parityCases {
		t.Run(name, func(t *testing.T) {
			replayFields, err := baseline.payload.FieldsV2()
			if err != nil {
				t.Fatal(err)
			}
			replayMechanics := baseline.mechanics
			mutate(&replayFields, &replayMechanics)
			replayPayload, err := workflow.NewEffectPayloadV2(replayFields)
			if err != nil {
				t.Fatal(err)
			}
			if err = validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(
				baseline.handle, baseline.durable, replayPayload, replayMechanics,
			); err != nil {
				t.Fatalf("independently valid replay fixture is invalid: %v", err)
			}
			if err = validateV28ExactPaidOwnerDerivedPayloadCandidateA1FreshReplayParityV1(
				baseline.handle, baseline.durable,
				baseline.payload, baseline.mechanics,
				replayPayload, replayMechanics,
			); !errors.Is(err, errExactPaidOwnerDerivedPayloadConformanceCandidateA1V1) {
				t.Fatalf("fresh/replay mechanics drift accepted: %v", err)
			}
		})
	}

	if !errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) {
		t.Fatal("fresh/replay parity oracle incorrectly approved an owner-derived source")
	}
	if !errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) {
		t.Fatal("fresh/replay parity oracle incorrectly approved a provisioner")
	}
}

func TestExactPaidOwnerDerivedPayloadCandidateA1ConformanceHasNoAuthoritySurfaceV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_owner_derived_payload_conformance_candidate_a1_test.go")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	validatorStart := strings.Index(source, "func validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1(")
	validatorEnd := strings.Index(source, "func exactPaidA1ConstantStringV1(")
	if validatorStart < 0 || validatorEnd <= validatorStart {
		t.Fatal("A1 conformance validator body is unavailable")
	}
	validatorSource := source[validatorStart:validatorEnd]
	for _, forbidden := range []string{
		"NewEffectPayloadV2", "newExactPaidProtectedInvoiceLocatorV1", "newExactPaidProtectedEffectEnvelopeV1",
		"database/sql", "pgx", "context.Context", "SELECT ", "INSERT ", "UPDATE ", "DELETE ",
	} {
		if strings.Contains(validatorSource, forbidden) {
			t.Fatalf("A1 conformance oracle acquired authority surface: %q", forbidden)
		}
	}
	for _, directory := range []string{"cmd", "migrations", "internal"} {
		err = filepath.Walk(filepath.Join(root, directory), func(candidate string, info os.FileInfo, walkErr error) error {
			if walkErr != nil || info.IsDir() || !strings.HasSuffix(candidate, ".go") || strings.HasSuffix(candidate, "_test.go") {
				return walkErr
			}
			candidateRaw, readErr := os.ReadFile(candidate)
			if readErr != nil {
				return readErr
			}
			if strings.Contains(string(candidateRaw), "validateV28ExactPaidOwnerDerivedPayloadCandidateA1V1") {
				t.Fatalf("A1 conformance oracle gained a non-test consumer: %s", candidate)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func exactPaidA1ConformanceFixture(t *testing.T, intentID, effectID string) exactPaidA1ConformanceFixtureV1 {
	t.Helper()
	evidenceRaw, err := exactresult.CanonicalPrepareEvidenceV2(exactresult.PrepareEvidenceV2{
		Schema: exactresult.PrepareEvidenceSchemaV2, CurrentEpoch: 41,
		CurrentFloorSHA256: exactPaidA1DigestV1([]byte("floor-41")), NextEpoch: 42,
		NextFloorSHA256: exactPaidA1DigestV1([]byte("floor-42")), HandoffReceiptSHA256: exactPaidA1DigestV1([]byte("handoff")),
		PendingStateSHA256: exactPaidA1DigestV1([]byte("pending")), TransitionOperation: "commit-bundle",
	})
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, err := exactresult.CanonicalRequestV2(exactresult.RequestV2{
		Schema: exactresult.RequestSchemaV2, RequestID: "operation.candidate.a1", IdempotencyKey: "idem.candidate.a1",
		Operation: exactresult.OperationPrepare, StateNamespace: "floor.primary",
		PrincipalBindingSHA256: exactPaidA1DigestV1([]byte("principal")), ExpectedStateSequence: 41,
		ExpectedCheckpointSHA256: exactPaidA1DigestV1([]byte("checkpoint")), ExpectedPendingPrepareSHA256: strings.Repeat("0", 64),
		EvidenceSchema: exactresult.PrepareEvidenceSchemaV2, EvidenceSHA256: exactPaidA1DigestV1(evidenceRaw), Evidence: json.RawMessage(evidenceRaw),
	})
	if err != nil {
		t.Fatal(err)
	}
	mutationSHA, err := exactresult.MutationRequestSHA256(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	documentRaw, err := json.Marshal(exactPaidA1DurableIntentDocumentFixtureV1{
		Schema: intent.IntentSchemaV2, Phase: intent.IntentPhaseResolveOnlyV2,
		IntentID: intentID, EffectID: effectID, PrincipalID: "principal.candidate",
		StateNamespace: "floor.primary", Operation: exactresult.OperationPrepare, IdempotencyKey: "idem.candidate.a1",
		MutationRequestSHA256: mutationSHA, MutationRequestBase64: base64.RawURLEncoding.EncodeToString(requestRaw),
		WitnessEndpointManifestSHA256: strings.Repeat("f", 64), WitnessPolicyRevision: 19,
	})
	if err != nil {
		t.Fatal(err)
	}
	durable, err := intent.ParseCanonicalDurableIntentV2(documentRaw)
	if err != nil {
		t.Fatal(err)
	}
	durableSHA, err := durable.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	handle, err := workflow.NewEffectHandleV2("root.finality.primary", effectID)
	if err != nil {
		t.Fatal(err)
	}
	mechanics := exactPaidA1MechanicsObservationV1{
		EffectID: effectID, IntentID: intentID,
		OperationID: "operation.candidate.a1", TargetAggregateID: "journal.finality.primary",
		ExpectedAggregateVersion: 7, ExpectedAggregateStateSHA256: strings.Repeat("1", 64),
		NextAggregateVersion: 8, NextAggregateStateSHA256: strings.Repeat("2", 64), Active: true,
	}
	payload, err := workflow.NewEffectPayloadV2(workflow.EffectPayloadFieldsV2{
		Schema: workflow.EffectPayloadSchemaV2, BusinessRootID: "root.finality.primary",
		EffectID: effectID, IntentID: intentID, DurableIntentSHA256: durableSHA,
		MutationRequestSHA256: mutationSHA, OperationID: mechanics.OperationID, OperationKind: workflow.EffectOperationV2,
		TargetAggregateID: mechanics.TargetAggregateID, ExpectedAggregateVersion: mechanics.ExpectedAggregateVersion,
		ExpectedAggregateStateSHA256: mechanics.ExpectedAggregateStateSHA256, NextAggregateVersion: mechanics.NextAggregateVersion,
		NextAggregateStateSHA256: mechanics.NextAggregateStateSHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	return exactPaidA1ConformanceFixtureV1{handle: handle, durable: durable, payload: payload, mechanics: mechanics}
}

func exactPaidA1DigestV1(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
