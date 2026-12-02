package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"strings"
	"testing"

	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

func TestExactPaidProductionOwnerMechanicsMatchesFrozenA35V1(t *testing.T) {
	fixture := exactPaidA1ConformanceFixture(t, "intent.production.mechanics", strings.Repeat("e", 64))
	payload, mechanics, err := buildExactPaidOwnerPayloadV1(fixture.handle, fixture.durable)
	candidatePayload, candidate, candidateErr := buildExactPaidOwnerDerivedPayloadCandidateA35V1(fixture.handle, fixture.durable)
	raw, rawErr := payload.CanonicalCopyV2()
	candidateRaw, candidateRawErr := candidatePayload.CanonicalCopyV2()
	if err != nil || candidateErr != nil || rawErr != nil || candidateRawErr != nil || string(raw) != string(candidateRaw) ||
		mechanics.operationID != candidate.OperationID || mechanics.targetAggregateID != candidate.TargetAggregateID ||
		mechanics.expectedAggregateVersion != candidate.ExpectedAggregateVersion ||
		mechanics.expectedAggregateStateSHA256 != candidate.ExpectedAggregateStateSHA256 ||
		mechanics.nextAggregateVersion != candidate.NextAggregateVersion ||
		mechanics.nextAggregateStateSHA256 != candidate.NextAggregateStateSHA256 {
		t.Fatalf("production mechanics diverged from A35: errors=%v/%v/%v/%v", err, candidateErr, rawErr, candidateRawErr)
	}
	replayPayload, replay, err := buildExactPaidOwnerPayloadV1(fixture.handle, fixture.durable)
	replayRaw, replayRawErr := replayPayload.CanonicalCopyV2()
	if err != nil || replayRawErr != nil || string(raw) != string(replayRaw) || !sameExactPaidOwnerMechanicsV1(mechanics, replay) {
		t.Fatalf("fresh/replay mechanics diverged: err=%v raw=%v", err, replayRawErr)
	}
}

func TestExactPaidProductionOwnerMechanicsRejectsCrossEffectV1(t *testing.T) {
	fixture := exactPaidA1ConformanceFixture(t, "intent.production.mechanics", strings.Repeat("e", 64))
	other := exactPaidA1ConformanceFixture(t, "intent.production.other", strings.Repeat("d", 64))
	if _, err := deriveExactPaidOwnerMechanicsV1(fixture.handle, other.durable); !errors.Is(err, errExactPaidOwnerMechanicsV1) {
		t.Fatalf("cross-effect durable intent accepted: %v", err)
	}
	otherRoot, err := workflow.NewEffectHandleV2("root.other.production", strings.Repeat("e", 64))
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := deriveExactPaidOwnerMechanicsV1(fixture.handle, fixture.durable)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := deriveExactPaidOwnerMechanicsV1(otherRoot, fixture.durable)
	if err != nil {
		t.Fatal(err)
	}
	if baseline.expectedAggregateStateSHA256 == changed.expectedAggregateStateSHA256 ||
		baseline.nextAggregateStateSHA256 == changed.nextAggregateStateSHA256 {
		t.Fatal("business-root splice preserved production mechanics digests")
	}
}
