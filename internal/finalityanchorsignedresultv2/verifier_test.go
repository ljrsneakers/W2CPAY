package finalityanchorsignedresultv2

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

type signedResultFixtureV2 struct {
	now                 time.Time
	keys                []ed25519.PrivateKey
	trust               finalityflooranchor.TrustV1
	trustRaw            []byte
	trustPin            string
	current             finalityflooranchor.CheckpointV1
	currentRaw          []byte
	prepare             finalityflooranchor.PrepareV1
	prepareRaw          []byte
	prepareEvidence     finalityanchorexactresultv2.PrepareEvidenceV2
	prepareRequest      finalityanchorexactresultv2.RequestV2
	prepareRequestRaw   []byte
	prepareResponse     finalityanchorexactresultv2.ResponseV2
	prepareResponseRaw  []byte
	prepareReceipt      SignedResultReceiptV2
	prepareReceiptRaw   []byte
	prepareAudience     AudienceV2
	next                finalityflooranchor.CheckpointV1
	nextRaw             []byte
	finalizeEvidence    finalityanchorexactresultv2.FinalizeEvidenceV2
	finalizeRequest     finalityanchorexactresultv2.RequestV2
	finalizeRequestRaw  []byte
	finalizeResponse    finalityanchorexactresultv2.ResponseV2
	finalizeResponseRaw []byte
	finalizeReceipt     SignedResultReceiptV2
	finalizeReceiptRaw  []byte
	finalizeAudience    AudienceV2
}

func TestSigningPreimageGoldenV2(t *testing.T) {
	receipt := minimalReceiptV2()
	preimage, err := SigningPreimageV2(receipt)
	if err != nil {
		t.Fatal(err)
	}
	const unsigned = `{"schema":"w2cpay.finality-anchor-signed-result-receipt.v2","verification_policy_version":2,"witness_set_id":"witness.primary","anchor_trust_store_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","anchor_trust_sequence":7,"state_namespace":"floor.primary","principal_binding_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","authorization_generation":3,"request_id":"request.primary.prepare","idempotency_key":"idem.primary.prepare","mutation_operation":"prepare","transition_operation":"commit-bundle","mutation_request_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","request_evidence_schema":"w2cpay.finality-anchor-prepare-evidence.v2","request_evidence_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","artifact_type":"w2cpay.finality-floor-anchor-prepare.v1","artifact_sha256":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","before_state_sequence":7,"after_state_sequence":8,"before_current_checkpoint_sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","before_pending_prepare_sha256":"0000000000000000000000000000000000000000000000000000000000000000","before_pending_state_sha256":"0000000000000000000000000000000000000000000000000000000000000000","before_pending_transition_operation":"","after_current_checkpoint_sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","after_pending_prepare_sha256":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","after_pending_state_sha256":"1111111111111111111111111111111111111111111111111111111111111111","after_pending_transition_operation":"commit-bundle","completed_at":"2026-08-09T01:01:00.000000Z","signatures":[]}`
	want := append(append([]byte(ReceiptDomainV2), 0), []byte(unsigned)...)
	if !bytes.Equal(preimage, want) {
		t.Fatalf("signing ABI drift:\n%s", preimage)
	}
}

func TestPrepareAndFinalizeExactResultRoundTripV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	prepare, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
		fixture.trustPin, fixture.prepareAudience, fixture.now.Add(24*time.Hour),
	)
	if err != nil {
		t.Fatalf("historical prepare replay: %v", err)
	}
	claims, err := prepare.ClaimsV2()
	if err != nil || claims.MutationOperation != finalityanchorexactresultv2.OperationPrepare ||
		claims.ArtifactSHA256 != ordinarySHA256V2(fixture.prepareRaw) ||
		claims.BeforePendingStateSHA256 != zeroDigestV2 ||
		claims.AfterPendingStateSHA256 != fixture.prepareEvidence.PendingStateSHA256 ||
		claims.BeforePendingTransitionOperation != "" ||
		claims.AfterPendingTransitionOperation != fixture.prepareEvidence.TransitionOperation ||
		claims.MutationResponseSHA256 != ordinarySHA256V2(fixture.prepareResponseRaw) ||
		claims.VerifiedMinimumTrustSequence != fixture.prepareAudience.MinimumAnchorTrustSequence {
		t.Fatalf("prepare claims: %+v %v", claims, err)
	}
	artifact, err := prepare.ArtifactCopyV2()
	if err != nil || !bytes.Equal(artifact, fixture.prepareRaw) {
		t.Fatalf("prepare artifact: %v", err)
	}
	artifact[0] ^= 1
	second, err := prepare.ArtifactCopyV2()
	if err != nil || !bytes.Equal(second, fixture.prepareRaw) {
		t.Fatal("artifact accessor leaked mutable backing bytes")
	}

	finalized, err := VerifyFinalizeExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRaw, fixture.finalizeRequestRaw, fixture.finalizeResponseRaw, fixture.finalizeReceiptRaw,
		fixture.trustPin, fixture.finalizeAudience, fixture.now.Add(24*time.Hour),
	)
	if err != nil {
		t.Fatalf("historical finalize replay: %v", err)
	}
	claims, err = finalized.ClaimsV2()
	if err != nil || claims.MutationOperation != finalityanchorexactresultv2.OperationFinalize ||
		claims.ArtifactSHA256 != ordinarySHA256V2(fixture.nextRaw) ||
		claims.BeforePendingStateSHA256 != fixture.finalizeEvidence.PendingStateSHA256 ||
		claims.AfterPendingStateSHA256 != zeroDigestV2 ||
		claims.BeforePendingTransitionOperation != fixture.prepare.Operation ||
		claims.AfterPendingTransitionOperation != "" {
		t.Fatalf("finalize claims: %+v %v", claims, err)
	}
}

func TestReceiptEverySignedFieldAndAudienceBindingV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	other := ordinarySHA256V2([]byte("other"))
	tests := []struct {
		name string
		edit func(*SignedResultReceiptV2)
	}{
		{"witness-set", func(v *SignedResultReceiptV2) { v.WitnessSetID = "witness.other" }},
		{"trust-pin", func(v *SignedResultReceiptV2) { v.AnchorTrustStoreSHA256 = other }},
		{"trust-sequence", func(v *SignedResultReceiptV2) { v.AnchorTrustSequence++ }},
		{"namespace", func(v *SignedResultReceiptV2) { v.StateNamespace = "floor.other" }},
		{"principal", func(v *SignedResultReceiptV2) { v.PrincipalBindingSHA256 = other }},
		{"authorization", func(v *SignedResultReceiptV2) { v.AuthorizationGeneration++ }},
		{"request-id", func(v *SignedResultReceiptV2) { v.RequestID = "request.other.prepare" }},
		{"idempotency", func(v *SignedResultReceiptV2) { v.IdempotencyKey = "idem.other.prepare" }},
		{"transition-operation", func(v *SignedResultReceiptV2) {
			v.TransitionOperation = "commit-rotation"
			v.AfterPendingTransitionOperation = "commit-rotation"
		}},
		{"request-digest", func(v *SignedResultReceiptV2) { v.MutationRequestSHA256 = other }},
		{"evidence-schema", func(v *SignedResultReceiptV2) {
			v.RequestEvidenceSchema = finalityanchorexactresultv2.FinalizeEvidenceSchemaV2
		}},
		{"evidence-digest", func(v *SignedResultReceiptV2) { v.RequestEvidenceSHA256 = other }},
		{"before-sequence", func(v *SignedResultReceiptV2) { v.BeforeStateSequence++; v.AfterStateSequence++ }},
		{"before-checkpoint", func(v *SignedResultReceiptV2) {
			v.BeforeCurrentCheckpointSHA256 = other
			v.AfterCurrentCheckpointSHA256 = other
		}},
		{"after-pending-state", func(v *SignedResultReceiptV2) { v.AfterPendingStateSHA256 = other }},
		{"completed-at", func(v *SignedResultReceiptV2) { v.CompletedAt = formatTimeV2(fixture.now.Add(-5 * time.Minute)) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			receipt := fixture.prepareReceipt
			test.edit(&receipt)
			receipt = signReceiptV2(t, receipt, fixture.keys)
			raw := mustReceiptV2(t, receipt)
			if _, err := VerifyPrepareExactResultV2(
				fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, raw,
				fixture.trustPin, fixture.prepareAudience, fixture.now,
			); err == nil {
				t.Fatal("mutated signed receipt accepted")
			}
		})
	}

	audience := fixture.prepareAudience
	audience.PrincipalBindingSHA256 = other
	if _, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
		fixture.trustPin, audience, fixture.now,
	); ClassOf(err) != FailureBinding {
		t.Fatalf("cross-principal response transplant: %v", err)
	}

	for name, edit := range map[string]func(*finalityanchorexactresultv2.RequestV2){
		"namespace": func(request *finalityanchorexactresultv2.RequestV2) { request.StateNamespace = "floor.other" },
		"principal": func(request *finalityanchorexactresultv2.RequestV2) { request.PrincipalBindingSHA256 = other },
	} {
		t.Run("request-"+name+"-cannot-bypass-audience", func(t *testing.T) {
			request := fixture.prepareRequest
			request.Evidence = append(json.RawMessage(nil), fixture.prepareRequest.Evidence...)
			edit(&request)
			requestRaw := mustRequestV2(t, request)
			requestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
			if err != nil {
				t.Fatal(err)
			}
			response := fixture.prepareResponse
			response.MutationRequestSHA256 = requestDigest
			responseRaw := mustResponseV2(t, response)
			receipt := fixture.prepareReceipt
			receipt.MutationRequestSHA256 = requestDigest
			receipt = signReceiptV2(t, receipt, fixture.keys)
			if _, err := VerifyPrepareExactResultV2(
				fixture.trustRaw, fixture.currentRaw, requestRaw, responseRaw, mustReceiptV2(t, receipt),
				fixture.trustPin, fixture.prepareAudience, fixture.now,
			); ClassOf(err) != FailureBinding {
				t.Fatalf("request context bypassed receipt/audience binding: %v", err)
			}
		})
	}

	sequenceRequest := fixture.prepareRequest
	sequenceRequest.Evidence = append(json.RawMessage(nil), fixture.prepareRequest.Evidence...)
	sequenceRequest.ExpectedStateSequence--
	sequenceRequestRaw := mustRequestV2(t, sequenceRequest)
	sequenceDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(sequenceRequestRaw)
	if err != nil {
		t.Fatal(err)
	}
	sequenceResponse := fixture.prepareResponse
	sequenceResponse.MutationRequestSHA256 = sequenceDigest
	sequenceResponse.WitnessStateSequence--
	sequenceReceipt := fixture.prepareReceipt
	sequenceReceipt.MutationRequestSHA256 = sequenceDigest
	sequenceReceipt.BeforeStateSequence--
	sequenceReceipt.AfterStateSequence--
	sequenceReceipt = signReceiptV2(t, sequenceReceipt, fixture.keys)
	if _, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, sequenceRequestRaw, mustResponseV2(t, sequenceResponse), mustReceiptV2(t, sequenceReceipt),
		fixture.trustPin, fixture.prepareAudience, fixture.now,
	); ClassOf(err) != FailureBinding {
		t.Fatalf("request sequence bypassed protected audience: %v", err)
	}

	pendingReceipt := fixture.finalizeReceipt
	pendingReceipt.BeforePendingPrepareSHA256 = other
	pendingReceipt = signReceiptV2(t, pendingReceipt, fixture.keys)
	if _, err := VerifyFinalizeExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRaw, fixture.finalizeRequestRaw, fixture.finalizeResponseRaw, mustReceiptV2(t, pendingReceipt),
		fixture.trustPin, fixture.finalizeAudience, fixture.now,
	); ClassOf(err) != FailureBinding {
		t.Fatalf("receipt pending digest bypassed request/audience: %v", err)
	}
}

func TestAnotherLegalArtifactCannotBeMixedV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	otherFloor := ordinarySHA256V2([]byte("other-next-floor"))
	otherPrepare := fixture.prepare
	otherPrepare.NextFloorSHA256 = otherFloor
	otherPrepare.Nonce = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	otherPrepare = signPrepareV2(t, otherPrepare, fixture.keys)
	otherPrepareRaw := mustPrepareV2(t, otherPrepare)
	otherPrepareDigest := ordinarySHA256V2(otherPrepareRaw)
	response := fixture.prepareResponse
	response.ArtifactSHA256 = otherPrepareDigest
	response.ArtifactBase64 = base64.RawURLEncoding.EncodeToString(otherPrepareRaw)
	response.PendingPrepareSHA256 = otherPrepareDigest
	responseRaw := mustResponseV2(t, response)
	receipt := fixture.prepareReceipt
	receipt.ArtifactSHA256 = otherPrepareDigest
	receipt.AfterPendingPrepareSHA256 = otherPrepareDigest
	receipt = signReceiptV2(t, receipt, fixture.keys)
	if _, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, responseRaw, mustReceiptV2(t, receipt),
		fixture.trustPin, fixture.prepareAudience, fixture.now,
	); err == nil {
		t.Fatal("different threshold-signed Prepare escaped request-evidence binding")
	}

	otherCheckpoint := fixture.next
	otherCheckpoint.PrepareSHA256 = ordinarySHA256V2([]byte("other-prepare"))
	otherCheckpoint = signCheckpointV2(t, otherCheckpoint, fixture.keys)
	otherCheckpointRaw := mustCheckpointV2(t, otherCheckpoint)
	otherCheckpointDigest := ordinarySHA256V2(otherCheckpointRaw)
	finalResponse := fixture.finalizeResponse
	finalResponse.ArtifactSHA256 = otherCheckpointDigest
	finalResponse.ArtifactBase64 = base64.RawURLEncoding.EncodeToString(otherCheckpointRaw)
	finalResponse.CurrentCheckpointSHA256 = otherCheckpointDigest
	finalResponseRaw := mustResponseV2(t, finalResponse)
	finalReceipt := fixture.finalizeReceipt
	finalReceipt.ArtifactSHA256 = otherCheckpointDigest
	finalReceipt.AfterCurrentCheckpointSHA256 = otherCheckpointDigest
	finalReceipt = signReceiptV2(t, finalReceipt, fixture.keys)
	if _, err := VerifyFinalizeExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRaw, fixture.finalizeRequestRaw, finalResponseRaw, mustReceiptV2(t, finalReceipt),
		fixture.trustPin, fixture.finalizeAudience, fixture.now,
	); err == nil {
		t.Fatal("different threshold-signed Checkpoint escaped exact Prepare binding")
	}
}

func TestPendingStateCannotBeCallerSelfProvenV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	otherPending := ordinarySHA256V2([]byte("caller-selected-pending-state"))

	prepareEvidence := fixture.prepareEvidence
	prepareEvidence.PendingStateSHA256 = otherPending
	prepareEvidenceRaw := mustPrepareEvidenceV2(t, prepareEvidence)
	prepareRequest := fixture.prepareRequest
	prepareRequest.Evidence = append(json.RawMessage(nil), prepareEvidenceRaw...)
	prepareRequest.EvidenceSHA256 = ordinarySHA256V2(prepareEvidenceRaw)
	prepareRequestRaw := mustRequestV2(t, prepareRequest)
	prepareRequestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(prepareRequestRaw)
	if err != nil {
		t.Fatal(err)
	}
	prepareResponse := fixture.prepareResponse
	prepareResponse.MutationRequestSHA256 = prepareRequestDigest
	prepareReceipt := fixture.prepareReceipt
	prepareReceipt.MutationRequestSHA256 = prepareRequestDigest
	prepareReceipt.RequestEvidenceSHA256 = prepareRequest.EvidenceSHA256
	prepareReceipt.AfterPendingStateSHA256 = otherPending
	prepareReceipt = signReceiptV2(t, prepareReceipt, fixture.keys)
	if _, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, prepareRequestRaw, mustResponseV2(t, prepareResponse), mustReceiptV2(t, prepareReceipt),
		fixture.trustPin, fixture.prepareAudience, fixture.now,
	); ClassOf(err) != FailureBinding {
		t.Fatalf("Prepare caller-selected pending state escaped protected Audience: %v", err)
	}

	finalizeEvidence := fixture.finalizeEvidence
	finalizeEvidence.PendingStateSHA256 = otherPending
	finalizeEvidenceRaw := mustFinalizeEvidenceV2(t, finalizeEvidence)
	finalizeRequest := fixture.finalizeRequest
	finalizeRequest.Evidence = append(json.RawMessage(nil), finalizeEvidenceRaw...)
	finalizeRequest.EvidenceSHA256 = ordinarySHA256V2(finalizeEvidenceRaw)
	finalizeRequestRaw := mustRequestV2(t, finalizeRequest)
	finalizeRequestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(finalizeRequestRaw)
	if err != nil {
		t.Fatal(err)
	}
	finalizeResponse := fixture.finalizeResponse
	finalizeResponse.MutationRequestSHA256 = finalizeRequestDigest
	finalizeReceipt := fixture.finalizeReceipt
	finalizeReceipt.MutationRequestSHA256 = finalizeRequestDigest
	finalizeReceipt.RequestEvidenceSHA256 = finalizeRequest.EvidenceSHA256
	finalizeReceipt.BeforePendingStateSHA256 = otherPending
	finalizeReceipt = signReceiptV2(t, finalizeReceipt, fixture.keys)
	if _, err := VerifyFinalizeExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRaw, finalizeRequestRaw, mustResponseV2(t, finalizeResponse), mustReceiptV2(t, finalizeReceipt),
		fixture.trustPin, fixture.finalizeAudience, fixture.now,
	); ClassOf(err) != FailureBinding {
		t.Fatalf("Finalize caller-selected pending state escaped protected Audience: %v", err)
	}
}

func TestThresholdTrustTimeAndSealFailuresV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	oneSignature := fixture.prepareReceipt
	oneSignature.Signatures = append([]SignedResultReceiptSignatureV2(nil), oneSignature.Signatures[:1]...)
	if _, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, mustReceiptV2(t, oneSignature),
		fixture.trustPin, fixture.prepareAudience, fixture.now,
	); ClassOf(err) != FailureSignature {
		t.Fatalf("threshold class: %v", err)
	}
	if _, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
		ordinarySHA256V2([]byte("wrong-trust")), fixture.prepareAudience, fixture.now,
	); ClassOf(err) != FailureTrust {
		t.Fatalf("trust pin class: %v", err)
	}
	advancedTrustFloor := fixture.prepareAudience
	advancedTrustFloor.MinimumAnchorTrustSequence = fixture.trust.Sequence + 1
	if _, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
		fixture.trustPin, advancedTrustFloor, fixture.now,
	); ClassOf(err) != FailureBinding {
		t.Fatalf("protected trust sequence floor class: %v", err)
	}
	if _, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
		fixture.trustPin, fixture.prepareAudience, fixture.now.Add(-10*time.Minute),
	); ClassOf(err) != FailureTime {
		t.Fatalf("future completion class: %v", err)
	}
	expiredTrustReceipt := fixture.prepareReceipt
	expiredTrustReceipt.CompletedAt = formatTimeV2(fixture.now.Add(3 * time.Hour))
	expiredTrustReceipt = signReceiptV2(t, expiredTrustReceipt, fixture.keys)
	if _, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, mustReceiptV2(t, expiredTrustReceipt),
		fixture.trustPin, fixture.prepareAudience, fixture.now.Add(4*time.Hour),
	); ClassOf(err) != FailureTrust {
		t.Fatalf("inactive trust snapshot class: %v", err)
	}
	verified, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
		fixture.trustPin, fixture.prepareAudience, fixture.now,
	)
	if err != nil {
		t.Fatal(err)
	}
	verified.binding.claims.RequestID = "tampered.request"
	if _, err = verified.ClaimsV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("seal tamper class: %v", err)
	}
	if _, err = (VerifiedExactResultV2{}).ArtifactCopyV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("zero sealed value: %v", err)
	}
}

func TestCurrentAdmissionPrepareAndFinalizeEndExclusiveV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	prepareExpires, ok := parseTimeV2(fixture.prepare.ExpiresAt)
	if !ok {
		t.Fatal("invalid Prepare expiry fixture")
	}
	beforeExpiry := prepareExpires.Add(-time.Microsecond)
	afterExpiry := prepareExpires.Add(time.Microsecond)

	prepareVerified, err := VerifyPrepareExactResultAtAdmissionV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
		fixture.trustPin, fixture.prepareAudience, beforeExpiry,
	)
	if err != nil {
		t.Fatalf("Prepare admission immediately before expiry: %v", err)
	}
	assertValidThroughV2(t, prepareVerified, fixture.prepare.ExpiresAt)
	finalizeVerified, err := VerifyFinalizeExactResultAtAdmissionV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRaw, fixture.finalizeRequestRaw, fixture.finalizeResponseRaw, fixture.finalizeReceiptRaw,
		fixture.trustPin, fixture.finalizeAudience, beforeExpiry,
	)
	if err != nil {
		t.Fatalf("Finalize admission immediately before retained Prepare expiry: %v", err)
	}
	assertValidThroughV2(t, finalizeVerified, fixture.prepare.ExpiresAt)

	for name, admissionNow := range map[string]time.Time{
		"exact-expiry": prepareExpires,
		"after-expiry": afterExpiry,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyPrepareExactResultAtAdmissionV2(
				fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
				fixture.trustPin, fixture.prepareAudience, admissionNow,
			); ClassOf(err) != FailureTime {
				t.Fatalf("Prepare current admission crossed expiry: %v", err)
			}
			if _, err := VerifyFinalizeExactResultAtAdmissionV2(
				fixture.trustRaw, fixture.currentRaw, fixture.prepareRaw, fixture.finalizeRequestRaw, fixture.finalizeResponseRaw, fixture.finalizeReceiptRaw,
				fixture.trustPin, fixture.finalizeAudience, admissionNow,
			); ClassOf(err) != FailureTime {
				t.Fatalf("Finalize current admission crossed retained Prepare expiry: %v", err)
			}
		})
	}

	if _, err := VerifyPrepareExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
		fixture.trustPin, fixture.prepareAudience, afterExpiry,
	); err != nil {
		t.Fatalf("historical Prepare replay changed after expiry: %v", err)
	}
	if _, err := VerifyFinalizeExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRaw, fixture.finalizeRequestRaw, fixture.finalizeResponseRaw, fixture.finalizeReceiptRaw,
		fixture.trustPin, fixture.finalizeAudience, afterExpiry,
	); err != nil {
		t.Fatalf("historical Finalize replay changed after expiry: %v", err)
	}

	completedAt, ok := parseTimeV2(fixture.prepareReceipt.CompletedAt)
	if !ok {
		t.Fatal("invalid receipt completion fixture")
	}
	if _, err := VerifyPrepareExactResultAtAdmissionV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
		fixture.trustPin, fixture.prepareAudience, completedAt.Add(-time.Microsecond),
	); ClassOf(err) != FailureTime {
		t.Fatalf("future receipt completion admitted: %v", err)
	}
	if _, err := VerifyPrepareExactResultAtAdmissionV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
		fixture.trustPin, fixture.prepareAudience, time.Time{},
	); ClassOf(err) != FailureTime {
		t.Fatalf("zero authoritative admission time accepted: %v", err)
	}
}

func TestCurrentAdmissionTrustAndSigningKeyEndExclusiveV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	expiresAt := fixture.now.Add(10 * time.Second)
	beforeExpiry := expiresAt.Add(-time.Microsecond)
	afterExpiry := expiresAt.Add(time.Microsecond)

	t.Run("trust", func(t *testing.T) {
		trust := fixture.trust
		trust.Keys = append([]finalityflooranchor.WitnessKeyV1(nil), fixture.trust.Keys...)
		trust.ExpiresAt = formatTimeV2(expiresAt)
		for index := range trust.Keys {
			trust.Keys[index].ExpiresAt = trust.ExpiresAt
		}
		trustRaw, err := finalityflooranchor.CanonicalTrustV1(trust)
		if err != nil {
			t.Fatal(err)
		}
		trustPin := ordinarySHA256V2(trustRaw)
		receipt := fixture.prepareReceipt
		receipt.AnchorTrustStoreSHA256 = trustPin
		receipt = signReceiptV2(t, receipt, fixture.keys)
		receiptRaw := mustReceiptV2(t, receipt)

		verified, err := VerifyPrepareExactResultAtAdmissionV2(
			trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, receiptRaw,
			trustPin, fixture.prepareAudience, beforeExpiry,
		)
		if err != nil {
			t.Fatalf("Trust immediately before expiry: %v", err)
		}
		assertValidThroughV2(t, verified, trust.ExpiresAt)
		if _, err := VerifyPrepareExactResultAtAdmissionV2(
			trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, receiptRaw,
			trustPin, fixture.prepareAudience, expiresAt,
		); ClassOf(err) != FailureTrust {
			t.Fatalf("Trust exact-expiry admission: %v", err)
		}
		if _, err := VerifyPrepareExactResultV2(
			trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, receiptRaw,
			trustPin, fixture.prepareAudience, afterExpiry,
		); err != nil {
			t.Fatalf("historical replay changed after Trust expiry: %v", err)
		}
	})

	t.Run("signed-result-key", func(t *testing.T) {
		trust := fixture.trust
		trust.Keys = append([]finalityflooranchor.WitnessKeyV1(nil), fixture.trust.Keys...)
		trust.Keys[2].ExpiresAt = formatTimeV2(expiresAt)
		trustRaw, err := finalityflooranchor.CanonicalTrustV1(trust)
		if err != nil {
			t.Fatal(err)
		}
		trustPin := ordinarySHA256V2(trustRaw)
		receipt := fixture.prepareReceipt
		receipt.AnchorTrustStoreSHA256 = trustPin
		receipt = signReceiptWithKeyIndexesV2(t, receipt, fixture.keys, []int{0, 2})
		receiptRaw := mustReceiptV2(t, receipt)

		verified, err := VerifyPrepareExactResultAtAdmissionV2(
			trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, receiptRaw,
			trustPin, fixture.prepareAudience, beforeExpiry,
		)
		if err != nil {
			t.Fatalf("signed-result key immediately before expiry: %v", err)
		}
		assertValidThroughV2(t, verified, trust.Keys[2].ExpiresAt)
		if _, err := VerifyPrepareExactResultAtAdmissionV2(
			trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, receiptRaw,
			trustPin, fixture.prepareAudience, expiresAt,
		); ClassOf(err) != FailureSignature {
			t.Fatalf("signed-result key exact-expiry admission: %v", err)
		}
	})

	t.Run("anchor-key", func(t *testing.T) {
		trust := fixture.trust
		trust.Keys = append([]finalityflooranchor.WitnessKeyV1(nil), fixture.trust.Keys...)
		trust.Keys[0].ExpiresAt = formatTimeV2(expiresAt)
		trustRaw, err := finalityflooranchor.CanonicalTrustV1(trust)
		if err != nil {
			t.Fatal(err)
		}
		trustPin := ordinarySHA256V2(trustRaw)
		receipt := fixture.prepareReceipt
		receipt.AnchorTrustStoreSHA256 = trustPin
		receipt = signReceiptWithKeyIndexesV2(t, receipt, fixture.keys, []int{1, 2})
		receiptRaw := mustReceiptV2(t, receipt)

		verified, err := VerifyPrepareExactResultAtAdmissionV2(
			trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, receiptRaw,
			trustPin, fixture.prepareAudience, beforeExpiry,
		)
		if err != nil {
			t.Fatalf("anchor key immediately before expiry: %v", err)
		}
		assertValidThroughV2(t, verified, trust.Keys[0].ExpiresAt)
		if _, err := VerifyPrepareExactResultAtAdmissionV2(
			trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, receiptRaw,
			trustPin, fixture.prepareAudience, expiresAt,
		); ClassOf(err) != FailureSignature {
			t.Fatalf("anchor key exact-expiry admission: %v", err)
		}
	})
}

func TestCurrentAdmissionFinalCheckpointEndExclusiveV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	expiresAt := fixture.now.Add(10 * time.Second)
	next := fixture.next
	next.ExpiresAt = formatTimeV2(expiresAt)
	next = signCheckpointV2(t, next, fixture.keys)
	nextRaw := mustCheckpointV2(t, next)
	nextDigest := ordinarySHA256V2(nextRaw)

	response := fixture.finalizeResponse
	response.ArtifactSHA256 = nextDigest
	response.ArtifactBase64 = base64.RawURLEncoding.EncodeToString(nextRaw)
	response.CurrentCheckpointSHA256 = nextDigest
	responseRaw := mustResponseV2(t, response)
	receipt := fixture.finalizeReceipt
	receipt.ArtifactSHA256 = nextDigest
	receipt.AfterCurrentCheckpointSHA256 = nextDigest
	receipt = signReceiptV2(t, receipt, fixture.keys)
	receiptRaw := mustReceiptV2(t, receipt)

	verified, err := VerifyFinalizeExactResultAtAdmissionV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRaw, fixture.finalizeRequestRaw, responseRaw, receiptRaw,
		fixture.trustPin, fixture.finalizeAudience, expiresAt.Add(-time.Microsecond),
	)
	if err != nil {
		t.Fatalf("next Checkpoint immediately before expiry: %v", err)
	}
	assertValidThroughV2(t, verified, next.ExpiresAt)
	if _, err := VerifyFinalizeExactResultAtAdmissionV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRaw, fixture.finalizeRequestRaw, responseRaw, receiptRaw,
		fixture.trustPin, fixture.finalizeAudience, expiresAt,
	); ClassOf(err) != FailureTime {
		t.Fatalf("next Checkpoint exact-expiry admission: %v", err)
	}
	if _, err := VerifyFinalizeExactResultV2(
		fixture.trustRaw, fixture.currentRaw, fixture.prepareRaw, fixture.finalizeRequestRaw, responseRaw, receiptRaw,
		fixture.trustPin, fixture.finalizeAudience, expiresAt.Add(time.Microsecond),
	); err != nil {
		t.Fatalf("historical Finalize replay changed after next Checkpoint expiry: %v", err)
	}
}

func TestAdmissionValidThroughCurrentCheckpointAndUnusedKeyV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	t.Run("current checkpoint document", func(t *testing.T) {
		expiresAt := fixture.now.Add(10 * time.Second)
		current := fixture.current
		current.ExpiresAt = formatTimeV2(expiresAt)
		current = signCheckpointV2(t, current, fixture.keys)
		currentRaw := mustCheckpointV2(t, current)
		currentDigest := ordinarySHA256V2(currentRaw)

		request := fixture.prepareRequest
		request.ExpectedCheckpointSHA256 = currentDigest
		requestRaw := mustRequestV2(t, request)
		requestDigest, _ := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
		prepare := fixture.prepare
		prepare.CurrentCheckpointSHA256 = currentDigest
		prepare = signPrepareV2(t, prepare, fixture.keys)
		prepareRaw := mustPrepareV2(t, prepare)
		prepareDigest := ordinarySHA256V2(prepareRaw)
		response := fixture.prepareResponse
		response.MutationRequestSHA256 = requestDigest
		response.ArtifactSHA256 = prepareDigest
		response.ArtifactBase64 = base64.RawURLEncoding.EncodeToString(prepareRaw)
		response.CurrentCheckpointSHA256 = currentDigest
		response.PendingPrepareSHA256 = prepareDigest
		responseRaw := mustResponseV2(t, response)
		receipt := fixture.prepareReceipt
		receipt.MutationRequestSHA256 = requestDigest
		receipt.ArtifactSHA256 = prepareDigest
		receipt.BeforeCurrentCheckpointSHA256 = currentDigest
		receipt.AfterCurrentCheckpointSHA256 = currentDigest
		receipt.AfterPendingPrepareSHA256 = prepareDigest
		receipt = signReceiptV2(t, receipt, fixture.keys)
		receiptRaw := mustReceiptV2(t, receipt)
		audience := fixture.prepareAudience
		audience.BeforeCurrentCheckpointSHA256 = currentDigest

		verified, err := VerifyPrepareExactResultAtAdmissionV2(
			fixture.trustRaw, currentRaw, requestRaw, responseRaw, receiptRaw,
			fixture.trustPin, audience, fixture.now,
		)
		if err != nil {
			t.Fatal(err)
		}
		assertValidThroughV2(t, verified, current.ExpiresAt)
	})

	t.Run("unused trust key", func(t *testing.T) {
		trust := fixture.trust
		trust.Keys = append([]finalityflooranchor.WitnessKeyV1(nil), fixture.trust.Keys...)
		trust.Keys[2].ExpiresAt = formatTimeV2(fixture.now.Add(10 * time.Second))
		trustRaw, err := finalityflooranchor.CanonicalTrustV1(trust)
		if err != nil {
			t.Fatal(err)
		}
		trustPin := ordinarySHA256V2(trustRaw)
		receipt := fixture.prepareReceipt
		receipt.AnchorTrustStoreSHA256 = trustPin
		receipt = signReceiptV2(t, receipt, fixture.keys)
		receiptRaw := mustReceiptV2(t, receipt)
		verified, err := VerifyPrepareExactResultAtAdmissionV2(
			trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, receiptRaw,
			trustPin, fixture.prepareAudience, fixture.now,
		)
		if err != nil {
			t.Fatal(err)
		}
		assertValidThroughV2(t, verified, fixture.prepare.ExpiresAt)
	})
}

func assertValidThroughV2(t *testing.T, verified VerifiedExactResultV2, expected string) {
	t.Helper()
	claims, err := verified.ClaimsV2()
	if err != nil || claims.ValidThrough != expected {
		t.Fatalf("ValidThrough=%q want=%q err=%v", claims.ValidThrough, expected, err)
	}
}

func TestCanonicalEvidenceReceiptAndStateNegativesV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	for name, raw := range map[string][]byte{
		"empty":     nil,
		"unknown":   []byte(strings.Replace(string(fixture.prepareReceiptRaw), `"schema":`, `"unknown":1,"schema":`, 1)),
		"duplicate": []byte(strings.Replace(string(fixture.prepareReceiptRaw), `"schema":`, `"schema":"x","schema":`, 1)),
		"trailing":  append(append([]byte(nil), fixture.prepareReceiptRaw...), '\n'),
		"reordered": []byte(strings.Replace(string(fixture.prepareReceiptRaw), `"schema":"`+ReceiptSchemaV2+`","verification_policy_version":2`, `"verification_policy_version":2,"schema":"`+ReceiptSchemaV2+`"`, 1)),
		"oversize":  bytes.Repeat([]byte{'x'}, MaximumDocumentV2+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseCanonicalSignedResultReceiptV2(raw); ClassOf(err) != FailureCanonical {
				t.Fatalf("canonical class: %v", err)
			}
		})
	}
	bad := fixture.prepareReceipt
	bad.BeforeStateSequence = math.MaxUint64
	bad.AfterStateSequence = 0
	badRaw, _ := json.Marshal(bad)
	if _, err := ParseCanonicalSignedResultReceiptV2(badRaw); err == nil {
		t.Fatal("state sequence overflow accepted")
	}
	bad = fixture.prepareReceipt
	bad.BeforePendingPrepareSHA256 = ordinarySHA256V2([]byte("pending"))
	badRaw, _ = json.Marshal(bad)
	if _, err := ParseCanonicalSignedResultReceiptV2(badRaw); err == nil {
		t.Fatal("prepare with nonzero before-pending accepted")
	}

	prepareRaw := mustPrepareEvidenceV2(t, fixture.prepareEvidence)
	if parsed, err := finalityanchorexactresultv2.ParseCanonicalPrepareEvidenceV2(prepareRaw); err != nil || parsed.NextEpoch != fixture.prepareEvidence.NextEpoch {
		t.Fatalf("prepare evidence round trip: %+v %v", parsed, err)
	}
	finalizeRaw := mustFinalizeEvidenceV2(t, fixture.finalizeEvidence)
	if parsed, err := finalityanchorexactresultv2.ParseCanonicalFinalizeEvidenceV2(finalizeRaw); err != nil || parsed.ExpectedPrepareSHA256 != fixture.finalizeEvidence.ExpectedPrepareSHA256 {
		t.Fatalf("finalize evidence round trip: %+v %v", parsed, err)
	}
	if _, err := finalityanchorexactresultv2.ParseCanonicalPrepareEvidenceV2(append(prepareRaw, '\n')); err == nil {
		t.Fatal("noncanonical Prepare evidence accepted")
	}
	if _, err := finalityanchorexactresultv2.ParseCanonicalFinalizeEvidenceV2(append(finalizeRaw, '\n')); err == nil {
		t.Fatal("noncanonical Finalize evidence accepted")
	}
}

func TestReceiptStructuralFieldMutationMatrixV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	other := ordinarySHA256V2([]byte("other"))
	mutations := []struct {
		name string
		edit func(*SignedResultReceiptV2)
	}{
		{"schema", func(v *SignedResultReceiptV2) { v.Schema += ".x" }},
		{"policy", func(v *SignedResultReceiptV2) { v.VerificationPolicyVersion++ }},
		{"mutation-operation", func(v *SignedResultReceiptV2) { v.MutationOperation = finalityanchorexactresultv2.OperationFinalize }},
		{"artifact-type", func(v *SignedResultReceiptV2) { v.ArtifactType = finalityflooranchor.CheckpointSchemaV1 }},
		{"artifact-digest", func(v *SignedResultReceiptV2) { v.ArtifactSHA256 = other }},
		{"after-sequence", func(v *SignedResultReceiptV2) { v.AfterStateSequence++ }},
		{"after-checkpoint", func(v *SignedResultReceiptV2) { v.AfterCurrentCheckpointSHA256 = other }},
		{"after-pending", func(v *SignedResultReceiptV2) { v.AfterPendingPrepareSHA256 = other }},
		{"before-pending-state", func(v *SignedResultReceiptV2) { v.BeforePendingStateSHA256 = other }},
		{"before-pending-operation", func(v *SignedResultReceiptV2) { v.BeforePendingTransitionOperation = "commit-bundle" }},
		{"after-pending-state", func(v *SignedResultReceiptV2) { v.AfterPendingStateSHA256 = zeroDigestV2 }},
		{"after-pending-operation", func(v *SignedResultReceiptV2) { v.AfterPendingTransitionOperation = "commit-rotation" }},
		{"bad-time", func(v *SignedResultReceiptV2) { v.CompletedAt = "2026-08-09T01:01:00Z" }},
		{"signature-order", func(v *SignedResultReceiptV2) { v.Signatures[0], v.Signatures[1] = v.Signatures[1], v.Signatures[0] }},
		{"signature-padding", func(v *SignedResultReceiptV2) { v.Signatures[0].Signature += "=" }},
	}
	for _, test := range mutations {
		t.Run(test.name, func(t *testing.T) {
			value := fixture.prepareReceipt
			value.Signatures = append([]SignedResultReceiptSignatureV2(nil), value.Signatures...)
			test.edit(&value)
			raw, _ := json.Marshal(value)
			if _, err := ParseCanonicalSignedResultReceiptV2(raw); err == nil {
				t.Fatal("structurally mutated receipt accepted")
			}
		})
	}
}

func TestExitCodeABIAndBuilderFailuresV2(t *testing.T) {
	want := map[FailureClass]int{
		FailureCanonical: 188, FailureTrust: 189, FailureSignature: 190, FailureTime: 191,
		FailureArtifact: 192, FailureBinding: 193, FailureTransition: 194, FailureInternal: 195,
	}
	for class, code := range want {
		if class.ExitCode() != code {
			t.Fatalf("%s=%d", class, class.ExitCode())
		}
	}
	if ClassOf(nil) != FailureInternal {
		t.Fatal("nil failure did not fail internal")
	}
	if _, err := CanonicalSignedResultReceiptV2(SignedResultReceiptV2{}); ClassOf(err) != FailureCanonical {
		t.Fatalf("empty receipt: %v", err)
	}
	if _, err := SigningPreimageV2(SignedResultReceiptV2{}); ClassOf(err) != FailureCanonical {
		t.Fatalf("empty preimage: %v", err)
	}
}

func TestSQLBigintCounterBoundsV2(t *testing.T) {
	fixture := newSignedResultFixtureV2(t)
	sqlMax := uint64(math.MaxInt64)
	overSQLMax := sqlMax + 1

	receipt := fixture.prepareReceipt
	receipt.AnchorTrustSequence = sqlMax
	receipt.AuthorizationGeneration = sqlMax
	receipt.BeforeStateSequence = sqlMax - 1
	receipt.AfterStateSequence = sqlMax
	if _, err := CanonicalSignedResultReceiptV2(receipt); err != nil {
		t.Fatalf("signed receipt SQL bigint boundary rejected: %v", err)
	}
	for name, edit := range map[string]func(*SignedResultReceiptV2){
		"policy":                   func(value *SignedResultReceiptV2) { value.VerificationPolicyVersion = overSQLMax },
		"trust-sequence":           func(value *SignedResultReceiptV2) { value.AnchorTrustSequence = overSQLMax },
		"authorization-generation": func(value *SignedResultReceiptV2) { value.AuthorizationGeneration = overSQLMax },
		"before-state-sequence": func(value *SignedResultReceiptV2) {
			value.BeforeStateSequence = overSQLMax
			value.AfterStateSequence = overSQLMax + 1
		},
		"after-state-sequence": func(value *SignedResultReceiptV2) {
			value.BeforeStateSequence = sqlMax
			value.AfterStateSequence = overSQLMax
		},
	} {
		t.Run("receipt-"+name, func(t *testing.T) {
			value := fixture.prepareReceipt
			edit(&value)
			if _, err := CanonicalSignedResultReceiptV2(value); ClassOf(err) != FailureCanonical {
				t.Fatalf("counter above SQL bigint accepted: %v", err)
			}
		})
	}

	audience := fixture.prepareAudience
	audience.AuthorizationGeneration = sqlMax
	audience.MinimumAnchorTrustSequence = sqlMax
	audience.BeforeStateSequence = sqlMax - 1
	if err := validateAudienceV2(audience, finalityanchorexactresultv2.OperationPrepare); err != nil {
		t.Fatalf("Audience SQL bigint boundary rejected: %v", err)
	}
	for name, edit := range map[string]func(*AudienceV2){
		"authorization-generation": func(value *AudienceV2) { value.AuthorizationGeneration = overSQLMax },
		"trust-sequence":           func(value *AudienceV2) { value.MinimumAnchorTrustSequence = overSQLMax },
		"before-state-sequence":    func(value *AudienceV2) { value.BeforeStateSequence = overSQLMax },
	} {
		t.Run("audience-"+name, func(t *testing.T) {
			value := fixture.prepareAudience
			edit(&value)
			if err := validateAudienceV2(value, finalityanchorexactresultv2.OperationPrepare); ClassOf(err) != FailureBinding {
				t.Fatalf("Audience counter above SQL bigint accepted: %v", err)
			}
			if _, err := VerifyPrepareExactResultV2(
				fixture.trustRaw, fixture.currentRaw, fixture.prepareRequestRaw, fixture.prepareResponseRaw, fixture.prepareReceiptRaw,
				fixture.trustPin, value, fixture.now,
			); ClassOf(err) != FailureBinding {
				t.Fatalf("verifier accepted Audience counter above SQL bigint: %v", err)
			}
		})
	}
}

func newSignedResultFixtureV2(t *testing.T) signedResultFixtureV2 {
	t.Helper()
	now := time.Date(2026, 8, 9, 1, 4, 30, 0, time.UTC)
	keys := []ed25519.PrivateKey{
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)),
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize)),
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)),
	}
	witnessKeys := make([]finalityflooranchor.WitnessKeyV1, len(keys))
	for index, key := range keys {
		suffix := string(rune('a' + index))
		witnessKeys[index] = finalityflooranchor.WitnessKeyV1{
			KeyID: "key." + suffix, OperatorID: "operator." + suffix, TrustRootID: "root." + suffix,
			Algorithm: finalityflooranchor.AlgorithmV1,
			PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			NotBefore: formatTimeV2(now.Add(-2 * time.Hour)), ExpiresAt: formatTimeV2(now.Add(2 * time.Hour)),
		}
	}
	trust := finalityflooranchor.TrustV1{
		Schema: finalityflooranchor.TrustSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary",
		Sequence: 7, Threshold: 2, IssuedAt: formatTimeV2(now.Add(-3 * time.Hour)),
		NotBefore: formatTimeV2(now.Add(-2 * time.Hour)), ExpiresAt: formatTimeV2(now.Add(2 * time.Hour)), Keys: witnessKeys,
	}
	trustRaw, err := finalityflooranchor.CanonicalTrustV1(trust)
	if err != nil {
		t.Fatal(err)
	}
	trustPin := ordinarySHA256V2(trustRaw)
	current := signCheckpointV2(t, finalityflooranchor.CheckpointV1{
		Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: trust.WitnessSetID,
		Epoch: 41, FloorSHA256: ordinarySHA256V2([]byte("floor-41")),
		PreviousCheckpointSHA256: ordinarySHA256V2([]byte("checkpoint-40")), PrepareSHA256: ordinarySHA256V2([]byte("prepare-40")),
		IssuedAt: formatTimeV2(now.Add(-15 * time.Minute)), ExpiresAt: formatTimeV2(now.Add(45 * time.Minute)),
	}, keys)
	currentRaw := mustCheckpointV2(t, current)
	stateNamespace := "floor.primary"
	principal := ordinarySHA256V2([]byte("opaque-principal-audience-128bit-minimum"))
	pendingFloor := ordinarySHA256V2([]byte("canonical-pending-state-v5"))
	prepareEvidence := finalityanchorexactresultv2.PrepareEvidenceV2{
		Schema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2, TransitionOperation: "commit-bundle", CurrentEpoch: 41, NextEpoch: 42,
		CurrentFloorSHA256: current.FloorSHA256, NextFloorSHA256: ordinarySHA256V2([]byte("floor-42")),
		HandoffReceiptSHA256: ordinarySHA256V2([]byte("handoff-receipt")),
		PendingStateSHA256:   pendingFloor,
	}
	prepareEvidenceRaw := mustPrepareEvidenceV2(t, prepareEvidence)
	prepareRequest := finalityanchorexactresultv2.RequestV2{
		Schema: finalityanchorexactresultv2.RequestSchemaV2, RequestID: "request.primary.prepare",
		IdempotencyKey: "idem.primary.prepare", Operation: finalityanchorexactresultv2.OperationPrepare,
		StateNamespace: stateNamespace, PrincipalBindingSHA256: principal, ExpectedStateSequence: 41,
		ExpectedCheckpointSHA256: ordinarySHA256V2(currentRaw), EvidenceSchema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		ExpectedPendingPrepareSHA256: zeroDigestV2,
		EvidenceSHA256:               ordinarySHA256V2(prepareEvidenceRaw), Evidence: prepareEvidenceRaw,
	}
	prepareRequestRaw := mustRequestV2(t, prepareRequest)
	prepare := signPrepareV2(t, finalityflooranchor.PrepareV1{
		Schema: finalityflooranchor.PrepareSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: trust.WitnessSetID,
		CurrentCheckpointSHA256: ordinarySHA256V2(currentRaw), CurrentEpoch: prepareEvidence.CurrentEpoch,
		CurrentFloorSHA256: prepareEvidence.CurrentFloorSHA256, NextEpoch: prepareEvidence.NextEpoch,
		NextFloorSHA256: prepareEvidence.NextFloorSHA256, HandoffReceiptSHA256: prepareEvidence.HandoffReceiptSHA256,
		Operation: prepareEvidence.TransitionOperation, Nonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		IssuedAt: formatTimeV2(now.Add(-4 * time.Minute)), ExpiresAt: formatTimeV2(now.Add(30 * time.Second)),
	}, keys)
	prepareRaw := mustPrepareV2(t, prepare)
	prepareDigest := ordinarySHA256V2(prepareRaw)
	prepareRequestDigest, _ := finalityanchorexactresultv2.MutationRequestSHA256(prepareRequestRaw)
	prepareResponse := finalityanchorexactresultv2.ResponseV2{
		Schema: finalityanchorexactresultv2.ResponseSchemaV2, RequestID: prepareRequest.RequestID,
		IdempotencyKey: prepareRequest.IdempotencyKey, Operation: prepareRequest.Operation,
		MutationRequestSHA256: prepareRequestDigest, Status: finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepareDigest,
		ArtifactBase64: base64.RawURLEncoding.EncodeToString(prepareRaw), WitnessStateSequence: 42,
		CurrentCheckpointSHA256: ordinarySHA256V2(currentRaw), PendingPrepareSHA256: prepareDigest,
	}
	prepareResponseRaw := mustResponseV2(t, prepareResponse)
	prepareReceipt := signReceiptV2(t, SignedResultReceiptV2{
		Schema: ReceiptSchemaV2, VerificationPolicyVersion: VerificationPolicyVersionV2, WitnessSetID: trust.WitnessSetID,
		AnchorTrustStoreSHA256: trustPin, AnchorTrustSequence: trust.Sequence, StateNamespace: "floor.primary",
		PrincipalBindingSHA256: principal, AuthorizationGeneration: 3, RequestID: prepareRequest.RequestID,
		IdempotencyKey: prepareRequest.IdempotencyKey, MutationOperation: prepareRequest.Operation,
		TransitionOperation: prepareEvidence.TransitionOperation, MutationRequestSHA256: prepareRequestDigest,
		RequestEvidenceSchema: prepareRequest.EvidenceSchema, RequestEvidenceSHA256: prepareRequest.EvidenceSHA256,
		ArtifactType: prepareResponse.ArtifactType, ArtifactSHA256: prepareDigest, BeforeStateSequence: 41, AfterStateSequence: 42,
		BeforeCurrentCheckpointSHA256: ordinarySHA256V2(currentRaw), BeforePendingPrepareSHA256: zeroDigestV2,
		BeforePendingStateSHA256: zeroDigestV2, BeforePendingTransitionOperation: "",
		AfterCurrentCheckpointSHA256: ordinarySHA256V2(currentRaw), AfterPendingPrepareSHA256: prepareDigest,
		AfterPendingStateSHA256: pendingFloor, AfterPendingTransitionOperation: prepareEvidence.TransitionOperation,
		CompletedAt: formatTimeV2(now.Add(-3 * time.Minute)),
	}, keys)
	prepareReceiptRaw := mustReceiptV2(t, prepareReceipt)
	prepareAudience := AudienceV2{
		StateNamespace: "floor.primary", PrincipalBindingSHA256: principal, AuthorizationGeneration: 3,
		MinimumAnchorTrustSequence: trust.Sequence,
		BeforeStateSequence:        41, BeforeCurrentCheckpointSHA256: ordinarySHA256V2(currentRaw),
		BeforePendingPrepareSHA256: zeroDigestV2, TransitionOperation: prepareEvidence.TransitionOperation,
		BeforePendingStateSHA256: zeroDigestV2, BeforePendingTransitionOperation: "",
		AfterPendingStateSHA256: pendingFloor, AfterPendingTransitionOperation: prepareEvidence.TransitionOperation,
	}

	next := signCheckpointV2(t, finalityflooranchor.CheckpointV1{
		Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: trust.WitnessSetID,
		Epoch: prepare.NextEpoch, FloorSHA256: prepare.NextFloorSHA256,
		PreviousCheckpointSHA256: ordinarySHA256V2(currentRaw), PrepareSHA256: prepareDigest,
		IssuedAt: formatTimeV2(now.Add(-2 * time.Minute)), ExpiresAt: formatTimeV2(now.Add(45 * time.Minute)),
	}, keys)
	nextRaw := mustCheckpointV2(t, next)
	finalizeEvidence := finalityanchorexactresultv2.FinalizeEvidenceV2{
		Schema: finalityanchorexactresultv2.FinalizeEvidenceSchemaV2, ExpectedPrepareSHA256: prepareDigest,
		PendingStateSHA256: pendingFloor, NextEpoch: prepare.NextEpoch, NextFloorSHA256: prepare.NextFloorSHA256,
	}
	finalizeEvidenceRaw := mustFinalizeEvidenceV2(t, finalizeEvidence)
	finalizeRequest := finalityanchorexactresultv2.RequestV2{
		Schema: finalityanchorexactresultv2.RequestSchemaV2, RequestID: "request.primary.finalize",
		IdempotencyKey: "idem.primary.finalize", Operation: finalityanchorexactresultv2.OperationFinalize,
		StateNamespace: stateNamespace, PrincipalBindingSHA256: principal, ExpectedStateSequence: 42,
		ExpectedCheckpointSHA256: ordinarySHA256V2(currentRaw), EvidenceSchema: finalityanchorexactresultv2.FinalizeEvidenceSchemaV2,
		ExpectedPendingPrepareSHA256: prepareDigest,
		EvidenceSHA256:               ordinarySHA256V2(finalizeEvidenceRaw), Evidence: finalizeEvidenceRaw,
	}
	finalizeRequestRaw := mustRequestV2(t, finalizeRequest)
	finalizeRequestDigest, _ := finalityanchorexactresultv2.MutationRequestSHA256(finalizeRequestRaw)
	nextDigest := ordinarySHA256V2(nextRaw)
	finalizeResponse := finalityanchorexactresultv2.ResponseV2{
		Schema: finalityanchorexactresultv2.ResponseSchemaV2, RequestID: finalizeRequest.RequestID,
		IdempotencyKey: finalizeRequest.IdempotencyKey, Operation: finalizeRequest.Operation,
		MutationRequestSHA256: finalizeRequestDigest, Status: finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.CheckpointSchemaV1, ArtifactSHA256: nextDigest,
		ArtifactBase64: base64.RawURLEncoding.EncodeToString(nextRaw), WitnessStateSequence: 43,
		CurrentCheckpointSHA256: nextDigest, PendingPrepareSHA256: zeroDigestV2,
	}
	finalizeResponseRaw := mustResponseV2(t, finalizeResponse)
	finalizeReceipt := signReceiptV2(t, SignedResultReceiptV2{
		Schema: ReceiptSchemaV2, VerificationPolicyVersion: VerificationPolicyVersionV2, WitnessSetID: trust.WitnessSetID,
		AnchorTrustStoreSHA256: trustPin, AnchorTrustSequence: trust.Sequence, StateNamespace: "floor.primary",
		PrincipalBindingSHA256: principal, AuthorizationGeneration: 3, RequestID: finalizeRequest.RequestID,
		IdempotencyKey: finalizeRequest.IdempotencyKey, MutationOperation: finalizeRequest.Operation,
		TransitionOperation: prepare.Operation, MutationRequestSHA256: finalizeRequestDigest,
		RequestEvidenceSchema: finalizeRequest.EvidenceSchema, RequestEvidenceSHA256: finalizeRequest.EvidenceSHA256,
		ArtifactType: finalizeResponse.ArtifactType, ArtifactSHA256: nextDigest, BeforeStateSequence: 42, AfterStateSequence: 43,
		BeforeCurrentCheckpointSHA256: ordinarySHA256V2(currentRaw), BeforePendingPrepareSHA256: prepareDigest,
		BeforePendingStateSHA256: pendingFloor, BeforePendingTransitionOperation: prepare.Operation,
		AfterCurrentCheckpointSHA256: nextDigest, AfterPendingPrepareSHA256: zeroDigestV2,
		AfterPendingStateSHA256: zeroDigestV2, AfterPendingTransitionOperation: "",
		CompletedAt: formatTimeV2(now.Add(-30 * time.Second)),
	}, keys)
	finalizeReceiptRaw := mustReceiptV2(t, finalizeReceipt)
	finalizeAudience := AudienceV2{
		StateNamespace: "floor.primary", PrincipalBindingSHA256: principal, AuthorizationGeneration: 3,
		MinimumAnchorTrustSequence: trust.Sequence,
		BeforeStateSequence:        42, BeforeCurrentCheckpointSHA256: ordinarySHA256V2(currentRaw),
		BeforePendingPrepareSHA256: prepareDigest, TransitionOperation: prepare.Operation,
		BeforePendingStateSHA256: pendingFloor, BeforePendingTransitionOperation: prepare.Operation,
		AfterPendingStateSHA256: zeroDigestV2, AfterPendingTransitionOperation: "",
	}
	return signedResultFixtureV2{
		now: now, keys: keys, trust: trust, trustRaw: trustRaw, trustPin: trustPin, current: current, currentRaw: currentRaw,
		prepare: prepare, prepareRaw: prepareRaw, prepareEvidence: prepareEvidence, prepareRequest: prepareRequest,
		prepareRequestRaw: prepareRequestRaw, prepareResponse: prepareResponse, prepareResponseRaw: prepareResponseRaw,
		prepareReceipt: prepareReceipt, prepareReceiptRaw: prepareReceiptRaw, prepareAudience: prepareAudience,
		next: next, nextRaw: nextRaw, finalizeEvidence: finalizeEvidence, finalizeRequest: finalizeRequest,
		finalizeRequestRaw: finalizeRequestRaw, finalizeResponse: finalizeResponse, finalizeResponseRaw: finalizeResponseRaw,
		finalizeReceipt: finalizeReceipt, finalizeReceiptRaw: finalizeReceiptRaw, finalizeAudience: finalizeAudience,
	}
}

func minimalReceiptV2() SignedResultReceiptV2 {
	return SignedResultReceiptV2{
		Schema: ReceiptSchemaV2, VerificationPolicyVersion: VerificationPolicyVersionV2, WitnessSetID: "witness.primary",
		AnchorTrustStoreSHA256: strings.Repeat("a", 64), AnchorTrustSequence: 7, StateNamespace: "floor.primary",
		PrincipalBindingSHA256: strings.Repeat("b", 64), AuthorizationGeneration: 3,
		RequestID: "request.primary.prepare", IdempotencyKey: "idem.primary.prepare",
		MutationOperation: finalityanchorexactresultv2.OperationPrepare, TransitionOperation: "commit-bundle",
		MutationRequestSHA256: strings.Repeat("c", 64), RequestEvidenceSchema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		RequestEvidenceSHA256: strings.Repeat("d", 64), ArtifactType: finalityflooranchor.PrepareSchemaV1,
		ArtifactSHA256: strings.Repeat("e", 64), BeforeStateSequence: 7, AfterStateSequence: 8,
		BeforeCurrentCheckpointSHA256: strings.Repeat("f", 64), BeforePendingPrepareSHA256: zeroDigestV2,
		BeforePendingStateSHA256: zeroDigestV2, BeforePendingTransitionOperation: "",
		AfterCurrentCheckpointSHA256: strings.Repeat("f", 64), AfterPendingPrepareSHA256: strings.Repeat("e", 64),
		AfterPendingStateSHA256: strings.Repeat("1", 64), AfterPendingTransitionOperation: "commit-bundle",
		CompletedAt: "2026-08-09T01:01:00.000000Z", Signatures: nil,
	}
}

func signReceiptV2(t *testing.T, value SignedResultReceiptV2, keys []ed25519.PrivateKey) SignedResultReceiptV2 {
	return signReceiptWithKeyIndexesV2(t, value, keys, []int{0, 1})
}

func signReceiptWithKeyIndexesV2(t *testing.T, value SignedResultReceiptV2, keys []ed25519.PrivateKey, keyIndexes []int) SignedResultReceiptV2 {
	t.Helper()
	value.Signatures = nil
	preimage, err := SigningPreimageV2(value)
	if err != nil {
		t.Fatal(err)
	}
	value.Signatures = make([]SignedResultReceiptSignatureV2, len(keyIndexes))
	for signatureIndex, keyIndex := range keyIndexes {
		value.Signatures[signatureIndex] = SignedResultReceiptSignatureV2{
			KeyID:     "key." + string(rune('a'+keyIndex)),
			Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(keys[keyIndex], preimage)),
		}
	}
	return value
}

func signCheckpointV2(t *testing.T, value finalityflooranchor.CheckpointV1, keys []ed25519.PrivateKey) finalityflooranchor.CheckpointV1 {
	t.Helper()
	value.Signatures = []finalityflooranchor.SignatureV1{}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	preimage := append(append([]byte(finalityflooranchor.CheckpointDomainV1), 0), raw...)
	value.Signatures = artifactSignaturesV2(keys, preimage)
	return value
}

func signPrepareV2(t *testing.T, value finalityflooranchor.PrepareV1, keys []ed25519.PrivateKey) finalityflooranchor.PrepareV1 {
	t.Helper()
	value.Signatures = []finalityflooranchor.SignatureV1{}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	preimage := append(append([]byte(finalityflooranchor.PrepareDomainV1), 0), raw...)
	value.Signatures = artifactSignaturesV2(keys, preimage)
	return value
}

func artifactSignaturesV2(keys []ed25519.PrivateKey, preimage []byte) []finalityflooranchor.SignatureV1 {
	values := make([]finalityflooranchor.SignatureV1, 2)
	for index := 0; index < 2; index++ {
		values[index] = finalityflooranchor.SignatureV1{
			KeyID: "key." + string(rune('a'+index)), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(keys[index], preimage)),
		}
	}
	return values
}

func mustReceiptV2(t *testing.T, value SignedResultReceiptV2) []byte {
	t.Helper()
	raw, err := CanonicalSignedResultReceiptV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func mustPrepareEvidenceV2(t *testing.T, value finalityanchorexactresultv2.PrepareEvidenceV2) []byte {
	t.Helper()
	raw, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func mustFinalizeEvidenceV2(t *testing.T, value finalityanchorexactresultv2.FinalizeEvidenceV2) []byte {
	t.Helper()
	raw, err := finalityanchorexactresultv2.CanonicalFinalizeEvidenceV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func mustRequestV2(t *testing.T, value finalityanchorexactresultv2.RequestV2) []byte {
	t.Helper()
	raw, err := finalityanchorexactresultv2.CanonicalRequestV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func mustResponseV2(t *testing.T, value finalityanchorexactresultv2.ResponseV2) []byte {
	t.Helper()
	raw, err := finalityanchorexactresultv2.CanonicalResponseV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func mustCheckpointV2(t *testing.T, value finalityflooranchor.CheckpointV1) []byte {
	t.Helper()
	raw, err := finalityflooranchor.CanonicalCheckpointV1(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func mustPrepareV2(t *testing.T, value finalityflooranchor.PrepareV1) []byte {
	t.Helper()
	raw, err := finalityflooranchor.CanonicalPrepareV1(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func formatTimeV2(value time.Time) string { return value.UTC().Format("2006-01-02T15:04:05.000000Z") }
