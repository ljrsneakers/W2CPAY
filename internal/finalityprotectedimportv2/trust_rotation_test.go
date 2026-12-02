package finalityprotectedimportv2

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrotation"
)

type trustRotationKeyV2 struct {
	rootKey finalitytrust.RootKeyV1
	private ed25519.PrivateKey
}

type trustRotationFixtureV2 struct {
	now       time.Time
	evidence  TrustRotationEvidenceV2
	authority TrustRotationAuthorityV2
	oldKeys   []trustRotationKeyV2
	newKeys   []trustRotationKeyV2
}

func newTrustRotationFixtureV2(t *testing.T) trustRotationFixtureV2 {
	t.Helper()
	now := time.Date(2026, 8, 9, 5, 0, 0, 0, time.UTC)
	oldRoot, oldKeys := trustRotationRootFixtureV2(now, "old")
	newRoot, newKeys := trustRotationRootFixtureV2(now, "new")
	oldRootRaw, err := finalitytrust.CanonicalRootV1(oldRoot)
	if err != nil {
		t.Fatal(err)
	}
	newRootRaw, err := finalitytrust.CanonicalRootV1(newRoot)
	if err != nil {
		t.Fatal(err)
	}
	zero := strings.Repeat("0", 64)
	floor := finalitytrustfloor.StateV5{
		Schema: finalitytrustfloor.SchemaV5, RootSHA256: shaHexV2(oldRootRaw),
		EmergencyRootSHA256:   shaHexV2([]byte("rotation-emergency-root")),
		MinimumBundleSequence: 7, CurrentBundleSHA256: shaHexV2([]byte("rotation-current-bundle")),
		CurrentRotationSHA256: zero, CurrentRevocationSHA256: zero,
		RevokedTargets: []finalitytrustfloor.RevokedTargetV3{}, ConsumedHandoffs: []finalitytrustfloor.ConsumedHandoffV4{},
		AnchorEpoch: 1, AnchorCheckpointSHA256: shaHexV2([]byte("rotation-anchor-checkpoint")), PendingPrepareSHA256: zero,
	}
	floorRaw, err := finalitytrustfloor.CanonicalStateV5(floor)
	if err != nil {
		t.Fatal(err)
	}
	envelope := finalitytrustrotation.EnvelopeV1{
		Schema: finalitytrustrotation.EnvelopeSchemaV1,
		Statement: finalitytrustrotation.StatementV1{
			Schema: finalitytrustrotation.StatementSchemaV1, VerificationPolicyVersion: 1,
			RotationID: "rotation-v2-001", RotationSequence: 1, PreviousRotationSHA256: zero,
			OldRootSHA256: floor.RootSHA256, NewRootSHA256: shaHexV2(newRootRaw),
			CurrentBundleSHA256: floor.CurrentBundleSHA256, MinimumBundleSequence: floor.MinimumBundleSequence,
			IssuedAt: trustRotationStampV2(now.Add(-time.Minute)), EffectiveAt: trustRotationStampV2(now.Add(-time.Minute)),
			ExpiresAt: trustRotationStampV2(now.Add(2 * time.Minute)),
		},
	}
	envelope = signTrustRotationEnvelopeV2(t, envelope, oldKeys, newKeys)
	envelopeRaw, err := finalitytrustrotation.CanonicalEnvelopeV1(envelope)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := finalitytrustrotation.Verify(
		oldRootRaw,
		floor.RootSHA256,
		newRootRaw,
		envelopeRaw,
		trustRotationFloorV2(floor),
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	receiptRaw, err := finalitytrustrotation.CanonicalReceiptV1(derived)
	if err != nil {
		t.Fatal(err)
	}
	return trustRotationFixtureV2{
		now: now,
		evidence: TrustRotationEvidenceV2{
			OldRoot: string(oldRootRaw), NewRoot: string(newRootRaw),
			Envelope: string(envelopeRaw), Receipt: string(receiptRaw),
		},
		authority: TrustRotationAuthorityV2{
			TrustFloorState: string(floorRaw), TrustFloorStateSHA256: shaHexV2(floorRaw),
			ExpectedNewRootSHA256:        shaHexV2(newRootRaw),
			ProtectedVerifierBuildSHA256: shaHexV2([]byte("rotation-verifier-build")),
		},
		oldKeys: oldKeys,
		newKeys: newKeys,
	}
}

func TestVerifyTrustRotationV2DerivesSealedNonAuthorityClaims(t *testing.T) {
	fixture := newTrustRotationFixtureV2(t)
	verified, err := VerifyTrustRotationV2(fixture.evidence, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := verified.Claims()
	if !ok || claims.TrustFloorStateSHA256 != fixture.authority.TrustFloorStateSHA256 ||
		claims.OldRootSHA256 != shaHexV2([]byte(fixture.evidence.OldRoot)) ||
		claims.NewRootSHA256 != fixture.authority.ExpectedNewRootSHA256 ||
		claims.RotationArtifactSHA256 != shaHexV2([]byte(fixture.evidence.Envelope)) ||
		claims.ReceiptArtifactSHA256 != shaHexV2([]byte(fixture.evidence.Receipt)) ||
		claims.RotationSequence != 1 || claims.MinimumBundleSequence != 7 ||
		claims.ProtectedVerifierBuildSHA256 != fixture.authority.ProtectedVerifierBuildSHA256 ||
		claims.OldSignerKeyIDsJSON != `["old-key-a","old-key-b"]` ||
		claims.NewSignerKeyIDsJSON != `["new-key-a","new-key-b"]` ||
		claims.OldRootKeyIDsJSON != `["old-key-a","old-key-b","old-key-c"]` ||
		claims.NewRootKeyIDsJSON != `["new-key-a","new-key-b","new-key-c"]` {
		t.Fatalf("claims=%#v valid=%v", claims, ok)
	}
	var zero VerifiedTrustRotationV2
	if _, ok := zero.Claims(); ok {
		t.Fatal("zero rotation proof accepted")
	}
	verified.claims.RotationSequence++
	if _, ok := verified.Claims(); ok {
		t.Fatal("mutated rotation proof seal accepted")
	}
}

func TestVerifyTrustRotationV2RejectsInvalidEvidence(t *testing.T) {
	tests := []struct {
		name     string
		expected FailureClassV2
		mutate   func(*testing.T, *trustRotationFixtureV2)
	}{
		{name: "missing old root", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) { f.evidence.OldRoot = "" }},
		{name: "missing new root", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) { f.evidence.NewRoot = "" }},
		{name: "missing envelope", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) { f.evidence.Envelope = "" }},
		{name: "missing receipt", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) { f.evidence.Receipt = "" }},
		{name: "missing floor state", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) { f.authority.TrustFloorState = "" }},
		{name: "zero floor pin", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) {
			f.authority.TrustFloorStateSHA256 = strings.Repeat("0", 64)
		}},
		{name: "zero new root pin", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) {
			f.authority.ExpectedNewRootSHA256 = strings.Repeat("0", 64)
		}},
		{name: "zero protected build pin", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) {
			f.authority.ProtectedVerifierBuildSHA256 = strings.Repeat("0", 64)
		}},
		{name: "zero now", expected: FailureInputV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) { f.now = time.Time{} }},
		{name: "wrong floor pin", expected: FailureTrustV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) {
			f.authority.TrustFloorStateSHA256 = shaHexV2([]byte("wrong-floor"))
		}},
		{name: "noncanonical floor", expected: FailureTrustV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) {
			f.authority.TrustFloorState += " "
			f.authority.TrustFloorStateSHA256 = shaHexV2([]byte(f.authority.TrustFloorState))
		}},
		{name: "incoherent floor", expected: FailureTrustV2, mutate: func(t *testing.T, f *trustRotationFixtureV2) {
			writeUnvalidatedTrustRotationFloorV2(t, f, func(state *finalitytrustfloor.StateV5) { state.RotationSequence = 1 })
		}},
		{name: "noncanonical old root", expected: FailureTrustV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) { f.evidence.OldRoot += " " }},
		{name: "wrong protected new root pin", expected: FailureTrustV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) {
			f.authority.ExpectedNewRootSHA256 = shaHexV2([]byte("wrong-new-root"))
		}},
		{name: "malformed envelope", expected: FailureCanonicalV2, mutate: func(_ *testing.T, f *trustRotationFixtureV2) { f.evidence.Envelope = `{}` }},
		{name: "floor bundle binding", expected: FailureBindingV2, mutate: func(t *testing.T, f *trustRotationFixtureV2) {
			updateTrustRotationFloorV2(t, f, func(state *finalitytrustfloor.StateV5) {
				state.CurrentBundleSHA256 = shaHexV2([]byte("wrong-current-bundle"))
			})
		}},
		{name: "signed new-root binding", expected: FailureBindingV2, mutate: changeTrustRotationStatementV2(func(statement *finalitytrustrotation.StatementV1) {
			statement.NewRootSHA256 = shaHexV2([]byte("wrong-signed-new-root"))
		})},
		{name: "old threshold signature", expected: FailureSignatureV2, mutate: corruptTrustRotationSignatureV2(true)},
		{name: "new threshold signature", expected: FailureSignatureV2, mutate: corruptTrustRotationSignatureV2(false)},
		{name: "rollback sequence", expected: FailureRollbackV2, mutate: changeTrustRotationStatementV2(func(statement *finalitytrustrotation.StatementV1) {
			statement.RotationSequence = 2
		})},
		{name: "rollback predecessor", expected: FailureRollbackV2, mutate: changeTrustRotationStatementV2(func(statement *finalitytrustrotation.StatementV1) {
			statement.PreviousRotationSHA256 = shaHexV2([]byte("wrong-previous-rotation"))
		})},
		{name: "self-consistent forged receipt", expected: FailureBindingV2, mutate: forgeTrustRotationReceiptV2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTrustRotationFixtureV2(t)
			test.mutate(t, &fixture)
			_, err := VerifyTrustRotationV2(fixture.evidence, fixture.authority, fixture.now)
			if ClassOfV2(err) != test.expected {
				t.Fatalf("got %#v (%s), want %s", err, ClassOfV2(err), test.expected)
			}
		})
	}
}

func TestVerifyTrustRotationV2RejectsEveryCumulativeRevocation(t *testing.T) {
	rootAndBuildTargets := []struct {
		name  string
		kind  string
		value func(*trustRotationFixtureV2) string
	}{
		{name: "old root", kind: "ROOT", value: func(f *trustRotationFixtureV2) string { return shaHexV2([]byte(f.evidence.OldRoot)) }},
		{name: "new root", kind: "ROOT", value: func(f *trustRotationFixtureV2) string { return shaHexV2([]byte(f.evidence.NewRoot)) }},
		{name: "current trust bundle", kind: "TRUST_BUNDLE", value: func(f *trustRotationFixtureV2) string {
			state, _ := finalitytrustfloor.ParseCanonicalStateV5([]byte(f.authority.TrustFloorState))
			return state.CurrentBundleSHA256
		}},
		{name: "protected verifier build", kind: "VERIFIER_BUILD", value: func(f *trustRotationFixtureV2) string {
			return f.authority.ProtectedVerifierBuildSHA256
		}},
	}
	for _, target := range rootAndBuildTargets {
		t.Run(target.name, func(t *testing.T) {
			fixture := newTrustRotationFixtureV2(t)
			revokeTrustRotationTargetV2(t, &fixture, target.kind, target.value(&fixture))
			if _, err := VerifyTrustRotationV2(fixture.evidence, fixture.authority, fixture.now); ClassOfV2(err) != FailureTrustV2 {
				t.Fatalf("got %#v (%s)", err, ClassOfV2(err))
			}
		})
	}
	fixture := newTrustRotationFixtureV2(t)
	keyIDs := make([]string, 0, 2+len(fixture.newKeys))
	for _, key := range append(append([]trustRotationKeyV2{}, fixture.oldKeys[:2]...), fixture.newKeys...) {
		keyIDs = append(keyIDs, key.rootKey.KeyID)
	}
	for _, keyID := range keyIDs {
		t.Run("root key "+keyID, func(t *testing.T) {
			fixture := newTrustRotationFixtureV2(t)
			revokeTrustRotationTargetV2(t, &fixture, "ROOT_KEY", keyID)
			if _, err := VerifyTrustRotationV2(fixture.evidence, fixture.authority, fixture.now); ClassOfV2(err) != FailureTrustV2 {
				t.Fatalf("got %#v (%s)", err, ClassOfV2(err))
			}
		})
	}
}

func TestVerifyTrustRotationV2AllowsRevokedUnusedOldKey(t *testing.T) {
	fixture := newTrustRotationFixtureV2(t)
	revokeTrustRotationTargetV2(t, &fixture, "ROOT_KEY", fixture.oldKeys[2].rootKey.KeyID)
	verified, err := VerifyTrustRotationV2(fixture.evidence, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := verified.Claims()
	if !ok || claims.OldSignerKeyIDsJSON != `["old-key-a","old-key-b"]` {
		t.Fatalf("claims=%#v valid=%v", claims, ok)
	}
}

func TestVerifyTrustRotationV2AllowsUnrelatedRevocation(t *testing.T) {
	fixture := newTrustRotationFixtureV2(t)
	revokeTrustRotationTargetV2(t, &fixture, "OBSERVER_MANIFEST", shaHexV2([]byte("unrelated-observer-manifest")))
	verified, err := VerifyTrustRotationV2(fixture.evidence, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := verified.Claims()
	if !ok || claims.RevocationSequence != 1 || claims.CurrentRevocationSHA256 == strings.Repeat("0", 64) {
		t.Fatalf("claims=%#v valid=%v", claims, ok)
	}
}

func TestVerifyTrustRotationV2StrictValidityMargin(t *testing.T) {
	fixture := newTrustRotationFixtureV2(t)
	if _, err := VerifyTrustRotationV2(fixture.evidence, fixture.authority, fixture.now.Add(90*time.Second)); ClassOfV2(err) != FailureTimeV2 {
		t.Fatalf("exact margin got %#v (%s)", err, ClassOfV2(err))
	}
	if _, err := VerifyTrustRotationV2(fixture.evidence, fixture.authority, fixture.now.Add(90*time.Second-time.Microsecond)); err != nil {
		t.Fatalf("one microsecond beyond margin rejected: %v", err)
	}
}

func trustRotationRootFixtureV2(now time.Time, prefix string) (finalitytrust.RootV1, []trustRotationKeyV2) {
	keys := make([]trustRotationKeyV2, 0, 3)
	rootKeys := make([]finalitytrust.RootKeyV1, 0, 3)
	for _, suffix := range []string{"a", "b", "c"} {
		seed := sha256.Sum256([]byte("protected-import-v2-rotation-" + prefix + "-" + suffix))
		private := ed25519.NewKeyFromSeed(seed[:])
		rootKey := finalitytrust.RootKeyV1{
			KeyID: prefix + "-key-" + suffix, OperatorID: prefix + "-operator-" + suffix,
			TrustRootID: prefix + "-trust-" + suffix, Algorithm: finalitytrust.AlgorithmV1,
			PublicKey: base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)),
			NotBefore: trustRotationStampV2(now.Add(-time.Hour)), ExpiresAt: trustRotationStampV2(now.Add(time.Hour)),
		}
		keys = append(keys, trustRotationKeyV2{rootKey: rootKey, private: private})
		rootKeys = append(rootKeys, rootKey)
	}
	return finalitytrust.RootV1{
		Schema: finalitytrust.RootSchemaV1, VerificationPolicyVersion: 1,
		RootID: prefix + "-root-v2", Threshold: 2, Keys: rootKeys,
	}, keys
}

func signTrustRotationEnvelopeV2(t *testing.T, envelope finalitytrustrotation.EnvelopeV1, oldKeys, newKeys []trustRotationKeyV2) finalitytrustrotation.EnvelopeV1 {
	t.Helper()
	statementRaw, err := finalitytrustrotation.CanonicalStatementV1(envelope.Statement)
	if err != nil {
		t.Fatal(err)
	}
	preimage := append(append([]byte(finalitytrustrotation.SignatureDomainV1), 0), statementRaw...)
	envelope.OldRootSignatures = trustRotationSignaturesV2(preimage, oldKeys)
	envelope.NewRootSignatures = trustRotationSignaturesV2(preimage, newKeys)
	return envelope
}

func trustRotationSignaturesV2(preimage []byte, keys []trustRotationKeyV2) []finalitytrustrotation.SignatureV1 {
	signatures := make([]finalitytrustrotation.SignatureV1, 0, 2)
	for _, key := range keys[:2] {
		signatures = append(signatures, finalitytrustrotation.SignatureV1{
			KeyID: key.rootKey.KeyID, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key.private, preimage)),
		})
	}
	return signatures
}

func trustRotationFloorV2(state finalitytrustfloor.StateV5) finalitytrustrotation.FloorV1 {
	return finalitytrustrotation.FloorV1{
		RootSHA256: state.RootSHA256, MinimumBundleSequence: state.MinimumBundleSequence,
		CurrentBundleSHA256: state.CurrentBundleSHA256, RotationSequence: state.RotationSequence,
		CurrentRotationSHA256: state.CurrentRotationSHA256,
	}
}

func updateTrustRotationFloorV2(t *testing.T, fixture *trustRotationFixtureV2, mutate func(*finalitytrustfloor.StateV5)) {
	t.Helper()
	state, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(fixture.authority.TrustFloorState))
	if err != nil {
		t.Fatal(err)
	}
	mutate(&state)
	stateRaw, err := finalitytrustfloor.CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	fixture.authority.TrustFloorState = string(stateRaw)
	fixture.authority.TrustFloorStateSHA256 = shaHexV2(stateRaw)
}

func writeUnvalidatedTrustRotationFloorV2(t *testing.T, fixture *trustRotationFixtureV2, mutate func(*finalitytrustfloor.StateV5)) {
	t.Helper()
	state, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(fixture.authority.TrustFloorState))
	if err != nil {
		t.Fatal(err)
	}
	mutate(&state)
	stateRaw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	fixture.authority.TrustFloorState = string(stateRaw)
	fixture.authority.TrustFloorStateSHA256 = shaHexV2(stateRaw)
}

func revokeTrustRotationTargetV2(t *testing.T, fixture *trustRotationFixtureV2, kind, value string) {
	t.Helper()
	updateTrustRotationFloorV2(t, fixture, func(state *finalitytrustfloor.StateV5) {
		state.RevocationSequence = 1
		state.CurrentRevocationSHA256 = shaHexV2([]byte("rotation-revocation-001"))
		state.RevokedTargets = append(state.RevokedTargets, finalitytrustfloor.RevokedTargetV3{Kind: kind, Value: value})
		sort.Slice(state.RevokedTargets, func(i, j int) bool {
			left := state.RevokedTargets[i].Kind + "\x00" + state.RevokedTargets[i].Value
			right := state.RevokedTargets[j].Kind + "\x00" + state.RevokedTargets[j].Value
			return left < right
		})
	})
}

func changeTrustRotationStatementV2(mutate func(*finalitytrustrotation.StatementV1)) func(*testing.T, *trustRotationFixtureV2) {
	return func(t *testing.T, fixture *trustRotationFixtureV2) {
		t.Helper()
		envelope, err := finalitytrustrotation.ParseCanonicalEnvelopeV1([]byte(fixture.evidence.Envelope))
		if err != nil {
			t.Fatal(err)
		}
		mutate(&envelope.Statement)
		envelope = signTrustRotationEnvelopeV2(t, envelope, fixture.oldKeys, fixture.newKeys)
		raw, err := finalitytrustrotation.CanonicalEnvelopeV1(envelope)
		if err != nil {
			t.Fatal(err)
		}
		fixture.evidence.Envelope = string(raw)
	}
}

func corruptTrustRotationSignatureV2(old bool) func(*testing.T, *trustRotationFixtureV2) {
	return func(t *testing.T, fixture *trustRotationFixtureV2) {
		t.Helper()
		envelope, err := finalitytrustrotation.ParseCanonicalEnvelopeV1([]byte(fixture.evidence.Envelope))
		if err != nil {
			t.Fatal(err)
		}
		signatures := envelope.NewRootSignatures
		if old {
			signatures = envelope.OldRootSignatures
		}
		signature, err := base64.RawURLEncoding.Strict().DecodeString(signatures[0].Signature)
		if err != nil || len(signature) == 0 {
			t.Fatal("invalid fixture signature")
		}
		signature[0] ^= 1
		signatures[0].Signature = base64.RawURLEncoding.EncodeToString(signature)
		if old {
			envelope.OldRootSignatures = signatures
		} else {
			envelope.NewRootSignatures = signatures
		}
		raw, err := finalitytrustrotation.CanonicalEnvelopeV1(envelope)
		if err != nil {
			t.Fatal(err)
		}
		fixture.evidence.Envelope = string(raw)
	}
}

func forgeTrustRotationReceiptV2(t *testing.T, fixture *trustRotationFixtureV2) {
	t.Helper()
	receipt, err := finalitytrustrotation.ParseCanonicalReceiptV1([]byte(fixture.evidence.Receipt))
	if err != nil {
		t.Fatal(err)
	}
	receipt.OldSignerKeyIDs = []string{"old-key-a", "old-key-c"}
	receipt.ReceiptSHA256 = ""
	payload, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receipt.ReceiptSHA256 = shaHexV2(append(append([]byte(finalitytrustrotation.ReceiptDomainV1), 0), payload...))
	raw, err := finalitytrustrotation.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	fixture.evidence.Receipt = string(raw)
}

func trustRotationStampV2(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format(canonicalLayoutV2)
}
