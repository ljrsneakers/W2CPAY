package finalityprotectedimportv2

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"sort"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

type rootRotationCompositionFixtureV2 struct {
	now             time.Time
	handoff         VerifiedHandoffV2
	rotation        VerifiedTrustRotationV2
	authority       RootRotationCompositionAuthorityV2
	rotationFixture trustRotationFixtureV2
	salt            string
}

func newRootRotationCompositionFixtureV2(t *testing.T, salt string, mutateState func(*finalitytrustfloor.StateV5)) rootRotationCompositionFixtureV2 {
	t.Helper()
	rotationFixture := newTrustRotationFixtureV2(t)
	if mutateState != nil {
		updateTrustRotationFloorV2(t, &rotationFixture, mutateState)
	}
	rotation, err := VerifyTrustRotationV2(rotationFixture.evidence, rotationFixture.authority, rotationFixture.now)
	if err != nil {
		t.Fatal(err)
	}
	handoff, challenge, trustPin := buildRootRotationHandoffV2(
		t,
		rotationFixture,
		rotationFixture.evidence.Receipt,
		rootRotationOperationV2,
		salt,
	)
	return rootRotationCompositionFixtureV2{
		now:      rotationFixture.now,
		handoff:  handoff,
		rotation: rotation,
		authority: RootRotationCompositionAuthorityV2{
			CurrentStateV5:             rotationFixture.authority.TrustFloorState,
			CurrentStateV5SHA256:       rotationFixture.authority.TrustFloorStateSHA256,
			HandoffChallenge:           challenge,
			HandoffTrustStoreSHA256:    trustPin,
			HandoffVerifierBuildSHA256: rotationFixture.authority.ProtectedVerifierBuildSHA256,
			ExpectedNewRootSHA256:      rotationFixture.authority.ExpectedNewRootSHA256,
		},
		rotationFixture: rotationFixture,
		salt:            salt,
	}
}

func TestVerifyRootRotationCompositionV2ReturnsOnlySealedScalarDelta(t *testing.T) {
	fixture := newRootRotationCompositionFixtureV2(t, "primary", nil)
	verified, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	delta, ok := verified.Claims()
	handoffClaims, _ := fixture.handoff.Claims()
	rotationClaims, _ := fixture.rotation.Claims()
	if !ok || delta.NewRootSHA256 != fixture.authority.ExpectedNewRootSHA256 ||
		delta.NextRotationSequence != 1 ||
		delta.NextRotationSHA256 != shaHexV2([]byte(fixture.rotationFixture.evidence.Envelope)) ||
		delta.ConsumedChallengeSHA256 != shaHexV2([]byte(fixture.authority.HandoffChallenge)) ||
		delta.ConsumedChallengeExpiresAt != handoffClaims.ValidUntil ||
		delta.CompletedAt != fixture.now.Format(canonicalLayoutV2) || delta.ValidUntil != handoffClaims.ValidUntil {
		t.Fatalf("delta=%#v valid=%v", delta, ok)
	}
	if verified.binding.CurrentStateV5SHA256 != fixture.authority.CurrentStateV5SHA256 ||
		verified.binding.Operation != rootRotationOperationV2 ||
		verified.binding.HandoffTrustStoreSHA256 != fixture.authority.HandoffTrustStoreSHA256 ||
		verified.binding.HandoffVerifierBuildSHA256 != fixture.authority.HandoffVerifierBuildSHA256 ||
		verified.binding.ExpectedNewRootSHA256 != fixture.authority.ExpectedNewRootSHA256 ||
		verified.binding.HandoffReceiptArtifactSHA256 != handoffClaims.ReceiptArtifactSHA256 ||
		verified.binding.HandoffReceiptSelfSHA256 != handoffClaims.ReceiptSelfSHA256 ||
		verified.binding.RotationReceiptSelfSHA256 != rotationClaims.ReceiptSelfSHA256 ||
		verified.binding.ComposedReceiptSHA256 != handoffClaims.ComposedReceiptSHA256 ||
		verified.binding.HandoffAttestationSignedAt != handoffClaims.AttestationSignedAt ||
		verified.binding.ConsumedChallengeSHA256 != delta.ConsumedChallengeSHA256 ||
		verified.binding.ConsumedChallengeExpiresAt != delta.ConsumedChallengeExpiresAt ||
		verified.binding.HandoffVerifiedAt != handoffClaims.VerifiedAt ||
		verified.binding.RotationVerifiedAt != rotationClaims.VerifiedAt ||
		verified.binding.CompletedAt != delta.CompletedAt ||
		verified.binding.ValidUntil != delta.ValidUntil ||
		verified.binding.HandoffValidUntil != handoffClaims.ValidUntil ||
		verified.binding.RotationValidUntil != rotationClaims.ValidUntil {
		t.Fatalf("private binding does not match exact protected inputs and proof claims: %#v", verified.binding)
	}
	context, contextOK := verified.protectedContextV2()
	if !contextOK || context != verified.binding {
		t.Fatalf("protected context=%#v valid=%v, want exact private binding copy", context, contextOK)
	}
	var zero VerifiedRootRotationCompositionV2
	if _, ok := zero.Claims(); ok {
		t.Fatal("zero composition proof accepted")
	}
	if _, ok := zero.protectedContextV2(); ok {
		t.Fatal("zero composition proof exposed private context")
	}
	verified.claims.NextRotationSequence++
	if _, ok := verified.Claims(); ok {
		t.Fatal("mutated composition delta seal accepted")
	}
	if _, ok := verified.protectedContextV2(); ok {
		t.Fatal("claim-tampered composition proof exposed private context")
	}
	verified, err = VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	verified.binding.CurrentStateV5SHA256 = shaHexV2([]byte("mutated-binding"))
	if _, ok := verified.Claims(); ok {
		t.Fatal("mutated protected binding seal accepted")
	}
	if _, ok := verified.protectedContextV2(); ok {
		t.Fatal("binding-tampered composition proof exposed private context")
	}
	verified, err = VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	verified.seal[0] ^= 0xff
	if _, ok := verified.protectedContextV2(); ok {
		t.Fatal("seal-tampered composition proof exposed private context")
	}
}

func TestVerifyRootRotationCompositionV2RejectsEveryPrivateBindingMutation(t *testing.T) {
	mutations := []struct {
		name   string
		mutate func(*rootRotationCompositionBindingsV2)
	}{
		{name: "current state", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.CurrentStateV5SHA256 = shaHexV2([]byte("other-current-state"))
		}},
		{name: "operation", mutate: func(binding *rootRotationCompositionBindingsV2) { binding.Operation = "commit-bundle" }},
		{name: "handoff trust store pin", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.HandoffTrustStoreSHA256 = shaHexV2([]byte("other-handoff-trust-store"))
		}},
		{name: "handoff verifier build pin", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.HandoffVerifierBuildSHA256 = shaHexV2([]byte("other-handoff-build"))
		}},
		{name: "expected new root pin", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.ExpectedNewRootSHA256 = shaHexV2([]byte("other-new-root"))
		}},
		{name: "handoff receipt artifact", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.HandoffReceiptArtifactSHA256 = shaHexV2([]byte("other-handoff-artifact"))
		}},
		{name: "handoff receipt self", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.HandoffReceiptSelfSHA256 = shaHexV2([]byte("other-handoff-self"))
		}},
		{name: "rotation receipt self", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.RotationReceiptSelfSHA256 = shaHexV2([]byte("other-rotation-self"))
		}},
		{name: "composed receipt", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.ComposedReceiptSHA256 = shaHexV2([]byte("other-composed-receipt"))
		}},
		{name: "authenticated handoff signed at", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.HandoffAttestationSignedAt = "2030-01-01T00:00:00.000000Z"
		}},
		{name: "consumed challenge", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.ConsumedChallengeSHA256 = shaHexV2([]byte("other-consumed-challenge"))
		}},
		{name: "consumed challenge expiry", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.ConsumedChallengeExpiresAt = "2030-01-01T00:00:00.000000Z"
		}},
		{name: "handoff verified at", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.HandoffVerifiedAt = "2030-01-01T00:00:00.000000Z"
		}},
		{name: "rotation verified at", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.RotationVerifiedAt = "2030-01-01T00:00:00.000000Z"
		}},
		{name: "completed at", mutate: func(binding *rootRotationCompositionBindingsV2) { binding.CompletedAt = "2030-01-01T00:00:00.000000Z" }},
		{name: "valid until", mutate: func(binding *rootRotationCompositionBindingsV2) { binding.ValidUntil = "2030-01-01T00:00:00.000000Z" }},
		{name: "handoff valid until", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.HandoffValidUntil = "2030-01-01T00:00:00.000000Z"
		}},
		{name: "rotation valid until", mutate: func(binding *rootRotationCompositionBindingsV2) {
			binding.RotationValidUntil = "2030-01-01T00:00:00.000000Z"
		}},
	}

	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			fixture := newRootRotationCompositionFixtureV2(t, "private-binding", nil)
			verified, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now)
			if err != nil {
				t.Fatal(err)
			}
			mutation.mutate(&verified.binding)
			if _, ok := verified.Claims(); ok {
				t.Fatalf("mutated private binding field %q accepted", mutation.name)
			}
			if _, ok := verified.protectedContextV2(); ok {
				t.Fatalf("mutated private binding field %q exposed", mutation.name)
			}
		})
	}
}

func TestVerifyRootRotationCompositionV2RejectsHandoffArtifactSelfSwap(t *testing.T) {
	fixture := newRootRotationCompositionFixtureV2(t, "artifact-self-swap", nil)
	verified, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	if verified.binding.HandoffReceiptArtifactSHA256 == verified.binding.HandoffReceiptSelfSHA256 {
		t.Fatal("fixture does not distinguish handoff artifact digest from receipt self digest")
	}
	verified.binding.HandoffReceiptArtifactSHA256, verified.binding.HandoffReceiptSelfSHA256 =
		verified.binding.HandoffReceiptSelfSHA256, verified.binding.HandoffReceiptArtifactSHA256
	if _, ok := verified.Claims(); ok {
		t.Fatal("interchanged handoff receipt artifact/self binding accepted")
	}
	if _, ok := verified.protectedContextV2(); ok {
		t.Fatal("interchanged handoff receipt artifact/self binding exposed")
	}
}

func TestVerifyRootRotationCompositionV2RejectsZeroTamperedAndCrossBoundProofs(t *testing.T) {
	tests := []struct {
		name     string
		expected FailureClassV2
		mutate   func(*testing.T, *rootRotationCompositionFixtureV2)
	}{
		{name: "zero handoff proof", expected: FailureTrustV2, mutate: func(_ *testing.T, f *rootRotationCompositionFixtureV2) { f.handoff = VerifiedHandoffV2{} }},
		{name: "zero rotation proof", expected: FailureTrustV2, mutate: func(_ *testing.T, f *rootRotationCompositionFixtureV2) { f.rotation = VerifiedTrustRotationV2{} }},
		{name: "tampered handoff proof", expected: FailureTrustV2, mutate: func(_ *testing.T, f *rootRotationCompositionFixtureV2) { f.handoff.claims.KeyID = "forged.key" }},
		{name: "tampered rotation proof", expected: FailureTrustV2, mutate: func(_ *testing.T, f *rootRotationCompositionFixtureV2) {
			f.rotation.claims.NewRootSHA256 = shaHexV2([]byte("forged-root"))
		}},
		{name: "wrong state pin", expected: FailureTrustV2, mutate: func(_ *testing.T, f *rootRotationCompositionFixtureV2) {
			f.authority.CurrentStateV5SHA256 = shaHexV2([]byte("wrong-state"))
		}},
		{name: "noncanonical state", expected: FailureCanonicalV2, mutate: func(_ *testing.T, f *rootRotationCompositionFixtureV2) {
			f.authority.CurrentStateV5 += " "
			f.authority.CurrentStateV5SHA256 = shaHexV2([]byte(f.authority.CurrentStateV5))
		}},
		{name: "wrong exact challenge", expected: FailureBindingV2, mutate: func(t *testing.T, f *rootRotationCompositionFixtureV2) {
			other := newRootRotationCompositionFixtureV2(t, "other-challenge", nil)
			f.authority.HandoffChallenge = other.authority.HandoffChallenge
		}},
		{name: "wrong handoff trust pin", expected: FailureBindingV2, mutate: func(_ *testing.T, f *rootRotationCompositionFixtureV2) {
			f.authority.HandoffTrustStoreSHA256 = shaHexV2([]byte("wrong-trust"))
		}},
		{name: "wrong protected build", expected: FailureBindingV2, mutate: func(_ *testing.T, f *rootRotationCompositionFixtureV2) {
			f.authority.HandoffVerifierBuildSHA256 = shaHexV2([]byte("wrong-build"))
		}},
		{name: "wrong new root pin", expected: FailureBindingV2, mutate: func(_ *testing.T, f *rootRotationCompositionFixtureV2) {
			f.authority.ExpectedNewRootSHA256 = shaHexV2([]byte("wrong-new-root"))
		}},
		{name: "handoff operation", expected: FailureBindingV2, mutate: func(t *testing.T, f *rootRotationCompositionFixtureV2) {
			proof, challenge, pin := buildRootRotationHandoffV2(t, f.rotationFixture, f.rotationFixture.evidence.Receipt, "commit-bundle", f.salt)
			f.handoff, f.authority.HandoffChallenge, f.authority.HandoffTrustStoreSHA256 = proof, challenge, pin
		}},
		{name: "composed receipt", expected: FailureBindingV2, mutate: func(t *testing.T, f *rootRotationCompositionFixtureV2) {
			proof, challenge, pin := buildRootRotationHandoffV2(t, f.rotationFixture, `{"other":"receipt"}`, rootRotationOperationV2, f.salt)
			f.handoff, f.authority.HandoffChallenge, f.authority.HandoffTrustStoreSHA256 = proof, challenge, pin
		}},
		{name: "mixed handoff proof", expected: FailureBindingV2, mutate: func(t *testing.T, f *rootRotationCompositionFixtureV2) {
			other := newRootRotationCompositionFixtureV2(t, "mixed-handoff", nil)
			f.handoff = other.handoff
		}},
		{name: "mixed rotation proof", expected: FailureBindingV2, mutate: func(t *testing.T, f *rootRotationCompositionFixtureV2) {
			other := newRootRotationCompositionFixtureV2(t, "mixed-rotation", func(state *finalitytrustfloor.StateV5) {
				state.RevocationSequence = 1
				state.CurrentRevocationSHA256 = shaHexV2([]byte("unrelated-revocation"))
				state.RevokedTargets = []finalitytrustfloor.RevokedTargetV3{{Kind: "OBSERVER_MANIFEST", Value: shaHexV2([]byte("unrelated-manifest"))}}
			})
			f.rotation = other.rotation
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newRootRotationCompositionFixtureV2(t, "primary", nil)
			test.mutate(t, &fixture)
			_, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now)
			if ClassOfV2(err) != test.expected {
				t.Fatalf("got %#v (%s), want %s", err, ClassOfV2(err), test.expected)
			}
		})
	}
}

func TestVerifyRootRotationCompositionV2RejectsStateMismatchConsumedAndPending(t *testing.T) {
	tests := []struct {
		name     string
		expected FailureClassV2
		mutate   func(*finalitytrustfloor.StateV5, *rootRotationCompositionFixtureV2)
	}{
		{name: "old root mismatch", expected: FailureBindingV2, mutate: func(state *finalitytrustfloor.StateV5, _ *rootRotationCompositionFixtureV2) {
			state.RootSHA256 = shaHexV2([]byte("other-old-root"))
		}},
		{name: "bundle mismatch", expected: FailureBindingV2, mutate: func(state *finalitytrustfloor.StateV5, _ *rootRotationCompositionFixtureV2) {
			state.CurrentBundleSHA256 = shaHexV2([]byte("other-bundle"))
		}},
		{name: "minimum sequence mismatch", expected: FailureBindingV2, mutate: func(state *finalitytrustfloor.StateV5, _ *rootRotationCompositionFixtureV2) {
			state.MinimumBundleSequence++
		}},
		{name: "previous rotation mismatch", expected: FailureBindingV2, mutate: func(state *finalitytrustfloor.StateV5, _ *rootRotationCompositionFixtureV2) {
			state.RotationSequence = 1
			state.CurrentRotationSHA256 = shaHexV2([]byte("previous-rotation"))
		}},
		{name: "revocation pointer mismatch", expected: FailureBindingV2, mutate: func(state *finalitytrustfloor.StateV5, _ *rootRotationCompositionFixtureV2) {
			state.RevocationSequence = 1
			state.CurrentRevocationSHA256 = shaHexV2([]byte("revocation-pointer"))
		}},
		{name: "consumed challenge", expected: FailureRollbackV2, mutate: func(state *finalitytrustfloor.StateV5, f *rootRotationCompositionFixtureV2) {
			claims, _ := f.handoff.Claims()
			state.ConsumedHandoffs = append(state.ConsumedHandoffs, finalitytrustfloor.ConsumedHandoffV4{ChallengeSHA256: claims.ChallengeSHA256, ExpiresAt: claims.ValidUntil})
			sort.Slice(state.ConsumedHandoffs, func(i, j int) bool {
				return state.ConsumedHandoffs[i].ChallengeSHA256 < state.ConsumedHandoffs[j].ChallengeSHA256
			})
		}},
		{name: "pending anchor prepare", expected: FailureBindingV2, mutate: func(state *finalitytrustfloor.StateV5, _ *rootRotationCompositionFixtureV2) {
			state.PendingPrepareSHA256 = shaHexV2([]byte("pending-prepare"))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newRootRotationCompositionFixtureV2(t, "state", nil)
			mutateRootRotationCompositionStateV2(t, &fixture, func(state *finalitytrustfloor.StateV5) { test.mutate(state, &fixture) })
			_, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now)
			if ClassOfV2(err) != test.expected {
				t.Fatalf("got %#v (%s), want %s", err, ClassOfV2(err), test.expected)
			}
		})
	}
}

func TestVerifyRootRotationCompositionV2RechecksEveryStateV5Revocation(t *testing.T) {
	targets := []struct {
		name  string
		kind  string
		value func(rootRotationCompositionFixtureV2) string
	}{
		{name: "old root", kind: "ROOT", value: func(f rootRotationCompositionFixtureV2) string {
			claims, _ := f.rotation.Claims()
			return claims.OldRootSHA256
		}},
		{name: "new root", kind: "ROOT", value: func(f rootRotationCompositionFixtureV2) string {
			claims, _ := f.rotation.Claims()
			return claims.NewRootSHA256
		}},
		{name: "current bundle", kind: "TRUST_BUNDLE", value: func(f rootRotationCompositionFixtureV2) string {
			claims, _ := f.rotation.Claims()
			return claims.CurrentBundleSHA256
		}},
		{name: "verifier build", kind: "VERIFIER_BUILD", value: func(f rootRotationCompositionFixtureV2) string { return f.authority.HandoffVerifierBuildSHA256 }},
		{name: "handoff verifier key", kind: "ROOT_KEY", value: func(f rootRotationCompositionFixtureV2) string { claims, _ := f.handoff.Claims(); return claims.KeyID }},
		{name: "old signer key a", kind: "ROOT_KEY", value: func(_ rootRotationCompositionFixtureV2) string { return "old-key-a" }},
		{name: "old signer key b", kind: "ROOT_KEY", value: func(_ rootRotationCompositionFixtureV2) string { return "old-key-b" }},
		{name: "new root key a", kind: "ROOT_KEY", value: func(_ rootRotationCompositionFixtureV2) string { return "new-key-a" }},
		{name: "new root key b", kind: "ROOT_KEY", value: func(_ rootRotationCompositionFixtureV2) string { return "new-key-b" }},
		{name: "new root key c", kind: "ROOT_KEY", value: func(_ rootRotationCompositionFixtureV2) string { return "new-key-c" }},
	}
	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			fixture := newRootRotationCompositionFixtureV2(t, "revoked", nil)
			value := target.value(fixture)
			mutateRootRotationCompositionStateV2(t, &fixture, func(state *finalitytrustfloor.StateV5) {
				state.RevocationSequence = 1
				state.CurrentRevocationSHA256 = shaHexV2([]byte("composition-revocation-" + target.name))
				state.RevokedTargets = append(state.RevokedTargets, finalitytrustfloor.RevokedTargetV3{Kind: target.kind, Value: value})
				sort.Slice(state.RevokedTargets, func(i, j int) bool {
					return state.RevokedTargets[i].Kind+"\x00"+state.RevokedTargets[i].Value < state.RevokedTargets[j].Kind+"\x00"+state.RevokedTargets[j].Value
				})
			})
			if _, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now); ClassOfV2(err) != FailureTrustV2 {
				t.Fatalf("got %#v (%s)", err, ClassOfV2(err))
			}
		})
	}
}

func TestVerifyRootRotationCompositionV2AllowsRevokedUnusedOldRootKey(t *testing.T) {
	fixture := newRootRotationCompositionFixtureV2(t, "unused-old-key", func(state *finalitytrustfloor.StateV5) {
		state.RevocationSequence = 1
		state.CurrentRevocationSHA256 = shaHexV2([]byte("unused-old-key-revocation"))
		state.RevokedTargets = []finalitytrustfloor.RevokedTargetV3{{Kind: "ROOT_KEY", Value: "old-key-c"}}
	})
	verified, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := verified.Claims(); !ok {
		t.Fatal("valid unused-old-key rotation composition seal rejected")
	}
}

func TestVerifyRootRotationCompositionV2UsesCompletionClockAndStrictMargin(t *testing.T) {
	fixture := newRootRotationCompositionFixtureV2(t, "clock", nil)
	if _, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, time.Time{}); ClassOfV2(err) != FailureInputV2 {
		t.Fatalf("zero completion clock got %#v (%s)", err, ClassOfV2(err))
	}
	if _, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now.Add(-time.Microsecond)); ClassOfV2(err) != FailureTimeV2 {
		t.Fatalf("clock rollback got %#v (%s)", err, ClassOfV2(err))
	}
	if _, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now.Add(90*time.Second)); ClassOfV2(err) != FailureTimeV2 {
		t.Fatalf("exact margin got %#v (%s)", err, ClassOfV2(err))
	}
	if _, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now.Add(90*time.Second-time.Microsecond)); err != nil {
		t.Fatalf("one microsecond beyond strict margin rejected: %v", err)
	}
}

func buildRootRotationHandoffV2(t *testing.T, rotationFixture trustRotationFixtureV2, composedReceipt, operation, salt string) (VerifiedHandoffV2, string, string) {
	t.Helper()
	now := rotationFixture.now
	build := rotationFixture.authority.ProtectedVerifierBuildSHA256
	seed := sha256.Sum256([]byte("root-rotation-composition-handoff-key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	stamp := func(value time.Time) string { return value.UTC().Truncate(time.Microsecond).Format(canonicalLayoutV2) }
	trust := finalityhandoff.TrustStoreV1{
		Schema: finalityhandoff.TrustStoreSchemaV1, VerificationPolicyVersion: 1, Sequence: 1,
		IssuedAt: stamp(now.Add(-2 * time.Hour)), NotBefore: stamp(now.Add(-time.Hour)), ExpiresAt: stamp(now.Add(time.Hour)),
		Keys: []finalityhandoff.VerifierKeyV1{{
			KeyID: "rotation.verifier.key", VerifierID: "rotation.verifier", TrustRootID: "rotation.handoff.root",
			Algorithm: finalityhandoff.AlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)),
			AllowedBuildSHA256: []string{build}, AllowedOperations: []string{operation},
			NotBefore: stamp(now.Add(-time.Hour)), ExpiresAt: stamp(now.Add(time.Hour)),
		}},
	}
	trustRaw, err := finalityhandoff.CanonicalTrustStoreV1(trust)
	if err != nil {
		t.Fatal(err)
	}
	trustPin := shaHexV2(trustRaw)
	nonce := sha256.Sum256([]byte("root-rotation-composition-challenge-" + salt + "-" + operation))
	challenge := finalityhandoff.ChallengeV1{
		Schema: finalityhandoff.ChallengeSchemaV1, VerificationPolicyVersion: 1,
		ChallengeID: "rotation.challenge." + salt, Nonce: base64.RawURLEncoding.EncodeToString(nonce[:]),
		Operation: operation, ExpectedFloorSHA256: rotationFixture.authority.TrustFloorStateSHA256,
		IssuedAt: stamp(now.Add(-time.Minute)), ExpiresAt: stamp(now.Add(2 * time.Minute)),
	}
	challengeRaw, err := finalityhandoff.CanonicalChallengeV1(challenge)
	if err != nil {
		t.Fatal(err)
	}
	attestation := finalityhandoff.AttestationV1{
		Schema: finalityhandoff.AttestationSchemaV1, VerificationPolicyVersion: 1,
		ChallengeSHA256: shaHexV2(challengeRaw), ReceiptFileSHA256: shaHexV2([]byte(composedReceipt)),
		Operation: operation, ExpectedFloorSHA256: rotationFixture.authority.TrustFloorStateSHA256,
		VerifierBuildSHA256: build, VerifierID: "rotation.verifier", TrustRootID: "rotation.handoff.root",
		KeyID: "rotation.verifier.key", Algorithm: finalityhandoff.AlgorithmV1,
		SignedAt: stamp(now.Add(-30 * time.Second)), ExpiresAt: stamp(now.Add(2 * time.Minute)),
	}
	unsigned, err := json.Marshal(attestation)
	if err != nil {
		t.Fatal(err)
	}
	preimage := append(append([]byte(finalityhandoff.SignatureDomainV1), 0), unsigned...)
	attestation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, preimage))
	attestationRaw, err := finalityhandoff.CanonicalAttestationV1(attestation)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := finalityhandoff.Verify(trustRaw, trustPin, challengeRaw, attestationRaw, []byte(composedReceipt), operation, build, now)
	if err != nil {
		t.Fatal(err)
	}
	receiptRaw, err := finalityhandoff.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyHandoffV2(
		HandoffEvidenceV2{Challenge: string(challengeRaw), Attestation: string(attestationRaw), Receipt: string(receiptRaw), ComposedReceipt: composedReceipt},
		HandoffAuthorityV2{
			TrustStore: string(trustRaw), TrustStoreSHA256: trustPin, ExpectedChallenge: string(challengeRaw),
			ExpectedOperation: operation, ExpectedVerifierBuildSHA256: build,
			ExpectedFloorSHA256: rotationFixture.authority.TrustFloorStateSHA256,
		},
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	return verified, string(challengeRaw), trustPin
}

func mutateRootRotationCompositionStateV2(t *testing.T, fixture *rootRotationCompositionFixtureV2, mutate func(*finalitytrustfloor.StateV5)) {
	t.Helper()
	state, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(fixture.authority.CurrentStateV5))
	if err != nil {
		t.Fatal(err)
	}
	mutate(&state)
	raw, err := finalitytrustfloor.CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	fixture.authority.CurrentStateV5 = string(raw)
	fixture.authority.CurrentStateV5SHA256 = shaHexV2(raw)
}
