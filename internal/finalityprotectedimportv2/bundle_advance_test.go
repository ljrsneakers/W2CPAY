package finalityprotectedimportv2

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

type bundleAdvanceCompositionFixtureV2 struct {
	now       time.Time
	handoff   VerifiedHandoffV2
	trust     VerifiedTrustDistributionV2
	authority BundleAdvanceCompositionAuthorityV2
}

func newBundleAdvanceCompositionFixtureV2(t *testing.T) bundleAdvanceCompositionFixtureV2 {
	return newBundleAdvanceCompositionFixtureWithOptionsV2(t, "primary", 2*time.Minute)
}

func newBundleAdvanceCompositionFixtureWithOptionsV2(t *testing.T, manifestTag string, handoffValidity time.Duration) bundleAdvanceCompositionFixtureV2 {
	t.Helper()
	trustFixture := newTrustDistributionFixtureV2(t)
	if manifestTag != "primary" {
		reissueTrustBundleManifestV2(t, &trustFixture, manifestTag)
	}
	trustProof, err := VerifyTrustDistributionV2(trustFixture.evidence, trustFixture.authority, trustFixture.now)
	if err != nil {
		t.Fatal(err)
	}
	stateSHA256 := trustFixture.authority.TrustFloorStateSHA256
	handoffProof, challenge, trustPin, build := newCompositionHandoffV2(
		t, trustFixture.now, stateSHA256, trustFixture.evidence.Receipt,
		bundleAdvanceOperationV2, trustFixture.authority.ExpectedVerifierBuildSHA256, handoffValidity, manifestTag,
	)
	return bundleAdvanceCompositionFixtureV2{
		now: trustFixture.now, handoff: handoffProof, trust: trustProof,
		authority: BundleAdvanceCompositionAuthorityV2{
			CurrentStateV5:                       trustFixture.authority.TrustFloorState,
			CurrentStateV5SHA256:                 stateSHA256,
			HandoffChallenge:                     challenge,
			HandoffTrustStoreSHA256:              trustPin,
			HandoffVerifierBuildSHA256:           build,
			ObserverManifestSHA256:               trustFixture.authority.ExpectedObserverManifestSHA256,
			TrustDistributionVerifierBuildSHA256: trustFixture.authority.ExpectedVerifierBuildSHA256,
		},
	}
}

func TestVerifyBundleAdvanceCompositionV2DerivesSealedDelta(t *testing.T) {
	fixture := newBundleAdvanceCompositionFixtureV2(t)
	verified, err := VerifyBundleAdvanceCompositionV2(fixture.handoff, fixture.trust, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	handoff, _ := fixture.handoff.Claims()
	trust, _ := fixture.trust.Claims()
	claims, ok := verified.Claims()
	if !ok || claims.NextBundleSequence != trust.Sequence || claims.NextBundleSHA256 != trust.BundleSHA256 ||
		claims.ConsumedChallengeSHA256 != handoff.ChallengeSHA256 ||
		claims.ConsumedChallengeExpiresAt != handoff.ValidUntil ||
		claims.CompletedAt != formatTimeV2(fixture.now) || claims.ValidUntil != trust.ValidUntil {
		t.Fatalf("claims=%#v valid=%v", claims, ok)
	}

	var zero VerifiedBundleAdvanceCompositionV2
	if _, ok := zero.Claims(); ok {
		t.Fatal("zero composition proof accepted")
	}
	verified.claims.NextBundleSequence++
	if _, ok := verified.Claims(); ok {
		t.Fatal("mutated delta seal accepted")
	}
	verified, err = VerifyBundleAdvanceCompositionV2(fixture.handoff, fixture.trust, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	verified.context.CurrentStateV5SHA256 = shaHexV2([]byte("mutated-state"))
	if _, ok := verified.Claims(); ok {
		t.Fatal("mutated protected context accepted")
	}
}

func TestVerifiedBundleAdvanceCompositionV2SealsEveryPrivateContextField(t *testing.T) {
	fixture := newBundleAdvanceCompositionFixtureV2(t)
	verified, err := VerifyBundleAdvanceCompositionV2(fixture.handoff, fixture.trust, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	handoff, handoffOK := fixture.handoff.Claims()
	trust, trustOK := fixture.trust.Claims()
	context, contextOK := verified.protectedContextV2()
	if !handoffOK || !trustOK || !contextOK {
		t.Fatal("valid fixture did not expose sealed private context")
	}
	if context.CurrentStateV5SHA256 != fixture.authority.CurrentStateV5SHA256 ||
		context.Operation != bundleAdvanceOperationV2 ||
		context.HandoffTrustStoreSHA256 != fixture.authority.HandoffTrustStoreSHA256 ||
		context.HandoffVerifierBuildSHA256 != fixture.authority.HandoffVerifierBuildSHA256 ||
		context.ObserverManifestSHA256 != fixture.authority.ObserverManifestSHA256 ||
		context.TrustDistributionVerifierBuildSHA256 != fixture.authority.TrustDistributionVerifierBuildSHA256 ||
		context.HandoffReceiptArtifactSHA256 != handoff.ReceiptArtifactSHA256 ||
		context.HandoffReceiptSelfSHA256 != handoff.ReceiptSelfSHA256 ||
		context.TrustReceiptSelfSHA256 != trust.ReceiptSelfSHA256 ||
		context.HandoffAttestationSignedAt != handoff.AttestationSignedAt ||
		context.HandoffVerifiedAt != handoff.VerifiedAt ||
		context.TrustVerifiedAt != trust.VerifiedAt ||
		context.HandoffValidUntil != handoff.ValidUntil ||
		context.TrustValidUntil != trust.ValidUntil ||
		context.ConsumedChallengeSHA256 != handoff.ChallengeSHA256 ||
		context.ConsumedChallengeExpiresAt != handoff.ValidUntil ||
		context.CompletedAt != formatTimeV2(fixture.now) ||
		context.ValidUntil != trust.ValidUntil {
		t.Fatalf("unexpected protected context: %#v", context)
	}
	if context.HandoffReceiptArtifactSHA256 == context.HandoffReceiptSelfSHA256 {
		t.Fatal("fixture must distinguish the Handoff receipt artifact from its self digest")
	}

	tests := []struct {
		name   string
		mutate func(*bundleAdvanceCompositionContextV2)
	}{
		{name: "current state", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.CurrentStateV5SHA256 = shaHexV2([]byte("other-state"))
		}},
		{name: "operation", mutate: func(value *bundleAdvanceCompositionContextV2) { value.Operation = "commit-rotation" }},
		{name: "handoff trust pin", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.HandoffTrustStoreSHA256 = shaHexV2([]byte("other-handoff-trust"))
		}},
		{name: "handoff build pin", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.HandoffVerifierBuildSHA256 = shaHexV2([]byte("other-handoff-build"))
		}},
		{name: "observer manifest pin", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.ObserverManifestSHA256 = shaHexV2([]byte("other-manifest"))
		}},
		{name: "trust distribution build pin", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.TrustDistributionVerifierBuildSHA256 = shaHexV2([]byte("other-trust-build"))
		}},
		{name: "handoff receipt artifact", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.HandoffReceiptArtifactSHA256 = shaHexV2([]byte("other-handoff-artifact"))
		}},
		{name: "handoff receipt self", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.HandoffReceiptSelfSHA256 = shaHexV2([]byte("other-handoff-self"))
		}},
		{name: "handoff artifact self interchange", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.HandoffReceiptArtifactSHA256, value.HandoffReceiptSelfSHA256 = value.HandoffReceiptSelfSHA256, value.HandoffReceiptArtifactSHA256
		}},
		{name: "trust receipt self", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.TrustReceiptSelfSHA256 = shaHexV2([]byte("other-trust-self"))
		}},
		{name: "authenticated handoff signed at", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.HandoffAttestationSignedAt = formatTimeV2(fixture.now.Add(-time.Microsecond))
		}},
		{name: "handoff verified at", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.HandoffVerifiedAt = formatTimeV2(fixture.now.Add(time.Microsecond))
		}},
		{name: "trust verified at", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.TrustVerifiedAt = formatTimeV2(fixture.now.Add(time.Microsecond))
		}},
		{name: "handoff valid until", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.HandoffValidUntil = formatTimeV2(fixture.now.Add(5 * time.Minute))
		}},
		{name: "trust valid until", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.TrustValidUntil = formatTimeV2(fixture.now.Add(5 * time.Minute))
		}},
		{name: "consumed challenge", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.ConsumedChallengeSHA256 = shaHexV2([]byte("other-challenge"))
		}},
		{name: "consumed challenge expiry", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.ConsumedChallengeExpiresAt = formatTimeV2(fixture.now.Add(5 * time.Minute))
		}},
		{name: "completed at", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.CompletedAt = formatTimeV2(fixture.now.Add(time.Microsecond))
		}},
		{name: "composition valid until", mutate: func(value *bundleAdvanceCompositionContextV2) {
			value.ValidUntil = formatTimeV2(fixture.now.Add(5 * time.Minute))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mutated := verified
			test.mutate(&mutated.context)
			if _, ok := mutated.Claims(); ok {
				t.Fatal("mutated private context accepted by Claims")
			}
			if _, ok := mutated.protectedContextV2(); ok {
				t.Fatal("mutated private context exposed by protectedContextV2")
			}
		})
	}
}

func TestVerifyBundleAdvanceCompositionV2RejectsInvalidProofs(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*bundleAdvanceCompositionFixtureV2)
	}{
		{name: "zero handoff proof", mutate: func(f *bundleAdvanceCompositionFixtureV2) { f.handoff = VerifiedHandoffV2{} }},
		{name: "zero trust proof", mutate: func(f *bundleAdvanceCompositionFixtureV2) { f.trust = VerifiedTrustDistributionV2{} }},
		{name: "tampered handoff proof", mutate: func(f *bundleAdvanceCompositionFixtureV2) { f.handoff.claims.KeyID = "key.tampered" }},
		{name: "tampered trust proof", mutate: func(f *bundleAdvanceCompositionFixtureV2) { f.trust.claims.Sequence++ }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newBundleAdvanceCompositionFixtureV2(t)
			test.mutate(&fixture)
			_, err := VerifyBundleAdvanceCompositionV2(fixture.handoff, fixture.trust, fixture.authority, fixture.now)
			if ClassOfV2(err) != FailureTrustV2 {
				t.Fatalf("got %#v (%s)", err, ClassOfV2(err))
			}
		})
	}
	fixture := newBundleAdvanceCompositionFixtureV2(t)
	if _, err := VerifyBundleAdvanceCompositionV2(fixture.handoff, fixture.trust, fixture.authority, time.Time{}); ClassOfV2(err) != FailureInputV2 {
		t.Fatalf("zero completion time got %#v", err)
	}
}

func TestVerifyBundleAdvanceCompositionV2CrossBindingMatrix(t *testing.T) {
	tests := []struct {
		name     string
		expected FailureClassV2
		mutate   func(*testing.T, *bundleAdvanceCompositionFixtureV2)
	}{
		{name: "wrong current state pin", expected: FailureTrustV2, mutate: func(_ *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			f.authority.CurrentStateV5SHA256 = shaHexV2([]byte("wrong-state"))
		}},
		{name: "noncanonical current state", expected: FailureCanonicalV2, mutate: func(_ *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			f.authority.CurrentStateV5 += "\n"
			f.authority.CurrentStateV5SHA256 = shaHexV2([]byte(f.authority.CurrentStateV5))
		}},
		{name: "unfinished current state", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			setCompositionStateV2(t, f, func(state *finalitytrustfloor.StateV5) {
				state.PendingPrepareSHA256 = shaHexV2([]byte("pending-prepare"))
			})
		}},
		{name: "incoherent rotation pointer", expected: FailureCanonicalV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			setUnvalidatedCompositionStateV2(t, f, func(state *finalitytrustfloor.StateV5) { state.RotationSequence = 1 })
		}},
		{name: "incoherent revocation pointer", expected: FailureCanonicalV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			setUnvalidatedCompositionStateV2(t, f, func(state *finalitytrustfloor.StateV5) { state.RevocationSequence = 1 })
		}},
		{name: "wrong exact challenge", expected: FailureBindingV2, mutate: mutateCompositionChallengeV2},
		{name: "wrong handoff trust pin", expected: FailureBindingV2, mutate: func(_ *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			f.authority.HandoffTrustStoreSHA256 = shaHexV2([]byte("wrong-handoff-trust"))
		}},
		{name: "wrong handoff build pin", expected: FailureBindingV2, mutate: func(_ *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			f.authority.HandoffVerifierBuildSHA256 = shaHexV2([]byte("wrong-handoff-build"))
		}},
		{name: "different verifier builds", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			other := shaHexV2([]byte("different-verifier-build"))
			resealHandoffClaimsV2(t, f, func(claims *HandoffClaimsV2) { claims.VerifierBuildSHA256 = other })
			f.authority.HandoffVerifierBuildSHA256 = other
		}},
		{name: "wrong observer manifest pin", expected: FailureBindingV2, mutate: func(_ *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			f.authority.ObserverManifestSHA256 = shaHexV2([]byte("wrong-manifest"))
		}},
		{name: "wrong trust distribution build pin", expected: FailureBindingV2, mutate: func(_ *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			f.authority.TrustDistributionVerifierBuildSHA256 = shaHexV2([]byte("wrong-trust-build"))
		}},
		{name: "handoff operation", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealHandoffClaimsV2(t, f, func(claims *HandoffClaimsV2) { claims.Operation = "commit-rotation" })
		}},
		{name: "handoff floor", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealHandoffClaimsV2(t, f, func(claims *HandoffClaimsV2) { claims.ExpectedFloorSHA256 = shaHexV2([]byte("other-floor")) })
		}},
		{name: "handoff challenge digest", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealHandoffClaimsV2(t, f, func(claims *HandoffClaimsV2) { claims.ChallengeSHA256 = shaHexV2([]byte("other-challenge")) })
		}},
		{name: "handoff composed trust receipt", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealHandoffClaimsV2(t, f, func(claims *HandoffClaimsV2) { claims.ComposedReceiptSHA256 = shaHexV2([]byte("other-receipt")) })
		}},
		{name: "trust floor state", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealTrustClaimsV2(t, f, func(claims *TrustDistributionClaimsV2) {
				claims.TrustFloorStateSHA256 = shaHexV2([]byte("other-state"))
			})
		}},
		{name: "trust root", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealTrustClaimsV2(t, f, func(claims *TrustDistributionClaimsV2) { claims.RootSHA256 = shaHexV2([]byte("other-root")) })
		}},
		{name: "trust minimum sequence", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealTrustClaimsV2(t, f, func(claims *TrustDistributionClaimsV2) { claims.AuthorityMinimumSequence++ })
		}},
		{name: "trust previous bundle", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealTrustClaimsV2(t, f, func(claims *TrustDistributionClaimsV2) {
				claims.PreviousBundleSHA256 = shaHexV2([]byte("other-current-bundle"))
			})
		}},
		{name: "trust revocation sequence", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealTrustClaimsV2(t, f, func(claims *TrustDistributionClaimsV2) { claims.RevocationSequence++ })
		}},
		{name: "trust revocation pointer", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealTrustClaimsV2(t, f, func(claims *TrustDistributionClaimsV2) {
				claims.CurrentRevocationSHA256 = shaHexV2([]byte("other-revocation"))
			})
		}},
		{name: "trust receipt artifact", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealTrustClaimsV2(t, f, func(claims *TrustDistributionClaimsV2) {
				claims.ReceiptArtifactSHA256 = shaHexV2([]byte("other-trust-receipt"))
			})
		}},
		{name: "trust observer manifest", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealTrustClaimsV2(t, f, func(claims *TrustDistributionClaimsV2) {
				claims.ObserverManifestSHA256 = shaHexV2([]byte("other-manifest"))
			})
		}},
		{name: "trust verifier build", expected: FailureBindingV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealTrustClaimsV2(t, f, func(claims *TrustDistributionClaimsV2) { claims.VerifierBuildSHA256 = shaHexV2([]byte("other-build")) })
		}},
		{name: "non-advancing sequence", expected: FailureRollbackV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealTrustClaimsV2(t, f, func(claims *TrustDistributionClaimsV2) { claims.Sequence = claims.AuthorityMinimumSequence })
		}},
		{name: "next bundle equals current bundle", expected: FailureRollbackV2, mutate: func(t *testing.T, f *bundleAdvanceCompositionFixtureV2) {
			resealTrustClaimsV2(t, f, func(claims *TrustDistributionClaimsV2) { claims.BundleSHA256 = claims.PreviousBundleSHA256 })
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newBundleAdvanceCompositionFixtureV2(t)
			test.mutate(t, &fixture)
			_, err := VerifyBundleAdvanceCompositionV2(fixture.handoff, fixture.trust, fixture.authority, fixture.now)
			if ClassOfV2(err) != test.expected {
				t.Fatalf("got %#v (%s), want %s", err, ClassOfV2(err), test.expected)
			}
		})
	}
}

func TestVerifyBundleAdvanceCompositionV2RejectsConsumedChallenge(t *testing.T) {
	fixture := newBundleAdvanceCompositionFixtureV2(t)
	handoff, _ := fixture.handoff.Claims()
	setCompositionStateV2(t, &fixture, func(state *finalitytrustfloor.StateV5) {
		state.ConsumedHandoffs = append(state.ConsumedHandoffs, finalitytrustfloor.ConsumedHandoffV4{
			ChallengeSHA256: handoff.ChallengeSHA256, ExpiresAt: handoff.ValidUntil,
		})
	})
	if _, err := VerifyBundleAdvanceCompositionV2(fixture.handoff, fixture.trust, fixture.authority, fixture.now); ClassOfV2(err) != FailureRollbackV2 {
		t.Fatalf("consumed challenge got %#v (%s)", err, ClassOfV2(err))
	}
}

func TestVerifyBundleAdvanceCompositionV2RechecksHandoffRevocations(t *testing.T) {
	tests := []struct {
		kind  string
		value func(HandoffClaimsV2) string
	}{
		{kind: "VERIFIER_BUILD", value: func(claims HandoffClaimsV2) string { return claims.VerifierBuildSHA256 }},
		{kind: "ROOT_KEY", value: func(claims HandoffClaimsV2) string { return claims.KeyID }},
	}
	for _, test := range tests {
		t.Run(test.kind, func(t *testing.T) {
			fixture := newBundleAdvanceCompositionFixtureV2(t)
			handoff, _ := fixture.handoff.Claims()
			setCompositionStateV2(t, &fixture, func(state *finalitytrustfloor.StateV5) {
				state.RevocationSequence = 1
				state.CurrentRevocationSHA256 = shaHexV2([]byte("legacy-handoff-revocation"))
				state.RevokedTargets = []finalitytrustfloor.RevokedTargetV3{{Kind: test.kind, Value: test.value(handoff)}}
			})
			if _, err := VerifyBundleAdvanceCompositionV2(fixture.handoff, fixture.trust, fixture.authority, fixture.now); ClassOfV2(err) != FailureTrustV2 {
				t.Fatalf("got %#v (%s)", err, ClassOfV2(err))
			}
		})
	}
}

func TestVerifyBundleAdvanceCompositionV2RejectsMixedValidProofs(t *testing.T) {
	first := newBundleAdvanceCompositionFixtureV2(t)
	second := newBundleAdvanceCompositionFixtureWithOptionsV2(t, "alternate", 2*time.Minute)
	authority := first.authority
	authority.ObserverManifestSHA256 = second.authority.ObserverManifestSHA256
	authority.TrustDistributionVerifierBuildSHA256 = second.authority.TrustDistributionVerifierBuildSHA256
	if _, err := VerifyBundleAdvanceCompositionV2(first.handoff, second.trust, authority, first.now); ClassOfV2(err) != FailureBindingV2 {
		t.Fatalf("mixed valid proofs got %#v (%s)", err, ClassOfV2(err))
	}
}

func TestVerifyBundleAdvanceCompositionV2CompletionAndStrictMargins(t *testing.T) {
	fixture := newBundleAdvanceCompositionFixtureV2(t)
	if _, err := VerifyBundleAdvanceCompositionV2(fixture.handoff, fixture.trust, fixture.authority, fixture.now.Add(-time.Microsecond)); ClassOfV2(err) != FailureTimeV2 {
		t.Fatalf("completion rollback got %#v", err)
	}

	handoffExact := newBundleAdvanceCompositionFixtureWithOptionsV2(t, "primary", 90*time.Second)
	if _, err := VerifyBundleAdvanceCompositionV2(handoffExact.handoff, handoffExact.trust, handoffExact.authority, handoffExact.now.Add(time.Minute)); ClassOfV2(err) != FailureTimeV2 {
		t.Fatalf("exact Handoff margin got %#v", err)
	}
	if _, err := VerifyBundleAdvanceCompositionV2(handoffExact.handoff, handoffExact.trust, handoffExact.authority, handoffExact.now.Add(time.Minute-time.Microsecond)); err != nil {
		t.Fatalf("Handoff margin plus one microsecond rejected: %v", err)
	}

	trustExact := newBundleAdvanceCompositionFixtureWithOptionsV2(t, "primary", 3*time.Minute)
	if _, err := VerifyBundleAdvanceCompositionV2(trustExact.handoff, trustExact.trust, trustExact.authority, trustExact.now.Add(90*time.Second)); ClassOfV2(err) != FailureTimeV2 {
		t.Fatalf("exact trust margin got %#v", err)
	}
	if _, err := VerifyBundleAdvanceCompositionV2(trustExact.handoff, trustExact.trust, trustExact.authority, trustExact.now.Add(90*time.Second-time.Microsecond)); err != nil {
		t.Fatalf("trust margin plus one microsecond rejected: %v", err)
	}
}

func newCompositionHandoffV2(t *testing.T, now time.Time, expectedFloorSHA256, composedReceipt, operation, build string, validity time.Duration, salt string) (VerifiedHandoffV2, string, string, string) {
	t.Helper()
	seed := sha256.Sum256([]byte("bundle-advance-handoff-" + salt + "-" + operation))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	trustStore := finalityhandoff.TrustStoreV1{
		Schema: finalityhandoff.TrustStoreSchemaV1, VerificationPolicyVersion: 1, Sequence: 1,
		IssuedAt: formatTimeV2(now.Add(-2 * time.Hour)), NotBefore: formatTimeV2(now.Add(-time.Hour)),
		ExpiresAt: formatTimeV2(now.Add(time.Hour)),
		Keys: []finalityhandoff.VerifierKeyV1{{
			KeyID: "key.bundle-advance", VerifierID: "verifier.bundle-advance", TrustRootID: "root.bundle-advance",
			Algorithm: finalityhandoff.AlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(privateKey.Public().(ed25519.PublicKey)),
			AllowedBuildSHA256: []string{build}, AllowedOperations: []string{operation},
			NotBefore: formatTimeV2(now.Add(-time.Hour)), ExpiresAt: formatTimeV2(now.Add(time.Hour)),
		}},
	}
	trustRaw, err := finalityhandoff.CanonicalTrustStoreV1(trustStore)
	if err != nil {
		t.Fatal(err)
	}
	challenge := finalityhandoff.ChallengeV1{
		Schema: finalityhandoff.ChallengeSchemaV1, VerificationPolicyVersion: 1,
		ChallengeID: "challenge.bundle-advance." + salt,
		Nonce:       base64.RawURLEncoding.EncodeToString(bytesOfV2(byte(len(salt)+1), 32)),
		Operation:   operation, ExpectedFloorSHA256: expectedFloorSHA256,
		IssuedAt: formatTimeV2(now.Add(-time.Minute)), ExpiresAt: formatTimeV2(now.Add(4 * time.Minute)),
	}
	challengeRaw, err := finalityhandoff.CanonicalChallengeV1(challenge)
	if err != nil {
		t.Fatal(err)
	}
	attestation := finalityhandoff.AttestationV1{
		Schema: finalityhandoff.AttestationSchemaV1, VerificationPolicyVersion: 1,
		ChallengeSHA256: shaHexV2(challengeRaw), ReceiptFileSHA256: shaHexV2([]byte(composedReceipt)),
		Operation: operation, ExpectedFloorSHA256: expectedFloorSHA256, VerifierBuildSHA256: build,
		VerifierID: "verifier.bundle-advance", TrustRootID: "root.bundle-advance", KeyID: "key.bundle-advance",
		Algorithm: finalityhandoff.AlgorithmV1, SignedAt: formatTimeV2(now.Add(-30 * time.Second)),
		ExpiresAt: formatTimeV2(now.Add(validity)),
	}
	unsigned, err := json.Marshal(attestation)
	if err != nil {
		t.Fatal(err)
	}
	preimage := append(append([]byte(finalityhandoff.SignatureDomainV1), 0), unsigned...)
	attestation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, preimage))
	attestationRaw, err := finalityhandoff.CanonicalAttestationV1(attestation)
	if err != nil {
		t.Fatal(err)
	}
	trustPin := shaHexV2(trustRaw)
	derived, err := finalityhandoff.Verify(trustRaw, trustPin, challengeRaw, attestationRaw, []byte(composedReceipt), operation, build, now)
	if err != nil {
		t.Fatal(err)
	}
	receiptRaw, err := finalityhandoff.CanonicalReceiptV1(derived)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := VerifyHandoffV2(HandoffEvidenceV2{
		Challenge: string(challengeRaw), Attestation: string(attestationRaw), Receipt: string(receiptRaw), ComposedReceipt: composedReceipt,
	}, HandoffAuthorityV2{
		TrustStore: string(trustRaw), TrustStoreSHA256: trustPin, ExpectedChallenge: string(challengeRaw),
		ExpectedOperation: operation, ExpectedVerifierBuildSHA256: build, ExpectedFloorSHA256: expectedFloorSHA256,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return proof, string(challengeRaw), trustPin, build
}

func reissueTrustBundleManifestV2(t *testing.T, fixture *trustDistributionFixtureV2, tag string) {
	t.Helper()
	bundle, err := finalitytrust.ParseCanonicalBundleV1([]byte(fixture.evidence.Bundle))
	if err != nil {
		t.Fatal(err)
	}
	bundle.Statement.BundleID = "bundle-008-" + tag
	bundle.Statement.ObserverManifestSHA256 = shaHexV2([]byte("observer-manifest-" + tag))
	fixture.evidence.Bundle = signedTrustBundleV2(t, bundle.Statement, fixture.rootKeys, fixture.privateKeys)
	fixture.authority.ExpectedObserverManifestSHA256 = bundle.Statement.ObserverManifestSHA256
	state, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(fixture.authority.TrustFloorState))
	if err != nil {
		t.Fatal(err)
	}
	derived, err := finalitytrust.Verify([]byte(fixture.authority.RootRaw), state.RootSHA256, []byte(fixture.evidence.Bundle), finalitytrust.FloorV1{
		MinimumSequence: state.MinimumBundleSequence, CurrentBundleSHA256: state.CurrentBundleSHA256,
	}, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	receiptRaw, err := finalitytrust.CanonicalReceiptV1(derived)
	if err != nil {
		t.Fatal(err)
	}
	fixture.evidence.Receipt = string(receiptRaw)
}

func resealHandoffClaimsV2(t *testing.T, fixture *bundleAdvanceCompositionFixtureV2, mutate func(*HandoffClaimsV2)) {
	t.Helper()
	claims, ok := fixture.handoff.Claims()
	if !ok {
		t.Fatal("invalid Handoff fixture proof")
	}
	mutate(&claims)
	seal, ok := handoffSealV2(claims)
	if !ok {
		t.Fatal("cannot reseal Handoff test claims")
	}
	fixture.handoff = VerifiedHandoffV2{claims: claims, seal: seal}
}

func resealTrustClaimsV2(t *testing.T, fixture *bundleAdvanceCompositionFixtureV2, mutate func(*TrustDistributionClaimsV2)) {
	t.Helper()
	claims, ok := fixture.trust.Claims()
	if !ok {
		t.Fatal("invalid trust fixture proof")
	}
	mutate(&claims)
	seal, ok := trustDistributionSealV2(claims)
	if !ok {
		t.Fatal("cannot reseal trust test claims")
	}
	fixture.trust = VerifiedTrustDistributionV2{claims: claims, seal: seal}
}

func setCompositionStateV2(t *testing.T, fixture *bundleAdvanceCompositionFixtureV2, mutate func(*finalitytrustfloor.StateV5)) {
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

func setUnvalidatedCompositionStateV2(t *testing.T, fixture *bundleAdvanceCompositionFixtureV2, mutate func(*finalitytrustfloor.StateV5)) {
	t.Helper()
	state, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(fixture.authority.CurrentStateV5))
	if err != nil {
		t.Fatal(err)
	}
	mutate(&state)
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	fixture.authority.CurrentStateV5 = string(raw)
	fixture.authority.CurrentStateV5SHA256 = shaHexV2(raw)
}

func mutateCompositionChallengeV2(t *testing.T, fixture *bundleAdvanceCompositionFixtureV2) {
	t.Helper()
	challenge, err := finalityhandoff.ParseCanonicalChallengeV1([]byte(fixture.authority.HandoffChallenge))
	if err != nil {
		t.Fatal(err)
	}
	challenge.ChallengeID += ".other"
	raw, err := finalityhandoff.CanonicalChallengeV1(challenge)
	if err != nil {
		t.Fatal(err)
	}
	fixture.authority.HandoffChallenge = string(raw)
}

func bytesOfV2(value byte, size int) []byte {
	result := make([]byte, size)
	for index := range result {
		result[index] = value
	}
	return result
}

func TestBundleAdvanceCompositionV2RejectsZeroProtectedPins(t *testing.T) {
	fields := []func(*BundleAdvanceCompositionAuthorityV2){
		func(value *BundleAdvanceCompositionAuthorityV2) { value.CurrentStateV5SHA256 = strings.Repeat("0", 64) },
		func(value *BundleAdvanceCompositionAuthorityV2) {
			value.HandoffTrustStoreSHA256 = strings.Repeat("0", 64)
		},
		func(value *BundleAdvanceCompositionAuthorityV2) {
			value.HandoffVerifierBuildSHA256 = strings.Repeat("0", 64)
		},
		func(value *BundleAdvanceCompositionAuthorityV2) {
			value.ObserverManifestSHA256 = strings.Repeat("0", 64)
		},
		func(value *BundleAdvanceCompositionAuthorityV2) {
			value.TrustDistributionVerifierBuildSHA256 = strings.Repeat("0", 64)
		},
	}
	for index, mutate := range fields {
		fixture := newBundleAdvanceCompositionFixtureV2(t)
		mutate(&fixture.authority)
		if _, err := VerifyBundleAdvanceCompositionV2(fixture.handoff, fixture.trust, fixture.authority, fixture.now); ClassOfV2(err) != FailureInputV2 {
			t.Fatalf("field %d got %#v (%s)", index, err, ClassOfV2(err))
		}
	}
}
