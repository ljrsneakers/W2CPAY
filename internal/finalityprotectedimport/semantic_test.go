package finalityprotectedimport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

func TestVerifyCanonicalCoreV1RealSignedChain(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	value, config := signedCoreFixture(t, now)
	_, raw, err := BuildV1(value, now)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyCanonicalCoreV1(raw, config, now)
	if err != nil {
		t.Fatalf("VerifyCanonicalCoreV1: %v", err)
	}
	if verified.Epoch != verified.PreviousEpoch+1 || verified.CheckpointSHA256 != value.AnchorCheckpointSHA256 ||
		verified.ValidUntil.Before(now.Add(minimumValidity)) {
		t.Fatal("verified projection lost anchored transition")
	}
}

func TestVerifyCanonicalCoreV1ReplaysExactHandoffSignature(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	assertClass := func(t *testing.T, expected FailureClass, err error) {
		t.Helper()
		var failure *Failure
		if err == nil || !errors.As(err, &failure) || failure.Class != expected {
			t.Fatalf("got %#v, want %s", err, expected)
		}
	}

	t.Run("missing protected challenge", func(t *testing.T) {
		value, config := signedCoreFixture(t, now)
		config.HandoffChallenge = nil
		_, raw, err := BuildV1(value, now)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyCanonicalCoreV1(raw, config, now)
		assertClass(t, FailureBinding, err)
	})

	t.Run("invalid Ed25519 signature", func(t *testing.T) {
		value, config := signedCoreFixture(t, now)
		attestation, err := finalityhandoff.ParseCanonicalAttestationV1(config.HandoffAttestation)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := base64.RawURLEncoding.Strict().DecodeString(attestation.Signature)
		if err != nil || len(signature) == 0 {
			t.Fatal("invalid fixture signature")
		}
		signature[0] ^= 1
		attestation.Signature = base64.RawURLEncoding.EncodeToString(signature)
		config.HandoffAttestation, err = finalityhandoff.CanonicalAttestationV1(attestation)
		if err != nil {
			t.Fatal(err)
		}
		_, raw, err := BuildV1(value, now)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyCanonicalCoreV1(raw, config, now)
		assertClass(t, FailureTrust, err)
	})

	t.Run("self-consistent carried receipt differs from derived receipt", func(t *testing.T) {
		value, config := signedCoreFixture(t, now)
		handoffRaw, err := base64.RawURLEncoding.Strict().DecodeString(value.HandoffReceipt)
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := finalityhandoff.ParseCanonicalReceiptV1(handoffRaw)
		if err != nil {
			t.Fatal(err)
		}
		receipt.VerifierID = "verifier.forged"
		receipt.ReceiptSHA256 = ""
		payload, err := json.Marshal(receipt)
		if err != nil {
			t.Fatal(err)
		}
		hasher := sha256.New()
		_, _ = hasher.Write([]byte(finalityhandoff.ReceiptDomainV1))
		_, _ = hasher.Write([]byte{0})
		_, _ = hasher.Write(payload)
		receipt.ReceiptSHA256 = hex.EncodeToString(hasher.Sum(nil))
		fakeRaw, err := finalityhandoff.CanonicalReceiptV1(receipt)
		if err != nil {
			t.Fatal(err)
		}
		setArtifact(&value, &value.HandoffReceipt, &value.HandoffReceiptSHA256, fakeRaw)
		_, raw, err := BuildV1(value, now)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyCanonicalCoreV1(raw, config, now)
		assertClass(t, FailureBinding, err)
	})
}

func TestVerifyCanonicalCoreV1ProjectionDoesNotOutlivePackage(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	value, config := signedCoreFixture(t, now)
	value.ExpiresAt = stamp(now.Add(45 * time.Second))
	_, raw, err := BuildV1(value, now)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyCanonicalCoreV1(raw, config, now)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := parseTime(value.ExpiresAt)
	if !verified.ValidUntil.Equal(want) {
		t.Fatalf("projection validity %s outlives package %s", verified.ValidUntil, want)
	}
}

func TestVerifyCanonicalCoreV1AnchorTrustLimitsProjectionValidity(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name      string
		remaining time.Duration
		accepted  bool
	}{
		{name: "above database margin", remaining: 45 * time.Second, accepted: true},
		{name: "at database margin", remaining: minimumValidity, accepted: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			value, config := signedCoreFixture(t, now)
			trust, err := finalityflooranchor.ParseCanonicalTrustV1(config.AnchorTrust)
			if err != nil {
				t.Fatal(err)
			}
			trust.ExpiresAt = stamp(now.Add(test.remaining))
			for index := range trust.Keys {
				trust.Keys[index].ExpiresAt = trust.ExpiresAt
			}
			config.AnchorTrust, err = finalityflooranchor.CanonicalTrustV1(trust)
			if err != nil {
				t.Fatal(err)
			}
			value.AnchorTrustStoreSHA256 = digest(config.AnchorTrust)
			_, raw, err := BuildV1(value, now)
			if err != nil {
				t.Fatal(err)
			}
			verified, verifyErr := VerifyCanonicalCoreV1(raw, config, now)
			if !test.accepted {
				if verifyErr == nil {
					t.Fatal("anchor window without admission margin accepted")
				}
				return
			}
			if verifyErr != nil {
				t.Fatal(verifyErr)
			}
			want := now.Add(test.remaining)
			if !verified.ValidUntil.Equal(want) {
				t.Fatalf("projection validity=%s want anchor limit=%s", verified.ValidUntil, want)
			}
		})
	}
}

func TestVerifyCanonicalCoreV1ManifestLimitsProjectionValidity(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name      string
		remaining time.Duration
		accepted  bool
	}{
		{name: "above database margin", remaining: 45 * time.Second, accepted: true},
		{name: "at database margin", remaining: minimumValidity, accepted: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			value, config := signedCoreFixtureWithManifestUntil(t, now, now.Add(test.remaining), nil, nil)
			_, raw, err := BuildV1(value, now)
			if err != nil {
				t.Fatal(err)
			}
			verified, verifyErr := VerifyCanonicalCoreV1(raw, config, now)
			if !test.accepted {
				if verifyErr == nil {
					t.Fatal("manifest window without admission margin accepted")
				}
				return
			}
			if verifyErr != nil {
				t.Fatal(verifyErr)
			}
			want := now.Add(test.remaining)
			if !verified.ValidUntil.Equal(want) {
				t.Fatalf("projection validity=%s want manifest limit=%s", verified.ValidUntil, want)
			}
		})
	}
}

func TestVerifyCanonicalCoreV1HandoffReceiptValidityWithinTrust(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	receiptMinus := func(receipt finalityhandoff.ReceiptV1, delta time.Duration) string {
		until, _ := parseTime(receipt.ValidUntil)
		return stamp(until.Add(-delta))
	}
	tests := []struct {
		name     string
		mutate   func(*finalityhandoff.TrustStoreV1, finalityhandoff.ReceiptV1)
		accepted bool
	}{
		{name: "receipt after selected key", mutate: func(trust *finalityhandoff.TrustStoreV1, receipt finalityhandoff.ReceiptV1) {
			trust.Keys[0].ExpiresAt = receiptMinus(receipt, 75*time.Second)
		}},
		{name: "receipt after trust store", mutate: func(trust *finalityhandoff.TrustStoreV1, receipt finalityhandoff.ReceiptV1) {
			until := receiptMinus(receipt, 75*time.Second)
			trust.ExpiresAt = until
			trust.Keys[0].ExpiresAt = until
		}},
		{name: "receipt exactly at selected key", accepted: true, mutate: func(trust *finalityhandoff.TrustStoreV1, receipt finalityhandoff.ReceiptV1) {
			trust.Keys[0].ExpiresAt = receipt.ValidUntil
		}},
		{name: "receipt exactly at trust store", accepted: true, mutate: func(trust *finalityhandoff.TrustStoreV1, receipt finalityhandoff.ReceiptV1) {
			trust.ExpiresAt = receipt.ValidUntil
			trust.Keys[0].ExpiresAt = receipt.ValidUntil
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value, config := signedCoreFixtureWithHandoffTrustMutation(t, now, test.mutate)
			_, raw, err := BuildV1(value, now)
			if err != nil {
				t.Fatal(err)
			}
			_, verifyErr := VerifyCanonicalCoreV1(raw, config, now)
			if test.accepted {
				if verifyErr != nil {
					t.Fatalf("exact validity boundary rejected: %v", verifyErr)
				}
				return
			}
			var failure *Failure
			if verifyErr == nil || !errors.As(verifyErr, &failure) || failure.Class != FailureTime {
				t.Fatalf("handoff receipt outlived its trust authority: %v", verifyErr)
			}
		})
	}
}

func TestVerifyCanonicalCoreV1RejectsCrossBindingMutations(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	base, config := signedCoreFixture(t, now)
	tests := map[string]func(*PackageV1, *SemanticConfig){
		"anchor trust": func(_ *PackageV1, c *SemanticConfig) {
			c.AnchorTrust = append([]byte{}, c.AnchorTrust...)
			c.AnchorTrust[0] = ' '
		},
		"handoff trust": func(_ *PackageV1, c *SemanticConfig) {
			c.HandoffTrust = append([]byte{}, c.HandoffTrust...)
			c.HandoffTrust[0] = ' '
		},
		"current checkpoint": func(_ *PackageV1, c *SemanticConfig) {
			c.CurrentCheckpoint = append([]byte{}, c.CurrentCheckpoint...)
			c.CurrentCheckpoint[0] = ' '
		},
		"verifier build": func(v *PackageV1, _ *SemanticConfig) { v.VerifierBuildSHA256 = digest([]byte("wrong-build")) },
		"admission manifest": func(v *PackageV1, _ *SemanticConfig) {
			setArtifact(v, &v.AdmissionManifest, &v.AdmissionManifestSHA256, []byte(`{"wrong":true}`))
		},
		"composed receipt": func(v *PackageV1, _ *SemanticConfig) {
			setArtifact(v, &v.ComposedReceiptFile, &v.ComposedReceiptFileSHA256, []byte(`{"wrong":true}`))
		},
		"previous state": func(v *PackageV1, _ *SemanticConfig) {
			setArtifact(v, &v.PreviousFloorStateV5, &v.PreviousFloorStateV5SHA256, []byte(`{"wrong":true}`))
		},
		"prepare": func(v *PackageV1, _ *SemanticConfig) {
			setArtifact(v, &v.AnchorPrepare, &v.AnchorPrepareSHA256, []byte(`{"wrong":true}`))
		},
		"checkpoint": func(v *PackageV1, _ *SemanticConfig) {
			setArtifact(v, &v.AnchorCheckpoint, &v.AnchorCheckpointSHA256, []byte(`{"wrong":true}`))
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			value := base
			candidateConfig := SemanticConfig{
				AnchorTrust: append([]byte{}, config.AnchorTrust...), HandoffTrust: append([]byte{}, config.HandoffTrust...),
				HandoffChallenge: append([]byte{}, config.HandoffChallenge...), HandoffAttestation: append([]byte{}, config.HandoffAttestation...),
				CurrentCheckpoint: append([]byte{}, config.CurrentCheckpoint...),
			}
			mutate(&value, &candidateConfig)
			_, raw, buildErr := BuildV1(value, now)
			if buildErr != nil {
				t.Fatal(buildErr)
			}
			if _, verifyErr := VerifyCanonicalCoreV1(raw, candidateConfig, now); verifyErr == nil {
				t.Fatal("cross-binding mutation accepted")
			}
		})
	}
}

func TestVerifyCanonicalCoreV1RejectsSignedStateRollback(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	tests := map[string]struct {
		previous func(*finalitytrustfloor.StateV5)
		next     func(*finalitytrustfloor.StateV5)
	}{
		"bundle floor regression": {previous: func(state *finalitytrustfloor.StateV5) {
			state.MinimumBundleSequence = 9
		}},
		"rotation regression": {previous: func(state *finalitytrustfloor.StateV5) {
			state.RotationSequence = 2
			state.CurrentRotationSHA256 = digest([]byte("rotation-2"))
		}, next: func(state *finalitytrustfloor.StateV5) {
			state.RotationSequence = 1
			state.CurrentRotationSHA256 = digest([]byte("rotation-1"))
		}},
		"cumulative revocation omission": {previous: func(state *finalitytrustfloor.StateV5) {
			state.RevocationSequence = 1
			state.CurrentRevocationSHA256 = digest([]byte("revocation-1"))
			state.RevokedTargets = []finalitytrustfloor.RevokedTargetV3{{Kind: "VERIFIER_BUILD", Value: digest([]byte("revoked-build"))}}
		}, next: func(state *finalitytrustfloor.StateV5) {
			state.RevokedTargets = []finalitytrustfloor.RevokedTargetV3{}
		}},
		"same sequence invented revocation": {next: func(state *finalitytrustfloor.StateV5) {
			state.RevokedTargets = []finalitytrustfloor.RevokedTargetV3{{
				Kind: "VERIFIER_BUILD", Value: digest([]byte("invented-build")),
			}}
		}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			value, config := signedCoreFixtureWithStateMutations(t, now, test.previous, test.next)
			_, raw, err := BuildV1(value, now)
			if err != nil {
				t.Fatal(err)
			}
			var failure *Failure
			if _, err = VerifyCanonicalCoreV1(raw, config, now); err == nil ||
				!errors.As(err, &failure) || failure.Class != FailureBinding {
				t.Fatalf("signed rollback accepted: err=%v", err)
			}
		})
	}
}

func TestVerifyCanonicalCoreV1RejectsCumulativelyRevokedTrustBundleIdentity(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	base, _ := signedCoreFixture(t, now)
	manifestRaw, err := base64.RawURLEncoding.Strict().DecodeString(base.AdmissionManifest)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := ParseAdmissionManifestV1(manifestRaw, now)
	if err != nil {
		t.Fatal(err)
	}
	tests := []finalitytrustfloor.RevokedTargetV3{
		{Kind: "ROOT", Value: digest([]byte("root"))},
		{Kind: "TRUST_BUNDLE", Value: digest([]byte("bundle-8"))},
		{Kind: "VERIFIER_BUILD", Value: digest([]byte("build"))},
		{Kind: "OBSERVER_MANIFEST", Value: manifest.ManifestSHA256},
		{Kind: "ROOT_KEY", Value: "key-a"},
	}
	for _, target := range tests {
		t.Run(target.Kind, func(t *testing.T) {
			value, config := signedCoreFixtureWithStateMutations(t, now, nil,
				func(state *finalitytrustfloor.StateV5) {
					state.RevocationSequence = 1
					state.CurrentRevocationSHA256 = digest([]byte("revocation-1-" + target.Kind))
					state.RevokedTargets = []finalitytrustfloor.RevokedTargetV3{target}
				})
			_, raw, buildErr := BuildV1(value, now)
			if buildErr != nil {
				t.Fatal(buildErr)
			}
			var failure *Failure
			if _, verifyErr := VerifyCanonicalCoreV1(raw, config, now); verifyErr == nil ||
				!errors.As(verifyErr, &failure) || failure.Class != FailureTrust {
				t.Fatalf("cumulatively revoked trust identity accepted: target=%+v err=%v", target, verifyErr)
			}
		})
	}
}

func signedCoreFixture(t *testing.T, now time.Time) (PackageV1, SemanticConfig) {
	return signedCoreFixtureWithStateMutations(t, now, nil, nil)
}

func signedCoreFixtureWithStateMutations(t *testing.T, now time.Time,
	mutatePrevious func(*finalitytrustfloor.StateV5), mutateNext func(*finalitytrustfloor.StateV5)) (PackageV1, SemanticConfig) {
	return signedCoreFixtureWithManifestUntil(t, now, now.Add(time.Hour), mutatePrevious, mutateNext)
}

func signedCoreFixtureWithManifestUntil(t *testing.T, now, manifestUntil time.Time,
	mutatePrevious func(*finalitytrustfloor.StateV5), mutateNext func(*finalitytrustfloor.StateV5)) (PackageV1, SemanticConfig) {
	return signedCoreFixtureWithAllMutations(t, now, manifestUntil, mutatePrevious, mutateNext, nil)
}

func signedCoreFixtureWithHandoffTrustMutation(t *testing.T, now time.Time,
	mutate func(*finalityhandoff.TrustStoreV1, finalityhandoff.ReceiptV1)) (PackageV1, SemanticConfig) {
	return signedCoreFixtureWithAllMutations(t, now, now.Add(time.Hour), nil, nil, mutate)
}

func signedCoreFixtureWithAllMutations(t *testing.T, now, manifestUntil time.Time,
	mutatePrevious func(*finalitytrustfloor.StateV5), mutateNext func(*finalitytrustfloor.StateV5),
	mutateHandoffTrust func(*finalityhandoff.TrustStoreV1, finalityhandoff.ReceiptV1)) (PackageV1, SemanticConfig) {
	t.Helper()
	directory := t.TempDir()
	bundleRaw, receiptRaw, build, nonce := admissionFixture(t, now)
	value := fixture(now)
	setArtifact(&value, &value.IndependenceBundle, &value.IndependenceBundleSHA256, bundleRaw)
	setArtifact(&value, &value.Stage1Receipt, &value.Stage1ReceiptSHA256, receiptRaw)
	bundle, err := finalityadmission.ParseCanonicalBundleV1(bundleRaw)
	if err != nil {
		t.Fatal(err)
	}
	stage1, err := finalityadmission.ParseCanonicalReceiptV1(receiptRaw)
	if err != nil {
		t.Fatal(err)
	}
	bundleSHA256 := digest(bundleRaw)
	liveRaw, liveReceipt := realLiveReceipt(t, now, bundle, stage1, bundleSHA256)
	networkRaw, networkReceipt := realNetworkReceipt(t, now, bundle, bundleSHA256, liveReceipt.ReceiptSHA256)
	secondRaw, secondReceipt := realSecondRoutingReceipt(t, now, bundle, bundleSHA256, networkReceipt.ReceiptSHA256)
	controlRaw, controlReceipt := realSignedControlReceipt(t, now, bundle, bundleSHA256, networkReceipt.ReceiptSHA256)
	runtimeRaw, runtimeReceipt := realRuntimeReceipt(t, now, bundle, bundleSHA256, networkReceipt.ReceiptSHA256, secondReceipt.ReceiptSHA256, controlReceipt.ReceiptSHA256)
	egressRaw, egressReceipt := realEgressReceipt(t, now, runtimeReceipt)
	egressNetworkRaw, _ := realEgressNetworkReceipt(t, now, runtimeReceipt, egressReceipt)
	setArtifact(&value, &value.LiveBindingReceipt, &value.LiveBindingReceiptSHA256, liveRaw)
	setArtifact(&value, &value.NetworkProvenanceReceipt, &value.NetworkProvenanceReceiptSHA256, networkRaw)
	setArtifact(&value, &value.SecondRoutingReceipt, &value.SecondRoutingReceiptSHA256, secondRaw)
	setArtifact(&value, &value.SignedControlReceipt, &value.SignedControlReceiptSHA256, controlRaw)
	setArtifact(&value, &value.RuntimeBindingReceipt, &value.RuntimeBindingReceiptSHA256, runtimeRaw)
	setArtifact(&value, &value.EgressReceipt, &value.EgressReceiptSHA256, egressRaw)
	setArtifact(&value, &value.EgressNetworkReceipt, &value.EgressNetworkReceiptSHA256, egressNetworkRaw)
	manifest, manifestRaw, err := BuildAdmissionManifestV1(AdmissionManifestV1{
		Schema: AdmissionManifestSchemaV1, VerificationPolicyVersion: 1,
		IndependenceBundleSHA256: value.IndependenceBundleSHA256, Stage1ReceiptSHA256: value.Stage1ReceiptSHA256,
		LiveBindingReceiptSHA256: value.LiveBindingReceiptSHA256, NetworkProvenanceReceiptSHA256: value.NetworkProvenanceReceiptSHA256,
		SecondRoutingReceiptSHA256: value.SecondRoutingReceiptSHA256, SignedControlReceiptSHA256: value.SignedControlReceiptSHA256,
		RuntimeBindingReceiptSHA256: value.RuntimeBindingReceiptSHA256, EgressReceiptSHA256: value.EgressReceiptSHA256,
		EgressNetworkReceiptSHA256: value.EgressNetworkReceiptSHA256, Stage1Nonce: nonce, ValidUntil: stamp(manifestUntil),
	})
	if err != nil {
		t.Fatal(err)
	}
	setArtifact(&value, &value.AdmissionManifest, &value.AdmissionManifestSHA256, manifestRaw)
	var floor finalityv5fixture.Fixture
	if mutateHandoffTrust == nil {
		floor, err = finalityv5fixture.BuildWithStateMutations(directory, now, manifest.ManifestSHA256, mutatePrevious, mutateNext)
	} else {
		floor, err = finalityv5fixture.BuildWithHandoffTrustMutation(directory, now, manifest.ManifestSHA256, mutateHandoffTrust)
	}
	if err != nil {
		t.Fatal(err)
	}
	setArtifact(&value, &value.HandoffReceipt, &value.HandoffReceiptSHA256, floor.HandoffReceiptRaw)
	setArtifact(&value, &value.ComposedReceiptFile, &value.ComposedReceiptFileSHA256, floor.ReceiptRaw)
	setArtifact(&value, &value.PreviousFloorStateV5, &value.PreviousFloorStateV5SHA256, floor.FloorRaw)
	setArtifact(&value, &value.FloorStateV5, &value.FloorStateV5SHA256, floor.NextFloorRaw)
	setArtifact(&value, &value.AnchorPrepare, &value.AnchorPrepareSHA256, floor.PrepareRaw)
	setArtifact(&value, &value.AnchorCheckpoint, &value.AnchorCheckpointSHA256, floor.NextCheckpointRaw)
	value.AnchorTrustStoreSHA256 = digest(floor.AnchorTrustRaw)
	value.HandoffTrustStoreSHA256 = digest(floor.HandoffTrustRaw)
	// The signed Handoff fixture authorizes this build. Stage 1 uses the same
	// build so the import package cannot splice independently selected binaries.
	value.VerifierBuildSHA256 = build
	return value, SemanticConfig{
		AnchorTrust: floor.AnchorTrustRaw, HandoffTrust: floor.HandoffTrustRaw,
		HandoffChallenge: floor.HandoffChallengeRaw, HandoffAttestation: floor.HandoffAttestationRaw,
		CurrentCheckpoint: floor.CurrentCheckpointRaw,
	}
}

func setArtifact(_ *PackageV1, encoded, digestField *string, raw []byte) {
	*encoded = base64.RawURLEncoding.EncodeToString(raw)
	*digestField = digest(raw)
}

func admissionFixture(t *testing.T, now time.Time) ([]byte, []byte, string, string) {
	t.Helper()
	security := deterministicKey("import-security")
	operations := deterministicKey("import-operations")
	build := digest([]byte("build"))
	store := finalityadmission.TrustStoreV1{
		Schema: finalityadmission.TrustStoreSchemaV1, VerificationPolicyVersion: 1, Sequence: 1,
		IssuedAt: stamp(now.Add(-2 * time.Hour)), NotBefore: stamp(now.Add(-time.Hour)), ExpiresAt: stamp(now.Add(3 * time.Hour)),
		Keys: []finalityadmission.ReviewerKeyV1{
			reviewer("key.operations", "reviewer.operations", "OPERATIONS", "root.operations", operations, now),
			reviewer("key.security", "reviewer.security", "SECURITY", "root.security", security, now),
		},
	}
	storeRaw, err := finalityadmission.CanonicalTrustStoreV1(store)
	if err != nil {
		t.Fatal(err)
	}
	bundle := finalityadmission.BundleV1{
		Schema: finalityadmission.BundleSchemaV1, VerificationPolicyVersion: 1, BundleID: uuid(1),
		IssuedAt: stamp(now.Add(-7 * time.Minute)), NotBefore: stamp(now.Add(-6 * time.Minute)), ExpiresAt: stamp(now.Add(time.Hour)),
		Nonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32)),
		Activation: finalityadmission.ActivationV1{
			RequestID: uuid(2), RequestFingerprintSHA256: digest([]byte("request")), AttestationID: uuid(3),
			ActivationEvidenceSHA256: digest([]byte("activation")), SecurityApprovalEvidenceSHA256: digest([]byte("security")),
			OperationsApprovalEvidenceSHA256: digest([]byte("operations")), ValidFrom: stamp(now.Add(-time.Hour)),
			ValidUntil: stamp(now.Add(2 * time.Hour)), RequiredIndependentGroups: 2,
		},
		Sources: [2]finalityadmission.SourceV1{
			admissionSource("A", 10, "node-a.example.com", "backend-a.example.net", "8.8.8.8/32", 15169, now),
			admissionSource("B", 30, "node-b.example.org", "backend-b.example.org", "1.1.1.1/32", 13335, now),
		},
	}
	bundleRaw, err := finalityadmission.CanonicalBundleV1(bundle)
	if err != nil {
		t.Fatal(err)
	}
	sigA := signAdmissionEnvelope(t, bundleRaw, "reviewer.security", "SECURITY", "root.security", "key.security", security, now.Add(-time.Minute))
	sigB := signAdmissionEnvelope(t, bundleRaw, "reviewer.operations", "OPERATIONS", "root.operations", "key.operations", operations, now.Add(-time.Minute))
	verifier, err := finalityadmission.NewVerifier(storeRaw, finalityadmission.Config{PinnedTrustStoreSHA256: digest(storeRaw), VerifierBuildSHA256: build})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := verifier.Verify(context.Background(), now, bundleRaw, sigA, sigB)
	if err != nil {
		t.Fatal(err)
	}
	receiptRaw, err := finalityadmission.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return bundleRaw, receiptRaw, build, bundle.Nonce
}

func reviewer(keyID, reviewerID, duty, root string, key ed25519.PrivateKey, now time.Time) finalityadmission.ReviewerKeyV1 {
	return finalityadmission.ReviewerKeyV1{KeyID: keyID, ReviewerID: reviewerID, ReviewerDuty: duty,
		ReviewerTrustRootID: root, Algorithm: finalityadmission.SignatureAlgorithmV1,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		NotBefore: stamp(now.Add(-time.Hour)), ExpiresAt: stamp(now.Add(2 * time.Hour)), State: "ACTIVE"}
}

func signAdmissionEnvelope(t *testing.T, bundleRaw []byte, reviewerID, duty, root, keyID string, key ed25519.PrivateKey, at time.Time) []byte {
	t.Helper()
	bundleDigest := sha256.Sum256(bundleRaw)
	envelope := finalityadmission.SignatureEnvelopeV1{Schema: finalityadmission.SignatureEnvelopeSchemaV1,
		VerificationPolicyVersion: 1, BundleSHA256: hex.EncodeToString(bundleDigest[:]), ReviewerID: reviewerID,
		ReviewerDuty: duty, ReviewerTrustRootID: root, KeyID: keyID, Algorithm: finalityadmission.SignatureAlgorithmV1, SignedAt: stamp(at)}
	metadata := struct {
		Schema                    string `json:"schema"`
		VerificationPolicyVersion uint64 `json:"verification_policy_version"`
		BundleSHA256              string `json:"bundle_sha256"`
		ReviewerID                string `json:"reviewer_id"`
		ReviewerDuty              string `json:"reviewer_duty"`
		ReviewerTrustRootID       string `json:"reviewer_trust_root_id"`
		KeyID                     string `json:"key_id"`
		Algorithm                 string `json:"algorithm"`
		SignedAt                  string `json:"signed_at"`
	}{envelope.Schema, envelope.VerificationPolicyVersion, envelope.BundleSHA256, envelope.ReviewerID, envelope.ReviewerDuty, envelope.ReviewerTrustRootID, envelope.KeyID, envelope.Algorithm, envelope.SignedAt}
	metadataRaw, _ := json.Marshal(metadata)
	metadataDigest := sha256.Sum256(metadataRaw)
	message := append(append(append(append([]byte(finalityadmission.SignatureDomainV1), 0), bundleDigest[:]...), 0), metadataDigest[:]...)
	envelope.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, message))
	raw, err := finalityadmission.CanonicalSignatureEnvelopeV1(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func admissionSource(slot string, offset int, hostname, terminal, prefix string, asn uint32, now time.Time) finalityadmission.SourceV1 {
	lower := strings.ToLower(slot)
	chain := []string{hostname, terminal}
	observations := []finalityadmission.ResolverObservationV1{
		{ResolverID: "resolver-" + lower + "-1", ResolverOperatorID: "operator-" + lower + "-1", ObservedAt: stamp(now.Add(-8 * time.Minute)), QueryName: hostname, CNAMEChain: append([]string{}, chain...), PublicIPPrefixes: []string{prefix}},
		{ResolverID: "resolver-" + lower + "-2", ResolverOperatorID: "operator-" + lower + "-2", ObservedAt: stamp(now.Add(-8 * time.Minute)), QueryName: hostname, CNAMEChain: append([]string{}, chain...), PublicIPPrefixes: []string{prefix}},
	}
	return finalityadmission.SourceV1{
		Slot: slot, ProviderGroupID: uuid(offset), ProviderGroupConfigVersion: uint64(offset), ProviderManifestID: uuid(offset + 1),
		ProviderManifestVersion: uint64(offset + 1), ProviderManifestSHA256: digest([]byte("manifest-" + lower)), ProviderID: uuid(offset + 2), EndpointID: uuid(offset + 3),
		EndpointOrigin: "https://" + hostname, CollectorBindingID: uuid(offset + 4), DatabasePrincipal: "w2cpay_finality_" + lower + "_login",
		CredentialFingerprintSHA256: digest([]byte("credential-" + lower)), EvidenceIssuedAt: stamp(now.Add(-8 * time.Minute)), EvidenceNotBefore: stamp(now.Add(-8 * time.Minute)), EvidenceExpiresAt: stamp(now.Add(2 * time.Hour)), EvidenceNonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(offset)}, 32)),
		LegalEntity:         finalityadmission.LegalEntityV1{EntityID: "legal-" + lower, Jurisdiction: "jurisdiction-" + lower, ControllingEntityID: "controller-" + lower, EvidenceIssuerID: "issuer-" + lower, EvidenceSHA256: digest([]byte("legal-" + lower))},
		DNS:                 finalityadmission.DNSV1{Hostname: hostname, CNAMEChain: chain, TerminalName: terminal, ResolverObservations: observations, ObservedAt: stamp(now.Add(-8 * time.Minute)), EvidenceSHA256: digest([]byte("dns-" + lower))},
		Network:             finalityadmission.NetworkV1{PublicIPPrefixes: []string{prefix}, OriginASN: asn, NetworkOwnerID: "network-" + lower, Region: "region-" + lower, OutboundEgressID: "egress-" + lower, EvidenceSHA256: digest([]byte("network-" + lower))},
		CloudControl:        finalityadmission.CloudControlV1{ProviderName: "cloud-" + lower, AccountOrTenantControlID: "tenant-" + lower, ControllingAdminID: "admin-" + lower, EvidenceSHA256: digest([]byte("cloud-" + lower))},
		Backend:             finalityadmission.BackendV1{ImplementationID: "java-tron", DeploymentID: "deployment-" + lower, ClusterOrControlPlaneID: "cluster-" + lower, EvidenceSHA256: digest([]byte("backend-" + lower))},
		SubscriptionControl: finalityadmission.SubscriptionControlV1{APISubscriptionID: "subscription-" + lower, CredentialAdministratorID: "credential-admin-" + lower, BillingControlID: "billing-" + lower, EvidenceSHA256: digest([]byte("subscription-" + lower))},
		CollectorControl:    finalityadmission.CollectorControlV1{CollectorHostID: "host-" + lower, DeploymentControllerID: "deployment-controller-" + lower, ReleaseDeploymentID: "release-" + lower, ReleaseImageSHA256: digest([]byte("image")), InfrastructureControlID: "infra-" + lower, DeploymentControlSHA256: digest([]byte("deployment-control-" + lower)), EvidenceSHA256: digest([]byte("collector-" + lower))},
	}
}

func deterministicKey(label string) ed25519.PrivateKey {
	sum := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(sum[:])
}
func uuid(value int) string { return fmt.Sprintf("10000000-0000-7000-8000-%012d", value) }
