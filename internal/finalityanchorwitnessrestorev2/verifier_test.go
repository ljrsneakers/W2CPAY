package finalityanchorwitnessrestorev2

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
)

type controllerStoreFuncV2 func(context.Context, ControllerVerificationSelectorV2, func(LockedControllerAuthorityV2) (VerifiedControllerAttestationV2, error)) (VerifiedControllerAttestationV2, error)

func (f controllerStoreFuncV2) WithCurrentControllerAuthorityV2(ctx context.Context, selector ControllerVerificationSelectorV2, fn func(LockedControllerAuthorityV2) (VerifiedControllerAttestationV2, error)) (VerifiedControllerAttestationV2, error) {
	return f(ctx, selector, fn)
}

func controllerVerifierFixtureV2(t *testing.T) (ControllerAttestationV2, ed25519.PublicKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := NewReconciliationManifestV2(manifestFieldsFixtureV2())
	if err != nil {
		t.Fatal(err)
	}
	attestation, err := NewControllerAttestationV2("controller.candidate", manifest, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return attestation, publicKey
}

func lockedControllerAuthorityFixtureV2(publicKey ed25519.PublicKey) LockedControllerAuthorityV2 {
	return LockedControllerAuthorityV2{
		ControllerKeyID: "controller.candidate", ControllerKeyGeneration: 7,
		PublicKey: append(ed25519.PublicKey(nil), publicKey...), VerifiedAtUnixMicros: 1700000000000001,
	}
}

func TestControllerVerifierKnownCommitV2(t *testing.T) {
	attestation, publicKey := controllerVerifierFixtureV2(t)
	store := controllerStoreFuncV2(func(_ context.Context, selector ControllerVerificationSelectorV2, fn func(LockedControllerAuthorityV2) (VerifiedControllerAttestationV2, error)) (VerifiedControllerAttestationV2, error) {
		if selector.DeploymentRootID != "deployment.candidate" || selector.PrincipalID != "principal.candidate" || selector.ExternalIncarnation != 12 || selector.ControllerKeyID != "controller.candidate" {
			t.Fatalf("selector drift: %+v", selector)
		}
		if len(selector.AttestationRaw) == 0 || selector.AttestationSHA256 != digestBytesV2(selector.AttestationRaw) {
			t.Fatalf("attestation identity drift: %+v", selector)
		}
		selector.AttestationRaw[0] ^= 1
		return fn(lockedControllerAuthorityFixtureV2(publicKey))
	})
	verifier, err := NewControllerVerifierV2(store)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifier.VerifyAndRecordV2(context.Background(), attestation)
	if err != nil {
		t.Fatal(err)
	}
	_, key, at, _, err := verified.SnapshotV2()
	if err != nil || key != "controller.candidate" || at != 1700000000000001 {
		t.Fatalf("verified drift key=%s at=%d err=%v", key, at, err)
	}
}

func TestControllerVerifierRejectsAuthorityAndStoreViolationsV2(t *testing.T) {
	attestation, publicKey := controllerVerifierFixtureV2(t)
	authority := lockedControllerAuthorityFixtureV2(publicKey)
	cases := []struct {
		name  string
		store controllerStoreFuncV2
		want  error
	}{
		{"zero callback", func(context.Context, ControllerVerificationSelectorV2, func(LockedControllerAuthorityV2) (VerifiedControllerAttestationV2, error)) (VerifiedControllerAttestationV2, error) {
			return VerifiedControllerAttestationV2{}, nil
		}, ErrControllerCommitUnknownV2},
		{"commit unknown", func(_ context.Context, _ ControllerVerificationSelectorV2, fn func(LockedControllerAuthorityV2) (VerifiedControllerAttestationV2, error)) (VerifiedControllerAttestationV2, error) {
			_, _ = fn(authority)
			return VerifiedControllerAttestationV2{}, ErrControllerCommitUnknownV2
		}, ErrControllerCommitUnknownV2},
		{"wrong authority", func(_ context.Context, _ ControllerVerificationSelectorV2, fn func(LockedControllerAuthorityV2) (VerifiedControllerAttestationV2, error)) (VerifiedControllerAttestationV2, error) {
			bad := authority
			bad.ControllerKeyID = "controller.other"
			_, callbackErr := fn(bad)
			return VerifiedControllerAttestationV2{}, callbackErr
		}, ErrControllerConflictV2},
		{"swallowed callback error", func(_ context.Context, _ ControllerVerificationSelectorV2, fn func(LockedControllerAuthorityV2) (VerifiedControllerAttestationV2, error)) (VerifiedControllerAttestationV2, error) {
			bad := authority
			bad.VerifiedAtUnixMicros = 1
			_, _ = fn(bad)
			return VerifiedControllerAttestationV2{}, nil
		}, ErrControllerCommitUnknownV2},
		{"two callbacks", func(_ context.Context, _ ControllerVerificationSelectorV2, fn func(LockedControllerAuthorityV2) (VerifiedControllerAttestationV2, error)) (VerifiedControllerAttestationV2, error) {
			first, _ := fn(authority)
			_, _ = fn(authority)
			return first, nil
		}, ErrControllerCommitUnknownV2},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			verifier, err := NewControllerVerifierV2(test.store)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = verifier.VerifyAndRecordV2(context.Background(), attestation); !errors.Is(err, test.want) {
				t.Fatalf("got %v want %v", err, test.want)
			}
		})
	}
}

func TestControllerVerifierConcurrentDuplicateCallbackIsUnknownV2(t *testing.T) {
	attestation, publicKey := controllerVerifierFixtureV2(t)
	authority := lockedControllerAuthorityFixtureV2(publicKey)
	store := controllerStoreFuncV2(func(_ context.Context, _ ControllerVerificationSelectorV2, fn func(LockedControllerAuthorityV2) (VerifiedControllerAttestationV2, error)) (VerifiedControllerAttestationV2, error) {
		var wait sync.WaitGroup
		wait.Add(2)
		results := make(chan VerifiedControllerAttestationV2, 2)
		for index := 0; index < 2; index++ {
			go func() {
				defer wait.Done()
				result, _ := fn(authority)
				results <- result
			}()
		}
		wait.Wait()
		close(results)
		return <-results, nil
	})
	verifier, _ := NewControllerVerifierV2(store)
	if _, err := verifier.VerifyAndRecordV2(context.Background(), attestation); !errors.Is(err, ErrControllerCommitUnknownV2) {
		t.Fatalf("duplicate callback classification: %v", err)
	}
}

func TestControllerVerifierConstructionV2(t *testing.T) {
	if _, err := NewControllerVerifierV2(nil); !errors.Is(err, ErrControllerStoreV2) {
		t.Fatalf("nil store accepted: %v", err)
	}
	if _, err := (*ControllerVerifierV2)(nil).VerifyAndRecordV2(context.Background(), ControllerAttestationV2{}); !errors.Is(err, ErrControllerStoreV2) {
		t.Fatalf("nil verifier accepted: %v", err)
	}
}

func TestControllerVerificationSelectorIsDeterministicAndDefensiveV2(t *testing.T) {
	attestation, _ := controllerVerifierFixtureV2(t)
	first, err := ControllerVerificationSelectorFromAttestationV2(attestation)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ControllerVerificationSelectorFromAttestationV2(attestation)
	if err != nil {
		t.Fatal(err)
	}
	if first.AttestationSHA256 != second.AttestationSHA256 || first.ManifestSHA256 != second.ManifestSHA256 || !bytes.Equal(first.AttestationRaw, second.AttestationRaw) {
		t.Fatalf("selector drift first=%+v second=%+v", first, second)
	}
	first.AttestationRaw[0] ^= 1
	third, err := ControllerVerificationSelectorFromAttestationV2(attestation)
	if err != nil || !bytes.Equal(third.AttestationRaw, second.AttestationRaw) {
		t.Fatalf("selector aliases attestation: %v", err)
	}
	if _, err = ControllerVerificationSelectorFromAttestationV2(ControllerAttestationV2{}); !errors.Is(err, ErrRestoreManifestV2) {
		t.Fatalf("zero attestation selector: %v", err)
	}
}
