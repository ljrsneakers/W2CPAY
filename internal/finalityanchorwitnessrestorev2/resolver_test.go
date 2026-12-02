package finalityanchorwitnessrestorev2

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

type resolutionStoreFuncV2 func(context.Context, ControllerVerificationSelectorV2) (ControllerResolutionRowV2, error)

func (f resolutionStoreFuncV2) ResolveControllerVerificationV2(ctx context.Context, selector ControllerVerificationSelectorV2) (ControllerResolutionRowV2, error) {
	return f(ctx, selector)
}

func TestControllerResolverExactMissingConflictAndUnavailableV2(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	manifest, _ := NewReconciliationManifestV2(manifestFieldsFixtureV2())
	attestation, _ := NewControllerAttestationV2("controller.candidate", manifest, priv)
	cases := []struct {
		name string
		row  ControllerResolutionRowV2
		err  error
		want ControllerResolutionStatusV2
	}{
		{"exact", ControllerResolutionRowV2{Status: ControllerResolutionExactV2, ControllerKeyID: "controller.candidate", ControllerKeyGeneration: 2, PublicKey: pub, VerifiedAtUnixMicros: 1700000000000001, ValidThroughUnixMicros: 1700000060000000}, nil, ControllerResolutionExactV2},
		{"missing", ControllerResolutionRowV2{Status: ControllerResolutionMissingV2}, nil, ControllerResolutionMissingV2},
		{"conflict", ControllerResolutionRowV2{Status: ControllerResolutionConflictV2}, nil, ControllerResolutionConflictV2},
		{"unavailable", ControllerResolutionRowV2{}, context.DeadlineExceeded, ControllerResolutionUnavailableV2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolver, _ := NewControllerResolverV2(resolutionStoreFuncV2(func(_ context.Context, selector ControllerVerificationSelectorV2) (ControllerResolutionRowV2, error) {
				if selector.ControllerKeyID != "controller.candidate" || len(selector.AttestationRaw) == 0 {
					t.Fatal("selector drift")
				}
				return tc.row, tc.err
			}))
			status, verified, err := resolver.ResolveV2(context.Background(), attestation)
			if status != tc.want {
				t.Fatalf("status=%s err=%v", status, err)
			}
			if tc.want == ControllerResolutionExactV2 {
				_, key, _, _, snapshotErr := verified.SnapshotV2()
				if err != nil || snapshotErr != nil || key != "controller.candidate" {
					t.Fatalf("exact result key=%s err=%v snapshot=%v", key, err, snapshotErr)
				}
			} else if tc.want == ControllerResolutionConflictV2 && !errors.Is(err, ErrControllerConflictV2) {
				t.Fatalf("conflict err=%v", err)
			}
		})
	}
}

func TestControllerResolverRejectsStoredDriftV2(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	manifest, _ := NewReconciliationManifestV2(manifestFieldsFixtureV2())
	attestation, _ := NewControllerAttestationV2("controller.candidate", manifest, priv)
	resolver, _ := NewControllerResolverV2(resolutionStoreFuncV2(func(context.Context, ControllerVerificationSelectorV2) (ControllerResolutionRowV2, error) {
		return ControllerResolutionRowV2{Status: ControllerResolutionExactV2, ControllerKeyID: "controller.candidate", ControllerKeyGeneration: 1, PublicKey: pub, VerifiedAtUnixMicros: 1700000000000001, ValidThroughUnixMicros: 1700000060000001}, nil
	}))
	status, _, err := resolver.ResolveV2(context.Background(), attestation)
	if status != ControllerResolutionConflictV2 || !errors.Is(err, ErrControllerStoreV2) {
		t.Fatalf("stored drift status=%s err=%v", status, err)
	}
}
