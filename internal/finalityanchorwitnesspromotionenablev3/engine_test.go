package finalityanchorwitnesspromotionenablev3

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	promotion "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"
	restore "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"
	"strings"
	"testing"
)

type enableStoreV3 struct {
	calls  int
	expect EnableExpectationV3
	err    error
	status EnableResolutionStatusV3
}

func (s *enableStoreV3) ResolveEnableV3(_ context.Context, e EnableExpectationV3, m, r []byte) (EnableResolutionStatusV3, error) {
	s.calls++
	s.expect = e
	if len(m) < 2 || len(r) < 2 {
		return EnableResolutionConflictV3, ErrEnableStoreInvariantV3
	}
	return s.status, s.err
}

func (s *enableStoreV3) EnableWithExactPromotionV3(_ context.Context, e EnableExpectationV3, m, r []byte) error {
	s.calls++
	s.expect = e
	if len(m) < 2 || len(r) < 2 {
		return ErrEnableStoreInvariantV3
	}
	return s.err
}

func TestResolverNeverReenablesV3(t *testing.T) {
	manifest, verified, receipt := enableFixtureV3(t)
	for _, status := range []EnableResolutionStatusV3{EnableResolutionExactEnabledV3, EnableResolutionNotCommittedV3, EnableResolutionConflictV3} {
		store := &enableStoreV3{status: status}
		resolver, err := NewResolverV3(store)
		if err != nil {
			t.Fatal(err)
		}
		got, err := resolver.ResolveV3(context.Background(), manifest, verified, receipt)
		if err != nil || got != status || store.calls != 1 {
			t.Fatalf("status=%s got=%s err=%v calls=%d", status, got, err, store.calls)
		}
	}
	bad := &enableStoreV3{status: "BROKEN"}
	resolver, _ := NewResolverV3(bad)
	if _, err := resolver.ResolveV3(context.Background(), manifest, verified, receipt); !errors.Is(err, ErrEnableStoreInvariantV3) {
		t.Fatalf("bad status error=%v", err)
	}
	if _, err := NewResolverV3(nil); !errors.Is(err, ErrEnableStoreInvariantV3) {
		t.Fatal(err)
	}
}
func enableFixtureV3(t *testing.T) (restore.ReconciliationManifestV2, promotion.VerifiedAdvanceV3, promotion.AdvanceReceiptV3) {
	t.Helper()
	d := func(c string) string { return strings.Repeat(c, 64) }
	manifest, err := restore.NewReconciliationManifestV2(restore.ReconciliationManifestFieldsV2{DeploymentRootID: "deployment.candidate", ExternalIncarnation: 12, BackupIdentitySHA256: d("1"), DatabaseClusterIdentitySHA256: d("2"), PrincipalID: "principal.candidate", WitnessAuthorizationGeneration: 9, WitnessPolicyRevision: 19, WitnessPolicySHA256: d("3"), EndpointManifestSHA256: d("4"), ServerCAGeneration: 5, ServerCABundleSHA256: d("5"), ClientMappingGeneration: 8, ClientCertificateSPKISHA256: d("6"), UnresolvedIntentsSHA256: d("7"), DispatchFencesSHA256: d("8"), AdmissionHighWaterSHA256: d("9"), WitnessResultsHighWaterSHA256: d("a"), EvidenceIssuedAtUnixMicros: 100, EvidenceValidThroughUnixMicros: 1000})
	if err != nil {
		t.Fatal(err)
	}
	sha, _ := manifest.SHA256V2()
	request, err := promotion.NewAdvanceRequestV3(promotion.AdvanceRequestFieldsV3{DeploymentRootID: "deployment.candidate", PrincipalID: "principal.candidate", ExternalIncarnation: 12, PreviousClusterEpoch: 7, NewClusterEpoch: 8, PreviousAuthorizationGeneration: 8, NewAuthorizationGeneration: 9, RestoreManifestSHA256: sha, NonceSHA256: d("b")})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	receipt, _ := promotion.NewAdvanceReceiptV3(request, "witness.key.1", 200, 800, priv)
	verified, err := promotion.VerifyAdvanceReceiptV3(receipt, "witness.key.1", pub, manifest, 300)
	if err != nil {
		t.Fatal(err)
	}
	return manifest, verified, receipt
}
func TestEnablerRequiresExactPromotionV3(t *testing.T) {
	manifest, verified, receipt := enableFixtureV3(t)
	store := &enableStoreV3{}
	engine, _ := NewEnablerV3(store)
	if err := engine.EnableV3(context.Background(), manifest, verified, receipt); err != nil {
		t.Fatal(err)
	}
	if store.calls != 1 || store.expect.NewClusterEpoch != 8 || store.expect.NewAuthorizationGeneration != 9 {
		t.Fatalf("%+v", store.expect)
	}
}
func TestEnablerFailsClosedV3(t *testing.T) {
	manifest, verified, receipt := enableFixtureV3(t)
	t.Run("store unknown", func(t *testing.T) {
		store := &enableStoreV3{err: ErrEnableCommitUnknownV3}
		engine, _ := NewEnablerV3(store)
		if err := engine.EnableV3(context.Background(), manifest, verified, receipt); !errors.Is(err, ErrEnableCommitUnknownV3) {
			t.Fatal(err)
		}
	})
	t.Run("wrong receipt", func(t *testing.T) {
		request, _, _, _, _ := verified.SnapshotV3()
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		wrong, _ := promotion.NewAdvanceReceiptV3(request, "witness.key.1", 200, 800, other)
		store := &enableStoreV3{}
		engine, _ := NewEnablerV3(store)
		if err := engine.EnableV3(context.Background(), manifest, verified, wrong); !errors.Is(err, ErrEnableConflictV3) || store.calls != 0 {
			t.Fatal(err)
		}
	})
	if _, err := NewEnablerV3(nil); !errors.Is(err, ErrEnableStoreInvariantV3) {
		t.Fatal(err)
	}
}

func TestEngineErrorMappingAndInvalidReceiversV3(t *testing.T) {
	manifest, verified, receipt := enableFixtureV3(t)
	for _, test := range []struct {
		name string
		in   error
		want error
	}{
		{"conflict", ErrEnableConflictV3, ErrEnableConflictV3},
		{"invariant", ErrEnableStoreInvariantV3, ErrEnableStoreInvariantV3},
		{"unavailable", ErrEnableUnavailableV3, ErrEnableUnavailableV3},
		{"foreign", errors.New("transport"), ErrEnableUnavailableV3},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine, err := NewEnablerV3(&enableStoreV3{err: test.in})
			if err != nil {
				t.Fatal(err)
			}
			if err = engine.EnableV3(context.Background(), manifest, verified, receipt); !errors.Is(err, test.want) {
				t.Fatalf("err=%v want=%v", err, test.want)
			}
		})
	}
	var nilEnabler *EnablerV3
	if err := nilEnabler.EnableV3(context.Background(), manifest, verified, receipt); !errors.Is(err, ErrEnableStoreInvariantV3) {
		t.Fatal(err)
	}
	engine, _ := NewEnablerV3(&enableStoreV3{})
	if err := engine.EnableV3(nil, manifest, verified, receipt); !errors.Is(err, ErrEnableStoreInvariantV3) {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name string
		err  error
		want error
	}{
		{"conflict", ErrEnableConflictV3, ErrEnableConflictV3},
		{"invariant", ErrEnableStoreInvariantV3, ErrEnableStoreInvariantV3},
		{"unavailable", ErrEnableUnavailableV3, ErrEnableUnavailableV3},
	} {
		t.Run("resolve_"+test.name, func(t *testing.T) {
			resolver, _ := NewResolverV3(&enableStoreV3{err: test.err})
			status, err := resolver.ResolveV3(context.Background(), manifest, verified, receipt)
			if status != EnableResolutionConflictV3 || !errors.Is(err, test.want) {
				t.Fatalf("status=%s err=%v", status, err)
			}
		})
	}
	var nilResolver *ResolverV3
	if _, err := nilResolver.ResolveV3(context.Background(), manifest, verified, receipt); !errors.Is(err, ErrEnableStoreInvariantV3) {
		t.Fatal(err)
	}
	resolver, _ := NewResolverV3(&enableStoreV3{})
	if _, err := resolver.ResolveV3(nil, manifest, verified, receipt); !errors.Is(err, ErrEnableStoreInvariantV3) {
		t.Fatal(err)
	}
}
