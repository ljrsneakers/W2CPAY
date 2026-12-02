package finalityanchorwitnesspromotionv3

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

type engineTxV3 struct {
	authority  LockedAdvanceAuthorityV3
	persisted  int
	loadErr    error
	persistErr error
}

func (t *engineTxV3) LoadCurrentAdvanceAuthorityForUpdateV3(context.Context, AdvanceRequestV3) (LockedAdvanceAuthorityV3, error) {
	return t.authority, t.loadErr
}
func (t *engineTxV3) PersistAdvanceReceiptV3(_ context.Context, request AdvanceRequestV3, receipt AdvanceReceiptV3) error {
	if _, e := request.FieldsV3(); e != nil {
		return e
	}
	if _, e := receipt.FieldsV3(); e != nil {
		return e
	}
	t.persisted++
	return t.persistErr
}

type engineStoreV3 struct {
	tx       *engineTxV3
	err      error
	attempts int
	twice    bool
}

func (s *engineStoreV3) WithAdvanceTransactionV3(ctx context.Context, request AdvanceRequestV3, fn func(AdvanceTransactionV3) error) error {
	s.attempts++
	callbackErr := fn(s.tx)
	if s.twice {
		_ = fn(s.tx)
	}
	if s.err != nil {
		return s.err
	}
	return callbackErr
}

type engineLeaseV3 struct {
	signer     crypto.Signer
	releases   int
	releaseErr error
}

func (l *engineLeaseV3) SignerV3() crypto.Signer         { return l.signer }
func (l *engineLeaseV3) ReleaseV3(context.Context) error { l.releases++; return l.releaseErr }

type engineProviderV3 struct {
	lease *engineLeaseV3
	err   error
	calls int
}

func (p *engineProviderV3) AcquireWitnessSignerV3(context.Context, string) (SignerLeaseV3, error) {
	p.calls++
	return p.lease, p.err
}

func engineFixtureV3(t *testing.T) (AdvanceRequestV3, *engineStoreV3, *engineProviderV3) {
	t.Helper()
	request := requestFixtureV3(t, manifestFixtureV3(t))
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	authority, err := NewLockedAdvanceAuthorityV3(LockedAdvanceAuthorityFieldsV3{DeploymentRootID: "deployment.candidate", CurrentClusterEpoch: 7, CurrentAuthorizationGeneration: 8, WitnessKeyID: "witness.key.1", Ed25519PublicKey: publicKey, DatabaseNowUnixMicros: 200})
	if err != nil {
		t.Fatal(err)
	}
	store := &engineStoreV3{tx: &engineTxV3{authority: authority}}
	provider := &engineProviderV3{lease: &engineLeaseV3{signer: privateKey}}
	return request, store, provider
}

func TestAdvanceEngineSignsPersistsAndCommitsV3(t *testing.T) {
	request, store, provider := engineFixtureV3(t)
	engine, err := NewAdvanceEngineV3(store, provider)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := engine.AdvanceV3(context.Background(), request, 500)
	if err != nil {
		t.Fatal(err)
	}
	fields, _ := receipt.FieldsV3()
	if fields.WitnessAppliedAtUnixMicros != 200 || fields.EvidenceValidThroughUnixMicros != 700 || store.tx.persisted != 1 || provider.calls != 1 || provider.lease.releases != 1 {
		t.Fatalf("fields=%+v persisted=%d calls=%d releases=%d", fields, store.tx.persisted, provider.calls, provider.lease.releases)
	}
}

func TestAdvanceEngineFailsClosedV3(t *testing.T) {
	t.Run("stale", func(t *testing.T) {
		request, store, provider := engineFixtureV3(t)
		authority, _ := NewLockedAdvanceAuthorityV3(LockedAdvanceAuthorityFieldsV3{DeploymentRootID: "deployment.candidate", CurrentClusterEpoch: 6, CurrentAuthorizationGeneration: 8, WitnessKeyID: "witness.key.1", Ed25519PublicKey: store.tx.authority.fields.Ed25519PublicKey, DatabaseNowUnixMicros: 200})
		store.tx.authority = authority
		engine, _ := NewAdvanceEngineV3(store, provider)
		_, err := engine.AdvanceV3(context.Background(), request, 500)
		if !errors.Is(err, ErrAdvanceConflictV3) || provider.calls != 0 || store.tx.persisted != 0 {
			t.Fatalf("%v", err)
		}
	})
	t.Run("commit unknown", func(t *testing.T) {
		request, store, provider := engineFixtureV3(t)
		store.err = ErrAdvanceCommitUnknownV3
		engine, _ := NewAdvanceEngineV3(store, provider)
		_, err := engine.AdvanceV3(context.Background(), request, 500)
		if !errors.Is(err, ErrAdvanceCommitUnknownV3) || store.tx.persisted != 1 {
			t.Fatalf("%v", err)
		}
	})
	t.Run("double callback", func(t *testing.T) {
		request, store, provider := engineFixtureV3(t)
		store.twice = true
		engine, _ := NewAdvanceEngineV3(store, provider)
		_, err := engine.AdvanceV3(context.Background(), request, 500)
		if !errors.Is(err, ErrAdvanceCommitUnknownV3) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("signer unavailable", func(t *testing.T) {
		request, store, provider := engineFixtureV3(t)
		provider.err = errors.New("hsm unavailable")
		engine, _ := NewAdvanceEngineV3(store, provider)
		_, err := engine.AdvanceV3(context.Background(), request, 500)
		if !errors.Is(err, ErrAdvanceUnavailableV3) || store.tx.persisted != 0 {
			t.Fatalf("%v", err)
		}
	})
	t.Run("release unknown", func(t *testing.T) {
		request, store, provider := engineFixtureV3(t)
		provider.lease.releaseErr = errors.New("release unknown")
		engine, _ := NewAdvanceEngineV3(store, provider)
		_, err := engine.AdvanceV3(context.Background(), request, 500)
		if !errors.Is(err, ErrAdvanceCommitUnknownV3) {
			t.Fatalf("%v", err)
		}
	})
}
