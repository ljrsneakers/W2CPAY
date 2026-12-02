package finalityanchorwitnesspromotionv3

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

type resolverStoreV3 struct {
	row   AdvanceResolutionRowV3
	err   error
	calls int
}

func (s *resolverStoreV3) ResolveAdvanceV3(context.Context, AdvanceRequestV3) (AdvanceResolutionRowV3, error) {
	s.calls++
	s.row.Ed25519PublicKey = append([]byte(nil), s.row.Ed25519PublicKey...)
	s.row.ReceiptRaw = append([]byte(nil), s.row.ReceiptRaw...)
	return s.row, s.err
}

func TestAdvanceResolverExactMissingAndConflictV3(t *testing.T) {
	manifest := manifestFixtureV3(t)
	request := requestFixtureV3(t, manifest)
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	receipt, _ := NewAdvanceReceiptV3(request, "witness.key.1", 200, 800, privateKey)
	raw, _ := receipt.CanonicalCopyV3()
	t.Run("exact", func(t *testing.T) {
		store := &resolverStoreV3{row: AdvanceResolutionRowV3{Status: AdvanceResolutionExactV3, WitnessKeyID: "witness.key.1", Ed25519PublicKey: publicKey, ReceiptRaw: raw, DatabaseNowUnixMicros: 300}}
		resolver, _ := NewAdvanceResolverV3(store)
		status, verified, err := resolver.ResolveExactV3(context.Background(), request, manifest)
		_, _, _, _, snapshotErr := verified.SnapshotV3()
		if status != AdvanceResolutionExactV3 || err != nil || snapshotErr != nil || store.calls != 1 {
			t.Fatalf("%s %v %v", status, err, snapshotErr)
		}
	})
	t.Run("missing", func(t *testing.T) {
		store := &resolverStoreV3{row: AdvanceResolutionRowV3{Status: AdvanceResolutionMissingV3}}
		resolver, _ := NewAdvanceResolverV3(store)
		status, _, err := resolver.ResolveExactV3(context.Background(), request, manifest)
		if status != AdvanceResolutionMissingV3 || err != nil {
			t.Fatalf("%s %v", status, err)
		}
	})
	t.Run("bad signature", func(t *testing.T) {
		_, wrongPrivate, _ := ed25519.GenerateKey(rand.Reader)
		wrong, _ := NewAdvanceReceiptV3(request, "witness.key.1", 200, 800, wrongPrivate)
		wrongRaw, _ := wrong.CanonicalCopyV3()
		store := &resolverStoreV3{row: AdvanceResolutionRowV3{Status: AdvanceResolutionExactV3, WitnessKeyID: "witness.key.1", Ed25519PublicKey: publicKey, ReceiptRaw: wrongRaw, DatabaseNowUnixMicros: 300}}
		resolver, _ := NewAdvanceResolverV3(store)
		status, _, err := resolver.ResolveExactV3(context.Background(), request, manifest)
		if status != AdvanceResolutionConflictV3 || !errors.Is(err, ErrAdvanceConflictV3) {
			t.Fatalf("%s %v", status, err)
		}
	})
	t.Run("unavailable", func(t *testing.T) {
		store := &resolverStoreV3{err: errors.New("db unavailable")}
		resolver, _ := NewAdvanceResolverV3(store)
		status, _, err := resolver.ResolveExactV3(context.Background(), request, manifest)
		if status != AdvanceResolutionUnavailableV3 || !errors.Is(err, ErrAdvanceUnavailableV3) {
			t.Fatalf("%s %v", status, err)
		}
	})
	t.Run("invalid status", func(t *testing.T) {
		store := &resolverStoreV3{row: AdvanceResolutionRowV3{Status: "READY"}}
		resolver, _ := NewAdvanceResolverV3(store)
		status, _, err := resolver.ResolveExactV3(context.Background(), request, manifest)
		if status != AdvanceResolutionConflictV3 || !errors.Is(err, ErrAdvanceStoreInvariantV3) {
			t.Fatalf("%s %v", status, err)
		}
	})
	t.Run("malformed exact", func(t *testing.T) {
		store := &resolverStoreV3{row: AdvanceResolutionRowV3{Status: AdvanceResolutionExactV3, WitnessKeyID: "bad", ReceiptRaw: []byte("{}"), DatabaseNowUnixMicros: 1}}
		resolver, _ := NewAdvanceResolverV3(store)
		status, _, err := resolver.ResolveExactV3(context.Background(), request, manifest)
		if status != AdvanceResolutionConflictV3 || !errors.Is(err, ErrAdvanceStoreInvariantV3) {
			t.Fatalf("%s %v", status, err)
		}
	})
}

func TestAdvanceResolverRejectsNilStoreV3(t *testing.T) {
	if _, err := NewAdvanceResolverV3(nil); !errors.Is(err, ErrAdvanceStoreInvariantV3) {
		t.Fatal(err)
	}
}
