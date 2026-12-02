package finalityanchorwitnessrestorecontrollerpgv2

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"
)

func TestConstructionAndPreCommitClassificationV2(t *testing.T) {
	if _, err := New(nil, ConfigV2{}); !errors.Is(err, finalityanchorwitnessrestorev2.ErrControllerStoreV2) {
		t.Fatalf("nil pool accepted: %v", err)
	}
	cases := []struct {
		err  error
		want error
	}{
		{nil, nil},
		{&pgconn.PgError{Code: "P2201"}, finalityanchorwitnessrestorev2.ErrControllerConflictV2},
		{&pgconn.PgError{Code: "P2103"}, finalityanchorwitnessrestorev2.ErrControllerConflictV2},
		{&pgconn.PgError{Code: "42501"}, finalityanchorwitnessrestorev2.ErrControllerStoreV2},
		{&pgconn.PgError{Code: "23514"}, finalityanchorwitnessrestorev2.ErrControllerStoreV2},
		{context.Canceled, finalityanchorwitnessrestorev2.ErrControllerUnavailableV2},
		{context.DeadlineExceeded, finalityanchorwitnessrestorev2.ErrControllerUnavailableV2},
		{pgx.ErrTxClosed, finalityanchorwitnessrestorev2.ErrControllerUnavailableV2},
		{errors.New("transport"), finalityanchorwitnessrestorev2.ErrControllerUnavailableV2},
	}
	for _, test := range cases {
		got := classifyBeforeCommitV2(test.err)
		if test.want == nil {
			if got != nil {
				t.Fatalf("nil classified as %v", got)
			}
			continue
		}
		if !errors.Is(got, test.want) {
			t.Fatalf("%v classified as %v, want %v", test.err, got, test.want)
		}
	}
}

func TestNilStoreRejectsVerificationV2(t *testing.T) {
	var store *StoreV2
	_, err := store.WithCurrentControllerAuthorityV2(context.Background(), finalityanchorwitnessrestorev2.ControllerVerificationSelectorV2{}, nil)
	if !errors.Is(err, finalityanchorwitnessrestorev2.ErrControllerStoreV2) {
		t.Fatalf("nil store classification: %v", err)
	}
}

func TestKeyRotatorConstructionAndValidationV2(t *testing.T) {
	if _, err := NewKeyRotatorV2(nil, ConfigV2{}); !errors.Is(err, finalityanchorwitnessrestorev2.ErrControllerStoreV2) {
		t.Fatalf("nil key rotator pool accepted: %v", err)
	}
	var rotator *KeyRotatorV2
	_, err := rotator.RotateV2(context.Background(), ControllerKeyRotationV2{})
	if !errors.Is(err, finalityanchorwitnessrestorev2.ErrControllerStoreV2) {
		t.Fatalf("invalid key rotation accepted: %v", err)
	}
}
