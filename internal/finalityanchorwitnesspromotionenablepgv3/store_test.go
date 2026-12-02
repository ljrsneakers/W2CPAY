package finalityanchorwitnesspromotionenablepgv3

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionenablev3"
)

func TestNewRejectsUnboundStoreV3(t *testing.T) {
	if _, err := New(nil, ConfigV3{}); !errors.Is(err, finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3) {
		t.Fatalf("New error = %v", err)
	}
	if _, err := NewResolver(nil, ConfigV3{}); !errors.Is(err, finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3) {
		t.Fatalf("NewResolver error = %v", err)
	}
}

func TestClassifyPrecommitV3(t *testing.T) {
	tests := []struct {
		name string
		in   error
		want error
	}{
		{"nil", nil, nil},
		{"conflict", &pgconn.PgError{Code: "P3201"}, finalityanchorwitnesspromotionenablev3.ErrEnableConflictV3},
		{"privilege", &pgconn.PgError{Code: "42501"}, finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3},
		{"cancel", context.Canceled, finalityanchorwitnesspromotionenablev3.ErrEnableUnavailableV3},
		{"closed", pgx.ErrTxClosed, finalityanchorwitnesspromotionenablev3.ErrEnableUnavailableV3},
		{"eof", io.EOF, finalityanchorwitnesspromotionenablev3.ErrEnableUnavailableV3},
		{"unknown", errors.New("driver unavailable"), finalityanchorwitnesspromotionenablev3.ErrEnableUnavailableV3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyPrecommitV3(tt.in); !errors.Is(got, tt.want) {
				t.Fatalf("classifyPrecommitV3() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStoreAndResolverRejectInvalidCallsV3(t *testing.T) {
	var nilStore *StoreV3
	if err := nilStore.EnableWithExactPromotionV3(context.Background(), finalityanchorwitnesspromotionenablev3.EnableExpectationV3{}, nil, nil); !errors.Is(err, finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3) {
		t.Fatal(err)
	}
	var nilResolver *ResolverStoreV3
	if _, err := nilResolver.ResolveEnableV3(context.Background(), finalityanchorwitnesspromotionenablev3.EnableExpectationV3{}, nil, nil); !errors.Is(err, finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3) {
		t.Fatal(err)
	}
	store := &StoreV3{deployment: "deployment.candidate", principal: "principal.candidate"}
	if err := store.EnableWithExactPromotionV3(nil, finalityanchorwitnesspromotionenablev3.EnableExpectationV3{}, nil, nil); !errors.Is(err, finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3) {
		t.Fatal(err)
	}
	resolver := &ResolverStoreV3{deployment: "deployment.candidate", principal: "principal.candidate"}
	if _, err := resolver.ResolveEnableV3(nil, finalityanchorwitnesspromotionenablev3.EnableExpectationV3{}, nil, nil); !errors.Is(err, finalityanchorwitnesspromotionenablev3.ErrEnableStoreInvariantV3) {
		t.Fatal(err)
	}
}
