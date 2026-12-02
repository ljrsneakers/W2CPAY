package finalityanchorwitnesspromotionpgv3

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"
)

func TestNewAndPrecommitClassificationV3(t *testing.T) {
	if _, err := New(nil, ConfigV3{DeploymentRootID: "deployment.candidate"}); !errors.Is(err, finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3) {
		t.Fatal(err)
	}
	cases := []struct {
		err  error
		want error
	}{{&pgconn.PgError{Code: "P3101"}, finalityanchorwitnesspromotionv3.ErrAdvanceConflictV3}, {&pgconn.PgError{Code: "42501"}, finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3}, {context.DeadlineExceeded, finalityanchorwitnesspromotionv3.ErrAdvanceUnavailableV3}, {pgx.ErrTxClosed, finalityanchorwitnesspromotionv3.ErrAdvanceUnavailableV3}}
	for _, tc := range cases {
		if got := classifyPrecommitV3(tc.err); !errors.Is(got, tc.want) {
			t.Fatalf("%v => %v", tc.err, got)
		}
	}
}
