package finalityanchorexactledgerpgv2

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

func TestFencedStoreV3UsesExactPreludeInsideLedgerTransaction(t *testing.T) {
	expected := validFenceExpectationFixtureV3()
	dbtx := &fakeDatabaseTransactionV2{queryRow: func(sql string, arguments []any) pgx.Row {
		if sql != beginFencedKeySQLV3 || len(arguments) != 8 ||
			arguments[0] != "principal.candidate" || arguments[1] != "idem.fenced" ||
			arguments[2] != "MUTATOR" || arguments[3] != expected.DeploymentRootID ||
			arguments[4] != int64(expected.ClusterEpoch) ||
			arguments[5] != int64(expected.AuthorizationGeneration) ||
			arguments[6] != expected.Operation || arguments[7] != expected.MutationRequestSHA256 {
			t.Fatalf("unexpected fenced prelude: %q %#v", sql, arguments)
		}
		return scanRowV2(func(destinations ...any) error {
			*(destinations[0].(*bool)) = true
			return nil
		})
	}}
	base, err := newStoreV2(&fakeStarterV2{tx: dbtx}, ConfigV2{
		PrincipalID: "principal.candidate", Mode: ModeMutatorV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	store := &FencedStoreV3{base: base, expectation: expected}
	key, err := finalityanchorexactledgerv2.NewKeyV2(finalityanchorexactledgerv2.KeyFieldsV2{
		PrincipalID: "principal.candidate", IdempotencyKey: "idem.fenced",
	})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	err = store.WithLinearizableKeyTransaction(context.Background(), key, func(finalityanchorexactledgerv2.TransactionV2) error {
		calls++
		return nil
	})
	if err != nil || calls != 1 || dbtx.commits != 1 || dbtx.rollbacks != 0 {
		t.Fatalf("err=%v calls=%d commits=%d rollbacks=%d", err, calls, dbtx.commits, dbtx.rollbacks)
	}
}

func TestFencedStoreV3FailsClosedBeforeCallback(t *testing.T) {
	expected := validFenceExpectationFixtureV3()
	invalid := []FenceExpectationV3{
		{},
		func() FenceExpectationV3 { value := expected; value.DeploymentRootID = "BAD"; return value }(),
		func() FenceExpectationV3 { value := expected; value.ClusterEpoch = 0; return value }(),
		func() FenceExpectationV3 { value := expected; value.AuthorizationGeneration = 0; return value }(),
		func() FenceExpectationV3 { value := expected; value.Operation = "resolve"; return value }(),
		func() FenceExpectationV3 { value := expected; value.MutationRequestSHA256 = "bad"; return value }(),
	}
	for index, value := range invalid {
		if validFenceExpectationV3(value) {
			t.Fatalf("invalid expectation %d accepted", index)
		}
	}
	if _, err := NewFencedStoreV3(nil, ConfigV2{
		PrincipalID: "principal.candidate", Mode: ModeMutatorV2,
	}, expected); !errors.Is(err, ErrInvalidConfigurationV2) {
		t.Fatalf("nil pool error=%v", err)
	}
	if err := (*FencedStoreV3)(nil).WithLinearizableKeyTransaction(
		context.Background(), finalityanchorexactledgerv2.KeyV2{},
		func(finalityanchorexactledgerv2.TransactionV2) error { return nil },
	); !errors.Is(err, finalityanchorexactledgerv2.ErrStoreInvariant) {
		t.Fatalf("nil store error=%v", err)
	}

	key, _ := finalityanchorexactledgerv2.NewKeyV2(finalityanchorexactledgerv2.KeyFieldsV2{
		PrincipalID: "principal.candidate", IdempotencyKey: "idem.fenced",
	})
	for name, test := range map[string]struct {
		row  pgx.Row
		want error
	}{
		"stale": {row: scanRowV2(func(...any) error {
			return &pgconn.PgError{Code: "P3001"}
		}), want: finalityanchorexactledgerv2.ErrStateCASConflict},
		"false": {row: scanRowV2(func(destinations ...any) error {
			*(destinations[0].(*bool)) = false
			return nil
		}), want: finalityanchorexactledgerv2.ErrStoreInvariant},
	} {
		t.Run(name, func(t *testing.T) {
			dbtx := &fakeDatabaseTransactionV2{queryRow: func(string, []any) pgx.Row { return test.row }}
			base, err := newStoreV2(&fakeStarterV2{tx: dbtx}, ConfigV2{
				PrincipalID: "principal.candidate", Mode: ModeMutatorV2,
			})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			err = (&FencedStoreV3{base: base, expectation: expected}).WithLinearizableKeyTransaction(
				context.Background(), key, func(finalityanchorexactledgerv2.TransactionV2) error {
					calls++
					return nil
				},
			)
			if !errors.Is(err, test.want) || calls != 0 || dbtx.commits != 0 || dbtx.rollbacks != 1 {
				t.Fatalf("err=%v calls=%d commits=%d rollbacks=%d", err, calls, dbtx.commits, dbtx.rollbacks)
			}
		})
	}
}

func validFenceExpectationFixtureV3() FenceExpectationV3 {
	return FenceExpectationV3{
		DeploymentRootID: "deployment.witness.primary", ClusterEpoch: 11,
		AuthorizationGeneration: 13, Operation: "prepare",
		MutationRequestSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
}
