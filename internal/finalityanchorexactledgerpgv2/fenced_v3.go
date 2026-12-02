package finalityanchorexactledgerpgv2

import (
	"context"
	"math"
	"regexp"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

const beginFencedKeySQLV3 = "select " + CandidateSchemaV2 +
	".begin_fenced_key_v3($1, $2, $3, $4, $5, $6, $7, $8)"

var fencedIdentifierV3 = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,127}$`)
var fencedDigestV3 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// FenceExpectationV3 is a caller comparator, never authority. The fixed SQL
// entry point must load and lock the current Witness deployment root and
// generations and compare every field before returning true.
type FenceExpectationV3 struct {
	DeploymentRootID        string
	ClusterEpoch            uint64
	AuthorizationGeneration uint64
	Operation               string
	MutationRequestSHA256   string
}

// FencedStoreV3 is request-scoped. Its prelude and every exact-ledger read and
// write execute in the same explicit transaction and share one commit result.
type FencedStoreV3 struct {
	base        *StoreV2
	expectation FenceExpectationV3
}

func NewFencedStoreV3(
	pool *pgxpool.Pool,
	config ConfigV2,
	expectation FenceExpectationV3,
) (*FencedStoreV3, error) {
	base, err := New(pool, config)
	if err != nil || !validFenceExpectationV3(expectation) || config.Mode != ModeMutatorV2 {
		return nil, ErrInvalidConfigurationV2
	}
	return &FencedStoreV3{base: base, expectation: expectation}, nil
}

func (store *FencedStoreV3) WithLinearizableKeyTransaction(
	ctx context.Context,
	key finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorexactledgerv2.TransactionV2) error,
) error {
	if store == nil || store.base == nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	expected := store.expectation
	if !validFenceExpectationV3(expected) {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	return store.base.withLinearizableKeyTransactionV2(ctx, key, fn, func(
		ctx context.Context,
		dbtx databaseTransactionV2,
		keyFields finalityanchorexactledgerv2.KeyFieldsV2,
	) error {
		var barrierOK bool
		err := dbtx.QueryRow(
			ctx, beginFencedKeySQLV3,
			store.base.principalID, keyFields.IdempotencyKey, string(store.base.mode),
			expected.DeploymentRootID, int64(expected.ClusterEpoch),
			int64(expected.AuthorizationGeneration), expected.Operation,
			expected.MutationRequestSHA256,
		).Scan(&barrierOK)
		if err != nil {
			return err
		}
		if !barrierOK {
			return ErrModeViolationV2
		}
		return nil
	})
}

func validFenceExpectationV3(value FenceExpectationV3) bool {
	return fencedIdentifierV3.MatchString(value.DeploymentRootID) &&
		value.ClusterEpoch > 0 && value.ClusterEpoch <= math.MaxInt64 &&
		value.AuthorizationGeneration > 0 && value.AuthorizationGeneration <= math.MaxInt64 &&
		(value.Operation == "prepare" || value.Operation == "finalize") &&
		fencedDigestV3.MatchString(value.MutationRequestSHA256)
}

var _ finalityanchorexactledgerv2.TransactionalStoreV2 = (*FencedStoreV3)(nil)
