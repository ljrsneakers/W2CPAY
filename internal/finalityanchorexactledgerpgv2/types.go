package finalityanchorexactledgerpgv2

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// CandidateSchemaV2 is intentionally absent from production migrations.
	CandidateSchemaV2 = "w2cpay_finality_anchor_exact_ledger_pg_v2"

	rollbackTimeoutV2 = 5 * time.Second
)

// ModeV2 fixes one Store instance to exactly one endpoint authority. A
// resolver Store cannot reserve or publish; a mutator Store may execute the
// same exact-result replay path but is never silently widened to another
// principal.
type ModeV2 string

const (
	ModeMutatorV2  ModeV2 = "MUTATOR"
	ModeResolverV2 ModeV2 = "RESOLVER"
)

// ConfigV2 is copied by New. PrincipalID must be the principal assigned to the
// pool's PostgreSQL login role by the candidate runtime binding table. It is
// not derived from request JSON.
type ConfigV2 struct {
	PrincipalID string
	Mode        ModeV2
}

// StoreV2 owns no transaction-global mutable state. Every callback gets a new
// explicit READ COMMITTED transaction and a database-scoped key barrier.
type StoreV2 struct {
	starter     transactionStarterV2
	principalID string
	mode        ModeV2
}

type transactionStarterV2 interface {
	BeginTx(context.Context, pgx.TxOptions) (databaseTransactionV2, error)
}

type databaseTransactionV2 interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) pgx.Row
	Commit(context.Context) error
	Rollback(context.Context) error
}

type poolStarterV2 struct{ pool *pgxpool.Pool }

func (p poolStarterV2) BeginTx(ctx context.Context, options pgx.TxOptions) (databaseTransactionV2, error) {
	return p.pool.BeginTx(ctx, options)
}

var (
	// ErrInvalidConfigurationV2 is returned before any database work.
	ErrInvalidConfigurationV2 = errors.New("finality exact ledger pg v2 invalid configuration")
	// ErrModeViolationV2 means a resolver attempted a mutation primitive or a
	// transaction method was invoked out of the Engine's frozen call order.
	ErrModeViolationV2 = errors.New("finality exact ledger pg v2 mode or call-order violation")
)

var _ interface {
	BeginTx(context.Context, pgx.TxOptions) (databaseTransactionV2, error)
} = poolStarterV2{}
