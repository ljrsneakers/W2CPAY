// Package finalityanchorwitnessworkflowauthorityexactpaidpgv1 owns the sole
// PostgreSQL invocation path for the V28 exact-paid facade.
package finalityanchorwitnessworkflowauthorityexactpaidpgv1

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	assembly "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const (
	ModeV28ExactPaidV1 = "V28_EXACT_PAID"
	transactionBudget  = 10 * time.Second
	completionBudget   = 3 * time.Second

	exactPaidFacadeSQL = `SELECT status,receipt_raw,commit_required
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v28_exact_paid_v1($1,$2)`
	transactionSettingsSQL = `SELECT set_config('statement_timeout','7000',true),set_config('lock_timeout','5000',true),set_config('idle_in_transaction_session_timeout','12000',true),set_config('synchronous_commit','on',true),set_config('search_path','pg_catalog',true)`
)

type ConfigV1 struct {
	BusinessRootID string
	Mode           string
}

type StoreV1 struct {
	starter transactionStarter
	root    string
}

type exactPaidTransaction interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) pgx.Row
	Commit(context.Context) error
	Rollback(context.Context) error
}

type transactionStarter interface {
	BeginTx(context.Context, pgx.TxOptions) (exactPaidTransaction, error)
}

type poolStarter struct{ pool *pgxpool.Pool }

func (value poolStarter) BeginTx(ctx context.Context, options pgx.TxOptions) (exactPaidTransaction, error) {
	return value.pool.BeginTx(ctx, options)
}

func New(pool *pgxpool.Pool, config ConfigV1) (*StoreV1, error) {
	if pool == nil {
		return nil, assembly.ErrAssemblyInvariantV2
	}
	return newStore(poolStarter{pool: pool}, config)
}

func newStore(starter transactionStarter, config ConfigV1) (*StoreV1, error) {
	if starter == nil || config.Mode != ModeV28ExactPaidV1 {
		return nil, assembly.ErrAssemblyInvariantV2
	}
	if _, err := workflow.NewEffectHandleV2(config.BusinessRootID, digestProbe); err != nil {
		return nil, assembly.ErrAssemblyInvariantV2
	}
	return &StoreV1{starter: starter, root: config.BusinessRootID}, nil
}

// ApplyOrResolveExactPaid performs exactly one facade invocation. It never
// retries a statement or a commit-capable ambiguity; UNKNOWN is resolved only
// when the caller later invokes this method again with the same sealed handle.
func (store *StoreV1) ApplyOrResolveExactPaid(
	ctx context.Context,
	handle workflow.EffectHandleV2,
) assembly.ExactPaidApplyResultV1 {
	if store == nil || store.starter == nil || ctx == nil || ctx.Err() != nil {
		return terminal(assembly.ExactPaidUnavailableV1)
	}
	root, effectID, err := handle.FieldsV2()
	if err != nil || root != store.root {
		return terminal(assembly.ExactPaidManualConflictV1)
	}
	if _, ok := ctx.Deadline(); !ok {
		return terminal(assembly.ExactPaidUnavailableV1)
	}
	txCtx, cancel := boundedContext(ctx, transactionBudget)
	defer cancel()
	tx, err := store.starter.BeginTx(txCtx, pgx.TxOptions{
		IsoLevel: pgx.Serializable, AccessMode: pgx.ReadWrite,
	})
	if err != nil || tx == nil {
		return terminal(assembly.ExactPaidUnavailableV1)
	}
	closed := false
	defer func() {
		if !closed {
			cleanup, done := detachedContext(completionBudget)
			defer done()
			_ = tx.Rollback(cleanup)
		}
	}()
	if _, err = tx.Exec(txCtx, transactionSettingsSQL); err != nil {
		return terminal(classifyStatement(err))
	}
	var status string
	var receiptRaw []byte
	var commitRequired bool
	err = tx.QueryRow(txCtx, exactPaidFacadeSQL, root, effectID).Scan(
		&status, &receiptRaw, &commitRequired,
	)
	if err != nil {
		return terminal(classifyStatement(err))
	}
	if status != string(assembly.ExactPaidAppliedV1) {
		return terminal(assembly.ExactPaidManualConflictV1)
	}
	receipt, err := assembly.ParseCanonicalExactPaidReceiptV1(receiptRaw)
	if err != nil {
		return terminal(assembly.ExactPaidManualConflictV1)
	}
	fields, err := receipt.FieldsV1()
	if err != nil || fields.BusinessRootID != root || fields.EffectID != effectID {
		return terminal(assembly.ExactPaidManualConflictV1)
	}
	completion, done := detachedContext(completionBudget)
	if commitRequired {
		err = tx.Commit(completion)
	} else {
		err = tx.Rollback(completion)
	}
	done()
	// Commit/Rollback was attempted exactly once. In particular, a commit
	// transport error is an unknown outcome and must not be followed by a
	// second transaction operation.
	closed = true
	if err != nil {
		if commitRequired {
			return terminal(assembly.ExactPaidUnknownCommitV1)
		}
		return terminal(assembly.ExactPaidUnavailableV1)
	}
	result, err := assembly.NewExactPaidAppliedResultV1(receipt)
	if err != nil {
		return terminal(assembly.ExactPaidManualConflictV1)
	}
	return result
}

func terminal(status assembly.ExactPaidApplyStatusV1) assembly.ExactPaidApplyResultV1 {
	result, _ := assembly.NewExactPaidTerminalResultV1(status)
	return result
}

func classifyStatement(err error) assembly.ExactPaidApplyStatusV1 {
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		switch postgresError.Code {
		case "P0002", "P0003", "P2301", "P2302", "23505", "23514", "23503", "42501", "25001":
			return assembly.ExactPaidManualConflictV1
		}
	}
	if ambiguous(err) {
		return assembly.ExactPaidUnavailableV1
	}
	return assembly.ExactPaidUnavailableV1
}

func ambiguous(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) {
		return true
	}
	var networkError net.Error
	if errors.As(err, &networkError) {
		return true
	}
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) &&
		(len(postgresError.Code) >= 2 && (postgresError.Code[:2] == "08" || postgresError.Code[:2] == "57") ||
			postgresError.Severity == "FATAL" || postgresError.Severity == "PANIC")
}

func boundedContext(parent context.Context, maximum time.Duration) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(maximum)
	if parentDeadline, ok := parent.Deadline(); ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline
	}
	return context.WithDeadline(parent, deadline)
}

func detachedContext(maximum time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), maximum)
}

const digestProbe = "0000000000000000000000000000000000000000000000000000000000000001"
