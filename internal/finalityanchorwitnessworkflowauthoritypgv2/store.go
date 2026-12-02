package finalityanchorwitnessworkflowauthoritypgv2

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	core "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const (
	ModeWorkflowAuthorityV2 = "WORKFLOW_AUTHORITY"
	transactionBudgetV2     = 10 * time.Second
	completionBudgetV2      = 3 * time.Second
)

type ConfigV2 struct {
	BusinessRootID string
	Mode           string
}

type StoreV2 struct {
	pool *pgxpool.Pool
	root string
}

func New(pool *pgxpool.Pool, config ConfigV2) (*StoreV2, error) {
	if pool == nil || config.Mode != ModeWorkflowAuthorityV2 {
		return nil, core.ErrHandleInvariantV2
	}
	if _, err := core.NewEffectHandleV2(config.BusinessRootID, digestProbeV2); err != nil {
		return nil, core.ErrHandleInvariantV2
	}
	return &StoreV2{pool: pool, root: config.BusinessRootID}, nil
}

func (store *StoreV2) ApplyOrResolve(ctx context.Context, handle core.EffectHandleV2) core.ResultV2 {
	if store == nil || store.pool == nil || ctx == nil {
		return terminalV2(core.ResultUnavailableV2)
	}
	root, effect, err := handle.FieldsV2()
	if err != nil || root != store.root {
		return terminalV2(core.ResultManualConflictV2)
	}
	if _, ok := ctx.Deadline(); !ok {
		return terminalV2(core.ResultUnavailableV2)
	}
	txCtx, cancel := boundedContextV2(ctx, transactionBudgetV2)
	defer cancel()
	tx, err := store.pool.BeginTx(txCtx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return terminalV2(classifyPreCommitV2(err))
	}
	closed := false
	defer func() {
		if !closed {
			cleanup, done := detachedContextV2(completionBudgetV2)
			defer done()
			_ = tx.Rollback(cleanup)
		}
	}()
	if _, err = tx.Exec(txCtx, `select set_config('statement_timeout','7000',true),set_config('lock_timeout','5000',true),set_config('idle_in_transaction_session_timeout','12000',true),set_config('synchronous_commit','on',true)`); err != nil {
		return terminalV2(classifyPreCommitV2(err))
	}
	var status string
	var receiptRaw []byte
	var commitRequired bool
	err = tx.QueryRow(txCtx, `select status,receipt_raw,commit_required from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v2($1,$2)`, root, effect).Scan(&status, &receiptRaw, &commitRequired)
	if err != nil {
		return terminalV2(classifyStatementV2(err))
	}
	if status != string(core.ResultAppliedExactV2) || len(receiptRaw) == 0 {
		return terminalV2(core.ResultManualConflictV2)
	}
	receipt, err := core.ParseCanonicalEffectReceiptV2(receiptRaw)
	if err != nil {
		return terminalV2(core.ResultManualConflictV2)
	}
	receiptFields, err := receipt.FieldsV2()
	if err != nil || receiptFields.BusinessRootID != root || receiptFields.EffectID != effect {
		return terminalV2(core.ResultManualConflictV2)
	}
	if !commitRequired {
		completion, done := detachedContextV2(completionBudgetV2)
		err = tx.Rollback(completion)
		done()
		closed = err == nil || errors.Is(err, pgx.ErrTxClosed)
	} else {
		completion, done := detachedContextV2(completionBudgetV2)
		err = tx.Commit(completion)
		done()
		closed = err == nil || errors.Is(err, pgx.ErrTxClosed) || errors.Is(err, pgx.ErrTxCommitRollback)
		if err != nil {
			if errors.Is(err, pgx.ErrTxCommitRollback) && !ambiguousV2(err) {
				return terminalV2(core.ResultUnavailableV2)
			}
			return terminalV2(core.ResultUnknownCommitV2)
		}
	}
	result, err := core.NewAppliedResultV2(receipt)
	if err != nil {
		return terminalV2(core.ResultUnknownCommitV2)
	}
	return result
}

func terminalV2(status core.ResultStatusV2) core.ResultV2 {
	result, _ := core.NewTerminalResultV2(status)
	return result
}

func classifyStatementV2(err error) core.ResultStatusV2 {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P0002", "P0003", "P2301", "P2302", "23505", "23514", "23503", "42501", "25001":
			return core.ResultManualConflictV2
		}
	}
	return classifyPreCommitV2(err)
}

func classifyPreCommitV2(err error) core.ResultStatusV2 {
	if err == nil {
		return core.ResultManualConflictV2
	}
	if ambiguousV2(err) {
		return core.ResultUnavailableV2
	}
	return core.ResultUnavailableV2
}

func ambiguousV2(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (len(pgErr.Code) >= 2 && (pgErr.Code[:2] == "08" || pgErr.Code[:2] == "57") || pgErr.Severity == "FATAL" || pgErr.Severity == "PANIC")
}

func boundedContextV2(parent context.Context, maximum time.Duration) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(maximum)
	if parentDeadline, ok := parent.Deadline(); ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline
	}
	return context.WithDeadline(parent, deadline)
}

func detachedContextV2(maximum time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), maximum)
}

const digestProbeV2 = "0000000000000000000000000000000000000000000000000000000000000001"
