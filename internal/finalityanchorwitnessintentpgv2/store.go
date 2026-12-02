package finalityanchorwitnessintentpgv2

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

const beginCreationSQLV2 = "select " + CandidateSchemaV2 + ".begin_creation_v2($1, $2, $3, $4, $5)"

func New(pool *pgxpool.Pool, config ConfigV2) (*StoreV2, error) {
	if pool == nil {
		return nil, ErrInvalidConfigurationV2
	}
	return newStoreV2(poolStarterV2{pool: pool}, config)
}

func newStoreV2(starter transactionStarterV2, config ConfigV2) (*StoreV2, error) {
	if starter == nil || config.Mode != ModeCreatorV2 ||
		!principalIdentifierV2.MatchString(config.PrincipalID) {
		return nil, ErrInvalidConfigurationV2
	}
	return &StoreV2{starter: starter, principalID: config.PrincipalID, mode: config.Mode}, nil
}

// WithLinearizableIntentCreation opens one explicit transaction, acquires the
// database's sorted three-domain barrier, and invokes fn exactly once. It does
// not retry a callback or an ambiguous COMMIT.
func (store *StoreV2) WithLinearizableIntentCreation(
	ctx context.Context,
	spec finalityanchorwitnessintentv2.IntentSpecV2,
	fn func(finalityanchorwitnessintentv2.TransactionV2) error,
) error {
	if store == nil || store.starter == nil || ctx == nil || fn == nil {
		return finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	view, err := spec.FieldsV2()
	if err != nil || view.PrincipalID != store.principalID {
		return finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	dbtx, err := store.starter.BeginTx(ctx, pgx.TxOptions{
		IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite,
	})
	if err != nil {
		return finalityanchorwitnessintentv2.ErrPreCommitUnavailableV2
	}
	closed := false
	defer func() {
		if closed {
			return
		}
		rollbackContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeoutV2)
		defer cancel()
		_ = dbtx.Rollback(rollbackContext)
	}()

	var barrierOK bool
	err = dbtx.QueryRow(
		ctx, beginCreationSQLV2,
		store.principalID, string(store.mode), view.IntentID, view.EffectID, view.IdempotencyKey,
	).Scan(&barrierOK)
	if err != nil || !barrierOK {
		return classifyPreCommitErrorV2(err)
	}
	tx := &transactionV2{
		db: dbtx, principalID: store.principalID, mode: store.mode, spec: view,
	}
	callbackErr := fn(tx)
	tx.closed = true
	if callbackErr != nil {
		rollbackContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeoutV2)
		defer cancel()
		_ = dbtx.Rollback(rollbackContext)
		closed = true
		return callbackErr
	}
	if !tx.authorityLoaded || !tx.insertedOrLoaded {
		rollbackContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeoutV2)
		defer cancel()
		_ = dbtx.Rollback(rollbackContext)
		closed = true
		return finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	commitErr := dbtx.Commit(ctx)
	closed = true
	if commitErr != nil {
		return classifyCommitErrorV2(commitErr)
	}
	return nil
}

func classifyPreCommitErrorV2(err error) error {
	if err == nil {
		return finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		if strings.HasPrefix(postgresError.Code, "40") {
			return finalityanchorwitnessintentv2.ErrPreCommitUnavailableV2
		}
		switch postgresError.Code {
		case "23503", "23505", "23514", "25001", "42501",
			"P0002", "P0003", "P0004", "P0005", "P0006":
			return finalityanchorwitnessintentv2.ErrStoreInvariantV2
		case "P2001":
			return finalityanchorwitnessintentv2.ErrIntentConflictV2
		case "P2002":
			return finalityanchorwitnessintentv2.ErrStoreInvariantV2
		}
		if strings.HasPrefix(postgresError.Code, "22") || strings.HasPrefix(postgresError.Code, "23") {
			return finalityanchorwitnessintentv2.ErrStoreInvariantV2
		}
		return finalityanchorwitnessintentv2.ErrPreCommitUnavailableV2
	}
	if errors.Is(err, ErrModeViolationV2) || errors.Is(err, pgx.ErrTxClosed) {
		return finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	return finalityanchorwitnessintentv2.ErrPreCommitUnavailableV2
}

// classifyCommitErrorV2 treats only positive proof that COMMIT did not commit
// as locally retryable. Every unclassified post-COMMIT transport/protocol error
// is ambiguous and cannot mint a dispatch permit.
func classifyCommitErrorV2(err error) error {
	if err == nil {
		return nil
	}
	classes := make([]commitLeafClassV2, 0, 2)
	walkCommitErrorLeavesV2(err, func(leaf error) {
		classes = append(classes, classifyCommitLeafV2(leaf))
	})
	if len(classes) == 0 {
		return finalityanchorwitnessintentv2.ErrCommitUnknownV2
	}
	hasInvariant, hasConflict := false, false
	for _, class := range classes {
		switch class {
		case commitLeafUnknownV2:
			return finalityanchorwitnessintentv2.ErrCommitUnknownV2
		case commitLeafInvariantV2:
			hasInvariant = true
		case commitLeafConflictV2:
			hasConflict = true
		case commitLeafRolledBackV2:
		default:
			return finalityanchorwitnessintentv2.ErrCommitUnknownV2
		}
	}
	if hasInvariant {
		return finalityanchorwitnessintentv2.ErrStoreInvariantV2
	}
	if hasConflict {
		return finalityanchorwitnessintentv2.ErrIntentConflictV2
	}
	return finalityanchorwitnessintentv2.ErrPreCommitUnavailableV2
}

type commitLeafClassV2 uint8

const (
	commitLeafUnknownV2 commitLeafClassV2 = iota
	commitLeafRolledBackV2
	commitLeafInvariantV2
	commitLeafConflictV2
)

func walkCommitErrorLeavesV2(err error, visit func(error)) {
	if err == nil {
		return
	}
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		children := many.Unwrap()
		if len(children) == 0 {
			visit(err)
			return
		}
		for _, child := range children {
			walkCommitErrorLeavesV2(child, visit)
		}
		return
	}
	// SafeToRetry is positive evidence attached to this wrapper which records
	// that pgx did not send COMMIT. Use a direct assertion after splitting a
	// multi-error: pgconn.SafeToRetry uses errors.As and would otherwise let one
	// safe errors.Join branch hide an ambiguous sibling. Inspect a single
	// wrapper before unwrapping because its cause (often context.Canceled) is
	// ambiguous by itself.
	if safe, ok := err.(interface{ SafeToRetry() bool }); ok && safe.SafeToRetry() {
		visit(err)
		return
	}
	if one, ok := err.(interface{ Unwrap() error }); ok {
		child := one.Unwrap()
		if child != nil {
			walkCommitErrorLeavesV2(child, visit)
			return
		}
	}
	visit(err)
}

func classifyCommitLeafV2(err error) commitLeafClassV2 {
	if err == nil {
		return commitLeafUnknownV2
	}
	if err == pgx.ErrTxCommitRollback || pgconn.SafeToRetry(err) {
		return commitLeafRolledBackV2
	}
	postgresError, ok := err.(*pgconn.PgError)
	if ok {
		severity := strings.ToUpper(postgresError.Severity)
		unlocalizedSeverity := strings.ToUpper(postgresError.SeverityUnlocalized)
		if severity == "FATAL" || severity == "PANIC" ||
			unlocalizedSeverity == "FATAL" || unlocalizedSeverity == "PANIC" ||
			strings.HasPrefix(postgresError.Code, "08") || strings.HasPrefix(postgresError.Code, "57") {
			return commitLeafUnknownV2
		}
		switch postgresError.Code {
		case "P2001":
			return commitLeafConflictV2
		case "23503", "23505", "23514", "25001", "42501",
			"P0002", "P0003", "P0004", "P0005", "P0006", "P2002":
			return commitLeafInvariantV2
		}
		if strings.HasPrefix(postgresError.Code, "22") || strings.HasPrefix(postgresError.Code, "23") {
			return commitLeafInvariantV2
		}
		if strings.HasPrefix(postgresError.Code, "40") {
			return commitLeafRolledBackV2
		}
		return commitLeafUnknownV2
	}
	if err == pgx.ErrTxClosed {
		return commitLeafInvariantV2
	}
	if pgconn.Timeout(err) || err == io.EOF || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return commitLeafUnknownV2
	}
	return commitLeafUnknownV2
}

var _ finalityanchorwitnessintentv2.TransactionalStoreV2 = (*StoreV2)(nil)
