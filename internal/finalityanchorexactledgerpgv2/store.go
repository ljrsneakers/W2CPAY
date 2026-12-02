package finalityanchorexactledgerpgv2

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

const beginKeySQLV2 = "select " + CandidateSchemaV2 + ".begin_key_v2($1, $2, $3)"

// New constructs a single-principal, single-mode Store over an existing pool.
// The pool must authenticate directly as its candidate runtime role; SQL
// independently binds session_user to the same principal and mode.
func New(pool *pgxpool.Pool, config ConfigV2) (*StoreV2, error) {
	if pool == nil {
		return nil, ErrInvalidConfigurationV2
	}
	return newStoreV2(poolStarterV2{pool: pool}, config)
}

func newStoreV2(starter transactionStarterV2, config ConfigV2) (*StoreV2, error) {
	if starter == nil || (config.Mode != ModeMutatorV2 && config.Mode != ModeResolverV2) {
		return nil, ErrInvalidConfigurationV2
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: config.PrincipalID},
	)
	if err != nil {
		return nil, ErrInvalidConfigurationV2
	}
	fields, err := call.FieldsV2()
	if err != nil || fields.PrincipalID != config.PrincipalID {
		return nil, ErrInvalidConfigurationV2
	}
	return &StoreV2{starter: starter, principalID: fields.PrincipalID, mode: config.Mode}, nil
}

// WithLinearizableKeyTransaction implements the exact ledger's hard Store
// boundary. It never retries fn. In particular, an ambiguous COMMIT is returned
// as ErrCommitUnknown and must be followed by a fresh exact Resolve.
func (s *StoreV2) WithLinearizableKeyTransaction(
	ctx context.Context,
	key finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorexactledgerv2.TransactionV2) error,
) error {
	return s.withLinearizableKeyTransactionV2(ctx, key, fn, func(
		ctx context.Context,
		dbtx databaseTransactionV2,
		keyFields finalityanchorexactledgerv2.KeyFieldsV2,
	) error {
		var barrierOK bool
		err := dbtx.QueryRow(ctx, beginKeySQLV2, s.principalID, keyFields.IdempotencyKey, string(s.mode)).Scan(&barrierOK)
		if err != nil {
			return err
		}
		if !barrierOK {
			return ErrModeViolationV2
		}
		return nil
	})
}

func (s *StoreV2) withLinearizableKeyTransactionV2(
	ctx context.Context,
	key finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorexactledgerv2.TransactionV2) error,
	begin func(context.Context, databaseTransactionV2, finalityanchorexactledgerv2.KeyFieldsV2) error,
) error {
	if s == nil || s.starter == nil || ctx == nil || fn == nil || begin == nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	keyFields, err := key.FieldsV2()
	if err != nil || keyFields.PrincipalID != s.principalID {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	dbtx, err := s.starter.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.ReadCommitted,
		AccessMode: pgx.ReadWrite,
	})
	if err != nil {
		return finalityanchorexactledgerv2.ErrPreCommitUnavailable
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

	err = begin(ctx, dbtx, keyFields)
	if err != nil {
		return classifyPreCommitErrorV2(err)
	}
	tx := &transactionV2{
		db: dbtx, principalID: s.principalID, idempotencyKey: keyFields.IdempotencyKey, mode: s.mode,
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
	if tx.reserved && !tx.published {
		rollbackContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeoutV2)
		defer cancel()
		_ = dbtx.Rollback(rollbackContext)
		closed = true
		return finalityanchorexactledgerv2.ErrStoreInvariant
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
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		switch postgresError.Code {
		case "40001", "P3001":
			return finalityanchorexactledgerv2.ErrStateCASConflict
		case "23503", "23505", "23514", "25001", "42501", "P0002", "P0003", "P0004", "P0005":
			return finalityanchorexactledgerv2.ErrStoreInvariant
		default:
			if strings.HasPrefix(postgresError.Code, "22") {
				return finalityanchorexactledgerv2.ErrStoreInvariant
			}
			return finalityanchorexactledgerv2.ErrPreCommitUnavailable
		}
	}
	if errors.Is(err, ErrModeViolationV2) || errors.Is(err, pgx.ErrTxClosed) {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	return finalityanchorexactledgerv2.ErrPreCommitUnavailable
}

// classifyCommitErrorV2 reports unknown if any leaf in the error tree is an
// ambiguous transport/protocol failure. A joined error is known only when
// every leaf independently proves rollback, no-send, CAS, or an invariant.
// SafeToRetry is used solely as proof that pgx did not send the command; it
// never authorizes callback replay.
func classifyCommitErrorV2(err error) error {
	if err == nil {
		return nil
	}
	switch classifyCommitErrorTreeV2(err, 0) {
	case commitErrorPreCommitUnavailableV2:
		return finalityanchorexactledgerv2.ErrPreCommitUnavailable
	case commitErrorStateCASConflictV2:
		return finalityanchorexactledgerv2.ErrStateCASConflict
	case commitErrorStoreInvariantV2:
		return finalityanchorexactledgerv2.ErrStoreInvariant
	default:
		return finalityanchorexactledgerv2.ErrCommitUnknown
	}
}

type commitErrorClassV2 uint8

const (
	commitErrorPreCommitUnavailableV2 commitErrorClassV2 = iota
	commitErrorStateCASConflictV2
	commitErrorStoreInvariantV2
	commitErrorUnknownV2

	maximumCommitErrorTreeDepthV2 = 64
)

func classifyCommitErrorTreeV2(err error, depth int) commitErrorClassV2 {
	if err == nil || depth >= maximumCommitErrorTreeDepthV2 {
		return commitErrorUnknownV2
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		children := multi.Unwrap()
		if len(children) == 0 {
			return classifyCommitErrorLeafV2(err)
		}
		classification := commitErrorPreCommitUnavailableV2
		for _, child := range children {
			classification = mergeCommitErrorClassesV2(
				classification,
				classifyCommitErrorTreeV2(child, depth+1),
			)
		}
		return classification
	}
	// A SafeToRetry marker on this single branch proves that the branch was not
	// sent. Use a direct assertion rather than pgconn.SafeToRetry here: that
	// helper traverses errors.Join and could otherwise hide an ambiguous sibling.
	if safe, ok := err.(interface{ SafeToRetry() bool }); ok && safe.SafeToRetry() {
		return commitErrorPreCommitUnavailableV2
	}
	if single, ok := err.(interface{ Unwrap() error }); ok {
		if child := single.Unwrap(); child != nil {
			return classifyCommitErrorTreeV2(child, depth+1)
		}
	}
	return classifyCommitErrorLeafV2(err)
}

func mergeCommitErrorClassesV2(left, right commitErrorClassV2) commitErrorClassV2 {
	if left == commitErrorUnknownV2 || right == commitErrorUnknownV2 {
		return commitErrorUnknownV2
	}
	if left == commitErrorStoreInvariantV2 || right == commitErrorStoreInvariantV2 {
		return commitErrorStoreInvariantV2
	}
	if left == commitErrorStateCASConflictV2 || right == commitErrorStateCASConflictV2 {
		return commitErrorStateCASConflictV2
	}
	return commitErrorPreCommitUnavailableV2
}

func classifyCommitErrorLeafV2(err error) commitErrorClassV2 {
	if errors.Is(err, pgx.ErrTxCommitRollback) {
		return commitErrorPreCommitUnavailableV2
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		severity := strings.ToUpper(postgresError.Severity)
		unlocalizedSeverity := strings.ToUpper(postgresError.SeverityUnlocalized)
		if severity == "FATAL" || severity == "PANIC" ||
			unlocalizedSeverity == "FATAL" || unlocalizedSeverity == "PANIC" ||
			strings.HasPrefix(postgresError.Code, "08") ||
			strings.HasPrefix(postgresError.Code, "57") {
			return commitErrorUnknownV2
		}
		switch postgresError.Code {
		case "40001":
			return commitErrorStateCASConflictV2
		case "23503", "23505", "23514", "25001", "42501", "P0002", "P0003", "P0004", "P0005":
			return commitErrorStoreInvariantV2
		}
		if strings.HasPrefix(postgresError.Code, "22") || strings.HasPrefix(postgresError.Code, "23") {
			return commitErrorStoreInvariantV2
		}
		if strings.HasPrefix(postgresError.Code, "40") {
			return commitErrorPreCommitUnavailableV2
		}
		// An ErrorResponse without positive rollback evidence is not enough:
		// the server or connection may have failed after making COMMIT durable
		// but before the client received the normal completion boundary.
		return commitErrorUnknownV2
	}
	if pgconn.SafeToRetry(err) {
		return commitErrorPreCommitUnavailableV2
	}
	if errors.Is(err, pgx.ErrTxClosed) {
		return commitErrorStoreInvariantV2
	}
	if pgconn.Timeout(err) || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return commitErrorUnknownV2
	}
	// Once COMMIT has been attempted, every unclassified transport/protocol
	// failure is conservatively ambiguous.
	return commitErrorUnknownV2
}

var _ finalityanchorexactledgerv2.TransactionalStoreV2 = (*StoreV2)(nil)
