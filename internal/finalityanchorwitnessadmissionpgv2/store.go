package finalityanchorwitnessadmissionpgv2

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
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
)

func New(pool *pgxpool.Pool, config ConfigV2) (*StoreV2, error) {
	if pool == nil {
		return nil, ErrInvalidConfigurationV2
	}
	return newStoreV2(poolStarterV2{pool: pool}, config)
}

func newStoreV2(starter transactionStarterV2, config ConfigV2) (*StoreV2, error) {
	if starter == nil || config.Mode != ModeAdmissionV2 || !identifierV2.MatchString(config.PrincipalID) {
		return nil, ErrInvalidConfigurationV2
	}
	store := &StoreV2{starter: starter, principalID: config.PrincipalID, mode: config.Mode}
	resolver, err := finalityanchorwitnessadmissionv2.NewConsumptionResolverV2(store)
	if err != nil {
		return nil, ErrInvalidConfigurationV2
	}
	store.resolver = resolver
	return store, nil
}

func (store *StoreV2) ResolveConsumption(
	ctx context.Context,
	handle finalityanchorwitnessadmissionv2.IntentHandleV2,
	expected finalityanchorwitnessadmissionv2.ExpectedConsumptionV2,
) finalityanchorwitnessadmissionv2.ConsumptionResolutionV2 {
	if store == nil || store.resolver == nil {
		return finalityanchorwitnessadmissionv2.ConsumptionResolutionV2{}
	}
	return store.resolver.ResolveConsumption(ctx, handle, expected)
}

func (store *StoreV2) WithLinearizableAdmissionTransaction(
	ctx context.Context,
	handle finalityanchorwitnessadmissionv2.IntentHandleV2,
	key finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorwitnessadmissionv2.TransactionV2) error,
) error {
	if store == nil || store.starter == nil || ctx == nil || fn == nil {
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	intentID, intentErr := handle.IntentIDV2()
	keyFields, keyErr := key.FieldsV2()
	if intentErr != nil || keyErr != nil || keyFields.PrincipalID != store.principalID {
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	dbtx, err := store.starter.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return finalityanchorwitnessadmissionv2.ErrPreCommitUnavailableV2
	}
	closed := false
	defer func() {
		if !closed {
			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeoutV2)
			defer cancel()
			_ = dbtx.Rollback(rollbackCtx)
		}
	}()
	var barrierOK bool
	err = dbtx.QueryRow(ctx, beginAdmissionSQLV2, store.principalID, store.mode, intentID, keyFields.PrincipalID, keyFields.IdempotencyKey).Scan(&barrierOK)
	if err != nil || !barrierOK {
		return classifyPreCommitErrorV2(err)
	}
	tx := &transactionV2{db: dbtx, principalID: store.principalID, intentID: intentID, key: keyFields}
	callbackErr := fn(tx)
	tx.closed = true
	if callbackErr != nil {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeoutV2)
		defer cancel()
		rollbackErr := dbtx.Rollback(rollbackCtx)
		closed = rollbackErr == nil || errors.Is(rollbackErr, pgx.ErrTxClosed)
		if !closed {
			return finalityanchorwitnessadmissionv2.ErrPreCommitUnavailableV2
		}
		return callbackErr
	}
	if !tx.intentLoaded || !tx.policyLoaded || !tx.stateLoaded || tx.nowCalls != 2 || !tx.consumed {
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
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
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P2201":
			return finalityanchorwitnessadmissionv2.ErrIntentConflictV2
		case "P2202", "23503", "23505", "23514", "25001", "42501":
			return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
		}
		if strings.HasPrefix(pgErr.Code, "22") || strings.HasPrefix(pgErr.Code, "23") {
			return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
		}
	}
	if errors.Is(err, pgx.ErrTxClosed) || errors.Is(err, ErrCallOrderV2) {
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	return finalityanchorwitnessadmissionv2.ErrPreCommitUnavailableV2
}

func classifyCommitErrorV2(err error) error {
	if err == nil {
		return nil
	}
	classes := []error{}
	walkErrorLeavesV2(err, func(leaf error) { classes = append(classes, classifyCommitLeafV2(leaf)) })
	if len(classes) == 0 {
		return finalityanchorwitnessadmissionv2.ErrCommitUnknownV2
	}
	result := finalityanchorwitnessadmissionv2.ErrPreCommitUnavailableV2
	for _, class := range classes {
		if errors.Is(class, finalityanchorwitnessadmissionv2.ErrCommitUnknownV2) {
			return finalityanchorwitnessadmissionv2.ErrCommitUnknownV2
		}
		if errors.Is(class, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2) {
			result = finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
		} else if errors.Is(class, finalityanchorwitnessadmissionv2.ErrIntentConflictV2) &&
			!errors.Is(result, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2) {
			result = finalityanchorwitnessadmissionv2.ErrIntentConflictV2
		}
	}
	return result
}

func walkErrorLeavesV2(err error, visit func(error)) {
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		for _, child := range many.Unwrap() {
			walkErrorLeavesV2(child, visit)
		}
		return
	}
	if safe, ok := err.(interface{ SafeToRetry() bool }); ok && safe.SafeToRetry() {
		visit(err)
		return
	}
	if one, ok := err.(interface{ Unwrap() error }); ok && one.Unwrap() != nil {
		walkErrorLeavesV2(one.Unwrap(), visit)
		return
	}
	visit(err)
}

func classifyCommitLeafV2(err error) error {
	if err == pgx.ErrTxCommitRollback || pgconn.SafeToRetry(err) {
		return finalityanchorwitnessadmissionv2.ErrPreCommitUnavailableV2
	}
	pgErr, ok := err.(*pgconn.PgError)
	if ok {
		severity := strings.ToUpper(pgErr.Severity + pgErr.SeverityUnlocalized)
		if strings.Contains(severity, "FATAL") || strings.Contains(severity, "PANIC") || strings.HasPrefix(pgErr.Code, "08") || strings.HasPrefix(pgErr.Code, "57") {
			return finalityanchorwitnessadmissionv2.ErrCommitUnknownV2
		}
		switch pgErr.Code {
		case "P2201":
			return finalityanchorwitnessadmissionv2.ErrIntentConflictV2
		case "P2202", "23503", "23505", "23514", "25001", "42501":
			return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
		}
		if strings.HasPrefix(pgErr.Code, "22") || strings.HasPrefix(pgErr.Code, "23") {
			return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
		}
	}
	if pgconn.Timeout(err) || err == io.EOF || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return finalityanchorwitnessadmissionv2.ErrCommitUnknownV2
	}
	return finalityanchorwitnessadmissionv2.ErrCommitUnknownV2
}

var _ finalityanchorwitnessadmissionv2.TransactionalStoreV2 = (*StoreV2)(nil)
