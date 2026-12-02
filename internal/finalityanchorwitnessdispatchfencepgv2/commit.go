package finalityanchorwitnessdispatchfencepgv2

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
)

const (
	maximumCommitErrorDepthV2  = 32
	maximumCommitErrorLeavesV2 = 64
)

// classifyCommitErrorV2 is deliberately narrower than statement
// classification. Once COMMIT might have been sent, every error is unknown.
// Only direct positive proof that it was not sent, or the explicit PostgreSQL
// commit-rollback acknowledgement, proves known rollback. Unknown dominates a
// joined/wrapped tree.
func classifyCommitErrorV2(err error) error {
	if err == nil {
		return nil
	}
	classes := make([]bool, 0, 2)
	valid := walkCommitErrorLeavesV2(err, 0, &classes)
	if !valid || len(classes) == 0 {
		return finalityanchorwitnessdispatchfencev2.ErrCommitUnknownV2
	}
	for _, knownRollback := range classes {
		if !knownRollback {
			return finalityanchorwitnessdispatchfencev2.ErrCommitUnknownV2
		}
	}
	return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
}

func walkCommitErrorLeavesV2(err error, depth int, classes *[]bool) bool {
	if err == nil || depth > maximumCommitErrorDepthV2 || len(*classes) >= maximumCommitErrorLeavesV2 {
		return false
	}
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		children := many.Unwrap()
		if len(children) == 0 {
			*classes = append(*classes, commitLeafKnownRollbackV2(err))
			return true
		}
		for _, child := range children {
			if !walkCommitErrorLeavesV2(child, depth+1, classes) {
				return false
			}
		}
		return true
	}
	if safe, ok := err.(interface{ SafeToRetry() bool }); ok && safe.SafeToRetry() {
		*classes = append(*classes, true)
		return true
	}
	if one, ok := err.(interface{ Unwrap() error }); ok && one.Unwrap() != nil {
		return walkCommitErrorLeavesV2(one.Unwrap(), depth+1, classes)
	}
	*classes = append(*classes, commitLeafKnownRollbackV2(err))
	return true
}

func commitLeafKnownRollbackV2(err error) bool {
	return err == pgx.ErrTxCommitRollback || pgconn.SafeToRetry(err)
}

func classifyStatementErrorV2(err error) error {
	if err == nil {
		return nil
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		switch postgresError.Code {
		case "P2001", "P2002", "P2101", "P2201", "23503", "23505":
			return finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
		case "25001", "42501", "23514", "P2102":
			return finalityanchorwitnessdispatchfencev2.ErrStoreInvariantV2
		}
	}
	if err == pgx.ErrTxClosed {
		return finalityanchorwitnessdispatchfencev2.ErrStoreInvariantV2
	}
	if pgconn.Timeout(err) || err == io.EOF || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
	}
	if postgresError != nil && (strings.HasPrefix(postgresError.Code, "22") ||
		strings.HasPrefix(postgresError.Code, "23")) {
		return finalityanchorwitnessdispatchfencev2.ErrStoreInvariantV2
	}
	return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
}
