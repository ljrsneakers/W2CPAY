// Package invoiceexpiry schedules the database-owned transition of elapsed,
// unfunded invoices to EXPIRED. PostgreSQL remains authoritative for the
// current time, invoice version, funding evidence, state transition, history,
// and outbox event.
package invoiceexpiry

import (
	"context"
	"errors"
)

const (
	MinBatchSize = 1
	MaxBatchSize = 100
)

var (
	ErrInvalidConfiguration = errors.New("invalid invoice expiry configuration")
	ErrInvalidContract      = errors.New("invalid invoice expiry database contract")
	ErrDatabaseUnavailable  = errors.New("invoice expiry database unavailable")
)

// BatchResult describes one bounded database scan. Every examined candidate
// has exactly one fail-safe outcome: expired, currently owned by a peer, or
// skipped because its state/funding/version changed before the authoritative
// function acquired the row lock.
type BatchResult struct {
	Examined  int
	Expired   int
	Contended int
	Skipped   int
}

func (result BatchResult) Valid(limit int) bool {
	return limit >= MinBatchSize && limit <= MaxBatchSize &&
		result.Examined >= 0 && result.Examined <= limit &&
		result.Expired >= 0 && result.Expired <= result.Examined &&
		result.Contended >= 0 && result.Contended <= result.Examined &&
		result.Skipped >= 0 && result.Skipped <= result.Examined &&
		result.Expired+result.Contended+result.Skipped == result.Examined
}

// Repository exposes a bounded scheduler operation, not a generic invoice
// writer. Implementations must call payments.expire_unfunded_invoice and must
// not update protected invoice columns directly.
type Repository interface {
	CheckBoundary(context.Context) error
	ExpireEligible(context.Context, int) (BatchResult, error)
}
