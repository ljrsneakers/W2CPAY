// Package fulfillmenthold runs the fail-closed scheduler that escalates stale
// merchant fulfillment holds. PostgreSQL owns candidate identity, elapsed-time
// policy, locking, invoice transition, audit and alert/outbox creation.
package fulfillmenthold

import (
	"context"
	"errors"
)

const (
	MinBatchSize = 1
	MaxBatchSize = 100
)

var (
	ErrInvalidConfiguration = errors.New("invalid fulfillment hold configuration")
	ErrInvalidContract      = errors.New("invalid fulfillment hold database contract")
	ErrDatabaseUnavailable  = errors.New("fulfillment hold database unavailable")
)

// BatchResult deliberately has no fulfilled/accepted counter. The only safe
// timeout outcome is MANUAL_REVIEW plus a durable operator alert.
type BatchResult struct {
	Examined  int
	Escalated int
	Alerted   int
	Skipped   int
}

func (r BatchResult) valid(limit int) bool {
	return limit >= MinBatchSize && limit <= MaxBatchSize &&
		r.Examined >= 0 && r.Examined <= limit &&
		r.Escalated >= 0 && r.Escalated <= r.Examined &&
		r.Alerted >= 0 && r.Alerted == r.Escalated &&
		r.Skipped >= 0 && r.Skipped <= r.Examined &&
		r.Escalated+r.Skipped == r.Examined
}

// Repository exposes only the database-owned aggregate operation. In
// particular, Go cannot supply a cutoff timestamp or select an invoice.
type Repository interface {
	CheckBoundary(context.Context) error
	Escalate(context.Context, int) (BatchResult, error)
}
