// Package paymentreconciler runs the database-authoritative post-payment
// reconciliation scheduler.
//
// The Go boundary deliberately receives only aggregate counters. Transaction,
// Invoice, Allocation, finality, canonicality, payment amount, notification,
// fulfillment, and state-transition decisions remain inside the authoritative
// PostgreSQL reconciliation contract.
package paymentreconciler

import (
	"context"
	"errors"
)

const (
	MinBatchSize = 1
	MaxBatchSize = 100
)

var (
	ErrInvalidConfiguration = errors.New(
		"invalid payment reconciler configuration",
	)
	ErrInvalidContract = errors.New(
		"invalid payment reconciler database contract",
	)
	ErrDatabaseUnavailable = errors.New(
		"payment reconciler database unavailable",
	)
)

// BatchResult is the non-sensitive aggregate projection returned by the
// database reconciliation state machine.
type BatchResult struct {
	Examined  int
	Escalated int
	Appended  int
	Skipped   int
}

func (result BatchResult) valid(limit int) bool {
	return limit >= MinBatchSize &&
		limit <= MaxBatchSize &&
		result.Examined >= 0 &&
		result.Examined <= limit &&
		result.Escalated >= 0 &&
		result.Appended >= 0 &&
		result.Skipped >= 0 &&
		result.Escalated <= result.Examined &&
		result.Appended <= result.Examined &&
		result.Skipped <= result.Examined &&
		result.Escalated+result.Appended+result.Skipped ==
			result.Examined
}

// Repository exposes only database-owned batch operations. The sole business
// input is a bounded row limit.
type Repository interface {
	CheckBoundary(context.Context) error
	Reconcile(context.Context, int) (BatchResult, error)
}
