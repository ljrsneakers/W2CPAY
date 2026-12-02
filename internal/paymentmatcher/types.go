// Package paymentmatcher runs the database-authoritative payment matching
// scheduler.
//
// The Go boundary deliberately receives only aggregate counters. Transaction
// identity, Invoice identity, address, amount, pricing currency, match method,
// finality status and state transitions are derived inside narrow PostgreSQL
// functions and never supplied by this package.
package paymentmatcher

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
		"invalid payment matcher configuration",
	)
	ErrInvalidContract = errors.New(
		"invalid payment matcher database contract",
	)
	ErrDatabaseUnavailable = errors.New(
		"payment matcher database unavailable",
	)
)

// FinalityResult is an aggregate, non-sensitive projection returned by the
// database finality evaluator.
type FinalityResult struct {
	Evaluated int
	Satisfied int
	Pending   int
	Conflict  int
}

func (result FinalityResult) valid(limit int) bool {
	return limit >= MinBatchSize &&
		limit <= MaxBatchSize &&
		result.Evaluated >= 0 &&
		result.Evaluated <= limit &&
		result.Satisfied >= 0 &&
		result.Pending >= 0 &&
		result.Conflict >= 0 &&
		result.Satisfied <= result.Evaluated &&
		result.Pending <= result.Evaluated &&
		result.Conflict <= result.Evaluated &&
		result.Satisfied+result.Pending+result.Conflict ==
			result.Evaluated
}

// MatchResult is an aggregate, non-sensitive projection returned by the
// database matching state machine.
type MatchResult struct{ Scanned, Matched, Skipped int }

func (result MatchResult) valid(limit int) bool {
	return limit >= MinBatchSize &&
		limit <= MaxBatchSize &&
		result.Scanned >= 0 &&
		result.Scanned <= limit &&
		result.Matched >= 0 &&
		result.Skipped >= 0 &&
		result.Matched <= result.Scanned &&
		result.Skipped <= result.Scanned &&
		result.Matched+result.Skipped == result.Scanned
}

// Repository exposes only database-owned batch operations. The sole business
// input is a bounded row limit.
type Repository interface {
	CheckBoundary(context.Context) error
	ProcessFinality(context.Context, int) (FinalityResult, error)
	ProcessMatches(context.Context, int) (MatchResult, error)
}
