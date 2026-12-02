// Package manualreviewresolution defines the deliberately unregistered
// administrator boundary for resolving a MANUAL_REVIEW Invoice when the
// authoritative database has proved that no valid payment exists.
//
// This package is a candidate boundary only. It does not register an HTTP
// route and does not widen any production database grant.
package manualreviewresolution

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"time"
)

const (
	Permission                       = "invoice.manual_confirm"
	ActionCode                       = "invoice.resolve_no_valid_payment"
	ResolutionCode                   = "NO_VALID_PAYMENT"
	PreviousStatusManualReview       = "MANUAL_REVIEW"
	DispositionResolved              = "RESOLVED"
	DispositionReplayed              = "REPLAYED"
	StepUpProofHeaderName            = "X-W2CPay-Step-Up"
	IdempotencyHeaderName            = "Idempotency-Key"
	RequestIDHeaderName              = "X-Request-ID"
	DefaultOperationTimeout          = 5 * time.Second
	DefaultMaxBodyBytes        int64 = 4 << 10
)

var (
	ErrInvalidConfiguration = errors.New("invalid manual-review resolution configuration")
	ErrInvalidRequest       = errors.New("invalid manual-review resolution request")
	ErrForbidden            = errors.New("manual-review resolution forbidden")
	ErrNotFound             = errors.New("manual-review Invoice not found")
	ErrConflict             = errors.New("manual-review resolution conflict")
	ErrIdempotencyConflict  = errors.New("manual-review resolution idempotency conflict")
	ErrVersionConflict      = errors.New("manual-review Invoice version conflict")
	ErrInvalidState         = errors.New("Invoice is not eligible for no-valid-payment resolution")
	ErrStepUpRejected       = errors.New("manual-review resolution step-up rejected")
	ErrInvalidResult        = errors.New("invalid manual-review repository result")
	ErrUnavailable          = errors.New("manual-review resolution unavailable")
)

// Input contains only trusted identity hashes and normalized caller input.
// Raw proof and idempotency carriers are destroyed at the HTTP boundary.
// Target status, amounts and transaction identifiers are intentionally absent.
type Input struct {
	UserID             string
	SessionID          string
	StepUpProofHash    [sha256.Size]byte
	StepUpBindingHash  [sha256.Size]byte
	RawBodyHash        [sha256.Size]byte
	IdempotencyKeyHash [sha256.Size]byte
	InvoiceNo          string
	ExpectedVersion    int64
	Reason             string
	ClientIP           netip.Addr
	UserAgent          string
	RequestID          string
}

// Command is the sole repository command. ResolutionCode and the request
// fingerprint are derived by Service and cannot be selected by an HTTP caller.
// A future repository must pass this command to one narrow database function
// that atomically resolves Invoice scope, rechecks the live User/Session RBAC
// grant, consumes the Invoice-bound step-up proof, claims idempotency, proves
// zero valid payment evidence, derives the target, mutates state and audits it.
type Command struct {
	Input
	ActionCode         string
	ResolutionCode     string
	RequestFingerprint [sha256.Size]byte
}

// RepositoryResult is the complete identity-bound result returned by that
// future atomic database function. MerchantID and StoreID are postconditions;
// they are never returned to the administrator HTTP client.
type RepositoryResult struct {
	Disposition        string
	ActorUserID        string
	ActorSessionID     string
	StepUpGrantID      string
	StepUpProofHash    [sha256.Size]byte
	StepUpBindingHash  [sha256.Size]byte
	StepUpConsumedAt   time.Time
	MerchantID         string
	StoreID            string
	InvoiceNo          string
	ExpectedVersion    int64
	PreviousStatus     string
	Status             string
	InvoiceVersion     int64
	ActionCode         string
	ResolutionCode     string
	RawBodyHash        [sha256.Size]byte
	IdempotencyKeyHash [sha256.Size]byte
	RequestFingerprint [sha256.Size]byte
	ResolvedAt         time.Time
}

// Repository exposes exactly one mutation. It must not implement the workflow
// through independent reads and writes because that would split scope,
// step-up, evidence and idempotency checks across transactions.
type Repository interface {
	ResolveNoValidPayment(context.Context, Command) (RepositoryResult, error)
}

// Resolution is safe for presentation. The derived Status is emitted only
// after Service validates every repository identity and version postcondition.
type Resolution struct {
	InvoiceNo      string    `json:"invoice_no"`
	PreviousStatus string    `json:"previous_status"`
	Status         string    `json:"status"`
	InvoiceVersion int64     `json:"invoice_version"`
	Disposition    string    `json:"disposition"`
	ResolvedAt     time.Time `json:"resolved_at"`
}
