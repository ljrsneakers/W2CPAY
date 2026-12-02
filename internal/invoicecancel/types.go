// Package invoicecancel defines the administrator boundary for cancelling an
// eligible unfunded PENDING Invoice.
//
// Unlike every other high-risk Invoice command in docs/architecture/04 §5.3,
// cancel is step-up FREE by design: §5.3 lists only "无 allocation、reason、版本"
// for this action and — alone among the Invoice actions — does not require a
// step-up proof. The browser boundary is therefore ValidateBrowserStateChange
// (POST + exact HTTPS Origin allowlist + double-submit CSRF), and optimistic
// invoice_version CAS provides replay safety in place of an Idempotency-Key: a
// resubmission carrying the already-consumed expected_invoice_version is
// rejected by the database with a version conflict.
//
// This package is a CANDIDATE boundary. Mirroring manualreviewresolution, it
// deliberately does NOT register an HTTP route: §5.3 still lists every Invoice
// action (cancel included) among "后续目标" (future targets). A future route may
// mount CancelInvoice only after an owner decision to expose a live
// funding-path mutation. It widens no database grant and adds no migration:
//   - payments.cancel_unfunded_invoice(uuid,bigint,uuid,text) is already
//     EXECUTE-granted to w2cpay_api (migrations/000004_runtime_grants.up.sql).
//   - invoice_no -> (id, merchant_id) resolution must run on the read-only pool
//     because migration 000022 revoked payments.invoices SELECT from w2cpay_api.
//   - the invoice.cancel permission is already seeded (migrations/000005).
package invoicecancel

import (
	"context"
	"errors"
	"time"
)

const (
	// Permission is the exact RBAC permission an actor must hold — platform-wide
	// or for the resolved Invoice's Merchant — to cancel an unfunded Invoice.
	Permission = "invoice.cancel"
	// ActionCode is the immutable audit action code. It equals the action the
	// database function records in audit.audit_logs for a cancellation.
	ActionCode = "invoice.cancel"
	// RequestIDHeaderName carries an optional caller-supplied correlation id and
	// is echoed on the response.
	RequestIDHeaderName = "X-Request-ID"

	// previousStatusPending and cancelledStatus are the only legal from/to
	// states for a successful cancellation; the database function enforces both.
	previousStatusPending = "PENDING"
	cancelledStatus       = "CANCELLED"

	// DefaultOperationTimeout and DefaultMaxBodyBytes match the bounded posture
	// of the sibling administrator state-change boundaries.
	DefaultOperationTimeout       = 5 * time.Second
	DefaultMaxBodyBytes     int64 = 4 << 10
)

var (
	ErrInvalidConfiguration = errors.New("invalid invoice-cancel configuration")
	ErrInvalidRequest       = errors.New("invalid invoice-cancel request")
	ErrForbidden            = errors.New("invoice-cancel forbidden")
	ErrNotFound             = errors.New("invoice not found")
	ErrVersionConflict      = errors.New("invoice version conflict")
	ErrInvalidState         = errors.New("invoice is not an eligible unfunded PENDING invoice")
	ErrConflict             = errors.New("invoice-cancel conflict")
	ErrInvalidResult        = errors.New("invalid invoice-cancel repository result")
	ErrUnavailable          = errors.New("invoice-cancel unavailable")
)

// Input is the trusted, normalized caller input. The actor identity comes from
// the authenticated principal, never from the request body. Amounts, target
// status, transaction identifiers and any other money fact are intentionally
// absent: cancel proves eligibility from the authoritative database alone.
type Input struct {
	UserID          string
	InvoiceNo       string
	ExpectedVersion int64
	Reason          string
	RequestID       string
}

// Command is the sole repository command. ActionCode and the resolved scope are
// derived by Service and cannot be selected by an HTTP caller. The scope fields
// bound the read-only invoice_no resolution to the actor's live invoice.cancel
// grants; a Platform grant sets ScopePlatformAllowed and makes ScopeMerchantIDs
// irrelevant.
type Command struct {
	Input
	ActionCode           string
	ScopePlatformAllowed bool
	ScopeMerchantIDs     []string
}

// RepositoryResult mirrors exactly what the authoritative mutation makes
// observable, and nothing more. payments.cancel_unfunded_invoice RETURNS TABLE
// (out_invoice_id, out_invoice_no, out_status, out_invoice_version) — four
// columns, with no previous status among them: the pre-cancel status is
// re-read and enforced to be PENDING inside the function (a 23514 raise
// otherwise) but is never returned. MerchantID is not a function column either;
// it is the identity resolved on the read-only pool in step 1, carried here so
// Service can re-affirm the actor's live authorization. It is never returned to
// the administrator HTTP client.
type RepositoryResult struct {
	MerchantID     string
	InvoiceNo      string
	Status         string
	InvoiceVersion int64
}

// Repository exposes exactly one mutation. It must not split scope, version and
// evidence checks across independent statements that could interleave. A future
// concrete implementation must, in this order:
//
//  1. On the READ-ONLY pool (w2cpay_readonly), resolve invoice_no -> (id,
//     merchant_id) bounded by the command scope:
//     WHERE invoice_no = $no
//     AND ($platform OR merchant_id = ANY($merchantIDs::uuid[]))
//     No row (unknown OR out of scope) -> ErrNotFound, never enumerating.
//  2. On the APP pool (w2cpay_api), call the already-granted function, whose
//     four output columns are the ONLY money facts this boundary trusts:
//     SELECT out_invoice_id, out_invoice_no, out_status, out_invoice_version
//     FROM payments.cancel_unfunded_invoice($id, $expectedVersion,
//     $actorUserID, $reason)
//     translating SQLSTATE to sentinels: 40001 -> ErrVersionConflict,
//     23514 -> ErrInvalidState, 22023 -> ErrInvalidRequest,
//     P0002/no_data_found -> ErrNotFound, 42501/unknown -> ErrUnavailable.
//  3. Populate MerchantID from step 1 and InvoiceNo/Status/InvoiceVersion from
//     the function's return. The pre-cancel status is NOT a result field: the
//     function's own 23514 raise already guarantees it was PENDING on success,
//     so the concrete implementation must neither return it nor re-read it.
//
// The invoice_version CAS inside the function is the replay guard: a resubmit
// of an already-applied expected_version yields ErrVersionConflict, so this
// boundary needs no separate idempotency key.
type Repository interface {
	CancelUnfundedInvoice(context.Context, Command) (RepositoryResult, error)
}

// Cancellation is safe for presentation. It is emitted only after Service
// validates every repository identity, scope and version postcondition.
type Cancellation struct {
	InvoiceNo      string `json:"invoice_no"`
	PreviousStatus string `json:"previous_status"`
	Status         string `json:"status"`
	InvoiceVersion int64  `json:"invoice_version"`
}
