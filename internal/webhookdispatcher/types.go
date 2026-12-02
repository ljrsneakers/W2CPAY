// Package webhookdispatcher provides the transport-independent orchestration
// for leased Webhook deliveries.
//
// The package is deliberately at-least-once. A remote endpoint can accept a
// request while the local completion transaction fails, so DeliveryID must be
// stable across every retry and receivers must deduplicate it.
package webhookdispatcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhookprotocol"
	"unicode/utf8"
)

const (
	MinBatchSize     = 1
	MaxBatchSize     = 100
	MaxConcurrency   = 64
	MaxPayloadBytes  = 128 * 1024
	MaxCallbackBytes = 2048
	MaxResponseBytes = 64 * 1024
)

var (
	ErrInvalidConfiguration = errors.New(
		"invalid webhook dispatcher configuration",
	)
	ErrInvalidContract = errors.New(
		"invalid webhook dispatcher dependency contract",
	)
	ErrRepositoryUnavailable = errors.New(
		"webhook dispatcher repository unavailable",
	)

	uuidPattern = regexp.MustCompile(
		`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
	)
	deliveryIDPattern = regexp.MustCompile(`^whd_[0-9a-f]{32}$`)
	eventIDPattern    = regexp.MustCompile(`^evt_[0-9a-f]{32}$`)
	eventTypePattern  = regexp.MustCompile(`^payment\.[a-z0-9][a-z0-9._-]{0,79}$`)
	errorCodePattern  = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_.:-]{0,63}$`)
)

// Clock makes scheduler time and cancellation-aware waits deterministic in
// tests. Database implementations must still use the database clock for lease
// ownership decisions.
type Clock interface {
	Now() time.Time
	Wait(context.Context, time.Duration) error
}

// LeaseFence is the opaque ownership token that must accompany completion.
// Repository implementations must atomically reject an owner or generation
// that no longer matches the leased row.
type LeaseFence struct {
	Owner      string
	Generation int64
	ExpiresAt  time.Time
}

// SecretEnvelope is the endpoint-specific Webhook secret snapshot. The
// dispatcher never decrypts or logs it; a Sender resolves it at the transport
// boundary and wipes any plaintext it creates.
type SecretEnvelope struct {
	EnvelopeVersion int16
	Ciphertext      []byte
	Nonce           []byte
	KeyVersion      int32
}

// Delivery is an immutable dispatch snapshot returned under a fenced lease.
// Payload is the exact byte sequence to sign and transmit. DeliveryID and
// EventID must remain unchanged across retries.
type Delivery struct {
	DeliveryUUID  string
	DeliveryID    string
	OutboxEventID string
	EventID       string
	EventType     string
	MerchantID    string
	StoreID       string
	InvoiceID     string
	EndpointID    string
	CallbackURL   string
	// ProtocolSignatureVersion is the durable HMAC scheme discriminator (v1),
	// not the dated X-W2CPay-Webhook-Version wire header.
	ProtocolSignatureVersion string
	SecretVersion            int32
	Secret                   SecretEnvelope
	Payload                  []byte
	AttemptCount             int
	RequestTimestamp         int64
	CreatedAt                time.Time
	Lease                    LeaseFence
}

// ClaimRequest contains process ceilings and an opaque lease owner. Ordering,
// due-time selection, tenant fairness and SKIP LOCKED semantics belong to the
// repository's authoritative transaction.
type ClaimRequest struct {
	LeaseOwner   string
	LeaseSeconds int
	Limit        int
}

type SendDisposition string

const (
	SendDelivered SendDisposition = "DELIVERED"
	SendRetryable SendDisposition = "RETRYABLE"
	SendTerminal  SendDisposition = "TERMINAL"
)

// SendResult is bounded transport evidence. ResponseBody must already be
// safely redacted and truncated by the Sender; raw errors never cross this
// boundary.
type SendResult struct {
	Disposition    SendDisposition
	HTTPStatus     *int
	ErrorCode      string
	ResponseDigest []byte
	ResponseBody   string
	ResolvedIP     string
	RemoteIP       string
}

// Sender performs one bounded network attempt. It must use DeliveryID as the
// externally visible idempotency key and sign the exact Payload bytes.
type Sender interface {
	Send(context.Context, Delivery) (SendResult, error)
}

type CompletionOutcome string

const (
	CompletionDelivered CompletionOutcome = "DELIVERED"
	CompletionRetryable CompletionOutcome = "RETRYABLE"
	CompletionTerminal  CompletionOutcome = "TERMINAL"
)

// Completion is a fenced state transition request. NextAttemptAt is set only
// for RETRYABLE outcomes. Exhausted distinguishes policy exhaustion from a
// transport-classified terminal response without replacing its error code.
type Completion struct {
	DeliveryUUID   string
	DeliveryID     string
	OutboxEventID  string
	AttemptCount   int
	Lease          LeaseFence
	Outcome        CompletionOutcome
	HTTPStatus     *int
	ErrorCode      string
	ResponseDigest []byte
	ResponseBody   string
	ResolvedIP     string
	RemoteIP       string
	Exhausted      bool
	CompletedAt    time.Time
	NextAttemptAt  *time.Time
}

type CompletionStatus string

const (
	CompletionApplied    CompletionStatus = "COMPLETED"
	CompletionStaleLease CompletionStatus = "STALE_LEASE"
)

type CompletionResult struct {
	Status CompletionStatus
}

// Repository owns all durable queue state. Complete must use DeliveryUUID and
// the full LeaseFence in one transaction; DeliveryID remains the stable remote
// idempotency key rather than mutable queue identity.
type Repository interface {
	CheckBoundary(context.Context) error
	Claim(context.Context, ClaimRequest) ([]Delivery, error)
	Complete(context.Context, Completion) (CompletionResult, error)
}

func (delivery Delivery) valid(
	owner string,
	now time.Time,
	completionReserve time.Duration,
	maxAttempts int,
) bool {
	requestAt := time.Unix(delivery.RequestTimestamp, 0).UTC()
	if !validUUID(delivery.DeliveryUUID) ||
		!deliveryIDPattern.MatchString(delivery.DeliveryID) ||
		!validUUID(delivery.OutboxEventID) ||
		!eventIDPattern.MatchString(delivery.EventID) ||
		!eventTypePattern.MatchString(delivery.EventType) ||
		!validUUID(delivery.MerchantID) ||
		!validUUID(delivery.StoreID) ||
		!validUUID(delivery.InvoiceID) ||
		!validUUID(delivery.EndpointID) ||
		!validHTTPSURL(delivery.CallbackURL) ||
		delivery.ProtocolSignatureVersion != webhookprotocol.HMACSHA256VersionV1 ||
		delivery.SecretVersion < 1 ||
		!validJSONObject(delivery.Payload, MaxPayloadBytes) ||
		!delivery.Secret.valid() ||
		delivery.AttemptCount < 1 ||
		delivery.AttemptCount > maxAttempts ||
		delivery.RequestTimestamp < 1 ||
		requestAt.Before(now.Add(-5*time.Minute)) ||
		requestAt.After(now.Add(30*time.Second)) ||
		delivery.CreatedAt.IsZero() ||
		delivery.Lease.Owner != owner ||
		!validUUID(delivery.Lease.Owner) ||
		delivery.Lease.Generation < 1 ||
		delivery.Lease.ExpiresAt.IsZero() ||
		!delivery.Lease.ExpiresAt.After(now.Add(completionReserve)) {
		return false
	}
	return true
}

func (secret SecretEnvelope) valid() bool {
	return secret.EnvelopeVersion == 1 &&
		secret.KeyVersion >= 1 &&
		len(secret.Ciphertext) == 48 &&
		len(secret.Nonce) == 12
}

func (result SendResult) valid() bool {
	if len(result.ResponseDigest) != 0 && len(result.ResponseDigest) != 32 ||
		len([]byte(result.ResponseBody)) > MaxResponseBytes ||
		!utf8.ValidString(result.ResponseBody) ||
		(result.ResponseBody != "" && len(result.ResponseDigest) != 32) ||
		!validOptionalIP(result.ResolvedIP) ||
		!validOptionalIP(result.RemoteIP) {
		return false
	}
	if result.HTTPStatus != nil &&
		(*result.HTTPStatus < 100 || *result.HTTPStatus > 599) {
		return false
	}

	switch result.Disposition {
	case SendDelivered:
		return result.HTTPStatus != nil &&
			*result.HTTPStatus >= 200 &&
			*result.HTTPStatus <= 299 &&
			result.ErrorCode == ""
	case SendRetryable:
		return errorCodePattern.MatchString(result.ErrorCode) &&
			(result.HTTPStatus == nil ||
				*result.HTTPStatus < 200 ||
				*result.HTTPStatus > 299)
	case SendTerminal:
		return errorCodePattern.MatchString(result.ErrorCode) &&
			(result.HTTPStatus == nil ||
				*result.HTTPStatus < 200 ||
				*result.HTTPStatus > 299)
	default:
		return false
	}
}

func validUUID(value string) bool {
	return uuidPattern.MatchString(value)
}

func validOptionalIP(value string) bool {
	return value == "" || net.ParseIP(value) != nil
}

func validHTTPSURL(value string) bool {
	if len(value) < len("https://a.b") ||
		len(value) > MaxCallbackBytes ||
		value != strings.TrimSpace(value) {
		return false
	}
	parsed, err := url.ParseRequestURI(value)
	return err == nil &&
		parsed.Scheme == "https" &&
		parsed.Hostname() != "" &&
		parsed.User == nil &&
		parsed.Fragment == ""
}

func validJSONObject(document []byte, maximum int) bool {
	if len(document) < 2 || len(document) > maximum {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil || value == nil {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

func isNilDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
