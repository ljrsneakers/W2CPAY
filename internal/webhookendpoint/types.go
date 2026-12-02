// Package webhookendpoint owns the security-sensitive lifecycle of merchant
// Webhook destinations. It never persists or returns a plaintext secret after
// the successful create/rotate call that generated it.
package webhookendpoint

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhooksecret"
)

const (
	StatusPendingVerify = "PENDING_VERIFY"
	StatusActive        = "ACTIVE"
	StatusDisabled      = "DISABLED"

	ResultCreated   = "CREATED"
	ResultRotated   = "ROTATED"
	ResultActivated = "ACTIVATED"
	ResultDisabled  = "DISABLED"
	ResultReplayed  = "REPLAYED"
)

var (
	ErrInvalidConfig  = errors.New("invalid webhook endpoint service configuration")
	ErrInvalidRequest = errors.New("invalid webhook endpoint request")
	ErrConflict       = errors.New("webhook endpoint conflict")
	ErrUnavailable    = errors.New("webhook endpoint service unavailable")
)

type Endpoint struct {
	ID, EndpointNo, MerchantID, StoreID string
	URL, Description, Status            string
	IsDefault                           bool
	SecretVersion                       int32
	Version                             int64
	CreatedAt, UpdatedAt                time.Time
}

// SecurityContext contains digests rather than bearer credentials. The
// repository consumes and audits them atomically with the mutation.
type SecurityContext struct {
	ActorID, SessionID, RequestID                                       string
	StepUpProofHash, StepUpBindingHash, RawBodyHash, IdempotencyKeyHash [sha256.Size]byte
	ClientIP                                                            netip.Addr
	UserAgent                                                           string
}

type CreateCommand struct {
	Security                                          SecurityContext
	MerchantID, StoreID, EndpointNo, URL, Description string
	IsDefault                                         bool
	Reason                                            string
}

type MutationCommand struct {
	Security                        SecurityContext
	MerchantID, StoreID, EndpointNo string
	ExpectedVersion                 int64
	Reason                          string
	GraceSeconds                    int32
}

// ActivateCommand requires a completed, still-valid verification challenge.
// Merely passing URL syntax checks is never sufficient to activate delivery.
type ActivateCommand struct {
	MutationCommand
	VerificationID, VerificationEndpointNo string
	VerificationProofHash                  [sha256.Size]byte
	VerifiedURLHash                        [sha256.Size]byte
	VerifiedEndpointVersion                int64
	VerifiedAt, VerificationExpiresAt      time.Time
}

type SecretRecord struct {
	EndpointID, IssuanceID string
	SecretVersion          int32
	Envelope               webhooksecret.Envelope
}

type CreateRepositoryCommand struct {
	CreateCommand
	EndpointID, IssuanceID string
	Secret                 SecretRecord
}
type RotateRepositoryCommand struct {
	MutationCommand
	IssuanceID string
	Secret     SecretRecord
}

type RepositoryResult struct {
	Outcome    string
	Endpoint   Endpoint
	IssuanceID string
	Replayed   bool
}

type Repository interface {
	Resolve(context.Context, string, string, string) (Endpoint, error)
	Create(context.Context, CreateRepositoryCommand) (RepositoryResult, error)
	Activate(context.Context, ActivateCommand) (RepositoryResult, error)
	RotateSecret(context.Context, RotateRepositoryCommand) (RepositoryResult, error)
	Disable(context.Context, MutationCommand) (RepositoryResult, error)
}

type SecretManager interface {
	Encrypt([]byte, webhooksecret.Binding) (webhooksecret.Envelope, error)
}

// SecretResult owns its one-time plaintext until Wipe is called.
type SecretResult struct {
	Endpoint        Endpoint
	Secret          []byte
	SecretDisclosed bool
	Replayed        bool
	RecoveryAction  string
}

func (r *SecretResult) Wipe() {
	if r != nil {
		wipe(r.Secret)
		r.Secret = nil
	}
}
