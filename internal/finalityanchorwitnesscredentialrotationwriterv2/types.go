package finalityanchorwitnesscredentialrotationwriterv2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	PermissionV2   = "setting.write"
	ActionV2       = "witness.credential.rotate"
	ResourceTypeV2 = "WITNESS_CREDENTIAL"
	ResourceIDV2   = "b938dc88-7f4c-4b6f-a9cc-04eb1ae631ef"
	MethodV2       = "POST"
	RouteV2        = "/api/admin/v1/platform/witness-credentials/actions/rotate"
)

var (
	ErrWriterInvariantV2   = errors.New("witness credential rotation writer invariant")
	ErrWriterForbiddenV2   = errors.New("witness credential rotation writer forbidden")
	ErrWriterUnavailableV2 = errors.New("witness credential rotation writer unavailable")
)

type CommandFieldsV2 struct {
	CommandID           string
	CommandSHA256       string
	RawBodySHA256       [32]byte
	StepUpProofSHA256   [32]byte
	StepUpBindingSHA256 [32]byte
	IdempotencySHA256   [32]byte
	ClientIP            netip.Addr
	Reason              string
	RequestID           string
	UserAgent           string
}

type AuthorizedFieldsV2 struct {
	CommandID           string
	CommandSHA256       string
	ActorUserID         string
	SessionID           string
	RawBodySHA256       [32]byte
	StepUpProofSHA256   [32]byte
	StepUpBindingSHA256 [32]byte
	IdempotencySHA256   [32]byte
	ClientIP            netip.Addr
	Reason              string
	RequestID           string
	UserAgent           string
}

type authorizedBindingV2 struct {
	issuer *WriterV2
	fields AuthorizedFieldsV2
	seal   [32]byte
}

type AuthorizedCommandV2 struct{ binding *authorizedBindingV2 }

func (AuthorizedCommandV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-authorized-credential-rotation>")
}

func (AuthorizedCommandV2) MarshalJSON() ([]byte, error) {
	return nil, ErrWriterInvariantV2
}

// StoreV2 must consume the one-time STEP_UP grant, re-resolve current RBAC,
// lock both durable approvals, rotate, and append immutable Audit evidence in
// one synchronous transaction. It must trust only commands issued by its
// configured WriterV2 and must never expose an alternate plain-fields entry.
type StoreV2 interface {
	ExecuteAuthorizedV2(context.Context, AuthorizedCommandV2) (OutcomeV2, error)
	BoundWriterV2() *WriterV2
}

// StoreFactoryV2 is the only construction bridge. The Writer is allocated
// first, then the factory must return a Store permanently bound to that exact
// Writer. This prevents a Store from accepting commands issued by a different
// in-process authority.
type StoreFactoryV2 interface {
	NewStoreForWriterV2(*WriterV2) (StoreV2, error)
}

type OutcomeV2 struct {
	CommandSHA256               string
	PrincipalID                 string
	PolicyRevision              int64
	EndpointManifestSHA256      string
	ClientMappingGeneration     int64
	ClientCertificateSPKISHA256 string
}

type WriterV2 struct {
	store  StoreV2
	secret [32]byte
}

func (writer *WriterV2) AuthorizeAndExecuteV2(
	ctx context.Context,
	principal auth.AdminRequestPrincipal,
	fields CommandFieldsV2,
) (OutcomeV2, error) {
	return writer.authorizeAndExecuteV2(ctx, principal, fields)
}
