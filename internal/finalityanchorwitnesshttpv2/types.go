// Package finalityanchorwitnesshttpv2 defines an isolated, non-authorizing
// mutual-TLS HTTP candidate over the exact-result ledger V2 Engine.
//
// It is deliberately absent from production commands, migrations, Workflow,
// payment paths, and ReleaseSchemaMax. Its static certificate registry is a
// candidate transport binding, not a production revocation or HA authority.
package finalityanchorwitnesshttpv2

import (
	"errors"
	"time"
)

const (
	PreparePathV2           = "/v2/prepare"
	FinalizePathV2          = "/v2/finalize"
	ResolvePathV2           = "/v2/idempotency-results/resolve"
	PreparePathV3           = "/v3/prepare"
	FinalizePathV3          = "/v3/finalize"
	AdvanceGenerationPathV3 = "/v3/ha-generation/advance"

	MaximumBodyV2 = 256 << 10
)

type PermissionV2 uint8

const (
	PermitPrepareV2 PermissionV2 = 1 << iota
	PermitFinalizeV2
	PermitResolveV2
	PermitAdvanceGenerationV3

	dataPlanePermissionsV2 = PermitPrepareV2 | PermitFinalizeV2 | PermitResolveV2
	allPermissionsV2       = dataPlanePermissionsV2 | PermitAdvanceGenerationV3
)

// HandlerConfigV2 fixes the public authority and request budgets. Authority is
// compared byte-for-byte with HTTP Host; ServerName is compared with TLS SNI.
// Both values are copied by NewHandlerV2.
type HandlerConfigV2 struct {
	Authority       string
	ServerName      string
	MutationTimeout time.Duration
	ResolveTimeout  time.Duration
}

func DefaultHandlerConfigV2(authority, serverName string) HandlerConfigV2 {
	return HandlerConfigV2{
		Authority: authority, ServerName: serverName,
		MutationTimeout: 25 * time.Second,
		ResolveTimeout:  5 * time.Second,
	}
}

// ServerConfigV2 contains explicit net/http bounds. NewServerV2 rejects a
// WriteTimeout that cannot outlive the handler's mutation budget.
type ServerConfigV2 struct {
	Address           string
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxHeaderBytes    int
}

func DefaultServerConfigV2(address string) ServerConfigV2 {
	return ServerConfigV2{
		Address: address, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 32 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
	}
}

var (
	ErrConfigurationV2             = errors.New("finality anchor witness HTTP V2 configuration invalid")
	ErrInvariantV2                 = errors.New("finality anchor witness HTTP V2 invariant violated")
	ErrPeerV2                      = errors.New("finality anchor witness HTTP V2 peer rejected")
	ErrFencedMutationConflictV3    = errors.New("finality anchor witness HTTP V3 fenced mutation conflict")
	ErrFencedMutationUnavailableV3 = errors.New("finality anchor witness HTTP V3 fenced mutation unavailable")
	ErrFencedMutationInvariantV3   = errors.New("finality anchor witness HTTP V3 fenced mutation invariant violated")
	ErrPromotionConflictV3         = errors.New("finality anchor witness HTTP V3 promotion conflict")
	ErrPromotionUnavailableV3      = errors.New("finality anchor witness HTTP V3 promotion unavailable")
)
