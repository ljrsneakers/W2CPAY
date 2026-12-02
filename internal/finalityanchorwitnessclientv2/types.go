// Package finalityanchorwitnessclientv2 defines an isolated, non-authorizing
// direct mutual-TLS HTTP/1.1 client for the Witness exact-result V2 candidate.
//
// It is deliberately absent from production commands, Workflow, migrations,
// payment paths, and ReleaseSchemaMax. A successful transport result is exact
// consistency evidence only; it is not local signed-result admission.
package finalityanchorwitnessclientv2

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

const (
	MaximumDocumentV2 = 256 << 10
	MaximumHeadersV2  = 64

	PreparePathV2           = "/v2/prepare"
	FinalizePathV2          = "/v2/finalize"
	ResolvePathV2           = "/v2/idempotency-results/resolve"
	AdvanceGenerationPathV3 = "/v3/ha-generation/advance"
)

type ConfigV2 struct {
	Endpoint               string
	ServerName             string
	ServerLeafSPKISHA256   string
	RootCAs                *x509.CertPool
	ClientCertificate      tls.Certificate
	PrincipalID            string
	DialTimeout            time.Duration
	TLSHandshakeTimeout    time.Duration
	MutationTimeout        time.Duration
	ResolveAttemptTimeout  time.Duration
	ResolveBudget          time.Duration
	ResolveBackoff         time.Duration
	ResolveMaxAttempts     uint8
	MaxInFlight            uint32
	MaximumResponseHeaders int
	// Dialer is optional. A nil value uses a direct net.Dialer. Supplying one
	// changes only address selection; CA, SNI, ALPN, and SPKI checks still run.
	Dialer DialerV2
}

type DialerV2 interface {
	// DialContext must honor ctx. The client still performs independent TLS
	// CA, SNI, ALPN, and SPKI verification over the returned connection.
	DialContext(context.Context, string, string) (net.Conn, error)
}

func DefaultConfigV2(endpoint, serverName, serverLeafSPKISHA256, principalID string) ConfigV2 {
	return ConfigV2{
		Endpoint: endpoint, ServerName: serverName,
		ServerLeafSPKISHA256: serverLeafSPKISHA256, PrincipalID: principalID,
		DialTimeout: 5 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		MutationTimeout: 30 * time.Second, ResolveAttemptTimeout: 5 * time.Second,
		ResolveBudget: 15 * time.Second, ResolveBackoff: 100 * time.Millisecond,
		ResolveMaxAttempts: 3, MaxInFlight: 8, MaximumResponseHeaders: 16 << 10,
	}
}

type CompletionV2 string

const (
	// CompletionDirectV2 means a strictly valid Record was returned by the
	// mutation endpoint. It does not distinguish first apply from exact replay.
	CompletionDirectV2    CompletionV2 = "DIRECT"
	CompletionRecoveredV2 CompletionV2 = "RECOVERED"
)

type resultBindingV2 struct {
	raw        []byte
	record     finalityanchorexactledgerv2.RecordV2
	completion CompletionV2
}

type ResultV2 struct{ binding *resultBindingV2 }

func newResultV2(raw []byte, record finalityanchorexactledgerv2.RecordV2, completion CompletionV2) (ResultV2, error) {
	canonical, err := record.CanonicalCopyV2()
	if err != nil || !bytes.Equal(canonical, raw) ||
		(completion != CompletionDirectV2 && completion != CompletionRecoveredV2) {
		return ResultV2{}, failV2(FailureInternalV2, PhaseNoneV2, 0, nil)
	}
	return ResultV2{binding: &resultBindingV2{
		raw: append([]byte(nil), raw...), record: record, completion: completion,
	}}, nil
}

func (result ResultV2) snapshotV2() (*resultBindingV2, error) {
	if result.binding == nil {
		return nil, failV2(FailureInternalV2, PhaseNoneV2, 0, nil)
	}
	canonical, err := result.binding.record.CanonicalCopyV2()
	if err != nil || !bytes.Equal(canonical, result.binding.raw) ||
		(result.binding.completion != CompletionDirectV2 && result.binding.completion != CompletionRecoveredV2) {
		return nil, failV2(FailureInternalV2, PhaseNoneV2, 0, nil)
	}
	return result.binding, nil
}

func (result ResultV2) CompletionV2() (CompletionV2, error) {
	binding, err := result.snapshotV2()
	if err != nil {
		return "", err
	}
	return binding.completion, nil
}

func (result ResultV2) RecordV2() (finalityanchorexactledgerv2.RecordV2, error) {
	binding, err := result.snapshotV2()
	if err != nil {
		return finalityanchorexactledgerv2.RecordV2{}, err
	}
	return binding.record, nil
}

func (result ResultV2) CanonicalCopyV2() ([]byte, error) {
	binding, err := result.snapshotV2()
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), binding.raw...), nil
}

type PhaseV2 string

const (
	PhaseNoneV2            PhaseV2 = ""
	PhaseMutationV2        PhaseV2 = "MUTATION"
	PhaseRecoveryResolveV2 PhaseV2 = "RECOVERY_RESOLVE"
	PhaseExplicitResolveV2 PhaseV2 = "EXPLICIT_RESOLVE"
	PhasePromotionV3       PhaseV2 = "PROMOTION"
)

type FailureClassV2 string

const (
	FailureConfigV2        FailureClassV2 = "WITNESS_CLIENT_V2_CONFIG_INVALID"
	FailureInputV2         FailureClassV2 = "WITNESS_CLIENT_V2_INPUT_INVALID"
	FailureLimitedV2       FailureClassV2 = "WITNESS_CLIENT_V2_LIMITED"
	FailureClosedV2        FailureClassV2 = "WITNESS_CLIENT_V2_CLOSED"
	FailureTLSV2           FailureClassV2 = "WITNESS_CLIENT_V2_TLS_INVALID"
	FailureProtocolV2      FailureClassV2 = "WITNESS_CLIENT_V2_PROTOCOL_INVALID"
	FailureCanonicalV2     FailureClassV2 = "WITNESS_CLIENT_V2_CANONICAL_INVALID"
	FailureBindingV2       FailureClassV2 = "WITNESS_CLIENT_V2_BINDING_INVALID"
	FailureConflictV2      FailureClassV2 = "WITNESS_CLIENT_V2_CONFLICT"
	FailureGoneV2          FailureClassV2 = "WITNESS_CLIENT_V2_GONE"
	FailureNotFoundV2      FailureClassV2 = "WITNESS_CLIENT_V2_NOT_FOUND"
	FailureUnavailableV2   FailureClassV2 = "WITNESS_CLIENT_V2_UNAVAILABLE"
	FailureUnknownCommitV2 FailureClassV2 = "WITNESS_CLIENT_V2_COMMIT_UNKNOWN"
	FailureInternalV2      FailureClassV2 = "WITNESS_CLIENT_V2_INTERNAL"
)

type FailureV2 struct {
	Class      FailureClassV2
	Phase      PhaseV2
	StatusCode int
	cause      error
}

func (failure *FailureV2) Error() string {
	if failure == nil {
		return "finality anchor witness client V2 failed"
	}
	return "finality anchor witness client V2 failed: " + string(failure.Class)
}

func (failure *FailureV2) Unwrap() error {
	if failure == nil {
		return nil
	}
	return failure.cause
}

func failV2(class FailureClassV2, phase PhaseV2, status int, cause error) error {
	return &FailureV2{Class: class, Phase: phase, StatusCode: status, cause: cause}
}

func ClassOfV2(err error) FailureClassV2 {
	var failure *FailureV2
	if errors.As(err, &failure) && failure != nil {
		return failure.Class
	}
	return FailureInternalV2
}

func PhaseOfV2(err error) PhaseV2 {
	var failure *FailureV2
	if errors.As(err, &failure) && failure != nil {
		return failure.Phase
	}
	return PhaseNoneV2
}
