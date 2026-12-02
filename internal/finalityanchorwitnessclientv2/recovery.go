package finalityanchorwitnessclientv2

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
)

func (client *ClientV2) Prepare(ctx context.Context, canonicalRequest []byte) (ResultV2, error) {
	return client.mutateV2(ctx, PreparePathV2, finalityanchorexactresultv2.OperationPrepare, canonicalRequest)
}

func (client *ClientV2) Finalize(ctx context.Context, canonicalRequest []byte) (ResultV2, error) {
	return client.mutateV2(ctx, FinalizePathV2, finalityanchorexactresultv2.OperationFinalize, canonicalRequest)
}

func (client *ClientV2) mutateV2(
	ctx context.Context,
	path string,
	expectedOperation string,
	canonicalRequest []byte,
) (ResultV2, error) {
	if client == nil || ctx == nil || len(canonicalRequest) == 0 || len(canonicalRequest) > MaximumDocumentV2 {
		return ResultV2{}, failV2(FailureInputV2, PhaseMutationV2, 0, nil)
	}
	finish, err := client.beginV2(ctx)
	if err != nil {
		return ResultV2{}, err
	}
	defer finish()
	requestRaw := append([]byte(nil), canonicalRequest...)
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	if err != nil || request.Operation != expectedOperation {
		return ResultV2{}, failV2(FailureInputV2, PhaseMutationV2, 0, nil)
	}
	queryRaw, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(requestRaw)
	if err != nil {
		return ResultV2{}, failV2(FailureInputV2, PhaseMutationV2, 0, nil)
	}
	if _, err = finalityanchorexactresultv2.VerifyResultQueryAgainstCanonicalRequest(requestRaw, queryRaw); err != nil {
		return ResultV2{}, failV2(FailureInternalV2, PhaseMutationV2, 0, nil)
	}
	mutationCtx, cancelMutation := context.WithTimeout(ctx, client.config.mutationTimeout)
	response, wireErr := client.postOnceV2(mutationCtx, path, requestRaw)
	cancelMutation()
	if wireErr == nil {
		switch response.status {
		case 200:
			result, bindErr := client.bindRecordV2(requestRaw, request, response.body, PhaseMutationV2, CompletionDirectV2)
			if bindErr == nil {
				return result, nil
			}
			// A fully framed authenticated 200 is a server invariant/security
			// boundary. Canonical or binding failure must not be concealed by a
			// later Resolve response.
			return ResultV2{}, bindErr
		case 409:
			return ResultV2{}, failV2(FailureConflictV2, PhaseMutationV2, response.status, nil)
		case 410:
			return ResultV2{}, failV2(FailureGoneV2, PhaseMutationV2, response.status, nil)
		default:
			if response.status < 500 || response.status > 599 {
				return ResultV2{}, failV2(FailureProtocolV2, PhaseMutationV2, response.status, nil)
			}
		}
	} else if !requestStartedV2(wireErr) && isTerminalTLSErrorV2(wireErr) {
		return ResultV2{}, failV2(FailureTLSV2, PhaseMutationV2, 0, wireErr)
	}
	// The mutation context may already be canceled. Recovery is deliberately
	// service-owned and bounded, while retaining only context values.
	recoveryCtx, cancelRecovery := context.WithTimeout(context.WithoutCancel(ctx), client.config.resolveBudget)
	defer cancelRecovery()
	return client.resolveLoopV2(recoveryCtx, requestRaw, request, queryRaw, PhaseRecoveryResolveV2)
}

func (client *ClientV2) Resolve(ctx context.Context, canonicalRequest []byte) (ResultV2, error) {
	if client == nil || ctx == nil || len(canonicalRequest) == 0 || len(canonicalRequest) > MaximumDocumentV2 {
		return ResultV2{}, failV2(FailureInputV2, PhaseExplicitResolveV2, 0, nil)
	}
	finish, err := client.beginV2(ctx)
	if err != nil {
		return ResultV2{}, err
	}
	defer finish()
	requestRaw := append([]byte(nil), canonicalRequest...)
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	if err != nil {
		return ResultV2{}, failV2(FailureInputV2, PhaseExplicitResolveV2, 0, nil)
	}
	queryRaw, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(requestRaw)
	if err != nil {
		return ResultV2{}, failV2(FailureInputV2, PhaseExplicitResolveV2, 0, nil)
	}
	resolveCtx, cancel := context.WithTimeout(ctx, client.config.resolveBudget)
	defer cancel()
	return client.resolveLoopV2(resolveCtx, requestRaw, request, queryRaw, PhaseExplicitResolveV2)
}

func (client *ClientV2) resolveLoopV2(
	ctx context.Context,
	requestRaw []byte,
	request finalityanchorexactresultv2.RequestV2,
	queryRaw []byte,
	phase PhaseV2,
) (ResultV2, error) {
	var lastErr error
	for attempt := uint8(0); attempt < client.config.resolveMaxAttempts; attempt++ {
		if attempt != 0 {
			backoff := client.config.resolveBackoff
			for index := uint8(1); index < attempt && backoff <= client.config.resolveBudget/2; index++ {
				backoff *= 2
			}
			if err := waitContextV2(ctx, backoff); err != nil {
				lastErr = err
				break
			}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, client.config.resolveAttemptTimeout)
		response, wireErr := client.postOnceV2(attemptCtx, ResolvePathV2, queryRaw)
		cancel()
		if wireErr != nil {
			if phase == PhaseExplicitResolveV2 && !requestStartedV2(wireErr) && isTerminalTLSErrorV2(wireErr) {
				return ResultV2{}, failV2(FailureTLSV2, phase, 0, wireErr)
			}
			lastErr = wireErr
			continue
		}
		switch response.status {
		case 200:
			result, bindErr := client.bindRecordV2(requestRaw, request, response.body, phase, CompletionRecoveredV2)
			if bindErr == nil {
				return result, nil
			}
			if phase == PhaseRecoveryResolveV2 {
				return ResultV2{}, failV2(FailureUnknownCommitV2, phase, 200, bindErr)
			}
			return ResultV2{}, bindErr
		case 404:
			if phase == PhaseRecoveryResolveV2 {
				// A missing result is only true at this Resolve linearization
				// point. A mutation already accepted by the HTTP server may not
				// have reached the same per-key barrier yet, so 404 can never
				// clear the resolve-only obligation or authorize another send.
				lastErr = failV2(FailureNotFoundV2, phase, response.status, nil)
				continue
			}
			return ResultV2{}, failV2(FailureNotFoundV2, phase, response.status, nil)
		case 409:
			return ResultV2{}, failV2(FailureConflictV2, phase, response.status, nil)
		case 410:
			return ResultV2{}, failV2(FailureGoneV2, phase, response.status, nil)
		default:
			if response.status < 500 || response.status > 599 {
				protocolErr := failV2(FailureProtocolV2, phase, response.status, nil)
				if phase == PhaseRecoveryResolveV2 {
					return ResultV2{}, failV2(FailureUnknownCommitV2, phase, response.status, protocolErr)
				}
				return ResultV2{}, protocolErr
			}
			lastErr = failV2(FailureUnavailableV2, phase, response.status, nil)
		}
	}
	class := FailureUnavailableV2
	if phase == PhaseRecoveryResolveV2 {
		class = FailureUnknownCommitV2
	}
	return ResultV2{}, failV2(class, phase, 0, lastErr)
}

func waitContextV2(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func isTerminalTLSErrorV2(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return false
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return false
	}
	if ClassOfV2(err) == FailureTLSV2 {
		return true
	}
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var certificateInvalid x509.CertificateInvalidError
	if errors.As(err, &unknownAuthority) || errors.As(err, &hostname) || errors.As(err, &certificateInvalid) {
		return true
	}
	messageErr := err
	var attempt *attemptErrorV2
	if errors.As(err, &attempt) && attempt != nil && attempt.cause != nil {
		messageErr = attempt.cause
	}
	message := strings.ToLower(messageErr.Error())
	return strings.Contains(message, "certificate") || strings.Contains(message, "tls:")
}

func requestStartedV2(err error) bool {
	var attempt *attemptErrorV2
	return errors.As(err, &attempt) && attempt != nil && attempt.requestStarted
}
