package finalityanchorwitnesshttpv2

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshafencev3"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"
)

// FencedMutationExecutorV3 is the authorization linearization boundary for a
// V3 mutation. A production implementation MUST, in one protected transaction,
// lock and compare the current deployment root, cluster epoch, authorization
// generation, authenticated principal, and exact nested V2 request before it
// invokes the exact-ledger mutation. A split check followed by a V2 mutation,
// a callback, a transparent retry, or a replica/cache read does not implement
// this interface's authority contract.
type FencedMutationExecutorV3 interface {
	ExecuteFencedMutationV3(
		context.Context,
		string,
		finalityanchorwitnesshafencev3.EnvelopeV3,
		string,
		[]byte,
	) (finalityanchorexactledgerv2.ResolveOutcomeV2, error)
}

type PromotionExecutorV3 interface {
	AdvanceV3(context.Context, finalityanchorwitnesspromotionv3.AdvanceRequestV3, uint64) (finalityanchorwitnesspromotionv3.AdvanceReceiptV3, error)
}

// HandlerV3 accepts fenced mutations only on /v3 and preserves the historical
// V2 Resolve endpoint. It never dispatches a V3 mutation through backendV2.
type HandlerV3 struct {
	base                            *HandlerV2
	executor                        FencedMutationExecutorV3
	promoter                        PromotionExecutorV3
	promotionEvidenceLifetimeMicros uint64
}

func NewHandlerV3WithPromotion(registry *PeerRegistryV2, executor FencedMutationExecutorV3, promoter PromotionExecutorV3, evidenceLifetimeMicros uint64, config HandlerConfigV2) (*HandlerV3, error) {
	handler, err := NewHandlerV3(registry, executor, config)
	if err != nil || promoter == nil || evidenceLifetimeMicros == 0 || evidenceLifetimeMicros > 24*60*60*1000000 {
		return nil, ErrConfigurationV2
	}
	handler.promoter = promoter
	handler.promotionEvidenceLifetimeMicros = evidenceLifetimeMicros
	return handler, nil
}

func NewHandlerV3(
	registry *PeerRegistryV2,
	executor FencedMutationExecutorV3,
	config HandlerConfigV2,
) (*HandlerV3, error) {
	base, err := NewHandlerV2(registry, config)
	if err != nil || executor == nil {
		return nil, ErrConfigurationV2
	}
	return &HandlerV3{base: base, executor: executor}, nil
}

func (handler *HandlerV3) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	prepareResponseHeadersV2(writer.Header())
	if handler == nil || handler.base == nil || handler.executor == nil || request == nil {
		writeEmptyV2(writer, http.StatusInternalServerError)
		return
	}
	request.Close = true
	entry, status := handler.base.authenticateRequestV2(request)
	if status != 0 {
		writeEmptyV2(writer, status)
		return
	}
	permission, status := routePermissionV3(request)
	if status != 0 {
		if status == http.StatusMethodNotAllowed {
			writer.Header().Set("Allow", http.MethodPost)
		}
		writeEmptyV2(writer, status)
		return
	}
	if !entry.permitsV2(permission) {
		writeEmptyV2(writer, http.StatusForbidden)
		return
	}
	maximum := int64(finalityanchorwitnesshafencev3.MaximumEnvelopeV3)
	if request.URL.Path == ResolvePathV2 {
		maximum = MaximumBodyV2
	} else if request.URL.Path == AdvanceGenerationPathV3 {
		maximum = finalityanchorwitnesspromotionv3.MaximumAdvanceDocumentV3
	}
	if status = validateFramingLimitV2(request, maximum); status != 0 {
		writeEmptyV2(writer, status)
		return
	}
	raw, status := readBodyLimitV2(writer, request, maximum)
	if status != 0 {
		writeEmptyV2(writer, status)
		return
	}
	if request.URL.Path == ResolvePathV2 {
		handler.base.resolveV2(writer, request.Context(), entry, raw)
		return
	}
	if request.URL.Path == AdvanceGenerationPathV3 {
		handler.advanceGenerationV3(writer, request.Context(), entry, raw)
		return
	}
	handler.mutateV3(writer, request.Context(), entry, request.URL.Path, raw)
}

func routePermissionV3(request *http.Request) (PermissionV2, int) {
	var permission PermissionV2
	switch request.URL.Path {
	case PreparePathV3:
		permission = PermitPrepareV2
	case FinalizePathV3:
		permission = PermitFinalizeV2
	case ResolvePathV2:
		permission = PermitResolveV2
	case AdvanceGenerationPathV3:
		permission = PermitAdvanceGenerationV3
	default:
		return 0, http.StatusNotFound
	}
	if request.Method != http.MethodPost {
		return 0, http.StatusMethodNotAllowed
	}
	return permission, 0
}

func (handler *HandlerV3) advanceGenerationV3(writer http.ResponseWriter, parent context.Context, entry peerEntryV2, raw []byte) {
	if handler.promoter == nil || handler.promotionEvidenceLifetimeMicros == 0 {
		writeEmptyV2(writer, http.StatusNotFound)
		return
	}
	request, err := finalityanchorwitnesspromotionv3.ParseCanonicalAdvanceRequestV3(raw)
	fields, fieldsErr := request.FieldsV3()
	if err != nil || fieldsErr != nil || fields.PrincipalID != entry.service.principalID {
		writeEmptyV2(writer, http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), handler.base.config.MutationTimeout)
	defer cancel()
	receipt, err := handler.promoter.AdvanceV3(ctx, request, handler.promotionEvidenceLifetimeMicros)
	if err != nil {
		if errors.Is(err, finalityanchorwitnesspromotionv3.ErrAdvanceConflictV3) {
			writeEmptyV2(writer, http.StatusConflict)
			return
		}
		if errors.Is(err, finalityanchorwitnesspromotionv3.ErrAdvanceUnavailableV3) || errors.Is(err, finalityanchorwitnesspromotionv3.ErrAdvanceCommitUnknownV3) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			writeEmptyV2(writer, http.StatusServiceUnavailable)
			return
		}
		writeEmptyV2(writer, http.StatusInternalServerError)
		return
	}
	receiptRaw, err := receipt.CanonicalCopyV3()
	if err != nil {
		writeEmptyV2(writer, http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Content-Length", fmt.Sprintf("%d", len(receiptRaw)))
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(receiptRaw)
}

func (handler *HandlerV3) mutateV3(
	writer http.ResponseWriter,
	parent context.Context,
	entry peerEntryV2,
	path string,
	raw []byte,
) {
	envelope, err := finalityanchorwitnesshafencev3.ParseCanonicalEnvelopeV3(raw)
	if err != nil {
		writeEmptyV2(writer, http.StatusBadRequest)
		return
	}
	requestRaw, err := envelope.MutationRequestV2()
	if err != nil {
		writeEmptyV2(writer, http.StatusBadRequest)
		return
	}
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	expectedOperation := finalityanchorexactresultv2.OperationPrepare
	if path == FinalizePathV3 {
		expectedOperation = finalityanchorexactresultv2.OperationFinalize
	}
	if err != nil || request.Operation != expectedOperation {
		writeEmptyV2(writer, http.StatusBadRequest)
		return
	}
	requestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		writeEmptyV2(writer, http.StatusBadRequest)
		return
	}
	fields, err := envelope.FieldsV3()
	if err != nil || !sameDigestV2(fields.MutationRequestSHA256, requestDigest) {
		writeEmptyV2(writer, http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), handler.base.config.MutationTimeout)
	defer cancel()
	outcome, err := handler.executor.ExecuteFencedMutationV3(
		ctx, entry.service.principalID, envelope, expectedOperation, requestRaw,
	)
	if err != nil {
		writeEmptyV2(writer, fencedMutationErrorStatusV3(err))
		return
	}
	frozen, err := freezeOutcomeV2(outcome)
	if err != nil {
		writeEmptyV2(writer, http.StatusInternalServerError)
		return
	}
	handler.base.writeOutcomeV2(writer, frozen, expectedBindingV2{
		principalID: entry.service.principalID, idempotencyKey: request.IdempotencyKey,
		operation: expectedOperation, requestDigest: requestDigest,
	}, false)
}

func fencedMutationErrorStatusV3(err error) int {
	if errors.Is(err, ErrFencedMutationConflictV3) {
		return http.StatusConflict
	}
	if errors.Is(err, ErrFencedMutationUnavailableV3) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return http.StatusServiceUnavailable
	}
	if finalityanchorexactledgerv2.ClassOf(err) == finalityanchorexactledgerv2.FailureBinding {
		return http.StatusForbidden
	}
	return http.StatusInternalServerError
}
