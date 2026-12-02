package finalityanchorwitnessclientv2

import (
	"crypto/subtle"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
)

func (client *ClientV2) bindRecordV2(
	requestRaw []byte,
	request finalityanchorexactresultv2.RequestV2,
	recordRaw []byte,
	phase PhaseV2,
	completion CompletionV2,
) (ResultV2, error) {
	record, err := finalityanchorexactledgerv2.ParseCanonicalRecordV2(recordRaw)
	if err != nil {
		return ResultV2{}, failV2(FailureCanonicalV2, phase, 200, nil)
	}
	key, err := record.KeyV2()
	if err != nil {
		return ResultV2{}, failV2(FailureInternalV2, phase, 200, nil)
	}
	fields, err := key.FieldsV2()
	if err != nil {
		return ResultV2{}, failV2(FailureInternalV2, phase, 200, nil)
	}
	operation, operationErr := record.OperationV2()
	requestDigest, digestErr := record.RequestSHA256V2()
	expectedDigest, expectedErr := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if operationErr != nil || digestErr != nil || expectedErr != nil {
		return ResultV2{}, failV2(FailureInternalV2, phase, 200, nil)
	}
	if fields.PrincipalID != client.config.principalID || fields.IdempotencyKey != request.IdempotencyKey ||
		operation != request.Operation || !sameStringV2(requestDigest, expectedDigest) {
		return ResultV2{}, failV2(FailureBindingV2, phase, 200, nil)
	}
	responseRaw, err := record.ResponseCopyV2()
	if err != nil {
		return ResultV2{}, failV2(FailureInternalV2, phase, 200, nil)
	}
	if _, err = finalityanchorexactresultv2.VerifyResponseAgainstRequest(requestRaw, responseRaw); err != nil {
		return ResultV2{}, failV2(FailureBindingV2, phase, 200, nil)
	}
	result, err := newResultV2(recordRaw, record, completion)
	if err != nil {
		return ResultV2{}, failV2(FailureInternalV2, phase, 200, nil)
	}
	return result, nil
}

func sameStringV2(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
