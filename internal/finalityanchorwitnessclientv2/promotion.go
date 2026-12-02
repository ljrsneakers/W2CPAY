package finalityanchorwitnessclientv2

import (
	"bytes"
	"context"
	"encoding/base64"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"
)

// AdvanceGenerationV3 sends one exact promotion request. Once any request
// byte may have reached the Witness, every non-conflict failure is classified
// commit-unknown; this method never retries an advance.
func (client *ClientV2) AdvanceGenerationV3(ctx context.Context, request finalityanchorwitnesspromotionv3.AdvanceRequestV3) (finalityanchorwitnesspromotionv3.AdvanceReceiptV3, error) {
	if client == nil || ctx == nil {
		return finalityanchorwitnesspromotionv3.AdvanceReceiptV3{}, failV2(FailureInputV2, PhasePromotionV3, 0, nil)
	}
	finish, err := client.beginV2(ctx)
	if err != nil {
		return finalityanchorwitnesspromotionv3.AdvanceReceiptV3{}, err
	}
	defer finish()
	fields, err := request.FieldsV3()
	if err != nil || fields.PrincipalID != client.config.principalID {
		return finalityanchorwitnesspromotionv3.AdvanceReceiptV3{}, failV2(FailureInputV2, PhasePromotionV3, 0, nil)
	}
	requestRaw, _ := request.CanonicalCopyV3()
	requestSHA, _ := request.SHA256V3()
	promotionCtx, cancel := context.WithTimeout(ctx, client.config.mutationTimeout)
	response, wireErr := client.postOnceV2(promotionCtx, AdvanceGenerationPathV3, requestRaw)
	cancel()
	if wireErr != nil {
		if !requestStartedV2(wireErr) && isTerminalTLSErrorV2(wireErr) {
			return finalityanchorwitnesspromotionv3.AdvanceReceiptV3{}, failV2(FailureTLSV2, PhasePromotionV3, 0, wireErr)
		}
		return finalityanchorwitnesspromotionv3.AdvanceReceiptV3{}, failV2(FailureUnknownCommitV2, PhasePromotionV3, 0, wireErr)
	}
	if response.status == 409 {
		return finalityanchorwitnesspromotionv3.AdvanceReceiptV3{}, failV2(FailureConflictV2, PhasePromotionV3, response.status, nil)
	}
	if response.status != 200 {
		return finalityanchorwitnesspromotionv3.AdvanceReceiptV3{}, failV2(FailureUnknownCommitV2, PhasePromotionV3, response.status, nil)
	}
	receipt, err := finalityanchorwitnesspromotionv3.ParseCanonicalAdvanceReceiptV3(response.body)
	if err != nil {
		return finalityanchorwitnesspromotionv3.AdvanceReceiptV3{}, failV2(FailureUnknownCommitV2, PhasePromotionV3, response.status, err)
	}
	receiptFields, err := receipt.FieldsV3()
	embedded, decodeErr := base64.RawURLEncoding.Strict().DecodeString(receiptFields.AdvanceRequestBase64)
	if err != nil || decodeErr != nil || !sameStringV2(receiptFields.AdvanceRequestSHA256, requestSHA) || !bytes.Equal(embedded, requestRaw) {
		return finalityanchorwitnesspromotionv3.AdvanceReceiptV3{}, failV2(FailureUnknownCommitV2, PhasePromotionV3, response.status, err)
	}
	return receipt, nil
}
