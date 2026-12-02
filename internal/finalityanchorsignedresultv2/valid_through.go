package finalityanchorsignedresultv2

import (
	"sort"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

// sealAdmissionValidThroughV2 upgrades a successfully current-admission-
// verified value with a sealed, end-exclusive commit horizon. The calculation
// uses only the exact snapshots already verified by this package.
func sealAdmissionValidThroughV2(
	verified VerifiedExactResultV2,
	inputs inputSnapshotsV2,
	resultArtifactRaw []byte,
	finalize bool,
) (VerifiedExactResultV2, error) {
	if err := verified.validateSealV2(); err != nil {
		return VerifiedExactResultV2{}, err
	}
	validThrough, err := admissionValidThroughV2(inputs, resultArtifactRaw, finalize)
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	claims := verified.binding.claims
	claims.ValidThrough = validThrough.UTC().Format("2006-01-02T15:04:05.000000Z")
	binding := &verifiedBindingV2{
		claims:      claims,
		artifactRaw: append([]byte(nil), verified.binding.artifactRaw...),
		receiptRaw:  append([]byte(nil), verified.binding.receiptRaw...),
		requestRaw:  append([]byte(nil), verified.binding.requestRaw...),
		responseRaw: append([]byte(nil), verified.binding.responseRaw...),
	}
	claimsRaw, err := marshalClaimsV2(claims)
	if err != nil {
		return VerifiedExactResultV2{}, err
	}
	binding.seal = sealV2(claimsRaw, binding.artifactRaw, binding.receiptRaw, binding.requestRaw, binding.responseRaw)
	return VerifiedExactResultV2{binding: binding}, nil
}

func admissionValidThroughV2(
	inputs inputSnapshotsV2,
	resultArtifactRaw []byte,
	finalize bool,
) (time.Time, error) {
	trust, err := finalityflooranchor.ParseCanonicalTrustV1(inputs.trustRaw)
	if err != nil {
		return time.Time{}, fail(FailureTrust)
	}
	receipt, err := ParseCanonicalSignedResultReceiptV2(inputs.receiptRaw)
	if err != nil {
		return time.Time{}, err
	}
	current, err := finalityflooranchor.ParseCanonicalCheckpointV1(inputs.currentCheckpointRaw)
	if err != nil {
		return time.Time{}, fail(FailureArtifact)
	}

	expiries := make([]time.Time, 0, 16)
	if err = appendExpiryV2(&expiries, trust.ExpiresAt); err != nil {
		return time.Time{}, err
	}
	if err = appendExpiryV2(&expiries, current.ExpiresAt); err != nil {
		return time.Time{}, err
	}
	if err = appendSelectedKeyExpiriesV2(&expiries, trust, receiptSignatureKeyIDsV2(receipt)); err != nil {
		return time.Time{}, err
	}
	if err = appendSelectedKeyExpiriesV2(&expiries, trust, anchorSignatureKeyIDsV2(current.Signatures)); err != nil {
		return time.Time{}, err
	}

	if !finalize {
		prepare, parseErr := finalityflooranchor.ParseCanonicalPrepareV1(resultArtifactRaw)
		if parseErr != nil {
			return time.Time{}, fail(FailureArtifact)
		}
		if err = appendExpiryV2(&expiries, prepare.ExpiresAt); err != nil {
			return time.Time{}, err
		}
		if err = appendSelectedKeyExpiriesV2(&expiries, trust, anchorSignatureKeyIDsV2(prepare.Signatures)); err != nil {
			return time.Time{}, err
		}
	} else {
		prepare, prepareErr := finalityflooranchor.ParseCanonicalPrepareV1(inputs.prepareRaw)
		next, nextErr := finalityflooranchor.ParseCanonicalCheckpointV1(resultArtifactRaw)
		if prepareErr != nil || nextErr != nil {
			return time.Time{}, fail(FailureArtifact)
		}
		if err = appendExpiryV2(&expiries, prepare.ExpiresAt); err != nil {
			return time.Time{}, err
		}
		if err = appendExpiryV2(&expiries, next.ExpiresAt); err != nil {
			return time.Time{}, err
		}
		if err = appendSelectedKeyExpiriesV2(&expiries, trust, anchorSignatureKeyIDsV2(prepare.Signatures)); err != nil {
			return time.Time{}, err
		}
		if err = appendSelectedKeyExpiriesV2(&expiries, trust, anchorSignatureKeyIDsV2(next.Signatures)); err != nil {
			return time.Time{}, err
		}
	}
	if len(expiries) == 0 {
		return time.Time{}, fail(FailureInternal)
	}
	validThrough := expiries[0]
	for _, expiry := range expiries[1:] {
		if expiry.Before(validThrough) {
			validThrough = expiry
		}
	}
	return validThrough, nil
}

func appendExpiryV2(values *[]time.Time, raw string) error {
	value, ok := parseTimeV2(raw)
	if !ok {
		return fail(FailureTime)
	}
	*values = append(*values, value)
	return nil
}

func appendSelectedKeyExpiriesV2(values *[]time.Time, trust finalityflooranchor.TrustV1, keyIDs []string) error {
	for _, keyID := range keyIDs {
		index := sort.Search(len(trust.Keys), func(index int) bool { return trust.Keys[index].KeyID >= keyID })
		if index >= len(trust.Keys) || trust.Keys[index].KeyID != keyID {
			return fail(FailureSignature)
		}
		if err := appendExpiryV2(values, trust.Keys[index].ExpiresAt); err != nil {
			return err
		}
	}
	return nil
}

func receiptSignatureKeyIDsV2(receipt SignedResultReceiptV2) []string {
	values := make([]string, len(receipt.Signatures))
	for index, signature := range receipt.Signatures {
		values[index] = signature.KeyID
	}
	return values
}

func anchorSignatureKeyIDsV2(signatures []finalityflooranchor.SignatureV1) []string {
	values := make([]string, len(signatures))
	for index, signature := range signatures {
		values[index] = signature.KeyID
	}
	return values
}
