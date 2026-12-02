package finalityegress

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

func sourceDigest(value SourceReceiptV1) (string, error) {
	copyValue := value
	copyValue.SourceSHA256 = ""
	return digestWithoutLast(SourceDomainV1, copyValue, `,"source_sha256":""}`)
}
func receiptDigest(value ReceiptV1) (string, error) {
	copyValue := value
	copyValue.ReceiptSHA256 = ""
	return digestWithoutLast(ReceiptDomainV1, copyValue, `,"receipt_sha256":""}`)
}
func digestWithoutLast(domain string, value any, suffixText string) (string, error) {
	raw, err := json.Marshal(value)
	suffix := []byte(suffixText)
	if err != nil || !bytes.HasSuffix(raw, suffix) {
		return "", fail(FailureInternal, ReasonContext)
	}
	raw = append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func validateReceipt(value ReceiptV1) error {
	if value.Schema != ReceiptSchemaV1 || value.VerificationPolicyVersion != PolicyVersionV1 || value.Sources[0].SourceSlot != "A" || value.Sources[1].SourceSlot != "B" {
		return fail(FailureInternal, ReasonInput)
	}
	for _, digest := range []string{value.Stage2CReceiptSHA256, value.Stage2CTrustStoreSHA256, value.Stage2CVerifierBuildSHA256, value.ObserverTrustStoreSHA256, value.VerifierBuildSHA256, value.ReceiptSHA256} {
		if !validDigest(digest) {
			return fail(FailureInternal, ReasonInput)
		}
	}
	observed, ok1 := parseTime(value.ObservedAt)
	from, ok2 := parseTime(value.ValidFrom)
	until, ok3 := parseTime(value.ValidUntil)
	if !ok1 || !ok2 || !ok3 || !from.Equal(observed) || !until.After(observed.Add(30*time.Second)) || until.Sub(observed) > 2*time.Minute {
		return fail(FailureInternal, ReasonTime)
	}
	seenEvidence, seenRequests, seenNonces := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	for _, source := range value.Sources {
		if !validDigest(source.Stage2CSourceSHA256) || !validDigest(source.SourceSHA256) {
			return fail(FailureInternal, ReasonInput)
		}
		if _, err := finalityadmission.ParsePublicHostPrefixV1(source.ObservedPeerHostPrefix); err != nil {
			return fail(FailureInternal, ReasonInput)
		}
		for _, item := range source.Observations {
			for _, id := range []string{item.EvidenceID, item.ObserverID, item.ObserverControlID, item.ObserverTrustRootID, item.KeyID, item.RequestID} {
				if !controlID.MatchString(id) {
					return fail(FailureInternal, ReasonInput)
				}
			}
			for _, digest := range []string{item.TLSListenerIdentitySHA256, item.StatementSHA256, item.SignatureSHA256} {
				if !validDigest(digest) {
					return fail(FailureInternal, ReasonInput)
				}
			}
			if item.ObservedPeerHostPrefix != source.ObservedPeerHostPrefix {
				return fail(FailureInternal, ReasonMismatch)
			}
			if _, err := decodeRawURL(item.ChallengeNonce, 32); err != nil {
				return fail(FailureInternal, ReasonNonce)
			}
			if _, exists := seenEvidence[item.EvidenceID]; exists {
				return fail(FailureInternal, ReasonNonce)
			}
			seenEvidence[item.EvidenceID] = struct{}{}
			if _, exists := seenRequests[item.RequestID]; exists {
				return fail(FailureInternal, ReasonNonce)
			}
			seenRequests[item.RequestID] = struct{}{}
			if _, exists := seenNonces[item.ChallengeNonce]; exists {
				return fail(FailureInternal, ReasonNonce)
			}
			seenNonces[item.ChallengeNonce] = struct{}{}
			accepted, aok := parseTime(item.ConnectionAcceptedAt)
			itemFrom, fok := parseTime(item.ValidFrom)
			itemUntil, uok := parseTime(item.ValidUntil)
			if !aok || !fok || !uok || accepted.Before(itemFrom) || accepted.After(itemUntil) || itemUntil.Sub(itemFrom) > 2*time.Minute || itemUntil.Before(until) {
				return fail(FailureInternal, ReasonTime)
			}
		}
		left, right := source.Observations[0], source.Observations[1]
		if left.ObserverID == right.ObserverID || left.ObserverControlID == right.ObserverControlID || left.ObserverTrustRootID == right.ObserverTrustRootID || left.KeyID == right.KeyID || left.TLSListenerIdentitySHA256 == right.TLSListenerIdentitySHA256 {
			return fail(FailureInternal, ReasonCollision)
		}
		digest, err := sourceDigest(source)
		if err != nil || digest != source.SourceSHA256 {
			return fail(FailureInternal, ReasonBinding)
		}
	}
	digest, err := receiptDigest(value)
	if err != nil || digest != value.ReceiptSHA256 {
		return fail(FailureInternal, ReasonBinding)
	}
	return nil
}
