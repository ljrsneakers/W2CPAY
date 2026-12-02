package finalityegressnetwork

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"time"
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
	if value.Schema != ReceiptSchemaV1 || value.VerificationPolicyVersion != PolicyVersionV1 || value.Sources[0].SourceSlot != "A" || value.Sources[1].SourceSlot != "B" || !controlID.MatchString(value.RoutinatorInstanceID) {
		return fail(FailureInternal, ReasonInput)
	}
	for _, digest := range []string{value.Stage2CReceiptSHA256, value.Stage2D1ReceiptSHA256, value.ObserverManifestSHA256, value.IANAIPv4BootstrapSHA256, value.IANAIPv6BootstrapSHA256, value.RoutinatorBuildSHA256, value.RoutinatorTALSetSHA256, value.RoutinatorSPKISHA256, value.VerifierBuildSHA256, value.ReceiptSHA256} {
		if !validDigest(digest) {
			return fail(FailureInternal, ReasonInput)
		}
	}
	observed, o1 := parseTime(value.ObservedAt)
	from, o2 := parseTime(value.ValidFrom)
	until, o3 := parseTime(value.ValidUntil)
	if !o1 || !o2 || !o3 || !observed.Equal(from) || !until.After(observed.Add(30*time.Second)) || until.Sub(observed) > 2*time.Minute {
		return fail(FailureInternal, ReasonTime)
	}
	for _, source := range value.Sources {
		if _, err := finalityadmission.ParsePublicHostPrefixV1(source.HostPrefix); err != nil || source.OriginASN == 0 || !controlID.MatchString(source.NetworkOwnerID) {
			return fail(FailureInternal, ReasonInput)
		}
		for _, digest := range []string{source.Stage2CSourceSHA256, source.Stage2D1SourceSHA256, source.RIPEStatEvidenceSHA256, source.RouteViewsEvidenceSHA256, source.RouteViewsPeerSetSHA256, source.RoutinatorSyncEvidenceSHA256, source.RoutinatorEvidenceSHA256, source.RDAPEvidenceSHA256, source.SourceSHA256} {
			if !validDigest(digest) {
				return fail(FailureInternal, ReasonInput)
			}
		}
		sourceObservedAt, ok := parseTime(source.ObservedAt)
		if !ok || sourceObservedAt.After(observed) {
			return fail(FailureInternal, ReasonTime)
		}
		digest, err := sourceDigest(source)
		if err != nil || digest != source.SourceSHA256 {
			return fail(FailureInternal, ReasonBinding)
		}
	}
	if sourceCollides(value.Sources[0], value.Sources[1]) {
		return fail(FailureInternal, ReasonCollision)
	}
	digest, err := receiptDigest(value)
	if err != nil || digest != value.ReceiptSHA256 {
		return fail(FailureInternal, ReasonBinding)
	}
	return nil
}
