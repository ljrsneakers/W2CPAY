package finalitycontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

func signatureMessage(unsigned EvidenceV1) ([]byte, error) {
	raw, err := json.Marshal(unsigned)
	suffix := []byte(`,"signature":""}`)
	if err != nil || !bytes.HasSuffix(raw, suffix) {
		return nil, fail(FailureInternal, ReasonContext)
	}
	raw = append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
	digest := sha256.Sum256(raw)
	message := make([]byte, 0, len(SignatureDomainV1)+1+len(digest))
	message = append(message, SignatureDomainV1...)
	message = append(message, 0)
	message = append(message, digest[:]...)
	return message, nil
}

func claimsMatch(value EvidenceV1, source finalityadmission.SourceV1) bool {
	populated := 0
	if value.LegalClaims != nil {
		populated++
	}
	if value.CloudClaims != nil {
		populated++
	}
	if value.SubscriptionClaims != nil {
		populated++
	}
	if value.BackendClaims != nil {
		populated++
	}
	if populated != 1 {
		return false
	}
	switch value.Dimension {
	case DimensionLegal:
		claim := value.LegalClaims
		return claim != nil && claim.EntityID == source.LegalEntity.EntityID && claim.Jurisdiction == source.LegalEntity.Jurisdiction && claim.ControllingEntityID == source.LegalEntity.ControllingEntityID && claim.EvidenceIssuerID == source.LegalEntity.EvidenceIssuerID && value.IssuerID == claim.EvidenceIssuerID
	case DimensionCloud:
		claim := value.CloudClaims
		return claim != nil && claim.ProviderName == source.CloudControl.ProviderName && claim.AccountOrTenantControlID == source.CloudControl.AccountOrTenantControlID && claim.ControllingAdminID == source.CloudControl.ControllingAdminID
	case DimensionSubscription:
		claim := value.SubscriptionClaims
		return claim != nil && claim.APISubscriptionID == source.SubscriptionControl.APISubscriptionID && claim.CredentialAdministratorID == source.SubscriptionControl.CredentialAdministratorID && claim.BillingControlID == source.SubscriptionControl.BillingControlID
	case DimensionBackend:
		claim := value.BackendClaims
		return claim != nil && claim.ImplementationID == source.Backend.ImplementationID && claim.DeploymentID == source.Backend.DeploymentID && claim.ClusterOrControlPlaneID == source.Backend.ClusterOrControlPlaneID
	default:
		return false
	}
}

func evidenceCollides(values [8]verifiedEvidence) bool {
	aLegal, bLegal := values[0].receipt.LegalClaims, values[4].receipt.LegalClaims
	aCloud, bCloud := values[1].receipt.CloudClaims, values[5].receipt.CloudClaims
	aSubscription, bSubscription := values[2].receipt.SubscriptionClaims, values[6].receipt.SubscriptionClaims
	aBackend, bBackend := values[3].receipt.BackendClaims, values[7].receipt.BackendClaims
	return aLegal.EntityID == bLegal.EntityID || aLegal.ControllingEntityID == bLegal.ControllingEntityID ||
		aCloud.AccountOrTenantControlID == bCloud.AccountOrTenantControlID || aCloud.ControllingAdminID == bCloud.ControllingAdminID ||
		aSubscription.APISubscriptionID == bSubscription.APISubscriptionID || aSubscription.CredentialAdministratorID == bSubscription.CredentialAdministratorID || aSubscription.BillingControlID == bSubscription.BillingControlID ||
		aBackend.DeploymentID == bBackend.DeploymentID || aBackend.ClusterOrControlPlaneID == bBackend.ClusterOrControlPlaneID
}

func makeSourceReceipt(slot string, evidence []verifiedEvidence) SourceReceiptV1 {
	value := SourceReceiptV1{Slot: slot}
	for index := range value.Evidence {
		value.Evidence[index] = evidence[index].receipt
	}
	copyValue := value
	copyValue.SourceSHA256 = ""
	raw, _ := json.Marshal(copyValue)
	value.SourceSHA256 = domainHash(SourceDomainV1, trimLastEmptyField(raw, `,"source_sha256":""}`))
	return value
}

func receiptDigest(receipt ReceiptV1) (string, error) {
	copyValue := receipt
	copyValue.ReceiptSHA256 = ""
	raw, err := json.Marshal(copyValue)
	if err != nil {
		return "", err
	}
	trimmed := trimLastEmptyField(raw, `,"receipt_sha256":""}`)
	if trimmed == nil {
		return "", fail(FailureInternal, ReasonContext)
	}
	return domainHash(ReceiptDomainV1, trimmed), nil
}

func validateReceipt(receipt ReceiptV1) error {
	if receipt.Schema != ReceiptSchemaV1 || receipt.VerificationPolicyVersion != PolicyVersionV1 ||
		!validDigest(receipt.Stage1BundleSHA256) || !validDigest(receipt.Stage2B1ReceiptSHA256) ||
		!validDigest(receipt.TrustStoreSHA256) || !validDigest(receipt.VerifierBuildSHA256) ||
		!validDigest(receipt.ReceiptSHA256) || receipt.Sources[0].Slot != "A" || receipt.Sources[1].Slot != "B" {
		return fail(FailureInternal, ReasonInput)
	}
	if _, err := decodeRawURL(receipt.Stage1Nonce, 32); err != nil {
		return fail(FailureInternal, ReasonInput)
	}
	observed, observedOK := parseTime(receipt.ObservedAt)
	from, fromOK := parseTime(receipt.ValidFrom)
	until, untilOK := parseTime(receipt.ValidUntil)
	if !observedOK || !fromOK || !untilOK || from.Before(observed) || from.After(observed.Add(2*time.Minute)) ||
		until.After(observed.Add(5*time.Minute)) || !until.After(from.Add(30*time.Second)) {
		return fail(FailureInternal, ReasonTime)
	}
	for sourceIndex, source := range receipt.Sources {
		for evidenceIndex, evidence := range source.Evidence {
			expected := evidenceOrder[sourceIndex*4+evidenceIndex]
			if evidence.Dimension != expected.dimension || !controlID.MatchString(evidence.EvidenceID) ||
				!controlID.MatchString(evidence.IssuerID) || !controlID.MatchString(evidence.IssuerTrustRootID) ||
				!controlID.MatchString(evidence.KeyID) || !validDigest(evidence.SourceEvidenceSHA256) ||
				!validDigest(evidence.StatementSHA256) || !validDigest(evidence.SignatureSHA256) || !claimsReceiptShape(evidence) {
				return fail(FailureInternal, ReasonInput)
			}
			if _, err := decodeRawURL(evidence.ChallengeNonce, 32); err != nil {
				return fail(FailureInternal, ReasonInput)
			}
			evidenceObserved, observedOK := parseTime(evidence.ObservedAt)
			evidenceFrom, fromOK := parseTime(evidence.ValidFrom)
			evidenceUntil, untilOK := parseTime(evidence.ValidUntil)
			if !observedOK || !fromOK || !untilOK || evidenceObserved.Before(evidenceFrom) ||
				evidenceObserved.After(evidenceUntil) || evidenceUntil.Sub(evidenceFrom) > time.Hour ||
				evidenceUntil.Before(until) || evidenceObserved.Before(observed.Add(-15*time.Minute)) ||
				evidenceObserved.After(observed.Add(2*time.Minute)) || evidenceFrom.After(from) {
				return fail(FailureInternal, ReasonTime)
			}
		}
		if !validDigest(source.SourceSHA256) {
			return fail(FailureInternal, ReasonInput)
		}
		copyValue := source
		copyValue.SourceSHA256 = ""
		raw, err := json.Marshal(copyValue)
		trimmed := trimLastEmptyField(raw, `,"source_sha256":""}`)
		if err != nil || trimmed == nil || domainHash(SourceDomainV1, trimmed) != source.SourceSHA256 {
			return fail(FailureInternal, ReasonInput)
		}
	}
	var projected [8]verifiedEvidence
	correlated := false
	for sourceIndex, source := range receipt.Sources {
		for evidenceIndex, evidence := range source.Evidence {
			projected[sourceIndex*4+evidenceIndex].receipt = evidence
			if sourceIndex == 1 {
				for left := 0; left < 4; left++ {
					if receipt.Sources[0].Evidence[left].IssuerID == evidence.IssuerID || receipt.Sources[0].Evidence[left].IssuerTrustRootID == evidence.IssuerTrustRootID {
						correlated = true
					}
				}
			}
		}
	}
	if evidenceCollides(projected) || correlated != receipt.CorrelatedIssuer {
		return fail(FailureInternal, ReasonInput)
	}
	expected, err := receiptDigest(receipt)
	if err != nil || expected != receipt.ReceiptSHA256 {
		return fail(FailureInternal, ReasonInput)
	}
	return nil
}

func claimsReceiptShape(value EvidenceReceiptV1) bool {
	populated := 0
	if value.LegalClaims != nil {
		populated++
	}
	if value.CloudClaims != nil {
		populated++
	}
	if value.SubscriptionClaims != nil {
		populated++
	}
	if value.BackendClaims != nil {
		populated++
	}
	if populated != 1 {
		return false
	}
	switch value.Dimension {
	case DimensionLegal:
		return value.LegalClaims != nil
	case DimensionCloud:
		return value.CloudClaims != nil
	case DimensionSubscription:
		return value.SubscriptionClaims != nil
	case DimensionBackend:
		return value.BackendClaims != nil
	default:
		return false
	}
}

func trimLastEmptyField(raw []byte, suffixText string) []byte {
	suffix := []byte(suffixText)
	if !bytes.HasSuffix(raw, suffix) {
		return nil
	}
	return append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
}
func domainHash(domain string, raw []byte) string {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil))
}
func contains(values []string, wanted string) bool {
	index := sortSearch(values, wanted)
	return index < len(values) && values[index] == wanted
}
func sortSearch(values []string, wanted string) int {
	low, high := 0, len(values)
	for low < high {
		middle := int(uint(low+high) >> 1)
		if values[middle] < wanted {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}
func formatTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format(timestampLayout)
}
