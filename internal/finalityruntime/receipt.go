package finalityruntime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

func validateReceipt(value ReceiptV1) error {
	if value.Schema != ReceiptSchemaV1 || value.VerificationPolicyVersion != PolicyVersionV1 {
		return fail(FailureInternal, ReasonInput)
	}
	for _, digest := range []string{value.Stage1BundleSHA256, value.Stage2B1ReceiptSHA256, value.Stage2B1BReceiptSHA256, value.Stage2B2AReceiptSHA256, value.TrustStoreSHA256, value.VerifierBuildSHA256, value.ReceiptSHA256} {
		if !validDigest(digest) {
			return fail(FailureInternal, ReasonInput)
		}
	}
	if _, err := decodeRawURL(value.Stage1Nonce, 32); err != nil {
		return fail(FailureInternal, ReasonInput)
	}
	observed, ok1 := parseTime(value.ObservedAt)
	from, ok2 := parseTime(value.ValidFrom)
	until, ok3 := parseTime(value.ValidUntil)
	if !ok1 || !ok2 || !ok3 || !observed.Equal(from) || !until.After(observed.Add(30*time.Second)) || until.Sub(observed) > 2*time.Minute {
		return fail(FailureInternal, ReasonTime)
	}
	if value.Sources[0].SourceSlot != "A" || value.Sources[1].SourceSlot != "B" {
		return fail(FailureInternal, ReasonInput)
	}
	if value.Sources[0].EvidenceID == value.Sources[1].EvidenceID || value.Sources[0].ChallengeNonce == value.Sources[1].ChallengeNonce {
		return fail(FailureInternal, ReasonNonce)
	}
	for _, source := range value.Sources {
		if err := validateSourceReceipt(source, observed, until); err != nil {
			return err
		}
		digest, err := sourceDigest(source)
		if err != nil || digest != source.SourceSHA256 {
			return fail(FailureInternal, ReasonBinding)
		}
	}
	if sourceReceiptCollides(value.Sources[0], value.Sources[1]) || value.CorrelatedReleaseImage != (value.Sources[0].ReleaseImageSHA256 == value.Sources[1].ReleaseImageSHA256) || value.CorrelatedCollectorBuild != (value.Sources[0].CollectorBuildSHA256 == value.Sources[1].CollectorBuildSHA256) {
		return fail(FailureInternal, ReasonCollision)
	}
	digest, err := receiptDigest(value)
	if err != nil || digest != value.ReceiptSHA256 {
		return fail(FailureInternal, ReasonBinding)
	}
	return nil
}

func validateSourceReceipt(value SourceReceiptV1, receiptObserved, receiptUntil time.Time) error {
	for _, identifier := range []string{value.EvidenceID, value.AttestorID, value.AttestorTrustRootID, value.KeyID, value.CollectorHostID, value.DeploymentControllerID, value.ReleaseDeploymentID, value.InfrastructureControlID, value.RuntimeNamespaceID, value.OutboundEgressID, value.EgressNetworkOwnerID, value.SessionUser, value.FinalityAttestationID} {
		if !controlID.MatchString(identifier) {
			return fail(FailureInternal, ReasonInput)
		}
	}
	for _, digest := range []string{value.ReleaseImageSHA256, value.CollectorBuildSHA256, value.PostgresTLSServerSPKISHA256, value.ProviderObservationSHA256, value.StatementSHA256, value.SignatureSHA256, value.SourceSHA256} {
		if !validDigest(digest) {
			return fail(FailureInternal, ReasonInput)
		}
	}
	if _, err := decodeRawURL(value.ChallengeNonce, 32); err != nil {
		return fail(FailureInternal, ReasonInput)
	}
	if _, err := finalityadmission.ParsePublicHostPrefixV1(value.ObservedEgressHostPrefix); err != nil || value.EgressOriginASN == 0 || !validSystemIdentifier(value.PostgresClusterSystemIdentifier) || value.DatabaseOID == 0 || value.BackendPID <= 0 || value.ServerPort == 0 {
		return fail(FailureInternal, ReasonInput)
	}
	server, err := netip.ParseAddr(value.ServerAddress)
	if err != nil || server.String() != value.ServerAddress || server.IsUnspecified() || server.IsMulticast() || server.IsLinkLocalUnicast() {
		return fail(FailureInternal, ReasonInput)
	}
	observed, ok1 := parseTime(value.ObservedAt)
	from, ok2 := parseTime(value.ValidFrom)
	until, ok3 := parseTime(value.ValidUntil)
	backendStarted, ok4 := parseTime(value.BackendStartedAt)
	if !ok1 || !ok2 || !ok3 || !ok4 || observed.Before(from) || observed.After(until) || until.Sub(from) > 10*time.Minute || backendStarted.After(observed) || receiptObserved.Before(from) || receiptObserved.After(until) || until.Before(receiptUntil) {
		return fail(FailureInternal, ReasonTime)
	}
	return nil
}

func sourceReceiptCollides(left, right SourceReceiptV1) bool {
	return left.CollectorHostID == right.CollectorHostID || left.DeploymentControllerID == right.DeploymentControllerID || left.ReleaseDeploymentID == right.ReleaseDeploymentID || left.InfrastructureControlID == right.InfrastructureControlID || left.RuntimeNamespaceID == right.RuntimeNamespaceID || left.OutboundEgressID == right.OutboundEgressID || left.ObservedEgressHostPrefix == right.ObservedEgressHostPrefix || left.PostgresClusterSystemIdentifier == right.PostgresClusterSystemIdentifier || (left.DatabaseOID == right.DatabaseOID && left.SessionUser == right.SessionUser) || (left.PostgresTLSServerSPKISHA256 == right.PostgresTLSServerSPKISHA256 && left.ServerAddress == right.ServerAddress) || (left.BackendPID == right.BackendPID && left.BackendStartedAt == right.BackendStartedAt) || left.FinalityAttestationID == right.FinalityAttestationID
}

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
