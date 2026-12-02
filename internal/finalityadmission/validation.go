package finalityadmission

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
	"time"
)

const timestampLayoutV1 = "2006-01-02T15:04:05.000000Z"

var (
	rawURLBase64V1 = base64.RawURLEncoding.Strict()
	uuidV1         = regexp.MustCompile(
		`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
	)
	controlIdentifierV1 = regexp.MustCompile(
		`^[a-z0-9][a-z0-9._:/@+\-]{1,127}$`,
	)
	keyIDV1 = regexp.MustCompile(
		`^[a-z0-9][a-z0-9._:\-]{2,127}$`,
	)
	principalV1 = regexp.MustCompile(
		`^w2cpay_finality_[a-z0-9_]{1,48}_login$`,
	)
)

type validatedBundleWindow struct {
	issuedAt             time.Time
	notBefore            time.Time
	expiresAt            time.Time
	activationValidFrom  time.Time
	activationValidUntil time.Time
	latestDNSObservedAt  time.Time
}

func validateTrustStoreV1(
	store TrustStoreV1,
) (time.Time, time.Time, time.Time, map[string]trustedReviewerKey, error) {
	if store.Schema != TrustStoreSchemaV1 ||
		store.VerificationPolicyVersion != PolicyVersionV1 ||
		store.Sequence < 1 || len(store.Keys) < 2 || len(store.Keys) > 64 {
		return time.Time{}, time.Time{}, time.Time{}, nil,
			fail(FailureTrustedPolicy, ReasonSchemaInvalid)
	}
	issuedAt, issuedOK := parseTimeV1(store.IssuedAt)
	notBefore, notBeforeOK := parseTimeV1(store.NotBefore)
	expiresAt, expiresOK := parseTimeV1(store.ExpiresAt)
	if !issuedOK || !notBeforeOK || !expiresOK ||
		issuedAt.After(notBefore) || !expiresAt.After(notBefore) {
		return time.Time{}, time.Time{}, time.Time{}, nil,
			fail(FailureTrustedPolicy, ReasonTimeInvalid)
	}
	keys := make(map[string]trustedReviewerKey, len(store.Keys))
	seenPublicKeys := make(map[string]struct{}, len(store.Keys))
	previousKeyID := ""
	for _, record := range store.Keys {
		if !validKeyID(record.KeyID) ||
			(previousKeyID != "" && previousKeyID >= record.KeyID) ||
			!validControlIdentifier(record.ReviewerID) ||
			!validControlIdentifier(record.ReviewerTrustRootID) ||
			(record.ReviewerDuty != "SECURITY" && record.ReviewerDuty != "OPERATIONS") ||
			record.Algorithm != SignatureAlgorithmV1 ||
			(record.State != "ACTIVE" && record.State != "DISABLED" && record.State != "REVOKED") {
			return time.Time{}, time.Time{}, time.Time{}, nil,
				fail(FailureTrustedPolicy, ReasonTrustedConfigInvalid)
		}
		keyNotBefore, keyNotBeforeOK := parseTimeV1(record.NotBefore)
		keyExpiresAt, keyExpiresOK := parseTimeV1(record.ExpiresAt)
		publicKey, decodeErr := rawURLBase64V1.DecodeString(record.PublicKey)
		if !keyNotBeforeOK || !keyExpiresOK || !keyExpiresAt.After(keyNotBefore) ||
			keyNotBefore.Before(notBefore) || keyExpiresAt.After(expiresAt) ||
			decodeErr != nil || len(publicKey) != ed25519.PublicKeySize ||
			!nonzeroBytes(publicKey) ||
			rawURLBase64V1.EncodeToString(publicKey) != record.PublicKey {
			return time.Time{}, time.Time{}, time.Time{}, nil,
				fail(FailureTrustedPolicy, ReasonTrustedConfigInvalid)
		}
		publicKeyIdentity := string(publicKey)
		if _, exists := seenPublicKeys[publicKeyIdentity]; exists {
			return time.Time{}, time.Time{}, time.Time{}, nil,
				fail(FailureTrustedPolicy, ReasonTrustedConfigInvalid)
		}
		if _, exists := keys[record.KeyID]; exists {
			return time.Time{}, time.Time{}, time.Time{}, nil,
				fail(FailureTrustedPolicy, ReasonTrustedConfigInvalid)
		}
		seenPublicKeys[publicKeyIdentity] = struct{}{}
		keys[record.KeyID] = trustedReviewerKey{
			record:    record,
			publicKey: append(ed25519.PublicKey(nil), publicKey...),
			notBefore: keyNotBefore,
			expiresAt: keyExpiresAt,
		}
		previousKeyID = record.KeyID
	}
	return issuedAt, notBefore, expiresAt, keys, nil
}

func validateBundleV1(bundle BundleV1, now time.Time) (validatedBundleWindow, error) {
	var zero validatedBundleWindow
	if bundle.Schema != BundleSchemaV1 ||
		bundle.VerificationPolicyVersion != PolicyVersionV1 ||
		!validUUID(bundle.BundleID) {
		return zero, fail(FailureInput, ReasonSchemaInvalid)
	}
	issuedAt, issuedOK := parseTimeV1(bundle.IssuedAt)
	notBefore, notBeforeOK := parseTimeV1(bundle.NotBefore)
	expiresAt, expiresOK := parseTimeV1(bundle.ExpiresAt)
	if !issuedOK || !notBeforeOK || !expiresOK ||
		issuedAt.After(notBefore) || !expiresAt.After(notBefore) ||
		expiresAt.Sub(issuedAt) > maximumLifetimeV1 ||
		issuedAt.After(now.Add(maximumClockSkewV1)) ||
		notBefore.After(now.Add(maximumClockSkewV1)) ||
		!expiresAt.After(now.Add(minimumValidityV1)) {
		return zero, fail(FailureTimeNonce, ReasonTimeInvalid)
	}
	if !validNonceV1(bundle.Nonce) {
		return zero, fail(FailureTimeNonce, ReasonNonceInvalid)
	}
	activationValidFrom, activationFromOK := parseTimeV1(bundle.Activation.ValidFrom)
	activationValidUntil, activationUntilOK := parseTimeV1(bundle.Activation.ValidUntil)
	if !validUUID(bundle.Activation.RequestID) ||
		!validUUID(bundle.Activation.AttestationID) ||
		!validNonzeroSHA256(bundle.Activation.RequestFingerprintSHA256) ||
		!validNonzeroSHA256(bundle.Activation.ActivationEvidenceSHA256) ||
		!validNonzeroSHA256(bundle.Activation.SecurityApprovalEvidenceSHA256) ||
		!validNonzeroSHA256(bundle.Activation.OperationsApprovalEvidenceSHA256) ||
		bundle.Activation.SecurityApprovalEvidenceSHA256 ==
			bundle.Activation.OperationsApprovalEvidenceSHA256 ||
		bundle.Activation.RequiredIndependentGroups != 2 ||
		!activationFromOK || !activationUntilOK ||
		!activationValidUntil.After(activationValidFrom) ||
		activationValidFrom.After(notBefore) ||
		activationValidUntil.Before(expiresAt) ||
		!activationValidUntil.After(now.Add(minimumValidityV1)) {
		return zero, fail(FailureTimeNonce, ReasonTimeInvalid)
	}
	if bundle.Sources[0].Slot != "A" || bundle.Sources[1].Slot != "B" {
		return zero, fail(FailureInput, ReasonSchemaInvalid)
	}
	var latestDNSObservedAt time.Time
	for index := range bundle.Sources {
		if err := validateSourceV1(
			bundle.Sources[index],
			issuedAt,
			notBefore,
			expiresAt,
			now,
		); err != nil {
			return zero, err
		}
		if bundle.Sources[index].EvidenceNonce == bundle.Nonce {
			return zero, fail(FailureTimeNonce, ReasonNonceInvalid)
		}
		observedAt, ok := parseTimeV1(bundle.Sources[index].DNS.ObservedAt)
		if !ok {
			return zero, fail(FailureTimeNonce, ReasonTimeInvalid)
		}
		if observedAt.After(latestDNSObservedAt) {
			latestDNSObservedAt = observedAt
		}
	}
	if err := validateSourceIndependenceV1(bundle.Sources[0], bundle.Sources[1]); err != nil {
		return zero, err
	}
	return validatedBundleWindow{
		issuedAt:             issuedAt,
		notBefore:            notBefore,
		expiresAt:            expiresAt,
		activationValidFrom:  activationValidFrom,
		activationValidUntil: activationValidUntil,
		latestDNSObservedAt:  latestDNSObservedAt,
	}, nil
}

func validateSourceV1(
	source SourceV1,
	bundleIssuedAt time.Time,
	bundleNotBefore time.Time,
	bundleExpiresAt time.Time,
	now time.Time,
) error {
	if (source.Slot != "A" && source.Slot != "B") ||
		!validUUID(source.ProviderGroupID) || source.ProviderGroupConfigVersion < 1 ||
		!validUUID(source.ProviderManifestID) || source.ProviderManifestVersion < 1 ||
		!validNonzeroSHA256(source.ProviderManifestSHA256) ||
		!validUUID(source.ProviderID) || !validUUID(source.EndpointID) ||
		!validUUID(source.CollectorBindingID) ||
		!principalV1.MatchString(source.DatabasePrincipal) ||
		!validNonzeroSHA256(source.CredentialFingerprintSHA256) ||
		!validNonceV1(source.EvidenceNonce) ||
		!validEndpointOrigin(source.EndpointOrigin, source.DNS.Hostname) {
		return fail(FailureInput, ReasonSchemaInvalid)
	}
	evidenceIssuedAt, issuedOK := parseTimeV1(source.EvidenceIssuedAt)
	evidenceNotBefore, notBeforeOK := parseTimeV1(source.EvidenceNotBefore)
	evidenceExpiresAt, expiresOK := parseTimeV1(source.EvidenceExpiresAt)
	if !issuedOK || !notBeforeOK || !expiresOK ||
		evidenceIssuedAt.After(evidenceNotBefore) ||
		!evidenceExpiresAt.After(evidenceNotBefore) ||
		evidenceExpiresAt.Sub(evidenceIssuedAt) > maximumEvidenceAgeV1 ||
		evidenceIssuedAt.Before(now.Add(-maximumEvidenceAgeV1)) ||
		evidenceIssuedAt.After(now.Add(maximumClockSkewV1)) ||
		evidenceIssuedAt.After(bundleIssuedAt.Add(maximumClockSkewV1)) ||
		evidenceNotBefore.After(now.Add(maximumClockSkewV1)) ||
		evidenceNotBefore.After(bundleNotBefore) ||
		evidenceExpiresAt.Before(bundleExpiresAt) ||
		!evidenceExpiresAt.After(now.Add(minimumValidityV1)) {
		return fail(FailureTimeNonce, ReasonTimeInvalid)
	}
	if !validControlIdentifier(source.LegalEntity.EntityID) ||
		!validControlIdentifier(source.LegalEntity.Jurisdiction) ||
		!validControlIdentifier(source.LegalEntity.ControllingEntityID) ||
		!validControlIdentifier(source.LegalEntity.EvidenceIssuerID) ||
		!validNonzeroSHA256(source.LegalEntity.EvidenceSHA256) ||
		!validControlIdentifier(source.Network.NetworkOwnerID) ||
		!validControlIdentifier(source.Network.Region) ||
		!validControlIdentifier(source.Network.OutboundEgressID) ||
		source.Network.OriginASN == 0 ||
		!validNonzeroSHA256(source.Network.EvidenceSHA256) ||
		!validControlIdentifier(source.CloudControl.ProviderName) ||
		!validControlIdentifier(source.CloudControl.AccountOrTenantControlID) ||
		!validControlIdentifier(source.CloudControl.ControllingAdminID) ||
		!validNonzeroSHA256(source.CloudControl.EvidenceSHA256) ||
		!validControlIdentifier(source.Backend.ImplementationID) ||
		!validControlIdentifier(source.Backend.DeploymentID) ||
		!validControlIdentifier(source.Backend.ClusterOrControlPlaneID) ||
		!validNonzeroSHA256(source.Backend.EvidenceSHA256) ||
		!validControlIdentifier(source.SubscriptionControl.APISubscriptionID) ||
		!validControlIdentifier(source.SubscriptionControl.CredentialAdministratorID) ||
		!validControlIdentifier(source.SubscriptionControl.BillingControlID) ||
		!validNonzeroSHA256(source.SubscriptionControl.EvidenceSHA256) ||
		!validControlIdentifier(source.CollectorControl.CollectorHostID) ||
		!validControlIdentifier(source.CollectorControl.DeploymentControllerID) ||
		!validControlIdentifier(source.CollectorControl.ReleaseDeploymentID) ||
		!validNonzeroSHA256(source.CollectorControl.ReleaseImageSHA256) ||
		!validControlIdentifier(source.CollectorControl.InfrastructureControlID) ||
		!validNonzeroSHA256(source.CollectorControl.DeploymentControlSHA256) ||
		!validNonzeroSHA256(source.CollectorControl.EvidenceSHA256) {
		return fail(FailureInput, ReasonSchemaInvalid)
	}
	if err := validateDNSV1(source.DNS, source.Network.PublicIPPrefixes, bundleIssuedAt, now); err != nil {
		return err
	}
	return nil
}

func validateSourceIndependenceV1(left, right SourceV1) error {
	identities := [][2]string{
		{left.ProviderGroupID, right.ProviderGroupID},
		{left.ProviderManifestID, right.ProviderManifestID},
		{left.ProviderManifestSHA256, right.ProviderManifestSHA256},
		{left.ProviderID, right.ProviderID},
		{left.EndpointID, right.EndpointID},
		{left.EndpointOrigin, right.EndpointOrigin},
		{left.CollectorBindingID, right.CollectorBindingID},
		{left.DatabasePrincipal, right.DatabasePrincipal},
		{left.CredentialFingerprintSHA256, right.CredentialFingerprintSHA256},
		{left.EvidenceNonce, right.EvidenceNonce},
		{left.DNS.EvidenceSHA256, right.DNS.EvidenceSHA256},
		{left.LegalEntity.EntityID, right.LegalEntity.EntityID},
		{left.LegalEntity.ControllingEntityID, right.LegalEntity.ControllingEntityID},
		{left.LegalEntity.EvidenceSHA256, right.LegalEntity.EvidenceSHA256},
		{left.Network.NetworkOwnerID, right.Network.NetworkOwnerID},
		{left.Network.Region, right.Network.Region},
		{left.Network.OutboundEgressID, right.Network.OutboundEgressID},
		{left.Network.EvidenceSHA256, right.Network.EvidenceSHA256},
		{left.CloudControl.AccountOrTenantControlID, right.CloudControl.AccountOrTenantControlID},
		{left.CloudControl.ControllingAdminID, right.CloudControl.ControllingAdminID},
		{left.CloudControl.EvidenceSHA256, right.CloudControl.EvidenceSHA256},
		{left.Backend.DeploymentID, right.Backend.DeploymentID},
		{left.Backend.ClusterOrControlPlaneID, right.Backend.ClusterOrControlPlaneID},
		{left.Backend.EvidenceSHA256, right.Backend.EvidenceSHA256},
		{left.SubscriptionControl.APISubscriptionID, right.SubscriptionControl.APISubscriptionID},
		{left.SubscriptionControl.CredentialAdministratorID, right.SubscriptionControl.CredentialAdministratorID},
		{left.SubscriptionControl.BillingControlID, right.SubscriptionControl.BillingControlID},
		{left.SubscriptionControl.EvidenceSHA256, right.SubscriptionControl.EvidenceSHA256},
		{left.CollectorControl.CollectorHostID, right.CollectorControl.CollectorHostID},
		{left.CollectorControl.DeploymentControllerID, right.CollectorControl.DeploymentControllerID},
		{left.CollectorControl.ReleaseDeploymentID, right.CollectorControl.ReleaseDeploymentID},
		{left.CollectorControl.InfrastructureControlID, right.CollectorControl.InfrastructureControlID},
		{left.CollectorControl.DeploymentControlSHA256, right.CollectorControl.DeploymentControlSHA256},
		{left.CollectorControl.EvidenceSHA256, right.CollectorControl.EvidenceSHA256},
	}
	for _, pair := range identities {
		if pair[0] == pair[1] {
			return fail(FailureIndependence, ReasonControlCollision)
		}
	}
	if left.Network.OriginASN == right.Network.OriginASN ||
		stringSetsOverlap(left.DNS.CNAMEChain, right.DNS.CNAMEChain) ||
		prefixSetsOverlap(left.Network.PublicIPPrefixes, right.Network.PublicIPPrefixes) {
		return fail(FailureIndependence, ReasonControlCollision)
	}
	return nil
}

func validateReceiptV1(receipt ReceiptV1) error {
	if receipt.Schema != ReceiptSchemaV1 ||
		receipt.VerificationPolicyVersion != PolicyVersionV1 ||
		!validUUID(receipt.BundleID) ||
		!validUUID(receipt.ActivationRequestID) ||
		!validUUID(receipt.ActivationAttestationID) ||
		!validNonzeroSHA256(receipt.BundleSHA256) ||
		!validNonzeroSHA256(receipt.ActivationRequestFingerprintSHA256) ||
		!validNonzeroSHA256(receipt.ActivationEvidenceSHA256) ||
		!validNonzeroSHA256(receipt.SecurityApprovalEvidenceSHA256) ||
		!validNonzeroSHA256(receipt.OperationsApprovalEvidenceSHA256) ||
		!validNonzeroSHA256(receipt.SourceSetSHA256) ||
		!validNonzeroSHA256(receipt.TrustStoreSHA256) ||
		!validNonzeroSHA256(receipt.VerifierBuildSHA256) ||
		!validNonzeroSHA256(receipt.ReceiptSHA256) ||
		receipt.Reviewers[0].ReviewerDuty != "SECURITY" ||
		receipt.Reviewers[1].ReviewerDuty != "OPERATIONS" {
		return fail(FailureInput, ReasonSchemaInvalid)
	}
	issuedAt, issuedOK := parseTimeV1(receipt.IssuedAt)
	verifiedAt, verifiedOK := parseTimeV1(receipt.VerifiedAt)
	validFrom, fromOK := parseTimeV1(receipt.ValidFrom)
	validUntil, untilOK := parseTimeV1(receipt.ValidUntil)
	if !issuedOK || !verifiedOK || !fromOK || !untilOK ||
		!issuedAt.Equal(verifiedAt) || validFrom.Before(verifiedAt) ||
		validFrom.After(verifiedAt.Add(maximumClockSkewV1)) ||
		validUntil.After(verifiedAt.Add(receiptLifetimeV1)) ||
		!validUntil.After(validFrom.Add(minimumValidityV1)) ||
		!validReceiptReviewer(receipt.Reviewers[0]) ||
		!validReceiptReviewer(receipt.Reviewers[1]) ||
		receipt.Reviewers[0].ReviewerID == receipt.Reviewers[1].ReviewerID ||
		receipt.Reviewers[0].ReviewerTrustRootID == receipt.Reviewers[1].ReviewerTrustRootID ||
		receipt.Reviewers[0].KeyID == receipt.Reviewers[1].KeyID ||
		receipt.Reviewers[0].SignatureSHA256 == receipt.Reviewers[1].SignatureSHA256 ||
		receipt.Reviewers[0].SignatureEnvelopeSHA256 == receipt.Reviewers[1].SignatureEnvelopeSHA256 ||
		receipt.SecurityApprovalEvidenceSHA256 == receipt.OperationsApprovalEvidenceSHA256 {
		return fail(FailureInput, ReasonSchemaInvalid)
	}
	if !validNonceV1(receipt.Nonce) {
		return fail(FailureInput, ReasonNonceInvalid)
	}
	expected, err := receiptDigestV1(receipt)
	if err != nil || !constantStringEqual(expected, receipt.ReceiptSHA256) {
		return fail(FailureInput, ReasonSchemaInvalid)
	}
	return nil
}

func validReceiptReviewer(reviewer ReceiptReviewerV1) bool {
	return (reviewer.ReviewerDuty == "SECURITY" || reviewer.ReviewerDuty == "OPERATIONS") &&
		validControlIdentifier(reviewer.ReviewerID) &&
		validControlIdentifier(reviewer.ReviewerTrustRootID) &&
		validKeyID(reviewer.KeyID) &&
		validNonzeroSHA256(reviewer.SignatureSHA256) &&
		validNonzeroSHA256(reviewer.SignatureEnvelopeSHA256)
}

func parseTimeV1(value string) (time.Time, bool) {
	parsed, err := time.Parse(timestampLayoutV1, value)
	return parsed, err == nil && formatTimeV1(parsed) == value
}

func formatTimeV1(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format(timestampLayoutV1)
}

func validUUID(value string) bool {
	return uuidV1.MatchString(value)
}

func validControlIdentifier(value string) bool {
	return len(value) <= 128 && value == strings.ToLower(value) &&
		controlIdentifierV1.MatchString(value)
}

func validKeyID(value string) bool {
	return len(value) <= 128 && value == strings.ToLower(value) && keyIDV1.MatchString(value)
}

func validNonzeroSHA256(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && nonzeroBytes(decoded)
}

func nonzeroBytes(value []byte) bool {
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined != 0
}

func validNonceV1(value string) bool {
	decoded, err := rawURLBase64V1.DecodeString(value)
	return err == nil && len(decoded) == 32 && nonzeroBytes(decoded) &&
		rawURLBase64V1.EncodeToString(decoded) == value
}

func stringSetsOverlap(left, right []string) bool {
	values := make(map[string]struct{}, len(left))
	for _, value := range left {
		values[value] = struct{}{}
	}
	for _, value := range right {
		if _, exists := values[value]; exists {
			return true
		}
	}
	return false
}

func sortedUniqueStrings(values []string) bool {
	return sort.StringsAreSorted(values) &&
		!hasAdjacentDuplicate(values)
}

func hasAdjacentDuplicate(values []string) bool {
	for index := 1; index < len(values); index++ {
		if values[index-1] == values[index] {
			return true
		}
	}
	return false
}
