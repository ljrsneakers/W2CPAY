package finalityadmission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

const (
	maximumClockSkewV1   = 2 * time.Minute
	maximumDNSAgeV1      = 15 * time.Minute
	maximumEvidenceAgeV1 = 24 * time.Hour
	minimumValidityV1    = 30 * time.Second
	maximumLifetimeV1    = 24 * time.Hour
	receiptLifetimeV1    = 10 * time.Minute
)

type trustedReviewerKey struct {
	record    ReviewerKeyV1
	publicKey ed25519.PublicKey
	notBefore time.Time
	expiresAt time.Time
}

// Verifier is an immutable, offline verifier. It owns no network client,
// database handle, replay journal, or payment capability.
type Verifier struct {
	trustStore       TrustStoreV1
	trustStoreSHA256 string
	verifierBuildSHA string
	issuedAt         time.Time
	notBefore        time.Time
	expiresAt        time.Time
	keys             map[string]trustedReviewerKey
}

// NewVerifier validates and freezes the candidate trust-store bytes. The two
// Config digests are expected pins supplied by the isolated runner; this API
// does not claim that the runner itself is a production trust root.
func NewVerifier(canonicalTrustStoreJSON []byte, config Config) (*Verifier, error) {
	if !validNonzeroSHA256(config.PinnedTrustStoreSHA256) ||
		!validNonzeroSHA256(config.VerifierBuildSHA256) {
		return nil, fail(FailureTrustedPolicy, ReasonTrustedConfigInvalid)
	}
	trustStore, err := ParseCanonicalTrustStoreV1(canonicalTrustStoreJSON)
	if err != nil {
		return nil, fail(FailureTrustedPolicy, ReasonCanonicalInvalid)
	}
	digest := sha256.Sum256(canonicalTrustStoreJSON)
	actualDigest := hex.EncodeToString(digest[:])
	if !constantStringEqual(actualDigest, config.PinnedTrustStoreSHA256) {
		return nil, fail(FailureTrustedPolicy, ReasonTrustStorePinMismatch)
	}
	issuedAt, notBefore, expiresAt, keys, err := validateTrustStoreV1(trustStore)
	if err != nil {
		return nil, err
	}
	return &Verifier{
		trustStore:       trustStore,
		trustStoreSHA256: actualDigest,
		verifierBuildSHA: config.VerifierBuildSHA256,
		issuedAt:         issuedAt,
		notBefore:        notBefore,
		expiresAt:        expiresAt,
		keys:             keys,
	}, nil
}

type verifiedEnvelope struct {
	envelope     SignatureEnvelopeV1
	envelopeSHA  string
	signatureSHA string
	signature    []byte
	key          trustedReviewerKey
	signedAt     time.Time
}

type signatureMetadataV1 struct {
	Schema                    string `json:"schema"`
	VerificationPolicyVersion uint64 `json:"verification_policy_version"`
	BundleSHA256              string `json:"bundle_sha256"`
	ReviewerID                string `json:"reviewer_id"`
	ReviewerDuty              string `json:"reviewer_duty"`
	ReviewerTrustRootID       string `json:"reviewer_trust_root_id"`
	KeyID                     string `json:"key_id"`
	Algorithm                 string `json:"algorithm"`
	SignedAt                  string `json:"signed_at"`
}

// Verify validates one exact canonical bundle and two detached reviewer
// signatures. Every failure returns a zero ReceiptV1.
func (verifier *Verifier) Verify(
	ctx context.Context,
	now time.Time,
	canonicalBundleJSON []byte,
	canonicalSignatureAJSON []byte,
	canonicalSignatureBJSON []byte,
) (ReceiptV1, error) {
	if verifier == nil || ctx == nil || now.IsZero() {
		return ReceiptV1{}, fail(FailureInternal, ReasonContextUnavailable)
	}
	if err := ctx.Err(); err != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContextUnavailable)
	}
	now = now.UTC()
	if !validVerifierAt(verifier, now) {
		return ReceiptV1{}, fail(FailureSignature, ReasonReviewerInvalid)
	}

	bundle, err := ParseCanonicalBundleV1(canonicalBundleJSON)
	if err != nil {
		return ReceiptV1{}, err
	}
	bundleWindow, err := validateBundleV1(bundle, now)
	if err != nil {
		return ReceiptV1{}, err
	}
	if err := ctx.Err(); err != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContextUnavailable)
	}

	bundleDigest := sha256.Sum256(canonicalBundleJSON)
	bundleSHA := hex.EncodeToString(bundleDigest[:])

	first, err := verifier.verifyEnvelope(
		canonicalSignatureAJSON,
		bundleSHA,
		bundleDigest,
		bundleWindow,
		now,
	)
	if err != nil {
		return ReceiptV1{}, err
	}
	second, err := verifier.verifyEnvelope(
		canonicalSignatureBJSON,
		bundleSHA,
		bundleDigest,
		bundleWindow,
		now,
	)
	if err != nil {
		return ReceiptV1{}, err
	}
	if err := validateReviewerPairV1(first, second); err != nil {
		return ReceiptV1{}, err
	}
	if err := ctx.Err(); err != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContextUnavailable)
	}

	envelopes := []verifiedEnvelope{first, second}
	sort.Slice(envelopes, func(i, j int) bool {
		return dutyOrder(envelopes[i].envelope.ReviewerDuty) <
			dutyOrder(envelopes[j].envelope.ReviewerDuty)
	})

	validFrom := maximumTime(
		now,
		bundleWindow.notBefore,
		bundleWindow.activationValidFrom,
		bundleWindow.latestDNSObservedAt,
		verifier.notBefore,
		envelopes[0].key.notBefore,
		envelopes[1].key.notBefore,
		envelopes[0].signedAt,
		envelopes[1].signedAt,
	)
	validUntil := minimumTime(
		now.Add(receiptLifetimeV1),
		bundleWindow.expiresAt,
		bundleWindow.activationValidUntil,
		verifier.expiresAt,
		envelopes[0].key.expiresAt,
		envelopes[1].key.expiresAt,
	)
	if !validUntil.After(validFrom.Add(minimumValidityV1)) {
		return ReceiptV1{}, fail(FailureTimeNonce, ReasonTimeInvalid)
	}

	sourceSetSHA, err := sourceSetDigestV1(bundle.Sources)
	if err != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContextUnavailable)
	}
	receipt := ReceiptV1{
		Schema:                             ReceiptSchemaV1,
		VerificationPolicyVersion:          PolicyVersionV1,
		BundleSHA256:                       bundleSHA,
		BundleID:                           bundle.BundleID,
		ActivationRequestID:                bundle.Activation.RequestID,
		ActivationRequestFingerprintSHA256: bundle.Activation.RequestFingerprintSHA256,
		ActivationAttestationID:            bundle.Activation.AttestationID,
		ActivationEvidenceSHA256:           bundle.Activation.ActivationEvidenceSHA256,
		SecurityApprovalEvidenceSHA256:     bundle.Activation.SecurityApprovalEvidenceSHA256,
		OperationsApprovalEvidenceSHA256:   bundle.Activation.OperationsApprovalEvidenceSHA256,
		SourceSetSHA256:                    sourceSetSHA,
		TrustStoreSHA256:                   verifier.trustStoreSHA256,
		VerifierBuildSHA256:                verifier.verifierBuildSHA,
		IssuedAt:                           formatTimeV1(now),
		VerifiedAt:                         formatTimeV1(now),
		ValidFrom:                          formatTimeV1(validFrom),
		ValidUntil:                         formatTimeV1(validUntil),
		Nonce:                              bundle.Nonce,
	}
	for index := range envelopes {
		envelope := envelopes[index]
		receipt.Reviewers[index] = ReceiptReviewerV1{
			ReviewerDuty:            envelope.envelope.ReviewerDuty,
			ReviewerID:              envelope.envelope.ReviewerID,
			ReviewerTrustRootID:     envelope.envelope.ReviewerTrustRootID,
			KeyID:                   envelope.envelope.KeyID,
			SignatureSHA256:         envelope.signatureSHA,
			SignatureEnvelopeSHA256: envelope.envelopeSHA,
		}
	}
	receiptDigest, err := receiptDigestV1(receipt)
	if err != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContextUnavailable)
	}
	receipt.ReceiptSHA256 = receiptDigest
	if err := validateReceiptV1(receipt); err != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContextUnavailable)
	}
	return receipt, nil
}

func (verifier *Verifier) verifyEnvelope(
	raw []byte,
	bundleSHA string,
	bundleDigest [sha256.Size]byte,
	window validatedBundleWindow,
	now time.Time,
) (verifiedEnvelope, error) {
	envelope, err := ParseCanonicalSignatureEnvelopeV1(raw)
	if err != nil {
		return verifiedEnvelope{}, err
	}
	if envelope.Schema != SignatureEnvelopeSchemaV1 ||
		envelope.VerificationPolicyVersion != PolicyVersionV1 ||
		envelope.Algorithm != SignatureAlgorithmV1 ||
		!constantStringEqual(envelope.BundleSHA256, bundleSHA) ||
		!validControlIdentifier(envelope.ReviewerID) ||
		!validControlIdentifier(envelope.ReviewerTrustRootID) ||
		!validKeyID(envelope.KeyID) ||
		(envelope.ReviewerDuty != "SECURITY" && envelope.ReviewerDuty != "OPERATIONS") {
		return verifiedEnvelope{}, fail(FailureSignature, ReasonSignatureInvalid)
	}
	key, ok := verifier.keys[envelope.KeyID]
	if !ok || key.record.State != "ACTIVE" ||
		key.record.Algorithm != SignatureAlgorithmV1 ||
		key.record.ReviewerID != envelope.ReviewerID ||
		key.record.ReviewerDuty != envelope.ReviewerDuty ||
		key.record.ReviewerTrustRootID != envelope.ReviewerTrustRootID {
		return verifiedEnvelope{}, fail(FailureSignature, ReasonReviewerInvalid)
	}
	signedAt, ok := parseTimeV1(envelope.SignedAt)
	if !ok || signedAt.Before(window.issuedAt) ||
		signedAt.Before(window.notBefore) ||
		signedAt.Before(window.latestDNSObservedAt.Add(-maximumClockSkewV1)) ||
		signedAt.After(now.Add(maximumClockSkewV1)) ||
		!signedAt.Before(window.expiresAt) ||
		signedAt.Before(key.notBefore) || !signedAt.Before(key.expiresAt) ||
		now.Before(key.notBefore.Add(-maximumClockSkewV1)) ||
		!key.expiresAt.After(now.Add(minimumValidityV1)) {
		return verifiedEnvelope{}, fail(FailureSignature, ReasonReviewerInvalid)
	}
	message, messageErr := signatureMessageV1(envelope, bundleDigest)
	if messageErr != nil {
		return verifiedEnvelope{}, fail(FailureInternal, ReasonContextUnavailable)
	}
	signature, decodeErr := rawURLBase64V1.DecodeString(envelope.Signature)
	if decodeErr != nil || len(signature) != ed25519.SignatureSize ||
		!nonzeroBytes(signature) ||
		rawURLBase64V1.EncodeToString(signature) != envelope.Signature ||
		!ed25519.Verify(key.publicKey, message, signature) {
		return verifiedEnvelope{}, fail(FailureSignature, ReasonSignatureInvalid)
	}
	envelopeDigest := sha256.Sum256(raw)
	signatureDigest := sha256.Sum256(signature)
	return verifiedEnvelope{
		envelope:     envelope,
		envelopeSHA:  hex.EncodeToString(envelopeDigest[:]),
		signatureSHA: hex.EncodeToString(signatureDigest[:]),
		signature:    signature,
		key:          key,
		signedAt:     signedAt,
	}, nil
}

func signatureMessageV1(
	envelope SignatureEnvelopeV1,
	bundleDigest [sha256.Size]byte,
) ([]byte, error) {
	metadata := signatureMetadataV1{
		Schema:                    envelope.Schema,
		VerificationPolicyVersion: envelope.VerificationPolicyVersion,
		BundleSHA256:              envelope.BundleSHA256,
		ReviewerID:                envelope.ReviewerID,
		ReviewerDuty:              envelope.ReviewerDuty,
		ReviewerTrustRootID:       envelope.ReviewerTrustRootID,
		KeyID:                     envelope.KeyID,
		Algorithm:                 envelope.Algorithm,
		SignedAt:                  envelope.SignedAt,
	}
	canonicalMetadata, err := json.Marshal(metadata)
	if err != nil {
		return nil, err
	}
	metadataDigest := sha256.Sum256(canonicalMetadata)
	message := make([]byte, 0, len(SignatureDomainV1)+2+2*sha256.Size)
	message = append(message, SignatureDomainV1...)
	message = append(message, 0)
	message = append(message, bundleDigest[:]...)
	message = append(message, 0)
	message = append(message, metadataDigest[:]...)
	return message, nil
}

func validateReviewerPairV1(first, second verifiedEnvelope) error {
	if first.envelope.KeyID == second.envelope.KeyID ||
		first.envelope.ReviewerID == second.envelope.ReviewerID ||
		first.envelope.ReviewerDuty == second.envelope.ReviewerDuty ||
		first.envelope.ReviewerTrustRootID == second.envelope.ReviewerTrustRootID ||
		first.signatureSHA == second.signatureSHA ||
		bytes.Equal(first.key.publicKey, second.key.publicKey) ||
		!((first.envelope.ReviewerDuty == "SECURITY" && second.envelope.ReviewerDuty == "OPERATIONS") ||
			(first.envelope.ReviewerDuty == "OPERATIONS" && second.envelope.ReviewerDuty == "SECURITY")) {
		return fail(FailureSignature, ReasonReviewerInvalid)
	}
	return nil
}

func validVerifierAt(verifier *Verifier, now time.Time) bool {
	return !now.Before(verifier.notBefore.Add(-maximumClockSkewV1)) &&
		verifier.expiresAt.After(now.Add(minimumValidityV1)) &&
		!verifier.issuedAt.After(now.Add(maximumClockSkewV1))
}

func sourceSetDigestV1(sources [2]SourceV1) (string, error) {
	raw, err := json.Marshal(sources)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	hash.Write([]byte("W2CPAY_FINALITY_SOURCE_SET_V1"))
	hash.Write([]byte{0})
	hash.Write(raw)
	return hex.EncodeToString(hash.Sum(nil)), nil
}

type receiptDigestPayloadV1 struct {
	Schema                             string               `json:"schema"`
	VerificationPolicyVersion          uint64               `json:"verification_policy_version"`
	BundleSHA256                       string               `json:"bundle_sha256"`
	BundleID                           string               `json:"bundle_id"`
	ActivationRequestID                string               `json:"activation_request_id"`
	ActivationRequestFingerprintSHA256 string               `json:"activation_request_fingerprint_sha256"`
	ActivationAttestationID            string               `json:"activation_attestation_id"`
	ActivationEvidenceSHA256           string               `json:"activation_evidence_sha256"`
	SecurityApprovalEvidenceSHA256     string               `json:"security_approval_evidence_sha256"`
	OperationsApprovalEvidenceSHA256   string               `json:"operations_approval_evidence_sha256"`
	SourceSetSHA256                    string               `json:"source_set_sha256"`
	Reviewers                          [2]ReceiptReviewerV1 `json:"reviewers"`
	TrustStoreSHA256                   string               `json:"trust_store_sha256"`
	VerifierBuildSHA256                string               `json:"verifier_build_sha256"`
	IssuedAt                           string               `json:"issued_at"`
	VerifiedAt                         string               `json:"verified_at"`
	ValidFrom                          string               `json:"valid_from"`
	ValidUntil                         string               `json:"valid_until"`
	Nonce                              string               `json:"nonce"`
}

func receiptDigestV1(receipt ReceiptV1) (string, error) {
	payload := receiptDigestPayloadV1{
		Schema:                             receipt.Schema,
		VerificationPolicyVersion:          receipt.VerificationPolicyVersion,
		BundleSHA256:                       receipt.BundleSHA256,
		BundleID:                           receipt.BundleID,
		ActivationRequestID:                receipt.ActivationRequestID,
		ActivationRequestFingerprintSHA256: receipt.ActivationRequestFingerprintSHA256,
		ActivationAttestationID:            receipt.ActivationAttestationID,
		ActivationEvidenceSHA256:           receipt.ActivationEvidenceSHA256,
		SecurityApprovalEvidenceSHA256:     receipt.SecurityApprovalEvidenceSHA256,
		OperationsApprovalEvidenceSHA256:   receipt.OperationsApprovalEvidenceSHA256,
		SourceSetSHA256:                    receipt.SourceSetSHA256,
		Reviewers:                          receipt.Reviewers,
		TrustStoreSHA256:                   receipt.TrustStoreSHA256,
		VerifierBuildSHA256:                receipt.VerifierBuildSHA256,
		IssuedAt:                           receipt.IssuedAt,
		VerifiedAt:                         receipt.VerifiedAt,
		ValidFrom:                          receipt.ValidFrom,
		ValidUntil:                         receipt.ValidUntil,
		Nonce:                              receipt.Nonce,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	hash.Write([]byte(ReceiptDomainV1))
	hash.Write([]byte{0})
	hash.Write(raw)
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func dutyOrder(duty string) int {
	if duty == "SECURITY" {
		return 0
	}
	return 1
}

func maximumTime(values ...time.Time) time.Time {
	result := values[0]
	for _, value := range values[1:] {
		if value.After(result) {
			result = value
		}
	}
	return result
}

func minimumTime(values ...time.Time) time.Time {
	result := values[0]
	for _, value := range values[1:] {
		if value.Before(result) {
			result = value
		}
	}
	return result
}

func constantStringEqual(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
