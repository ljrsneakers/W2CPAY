package finalityruntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitycontrol"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitysecondobserver"
)

const timestampLayout = "2006-01-02T15:04:05.000000Z"

var controlID = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,127}$`)
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type verifiedKey struct {
	value                AttestorKeyV1
	publicKey            ed25519.PublicKey
	notBefore, expiresAt time.Time
}
type Verifier struct {
	trustStore                    TrustStoreV1
	trustStoreSHA256, buildSHA256 string
	keys                          map[string]verifiedKey
	notBefore, expiresAt          time.Time
}
type verifiedEvidence struct {
	value                            EvidenceV1
	statementSHA256, signatureSHA256 string
	notBefore, expiresAt, observedAt time.Time
}

// Verify binds two signed runtime statements to all currently available
// predecessor receipts. The returned receipt is an isolated integrity record,
// never a payment or production-admission decision.
func (verifier *Verifier) Verify(ctx context.Context, now time.Time, canonicalBundle, canonicalStage2B1, canonicalStage2B1B, canonicalStage2B2A []byte, statements [2][]byte) (receipt ReceiptV1, err error) {
	defer func() {
		if recover() != nil {
			receipt = ReceiptV1{}
			err = fail(FailureInternal, ReasonContext)
		}
	}()
	if verifier == nil || ctx == nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	}
	select {
	case <-ctx.Done():
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	default:
	}
	now = now.UTC().Truncate(time.Microsecond)
	if now.Before(verifier.notBefore) || !now.Before(verifier.expiresAt) {
		return ReceiptV1{}, fail(FailureTrust, ReasonTime)
	}
	bundle, bundleErr := finalityadmission.ParseCanonicalBundleV1(canonicalBundle)
	networkReceipt, networkErr := finalitynetwork.ParseCanonicalReceiptV1(canonicalStage2B1)
	secondReceipt, secondErr := finalitysecondobserver.ParseCanonicalReceiptV1(canonicalStage2B1B)
	controlReceipt, controlErr := finalitycontrol.ParseCanonicalReceiptV1(canonicalStage2B2A)
	bundleSHA := shaHex(canonicalBundle)
	if bundleErr != nil || networkErr != nil || secondErr != nil || controlErr != nil || networkReceipt.Stage1BundleSHA256 != bundleSHA || networkReceipt.Stage1Nonce != bundle.Nonce || secondReceipt.Stage1BundleSHA256 != bundleSHA || secondReceipt.Stage1Nonce != bundle.Nonce || secondReceipt.Stage2B1ReceiptSHA256 != networkReceipt.ReceiptSHA256 || controlReceipt.Stage1BundleSHA256 != bundleSHA || controlReceipt.Stage1Nonce != bundle.Nonce || controlReceipt.Stage2B1ReceiptSHA256 != networkReceipt.ReceiptSHA256 {
		return ReceiptV1{}, fail(FailurePredecessor, ReasonBinding)
	}
	for _, untilText := range []string{networkReceipt.ValidUntil, secondReceipt.ValidUntil, controlReceipt.ValidUntil} {
		until, ok := parseTime(untilText)
		if !ok || !until.After(now.Add(30*time.Second)) {
			return ReceiptV1{}, fail(FailurePredecessor, ReasonTime)
		}
	}
	for index := 0; index < 2; index++ {
		slot := "A"
		if index == 1 {
			slot = "B"
		}
		if networkReceipt.Sources[index].Slot != slot || secondReceipt.Sources[index].Slot != slot || controlReceipt.Sources[index].Slot != slot || networkReceipt.Sources[index].EndpointID != bundle.Sources[index].EndpointID || secondReceipt.Sources[index].EndpointID != bundle.Sources[index].EndpointID {
			return ReceiptV1{}, fail(FailurePredecessor, ReasonBinding)
		}
	}
	var verified [2]verifiedEvidence
	seenIDs, seenNonces := map[string]struct{}{}, map[string]struct{}{}
	for index, raw := range statements {
		value, parseErr := ParseCanonicalEvidenceV1(raw)
		expectedSlot := "A"
		if index == 1 {
			expectedSlot = "B"
		}
		if parseErr != nil || value.SourceSlot != expectedSlot {
			return ReceiptV1{}, fail(FailureCanonical, ReasonInput)
		}
		if _, exists := seenIDs[value.EvidenceID]; exists {
			return ReceiptV1{}, fail(FailureTimeNonce, ReasonNonce)
		}
		if _, exists := seenNonces[value.ChallengeNonce]; exists {
			return ReceiptV1{}, fail(FailureTimeNonce, ReasonNonce)
		}
		seenIDs[value.EvidenceID] = struct{}{}
		seenNonces[value.ChallengeNonce] = struct{}{}
		if !runtimeClaimsMatch(value, bundle.Sources[index], bundleSHA, networkReceipt.ReceiptSHA256, secondReceipt.ReceiptSHA256, controlReceipt.ReceiptSHA256) {
			return ReceiptV1{}, fail(FailureClaim, ReasonMismatch)
		}
		result, verifyErr := verifier.verifyEvidence(now, raw, value)
		if verifyErr != nil {
			return ReceiptV1{}, verifyErr
		}
		if !egressSeparatedFromEndpoints(value.ObservedEgressHostPrefix, networkReceipt, secondReceipt) {
			return ReceiptV1{}, fail(FailureClaim, ReasonMismatch)
		}
		verified[index] = result
	}
	if runtimeCollides(verified[0].value, verified[1].value) {
		return ReceiptV1{}, fail(FailureCollision, ReasonCollision)
	}
	validUntil := now.Add(2 * time.Minute)
	for _, untilText := range []string{networkReceipt.ValidUntil, secondReceipt.ValidUntil, controlReceipt.ValidUntil, verified[0].value.ExpiresAt, verified[1].value.ExpiresAt} {
		until, _ := parseTime(untilText)
		if until.Before(validUntil) {
			validUntil = until
		}
	}
	if !validUntil.After(now.Add(30 * time.Second)) {
		return ReceiptV1{}, fail(FailureTimeNonce, ReasonTime)
	}
	receipt = ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: PolicyVersionV1, Stage1BundleSHA256: bundleSHA, Stage2B1ReceiptSHA256: networkReceipt.ReceiptSHA256, Stage2B1BReceiptSHA256: secondReceipt.ReceiptSHA256, Stage2B2AReceiptSHA256: controlReceipt.ReceiptSHA256, Stage1Nonce: bundle.Nonce, TrustStoreSHA256: verifier.trustStoreSHA256, VerifierBuildSHA256: verifier.buildSHA256, CorrelatedReleaseImage: verified[0].value.ReleaseImageSHA256 == verified[1].value.ReleaseImageSHA256, CorrelatedCollectorBuild: verified[0].value.CollectorBuildSHA256 == verified[1].value.CollectorBuildSHA256, ObservedAt: formatTime(now), ValidFrom: formatTime(now), ValidUntil: formatTime(validUntil)}
	for index := range verified {
		receipt.Sources[index] = runtimeSourceReceipt(verified[index])
		digest, digestErr := sourceDigest(receipt.Sources[index])
		if digestErr != nil {
			return ReceiptV1{}, fail(FailureInternal, ReasonContext)
		}
		receipt.Sources[index].SourceSHA256 = digest
	}
	digest, digestErr := receiptDigest(receipt)
	if digestErr != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	}
	receipt.ReceiptSHA256 = digest
	return receipt, nil
}

func egressSeparatedFromEndpoints(egressText string, networkReceipt finalitynetwork.ReceiptV1, secondReceipt finalitysecondobserver.ReceiptV1) bool {
	egress, err := finalityadmission.ParsePublicHostPrefixV1(egressText)
	if err != nil {
		return false
	}
	for _, source := range networkReceipt.Sources {
		for _, item := range source.Prefixes {
			endpoint, parseErr := finalityadmission.ParsePublicHostPrefixV1(item.IPPrefix)
			if parseErr != nil || endpoint.Addr() == egress.Addr() {
				return false
			}
		}
	}
	for _, source := range secondReceipt.Sources {
		for _, item := range source.Prefixes {
			endpoint, parseErr := finalityadmission.ParsePublicHostPrefixV1(item.HostPrefix)
			if parseErr != nil || endpoint.Addr() == egress.Addr() {
				return false
			}
		}
	}
	return true
}

func runtimeClaimsMatch(value EvidenceV1, source finalityadmission.SourceV1, bundleSHA, networkSHA, secondSHA, controlSHA string) bool {
	return value.Stage1BundleSHA256 == bundleSHA && value.Stage2B1ReceiptSHA256 == networkSHA && value.Stage2B1BReceiptSHA256 == secondSHA && value.Stage2B2AReceiptSHA256 == controlSHA && value.ProviderGroupID == source.ProviderGroupID && value.ProviderManifestID == source.ProviderManifestID && value.ProviderManifestVersion == source.ProviderManifestVersion && value.EndpointID == source.EndpointID && value.CollectorBindingID == source.CollectorBindingID && value.CollectorHostID == source.CollectorControl.CollectorHostID && value.DeploymentControllerID == source.CollectorControl.DeploymentControllerID && value.ReleaseDeploymentID == source.CollectorControl.ReleaseDeploymentID && value.ReleaseImageSHA256 == source.CollectorControl.ReleaseImageSHA256 && value.InfrastructureControlID == source.CollectorControl.InfrastructureControlID && value.OutboundEgressID == source.Network.OutboundEgressID && value.SessionUser == source.DatabasePrincipal
}
func runtimeCollides(left, right EvidenceV1) bool {
	return left.CollectorHostID == right.CollectorHostID || left.DeploymentControllerID == right.DeploymentControllerID || left.ReleaseDeploymentID == right.ReleaseDeploymentID || left.InfrastructureControlID == right.InfrastructureControlID || left.RuntimeNamespaceID == right.RuntimeNamespaceID || left.OutboundEgressID == right.OutboundEgressID || left.ObservedEgressHostPrefix == right.ObservedEgressHostPrefix || left.PostgresClusterSystemIdentifier == right.PostgresClusterSystemIdentifier || (left.DatabaseOID == right.DatabaseOID && left.SessionUser == right.SessionUser) || (left.PostgresTLSServerSPKISHA256 == right.PostgresTLSServerSPKISHA256 && left.ServerAddress == right.ServerAddress) || (left.BackendPID == right.BackendPID && left.BackendStartedAt == right.BackendStartedAt) || left.FinalityAttestationID == right.FinalityAttestationID
}
func runtimeSourceReceipt(value verifiedEvidence) SourceReceiptV1 {
	item := value.value
	return SourceReceiptV1{SourceSlot: item.SourceSlot, EvidenceID: item.EvidenceID, AttestorID: item.AttestorID, AttestorTrustRootID: item.AttestorTrustRootID, KeyID: item.KeyID, ChallengeNonce: item.ChallengeNonce, CollectorHostID: item.CollectorHostID, DeploymentControllerID: item.DeploymentControllerID, ReleaseDeploymentID: item.ReleaseDeploymentID, ReleaseImageSHA256: item.ReleaseImageSHA256, CollectorBuildSHA256: item.CollectorBuildSHA256, InfrastructureControlID: item.InfrastructureControlID, RuntimeNamespaceID: item.RuntimeNamespaceID, OutboundEgressID: item.OutboundEgressID, ObservedEgressHostPrefix: item.ObservedEgressHostPrefix, EgressOriginASN: item.EgressOriginASN, EgressNetworkOwnerID: item.EgressNetworkOwnerID, PostgresClusterSystemIdentifier: item.PostgresClusterSystemIdentifier, DatabaseOID: item.DatabaseOID, SessionUser: item.SessionUser, BackendPID: item.BackendPID, BackendStartedAt: item.BackendStartedAt, PostgresTLSServerSPKISHA256: item.PostgresTLSServerSPKISHA256, ServerAddress: item.ServerAddress, ServerPort: item.ServerPort, FinalityAttestationID: item.FinalityAttestationID, ProviderObservationSHA256: item.ProviderObservationSHA256, StatementSHA256: value.statementSHA256, SignatureSHA256: value.signatureSHA256, ObservedAt: item.ObservedAt, ValidFrom: item.NotBefore, ValidUntil: item.ExpiresAt}
}

func NewVerifier(canonicalTrustStore []byte, config Config) (*Verifier, error) {
	store, err := ParseCanonicalTrustStoreV1(canonicalTrustStore)
	if err != nil || !validDigest(config.PinnedTrustStoreSHA256) || !validDigest(config.VerifierBuildSHA256) {
		return nil, fail(FailureTrust, ReasonInput)
	}
	actual := shaHex(canonicalTrustStore)
	if subtle.ConstantTimeCompare([]byte(actual), []byte(config.PinnedTrustStoreSHA256)) != 1 {
		return nil, fail(FailureTrust, ReasonBinding)
	}
	issued, ok1 := parseTime(store.IssuedAt)
	from, ok2 := parseTime(store.NotBefore)
	until, ok3 := parseTime(store.ExpiresAt)
	if store.Schema != TrustStoreSchemaV1 || store.VerificationPolicyVersion != PolicyVersionV1 || store.Sequence == 0 || !ok1 || !ok2 || !ok3 || from.Before(issued) || !until.After(from) || len(store.Keys) == 0 || len(store.Keys) > 128 {
		return nil, fail(FailureTrust, ReasonInput)
	}
	keys := make(map[string]verifiedKey, len(store.Keys))
	previous := ""
	for _, key := range store.Keys {
		validated, keyErr := validateKey(key, from, until)
		if keyErr != nil || (previous != "" && previous >= key.KeyID) {
			return nil, fail(FailureTrust, ReasonAuthorization)
		}
		if _, exists := keys[key.KeyID]; exists {
			return nil, fail(FailureTrust, ReasonAuthorization)
		}
		keys[key.KeyID] = validated
		previous = key.KeyID
	}
	return &Verifier{trustStore: store, trustStoreSHA256: actual, buildSHA256: config.VerifierBuildSHA256, keys: keys, notBefore: from, expiresAt: until}, nil
}

func validateKey(value AttestorKeyV1, storeFrom, storeUntil time.Time) (verifiedKey, error) {
	from, ok1 := parseTime(value.NotBefore)
	until, ok2 := parseTime(value.ExpiresAt)
	publicKey, decodeErr := decodeRawURL(value.PublicKey, ed25519.PublicKeySize)
	if !controlID.MatchString(value.KeyID) || !controlID.MatchString(value.AttestorID) || !controlID.MatchString(value.AttestorTrustRootID) || value.Algorithm != SignatureAlgorithmV1 || value.State != "ACTIVE" || value.RevocationSequence == 0 || !ok1 || !ok2 || from.Before(storeFrom) || until.After(storeUntil) || !until.After(from) || decodeErr != nil || !sortedUniqueAllowed(value.AllowedSourceSlots, func(item string) bool { return item == "A" || item == "B" }) || !sortedUniqueAllowed(value.AllowedDeploymentControllerIDs, func(item string) bool { return controlID.MatchString(item) }) || !sortedUniqueAllowed(value.AllowedReleaseImageSHA256, validDigest) {
		return verifiedKey{}, fail(FailureTrust, ReasonAuthorization)
	}
	return verifiedKey{value: value, publicKey: ed25519.PublicKey(publicKey), notBefore: from, expiresAt: until}, nil
}

func (verifier *Verifier) verifyEvidence(now time.Time, raw []byte, value EvidenceV1) (verifiedEvidence, error) {
	if verifier == nil {
		return verifiedEvidence{}, fail(FailureInternal, ReasonContext)
	}
	if value.Schema != EvidenceSchemaV1 || value.VerificationPolicyVersion != PolicyVersionV1 || !validRuntimeEvidenceFields(value) {
		return verifiedEvidence{}, fail(FailureCanonical, ReasonInput)
	}
	key, exists := verifier.keys[value.KeyID]
	if !exists || key.value.AttestorID != value.AttestorID || key.value.AttestorTrustRootID != value.AttestorTrustRootID || !contains(key.value.AllowedSourceSlots, value.SourceSlot) || !contains(key.value.AllowedDeploymentControllerIDs, value.DeploymentControllerID) || !contains(key.value.AllowedReleaseImageSHA256, value.ReleaseImageSHA256) {
		return verifiedEvidence{}, fail(FailureSignature, ReasonAuthorization)
	}
	issued, ok1 := parseTime(value.IssuedAt)
	from, ok2 := parseTime(value.NotBefore)
	until, ok3 := parseTime(value.ExpiresAt)
	observed, ok4 := parseTime(value.ObservedAt)
	finalityObserved, ok5 := parseTime(value.FinalityObservedAt)
	processStarted, ok6 := parseTime(value.ProcessStartedAt)
	backendStarted, ok7 := parseTime(value.BackendStartedAt)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || issued.Before(now.Add(-5*time.Minute)) || issued.After(now.Add(2*time.Minute)) || observed.Before(now.Add(-5*time.Minute)) || observed.After(now.Add(2*time.Minute)) || finalityObserved.Before(now.Add(-5*time.Minute)) || finalityObserved.After(now.Add(2*time.Minute)) || from.After(now.Add(2*time.Minute)) || !until.After(now.Add(30*time.Second)) || until.Sub(from) > 10*time.Minute || issued.Before(from) || issued.After(until) || observed.Before(from) || observed.After(until) || finalityObserved.Before(from) || finalityObserved.After(until) || processStarted.After(now.Add(2*time.Minute)) || backendStarted.After(now.Add(2*time.Minute)) || backendStarted.Before(processStarted) || finalityObserved.Before(processStarted) || finalityObserved.Before(backendStarted) || now.Before(key.notBefore) || !now.Before(key.expiresAt) {
		return verifiedEvidence{}, fail(FailureTimeNonce, ReasonTime)
	}
	if _, err := decodeRawURL(value.ChallengeNonce, 32); err != nil {
		return verifiedEvidence{}, fail(FailureTimeNonce, ReasonNonce)
	}
	signature, err := decodeRawURL(value.Signature, ed25519.SignatureSize)
	if err != nil {
		return verifiedEvidence{}, fail(FailureSignature, ReasonCrypto)
	}
	unsigned := value
	unsigned.Signature = ""
	message, err := signatureMessage(unsigned)
	if err != nil || !ed25519.Verify(key.publicKey, message, signature) {
		return verifiedEvidence{}, fail(FailureSignature, ReasonCrypto)
	}
	return verifiedEvidence{value: value, statementSHA256: shaHex(raw), signatureSHA256: shaHex(signature), notBefore: from, expiresAt: until, observedAt: observed}, nil
}

func validRuntimeEvidenceFields(value EvidenceV1) bool {
	identifiers := []string{value.EvidenceID, value.ProviderGroupID, value.ProviderManifestID, value.EndpointID, value.CollectorBindingID, value.CollectorHostID, value.DeploymentControllerID, value.ReleaseDeploymentID, value.InfrastructureControlID, value.BootSessionID, value.RuntimeNamespaceID, value.OutboundEgressID, value.EgressNetworkOwnerID, value.DatabaseName, value.SessionUser, value.CurrentUser, value.ApplicationName, value.FinalityAttestationID, value.BlockchainTransactionID, value.AttestorID, value.AttestorTrustRootID, value.KeyID}
	for _, identifier := range identifiers {
		if !controlID.MatchString(identifier) {
			return false
		}
	}
	if len(value.BootSessionID) < 8 || len(value.RuntimeNamespaceID) < 8 || value.SourceSlot != "A" && value.SourceSlot != "B" || value.Algorithm != SignatureAlgorithmV1 || value.ProviderManifestVersion == 0 || value.EgressOriginASN == 0 || value.PostgresTimelineID == 0 || value.DatabaseOID == 0 || value.BackendPID <= 0 || value.ServerPort == 0 || value.TransactionReadOnly || value.CurrentUser != value.SessionUser {
		return false
	}
	for _, digest := range []string{value.Stage1BundleSHA256, value.Stage2B1ReceiptSHA256, value.Stage2B1BReceiptSHA256, value.Stage2B2AReceiptSHA256, value.ReleaseImageSHA256, value.ProcessExecutableSHA256, value.CollectorBuildSHA256, value.PostgresTLSServerSPKISHA256, value.ProviderObservationSHA256} {
		if !validDigest(digest) {
			return false
		}
	}
	if _, err := finalityadmission.ParsePublicHostPrefixV1(value.ObservedEgressHostPrefix); err != nil {
		return false
	}
	server, err := netip.ParseAddr(value.ServerAddress)
	if err != nil || server.String() != value.ServerAddress || server.IsUnspecified() || server.IsMulticast() || server.IsLinkLocalUnicast() {
		return false
	}
	if !validSystemIdentifier(value.PostgresClusterSystemIdentifier) {
		return false
	}
	return true
}
func validSystemIdentifier(value string) bool {
	if value == "" || (len(value) > 1 && value[0] == '0') {
		return false
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	return err == nil && parsed != 0
}

func signatureMessage(unsigned EvidenceV1) ([]byte, error) {
	raw, err := json.Marshal(unsigned)
	suffix := []byte(`,"signature":""}`)
	if err != nil || !bytes.HasSuffix(raw, suffix) {
		return nil, fail(FailureInternal, ReasonContext)
	}
	raw = append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
	digest := sha256.Sum256(raw)
	message := make([]byte, 0, len(SignatureDomainV1)+1+32)
	message = append(message, SignatureDomainV1...)
	message = append(message, 0)
	message = append(message, digest[:]...)
	return message, nil
}
func decodeRawURL(value string, size int) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != size || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, fail(FailureCanonical, ReasonInput)
	}
	var nonzero byte
	for _, item := range decoded {
		nonzero |= item
	}
	if nonzero == 0 {
		return nil, fail(FailureCanonical, ReasonInput)
	}
	return decoded, nil
}
func sortedUniqueAllowed(values []string, allowed func(string) bool) bool {
	if len(values) == 0 || !sort.StringsAreSorted(values) {
		return false
	}
	for index, value := range values {
		if !allowed(value) || (index > 0 && values[index-1] == value) {
			return false
		}
	}
	return true
}
func contains(values []string, wanted string) bool {
	index := sort.SearchStrings(values, wanted)
	return index < len(values) && values[index] == wanted
}
func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse(timestampLayout, value)
	return parsed, err == nil && formatTime(parsed) == value
}
func formatTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format(timestampLayout)
}
func validDigest(value string) bool {
	if !digestPattern.MatchString(value) {
		return false
	}
	decoded, _ := hex.DecodeString(value)
	var nonzero byte
	for _, item := range decoded {
		nonzero |= item
	}
	return nonzero != 0
}
func shaHex(raw []byte) string { digest := sha256.Sum256(raw); return hex.EncodeToString(digest[:]) }
