package finalityprotectedimport

import (
	"encoding/base64"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitycontrol"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityegress"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityegressnetwork"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitylive"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityruntime"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitysecondobserver"
)

// VerifiedStagesV1 is an integrity projection of the complete Stage 1..2d2
// receipt chain. It is not a payment or database-admission authorization.
type VerifiedStagesV1 struct {
	BundleSHA256         string
	Stage1Receipt        string
	LiveReceipt          string
	NetworkReceipt       string
	SecondRouteReceipt   string
	ControlReceipt       string
	RuntimeReceipt       string
	EgressReceipt        string
	EgressNetworkReceipt string
	Nonce                string
	ValidUntil           time.Time
}

// VerifyAdmissionStagesV1 uses every stage's own strict canonical parser and
// then verifies the exact adjacent digest chain.
func VerifyAdmissionStagesV1(value PackageV1, now time.Time) (VerifiedStagesV1, error) {
	return verifyAdmissionStagesV1(value, now, realStageParserV1{})
}

type stageParserV1 interface {
	bundle([]byte) (finalityadmission.BundleV1, error)
	stage1([]byte) (finalityadmission.ReceiptV1, error)
	live([]byte) (finalitylive.ReceiptV1, error)
	network([]byte) (finalitynetwork.ReceiptV1, error)
	second([]byte) (finalitysecondobserver.ReceiptV1, error)
	control([]byte) (finalitycontrol.ReceiptV1, error)
	runtime([]byte) (finalityruntime.ReceiptV1, error)
	egress([]byte) (finalityegress.ReceiptV1, error)
	egressNetwork([]byte) (finalityegressnetwork.ReceiptV1, error)
}

type realStageParserV1 struct{}

func (realStageParserV1) bundle(v []byte) (finalityadmission.BundleV1, error) {
	return finalityadmission.ParseCanonicalBundleV1(v)
}
func (realStageParserV1) stage1(v []byte) (finalityadmission.ReceiptV1, error) {
	return finalityadmission.ParseCanonicalReceiptV1(v)
}
func (realStageParserV1) live(v []byte) (finalitylive.ReceiptV1, error) {
	return finalitylive.ParseCanonicalReceiptV1(v)
}
func (realStageParserV1) network(v []byte) (finalitynetwork.ReceiptV1, error) {
	return finalitynetwork.ParseCanonicalReceiptV1(v)
}
func (realStageParserV1) second(v []byte) (finalitysecondobserver.ReceiptV1, error) {
	return finalitysecondobserver.ParseCanonicalReceiptV1(v)
}
func (realStageParserV1) control(v []byte) (finalitycontrol.ReceiptV1, error) {
	return finalitycontrol.ParseCanonicalReceiptV1(v)
}
func (realStageParserV1) runtime(v []byte) (finalityruntime.ReceiptV1, error) {
	return finalityruntime.ParseCanonicalReceiptV1(v)
}
func (realStageParserV1) egress(v []byte) (finalityegress.ReceiptV1, error) {
	return finalityegress.ParseCanonicalReceiptV1(v)
}
func (realStageParserV1) egressNetwork(v []byte) (finalityegressnetwork.ReceiptV1, error) {
	return finalityegressnetwork.ParseCanonicalReceiptV1(v)
}

func verifyAdmissionStagesV1(value PackageV1, now time.Time, parser stageParserV1) (VerifiedStagesV1, error) {
	var zero VerifiedStagesV1
	decode := func(encoded string) ([]byte, error) {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
		if err != nil || len(raw) == 0 || base64.RawURLEncoding.EncodeToString(raw) != encoded {
			return nil, fail(FailureCanonical)
		}
		return raw, nil
	}
	bundleRaw, err := decode(value.IndependenceBundle)
	if err != nil {
		return zero, err
	}
	stage1Raw, err := decode(value.Stage1Receipt)
	if err != nil {
		return zero, err
	}
	liveRaw, err := decode(value.LiveBindingReceipt)
	if err != nil {
		return zero, err
	}
	networkRaw, err := decode(value.NetworkProvenanceReceipt)
	if err != nil {
		return zero, err
	}
	secondRaw, err := decode(value.SecondRoutingReceipt)
	if err != nil {
		return zero, err
	}
	controlRaw, err := decode(value.SignedControlReceipt)
	if err != nil {
		return zero, err
	}
	runtimeRaw, err := decode(value.RuntimeBindingReceipt)
	if err != nil {
		return zero, err
	}
	egressRaw, err := decode(value.EgressReceipt)
	if err != nil {
		return zero, err
	}
	egressNetworkRaw, err := decode(value.EgressNetworkReceipt)
	if err != nil {
		return zero, err
	}

	bundle, err := parser.bundle(bundleRaw)
	if err != nil {
		return zero, fail(FailureBinding)
	}
	stage1, err := parser.stage1(stage1Raw)
	if err != nil || stage1.BundleSHA256 != value.IndependenceBundleSHA256 || stage1.Nonce != bundle.Nonce {
		return zero, fail(FailureBinding)
	}
	liveReceipt, err := parser.live(liveRaw)
	if err != nil || liveReceipt.Stage1BundleSHA256 != value.IndependenceBundleSHA256 ||
		liveReceipt.Stage1ReceiptSHA256 != stage1.ReceiptSHA256 || liveReceipt.Stage1SourceSetSHA256 != stage1.SourceSetSHA256 ||
		liveReceipt.Stage1Nonce != bundle.Nonce {
		return zero, fail(FailureBinding)
	}
	networkReceipt, err := parser.network(networkRaw)
	if err != nil || networkReceipt.Stage1BundleSHA256 != value.IndependenceBundleSHA256 ||
		networkReceipt.Stage2AReceiptSHA256 != liveReceipt.ReceiptSHA256 || networkReceipt.Stage1Nonce != bundle.Nonce {
		return zero, fail(FailureBinding)
	}
	secondReceipt, err := parser.second(secondRaw)
	if err != nil || secondReceipt.Stage1BundleSHA256 != value.IndependenceBundleSHA256 ||
		secondReceipt.Stage2B1ReceiptSHA256 != networkReceipt.ReceiptSHA256 || secondReceipt.Stage1Nonce != bundle.Nonce {
		return zero, fail(FailureBinding)
	}
	controlReceipt, err := parser.control(controlRaw)
	if err != nil || controlReceipt.Stage1BundleSHA256 != value.IndependenceBundleSHA256 ||
		controlReceipt.Stage2B1ReceiptSHA256 != networkReceipt.ReceiptSHA256 || controlReceipt.Stage1Nonce != bundle.Nonce {
		return zero, fail(FailureBinding)
	}
	runtimeReceipt, err := parser.runtime(runtimeRaw)
	if err != nil || runtimeReceipt.Stage1BundleSHA256 != value.IndependenceBundleSHA256 ||
		runtimeReceipt.Stage2B1ReceiptSHA256 != networkReceipt.ReceiptSHA256 ||
		runtimeReceipt.Stage2B1BReceiptSHA256 != secondReceipt.ReceiptSHA256 ||
		runtimeReceipt.Stage2B2AReceiptSHA256 != controlReceipt.ReceiptSHA256 || runtimeReceipt.Stage1Nonce != bundle.Nonce {
		return zero, fail(FailureBinding)
	}
	egressReceipt, err := parser.egress(egressRaw)
	if err != nil || egressReceipt.Stage2CReceiptSHA256 != runtimeReceipt.ReceiptSHA256 ||
		egressReceipt.Stage2CTrustStoreSHA256 != runtimeReceipt.TrustStoreSHA256 ||
		egressReceipt.Stage2CVerifierBuildSHA256 != runtimeReceipt.VerifierBuildSHA256 {
		return zero, fail(FailureBinding)
	}
	egressNetworkReceipt, err := parser.egressNetwork(egressNetworkRaw)
	if err != nil || egressNetworkReceipt.Stage2CReceiptSHA256 != runtimeReceipt.ReceiptSHA256 ||
		egressNetworkReceipt.Stage2D1ReceiptSHA256 != egressReceipt.ReceiptSHA256 {
		return zero, fail(FailureBinding)
	}
	for index, slot := range []string{"A", "B"} {
		if bundle.Sources[index].Slot != slot || liveReceipt.Sources[index].Slot != slot ||
			networkReceipt.Sources[index].Slot != slot || secondReceipt.Sources[index].Slot != slot ||
			controlReceipt.Sources[index].Slot != slot ||
			runtimeReceipt.Sources[index].SourceSlot != slot || egressReceipt.Sources[index].SourceSlot != slot ||
			egressNetworkReceipt.Sources[index].SourceSlot != slot ||
			bundle.Sources[index].EndpointID != liveReceipt.Sources[index].EndpointID ||
			liveReceipt.Sources[index].EndpointID != networkReceipt.Sources[index].EndpointID ||
			networkReceipt.Sources[index].EndpointID != secondReceipt.Sources[index].EndpointID ||
			liveReceipt.Sources[index].Hostname != networkReceipt.Sources[index].Hostname ||
			runtimeReceipt.Sources[index].ChallengeNonce != bundle.Sources[index].EvidenceNonce ||
			runtimeReceipt.Sources[index].CollectorHostID != bundle.Sources[index].CollectorControl.CollectorHostID ||
			runtimeReceipt.Sources[index].DeploymentControllerID != bundle.Sources[index].CollectorControl.DeploymentControllerID ||
			runtimeReceipt.Sources[index].ReleaseDeploymentID != bundle.Sources[index].CollectorControl.ReleaseDeploymentID ||
			runtimeReceipt.Sources[index].ReleaseImageSHA256 != bundle.Sources[index].CollectorControl.ReleaseImageSHA256 ||
			runtimeReceipt.Sources[index].InfrastructureControlID != bundle.Sources[index].CollectorControl.InfrastructureControlID ||
			runtimeReceipt.Sources[index].OutboundEgressID != bundle.Sources[index].Network.OutboundEgressID ||
			egressReceipt.Sources[index].Stage2CSourceSHA256 != runtimeReceipt.Sources[index].SourceSHA256 ||
			egressNetworkReceipt.Sources[index].Stage2CSourceSHA256 != runtimeReceipt.Sources[index].SourceSHA256 ||
			egressNetworkReceipt.Sources[index].Stage2D1SourceSHA256 != egressReceipt.Sources[index].SourceSHA256 ||
			egressReceipt.Sources[index].ObservedPeerHostPrefix != runtimeReceipt.Sources[index].ObservedEgressHostPrefix ||
			egressNetworkReceipt.Sources[index].HostPrefix != runtimeReceipt.Sources[index].ObservedEgressHostPrefix ||
			egressNetworkReceipt.Sources[index].OriginASN != runtimeReceipt.Sources[index].EgressOriginASN ||
			egressNetworkReceipt.Sources[index].NetworkOwnerID != runtimeReceipt.Sources[index].EgressNetworkOwnerID {
			return zero, fail(FailureBinding)
		}
		if !controlSourceMatchesBundleV1(controlReceipt.Sources[index], bundle.Sources[index]) {
			return zero, fail(FailureBinding)
		}
		if !networkSourceMatchesLiveV1(networkReceipt.Sources[index], liveReceipt.Sources[index]) {
			return zero, fail(FailureBinding)
		}
	}
	for _, policy := range []uint64{stage1.VerificationPolicyVersion, liveReceipt.VerificationPolicyVersion,
		networkReceipt.VerificationPolicyVersion, secondReceipt.VerificationPolicyVersion, controlReceipt.VerificationPolicyVersion,
		runtimeReceipt.VerificationPolicyVersion, egressReceipt.VerificationPolicyVersion, egressNetworkReceipt.VerificationPolicyVersion} {
		if policy != value.VerificationPolicyVersion {
			return zero, fail(FailureBinding)
		}
	}
	validityWindows := []string{bundle.ExpiresAt, bundle.Activation.ValidUntil,
		stage1.ValidUntil, liveReceipt.ValidUntil, networkReceipt.ValidUntil, secondReceipt.ValidUntil,
		controlReceipt.ValidUntil, runtimeReceipt.ValidUntil, egressReceipt.ValidUntil, egressNetworkReceipt.ValidUntil}
	for sourceIndex := range bundle.Sources {
		validityWindows = append(validityWindows, bundle.Sources[sourceIndex].EvidenceExpiresAt)
		for _, probe := range liveReceipt.Sources[sourceIndex].TLSProbes {
			validityWindows = append(validityWindows, probe.NotAfter)
		}
		for _, evidence := range controlReceipt.Sources[sourceIndex].Evidence {
			validityWindows = append(validityWindows, evidence.ValidUntil)
		}
		validityWindows = append(validityWindows, runtimeReceipt.Sources[sourceIndex].ValidUntil)
		for _, observation := range egressReceipt.Sources[sourceIndex].Observations {
			validityWindows = append(validityWindows, observation.ValidUntil)
		}
	}
	validUntil := time.Time{}
	for _, text := range validityWindows {
		parsed, ok := parseTime(text)
		if !ok || !parsed.After(now.UTC().Add(minimumValidity)) {
			return zero, fail(FailureTime)
		}
		if validUntil.IsZero() || parsed.Before(validUntil) {
			validUntil = parsed
		}
	}
	return VerifiedStagesV1{BundleSHA256: value.IndependenceBundleSHA256, Stage1Receipt: stage1.ReceiptSHA256,
		LiveReceipt: liveReceipt.ReceiptSHA256, NetworkReceipt: networkReceipt.ReceiptSHA256,
		SecondRouteReceipt: secondReceipt.ReceiptSHA256, ControlReceipt: controlReceipt.ReceiptSHA256,
		RuntimeReceipt: runtimeReceipt.ReceiptSHA256, EgressReceipt: egressReceipt.ReceiptSHA256,
		EgressNetworkReceipt: egressNetworkReceipt.ReceiptSHA256, Nonce: bundle.Nonce, ValidUntil: validUntil}, nil
}

func networkSourceMatchesLiveV1(network finalitynetwork.SourceReceiptV1, live finalitylive.SourceReceiptV1) bool {
	if len(network.Prefixes) != len(live.PublicPrefixes) {
		return false
	}
	for index := range network.Prefixes {
		if network.Prefixes[index].IPPrefix != live.PublicPrefixes[index] {
			return false
		}
	}
	return true
}

func controlSourceMatchesBundleV1(control finalitycontrol.SourceReceiptV1, source finalityadmission.SourceV1) bool {
	legal := control.Evidence[0].LegalClaims
	cloud := control.Evidence[1].CloudClaims
	subscription := control.Evidence[2].SubscriptionClaims
	backend := control.Evidence[3].BackendClaims
	return legal != nil && cloud != nil && subscription != nil && backend != nil &&
		legal.EntityID == source.LegalEntity.EntityID && legal.Jurisdiction == source.LegalEntity.Jurisdiction &&
		legal.ControllingEntityID == source.LegalEntity.ControllingEntityID && legal.EvidenceIssuerID == source.LegalEntity.EvidenceIssuerID &&
		cloud.ProviderName == source.CloudControl.ProviderName && cloud.AccountOrTenantControlID == source.CloudControl.AccountOrTenantControlID &&
		cloud.ControllingAdminID == source.CloudControl.ControllingAdminID &&
		subscription.APISubscriptionID == source.SubscriptionControl.APISubscriptionID &&
		subscription.CredentialAdministratorID == source.SubscriptionControl.CredentialAdministratorID &&
		subscription.BillingControlID == source.SubscriptionControl.BillingControlID &&
		backend.ImplementationID == source.Backend.ImplementationID && backend.DeploymentID == source.Backend.DeploymentID &&
		backend.ClusterOrControlPlaneID == source.Backend.ClusterOrControlPlaneID
}
