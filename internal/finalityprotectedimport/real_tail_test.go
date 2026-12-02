package finalityprotectedimport

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"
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

// TestRealCanonicalAdmissionStageChain exercises the complete real-byte stage
// chain. It deliberately uses the production canonical parsers, not the
// projected orchestration parser used by the edge matrix.
func TestRealCanonicalAdmissionStageChain(t *testing.T) {
	now := time.Date(2026, 8, 9, 8, 0, 0, 0, time.UTC)
	bundleRaw, stage1Raw, _, _ := admissionFixture(t, now)
	bundle, err := finalityadmission.ParseCanonicalBundleV1(bundleRaw)
	if err != nil {
		t.Fatal(err)
	}
	stage1, err := finalityadmission.ParseCanonicalReceiptV1(stage1Raw)
	if err != nil {
		t.Fatal(err)
	}
	bundleSHA256 := tailDigestBytes(bundleRaw)
	liveRaw, liveReceipt := realLiveReceipt(t, now, bundle, stage1, bundleSHA256)
	networkRaw, networkReceipt := realNetworkReceipt(t, now, bundle, bundleSHA256, liveReceipt.ReceiptSHA256)
	secondRaw, secondReceipt := realSecondRoutingReceipt(t, now, bundle, bundleSHA256, networkReceipt.ReceiptSHA256)
	controlRaw, controlReceipt := realSignedControlReceipt(t, now, bundle, bundleSHA256, networkReceipt.ReceiptSHA256)
	runtimeRaw, runtimeReceipt := realRuntimeReceipt(t, now, bundle, bundleSHA256, networkReceipt.ReceiptSHA256, secondReceipt.ReceiptSHA256, controlReceipt.ReceiptSHA256)
	egressRaw, egressReceipt := realEgressReceipt(t, now, runtimeReceipt)
	egressNetworkRaw, egressNetworkReceipt := realEgressNetworkReceipt(t, now, runtimeReceipt, egressReceipt)
	parser := realStageParserV1{}
	parsedLive, err := parser.live(liveRaw)
	if err != nil {
		t.Fatal(err)
	}
	parsedNetwork, err := parser.network(networkRaw)
	if err != nil {
		t.Fatal(err)
	}
	parsedSecond, err := parser.second(secondRaw)
	if err != nil {
		t.Fatal(err)
	}
	parsedControl, err := parser.control(controlRaw)
	if err != nil {
		t.Fatal(err)
	}
	parsedRuntime, err := parser.runtime(runtimeRaw)
	if err != nil {
		t.Fatal(err)
	}
	parsedEgress, err := parser.egress(egressRaw)
	if err != nil {
		t.Fatal(err)
	}
	parsedEgressNetwork, err := parser.egressNetwork(egressNetworkRaw)
	if err != nil {
		t.Fatal(err)
	}
	if parsedLive.ReceiptSHA256 != liveReceipt.ReceiptSHA256 ||
		parsedNetwork.Stage2AReceiptSHA256 != parsedLive.ReceiptSHA256 ||
		parsedNetwork.ReceiptSHA256 != networkReceipt.ReceiptSHA256 ||
		parsedSecond.Stage2B1ReceiptSHA256 != parsedNetwork.ReceiptSHA256 ||
		parsedControl.Stage2B1ReceiptSHA256 != parsedNetwork.ReceiptSHA256 ||
		parsedRuntime.Stage2B1ReceiptSHA256 != parsedNetwork.ReceiptSHA256 ||
		parsedSecond.ReceiptSHA256 != secondReceipt.ReceiptSHA256 ||
		parsedRuntime.Stage2B1BReceiptSHA256 != parsedSecond.ReceiptSHA256 ||
		parsedControl.ReceiptSHA256 != controlReceipt.ReceiptSHA256 ||
		parsedRuntime.Stage2B2AReceiptSHA256 != parsedControl.ReceiptSHA256 ||
		parsedRuntime.ReceiptSHA256 != runtimeReceipt.ReceiptSHA256 ||
		parsedEgress.ReceiptSHA256 != egressReceipt.ReceiptSHA256 ||
		parsedEgress.Stage2CReceiptSHA256 != parsedRuntime.ReceiptSHA256 ||
		parsedEgressNetwork.ReceiptSHA256 != egressNetworkReceipt.ReceiptSHA256 ||
		parsedEgressNetwork.Stage2CReceiptSHA256 != parsedRuntime.ReceiptSHA256 ||
		parsedEgressNetwork.Stage2D1ReceiptSHA256 != parsedEgress.ReceiptSHA256 {
		t.Fatal("real canonical runtime/egress tail lost its digest binding")
	}
	for index := range parsedRuntime.Sources {
		if parsedEgress.Sources[index].Stage2CSourceSHA256 != parsedRuntime.Sources[index].SourceSHA256 {
			t.Fatal("real canonical runtime/egress source binding mismatch")
		}
		if parsedEgressNetwork.Sources[index].Stage2CSourceSHA256 != parsedRuntime.Sources[index].SourceSHA256 ||
			parsedEgressNetwork.Sources[index].Stage2D1SourceSHA256 != parsedEgress.Sources[index].SourceSHA256 {
			t.Fatal("real canonical egress-network source binding mismatch")
		}
	}
	value := fixture(now)
	setArtifact(&value, &value.IndependenceBundle, &value.IndependenceBundleSHA256, bundleRaw)
	setArtifact(&value, &value.Stage1Receipt, &value.Stage1ReceiptSHA256, stage1Raw)
	setArtifact(&value, &value.LiveBindingReceipt, &value.LiveBindingReceiptSHA256, liveRaw)
	setArtifact(&value, &value.NetworkProvenanceReceipt, &value.NetworkProvenanceReceiptSHA256, networkRaw)
	setArtifact(&value, &value.SecondRoutingReceipt, &value.SecondRoutingReceiptSHA256, secondRaw)
	setArtifact(&value, &value.SignedControlReceipt, &value.SignedControlReceiptSHA256, controlRaw)
	setArtifact(&value, &value.RuntimeBindingReceipt, &value.RuntimeBindingReceiptSHA256, runtimeRaw)
	setArtifact(&value, &value.EgressReceipt, &value.EgressReceiptSHA256, egressRaw)
	setArtifact(&value, &value.EgressNetworkReceipt, &value.EgressNetworkReceiptSHA256, egressNetworkRaw)
	if _, err := VerifyAdmissionStagesV1(value, now); err != nil {
		t.Fatalf("complete real stage chain: %v", err)
	}
}

func realLiveReceipt(t *testing.T, now time.Time, bundle finalityadmission.BundleV1, stage1 finalityadmission.ReceiptV1, bundleSHA256 string) ([]byte, finalitylive.ReceiptV1) {
	t.Helper()
	receipt := finalitylive.ReceiptV1{
		Schema: finalitylive.ReceiptSchemaV1, VerificationPolicyVersion: 1,
		Stage1BundleSHA256: bundleSHA256, Stage1ReceiptSHA256: stage1.ReceiptSHA256,
		Stage1SourceSetSHA256: stage1.SourceSetSHA256, Stage1Nonce: bundle.Nonce,
		ResolverOperators:   [2]string{finalitylive.ResolverCloudflareV1, finalitylive.ResolverGoogleV1},
		VerifierBuildSHA256: tailDigest("live-build"), ObservedAt: tailTime(now),
		ValidFrom: tailTime(now), ValidUntil: tailTime(now.Add(5 * time.Minute)),
	}
	for index, slot := range []string{"A", "B"} {
		suffix := []string{"a", "b"}[index]
		hostname := bundle.Sources[index].DNS.Hostname
		prefix := bundle.Sources[index].DNS.ResolverObservations[0].PublicIPPrefixes[0]
		source := finalitylive.SourceReceiptV1{
			Slot: slot, EndpointID: bundle.Sources[index].EndpointID,
			EndpointOrigin: bundle.Sources[index].EndpointOrigin, Hostname: hostname, CNAMEChain: append([]string{}, bundle.Sources[index].DNS.CNAMEChain...),
			PublicPrefixes: []string{prefix}, Resolvers: [2]finalitylive.ResolverReceiptV1{
				{OperatorID: finalitylive.ResolverCloudflareV1, EvidenceSHA256: tailDigest("cloudflare-dns-" + suffix), ObservedAt: tailTime(now)},
				{OperatorID: finalitylive.ResolverGoogleV1, EvidenceSHA256: tailDigest("google-dns-" + suffix), ObservedAt: tailTime(now)},
			},
			TLSProbes: []finalitylive.TLSProbeReceiptV1{{
				IPPrefix: prefix, RemoteIPPrefix: prefix, TLSVersion: "TLS1.3", NegotiatedProtocol: "h2",
				LeafCertificateSHA256: tailDigest("certificate-" + suffix), LeafSPKISHA256: tailDigest("leaf-spki-" + suffix),
				IssuerSHA256: tailDigest("issuer-" + suffix), NotBefore: tailTime(now.Add(-time.Hour)),
				NotAfter: tailTime(now.Add(time.Hour)), ObservedAt: tailTime(now),
			}},
		}
		source.SourceSHA256 = tailObjectDigest(finalitylive.SourceDomainV1, source, `,"source_sha256":""}`)
		receipt.Sources[index] = source
	}
	receipt.ReceiptSHA256 = tailObjectDigest(finalitylive.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalitylive.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw, receipt
}

func realNetworkReceipt(t *testing.T, now time.Time, bundle finalityadmission.BundleV1, bundleSHA256, liveReceiptSHA256 string) ([]byte, finalitynetwork.ReceiptV1) {
	t.Helper()
	receipt := finalitynetwork.ReceiptV1{
		Schema: finalitynetwork.ReceiptSchemaV1, VerificationPolicyVersion: 1,
		Stage1BundleSHA256: bundleSHA256, Stage2AReceiptSHA256: liveReceiptSHA256, Stage1Nonce: bundle.Nonce,
		ObservationOperator:        finalitynetwork.ObserverRIPEStatV1,
		IANAIPv4BootstrapSHA256:    finalitynetwork.IANAIPv4BootstrapSHA256V1,
		IANAIPv6BootstrapSHA256:    finalitynetwork.IANAIPv6BootstrapSHA256V1,
		SingleRoutingObserverLimit: true, VerifierBuildSHA256: tailDigest("network-build"),
		ObservedAt: tailTime(now), ValidFrom: tailTime(now), ValidUntil: tailTime(now.Add(5 * time.Minute)),
	}
	for index, slot := range []string{"A", "B"} {
		suffix := []string{"a", "b"}[index]
		service := []string{"arin.net", "apnic.net"}[index]
		handle := "net-" + suffix
		prefix := finalitynetwork.PrefixReceiptV1{
			IPPrefix:     []string{"8.8.8.8/32", "1.1.1.1/32"}[index],
			RoutedPrefix: []string{"8.8.8.0/24", "1.1.1.0/24"}[index], OriginASN: []uint32{15169, 13335}[index],
			ASNHolderSHA256: tailDigest("holder-" + suffix), BGPEvidenceSHA256: tailDigest("bgp-" + suffix),
			RPKIStatus: "valid", RPKIEvidenceSHA256: tailDigest("rpki-" + suffix), RDAPServiceHost: service,
			RDAPHandle: handle, NetworkOwnerID: "rir:" + service + ":" + handle,
			RDAPStartAddress: []string{"8.8.8.0", "1.1.1.0"}[index], RDAPEndAddress: []string{"8.8.8.255", "1.1.1.255"}[index],
			RDAPEvidenceSHA256: tailDigest("rdap-" + suffix), BGPObservedAt: tailTime(now),
			RPKIObservedAt: tailTime(now), RDAPObservedAt: tailTime(now),
		}
		source := finalitynetwork.SourceReceiptV1{Slot: slot, EndpointID: bundle.Sources[index].EndpointID,
			Hostname: bundle.Sources[index].DNS.Hostname, OriginASN: prefix.OriginASN,
			NetworkOwnerID: prefix.NetworkOwnerID, Prefixes: []finalitynetwork.PrefixReceiptV1{prefix}}
		source.SourceSHA256 = tailObjectDigest(finalitynetwork.SourceDomainV1, source, `,"source_sha256":""}`)
		receipt.Sources[index] = source
	}
	receipt.ReceiptSHA256 = tailObjectDigest(finalitynetwork.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalitynetwork.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw, receipt
}

func realSecondRoutingReceipt(t *testing.T, now time.Time, bundle finalityadmission.BundleV1, bundleSHA256, networkReceiptSHA256 string) ([]byte, finalitysecondobserver.ReceiptV1) {
	t.Helper()
	receipt := finalitysecondobserver.ReceiptV1{
		Schema: finalitysecondobserver.ReceiptSchemaV1, VerificationPolicyVersion: 1,
		Stage1BundleSHA256: bundleSHA256, Stage2B1ReceiptSHA256: networkReceiptSHA256,
		Stage1Nonce: bundle.Nonce, RouteViewsOrigin: finalitysecondobserver.RouteViewsOriginV1,
		RoutingObserversAgree: true, VerifierBuildSHA256: tailDigest("second-build"),
		ObservedAt: tailTime(now), ValidFrom: tailTime(now), ValidUntil: tailTime(now.Add(5 * time.Minute)),
	}
	for index, slot := range []string{"A", "B"} {
		suffix := []string{"a", "b"}[index]
		peers := []finalitysecondobserver.PeerReceiptV1{
			{PeerASN: 13335, PeerAddress: "1.0.0.1", CollectorID: "rv-a", ASPathSHA256: tailDigest("path-1-" + suffix), ObservedAt: tailTime(now)},
			{PeerASN: 15169, PeerAddress: "8.8.4.4", CollectorID: "rv-b", ASPathSHA256: tailDigest("path-2-" + suffix), ObservedAt: tailTime(now)},
			{PeerASN: 19281, PeerAddress: "9.9.9.9", CollectorID: "rv-b", ASPathSHA256: tailDigest("path-3-" + suffix), ObservedAt: tailTime(now)},
		}
		peerPayload := []byte{}
		for _, peer := range peers {
			peerPayload = append(peerPayload, []byte(peer.CollectorID+"\x00"+strconv.FormatUint(uint64(peer.PeerASN), 10)+"\x00"+peer.PeerAddress+"\x00"+peer.ASPathSHA256+"\x00"+peer.ObservedAt+"\n")...)
		}
		prefix := finalitysecondobserver.PrefixReceiptV1{
			HostPrefix:   []string{"8.8.8.8/32", "1.1.1.1/32"}[index],
			RoutedPrefix: []string{"8.8.8.0/24", "1.1.1.0/24"}[index], OriginASN: []uint32{15169, 13335}[index],
			ReportingPeerCount: 3, CollectorCount: 2, CollectorIDs: []string{"rv-a", "rv-b"},
			PeerSetSHA256:            tailDomainDigestRaw(finalitysecondobserver.PeerSetDomainV1, peerPayload),
			RouteViewsEvidenceSHA256: tailDigest("routeviews-" + suffix), RoutinatorInstanceID: "routinator-a",
			RoutinatorBuildSHA256: tailDigest("routinator-build"), RoutinatorTALSetSHA256: tailDigest("tal-set"),
			RoutinatorSyncEvidenceSHA256: tailDigest("sync-" + suffix), RoutinatorEvidenceSHA256: tailDigest("rpki-" + suffix),
			RPKIValidity: "valid", Peers: peers, ObservedAt: tailTime(now),
		}
		prefix.PrefixSHA256 = tailObjectDigest(finalitysecondobserver.PrefixDomainV1, prefix, `,"prefix_sha256":""}`)
		source := finalitysecondobserver.SourceReceiptV1{Slot: slot, EndpointID: bundle.Sources[index].EndpointID, Prefixes: []finalitysecondobserver.PrefixReceiptV1{prefix}}
		source.SourceSHA256 = tailObjectDigest(finalitysecondobserver.SourceDomainV1, source, `,"source_sha256":""}`)
		receipt.Sources[index] = source
	}
	receipt.ReceiptSHA256 = tailObjectDigest(finalitysecondobserver.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalitysecondobserver.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw, receipt
}

func realSignedControlReceipt(t *testing.T, now time.Time, bundle finalityadmission.BundleV1, bundleSHA256, networkReceiptSHA256 string) ([]byte, finalitycontrol.ReceiptV1) {
	t.Helper()
	receipt := finalitycontrol.ReceiptV1{
		Schema: finalitycontrol.ReceiptSchemaV1, VerificationPolicyVersion: 1,
		Stage1BundleSHA256: bundleSHA256, Stage2B1ReceiptSHA256: networkReceiptSHA256,
		Stage1Nonce: bundle.Nonce, TrustStoreSHA256: tailDigest("control-trust"),
		VerifierBuildSHA256: tailDigest("control-build"), CorrelatedIssuer: true,
		ObservedAt: tailTime(now), ValidFrom: tailTime(now), ValidUntil: tailTime(now.Add(5 * time.Minute)),
	}
	dimensions := []string{finalitycontrol.DimensionLegal, finalitycontrol.DimensionCloud, finalitycontrol.DimensionSubscription, finalitycontrol.DimensionBackend}
	for sourceIndex, slot := range []string{"A", "B"} {
		bundleSource := bundle.Sources[sourceIndex]
		source := finalitycontrol.SourceReceiptV1{Slot: slot}
		for evidenceIndex, dimension := range dimensions {
			sequence := sourceIndex*4 + evidenceIndex + 1
			evidence := finalitycontrol.EvidenceReceiptV1{
				EvidenceID: "evidence-" + strconv.Itoa(sequence), Dimension: dimension,
				IssuerID: "issuer-1", IssuerTrustRootID: "issuer-root-1", KeyID: "issuer-key-1",
				ChallengeNonce:       base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(sequence)}, 32)),
				SourceEvidenceSHA256: tailDigest("control-evidence-" + strconv.Itoa(sequence)),
				StatementSHA256:      tailDigest("control-statement-" + strconv.Itoa(sequence)),
				SignatureSHA256:      tailDigest("control-signature-" + strconv.Itoa(sequence)),
				ObservedAt:           tailTime(now), ValidFrom: tailTime(now.Add(-time.Minute)), ValidUntil: tailTime(now.Add(20 * time.Minute)),
			}
			switch dimension {
			case finalitycontrol.DimensionLegal:
				evidence.LegalClaims = &finalitycontrol.LegalClaimsV1{EntityID: bundleSource.LegalEntity.EntityID, Jurisdiction: bundleSource.LegalEntity.Jurisdiction, ControllingEntityID: bundleSource.LegalEntity.ControllingEntityID, EvidenceIssuerID: bundleSource.LegalEntity.EvidenceIssuerID}
			case finalitycontrol.DimensionCloud:
				evidence.CloudClaims = &finalitycontrol.CloudClaimsV1{ProviderName: bundleSource.CloudControl.ProviderName, AccountOrTenantControlID: bundleSource.CloudControl.AccountOrTenantControlID, ControllingAdminID: bundleSource.CloudControl.ControllingAdminID}
			case finalitycontrol.DimensionSubscription:
				evidence.SubscriptionClaims = &finalitycontrol.SubscriptionClaimsV1{APISubscriptionID: bundleSource.SubscriptionControl.APISubscriptionID, CredentialAdministratorID: bundleSource.SubscriptionControl.CredentialAdministratorID, BillingControlID: bundleSource.SubscriptionControl.BillingControlID}
			case finalitycontrol.DimensionBackend:
				evidence.BackendClaims = &finalitycontrol.BackendClaimsV1{ImplementationID: bundleSource.Backend.ImplementationID, DeploymentID: bundleSource.Backend.DeploymentID, ClusterOrControlPlaneID: bundleSource.Backend.ClusterOrControlPlaneID}
			}
			source.Evidence[evidenceIndex] = evidence
		}
		source.SourceSHA256 = tailObjectDigest(finalitycontrol.SourceDomainV1, source, `,"source_sha256":""}`)
		receipt.Sources[sourceIndex] = source
	}
	receipt.ReceiptSHA256 = tailObjectDigest(finalitycontrol.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalitycontrol.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw, receipt
}

func realRuntimeReceipt(t *testing.T, now time.Time, bundle finalityadmission.BundleV1, bundleSHA256, networkReceiptSHA256, secondReceiptSHA256, controlReceiptSHA256 string) ([]byte, finalityruntime.ReceiptV1) {
	t.Helper()
	prefixes := []string{"8.8.8.8/32", "1.1.1.1/32"}
	receipt := finalityruntime.ReceiptV1{
		Schema: finalityruntime.ReceiptSchemaV1, VerificationPolicyVersion: 1,
		Stage1BundleSHA256: bundleSHA256, Stage2B1ReceiptSHA256: networkReceiptSHA256,
		Stage2B1BReceiptSHA256: secondReceiptSHA256, Stage2B2AReceiptSHA256: controlReceiptSHA256,
		Stage1Nonce: bundle.Nonce, TrustStoreSHA256: tailDigest("runtime-trust"),
		VerifierBuildSHA256: tailDigest("runtime-build"), CorrelatedReleaseImage: true,
		CorrelatedCollectorBuild: true, ObservedAt: tailTime(now), ValidFrom: tailTime(now),
		ValidUntil: tailTime(now.Add(2 * time.Minute)),
	}
	for index, slot := range []string{"A", "B"} {
		suffix := []string{"a", "b"}[index]
		bundleSource := bundle.Sources[index]
		sourceNonce := bundleSource.EvidenceNonce
		source := finalityruntime.SourceReceiptV1{
			SourceSlot: slot, EvidenceID: "runtime-evidence-" + suffix, AttestorID: "attestor-" + suffix,
			AttestorTrustRootID: "root-" + suffix, KeyID: "key-" + suffix, ChallengeNonce: sourceNonce,
			CollectorHostID: bundleSource.CollectorControl.CollectorHostID, DeploymentControllerID: bundleSource.CollectorControl.DeploymentControllerID,
			ReleaseDeploymentID: bundleSource.CollectorControl.ReleaseDeploymentID, ReleaseImageSHA256: bundleSource.CollectorControl.ReleaseImageSHA256,
			CollectorBuildSHA256: tailDigest("collector"), InfrastructureControlID: bundleSource.CollectorControl.InfrastructureControlID,
			RuntimeNamespaceID: "namespace-" + suffix, OutboundEgressID: bundleSource.Network.OutboundEgressID,
			ObservedEgressHostPrefix: prefixes[index], EgressOriginASN: []uint32{15169, 13335}[index],
			EgressNetworkOwnerID:            "rir:example.net:egress-" + suffix,
			PostgresClusterSystemIdentifier: []string{"7523456789012345678", "7523456789012345679"}[index], DatabaseOID: uint32(100 + index),
			SessionUser: "session-" + suffix, BackendPID: int32(1001 + index),
			BackendStartedAt: tailTime(now.Add(-30 * time.Minute)), PostgresTLSServerSPKISHA256: tailDigest("spki-" + suffix),
			ServerAddress: []string{"8.8.4.4", "1.0.0.1"}[index], ServerPort: uint16(5432 + index),
			FinalityAttestationID: "attestation-" + suffix, ProviderObservationSHA256: tailDigest("observation-" + suffix),
			StatementSHA256: tailDigest("statement-" + suffix), SignatureSHA256: tailDigest("signature-" + suffix),
			ObservedAt: tailTime(now.Add(-time.Minute)), ValidFrom: tailTime(now.Add(-time.Minute)),
			ValidUntil: tailTime(now.Add(5 * time.Minute)),
		}
		source.SourceSHA256 = tailObjectDigest(finalityruntime.SourceDomainV1, source, `,"source_sha256":""}`)
		receipt.Sources[index] = source
	}
	receipt.ReceiptSHA256 = tailObjectDigest(finalityruntime.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalityruntime.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw, receipt
}

func realEgressReceipt(t *testing.T, now time.Time, runtimeReceipt finalityruntime.ReceiptV1) ([]byte, finalityegress.ReceiptV1) {
	t.Helper()
	receipt := finalityegress.ReceiptV1{Schema: finalityegress.ReceiptSchemaV1, VerificationPolicyVersion: 1,
		Stage2CReceiptSHA256: runtimeReceipt.ReceiptSHA256, Stage2CTrustStoreSHA256: runtimeReceipt.TrustStoreSHA256,
		Stage2CVerifierBuildSHA256: runtimeReceipt.VerifierBuildSHA256, ObserverTrustStoreSHA256: tailDigest("observer-trust"),
		VerifierBuildSHA256: tailDigest("egress-build"), ObservedAt: tailTime(now), ValidFrom: tailTime(now),
		ValidUntil: tailTime(now.Add(time.Minute))}
	for index, slot := range []string{"A", "B"} {
		prefix := runtimeReceipt.Sources[index].ObservedEgressHostPrefix
		source := finalityegress.SourceReceiptV1{SourceSlot: slot,
			Stage2CSourceSHA256: runtimeReceipt.Sources[index].SourceSHA256, ObservedPeerHostPrefix: prefix}
		for observer := range source.Observations {
			suffix := string(rune('a' + index*2 + observer))
			source.Observations[observer] = finalityegress.ObservationReceiptV1{
				EvidenceID: "egress-evidence-" + suffix, ObserverID: "observer-" + suffix,
				ObserverControlID: "operator-" + suffix, ObserverTrustRootID: "observer-root-" + suffix,
				KeyID: "observer-key-" + suffix, ChallengeNonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(observer + 1 + index*2)}, 32)),
				RequestID: "request-" + suffix, TLSListenerIdentitySHA256: tailDigest("listener-" + suffix),
				ObservedPeerHostPrefix: prefix, ConnectionAcceptedAt: tailTime(now),
				StatementSHA256: tailDigest("egress-statement-" + suffix), SignatureSHA256: tailDigest("egress-signature-" + suffix),
				ValidFrom: tailTime(now.Add(-time.Minute)), ValidUntil: tailTime(now.Add(time.Minute)),
			}
		}
		source.SourceSHA256 = tailObjectDigest(finalityegress.SourceDomainV1, source, `,"source_sha256":""}`)
		receipt.Sources[index] = source
	}
	receipt.ReceiptSHA256 = tailObjectDigest(finalityegress.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalityegress.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw, receipt
}

func realEgressNetworkReceipt(t *testing.T, now time.Time, runtimeReceipt finalityruntime.ReceiptV1, egressReceipt finalityegress.ReceiptV1) ([]byte, finalityegressnetwork.ReceiptV1) {
	t.Helper()
	receipt := finalityegressnetwork.ReceiptV1{
		Schema: finalityegressnetwork.ReceiptSchemaV1, VerificationPolicyVersion: 1,
		Stage2CReceiptSHA256: runtimeReceipt.ReceiptSHA256, Stage2D1ReceiptSHA256: egressReceipt.ReceiptSHA256,
		ObserverManifestSHA256: tailDigest("observer-manifest"), IANAIPv4BootstrapSHA256: tailDigest("iana-v4"),
		IANAIPv6BootstrapSHA256: tailDigest("iana-v6"), RoutinatorInstanceID: "routinator-a",
		RoutinatorBuildSHA256: tailDigest("routinator-build"), RoutinatorTALSetSHA256: tailDigest("routinator-tal"),
		RoutinatorSPKISHA256: tailDigest("routinator-spki"), VerifierBuildSHA256: tailDigest("egress-network-build"),
		ObservedAt: tailTime(now), ValidFrom: tailTime(now), ValidUntil: tailTime(now.Add(time.Minute)),
	}
	for index, slot := range []string{"A", "B"} {
		suffix := []string{"a", "b"}[index]
		source := finalityegressnetwork.SourceReceiptV1{
			SourceSlot: slot, Stage2CSourceSHA256: runtimeReceipt.Sources[index].SourceSHA256,
			Stage2D1SourceSHA256:   egressReceipt.Sources[index].SourceSHA256,
			HostPrefix:             runtimeReceipt.Sources[index].ObservedEgressHostPrefix,
			RoutedPrefix:           []string{"8.8.8.0/24", "1.1.1.0/24"}[index],
			OriginASN:              runtimeReceipt.Sources[index].EgressOriginASN,
			NetworkOwnerID:         runtimeReceipt.Sources[index].EgressNetworkOwnerID,
			RIPEStatEvidenceSHA256: tailDigest("ripe-" + suffix), RouteViewsEvidenceSHA256: tailDigest("views-" + suffix),
			RouteViewsPeerSetSHA256: tailDigest("peers-" + suffix), RoutinatorSyncEvidenceSHA256: tailDigest("sync-" + suffix),
			RoutinatorEvidenceSHA256: tailDigest("rpki-" + suffix), RDAPEvidenceSHA256: tailDigest("rdap-" + suffix),
			ObservedAt: tailTime(now),
		}
		source.SourceSHA256 = tailObjectDigest(finalityegressnetwork.SourceDomainV1, source, `,"source_sha256":""}`)
		receipt.Sources[index] = source
	}
	receipt.ReceiptSHA256 = tailObjectDigest(finalityegressnetwork.ReceiptDomainV1, receipt, `,"receipt_sha256":""}`)
	raw, err := finalityegressnetwork.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw, receipt
}

func tailObjectDigest(domain string, value any, suffix string) string {
	raw, _ := json.Marshal(value)
	raw = append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil))
}

func tailDomainDigestRaw(domain string, raw []byte) string {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil))
}

func tailDigest(value string) string {
	valueDigest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(valueDigest[:])
}

func tailDigestBytes(value []byte) string {
	valueDigest := sha256.Sum256(value)
	return hex.EncodeToString(valueDigest[:])
}

func tailTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}
