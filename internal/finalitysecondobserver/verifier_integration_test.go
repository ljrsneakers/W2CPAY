package finalitysecondobserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
)

func TestVerifierBindsStage1Stage2B1AndSecondObserver(t *testing.T) {
	fixture := newIntegrationFixture(t)
	receipt, err := fixture.verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.networkJSON)
	if err != nil {
		t.Fatal(err)
	}
	if !receipt.RoutingObserversAgree || receipt.Sources[0].Prefixes[0].OriginASN != 15169 || receipt.Sources[1].Prefixes[0].OriginASN != 13335 {
		t.Fatalf("unexpected receipt: %#v", receipt)
	}
	raw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCanonicalReceiptV1(raw); err != nil {
		t.Fatal(err)
	}
}

func TestVerifierRejectsCrossStageDriftCancellationAndObserverFailure(t *testing.T) {
	fixture := newIntegrationFixture(t)
	fixture.bundle.Nonce = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	fixture.bundleJSON, _ = finalityadmission.CanonicalBundleV1(fixture.bundle)
	if _, err := fixture.verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.networkJSON); ClassOf(err) != FailureStage2B1 {
		t.Fatalf("drift: %v", err)
	}
	fixture = newIntegrationFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fixture.verifier.Verify(ctx, fixture.now, fixture.bundleJSON, fixture.networkJSON); ClassOf(err) != FailureInternal {
		t.Fatalf("cancel: %v", err)
	}
	fixture = newIntegrationFixture(t)
	fixture.observer.err = true
	if _, err := fixture.verifier.Verify(context.Background(), fixture.now, fixture.bundleJSON, fixture.networkJSON); ClassOf(err) != FailureRouteViews {
		t.Fatalf("observer: %v", err)
	}
}

type integrationFixture struct {
	now         time.Time
	bundle      finalityadmission.BundleV1
	bundleJSON  []byte
	networkJSON []byte
	observer    *fixtureObserver
	verifier    *Verifier
}

func newIntegrationFixture(t *testing.T) integrationFixture {
	t.Helper()
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	nonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32))
	source := func(slot, endpoint, host, prefix string) finalityadmission.SourceV1 {
		return finalityadmission.SourceV1{Slot: slot, EndpointID: endpoint, DNS: finalityadmission.DNSV1{CNAMEChain: []string{host}, ResolverObservations: []finalityadmission.ResolverObservationV1{{CNAMEChain: []string{host}, PublicIPPrefixes: []string{prefix}}, {CNAMEChain: []string{host}, PublicIPPrefixes: []string{prefix}}}}, Network: finalityadmission.NetworkV1{PublicIPPrefixes: []string{prefix}}}
	}
	bundle := finalityadmission.BundleV1{Schema: finalityadmission.BundleSchemaV1, VerificationPolicyVersion: 1, Nonce: nonce, Sources: [2]finalityadmission.SourceV1{source("A", "20000000-0000-7000-8000-000000000013", "a.example.com", "8.8.8.8/32"), source("B", "20000000-0000-7000-8000-000000000033", "b.example.com", "1.1.1.1/32")}}
	bundleJSON, err := finalityadmission.CanonicalBundleV1(bundle)
	if err != nil {
		t.Fatal(err)
	}
	network := integrationNetworkReceipt(now, nonce, shaHex(bundleJSON))
	networkJSON, err := finalitynetwork.CanonicalReceiptV1(network)
	if err != nil {
		t.Fatal(err)
	}
	config := Config{VerifierBuildSHA256: shaHex([]byte("build")), RoutinatorInstanceID: "routinator-a", RoutinatorBuildSHA256: shaHex([]byte("r-build")), RoutinatorTALSetSHA256: shaHex([]byte("tal")), RoutinatorSPKISHA256: shaHex([]byte("spki"))}
	observer := &fixtureObserver{now: now, config: config}
	verifier, err := NewVerifier(observer, config)
	if err != nil {
		t.Fatal(err)
	}
	return integrationFixture{now, bundle, bundleJSON, networkJSON, observer, verifier}
}

type fixtureObserver struct {
	now    time.Time
	config Config
	err    bool
}

func (observer *fixtureObserver) ObserveRoute(_ context.Context, host string) (RouteObservation, error) {
	if observer.err {
		return RouteObservation{}, context.DeadlineExceeded
	}
	route, asn := host, uint32(15169)
	routed := "8.8.8.0/24"
	if host == "1.1.1.1/32" {
		asn = 13335
		routed = "1.1.1.0/24"
	}
	peers := []PeerObservation{{PeerASN: 15169, PeerAddress: "8.8.4.4", CollectorID: "rv-a", ASPath: "15169", ObservedAt: observer.now}, {PeerASN: 13335, PeerAddress: "1.0.0.1", CollectorID: "rv-b", ASPath: "13335 " + uintString(asn), ObservedAt: observer.now}, {PeerASN: 19281, PeerAddress: "9.9.9.9", CollectorID: "rv-a", ASPath: "19281 " + uintString(asn), ObservedAt: observer.now}}
	if asn == 13335 {
		peers[0].ASPath = "15169 13335"
	}
	return RouteObservation{HostPrefix: route, RoutedPrefix: routed, OriginASN: asn, Peers: peers, EvidenceSHA256: shaHex([]byte("route-" + host)), ObservedAt: observer.now}, nil
}
func (observer *fixtureObserver) ValidateOrigin(_ context.Context, prefix string, asn uint32) (RPKIObservation, error) {
	return RPKIObservation{Prefix: prefix, OriginASN: asn, Validity: "valid", InstanceID: observer.config.RoutinatorInstanceID, BuildSHA256: observer.config.RoutinatorBuildSHA256, TALSetSHA256: observer.config.RoutinatorTALSetSHA256, SyncEvidenceSHA256: shaHex([]byte("sync")), EvidenceSHA256: shaHex([]byte("rpki")), SynchronizedAt: observer.now, ObservedAt: observer.now}, nil
}

func integrationNetworkReceipt(now time.Time, nonce, bundleSHA string) finalitynetwork.ReceiptV1 {
	makeSource := func(slot, endpoint, host, ip, route, service, handle, start, end string, asn uint32) finalitynetwork.SourceReceiptV1 {
		prefix := finalitynetwork.PrefixReceiptV1{IPPrefix: ip, RoutedPrefix: route, OriginASN: asn, ASNHolderSHA256: shaHex([]byte("holder-" + slot)), BGPEvidenceSHA256: shaHex([]byte("bgp-" + slot)), RPKIStatus: "valid", RPKIEvidenceSHA256: shaHex([]byte("rpki-" + slot)), RDAPServiceHost: service, RDAPHandle: handle, NetworkOwnerID: "rir:" + service + ":" + handle, RDAPStartAddress: start, RDAPEndAddress: end, RDAPEvidenceSHA256: shaHex([]byte("rdap-" + slot)), BGPObservedAt: formatTime(now), RPKIObservedAt: formatTime(now), RDAPObservedAt: formatTime(now)}
		value := finalitynetwork.SourceReceiptV1{Slot: slot, EndpointID: endpoint, Hostname: host, OriginASN: asn, NetworkOwnerID: prefix.NetworkOwnerID, Prefixes: []finalitynetwork.PrefixReceiptV1{prefix}}
		copyValue := value
		raw, _ := json.Marshal(copyValue)
		value.SourceSHA256 = domainDigest(finalitynetwork.SourceDomainV1, removeEmptyDigest(raw, `,"source_sha256":""}`))
		return value
	}
	receipt := finalitynetwork.ReceiptV1{Schema: finalitynetwork.ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage1BundleSHA256: bundleSHA, Stage2AReceiptSHA256: shaHex([]byte("stage2a")), Stage1Nonce: nonce, ObservationOperator: finalitynetwork.ObserverRIPEStatV1, IANAIPv4BootstrapSHA256: finalitynetwork.IANAIPv4BootstrapSHA256V1, IANAIPv6BootstrapSHA256: finalitynetwork.IANAIPv6BootstrapSHA256V1, Sources: [2]finalitynetwork.SourceReceiptV1{makeSource("A", "20000000-0000-7000-8000-000000000013", "a.example.com", "8.8.8.8/32", "8.8.8.0/24", "arin.net", "net-a", "8.8.8.0", "8.8.8.255", 15169), makeSource("B", "20000000-0000-7000-8000-000000000033", "b.example.com", "1.1.1.1/32", "1.1.1.0/24", "apnic.net", "net-b", "1.1.1.0", "1.1.1.255", 13335)}, SingleRoutingObserverLimit: true, VerifierBuildSHA256: shaHex([]byte("network-build")), ObservedAt: formatTime(now), ValidFrom: formatTime(now), ValidUntil: formatTime(now.Add(5 * time.Minute))}
	copyValue := receipt
	raw, _ := json.Marshal(copyValue)
	receipt.ReceiptSHA256 = domainDigest(finalitynetwork.ReceiptDomainV1, removeEmptyDigest(raw, `,"receipt_sha256":""}`))
	return receipt
}
func removeEmptyDigest(raw []byte, suffix string) []byte {
	return append(append([]byte{}, raw[:len(raw)-len(suffix)]...), '}')
}
func uintString(value uint32) string { return strconv.FormatUint(uint64(value), 10) }
