package finalitysecondobserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
)

func TestProjectAcceptsIndependentRouteAndRPKIObservations(t *testing.T) {
	verifier, now, expected, route, rpki := projectFixture(t)
	value, err := verifier.project(now, expected, route, rpki)
	if err != nil {
		t.Fatal(err)
	}
	if value.ReportingPeerCount != 3 || value.CollectorCount != 2 || value.RPKIValidity != "valid" || value.PrefixSHA256 == "" {
		t.Fatalf("unexpected prefix receipt: %#v", value)
	}
	if value.Peers[0].CollectorID > value.Peers[1].CollectorID || value.CollectorIDs[0] >= value.CollectorIDs[1] {
		t.Fatal("receipt ordering is not canonical")
	}
}

func TestProjectRejectsRouteRPKIAndTimeFailures(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*RouteObservation, *RPKIObservation)
		class  FailureClass
	}{
		{"route mismatch", func(route *RouteObservation, _ *RPKIObservation) { route.OriginASN++ }, FailureDisagreement},
		{"insufficient peers", func(route *RouteObservation, _ *RPKIObservation) { route.Peers = route.Peers[:2] }, FailureDisagreement},
		{"one collector", func(route *RouteObservation, _ *RPKIObservation) {
			for index := range route.Peers {
				route.Peers[index].CollectorID = "rv-a"
			}
		}, FailureRouteViews},
		{"duplicate peer", func(route *RouteObservation, _ *RPKIObservation) { route.Peers[2] = route.Peers[0] }, FailureRouteViews},
		{"private peer", func(route *RouteObservation, _ *RPKIObservation) { route.Peers[0].PeerAddress = "10.0.0.1" }, FailureRouteViews},
		{"as set", func(route *RouteObservation, _ *RPKIObservation) { route.Peers[0].ASPath = "64500 {15169}" }, FailureRouteViews},
		{"wrong path origin", func(route *RouteObservation, _ *RPKIObservation) { route.Peers[0].ASPath = "64500 13335" }, FailureRouteViews},
		{"stale peer", func(route *RouteObservation, _ *RPKIObservation) {
			route.Peers[0].ObservedAt = route.ObservedAt.Add(-16 * time.Minute)
		}, FailureRouteViews},
		{"rpki invalid", func(_ *RouteObservation, rpki *RPKIObservation) { rpki.Validity = "invalid" }, FailureRoutinator},
		{"wrong tal pin", func(_ *RouteObservation, rpki *RPKIObservation) { rpki.TALSetSHA256 = shaHex([]byte("wrong")) }, FailureRoutinator},
		{"stale sync", func(_ *RouteObservation, rpki *RPKIObservation) {
			rpki.SynchronizedAt = rpki.ObservedAt.Add(-6 * time.Minute)
		}, FailureTime},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			verifier, now, expected, route, rpki := projectFixture(t)
			test.mutate(&route, &rpki)
			_, err := verifier.project(now, expected, route, rpki)
			if err == nil || ClassOf(err) != test.class {
				t.Fatalf("got %v (%s), want %s", err, ClassOf(err), test.class)
			}
		})
	}
}

func TestReceiptCanonicalRoundTripAndTamper(t *testing.T) {
	verifier, now, expected, route, rpki := projectFixture(t)
	prefix, err := verifier.project(now, expected, route, rpki)
	if err != nil {
		t.Fatal(err)
	}
	makeSource := func(slot, endpoint string, value PrefixReceiptV1) SourceReceiptV1 {
		source := SourceReceiptV1{Slot: slot, EndpointID: endpoint, Prefixes: []PrefixReceiptV1{value}}
		digest, err := sourceDigest(source)
		if err != nil {
			t.Fatal(err)
		}
		source.SourceSHA256 = digest
		return source
	}
	second := prefix
	second.Peers = append([]PeerReceiptV1(nil), prefix.Peers...)
	second.HostPrefix = "1.1.1.1/32"
	second.RoutedPrefix = "1.1.1.0/24"
	second.OriginASN = 13335
	second.Peers[0].ASPathSHA256 = shaHex([]byte("changed-a"))
	second.Peers[1].ASPathSHA256 = shaHex([]byte("changed-b"))
	second.Peers[2].ASPathSHA256 = shaHex([]byte("changed-c"))
	second.PeerSetSHA256 = peerSetDigest(second.Peers)
	second.PrefixSHA256 = ""
	second.PrefixSHA256, _ = prefixDigest(second)
	receipt := ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage1BundleSHA256: shaHex([]byte("bundle")), Stage2B1ReceiptSHA256: shaHex([]byte("stage2b1")), Stage1Nonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), RouteViewsOrigin: RouteViewsOriginV1, Sources: [2]SourceReceiptV1{makeSource("A", "endpoint-a", prefix), makeSource("B", "endpoint-b", second)}, RoutingObserversAgree: true, VerifierBuildSHA256: verifier.config.VerifierBuildSHA256, ObservedAt: formatTime(now), ValidFrom: formatTime(now), ValidUntil: formatTime(now.Add(5 * time.Minute))}
	for sourceIndex, source := range receipt.Sources {
		expectedPrefix, prefixDigestErr := prefixDigest(source.Prefixes[0])
		if prefixDigestErr != nil || expectedPrefix != source.Prefixes[0].PrefixSHA256 {
			t.Fatalf("prefix %d digest got=%s expected=%s err=%v", sourceIndex, source.Prefixes[0].PrefixSHA256, expectedPrefix, prefixDigestErr)
		}
		if err := validatePrefixReceipt(source.Prefixes[0], now); err != nil {
			t.Fatalf("prefix %d: %v value=%#v expected=%s", sourceIndex, err, source.Prefixes[0], expectedPrefix)
		}
		expectedSource, err := sourceDigest(source)
		if err != nil || expectedSource != source.SourceSHA256 {
			t.Fatalf("source %d digest: %v", sourceIndex, err)
		}
	}
	receipt.ReceiptSHA256, _ = receiptDigest(receipt)
	raw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCanonicalReceiptV1(raw); err != nil {
		t.Fatal(err)
	}
	receipt.RoutingObserversAgree = false
	tampered, _ := json.Marshal(receipt)
	if _, err := ParseCanonicalReceiptV1(tampered); err == nil {
		t.Fatal("tampered receipt accepted")
	}
	duplicate := bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"duplicate","schema":`), 1)
	if _, err := ParseCanonicalReceiptV1(duplicate); err == nil {
		t.Fatal("duplicate member accepted")
	}
}

func TestNewVerifierPinsAndFailureABI(t *testing.T) {
	if _, err := NewVerifier(nil, Config{}); ClassOf(err) != FailureTrustPin {
		t.Fatalf("unexpected error: %v", err)
	}
	classes := []FailureClass{FailureStage2B1, FailureRouteViews, FailureAmbiguous, FailureRoutinator, FailureDisagreement, FailureTime, FailureTrustPin, FailureInternal}
	for index, class := range classes {
		if class.ExitCode() != 50+index {
			t.Fatalf("%s exit=%d", class, class.ExitCode())
		}
	}
}

func projectFixture(t *testing.T) (*Verifier, time.Time, finalitynetwork.PrefixReceiptV1, RouteObservation, RPKIObservation) {
	t.Helper()
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	config := Config{VerifierBuildSHA256: shaHex([]byte("build")), RoutinatorInstanceID: "routinator-a", RoutinatorBuildSHA256: shaHex([]byte("routinator-build")), RoutinatorTALSetSHA256: shaHex([]byte("tal-set")), RoutinatorSPKISHA256: shaHex([]byte("spki"))}
	verifier := &Verifier{config: config}
	expected := finalitynetwork.PrefixReceiptV1{IPPrefix: "8.8.8.8/32", RoutedPrefix: "8.8.8.0/24", OriginASN: 15169}
	route := RouteObservation{HostPrefix: expected.IPPrefix, RoutedPrefix: expected.RoutedPrefix, OriginASN: expected.OriginASN, EvidenceSHA256: shaHex([]byte("route")), ObservedAt: now, Peers: []PeerObservation{{PeerASN: 64500, PeerAddress: "203.0.113.1", CollectorID: "rv-b", ASPath: "64500 15169", ObservedAt: now}, {PeerASN: 64501, PeerAddress: "198.51.100.2", CollectorID: "rv-a", ASPath: "64501 15169", ObservedAt: now}, {PeerASN: 64502, PeerAddress: "192.0.2.3", CollectorID: "rv-a", ASPath: "64502 15169", ObservedAt: now}}}
	// Documentation ranges are intentionally replaced with assigned public
	// addresses because the production public-prefix validator rejects them.
	route.Peers[0].PeerAddress = "8.8.4.4"
	route.Peers[1].PeerAddress = "1.0.0.1"
	route.Peers[2].PeerAddress = "9.9.9.9"
	route.Peers[0].PeerASN = 15169
	route.Peers[0].ASPath = "15169"
	route.Peers[1].PeerASN = 13335
	route.Peers[1].ASPath = "13335 15169"
	route.Peers[2].PeerASN = 19281
	route.Peers[2].ASPath = "19281 15169"
	rpki := RPKIObservation{Prefix: expected.RoutedPrefix, OriginASN: expected.OriginASN, Validity: "valid", InstanceID: config.RoutinatorInstanceID, BuildSHA256: config.RoutinatorBuildSHA256, TALSetSHA256: config.RoutinatorTALSetSHA256, SyncEvidenceSHA256: shaHex([]byte("sync")), EvidenceSHA256: shaHex([]byte("rpki")), SynchronizedAt: now, ObservedAt: now}
	return verifier, now, expected, route, rpki
}

type unusedObserver struct{}

func (unusedObserver) ObserveRoute(context.Context, string) (RouteObservation, error) {
	return RouteObservation{}, nil
}
func (unusedObserver) ValidateOrigin(context.Context, string, uint32) (RPKIObservation, error) {
	return RPKIObservation{}, nil
}
