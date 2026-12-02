package finalitynetwork

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func TestProjectObservationValidatesBGPRPKIRDAAndTime(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	observation := validObservation("8.8.8.8/32", "8.8.8.0/24", 15169, "arin.net", "net-8-8-8-0-1", "8.8.8.0", "8.8.8.255", now)
	result, err := projectObservation(observation, now)
	if err != nil {
		t.Fatal(err)
	}
	if result.OriginASN != 15169 || result.NetworkOwnerID != "rir:arin.net:net-8-8-8-0-1" || result.RPKIStatus != "valid" {
		t.Fatalf("unexpected projection: %+v", result)
	}

	tests := []struct {
		name   string
		class  FailureClass
		mutate func(*Observation)
	}{
		{"route misses address", FailureBGP, func(value *Observation) { value.RoutedPrefix = "8.8.4.0/24" }},
		{"private ASN", FailureBGP, func(value *Observation) { value.OriginASN = 64512 }},
		{"unknown RPKI", FailureRPKI, func(value *Observation) { value.RPKIStatus = "unknown" }},
		{"owner derivation mismatch", FailureRDAP, func(value *Observation) { value.NetworkOwnerID = "rir:arin.net:other" }},
		{"range misses address", FailureRDAP, func(value *Observation) { value.RDAPEndAddress = "8.8.8.7" }},
		{"stale BGP", FailureTime, func(value *Observation) { value.BGPObservedAt = now.Add(-maximumAge - time.Microsecond) }},
		{"future RDAP", FailureTime, func(value *Observation) { value.RDAPObservedAt = now.Add(maximumClockSkew + time.Microsecond) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := observation
			test.mutate(&candidate)
			if _, err := projectObservation(candidate, now); err == nil || ClassOf(err) != test.class {
				t.Fatalf("class=%s err=%v", ClassOf(err), err)
			}
		})
	}
}

func TestNetworkSourcesRejectEveryControlCollision(t *testing.T) {
	now := "2026-08-08T08:00:00.000000Z"
	left := collisionSource("A", 15169, "rir:arin.net:left", "8.8.8.0/24", "8.8.8.0", "8.8.8.255", now)
	right := collisionSource("B", 13335, "rir:apnic.net:right", "1.1.1.0/24", "1.1.1.0", "1.1.1.255", now)
	if sourcesCollide(left, right) {
		t.Fatal("disjoint sources collided")
	}
	tests := []struct {
		name   string
		mutate func(*SourceReceiptV1)
	}{
		{"ASN", func(value *SourceReceiptV1) { value.OriginASN = left.OriginASN }},
		{"owner", func(value *SourceReceiptV1) { value.NetworkOwnerID = left.NetworkOwnerID }},
		{"route", func(value *SourceReceiptV1) { value.Prefixes[0].RoutedPrefix = left.Prefixes[0].RoutedPrefix }},
		{"RDAP range", func(value *SourceReceiptV1) {
			value.Prefixes[0].RDAPStartAddress = "8.8.8.128"
			value.Prefixes[0].RDAPEndAddress = "8.8.9.1"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := right
			candidate.Prefixes = append([]PrefixReceiptV1(nil), right.Prefixes...)
			test.mutate(&candidate)
			if !sourcesCollide(left, candidate) {
				t.Fatal("control collision accepted")
			}
		})
	}
}

func TestVerifierRequiresFrozenBootstrapPins(t *testing.T) {
	observer := observerFunc(func(context.Context, string) (Observation, error) { return Observation{}, nil })
	config := Config{
		VerifierBuildSHA256:     digest("build"),
		IANAIPv4BootstrapSHA256: IANAIPv4BootstrapSHA256V1,
		IANAIPv6BootstrapSHA256: IANAIPv6BootstrapSHA256V1,
	}
	if _, err := newVerifier(observer, config); err != nil {
		t.Fatal(err)
	}
	config.IANAIPv6BootstrapSHA256 = digest("substituted")
	if _, err := newVerifier(observer, config); err == nil {
		t.Fatal("substituted bootstrap accepted")
	}
}

type observerFunc func(context.Context, string) (Observation, error)

func (function observerFunc) Observe(ctx context.Context, prefix string) (Observation, error) {
	return function(ctx, prefix)
}

func validObservation(ip, route string, asn uint32, service, handle, start, end string, now time.Time) Observation {
	return Observation{
		IPPrefix: ip, RoutedPrefix: route, OriginASN: asn, ASNHolderSHA256: digest("holder"),
		BGPEvidenceSHA256: digest("bgp"),
		RPKIStatus:        "valid", RPKIEvidenceSHA256: digest("rpki"), RDAPServiceHost: service,
		RDAPHandle: handle, NetworkOwnerID: "rir:" + service + ":" + handle,
		RDAPStartAddress: start, RDAPEndAddress: end, RDAPEvidenceSHA256: digest("rdap"),
		BGPObservedAt: now, RPKIObservedAt: now, RDAPObservedAt: now,
	}
}

func collisionSource(slot string, asn uint32, owner, route, start, end, observed string) SourceReceiptV1 {
	return SourceReceiptV1{Slot: slot, OriginASN: asn, NetworkOwnerID: owner, Prefixes: []PrefixReceiptV1{{
		RoutedPrefix: route, RDAPStartAddress: start, RDAPEndAddress: end,
		BGPObservedAt: observed, RPKIObservedAt: observed, RDAPObservedAt: observed,
	}}}
}

func digest(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}
