package finalityegressnetwork

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityegress"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityruntime"
)

type noopObserver struct{}

func (noopObserver) ObserveRIPEStat(context.Context, string) (RouteObservation, error) {
	return RouteObservation{}, nil
}
func (noopObserver) ObserveRouteViews(context.Context, string) (RouteViewsObservation, error) {
	return RouteViewsObservation{}, nil
}
func (noopObserver) ValidateRPKI(context.Context, string, uint32) (RPKIObservation, error) {
	return RPKIObservation{}, nil
}
func (noopObserver) LookupRDAP(context.Context, string) (RDAPObservation, error) {
	return RDAPObservation{}, nil
}
func TestPinnedConfiguration(t *testing.T) {
	config := Config{VerifierBuildSHA256: digest("build"), IANAIPv4BootstrapSHA256: digest("v4"), IANAIPv6BootstrapSHA256: digest("v6"), RoutinatorInstanceID: "routinator-a", RoutinatorBuildSHA256: digest("r-build"), RoutinatorTALSetSHA256: digest("tal"), RoutinatorSPKISHA256: digest("spki")}
	config = bindTestManifest(config, time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC))
	if _, err := NewVerifier(noopObserver{}, config); err != nil {
		t.Fatal(err)
	}
	config.ObserverManifestSHA256 = digest("wrong-manifest")
	if _, err := NewVerifier(noopObserver{}, config); ClassOf(err) != FailureTrust {
		t.Fatalf("manifest pin mismatch got %v", err)
	}
	config = bindTestManifest(config, time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC))
	config.RoutinatorSPKISHA256 = ""
	if _, err := NewVerifier(noopObserver{}, config); ClassOf(err) != FailureTrust {
		t.Fatalf("got %v", err)
	}
}
func TestStableExits(t *testing.T) {
	classes := []FailureClass{FailurePredecessor, FailureRIPEStat, FailureRouteViews, FailureAmbiguous, FailureRPKI, FailureRDAP, FailureDisagreement, FailureCollision, FailureTime, FailureTrust, FailureInternal}
	for index, class := range classes {
		if class.ExitCode() != 80+index {
			t.Fatalf("%s=%d", class, class.ExitCode())
		}
	}
}
func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func TestValidateSourceSuccessAndProviderFailures(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	verifier := testVerifier(t)
	runtimeSource, egressSource, observed := validSourceFixture(now, "A")
	source, _, err := verifier.validateSource(now, 0, runtimeSource, egressSource, observed)
	if err != nil || source.OriginASN != 15169 || source.NetworkOwnerID != "rir:arin.net:net-a" {
		t.Fatalf("source=%#v err=%v", source, err)
	}
	tests := []struct {
		name   string
		mutate func(*sourceObservations)
		class  FailureClass
	}{
		{"ripe-unavailable", func(v *sourceObservations) { v.ripeErr = errors.New("down") }, FailureRIPEStat},
		{"views-unavailable", func(v *sourceObservations) { v.viewsErr = errors.New("down") }, FailureRouteViews},
		{"rpki-unavailable", func(v *sourceObservations) { v.rpkiErr = errors.New("down") }, FailureRPKI},
		{"rdap-unavailable", func(v *sourceObservations) { v.rdapErr = errors.New("down") }, FailureRDAP},
		{"route-disagreement", func(v *sourceObservations) { v.views.OriginASN = 13335 }, FailureDisagreement},
		{"insufficient-peers", func(v *sourceObservations) { v.views.Peers = v.views.Peers[:2] }, FailureRouteViews},
		{"rpki-invalid", func(v *sourceObservations) { v.rpki.Validity = "invalid" }, FailureRPKI},
		{"owner-mismatch", func(v *sourceObservations) { v.rdap.NetworkOwnerID = "rir:arin.net:other" }, FailureRDAP},
		{"owner-not-derived", func(v *sourceObservations) { v.rdap.NetworkOwnerID = "rir:arin.net:forged" }, FailureRDAP},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := observed
			candidate.views.Peers = append([]PeerObservation(nil), observed.views.Peers...)
			test.mutate(&candidate)
			runtimeCandidate := runtimeSource
			if test.name == "owner-not-derived" {
				runtimeCandidate.EgressNetworkOwnerID = candidate.rdap.NetworkOwnerID
			}
			_, _, err := verifier.validateSource(now, 0, runtimeCandidate, egressSource, candidate)
			if ClassOf(err) != test.class {
				t.Fatalf("got %#v want %s", err, test.class)
			}
		})
	}
}

func TestReceiptRoundTripAndABCollision(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	verifier := testVerifier(t)
	runtimeA, egressA, observedA := validSourceFixture(now, "A")
	runtimeB, egressB, observedB := validSourceFixture(now, "B")
	sourceA, _, err := verifier.validateSource(now, 0, runtimeA, egressA, observedA)
	if err != nil {
		t.Fatal(err)
	}
	sourceB, _, err := verifier.validateSource(now, 1, runtimeB, egressB, observedB)
	if err != nil {
		t.Fatal(err)
	}
	receipt := ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: 1, Stage2CReceiptSHA256: digest("runtime"), Stage2D1ReceiptSHA256: digest("egress"), ObserverManifestSHA256: verifier.config.ObserverManifestSHA256, IANAIPv4BootstrapSHA256: verifier.config.IANAIPv4BootstrapSHA256, IANAIPv6BootstrapSHA256: verifier.config.IANAIPv6BootstrapSHA256, RoutinatorInstanceID: verifier.config.RoutinatorInstanceID, RoutinatorBuildSHA256: verifier.config.RoutinatorBuildSHA256, RoutinatorTALSetSHA256: verifier.config.RoutinatorTALSetSHA256, RoutinatorSPKISHA256: verifier.config.RoutinatorSPKISHA256, VerifierBuildSHA256: verifier.config.VerifierBuildSHA256, Sources: [2]SourceReceiptV1{sourceA, sourceB}, ObservedAt: formatTime(now), ValidFrom: formatTime(now), ValidUntil: formatTime(now.Add(time.Minute))}
	for index := range receipt.Sources {
		value, hashErr := sourceDigest(receipt.Sources[index])
		if hashErr != nil {
			t.Fatal(hashErr)
		}
		receipt.Sources[index].SourceSHA256 = value
	}
	receipt.ReceiptSHA256, err = receiptDigest(receipt)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCanonicalReceiptV1(raw); err != nil {
		t.Fatal(err)
	}
	collision := receipt
	collision.Sources[1].OriginASN = collision.Sources[0].OriginASN
	collision.Sources[1].SourceSHA256 = ""
	collision.Sources[1].SourceSHA256, _ = sourceDigest(collision.Sources[1])
	collision.ReceiptSHA256 = ""
	collision.ReceiptSHA256, _ = receiptDigest(collision)
	if _, err := CanonicalReceiptV1(collision); err == nil {
		t.Fatal("A/B ASN collision accepted")
	}
}

func TestObservationValidationRejectsTimeRoutePeerAndRDAPAttacks(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	verifier := testVerifier(t)
	runtimeSource, egressSource, observed := validSourceFixture(now, "A")
	tests := []struct {
		name   string
		mutate func(*sourceObservations)
		class  FailureClass
	}{
		{"stale-ripe", func(v *sourceObservations) { v.ripe.ObservedAt = now.Add(-5*time.Minute - time.Microsecond) }, FailureRIPEStat},
		{"future-views", func(v *sourceObservations) { v.views.ObservedAt = now.Add(2*time.Minute + time.Microsecond) }, FailureRouteViews},
		{"default-route", func(v *sourceObservations) { v.ripe.RoutedPrefix = "0.0.0.0/0" }, FailureRIPEStat},
		{"as-zero", func(v *sourceObservations) { v.ripe.OriginASN = 0 }, FailureRIPEStat},
		{"peer-order", func(v *sourceObservations) { v.views.Peers[0], v.views.Peers[1] = v.views.Peers[1], v.views.Peers[0] }, FailureRouteViews},
		{"single-collector", func(v *sourceObservations) {
			for index := range v.views.Peers {
				v.views.Peers[index].CollectorID = "rv-a"
			}
		}, FailureRouteViews},
		{"stale-rpki-sync", func(v *sourceObservations) { v.rpki.SynchronizedAt = now.Add(-6 * time.Minute) }, FailureRPKI},
		{"rdap-range", func(v *sourceObservations) { v.rdap.EndAddress = "8.8.8.7" }, FailureRDAP},
		{"bootstrap", func(v *sourceObservations) { v.rdap.BootstrapSHA256 = digest("wrong") }, FailureRDAP},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := observed
			candidate.views.Peers = append([]PeerObservation(nil), observed.views.Peers...)
			test.mutate(&candidate)
			_, _, err := verifier.validateSource(now, 0, runtimeSource, egressSource, candidate)
			if ClassOf(err) != test.class {
				t.Fatalf("got %#v want %s", err, test.class)
			}
		})
	}
}

func TestObservationValidityMarginAndFutureTimes(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	verifier := testVerifier(t)
	runtimeSource, egressSource, baseline := validSourceFixture(now, "A")
	tests := []struct {
		name   string
		class  FailureClass
		mutate func(*sourceObservations, time.Time)
	}{
		{name: "ripestat", class: FailureRIPEStat, mutate: func(v *sourceObservations, at time.Time) { v.ripe.ObservedAt = at }},
		{name: "routeviews", class: FailureRouteViews, mutate: func(v *sourceObservations, at time.Time) { v.views.ObservedAt = at }},
		{name: "routeviews peer", class: FailureRouteViews, mutate: func(v *sourceObservations, at time.Time) { v.views.Peers[0].ObservedAt = at }},
		{name: "rpki sync", class: FailureRPKI, mutate: func(v *sourceObservations, at time.Time) { v.rpki.SynchronizedAt = at }},
		{name: "rpki observation", class: FailureRPKI, mutate: func(v *sourceObservations, at time.Time) { v.rpki.ObservedAt = at }},
		{name: "rdap", class: FailureRDAP, mutate: func(v *sourceObservations, at time.Time) { v.rdap.ObservedAt = at }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := baseline
			candidate.views.Peers = append([]PeerObservation(nil), baseline.views.Peers...)
			test.mutate(&candidate, now.Add(-4*time.Minute-30*time.Second))
			_, _, err := verifier.validateSource(now, 0, runtimeSource, egressSource, candidate)
			var failure *Failure
			if !errors.As(err, &failure) || failure.Class != test.class || failure.Reason != ReasonTime {
				t.Fatalf("exact margin got %#v, want %s/%s", err, test.class, ReasonTime)
			}

			candidate = baseline
			candidate.views.Peers = append([]PeerObservation(nil), baseline.views.Peers...)
			observedAt := now.Add(-4*time.Minute - 30*time.Second + time.Microsecond)
			test.mutate(&candidate, observedAt)
			_, validUntil, err := verifier.validateSource(now, 0, runtimeSource, egressSource, candidate)
			if err != nil {
				t.Fatal(err)
			}
			if want := observedAt.Add(5 * time.Minute); !validUntil.Equal(want) {
				t.Fatalf("valid_until=%s want %s", validUntil, want)
			}

			candidate = baseline
			candidate.views.Peers = append([]PeerObservation(nil), baseline.views.Peers...)
			test.mutate(&candidate, now.Add(time.Microsecond))
			_, _, err = verifier.validateSource(now, 0, runtimeSource, egressSource, candidate)
			failure = nil
			if !errors.As(err, &failure) || failure.Class != test.class || failure.Reason != ReasonTime {
				t.Fatalf("future time got %#v, want %s/%s", err, test.class, ReasonTime)
			}
		})
	}
}

func testVerifier(t *testing.T) *Verifier {
	t.Helper()
	config := Config{VerifierBuildSHA256: digest("build"), IANAIPv4BootstrapSHA256: digest("v4"), IANAIPv6BootstrapSHA256: digest("v6"), RoutinatorInstanceID: "routinator-a", RoutinatorBuildSHA256: digest("r-build"), RoutinatorTALSetSHA256: digest("tal"), RoutinatorSPKISHA256: digest("spki")}
	config = bindTestManifest(config, time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC))
	verifier, err := NewVerifier(noopObserver{}, config)
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}
func bindTestManifest(config Config, now time.Time) Config {
	config.ObserverManifest = testManifest(now)
	raw, _ := CanonicalObserverManifestV1(config.ObserverManifest)
	config.ObserverManifestSHA256 = shaHex(raw)
	return config
}
func validSourceFixture(now time.Time, slot string) (finalityruntime.SourceReceiptV1, finalityegress.SourceReceiptV1, sourceObservations) {
	suffix := "a"
	host := "8.8.8.8/32"
	route := "8.8.8.0/24"
	asn := uint32(15169)
	owner := "rir:arin.net:net-a"
	start := "8.8.8.0"
	end := "8.8.8.255"
	if slot == "B" {
		suffix = "b"
		host = "1.1.1.1/32"
		route = "1.1.1.0/24"
		asn = 13335
		owner = "rir:apnic.net:net-b"
		start = "1.1.1.0"
		end = "1.1.1.255"
	}
	peers := []PeerObservation{{PeerASN: 13335, PeerAddress: "1.0.0.1", CollectorID: "rv-a", ASPathSHA256: digest("path-1-" + suffix), ObservedAt: now}, {PeerASN: 15169, PeerAddress: "8.8.4.4", CollectorID: "rv-b", ASPathSHA256: digest("path-2-" + suffix), ObservedAt: now}, {PeerASN: 19281, PeerAddress: "9.9.9.9", CollectorID: "rv-b", ASPathSHA256: digest("path-3-" + suffix), ObservedAt: now}}
	runtimeSource := finalityruntime.SourceReceiptV1{SourceSlot: slot, SourceSHA256: digest("runtime-source-" + suffix), ObservedEgressHostPrefix: host, EgressOriginASN: asn, EgressNetworkOwnerID: owner}
	egressSource := finalityegress.SourceReceiptV1{SourceSlot: slot, SourceSHA256: digest("egress-source-" + suffix), ObservedPeerHostPrefix: host}
	observed := sourceObservations{ripe: RouteObservation{HostPrefix: host, RoutedPrefix: route, OriginASN: asn, EvidenceSHA256: digest("ripe-" + suffix), ObservedAt: now}, views: RouteViewsObservation{HostPrefix: host, RoutedPrefix: route, OriginASN: asn, Peers: peers, EvidenceSHA256: digest("views-" + suffix), ObservedAt: now}, rpki: RPKIObservation{RoutedPrefix: route, OriginASN: asn, Validity: "valid", InstanceID: "routinator-a", BuildSHA256: digest("r-build"), TALSetSHA256: digest("tal"), SyncEvidenceSHA256: digest("sync-" + suffix), EvidenceSHA256: digest("rpki-" + suffix), SynchronizedAt: now, ObservedAt: now}, rdap: RDAPObservation{HostPrefix: host, ServiceHost: map[string]string{"a": "arin.net", "b": "apnic.net"}[suffix], Handle: map[string]string{"a": "net-a", "b": "net-b"}[suffix], NetworkOwnerID: owner, StartAddress: start, EndAddress: end, BootstrapSHA256: digest("v4"), EvidenceSHA256: digest("rdap-" + suffix), ObservedAt: now}}
	return runtimeSource, egressSource, observed
}
