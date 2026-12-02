package finalityegressnetwork

import (
	"testing"
	"time"
)

func TestPinnedObserverManifestAndControlCollisions(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	manifest := testManifest(now)
	raw, err := CanonicalObserverManifestV1(manifest)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := NewPinnedObserverManifest(raw, shaHex(raw), now)
	if err != nil || parsed.Sequence != 1 {
		t.Fatalf("parsed=%#v err=%v", parsed, err)
	}
	if _, err := NewPinnedObserverManifest(raw, digest("wrong"), now); ClassOf(err) != FailureTrust {
		t.Fatalf("pin: %#v", err)
	}
	manifest.RouteViews.OperatorControlID = manifest.RIPEStat.OperatorControlID
	if _, err := CanonicalObserverManifestV1(manifest); err == nil {
		t.Fatal("control collision accepted")
	}
}

func TestObserverManifestRejectsUnsafeOriginsAndExpiry(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		mutate func(*ObserverManifestV1)
	}{
		{name: "http", mutate: func(v *ObserverManifestV1) { v.RIPEStat.HTTPSOrigin = "http://stat.example" }},
		{name: "credentials", mutate: func(v *ObserverManifestV1) { v.RIPEStat.HTTPSOrigin = "https://user@example.com" }},
		{name: "path", mutate: func(v *ObserverManifestV1) { v.RIPEStat.HTTPSOrigin = "https://stat.example/api" }},
		{name: "long-life", mutate: func(v *ObserverManifestV1) { v.ExpiresAt = formatTime(now.Add(91 * 24 * time.Hour)) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := testManifest(now)
			test.mutate(&value)
			if _, err := CanonicalObserverManifestV1(value); err == nil {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
	value := testManifest(now)
	raw, _ := CanonicalObserverManifestV1(value)
	if _, err := NewPinnedObserverManifest(raw, shaHex(raw), now.Add(25*time.Hour)); ClassOf(err) != FailureTrust {
		t.Fatalf("expiry: %#v", err)
	}
	for _, boundary := range []struct {
		name      string
		remaining time.Duration
		accepted  bool
	}{
		{name: "exact minimum", remaining: minimumReceiptValidityV1},
		{name: "one microsecond beyond minimum", remaining: minimumReceiptValidityV1 + time.Microsecond, accepted: true},
	} {
		t.Run(boundary.name, func(t *testing.T) {
			candidate := testManifest(now)
			candidate.ExpiresAt = formatTime(now.Add(boundary.remaining))
			candidateRaw, err := CanonicalObserverManifestV1(candidate)
			if err != nil {
				t.Fatal(err)
			}
			_, err = NewPinnedObserverManifest(candidateRaw, shaHex(candidateRaw), now)
			if boundary.accepted && err != nil {
				t.Fatal(err)
			}
			if !boundary.accepted && ClassOf(err) != FailureTrust {
				t.Fatalf("got %#v, want trust time failure", err)
			}
		})
	}
}

func testManifest(now time.Time) ObserverManifestV1 {
	return ObserverManifestV1{
		Schema: ObserverManifestSchemaV1, VerificationPolicyVersion: 1, Sequence: 1,
		IssuedAt: formatTime(now.Add(-time.Hour)), NotBefore: formatTime(now.Add(-time.Hour)), ExpiresAt: formatTime(now.Add(24 * time.Hour)),
		RIPEStat:      ObserverIdentityV1{ObserverID: "ripestat-a", OperatorControlID: "ripe-operator", TrustRootID: "ripe-root", ImplementationID: "ripestat-api-v1", HTTPSOrigin: "https://stat.ripe.net"},
		RouteViews:    ObserverIdentityV1{ObserverID: "routeviews-a", OperatorControlID: "routeviews-operator", TrustRootID: "routeviews-root", ImplementationID: "routeviews-api-v1", HTTPSOrigin: "https://api.routeviews.org"},
		Routinator:    ObserverIdentityV1{ObserverID: "routinator-a", OperatorControlID: "routinator-operator", TrustRootID: "routinator-root", ImplementationID: "routinator-v1", HTTPSOrigin: "https://routinator.example"},
		RDAPBootstrap: ObserverIdentityV1{ObserverID: "iana-rdap-a", OperatorControlID: "iana-operator", TrustRootID: "iana-root", ImplementationID: "iana-rdap-bootstrap-v1", HTTPSOrigin: "https://data.iana.org"},
	}
}
