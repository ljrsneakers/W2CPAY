package finalityanchorwitnessintentv2

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
)

func TestEndpointManifestIsContentAddressedAndFreezesProtocolProfileV2(t *testing.T) {
	fields := endpointManifestFieldsFixtureV2("principal.alpha", "namespace.alpha")
	baseline, err := NewEndpointManifestV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	baselineRaw, err := baseline.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	baselineDigest, err := baseline.SHA256V2()
	if err != nil || baselineDigest != digestBytesFixtureV2(baselineRaw) {
		t.Fatalf("digest=%q err=%v", baselineDigest, err)
	}
	view, err := baseline.FieldsV2()
	if err != nil || view != fields {
		t.Fatalf("manifest view=%+v expected=%+v err=%v", view, fields, err)
	}

	mutations := []struct {
		name   string
		mutate func(*EndpointManifestFieldsV2)
	}{
		{"server spki", func(value *EndpointManifestFieldsV2) { value.ServerSPKISHA256 = digestFixtureV2("other-server-spki") }},
		{"CA bundle", func(value *EndpointManifestFieldsV2) { value.ServerCABundleSHA256 = digestFixtureV2("other-ca-bundle") }},
		{"CA generation", func(value *EndpointManifestFieldsV2) { value.ServerCAGeneration++ }},
		{"client spki", func(value *EndpointManifestFieldsV2) {
			value.ClientCertificateSPKISHA256 = digestFixtureV2("other-client-spki")
		}},
		{"mapping generation", func(value *EndpointManifestFieldsV2) { value.ClientSPKIMappingGeneration++ }},
		{"policy digest", func(value *EndpointManifestFieldsV2) { value.WitnessPolicySHA256 = digestFixtureV2("other-policy") }},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			changedFields := fields
			mutation.mutate(&changedFields)
			changed, changedErr := NewEndpointManifestV2(changedFields)
			if changedErr != nil {
				t.Fatal(changedErr)
			}
			changedDigest, changedErr := changed.SHA256V2()
			if changedErr != nil || changedDigest == baselineDigest {
				t.Fatalf("changed digest=%q baseline=%q err=%v", changedDigest, baselineDigest, changedErr)
			}
		})
	}

	invalid := []struct {
		name   string
		mutate func(*EndpointManifestFieldsV2)
	}{
		{"leading-zero port", func(value *EndpointManifestFieldsV2) { value.HTTPSAuthority = "witness.example:0443" }},
		{"single-label DNS", func(value *EndpointManifestFieldsV2) {
			value.HTTPSAuthority, value.ServerName = "localhost:443", "localhost"
		}},
		{"too-short DNS", func(value *EndpointManifestFieldsV2) {
			value.HTTPSAuthority, value.ServerName = "a.b:443", "a.b"
		}},
		{"IP address", func(value *EndpointManifestFieldsV2) {
			value.HTTPSAuthority, value.ServerName = "127.0.0.1:443", "127.0.0.1"
		}},
		{"empty DNS label", func(value *EndpointManifestFieldsV2) { value.HTTPSAuthority, value.ServerName = "a..b:443", "a..b" }},
		{"leading hyphen", func(value *EndpointManifestFieldsV2) {
			value.HTTPSAuthority, value.ServerName = "-a.example:443", "-a.example"
		}},
		{"trailing hyphen", func(value *EndpointManifestFieldsV2) {
			value.HTTPSAuthority, value.ServerName = "a-.example:443", "a-.example"
		}},
		{"long DNS label", func(value *EndpointManifestFieldsV2) {
			name := strings.Repeat("a", 64) + ".example"
			value.HTTPSAuthority, value.ServerName = name+":443", name
		}},
		{"wrong ALPN", func(value *EndpointManifestFieldsV2) { value.ALPN = "h2" }},
		{"wrong prepare path", func(value *EndpointManifestFieldsV2) { value.PreparePath = "/prepare" }},
		{"wrong finalize path", func(value *EndpointManifestFieldsV2) { value.FinalizePath = "/finalize" }},
		{"wrong resolve path", func(value *EndpointManifestFieldsV2) { value.ResolvePath = "/latest" }},
		{"zero CA bundle", func(value *EndpointManifestFieldsV2) { value.ServerCABundleSHA256 = zeroDigestFixtureV2 }},
		{"zero CA generation", func(value *EndpointManifestFieldsV2) { value.ServerCAGeneration = 0 }},
		{"port zero", func(value *EndpointManifestFieldsV2) { value.HTTPSAuthority = "witness.example:0" }},
		{"port too high", func(value *EndpointManifestFieldsV2) { value.HTTPSAuthority = "witness.example:65536" }},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			changed := fields
			test.mutate(&changed)
			if _, err := NewEndpointManifestV2(changed); !errors.Is(err, ErrStoreInvariantV2) {
				t.Fatalf("error=%v", err)
			}
		})
	}

	originalRaw := cloneBytesV2(baselineRaw)
	baselineRaw[0] ^= 1
	repeated, err := baseline.CanonicalCopyV2()
	if err != nil || !bytes.Equal(repeated, originalRaw) {
		t.Fatalf("manifest alias changed internal raw: %v", err)
	}
	baseline.binding.raw[0] ^= 1
	if _, err := baseline.CanonicalCopyV2(); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("tampered manifest error=%v", err)
	}
	if _, err := baseline.FieldsV2(); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("tampered manifest fields error=%v", err)
	}
	if _, err := (EndpointManifestV2{}).FieldsV2(); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("zero manifest fields error=%v", err)
	}
}

func TestProtectedAuthorityMustCrossBindPolicyEffectAndExactRequestV2(t *testing.T) {
	fixture := newIntentFixtureV2(
		t, "intent.authority", "effect-authority", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.authority", "request.authority",
	)
	if _, err := newDurableIntentV2(fixture.spec, fixture.authority); err != nil {
		t.Fatal(err)
	}

	wrongEffect := newIntentFixtureV2(
		t, "intent.other-effect", "effect-other", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.authority", "request.authority",
	)
	if _, err := newDurableIntentV2(wrongEffect.spec, fixture.authority); !errors.Is(err, ErrIntentConflictV2) {
		t.Fatalf("wrong effect error=%v", err)
	}
	wrongRequest := newIntentFixtureV2(
		t, "intent.other-request", "effect-authority", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.authority", "request.changed-authority",
	)
	if _, err := newDurableIntentV2(wrongRequest.spec, fixture.authority); !errors.Is(err, ErrIntentConflictV2) {
		t.Fatalf("wrong request error=%v", err)
	}

	manifestFields := endpointManifestFieldsFixtureV2("principal.alpha", "namespace.alpha")
	manifest, err := NewEndpointManifestV2(manifestFields)
	if err != nil {
		t.Fatal(err)
	}
	fields := ProtectedIntentAuthorityFieldsV2{
		PrincipalID: fixture.principal, AuthorizedEffectID: fixture.effectID,
		AuthorizedStateNamespace:         "namespace.alpha",
		AuthorizedPrincipalBindingSHA256: digestFixtureV2("binding-alpha"),
		AllowedOperation:                 "prepare", AuthorizedIdempotencyKey: "idem.authority",
		AuthorizedMutationRequestSHA256: digestFixtureV2("placeholder"),
		CurrentPolicyRevision:           19, CurrentWitnessPolicySHA256: digestFixtureV2("different-policy"),
		EndpointManifest: manifest,
	}
	if _, err := NewProtectedIntentAuthorityV2(fields); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("mismatched current policy error=%v", err)
	}
}

func TestIntentAndDurableDocumentsAreDefensiveAndTamperEvidentV2(t *testing.T) {
	fixture := newIntentFixtureV2(
		t, "intent.defensive", "effect-defensive", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.defensive", "request.defensive",
	)
	requestInput := cloneBytesV2(fixture.requestRaw)
	spec, err := NewIntentSpecV2(IntentSpecFieldsV2{
		IntentID: "intent.alias", EffectID: digestFixtureV2("effect-alias"),
		PrincipalID: "principal.alpha", CanonicalRequestRaw: requestInput,
	})
	if err != nil {
		t.Fatal(err)
	}
	requestInput[0] ^= 1
	if _, _, err := spec.snapshotV2(); err != nil {
		t.Fatalf("caller input alias changed spec: %v", err)
	}
	expectedRequestSHA, err := finalityanchorexactresultv2.MutationRequestSHA256(fixture.requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	view, err := spec.FieldsV2()
	if err != nil || view.IntentID != "intent.alias" || view.EffectID != digestFixtureV2("effect-alias") ||
		view.PrincipalID != "principal.alpha" || view.StateNamespace != "namespace.alpha" ||
		view.Operation != "prepare" || view.IdempotencyKey != "idem.defensive" ||
		view.PrincipalBindingSHA256 != digestFixtureV2("binding-alpha") ||
		view.MutationRequestSHA256 != expectedRequestSHA ||
		!bytes.Equal(view.CanonicalRequestRaw, fixture.requestRaw) {
		t.Fatalf("spec view mismatch: %+v err=%v", view, err)
	}
	view.CanonicalRequestRaw[0] ^= 1
	repeatedView, err := spec.FieldsV2()
	if err != nil || !bytes.Equal(repeatedView.CanonicalRequestRaw, fixture.requestRaw) {
		t.Fatalf("spec view alias changed sealed input: %v", err)
	}

	tamperedSpec := fixture.spec
	tamperedSpec.binding.request.Evidence[0] ^= 1
	if _, _, err := tamperedSpec.snapshotV2(); !errors.Is(err, ErrIntentConflictV2) {
		t.Fatalf("tampered parsed request error=%v", err)
	}
	if _, err := tamperedSpec.FieldsV2(); !errors.Is(err, ErrIntentConflictV2) {
		t.Fatalf("tampered comparator view error=%v", err)
	}
	if _, err := (IntentSpecV2{}).FieldsV2(); !errors.Is(err, ErrIntentConflictV2) {
		t.Fatalf("zero comparator view error=%v", err)
	}

	clean := newIntentFixtureV2(
		t, "intent.durable", "effect-durable", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.durable", "request.durable",
	)
	intent, err := newDurableIntentV2(clean.spec, clean.authority)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := intent.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalDurableIntentV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := parsed.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	fields.CanonicalRequestRaw[0] ^= 1
	repeatedFields, err := parsed.FieldsV2()
	if err != nil || !bytes.Equal(repeatedFields.CanonicalRequestRaw, clean.requestRaw) {
		t.Fatalf("fields alias changed durable intent: %v", err)
	}
	raw[0] ^= 1
	repeatedRaw, err := parsed.CanonicalCopyV2()
	if err != nil || bytes.Equal(raw, repeatedRaw) {
		t.Fatalf("canonical alias was retained: %v", err)
	}
	parsed.binding.requestRaw[0] ^= 1
	if _, err := parsed.CanonicalCopyV2(); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("tampered durable request error=%v", err)
	}
	if _, err := ParseCanonicalDurableIntentV2(make([]byte, MaximumDurableIntentDocumentV2+1)); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("oversized durable intent error=%v", err)
	}
}

func TestInvalidSpecsAndSealedResultTamperingFailClosedV2(t *testing.T) {
	fixture := newIntentFixtureV2(
		t, "intent.invalid", "effect-invalid", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.invalid", "request.invalid",
	)
	for _, fields := range []IntentSpecFieldsV2{
		{},
		{IntentID: "intent.invalid", EffectID: zeroDigestFixtureV2, PrincipalID: "principal.alpha", CanonicalRequestRaw: fixture.requestRaw},
		{IntentID: "intent.invalid", EffectID: fixture.effectID, PrincipalID: "principal.alpha", CanonicalRequestRaw: append(fixture.requestRaw, '\n')},
	} {
		if _, err := NewIntentSpecV2(fields); !errors.Is(err, ErrIntentConflictV2) {
			t.Fatalf("invalid spec error=%v", err)
		}
	}

	store := newMemoryIntentStoreV2(fixture.authority)
	creator, err := NewCreatorV2(store)
	if err != nil {
		t.Fatal(err)
	}
	result := creator.Create(nil, fixture.spec)
	requireStatusFixtureV2(t, result, CreationUnavailableV2)
	result = creator.Create(context.Background(), fixture.spec)
	requireStatusFixtureV2(t, result, CreationKnownNewDispatchPermitV2)
	result.binding.seal = digestFixtureV2("tampered-result")
	if _, err := result.StatusV2(); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("tampered result error=%v", err)
	}
}
