package finalityanchorwitnessdispatchv2

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestCanonicalServerCABundleStrictOrderingAndLimitsV2(t *testing.T) {
	first := newPKIFixtureV2(t, "first.witness.test")
	second := newPKIFixtureV2(t, "second.witness.test")
	raw, err := CanonicalServerCABundleV2([][]byte{second.caDER, first.caDER})
	if err != nil {
		t.Fatal(err)
	}
	var document serverCABundleDocumentV2
	if err = json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	left, _ := strictBase64URLV2.DecodeString(document.CertificatesDERBase64[0])
	right, _ := strictBase64URLV2.DecodeString(document.CertificatesDERBase64[1])
	if digestTestV2(left) >= digestTestV2(right) {
		t.Fatal("CA certificates not sorted by DER SHA-256")
	}
	if _, err = parseCanonicalServerCABundleV2(raw); err != nil {
		t.Fatal(err)
	}
	if _, err = CanonicalServerCABundleV2([][]byte{first.caDER, first.caDER}); !errors.Is(err, ErrEndpointInvariantV2) {
		t.Fatalf("duplicate CA error=%v", err)
	}
	if _, err = CanonicalServerCABundleV2(nil); !errors.Is(err, ErrEndpointInvariantV2) {
		t.Fatalf("empty CA error=%v", err)
	}
	if _, err = CanonicalServerCABundleV2([][]byte{make([]byte, MaximumServerCABundleV2+1)}); !errors.Is(err, ErrEndpointInvariantV2) {
		t.Fatalf("oversized CA input error=%v", err)
	}

	unsorted, _ := json.Marshal(serverCABundleDocumentV2{
		Schema: ServerCABundleSchemaV2,
		CertificatesDERBase64: []string{
			base64.RawURLEncoding.EncodeToString(right), base64.RawURLEncoding.EncodeToString(left),
		},
	})
	for name, invalid := range map[string][]byte{
		"unsorted": unsorted,
		"trailing": append(append([]byte(nil), raw...), '\n'),
		"unknown":  []byte(`{"schema":"w2cpay.finality-anchor-witness-ca-bundle.v2","certificates_der_base64":[],"extra":true}`),
		"pem":      []byte("-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, parseErr := parseCanonicalServerCABundleV2(invalid); !errors.Is(parseErr, ErrEndpointInvariantV2) {
				t.Fatalf("error=%v", parseErr)
			}
		})
	}
	raw[0] ^= 1
	if _, err = parseCanonicalServerCABundleV2(raw); !errors.Is(err, ErrEndpointInvariantV2) {
		t.Fatalf("mutated CA error=%v", err)
	}
}

func TestProtectedEndpointBindsManifestGenerationsCertificateAndRedactsV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	snapshot, err := fixture.endpoint.snapshotV2()
	if err != nil || snapshot.policyRevision != 19 || snapshot.caGeneration != 7 || snapshot.mappingGeneration != 9 ||
		snapshot.manifestFields.HTTPSAuthority != "witness.test:443" || snapshot.manifestFields.ServerName != "witness.test" {
		t.Fatalf("snapshot=%+v err=%v", snapshot, err)
	}
	config := snapshot.clientConfigV2()
	if config.Endpoint != "https://witness.test:443" || config.ServerName != "witness.test" ||
		config.ServerLeafSPKISHA256 != fixture.pki.serverSPKI || config.PrincipalID != "principal.primary" ||
		config.MutationTimeout != ClientMutationBudgetV2 || config.ResolveBudget != ClientResolveBudgetV2 ||
		config.RootCAs == nil || len(config.ClientCertificate.Certificate) == 0 {
		t.Fatalf("client config mismatch: %+v", config)
	}
	if DispatchBudgetV2 <= MinimumCallbackBudgetV2 ||
		MinimumCallbackBudgetV2 != ClientMutationBudgetV2+ClientResolveBudgetV2+
			ClientShutdownMarginV2+StoreCompletionMarginV2 {
		t.Fatal("dispatch budget proof constants drifted")
	}

	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		rendered := fmt.Sprintf(format, fixture.endpoint)
		if rendered != "<redacted>" && rendered != `"<redacted>"` {
			t.Fatalf("format %s leaked: %s", format, rendered)
		}
		if strings.Contains(rendered, fixture.pki.clientSPKI) || strings.Contains(rendered, "PrivateKey") {
			t.Fatalf("format %s exposed key material", format)
		}
	}
	if _, err = fixture.endpoint.MarshalJSON(); !errors.Is(err, ErrNotSerializableV2) {
		t.Fatal(err)
	}
	if _, err = fixture.endpoint.MarshalBinary(); !errors.Is(err, ErrNotSerializableV2) {
		t.Fatal(err)
	}
	if _, err = fixture.endpoint.MarshalText(); !errors.Is(err, ErrNotSerializableV2) {
		t.Fatal(err)
	}
	var zero ProtectedCurrentEndpointV2
	if err = zero.UnmarshalJSON(nil); !errors.Is(err, ErrNotSerializableV2) {
		t.Fatal(err)
	}
	if err = zero.UnmarshalBinary(nil); !errors.Is(err, ErrNotSerializableV2) {
		t.Fatal(err)
	}
	if err = zero.UnmarshalText(nil); !errors.Is(err, ErrNotSerializableV2) {
		t.Fatal(err)
	}
}

func TestProtectedEndpointRejectsEveryIndependentBindingMismatchV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	manifestFields, err := fixture.manifest.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	base := ProtectedCurrentEndpointFieldsV2{
		CurrentPolicyRevision: 19, CurrentWitnessPolicySHA256: manifestFields.WitnessPolicySHA256,
		CurrentServerCAGeneration: 7, CurrentClientSPKIMappingGeneration: 9,
		EndpointManifest: fixture.manifest, CanonicalServerCABundleRaw: fixture.pki.caBundleRaw,
		ClientCertificate: fixture.pki.client,
	}
	other := newPKIFixtureV2(t, "other.witness.test")
	tests := []struct {
		name   string
		mutate func(*ProtectedCurrentEndpointFieldsV2)
	}{
		{"zero policy revision", func(value *ProtectedCurrentEndpointFieldsV2) { value.CurrentPolicyRevision = 0 }},
		{"policy digest", func(value *ProtectedCurrentEndpointFieldsV2) {
			value.CurrentWitnessPolicySHA256 = digestTestV2([]byte("other-policy"))
		}},
		{"CA generation", func(value *ProtectedCurrentEndpointFieldsV2) { value.CurrentServerCAGeneration++ }},
		{"mapping generation", func(value *ProtectedCurrentEndpointFieldsV2) { value.CurrentClientSPKIMappingGeneration++ }},
		{"CA bytes", func(value *ProtectedCurrentEndpointFieldsV2) { value.CanonicalServerCABundleRaw = other.caBundleRaw }},
		{"private key mismatch", func(value *ProtectedCurrentEndpointFieldsV2) {
			value.ClientCertificate.PrivateKey = other.client.PrivateKey
		}},
		{"certificate mismatch", func(value *ProtectedCurrentEndpointFieldsV2) { value.ClientCertificate = other.client }},
		{"missing private key", func(value *ProtectedCurrentEndpointFieldsV2) { value.ClientCertificate.PrivateKey = nil }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			changed := base
			test.mutate(&changed)
			if _, endpointErr := NewProtectedCurrentEndpointV2(changed); !errors.Is(endpointErr, ErrEndpointInvariantV2) {
				t.Fatalf("error=%v", endpointErr)
			}
		})
	}
}

func TestProtectedEndpointDefensiveCopiesAndTamperSealV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	caInput := append([]byte(nil), fixture.pki.caBundleRaw...)
	certificateInput := cloneCertificateV2(fixture.pki.client)
	endpoint, err := NewProtectedCurrentEndpointV2(ProtectedCurrentEndpointFieldsV2{
		CurrentPolicyRevision: 19, CurrentWitnessPolicySHA256: digestTestV2([]byte("witness-policy-primary")),
		CurrentServerCAGeneration: 7, CurrentClientSPKIMappingGeneration: 9,
		EndpointManifest: fixture.manifest, CanonicalServerCABundleRaw: caInput, ClientCertificate: certificateInput,
	})
	if err != nil {
		t.Fatal(err)
	}
	caInput[0] ^= 1
	certificateInput.Certificate[0][0] ^= 1
	if _, err = endpoint.snapshotV2(); err != nil {
		t.Fatalf("caller aliases changed endpoint: %v", err)
	}
	endpoint.binding.caBundleRaw[0] ^= 1
	if _, err = endpoint.snapshotV2(); !errors.Is(err, ErrEndpointInvariantV2) {
		t.Fatalf("tampered endpoint error=%v", err)
	}
	if _, err = (ProtectedCurrentEndpointV2{}).snapshotV2(); !errors.Is(err, ErrEndpointInvariantV2) {
		t.Fatalf("zero endpoint error=%v", err)
	}
}

func TestCallbackTokensHaveDistinctIdentityV2(t *testing.T) {
	left := &callbackReturnV2{token: 1}
	right := &callbackReturnV2{token: 1}
	if left == right {
		t.Fatal("distinct callback tokens shared an address")
	}
	if got := fmt.Sprintf("%#v", left); got != "<redacted-callback-return>" {
		t.Fatalf("callback token format=%q", got)
	}
}
