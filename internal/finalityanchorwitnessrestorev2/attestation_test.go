package finalityanchorwitnessrestorev2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
)

func TestControllerAttestationVerifyAndTamperV2(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	manifest, e := NewReconciliationManifestV2(manifestFieldsFixtureV2())
	if e != nil {
		t.Fatal(e)
	}
	a, e := NewControllerAttestationV2("controller.candidate", manifest, priv)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := a.CanonicalCopyV2()
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := ParseCanonicalControllerAttestationV2(raw)
	if e != nil {
		t.Fatal(e)
	}
	verified, e := VerifyControllerAttestationV2(parsed, "controller.candidate", pub, 1700000000000001)
	if e != nil {
		t.Fatal(e)
	}
	m, key, at, through, e := verified.SnapshotV2()
	if e != nil || key != "controller.candidate" || at != 1700000000000001 || through != 1700000060000000 {
		t.Fatalf("snapshot key=%s at=%d through=%d err=%v", key, at, through, e)
	}
	if sha, _ := m.SHA256V2(); sha != digestBytesV2(mustManifestRawV2(t, manifest)) {
		t.Fatal("manifest drift")
	}
	raw[len(raw)-2] ^= 1
	if _, e = ParseCanonicalControllerAttestationV2(raw); !errors.Is(e, ErrRestoreManifestV2) {
		t.Fatalf("tamper accepted: %v", e)
	}
}
func TestControllerAttestationRejectsWrongKeyAndTimeV2(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	m, _ := NewReconciliationManifestV2(manifestFieldsFixtureV2())
	a, _ := NewControllerAttestationV2("controller.candidate", m, priv)
	cases := []struct {
		key string
		pub ed25519.PublicKey
		at  uint64
	}{{"controller.other", pub, 1700000000000001}, {"controller.candidate", other, 1700000000000001}, {"controller.candidate", pub, 1699999999999999}, {"controller.candidate", pub, 1700000060000000}}
	for _, c := range cases {
		if _, e := VerifyControllerAttestationV2(a, c.key, c.pub, c.at); !errors.Is(e, ErrRestoreManifestV2) {
			t.Fatalf("accepted %+v: %v", c, e)
		}
	}
}

func TestControllerAttestationAccessorsAndDefensiveCopiesV2(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	m, _ := NewReconciliationManifestV2(manifestFieldsFixtureV2())
	a, e := NewControllerAttestationV2("controller.candidate", m, priv)
	if e != nil {
		t.Fatal(e)
	}
	f, e := a.FieldsV2()
	if e != nil || f.ControllerKeyID != "controller.candidate" || len(f.Signature) != ed25519.SignatureSize {
		t.Fatalf("fields: %+v err=%v", f, e)
	}
	originalManifest := bytes.Clone(f.ManifestRaw)
	f.ManifestRaw[0] ^= 1
	f.Signature[0] ^= 1
	f2, e := a.FieldsV2()
	if e != nil || !bytes.Equal(f2.ManifestRaw, originalManifest) {
		t.Fatalf("accessor aliases sealed evidence: %v", e)
	}
	raw, _ := a.CanonicalCopyV2()
	sha, e := a.SHA256V2()
	if e != nil || sha != digestBytesV2(raw) {
		t.Fatalf("digest=%s err=%v", sha, e)
	}
}

func TestControllerAttestationRejectsMalformedInputsV2(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	m, _ := NewReconciliationManifestV2(manifestFieldsFixtureV2())
	if _, e := NewControllerAttestationV2("bad key", m, priv); !errors.Is(e, ErrRestoreManifestV2) {
		t.Fatalf("bad key accepted: %v", e)
	}
	if _, e := NewControllerAttestationV2("controller.candidate", m, ed25519.PrivateKey{1}); !errors.Is(e, ErrRestoreManifestV2) {
		t.Fatalf("bad private key accepted: %v", e)
	}
	for _, raw := range [][]byte{nil, []byte("{}"), bytes.Repeat([]byte{'x'}, MaximumControllerAttestationV2+1)} {
		if _, e := ParseCanonicalControllerAttestationV2(raw); !errors.Is(e, ErrRestoreManifestV2) {
			t.Fatalf("malformed input accepted: %v", e)
		}
	}
	a, _ := NewControllerAttestationV2("controller.candidate", m, priv)
	raw, _ := a.CanonicalCopyV2()
	var document map[string]any
	if e := json.Unmarshal(raw, &document); e != nil {
		t.Fatal(e)
	}
	document["unknown"] = true
	unknown, _ := json.Marshal(document)
	if _, e := ParseCanonicalControllerAttestationV2(unknown); !errors.Is(e, ErrRestoreManifestV2) {
		t.Fatalf("unknown field accepted: %v", e)
	}
	document = map[string]any{"schema": ControllerAttestationSchemaV2, "controller_key_id": "controller.candidate", "manifest_sha256": bytes.Repeat([]byte{'0'}, 64), "manifest_base64": "!", "signature_base64": "!"}
	malformed, _ := json.Marshal(document)
	if _, e := ParseCanonicalControllerAttestationV2(malformed); !errors.Is(e, ErrRestoreManifestV2) {
		t.Fatalf("bad base64 accepted: %v", e)
	}
	if _, _, _, _, e := (VerifiedControllerAttestationV2{}).SnapshotV2(); !errors.Is(e, ErrRestoreManifestV2) {
		t.Fatalf("zero verified attestation accepted: %v", e)
	}
}

func mustManifestRawV2(t *testing.T, m ReconciliationManifestV2) []byte {
	t.Helper()
	r, e := m.CanonicalCopyV2()
	if e != nil {
		t.Fatal(e)
	}
	return r
}
