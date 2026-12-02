package schema54approval

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type staticTrust struct {
	cp  Checkpoint
	err error
}
type panicTrust struct{}

func (*panicTrust) Current() (Checkpoint, error) { panic("boom") }

func (s staticTrust) Current() (Checkpoint, error) { return s.cp, s.err }

func fixture(t *testing.T) (Approval, Evidence, []byte, ed25519.PublicKey, Checkpoint) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"format":"test-only"}`)
	p := fmt.Sprintf("%x", sha256.Sum256(payload))
	q := fmt.Sprintf("%064x", 1)
	s := fmt.Sprintf("%064x", 2)
	mh := fmt.Sprintf("%064x", 3)
	c := Counts{31, 23, 17, 1, 3}
	m := make([]string, 75)
	for i := range m {
		m[i] = fmt.Sprintf("F|fixture.member.%03d", i)
	}
	mh, err = MemberIdentitySHA256V1(m)
	if err != nil {
		t.Fatal(err)
	}
	e := Evidence{ABI: EvidenceABIV1, QuerySHA: q, SQL086SHA: s, MigrationsSHA: q, MemberSHA: mh, Counts: c, Members: m, ServerVersionNum: 160014, SchemaVersion: 54, OCIIndexDigest: "sha256:" + fmt.Sprintf("%064x", 4), PlatformManifestDigest: "sha256:" + fmt.Sprintf("%064x", 5), OS: "linux", Architecture: "amd64", Digests: map[string]string{
		"AUTH_CLOSURE_V1.acl_sha256": s, "M29_M34_EXPLICIT_V1.catalog_sha256": s, "M29_V1.acl_sha256": s, "M29_V1.catalog_sha256": s, "M52_STUB.acl_sha256": s, "M52_STUB.catalog_sha256": s,
	}}
	h, err := recomputeEvidence(e)
	if err != nil {
		t.Fatal(err)
	}
	e.EvidenceSHA = h
	a := Approval{Status: "APPROVED", PayloadSHA: p, EvidenceSHA: h, Counts: c, Members: m, MinimumCheckpoint: 9, ApprovalID: "appr_test", SigningKeyID: "key1", Signature: ed25519.Sign(priv, payload)}
	n := time.Now().UTC()
	cp := Checkpoint{Sequence: 9, IssuedAt: n.Add(-time.Hour), NextUpdate: n.Add(time.Hour), Revoked: map[string]bool{}, ActiveKeys: map[string]bool{"key1": true}}
	return a, e, payload, pub, cp
}

func TestWouldOtherwisePassStillRejectsWithoutPinnedExternalVerifier(t *testing.T) {
	a, e, p, pub, cp := fixture(t)
	cp.SignatureVerified = true
	cp.LogProofVerified = true
	cp.FloorPersisted = true
	cp.LocalMonotonicFloor = cp.Sequence
	err := Validate(time.Now().UTC(), a, e, p, pub, staticTrust{cp: cp})
	if !errors.Is(err, ErrExternalTrustUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestActualEvidenceMembershipMutationsReject(t *testing.T) {
	a, e, p, pub, cp := fixture(t)
	now := time.Now().UTC()
	cases := map[string]func(*Evidence){
		"missing":                     func(x *Evidence) { x.Members = x.Members[:2] },
		"extra":                       func(x *Evidence) { x.Members = append(x.Members, "r:extra") },
		"swap":                        func(x *Evidence) { x.Members[1] = "r:swapped" },
		"same-count-different-member": func(x *Evidence) { x.Members = []string{"f:a", "r:different", "t:c"} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			x := e
			x.Members = append([]string(nil), e.Members...)
			mutate(&x)
			if err := Validate(now, a, x, p, pub, staticTrust{cp: cp}); !errors.Is(err, ErrRejected) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestCheckpointFailuresReject(t *testing.T) {
	a, e, p, pub, cp := fixture(t)
	now := time.Now().UTC()
	t.Run("old", func(t *testing.T) {
		x := cp
		x.Sequence = 8
		if err := Validate(now, a, e, p, pub, staticTrust{cp: x}); !errors.Is(err, ErrRejected) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("revoked", func(t *testing.T) {
		x := cp
		x.Revoked = map[string]bool{a.ApprovalID: true}
		if err := Validate(now, a, e, p, pub, staticTrust{cp: x}); !errors.Is(err, ErrRejected) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("offline", func(t *testing.T) {
		err := Validate(now, a, e, p, pub, staticTrust{err: errors.New("offline")})
		if !errors.Is(err, ErrExternalTrustUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestExampleStatusCanNeverActivate(t *testing.T) {
	a, e, p, pub, cp := fixture(t)
	a.Status = "EXAMPLE_NOT_APPROVED"
	if err := Validate(time.Now().UTC(), a, e, p, pub, staticTrust{cp: cp}); !errors.Is(err, ErrRejected) {
		t.Fatalf("got %v", err)
	}
}

func TestMalformedEvidenceAndNilTrustReject(t *testing.T) {
	a, e, p, pub, _ := fixture(t)
	e.QuerySHA = strings.Repeat("A", 64)
	if err := Validate(time.Now().UTC(), a, e, p, pub, nil); !errors.Is(err, ErrExternalTrustUnavailable) {
		t.Fatalf("nil trust got %v", err)
	}
	if validLowerHex(e.QuerySHA) {
		t.Fatal("uppercase hex accepted")
	}
}

func TestTypedNilAndPanicTrustRejectWithoutPanic(t *testing.T) {
	a, e, p, pub, _ := fixture(t)
	var typedNil *panicTrust
	if err := Validate(time.Now().UTC(), a, e, p, pub, typedNil); !errors.Is(err, ErrExternalTrustUnavailable) {
		t.Fatalf("typed nil: %v", err)
	}
	if err := Validate(time.Now().UTC(), a, e, p, pub, &panicTrust{}); !errors.Is(err, ErrExternalTrustUnavailable) {
		t.Fatalf("panic trust: %v", err)
	}
}
