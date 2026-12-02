package webhookendpoint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhooksecret"
)

type fakeRepo struct {
	resolved       Endpoint
	create, rotate RepositoryResult
	createCmd      CreateRepositoryCommand
	rotateCmd      RotateRepositoryCommand
}

func (f *fakeRepo) Resolve(context.Context, string, string, string) (Endpoint, error) {
	return f.resolved, nil
}
func (f *fakeRepo) Create(_ context.Context, c CreateRepositoryCommand) (RepositoryResult, error) {
	f.createCmd = c
	return f.create, nil
}
func (f *fakeRepo) RotateSecret(_ context.Context, c RotateRepositoryCommand) (RepositoryResult, error) {
	f.rotateCmd = c
	return f.rotate, nil
}
func (f *fakeRepo) Activate(context.Context, ActivateCommand) (RepositoryResult, error) {
	return RepositoryResult{Outcome: ResultActivated}, nil
}
func (f *fakeRepo) Disable(context.Context, MutationCommand) (RepositoryResult, error) {
	return RepositoryResult{Outcome: ResultDisabled}, nil
}

func security() SecurityContext {
	h := sha256.Sum256([]byte("x"))
	return SecurityContext{ActorID: "u", SessionID: "s", RequestID: "r", StepUpProofHash: h, StepUpBindingHash: h, RawBodyHash: h, IdempotencyKeyHash: h, ClientIP: netip.MustParseAddr("203.0.113.10"), UserAgent: "test"}
}
func uuidSeq() func() (string, error) {
	v := []string{"018f0000-0000-7000-8000-000000000001", "018f0000-0000-7000-8000-000000000002"}
	i := 0
	return func() (string, error) { x := v[i]; i++; return x, nil }
}
func manager(t *testing.T) *webhooksecret.Manager {
	t.Helper()
	m, e := webhooksecret.New(bytes.Repeat([]byte{7}, 32), 1)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(m.Wipe)
	return m
}

func TestNormalizeURL(t *testing.T) {
	got, e := NormalizeURL("https://EXAMPLE.com/hook?x=1")
	if e != nil || got != "https://example.com/hook?x=1" {
		t.Fatalf("got %q %v", got, e)
	}
	for _, v := range []string{"http://example.com", "https://127.0.0.1/x", "https://user@example.com", "https://example.com/#x", " https://example.com"} {
		if _, e := NormalizeURL(v); !errors.Is(e, ErrInvalidRequest) {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestCreateDisclosesSecretOnceAndPersistsOnlyEnvelope(t *testing.T) {
	r := &fakeRepo{create: RepositoryResult{Outcome: ResultCreated, IssuanceID: "018f0000-0000-7000-8000-000000000002", Endpoint: Endpoint{EndpointNo: "whep_abcdefghijklmnop"}}}
	s, e := New(r, manager(t), Options{GenerateUUID: uuidSeq(), Entropy: bytes.NewReader(bytes.Repeat([]byte{9}, 32)), Now: time.Now})
	if e != nil {
		t.Fatal(e)
	}
	out, e := s.Create(context.Background(), CreateCommand{Security: security(), MerchantID: "m", StoreID: "s", EndpointNo: "whep_abcdefghijklmnop", URL: "https://EXAMPLE.com", Description: "orders", Reason: "create endpoint"})
	if e != nil {
		t.Fatal(e)
	}
	defer out.Wipe()
	if !out.SecretDisclosed || len(out.Secret) != 32 || bytes.Equal(out.Secret, r.createCmd.Secret.Envelope.Ciphertext) {
		t.Fatal("one-time secret/envelope boundary failed")
	}
	if r.createCmd.URL != "https://example.com/" || len(r.createCmd.Secret.Envelope.Ciphertext) != 48 || len(r.createCmd.Secret.Envelope.Nonce) != 12 {
		t.Fatal("invalid persisted command")
	}
}

func TestCreateReplayNeverDisclosesGeneratedSecret(t *testing.T) {
	r := &fakeRepo{create: RepositoryResult{Outcome: ResultReplayed, Replayed: true, Endpoint: Endpoint{EndpointNo: "whep_abcdefghijklmnop"}}}
	s, _ := New(r, manager(t), Options{GenerateUUID: uuidSeq(), Entropy: bytes.NewReader(bytes.Repeat([]byte{9}, 32)), Now: time.Now})
	out, e := s.Create(context.Background(), CreateCommand{Security: security(), MerchantID: "m", StoreID: "s", EndpointNo: "whep_abcdefghijklmnop", URL: "https://example.com", Reason: "create endpoint"})
	if e != nil {
		t.Fatal(e)
	}
	if out.SecretDisclosed || len(out.Secret) != 0 || out.RecoveryAction == "" {
		t.Fatal("replay disclosed or omitted recovery guidance")
	}
}

func TestRotateBindsNextVersionAndCAS(t *testing.T) {
	r := &fakeRepo{resolved: Endpoint{ID: "018f0000-0000-7000-8000-000000000009", MerchantID: "m", StoreID: "s", EndpointNo: "whep_abcdefghijklmnop", Version: 4, SecretVersion: 2}, rotate: RepositoryResult{Outcome: ResultRotated, IssuanceID: "018f0000-0000-7000-8000-000000000001"}}
	s, _ := New(r, manager(t), Options{GenerateUUID: func() (string, error) { return "018f0000-0000-7000-8000-000000000001", nil }, Entropy: bytes.NewReader(bytes.Repeat([]byte{8}, 32)), Now: time.Now})
	out, e := s.RotateSecret(context.Background(), MutationCommand{Security: security(), MerchantID: "m", StoreID: "s", EndpointNo: "whep_abcdefghijklmnop", ExpectedVersion: 4, Reason: "scheduled rotation", GraceSeconds: 300})
	if e != nil {
		t.Fatal(e)
	}
	defer out.Wipe()
	if r.rotateCmd.Secret.SecretVersion != 3 || len(out.Secret) != 32 {
		t.Fatal("rotation version/secret mismatch")
	}
}

func TestActivateRequiresFreshBoundVerification(t *testing.T) {
	r := &fakeRepo{}
	now := time.Date(2026, 8, 1, 1, 0, 0, 0, time.UTC)
	s, _ := New(r, manager(t), Options{GenerateUUID: uuidSeq(), Entropy: bytes.NewReader(make([]byte, 64)), Now: func() time.Time { return now }})
	h := sha256.Sum256([]byte("url"))
	base := MutationCommand{Security: security(), MerchantID: "m", StoreID: "s", EndpointNo: "whep_abcdefghijklmnop", ExpectedVersion: 1, Reason: "verified"}
	valid := ActivateCommand{MutationCommand: base, VerificationID: "v", VerificationEndpointNo: base.EndpointNo, VerificationProofHash: h, VerifiedURLHash: h, VerifiedEndpointVersion: 1, VerifiedAt: now.Add(-time.Minute), VerificationExpiresAt: now.Add(time.Minute)}
	stale := valid
	stale.VerifiedAt = now.Add(-11 * time.Minute)
	if _, e := s.Activate(context.Background(), stale); !errors.Is(e, ErrInvalidRequest) {
		t.Fatalf("stale verification: %v", e)
	}
	wrong := valid
	wrong.VerificationEndpointNo = "whep_otherabcdefghijkl"
	if _, e := s.Activate(context.Background(), wrong); !errors.Is(e, ErrInvalidRequest) {
		t.Fatal("accepted cross-endpoint evidence")
	}
	if _, e := s.Activate(context.Background(), valid); e != nil {
		t.Fatal(e)
	}
}
