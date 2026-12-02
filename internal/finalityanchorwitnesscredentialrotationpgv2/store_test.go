package finalityanchorwitnesscredentialrotationpgv2

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationapprovalv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

func TestValidateRotationV2(t *testing.T) {
	fields := rotationFixtureV2(t)
	manifest, raw, digest, err := validateRotationV2("principal.candidate", fields)
	if err != nil || len(raw) == 0 || !digestV2.MatchString(digest) {
		t.Fatalf("valid rotation rejected: raw=%d digest=%q err=%v", len(raw), digest, err)
	}
	manifestDigest, err := manifest.SHA256V2()
	if err != nil || manifestDigest != digest {
		t.Fatalf("manifest digest mismatch: %q %v", manifestDigest, err)
	}
	if _, _, _, err = validateRotationV2("principal.candidate", fields); err != nil {
		t.Fatalf("identical second validation rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*RotationFieldsV2)
	}{
		{"principal", func(value *RotationFieldsV2) { value.NewManifestFields.ClientPrincipalID = "principal.other" }},
		{"old manifest", func(value *RotationFieldsV2) { value.ExpectedOldManifestSHA256 = "bad" }},
		{"old spki", func(value *RotationFieldsV2) { value.ExpectedOldClientSPKISHA256 = "bad" }},
		{"generation", func(value *RotationFieldsV2) { value.NewManifestFields.ClientSPKIMappingGeneration = 8 }},
		{"locator", func(value *RotationFieldsV2) { value.CredentialLocator = "../bad:locator" }},
		{"empty chain", func(value *RotationFieldsV2) { value.ClientCertificateChainDER = nil }},
		{"bad cert", func(value *RotationFieldsV2) { value.ClientCertificateChainDER[0] = []byte("not-der") }},
		{"wrong spki", func(value *RotationFieldsV2) {
			value.NewManifestFields.ClientCertificateSPKISHA256 = digestTextFixtureV2("wrong")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			changed := cloneRotationFixtureV2(fields)
			test.mutate(&changed)
			if _, _, _, err := validateRotationV2("principal.candidate", changed); !errors.Is(err, ErrStoreInvariantV2) {
				t.Fatalf("invalid rotation accepted: %v", err)
			}
		})
	}
}

func TestStoreConstructionAndClassificationV2(t *testing.T) {
	if _, err := NewApprovalRegistrarV2(nil, nil, ApprovalRoleSecurityV2); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("nil approval registrar accepted: %v", err)
	}
	if err := (*ApprovalRegistrarV2)(nil).RegisterV2(context.Background(), finalityanchorwitnesscredentialrotationapprovalv2.VerifiedAttestationV2{}); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("nil approval registrar call accepted: %v", err)
	}
	if status, err := (*ApprovalRegistrarV2)(nil).ResolveV2(context.Background(), finalityanchorwitnesscredentialrotationapprovalv2.VerifiedAttestationV2{}); !errors.Is(err, ErrStoreInvariantV2) || status != "" {
		t.Fatalf("nil approval resolver call accepted: status=%s err=%v", status, err)
	}
	if _, err := NewApproved(nil, ConfigV2{}, nil); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("nil approved verifier accepted: %v", err)
	}
	var approved *ApprovedStoreV2
	if _, err := approved.RotateApproved(context.Background(), finalityanchorwitnesscredentialrotationapprovalv2.ApprovedRotationV2{}); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("nil approved store accepted: %v", err)
	}
	provider := &proofProviderFixtureV2{}
	if _, err := newStoreV2(nil, ConfigV2{PrincipalID: "principal.candidate", Provisioner: provider}); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("nil pool accepted: %v", err)
	}
	if _, err := newStoreV2(&pgxpool.Pool{}, ConfigV2{PrincipalID: "bad principal", Provisioner: provider}); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("invalid principal accepted: %v", err)
	}
	tests := []struct {
		err  error
		want error
	}{
		{&pgconn.PgError{Code: "P2301"}, ErrConflictV2},
		{&pgconn.PgError{Code: "P2103"}, ErrConflictV2},
		{&pgconn.PgError{Code: "23505"}, ErrConflictV2},
		{&pgconn.PgError{Code: "P2302"}, ErrStoreInvariantV2},
		{&pgconn.PgError{Code: "42501"}, ErrStoreInvariantV2},
		{context.Canceled, ErrUnavailableV2},
		{context.DeadlineExceeded, ErrUnavailableV2},
		{io.EOF, ErrUnavailableV2},
		{errors.New("transport"), ErrUnavailableV2},
	}
	for _, test := range tests {
		if got := classifyPreCommitV2(test.err); !errors.Is(got, test.want) {
			t.Fatalf("classify %v: got %v want %v", test.err, got, test.want)
		}
	}
}

func TestApprovalRegistrationClassificationV2(t *testing.T) {
	for _, test := range []struct {
		err  error
		want error
	}{
		{nil, nil},
		{&pgconn.PgError{Code: "P2301"}, ErrConflictV2},
		{&pgconn.PgError{Code: "23505"}, ErrConflictV2},
		{&pgconn.PgError{Code: "P2302"}, ErrStoreInvariantV2},
		{&pgconn.PgError{Code: "42501"}, ErrStoreInvariantV2},
		{&pgconn.PgError{Code: "25001"}, ErrStoreInvariantV2},
		{errors.New("transport"), ErrCommitUnknownV2},
	} {
		got := classifyApprovalRegistrationErrorV2(test.err)
		if !errors.Is(got, test.want) || (test.want == nil && got != nil) {
			t.Fatalf("classify %v: got=%v want=%v", test.err, got, test.want)
		}
	}
}

func TestApprovalResolutionStatusConstantsV2(t *testing.T) {
	if ApprovalResolutionMissingV2 != "MISSING" || ApprovalResolutionExactV2 != "EXACT" ||
		ApprovalResolutionMissingV2 == ApprovalResolutionExactV2 {
		t.Fatal("approval resolution status constants drifted")
	}
}

func TestDefensiveHelpersV2(t *testing.T) {
	if classifyPreCommitV2(nil) != nil {
		t.Fatal("nil error was classified")
	}
	original := [][]byte{{1, 2, 3}}
	cloned := cloneChainV2(original)
	cloned[0][0] = 9
	if original[0][0] != 1 {
		t.Fatal("certificate chain clone aliases input")
	}
	if !constantStringV2("same", "same") || constantStringV2("same", "diff") || constantStringV2("a", "aa") {
		t.Fatal("constant string comparison mismatch")
	}
	fields := rotationFixtureV2(t)
	fields.ExpectedPolicyRevision = 0
	if _, _, _, err := validateRotationV2("principal.candidate", fields); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("zero revision accepted: %v", err)
	}
	fields = rotationFixtureV2(t)
	fields.ClientCertificateChainDER = make([][]byte, 9)
	if _, _, _, err := validateRotationV2("principal.candidate", fields); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("oversized chain accepted: %v", err)
	}
}

func rotationFixtureV2(t *testing.T) RotationFieldsV2 {
	t.Helper()
	der, spki := certificateFixtureV2(t)
	return RotationFieldsV2{
		ExpectedPolicyRevision:       19,
		ExpectedOldManifestSHA256:    digestTextFixtureV2("old-manifest"),
		ExpectedOldMappingGeneration: 8,
		ExpectedOldClientSPKISHA256:  digestTextFixtureV2("old-client"),
		NewManifestFields: finalityanchorwitnessintentv2.EndpointManifestFieldsV2{
			HTTPSAuthority: "witness.example:443", ServerName: "witness.example", ALPN: "http/1.1",
			ServerSPKISHA256: digestTextFixtureV2("server"), ServerCABundleSHA256: digestTextFixtureV2("ca"),
			ServerCAGeneration: 7, ClientPrincipalID: "principal.candidate",
			ClientCertificateSPKISHA256: spki, ClientSPKIMappingGeneration: 9,
			WitnessNamespace: "namespace.candidate", WitnessPolicySHA256: digestTextFixtureV2("policy"),
			PreparePath: "/v2/prepare", FinalizePath: "/v2/finalize",
			ResolvePath: "/v2/idempotency-results/resolve",
		},
		ClientCertificateChainDER: [][]byte{der},
		CredentialLocator:         "hsm.client-candidate-generation-9",
	}
}

func cloneRotationFixtureV2(value RotationFieldsV2) RotationFieldsV2 {
	value.ClientCertificateChainDER = cloneChainV2(value.ClientCertificateChainDER)
	return value
}

func certificateFixtureV2(t *testing.T) ([]byte, string) {
	t.Helper()
	der, spki, _ := certificateAndKeyFixtureV2(t)
	return der, spki
}

func certificateAndKeyFixtureV2(t *testing.T) ([]byte, string, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "candidate-client"},
		NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(2000000000, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return der, hex.EncodeToString(digest[:]), key
}

type proofLeaseFixtureV2 struct {
	signer       crypto.Signer
	panicSigner  bool
	panicRelease bool
}

func (lease *proofLeaseFixtureV2) SignerV2() crypto.Signer {
	if lease.panicSigner {
		panic("signer fixture panic")
	}
	return lease.signer
}
func (lease *proofLeaseFixtureV2) ReleaseV2(context.Context) error {
	if lease.panicRelease {
		panic("release fixture panic")
	}
	return nil
}

type proofProviderFixtureV2 struct {
	signer       crypto.Signer
	panicAcquire bool
}

func (provider *proofProviderFixtureV2) AcquireCredentialProofV2(
	context.Context,
	CredentialSelectorV2,
) (CredentialProofLeaseV2, error) {
	if provider.panicAcquire {
		panic("provider fixture panic")
	}
	return &proofLeaseFixtureV2{signer: provider.signer}, nil
}

func TestCredentialPrivateKeyProofV2(t *testing.T) {
	der, spki, key := certificateAndKeyFixtureV2(t)
	selector := CredentialSelectorV2{
		CredentialLocator: "hsm.client-candidate-generation-9", PrincipalID: "principal.candidate",
		MappingGeneration: 9, ClientCertificateSPKISHA256: spki,
	}
	lease := &proofLeaseFixtureV2{signer: key}
	if err := proveCredentialPrivateKeyV2(lease, der, selector); err != nil {
		t.Fatalf("valid private-key proof rejected: %v", err)
	}
	_, _, wrongKey := certificateAndKeyFixtureV2(t)
	for name, changed := range map[string]struct {
		lease    CredentialProofLeaseV2
		selector CredentialSelectorV2
		der      []byte
	}{
		"wrong key":    {lease: &proofLeaseFixtureV2{signer: wrongKey}, selector: selector, der: der},
		"nil signer":   {lease: &proofLeaseFixtureV2{}, selector: selector, der: der},
		"signer panic": {lease: &proofLeaseFixtureV2{panicSigner: true}, selector: selector, der: der},
		"bad cert":     {lease: lease, selector: selector, der: []byte("bad")},
		"wrong spki":   {lease: lease, selector: CredentialSelectorV2{ClientCertificateSPKISHA256: digestTextFixtureV2("wrong")}, der: der},
	} {
		if proveCredentialPrivateKeyV2(changed.lease, changed.der, changed.selector) == nil {
			t.Fatalf("%s proof accepted", name)
		}
	}
	if _, err := acquireCredentialProofV2(&proofProviderFixtureV2{panicAcquire: true}, context.Background(), selector); err == nil {
		t.Fatal("provider panic escaped")
	}
	if err := releaseCredentialProofV2(&proofLeaseFixtureV2{panicRelease: true}, context.Background()); err == nil {
		t.Fatal("release panic escaped")
	}
}

func caCertificateFixtureV2(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "candidate-ca"},
		NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(2000000000, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func digestTextFixtureV2(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}
