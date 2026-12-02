package finalityanchorwitnesscredentialrotationwriterpgv2

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net/netip"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationapprovalv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationwriterv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

type rowFixtureV2 struct {
	values []any
	err    error
}

func (row *rowFixtureV2) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != len(row.values) {
		return errors.New("scan arity")
	}
	for index, value := range row.values {
		switch destination := destinations[index].(type) {
		case *[]byte:
			*destination = append([]byte(nil), value.([]byte)...)
		case *string:
			*destination = value.(string)
		case *int64:
			*destination = value.(int64)
		default:
			return errors.New("scan type")
		}
	}
	return nil
}

type transactionFixtureV2 struct {
	rows        []*rowFixtureV2
	execErr     error
	commitErr   error
	rollbackErr error
	execs       int
	commits     int
	rollbacks   int
}

func (tx *transactionFixtureV2) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	tx.execs++
	return pgconn.CommandTag{}, tx.execErr
}
func (tx *transactionFixtureV2) QueryRow(context.Context, string, ...any) rowV2 {
	row := tx.rows[0]
	tx.rows = tx.rows[1:]
	return row
}
func (tx *transactionFixtureV2) Commit(context.Context) error { tx.commits++; return tx.commitErr }
func (tx *transactionFixtureV2) Rollback(context.Context) error {
	tx.rollbacks++
	return tx.rollbackErr
}

type starterFixtureV2 struct {
	tx  *transactionFixtureV2
	err error
}

func (starter *starterFixtureV2) BeginV2(context.Context, pgx.TxOptions) (transactionV2, error) {
	if starter.err != nil {
		return nil, starter.err
	}
	return starter.tx, nil
}

type leaseFixtureV2 struct {
	signer     crypto.Signer
	releaseErr error
	releases   int
}

func (lease *leaseFixtureV2) SignerV2() crypto.Signer { return lease.signer }
func (lease *leaseFixtureV2) ReleaseV2(context.Context) error {
	lease.releases++
	return lease.releaseErr
}

type providerFixtureV2 struct {
	lease      *leaseFixtureV2
	err        error
	calls      int
	panicValue bool
}

func (provider *providerFixtureV2) AcquireCredentialProofV2(context.Context, finalityanchorwitnesscredentialrotationpgv2.CredentialSelectorV2) (finalityanchorwitnesscredentialrotationpgv2.CredentialProofLeaseV2, error) {
	if provider.panicValue {
		panic("provider panic")
	}
	provider.calls++
	if provider.err != nil {
		return nil, provider.err
	}
	return provider.lease, nil
}

type panicLeaseFixtureV2 struct{}

func (*panicLeaseFixtureV2) SignerV2() crypto.Signer         { panic("signer panic") }
func (*panicLeaseFixtureV2) ReleaseV2(context.Context) error { panic("release panic") }

type errorSignerV2 struct {
	public crypto.PublicKey
}

func (signer errorSignerV2) Public() crypto.PublicKey { return signer.public }
func (signer errorSignerV2) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("sign failure")
}

type unknownPublicSignerV2 struct{}

func (unknownPublicSignerV2) Public() crypto.PublicKey { return struct{}{} }
func (unknownPublicSignerV2) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("unused")
}

type boundFactoryV2 struct {
	starter  transactionStarterV2
	verifier *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2
	provider finalityanchorwitnesscredentialrotationpgv2.CredentialProvisionerV2
}

func (factory *boundFactoryV2) NewStoreForWriterV2(writer *finalityanchorwitnesscredentialrotationwriterv2.WriterV2) (finalityanchorwitnesscredentialrotationwriterv2.StoreV2, error) {
	return &storeV2{pool: factory.starter, principal: "principal.candidate", verifier: factory.verifier, provisioner: factory.provider, writer: writer}, nil
}

func TestAuthorizedWriterTransactionV2(t *testing.T) {
	fixture := writerFixtureV2(t)
	tx := &transactionFixtureV2{rows: []*rowFixtureV2{
		{values: []any{fixture.raw, "security.key.1", fixture.security.Signature, "operations.key.1", fixture.operations.Signature}},
		{values: []any{"principal.candidate", int64(20), fixture.manifestSHA, int64(9), fixture.spki}},
	}}
	provider := &providerFixtureV2{lease: &leaseFixtureV2{signer: fixture.key}}
	writer, err := finalityanchorwitnesscredentialrotationwriterv2.New(&boundFactoryV2{starter: &starterFixtureV2{tx: tx}, verifier: fixture.verifier, provider: provider})
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := writer.AuthorizeAndExecuteV2(context.Background(), principalFixtureV2(t), commandFixtureV2(fixture.digest))
	if err != nil || outcome.CommandSHA256 != fixture.digest || tx.commits != 1 || tx.rollbacks != 0 || provider.calls != 1 || provider.lease.releases != 1 {
		t.Fatalf("writer transaction mismatch: outcome=%+v err=%v commits=%d rollbacks=%d provider=%d releases=%d", outcome, err, tx.commits, tx.rollbacks, provider.calls, provider.lease.releases)
	}
}

func TestAuthorizedWriterFailureMatrixV2(t *testing.T) {
	fixture := writerFixtureV2(t)
	baseRows := func() []*rowFixtureV2 {
		return []*rowFixtureV2{
			{values: []any{fixture.raw, "security.key.1", fixture.security.Signature, "operations.key.1", fixture.operations.Signature}},
			{values: []any{"principal.candidate", int64(20), fixture.manifestSHA, int64(9), fixture.spki}},
		}
	}
	for _, test := range []struct {
		name                                        string
		begin, exec, load, execute, commit, release error
		badSignature                                bool
		target                                      error
	}{
		{"begin", errors.New("begin"), nil, nil, nil, nil, nil, false, ErrUnavailableV2},
		{"configure", nil, errors.New("exec"), nil, nil, nil, nil, false, ErrUnavailableV2},
		{"load conflict", nil, nil, &pgconn.PgError{Code: "P2401"}, nil, nil, nil, false, ErrConflictV2},
		{"load invalid", nil, nil, nil, nil, nil, nil, true, ErrInvariantV2},
		{"execute reject", nil, nil, nil, &pgconn.PgError{Code: "42501"}, nil, nil, false, ErrInvariantV2},
		{"commit unknown", nil, nil, nil, nil, errors.New("commit"), nil, false, ErrCommitUnknownV2},
		{"release unknown", nil, nil, nil, nil, nil, errors.New("release"), false, ErrCommitUnknownV2},
	} {
		t.Run(test.name, func(t *testing.T) {
			rows := baseRows()
			if test.load != nil {
				rows[0] = &rowFixtureV2{err: test.load}
			}
			if test.execute != nil {
				rows[1] = &rowFixtureV2{err: test.execute}
			}
			if test.badSignature {
				rows[0].values[2] = bytesOfLengthV2(64, 9)
			}
			tx := &transactionFixtureV2{rows: rows, execErr: test.exec, commitErr: test.commit}
			lease := &leaseFixtureV2{signer: fixture.key, releaseErr: test.release}
			provider := &providerFixtureV2{lease: lease}
			writer, err := finalityanchorwitnesscredentialrotationwriterv2.New(&boundFactoryV2{starter: &starterFixtureV2{tx: tx, err: test.begin}, verifier: fixture.verifier, provider: provider})
			if err != nil {
				t.Fatal(err)
			}
			_, err = writer.AuthorizeAndExecuteV2(context.Background(), principalFixtureV2(t), commandFixtureV2(fixture.digest))
			if !errors.Is(err, test.target) {
				t.Fatalf("error=%v target=%v", err, test.target)
			}
			if test.begin == nil && test.commit == nil && test.release == nil && tx.commits != 0 && test.execute != nil {
				t.Fatal("failed statement committed")
			}
		})
	}
}

func TestFactoryAndErrorClassificationV2(t *testing.T) {
	if _, err := NewFactory(nil, ConfigV2{}); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("nil factory accepted: %v", err)
	}
	for _, test := range []struct{ err, target error }{
		{&pgconn.PgError{Code: "P2401"}, ErrConflictV2}, {&pgconn.PgError{Code: "P2301"}, ErrConflictV2},
		{&pgconn.PgError{Code: "P2402"}, ErrInvariantV2}, {&pgconn.PgError{Code: "42501"}, ErrInvariantV2},
		{context.Canceled, ErrUnavailableV2}, {context.DeadlineExceeded, ErrUnavailableV2}, {pgx.ErrTxClosed, ErrUnavailableV2}, {errors.New("transport"), ErrUnavailableV2},
	} {
		if result := classifyPreCommitV2(test.err); !errors.Is(result, test.target) {
			t.Fatalf("classification %v: %v", test.err, result)
		}
	}
	if classifyPreCommitV2(nil) != nil {
		t.Fatal("nil error classification changed")
	}
	fixture := writerFixtureV2(t)
	provider := &providerFixtureV2{lease: &leaseFixtureV2{signer: fixture.key}}
	if _, err := NewFactory(nil, ConfigV2{PrincipalID: "principal.candidate", Verifier: fixture.verifier, Provisioner: provider}); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("nil pool accepted: %v", err)
	}
	if _, err := NewFactory(&pgxpool.Pool{}, ConfigV2{PrincipalID: "../bad", Verifier: fixture.verifier, Provisioner: provider}); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("bad principal accepted: %v", err)
	}
	if (&storeV2{}).BoundWriterV2() != nil || (*storeV2)(nil).BoundWriterV2() != nil {
		t.Fatal("nil Store returned writer")
	}
	factory, err := NewFactory(&pgxpool.Pool{}, ConfigV2{PrincipalID: "principal.candidate", Verifier: fixture.verifier, Provisioner: provider})
	if err != nil {
		t.Fatal(err)
	}
	bound := &finalityanchorwitnesscredentialrotationwriterv2.WriterV2{}
	store, err := factory.NewStoreForWriterV2(bound)
	if err != nil || store.BoundWriterV2() != bound {
		t.Fatalf("factory binding failed: %v", err)
	}
	if _, err = factory.NewStoreForWriterV2(nil); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("nil writer accepted: %v", err)
	}
}

func TestRotationAndCredentialDefensiveBranchesV2(t *testing.T) {
	fixture := writerFixtureV2(t)
	approved, err := fixture.verifier.VerifyCanonicalRawV2(fixture.raw, fixture.security, fixture.operations)
	if err != nil {
		t.Fatal(err)
	}
	view, err := fixture.verifier.ViewV2(approved)
	if err != nil {
		t.Fatal(err)
	}
	manifest, raw, digest, err := validateRotationV2("principal.candidate", view.Rotation)
	if err != nil || len(raw) == 0 || digest != fixture.manifestSHA {
		t.Fatalf("valid rotation rejected: %v %d %s", err, len(raw), digest)
	}
	if _, err = manifest.FieldsV2(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*finalityanchorwitnesscredentialrotationv2.RotationFieldsV2){
		"revision": func(value *finalityanchorwitnesscredentialrotationv2.RotationFieldsV2) {
			value.ExpectedPolicyRevision = 0
		},
		"old manifest": func(value *finalityanchorwitnesscredentialrotationv2.RotationFieldsV2) {
			value.ExpectedOldManifestSHA256 = "bad"
		},
		"locator": func(value *finalityanchorwitnesscredentialrotationv2.RotationFieldsV2) {
			value.CredentialLocator = "../bad"
		},
		"principal": func(value *finalityanchorwitnesscredentialrotationv2.RotationFieldsV2) {
			value.NewManifestFields.ClientPrincipalID = "other"
		},
		"generation": func(value *finalityanchorwitnesscredentialrotationv2.RotationFieldsV2) {
			value.NewManifestFields.ClientSPKIMappingGeneration = 8
		},
		"empty chain": func(value *finalityanchorwitnesscredentialrotationv2.RotationFieldsV2) {
			value.ClientCertificateChainDER = nil
		},
		"bad DER": func(value *finalityanchorwitnesscredentialrotationv2.RotationFieldsV2) {
			value.ClientCertificateChainDER = [][]byte{[]byte("bad")}
		},
		"too many": func(value *finalityanchorwitnesscredentialrotationv2.RotationFieldsV2) {
			value.ClientCertificateChainDER = make([][]byte, 9)
		},
	} {
		t.Run(name, func(t *testing.T) {
			value := view.Rotation
			value.ClientCertificateChainDER = cloneChainV2(value.ClientCertificateChainDER)
			mutate(&value)
			if _, _, _, callErr := validateRotationV2("principal.candidate", value); !errors.Is(callErr, ErrInvariantV2) {
				t.Fatalf("invalid rotation accepted: %v", callErr)
			}
		})
	}
	selector := finalityanchorwitnesscredentialrotationpgv2.CredentialSelectorV2{ClientCertificateSPKISHA256: fixture.spki}
	if err = proveCredentialPrivateKeyV2(&leaseFixtureV2{signer: fixture.key}, view.Rotation.ClientCertificateChainDER[0], selector); err != nil {
		t.Fatal(err)
	}
	wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err = proveCredentialPrivateKeyV2(&leaseFixtureV2{signer: wrongKey}, view.Rotation.ClientCertificateChainDER[0], selector); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("wrong signer accepted: %v", err)
	}
	if err = proveCredentialPrivateKeyV2(&panicLeaseFixtureV2{}, view.Rotation.ClientCertificateChainDER[0], selector); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("signer panic escaped: %v", err)
	}
	if err = proveCredentialPrivateKeyV2(&leaseFixtureV2{}, view.Rotation.ClientCertificateChainDER[0], selector); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("nil signer accepted: %v", err)
	}
	rsaKey, rsaErr := rsa.GenerateKey(rand.Reader, 1024)
	if rsaErr != nil {
		t.Fatal(rsaErr)
	}
	if err = proveCredentialPrivateKeyV2(&leaseFixtureV2{signer: rsaKey}, view.Rotation.ClientCertificateChainDER[0], selector); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("wrong RSA signer accepted: %v", err)
	}
	rsaDER, rsaSPKI := certificateForSignerV2(t, rsaKey)
	if err = proveCredentialPrivateKeyV2(&leaseFixtureV2{signer: rsaKey}, rsaDER, finalityanchorwitnesscredentialrotationpgv2.CredentialSelectorV2{ClientCertificateSPKISHA256: rsaSPKI}); err != nil {
		t.Fatalf("valid RSA signer rejected: %v", err)
	}
	edPublic, edPrivate, edErr := ed25519.GenerateKey(rand.Reader)
	if edErr != nil {
		t.Fatal(edErr)
	}
	edDER, edSPKI := certificateForSignerV2(t, edPrivate)
	if err = proveCredentialPrivateKeyV2(&leaseFixtureV2{signer: edPrivate}, edDER, finalityanchorwitnesscredentialrotationpgv2.CredentialSelectorV2{ClientCertificateSPKISHA256: edSPKI}); err != nil {
		t.Fatalf("valid Ed25519 signer rejected: %v public=%d", err, len(edPublic))
	}
	if err = proveCredentialPrivateKeyV2(&leaseFixtureV2{signer: errorSignerV2{public: &fixture.key.PublicKey}}, view.Rotation.ClientCertificateChainDER[0], selector); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("sign error accepted: %v", err)
	}
	if err = proveCredentialPrivateKeyV2(&leaseFixtureV2{signer: unknownPublicSignerV2{}}, view.Rotation.ClientCertificateChainDER[0], selector); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("unknown signer accepted: %v", err)
	}
	if _, err = acquireCredentialProofV2(&providerFixtureV2{panicValue: true}, context.Background(), selector); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("provider panic escaped: %v", err)
	}
	if err = releaseCredentialProofV2(&panicLeaseFixtureV2{}, context.Background()); !errors.Is(err, ErrInvariantV2) {
		t.Fatalf("release panic escaped: %v", err)
	}
	original := [][]byte{{1, 2, 3}}
	cloned := cloneChainV2(original)
	cloned[0][0] = 9
	if original[0][0] != 1 {
		t.Fatal("chain clone aliases")
	}
}

type writerFixtureFieldsV2 struct {
	verifier             *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2
	raw                  []byte
	digest               string
	security, operations finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2
	key                  *ecdsa.PrivateKey
	spki, manifestSHA    string
}

func writerFixtureV2(t *testing.T) writerFixtureFieldsV2 {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "client"}, NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(2000000000, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	spkiDigest := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	spki := hex.EncodeToString(spkiDigest[:])
	rotation := finalityanchorwitnesscredentialrotationv2.RotationFieldsV2{ExpectedPolicyRevision: 19, ExpectedOldManifestSHA256: digestTextV2("old"), ExpectedOldMappingGeneration: 8, ExpectedOldClientSPKISHA256: digestTextV2("old-spki"), NewManifestFields: finalityanchorwitnessintentv2.EndpointManifestFieldsV2{HTTPSAuthority: "witness.example:443", ServerName: "witness.example", ALPN: "http/1.1", ServerSPKISHA256: digestTextV2("server"), ServerCABundleSHA256: digestTextV2("ca"), ServerCAGeneration: 7, ClientPrincipalID: "principal.candidate", ClientCertificateSPKISHA256: spki, ClientSPKIMappingGeneration: 9, WitnessNamespace: "namespace.candidate", WitnessPolicySHA256: digestTextV2("policy"), PreparePath: "/v2/prepare", FinalizePath: "/v2/finalize", ResolvePath: "/v2/idempotency-results/resolve"}, ClientCertificateChainDER: [][]byte{der}, CredentialLocator: "hsm.client-generation-9"}
	fields := finalityanchorwitnesscredentialrotationapprovalv2.CommandFieldsV2{CommandID: "rotation.command.001", ActorID: "019fa811-1234-7123-8123-1234567890ab", Rotation: rotation}
	raw, digest, _ := finalityanchorwitnesscredentialrotationapprovalv2.CanonicalCommandV2(fields)
	message, _ := finalityanchorwitnesscredentialrotationapprovalv2.SigningMessageV2(fields)
	securityPub, securityPriv, _ := ed25519.GenerateKey(rand.Reader)
	operationsPub, operationsPriv, _ := ed25519.GenerateKey(rand.Reader)
	verifier, _ := finalityanchorwitnesscredentialrotationapprovalv2.NewVerifierV2(finalityanchorwitnesscredentialrotationapprovalv2.VerifierConfigV2{SecurityKeyID: "security.key.1", SecurityPublicKey: securityPub, OperationsKeyID: "operations.key.1", OperationsPublicKey: operationsPub})
	manifest, _ := finalityanchorwitnessintentv2.NewEndpointManifestV2(rotation.NewManifestFields)
	manifestSHA, _ := manifest.SHA256V2()
	return writerFixtureFieldsV2{verifier: verifier, raw: raw, digest: digest, security: finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{KeyID: "security.key.1", Signature: ed25519.Sign(securityPriv, message)}, operations: finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{KeyID: "operations.key.1", Signature: ed25519.Sign(operationsPriv, message)}, key: key, spki: spki, manifestSHA: manifestSHA}
}

func certificateForSignerV2(t *testing.T, signer crypto.Signer) ([]byte, string) {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "signer-client"}, NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(2000000000, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return der, hex.EncodeToString(digest[:])
}
func principalFixtureV2(t *testing.T) auth.AdminRequestPrincipal {
	t.Helper()
	authorization, err := auth.NewAuthorization([]string{"setting.write"}, []auth.PermissionGrant{{Permission: "setting.write", Scope: auth.PermissionGrantScopePlatform}})
	if err != nil {
		t.Fatal(err)
	}
	return auth.AdminRequestPrincipal{UserID: "019fa811-1234-7123-8123-1234567890ab", SessionID: "019fa812-1234-7123-8123-1234567890ab", Authorization: authorization}
}
func commandFixtureV2(digest string) finalityanchorwitnesscredentialrotationwriterv2.CommandFieldsV2 {
	return finalityanchorwitnesscredentialrotationwriterv2.CommandFieldsV2{CommandID: "rotation.command.001", CommandSHA256: digest, RawBodySHA256: digestArrayV2(1), StepUpProofSHA256: digestArrayV2(2), StepUpBindingSHA256: digestArrayV2(3), IdempotencySHA256: digestArrayV2(4), ClientIP: netip.MustParseAddr("203.0.113.10"), Reason: "scheduled credential rotation", RequestID: "request-001", UserAgent: "w2cpay-admin/1"}
}
func digestTextV2(value string) string {
	result := sha256.Sum256([]byte(value))
	return hex.EncodeToString(result[:])
}
func digestArrayV2(value byte) (result [32]byte) { result[0] = value; return result }
func bytesOfLengthV2(length int, value byte) []byte {
	result := make([]byte, length)
	for index := range result {
		result[index] = value
	}
	return result
}
