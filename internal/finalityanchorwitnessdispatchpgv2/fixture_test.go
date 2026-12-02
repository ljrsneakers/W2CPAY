package finalityanchorwitnessdispatchpgv2

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

const zeroDigestFixtureV2 = "0000000000000000000000000000000000000000000000000000000000000000"

type storeFixtureV2 struct {
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2
	row      lockedEndpointRowV2
	signer   crypto.Signer
}

type durableIntentDocumentFixtureV2 struct {
	Schema                        string `json:"schema"`
	Phase                         string `json:"phase"`
	IntentID                      string `json:"intent_id"`
	EffectID                      string `json:"effect_id"`
	PrincipalID                   string `json:"principal_id"`
	StateNamespace                string `json:"state_namespace"`
	Operation                     string `json:"operation"`
	IdempotencyKey                string `json:"idempotency_key"`
	MutationRequestSHA256         string `json:"mutation_request_sha256"`
	MutationRequestBase64         string `json:"mutation_request_base64"`
	WitnessEndpointManifestSHA256 string `json:"witness_endpoint_manifest_sha256"`
	WitnessPolicyRevision         uint64 `json:"witness_policy_revision"`
}

func newStoreFixtureV2(t *testing.T, suffix string) storeFixtureV2 {
	t.Helper()
	principal := "principal." + suffix
	namespace := "namespace." + suffix
	intentID := "intent." + suffix
	idempotencyKey := "idem." + suffix
	requestID := "request." + suffix
	principalBinding := digestFixtureV2("principal-binding-" + suffix)
	effectID := digestFixtureV2("effect-" + suffix)
	policyDigest := digestFixtureV2("witness-policy-" + suffix)

	evidence, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch: 7, CurrentFloorSHA256: digestFixtureV2("current-floor-" + suffix),
			NextEpoch: 8, NextFloorSHA256: digestFixtureV2("next-floor-" + suffix),
			HandoffReceiptSHA256: digestFixtureV2("handoff-" + suffix),
			PendingStateSHA256:   digestFixtureV2("pending-" + suffix),
			TransitionOperation:  "commit-bundle",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(
		finalityanchorexactresultv2.RequestV2{
			Schema:    finalityanchorexactresultv2.RequestSchemaV2,
			RequestID: requestID, IdempotencyKey: idempotencyKey,
			Operation:      finalityanchorexactresultv2.OperationPrepare,
			StateNamespace: namespace, PrincipalBindingSHA256: principalBinding,
			ExpectedStateSequence:        11,
			ExpectedCheckpointSHA256:     digestFixtureV2("checkpoint-" + suffix),
			ExpectedPendingPrepareSHA256: zeroDigestFixtureV2,
			EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			EvidenceSHA256:               digestBytesFixtureV2(evidence), Evidence: evidence,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	requestSHA, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		t.Fatal(err)
	}

	caDER, clientDER, signer := newClientPKIFixtureV2(t, principal)
	caBundleRaw, err := finalityanchorwitnessdispatchv2.CanonicalServerCABundleV2([][]byte{caDER})
	if err != nil {
		t.Fatal(err)
	}
	clientCertificate, err := x509.ParseCertificate(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	clientSPKI := digestBytesFixtureV2(clientCertificate.RawSubjectPublicKeyInfo)
	manifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(
		finalityanchorwitnessintentv2.EndpointManifestFieldsV2{
			HTTPSAuthority: "witness.example:443", ServerName: "witness.example",
			ALPN:                 finalityanchorwitnessintentv2.RequiredALPNV2,
			ServerSPKISHA256:     digestFixtureV2("server-spki-" + suffix),
			ServerCABundleSHA256: digestBytesFixtureV2(caBundleRaw), ServerCAGeneration: 7,
			ClientPrincipalID: principal, ClientCertificateSPKISHA256: clientSPKI,
			ClientSPKIMappingGeneration: 8, WitnessNamespace: namespace,
			WitnessPolicySHA256: policyDigest,
			PreparePath:         finalityanchorwitnessintentv2.RequiredPreparePathV2,
			FinalizePath:        finalityanchorwitnessintentv2.RequiredFinalizePathV2,
			ResolvePath:         finalityanchorwitnessintentv2.RequiredResolvePathV2,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	manifestRaw, err := manifest.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	manifestSHA, err := manifest.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	durableRaw := canonicalDurableIntentFixtureV2(t, durableIntentDocumentFixtureV2{
		Schema:   finalityanchorwitnessintentv2.IntentSchemaV2,
		Phase:    finalityanchorwitnessintentv2.IntentPhaseResolveOnlyV2,
		IntentID: intentID, EffectID: effectID, PrincipalID: principal,
		StateNamespace: namespace, Operation: finalityanchorexactresultv2.OperationPrepare,
		IdempotencyKey: idempotencyKey, MutationRequestSHA256: requestSHA,
		MutationRequestBase64:         base64.RawURLEncoding.EncodeToString(requestRaw),
		WitnessEndpointManifestSHA256: manifestSHA, WitnessPolicyRevision: 19,
	})
	durableSHA := digestBytesFixtureV2(durableRaw)
	selector := finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2{
		DurableIntentSHA256: durableSHA, IntentID: intentID, EffectID: effectID,
		PrincipalID: principal, WitnessNamespace: namespace,
		Operation: finalityanchorexactresultv2.OperationPrepare, IdempotencyKey: idempotencyKey,
		MutationRequestSHA256: requestSHA, WitnessEndpointManifestSHA256: manifestSHA,
		WitnessPolicyRevision: 19,
	}
	return storeFixtureV2{
		selector: selector, signer: signer,
		row: lockedEndpointRowV2{
			durableIntentSHA256: durableSHA, intentID: intentID, effectID: effectID,
			principalID: principal, witnessNamespace: namespace,
			operation:      finalityanchorexactresultv2.OperationPrepare,
			idempotencyKey: idempotencyKey, mutationRequestSHA256: requestSHA,
			endpointManifestSHA256: manifestSHA, policyRevision: 19,
			canonicalIntentRaw: durableRaw, canonicalRequestRaw: requestRaw,
			currentWitnessPolicySHA256:    policyDigest,
			currentPrincipalBindingSHA256: principalBinding,
			httpsAuthority:                "witness.example:443", serverName: "witness.example",
			alpn:                 finalityanchorwitnessintentv2.RequiredALPNV2,
			serverSPKISHA256:     digestFixtureV2("server-spki-" + suffix),
			serverCABundleSHA256: digestBytesFixtureV2(caBundleRaw), serverCAGeneration: 7,
			clientPrincipalID: principal, clientCertificateSPKISHA256: clientSPKI,
			clientSPKIMappingGeneration: 8, manifestWitnessNamespace: namespace,
			manifestWitnessPolicySHA256: policyDigest,
			preparePath:                 finalityanchorwitnessintentv2.RequiredPreparePathV2,
			finalizePath:                finalityanchorwitnessintentv2.RequiredFinalizePathV2,
			resolvePath:                 finalityanchorwitnessintentv2.RequiredResolvePathV2,
			manifestRaw:                 manifestRaw, manifestSHA256: manifestSHA,
			canonicalServerCABundleRaw: caBundleRaw,
			credentialLocator:          "credential." + suffix, mappingPrincipalID: principal,
			mappingGeneration: 8, mappingClientSPKISHA256: clientSPKI,
			clientCertificateChainDER: [][]byte{clientDER, caDER},
		},
	}
}

func canonicalDurableIntentFixtureV2(t *testing.T, document durableIntentDocumentFixtureV2) []byte {
	t.Helper()
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = finalityanchorwitnessintentv2.ParseCanonicalDurableIntentV2(raw); err != nil {
		t.Fatalf("invalid durable fixture: %v", err)
	}
	return raw
}

func newClientPKIFixtureV2(t *testing.T, principal string) ([]byte, []byte, crypto.Signer) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dispatch pg fixture CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: principal},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(
		rand.Reader, clientTemplate, ca, &clientKey.PublicKey, caKey,
	)
	if err != nil {
		t.Fatal(err)
	}
	return caDER, clientDER, clientKey
}

func digestFixtureV2(value string) string { return digestBytesFixtureV2([]byte(value)) }

func digestBytesFixtureV2(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

type fakeStarterV2 struct {
	tx      *fakeDatabaseTransactionV2
	err     error
	options []pgx.TxOptions
	events  *[]string
}

func (value *fakeStarterV2) BeginTx(
	ctx context.Context,
	options pgx.TxOptions,
) (databaseTransactionV2, error) {
	if value.events != nil {
		*value.events = append(*value.events, "begin")
	}
	value.options = append(value.options, options)
	if value.err != nil {
		return nil, value.err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return value.tx, nil
}

type fakeDatabaseTransactionV2 struct {
	rows           *fakeRowsV2
	execErr        error
	queryErr       error
	rollbackErrors []error
	rollbackHook   func(context.Context) error
	rollbackCalls  int
	execSQL        string
	querySQL       string
	queryArguments []any
	events         *[]string
}

func (value *fakeDatabaseTransactionV2) Exec(
	ctx context.Context,
	sql string,
	_ ...any,
) (pgconn.CommandTag, error) {
	if value.events != nil {
		*value.events = append(*value.events, "configure")
	}
	value.execSQL = sql
	if value.execErr != nil {
		return pgconn.CommandTag{}, value.execErr
	}
	if err := ctx.Err(); err != nil {
		return pgconn.CommandTag{}, err
	}
	return pgconn.NewCommandTag("SELECT 1"), nil
}

func (value *fakeDatabaseTransactionV2) Query(
	ctx context.Context,
	sql string,
	arguments ...any,
) (pgx.Rows, error) {
	if value.events != nil {
		*value.events = append(*value.events, "query")
	}
	value.querySQL = sql
	value.queryArguments = append([]any(nil), arguments...)
	if value.queryErr != nil {
		return nil, value.queryErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return value.rows, nil
}

func (value *fakeDatabaseTransactionV2) Rollback(ctx context.Context) error {
	value.rollbackCalls++
	if value.events != nil {
		*value.events = append(*value.events, "rollback")
	}
	if value.rollbackHook != nil {
		if err := value.rollbackHook(ctx); err != nil {
			return err
		}
	}
	if len(value.rollbackErrors) == 0 {
		return nil
	}
	err := value.rollbackErrors[0]
	value.rollbackErrors = value.rollbackErrors[1:]
	return err
}

type fakeRowsV2 struct {
	row     lockedEndpointRowV2
	count   int
	cursor  int
	closed  bool
	err     error
	scanErr error
}

func (value *fakeRowsV2) Close()                                       { value.closed = true }
func (value *fakeRowsV2) Err() error                                   { return value.err }
func (value *fakeRowsV2) CommandTag() pgconn.CommandTag                { return pgconn.NewCommandTag("SELECT 1") }
func (value *fakeRowsV2) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (value *fakeRowsV2) Next() bool {
	if value.closed || value.cursor >= value.count {
		return false
	}
	value.cursor++
	return true
}
func (value *fakeRowsV2) Scan(destinations ...any) error {
	if value.scanErr != nil {
		return value.scanErr
	}
	values := lockedEndpointValuesFixtureV2(value.row)
	if len(destinations) != len(values) {
		return errors.New("scan destination count mismatch")
	}
	for index := range destinations {
		reflect.ValueOf(destinations[index]).Elem().Set(reflect.ValueOf(values[index]))
	}
	return nil
}
func (value *fakeRowsV2) Values() ([]any, error) { return nil, errors.New("unused") }
func (value *fakeRowsV2) RawValues() [][]byte    { return nil }
func (value *fakeRowsV2) Conn() *pgx.Conn        { return nil }

func lockedEndpointValuesFixtureV2(value lockedEndpointRowV2) []any {
	return []any{
		value.durableIntentSHA256, value.intentID, value.effectID, value.principalID,
		value.witnessNamespace, value.operation, value.idempotencyKey,
		value.mutationRequestSHA256, value.endpointManifestSHA256, value.policyRevision,
		value.canonicalIntentRaw, value.canonicalRequestRaw,
		value.currentWitnessPolicySHA256, value.currentPrincipalBindingSHA256,
		value.httpsAuthority, value.serverName, value.alpn, value.serverSPKISHA256,
		value.serverCABundleSHA256, value.serverCAGeneration, value.clientPrincipalID,
		value.clientCertificateSPKISHA256, value.clientSPKIMappingGeneration,
		value.manifestWitnessNamespace, value.manifestWitnessPolicySHA256,
		value.preparePath, value.finalizePath, value.resolvePath, value.manifestRaw,
		value.manifestSHA256, value.canonicalServerCABundleRaw, value.credentialLocator,
		value.mappingPrincipalID, value.mappingGeneration, value.mappingClientSPKISHA256,
		value.clientCertificateChainDER,
	}
}

type fakeProviderV2 struct {
	lease        CredentialLeaseV2
	err          error
	panicAcquire bool
	calls        int
	locator      LockedCredentialLocatorV2
	events       *[]string
}

func (value *fakeProviderV2) AcquireSignerForLockedCredentialV2(
	ctx context.Context,
	locator LockedCredentialLocatorV2,
) (CredentialLeaseV2, error) {
	value.calls++
	value.locator = locator
	if value.events != nil {
		*value.events = append(*value.events, "acquire")
	}
	if value.panicAcquire {
		panic("provider panic")
	}
	if value.err != nil {
		return value.lease, value.err
	}
	if err := ctx.Err(); err != nil {
		return value.lease, err
	}
	return value.lease, nil
}

type fakeLeaseV2 struct {
	signer        crypto.Signer
	panicSigner   bool
	panicRelease  bool
	signerCalls   int
	releaseCalls  int
	releaseErrors []error
	releaseHook   func(context.Context) error
	events        *[]string
}

func (value *fakeLeaseV2) SignerV2() crypto.Signer {
	value.signerCalls++
	if value.events != nil {
		*value.events = append(*value.events, "signer")
	}
	if value.panicSigner {
		panic("signer lease panic")
	}
	return value.signer
}

func (value *fakeLeaseV2) ReleaseV2(ctx context.Context) error {
	value.releaseCalls++
	if value.events != nil {
		*value.events = append(*value.events, "release")
	}
	if value.panicRelease {
		panic("release panic")
	}
	if value.releaseHook != nil {
		if err := value.releaseHook(ctx); err != nil {
			return err
		}
	}
	if len(value.releaseErrors) == 0 {
		return nil
	}
	err := value.releaseErrors[0]
	value.releaseErrors = value.releaseErrors[1:]
	return err
}

type typedNilSignerV2 struct{}

func (*typedNilSignerV2) Public() crypto.PublicKey { return nil }
func (*typedNilSignerV2) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("typed nil signer")
}
