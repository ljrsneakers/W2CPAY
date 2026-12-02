package finalityanchorwitnessdispatchfencepgv2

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
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

const zeroDigestFlowV2 = "0000000000000000000000000000000000000000000000000000000000000000"

type flowFixtureV2 struct {
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2
	row      lockedEndpointRowV2
	signer   crypto.Signer
}

type durableFlowDocumentV2 struct {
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

func newFlowFixtureV2(t *testing.T, suffix string) flowFixtureV2 {
	t.Helper()
	principal := "principal." + suffix
	namespace := "namespace." + suffix
	intentID := "intent." + suffix
	idempotencyKey := "idem." + suffix
	principalBinding := digestFlowV2("binding-" + suffix)
	effectID := digestFlowV2("effect-" + suffix)
	policyDigest := digestFlowV2("policy-" + suffix)
	evidence, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch: 7, CurrentFloorSHA256: digestFlowV2("floor-" + suffix),
			NextEpoch: 8, NextFloorSHA256: digestFlowV2("next-" + suffix),
			HandoffReceiptSHA256: digestFlowV2("handoff-" + suffix),
			PendingStateSHA256:   digestFlowV2("pending-" + suffix),
			TransitionOperation:  "commit-bundle",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(
		finalityanchorexactresultv2.RequestV2{
			Schema:    finalityanchorexactresultv2.RequestSchemaV2,
			RequestID: "request." + suffix, IdempotencyKey: idempotencyKey,
			Operation:      finalityanchorexactresultv2.OperationPrepare,
			StateNamespace: namespace, PrincipalBindingSHA256: principalBinding,
			ExpectedStateSequence: 11, ExpectedCheckpointSHA256: digestFlowV2("checkpoint-" + suffix),
			ExpectedPendingPrepareSHA256: zeroDigestFlowV2,
			EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			EvidenceSHA256:               digestBytesFlowV2(evidence), Evidence: evidence,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	requestSHA, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	caDER, clientDER, signer := newClientPKIFlowV2(t, principal)
	caRaw, err := finalityanchorwitnessdispatchv2.CanonicalServerCABundleV2([][]byte{caDER})
	if err != nil {
		t.Fatal(err)
	}
	client, err := x509.ParseCertificate(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	clientSPKI := digestBytesFlowV2(client.RawSubjectPublicKeyInfo)
	manifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(
		finalityanchorwitnessintentv2.EndpointManifestFieldsV2{
			HTTPSAuthority: "witness.example:443", ServerName: "witness.example",
			ALPN:                 finalityanchorwitnessintentv2.RequiredALPNV2,
			ServerSPKISHA256:     digestFlowV2("server-" + suffix),
			ServerCABundleSHA256: digestBytesFlowV2(caRaw), ServerCAGeneration: 7,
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
	durableRaw, err := json.Marshal(durableFlowDocumentV2{
		Schema:   finalityanchorwitnessintentv2.IntentSchemaV2,
		Phase:    finalityanchorwitnessintentv2.IntentPhaseResolveOnlyV2,
		IntentID: intentID, EffectID: effectID, PrincipalID: principal,
		StateNamespace: namespace, Operation: finalityanchorexactresultv2.OperationPrepare,
		IdempotencyKey: idempotencyKey, MutationRequestSHA256: requestSHA,
		MutationRequestBase64:         base64.RawURLEncoding.EncodeToString(requestRaw),
		WitnessEndpointManifestSHA256: manifestSHA, WitnessPolicyRevision: 19,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = finalityanchorwitnessintentv2.ParseCanonicalDurableIntentV2(durableRaw); err != nil {
		t.Fatal(err)
	}
	durableSHA := digestBytesFlowV2(durableRaw)
	selector := finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2{
		DurableIntentSHA256: durableSHA, IntentID: intentID, EffectID: effectID,
		PrincipalID: principal, WitnessNamespace: namespace,
		Operation: finalityanchorexactresultv2.OperationPrepare, IdempotencyKey: idempotencyKey,
		MutationRequestSHA256: requestSHA, WitnessEndpointManifestSHA256: manifestSHA,
		WitnessPolicyRevision: 19,
	}
	return flowFixtureV2{selector: selector, signer: signer, row: lockedEndpointRowV2{
		durableIntentSHA256: durableSHA, intentID: intentID, effectID: effectID,
		principalID: principal, witnessNamespace: namespace,
		operation: finalityanchorexactresultv2.OperationPrepare, idempotencyKey: idempotencyKey,
		mutationRequestSHA256: requestSHA, endpointManifestSHA256: manifestSHA,
		policyRevision: 19, canonicalIntentRaw: durableRaw, canonicalRequestRaw: requestRaw,
		currentWitnessPolicySHA256:    policyDigest,
		currentPrincipalBindingSHA256: principalBinding,
		httpsAuthority:                "witness.example:443", serverName: "witness.example",
		alpn:                 finalityanchorwitnessintentv2.RequiredALPNV2,
		serverSPKISHA256:     digestFlowV2("server-" + suffix),
		serverCABundleSHA256: digestBytesFlowV2(caRaw), serverCAGeneration: 7,
		clientPrincipalID: principal, clientCertificateSPKISHA256: clientSPKI,
		clientSPKIMappingGeneration: 8, manifestWitnessNamespace: namespace,
		manifestWitnessPolicySHA256: policyDigest,
		preparePath:                 finalityanchorwitnessintentv2.RequiredPreparePathV2,
		finalizePath:                finalityanchorwitnessintentv2.RequiredFinalizePathV2,
		resolvePath:                 finalityanchorwitnessintentv2.RequiredResolvePathV2,
		manifestRaw:                 manifestRaw, manifestSHA256: manifestSHA,
		canonicalServerCABundleRaw: caRaw, credentialLocator: "credential." + suffix,
		mappingPrincipalID: principal, mappingGeneration: 8,
		mappingClientSPKISHA256:   clientSPKI,
		clientCertificateChainDER: [][]byte{clientDER, caDER},
	}}
}

func newClientPKIFlowV2(t *testing.T, principal string) ([]byte, []byte, crypto.Signer) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fence PG test CA"},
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
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, ca, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return caDER, clientDER, clientKey
}

func digestFlowV2(value string) string { return digestBytesFlowV2([]byte(value)) }

func digestBytesFlowV2(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

type flowStarterV2 struct {
	transactions []*flowTransactionV2
	index        int
}

func (value *flowStarterV2) BeginTx(ctx context.Context, _ pgx.TxOptions) (databaseTransactionV2, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if value.index >= len(value.transactions) {
		return nil, errors.New("unexpected transaction")
	}
	transaction := value.transactions[value.index]
	value.index++
	return transaction, nil
}

type flowTransactionV2 struct {
	queryHook      func(string, []any) (pgx.Rows, error)
	execErr        error
	queryErr       error
	commitErr      error
	rollbackErrors []error
	commitCalls    int
	rollbackCalls  int
}

func (value *flowTransactionV2) Exec(ctx context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
	if value.execErr != nil {
		return pgconn.CommandTag{}, value.execErr
	}
	if err := ctx.Err(); err != nil {
		return pgconn.CommandTag{}, err
	}
	return pgconn.NewCommandTag("SELECT 1"), nil
}

func (value *flowTransactionV2) Query(
	ctx context.Context,
	sql string,
	arguments ...any,
) (pgx.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if value.queryErr != nil {
		return nil, value.queryErr
	}
	if value.queryHook == nil {
		return nil, errors.New("unexpected query")
	}
	return value.queryHook(sql, arguments)
}

func (value *flowTransactionV2) Commit(context.Context) error {
	value.commitCalls++
	return value.commitErr
}

func (value *flowTransactionV2) Rollback(context.Context) error {
	value.rollbackCalls++
	if len(value.rollbackErrors) == 0 {
		return nil
	}
	err := value.rollbackErrors[0]
	value.rollbackErrors = value.rollbackErrors[1:]
	return err
}

type flowRowsV2 struct {
	values []any
	count  int
	cursor int
	closed bool
	err    error
}

func (value *flowRowsV2) Close()                                       { value.closed = true }
func (value *flowRowsV2) Err() error                                   { return value.err }
func (value *flowRowsV2) CommandTag() pgconn.CommandTag                { return pgconn.NewCommandTag("SELECT 1") }
func (value *flowRowsV2) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (value *flowRowsV2) Next() bool {
	if value.closed || value.cursor >= value.count {
		return false
	}
	value.cursor++
	return true
}
func (value *flowRowsV2) Scan(destinations ...any) error {
	if len(destinations) != len(value.values) {
		return errors.New("scan arity mismatch")
	}
	for index := range destinations {
		reflect.ValueOf(destinations[index]).Elem().Set(reflect.ValueOf(value.values[index]))
	}
	return nil
}
func (value *flowRowsV2) Values() ([]any, error) { return nil, errors.New("unused") }
func (value *flowRowsV2) RawValues() [][]byte    { return nil }
func (value *flowRowsV2) Conn() *pgx.Conn        { return nil }

type flowProviderV2 struct {
	lease        *flowLeaseV2
	calls        int
	err          error
	panicAcquire bool
}

func (value *flowProviderV2) AcquireSignerForLockedCredentialV2(
	context.Context,
	LockedCredentialLocatorV2,
) (CredentialLeaseV2, error) {
	value.calls++
	if value.panicAcquire {
		panic("provider panic")
	}
	return value.lease, value.err
}

type flowLeaseV2 struct {
	signer        crypto.Signer
	signerCalls   int
	releaseCalls  int
	panicSigner   bool
	panicRelease  bool
	releaseErrors []error
}

func (value *flowLeaseV2) SignerV2() crypto.Signer {
	value.signerCalls++
	if value.panicSigner {
		panic("signer panic")
	}
	return value.signer
}

func (value *flowLeaseV2) ReleaseV2(context.Context) error {
	value.releaseCalls++
	if value.panicRelease {
		panic("release panic")
	}
	if len(value.releaseErrors) == 0 {
		return nil
	}
	err := value.releaseErrors[0]
	value.releaseErrors = value.releaseErrors[1:]
	return err
}

func armAuthorityValuesFlowV2(row lockedEndpointRowV2) []any {
	return []any{
		row.durableIntentSHA256, row.intentID, row.effectID, row.principalID,
		row.witnessNamespace, row.operation, row.idempotencyKey,
		row.mutationRequestSHA256, row.endpointManifestSHA256, row.policyRevision,
		row.canonicalIntentRaw, row.canonicalRequestRaw,
		row.currentWitnessPolicySHA256, row.currentPrincipalBindingSHA256,
	}
}

func endpointValuesFlowV2(row lockedEndpointRowV2) []any {
	return []any{
		row.durableIntentSHA256, row.intentID, row.effectID, row.principalID,
		row.witnessNamespace, row.operation, row.idempotencyKey,
		row.mutationRequestSHA256, row.endpointManifestSHA256, row.policyRevision,
		row.canonicalIntentRaw, row.canonicalRequestRaw,
		row.currentWitnessPolicySHA256, row.currentPrincipalBindingSHA256,
		row.httpsAuthority, row.serverName, row.alpn, row.serverSPKISHA256,
		row.serverCABundleSHA256, row.serverCAGeneration, row.clientPrincipalID,
		row.clientCertificateSPKISHA256, row.clientSPKIMappingGeneration,
		row.manifestWitnessNamespace, row.manifestWitnessPolicySHA256,
		row.preparePath, row.finalizePath, row.resolvePath, row.manifestRaw,
		row.manifestSHA256, row.canonicalServerCABundleRaw, row.credentialLocator,
		row.mappingPrincipalID, row.mappingGeneration, row.mappingClientSPKISHA256,
		row.clientCertificateChainDER,
	}
}

func TestFencedStoreKnownArmThenExactArmedCallbackV2(t *testing.T) {
	fixture := newFlowFixtureV2(t, "success")
	armTx := &flowTransactionV2{}
	armTx.queryHook = func(sql string, arguments []any) (pgx.Rows, error) {
		switch sql {
		case loadArmAuthoritySQLV2:
			return &flowRowsV2{values: armAuthorityValuesFlowV2(fixture.row), count: 1}, nil
		case insertOrLoadArmedFenceSQLV2:
			return &flowRowsV2{values: []any{
				string(finalityanchorwitnessdispatchfencev2.ArmInsertNewArmedV2),
				finalityanchorwitnessdispatchfencev2.FencePhaseArmedV2,
				arguments[15].([]byte), arguments[16].(string),
			}, count: 1}, nil
		default:
			return nil, errors.New("unexpected Arm query")
		}
	}
	armedTx := &flowTransactionV2{}
	armedTx.queryHook = func(sql string, arguments []any) (pgx.Rows, error) {
		if sql != loadArmedEndpointSQLV2 {
			return nil, errors.New("unexpected armed query")
		}
		values := endpointValuesFlowV2(fixture.row)
		values = append(values,
			finalityanchorwitnessdispatchfencev2.FencePhaseArmedV2,
			arguments[13].([]byte), arguments[14].(string),
			fixture.row.currentPrincipalBindingSHA256, fixture.row.serverCAGeneration,
			fixture.row.serverCABundleSHA256, fixture.row.mappingGeneration,
			fixture.row.mappingClientSPKISHA256,
		)
		return &flowRowsV2{values: values, count: 1}, nil
	}
	lease := &flowLeaseV2{signer: fixture.signer}
	provider := &flowProviderV2{lease: lease}
	store, err := newStoreV2(&flowStarterV2{transactions: []*flowTransactionV2{armTx, armedTx}}, provider,
		ConfigV2{PrincipalID: fixture.selector.PrincipalID, Mode: ModeFencedDispatcherV2})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), finalityanchorwitnessdispatchv2.DispatchBudgetV2)
	defer cancel()
	callbacks := 0
	err = store.WithCurrentEndpointForDispatch(
		ctx, fixture.selector,
		func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
			callbacks++
			return nil
		},
	)
	if err != nil || callbacks != 1 || armTx.commitCalls != 1 || armTx.rollbackCalls != 0 ||
		armedTx.commitCalls != 0 || armedTx.rollbackCalls != 1 || provider.calls != 1 ||
		lease.signerCalls != 1 || lease.releaseCalls != 1 {
		t.Fatalf("err=%v callbacks=%d arm(commit=%d rollback=%d) armed(commit=%d rollback=%d) provider=%d signer=%d release=%d",
			err, callbacks, armTx.commitCalls, armTx.rollbackCalls,
			armedTx.commitCalls, armedTx.rollbackCalls, provider.calls, lease.signerCalls, lease.releaseCalls)
	}
}

func TestExistingOrUnknownArmNeverBeginsArmedDelegateV2(t *testing.T) {
	for _, test := range []struct {
		name        string
		disposition finalityanchorwitnessdispatchfencev2.ArmDispositionV2
		commitErr   error
		want        error
	}{
		{"existing", finalityanchorwitnessdispatchfencev2.ArmInsertExistingArmedV2, nil,
			finalityanchorwitnessdispatchv2.ErrStoreFencePendingV2},
		{"commit unknown", finalityanchorwitnessdispatchfencev2.ArmInsertNewArmedV2, io.EOF,
			finalityanchorwitnessdispatchv2.ErrStoreCommitUnknownV2},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFlowFixtureV2(t, "no-delegate-"+stringsSafeFlowV2(test.name))
			armTx := &flowTransactionV2{commitErr: test.commitErr}
			armTx.queryHook = func(sql string, arguments []any) (pgx.Rows, error) {
				if sql == loadArmAuthoritySQLV2 {
					return &flowRowsV2{values: armAuthorityValuesFlowV2(fixture.row), count: 1}, nil
				}
				return &flowRowsV2{values: []any{
					string(test.disposition), finalityanchorwitnessdispatchfencev2.FencePhaseArmedV2,
					arguments[15].([]byte), arguments[16].(string),
				}, count: 1}, nil
			}
			provider := &flowProviderV2{lease: &flowLeaseV2{signer: fixture.signer}}
			starter := &flowStarterV2{transactions: []*flowTransactionV2{armTx}}
			store, err := newStoreV2(starter, provider, ConfigV2{
				PrincipalID: fixture.selector.PrincipalID, Mode: ModeFencedDispatcherV2,
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), finalityanchorwitnessdispatchv2.DispatchBudgetV2)
			defer cancel()
			callbacks := 0
			err = store.WithCurrentEndpointForDispatch(ctx, fixture.selector,
				func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
					callbacks++
					return nil
				})
			if !errors.Is(err, test.want) || callbacks != 0 || starter.index != 1 || provider.calls != 0 {
				t.Fatalf("err=%v callbacks=%d tx=%d provider=%d", err, callbacks, starter.index, provider.calls)
			}
		})
	}
}

func stringsSafeFlowV2(value string) string {
	result := make([]byte, 0, len(value))
	for index := 0; index < len(value); index++ {
		if value[index] == ' ' {
			result = append(result, '-')
		} else {
			result = append(result, value[index])
		}
	}
	return string(result)
}
