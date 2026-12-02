package finalityanchorwitnessdispatchv2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessclientv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

const zeroDigestTestV2 = "0000000000000000000000000000000000000000000000000000000000000000"

type pkiFixtureV2 struct {
	caDER       []byte
	ca          *x509.Certificate
	caKey       *ecdsa.PrivateKey
	server      tls.Certificate
	client      tls.Certificate
	caBundleRaw []byte
	serverSPKI  string
	clientSPKI  string
}

func newPKIFixtureV2(t *testing.T, serverName string) pkiFixtureV2 {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "W2CPAY dispatch test CA"},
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
	makeLeaf := func(serial int64, commonName string, usages []x509.ExtKeyUsage, names []string) (tls.Certificate, string) {
		key, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: commonName},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: usages, DNSNames: names,
		}
		der, createErr := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if createErr != nil {
			t.Fatal(createErr)
		}
		parsed, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key, Leaf: parsed},
			digestTestV2(parsed.RawSubjectPublicKeyInfo)
	}
	server, serverSPKI := makeLeaf(2, serverName, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{serverName})
	client, clientSPKI := makeLeaf(3, "principal.primary", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil)
	caBundleRaw, err := CanonicalServerCABundleV2([][]byte{caDER})
	if err != nil {
		t.Fatal(err)
	}
	return pkiFixtureV2{
		caDER: caDER, ca: ca, caKey: caKey, server: server, client: client,
		caBundleRaw: caBundleRaw, serverSPKI: serverSPKI, clientSPKI: clientSPKI,
	}
}

type recordFixtureV2 struct {
	requestRaw             []byte
	recordRaw              []byte
	principalBindingSHA256 string
}

func newRecordFixtureV2(t *testing.T) recordFixtureV2 {
	t.Helper()
	now := time.Date(2026, 8, 10, 3, 4, 30, 0, time.UTC)
	keys := []ed25519.PrivateKey{
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)),
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize)),
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)),
	}
	witnessKeys := make([]finalityflooranchor.WitnessKeyV1, len(keys))
	for index, key := range keys {
		suffix := string(rune('a' + index))
		witnessKeys[index] = finalityflooranchor.WitnessKeyV1{
			KeyID: "key." + suffix, OperatorID: "operator." + suffix, TrustRootID: "root." + suffix,
			Algorithm: finalityflooranchor.AlgorithmV1,
			PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			NotBefore: formatTimeTestV2(now.Add(-2 * time.Hour)), ExpiresAt: formatTimeTestV2(now.Add(2 * time.Hour)),
		}
	}
	trust := finalityflooranchor.TrustV1{
		Schema: finalityflooranchor.TrustSchemaV1, VerificationPolicyVersion: 1,
		WitnessSetID: "witness.primary", Sequence: 7, Threshold: 2,
		IssuedAt: formatTimeTestV2(now.Add(-3 * time.Hour)), NotBefore: formatTimeTestV2(now.Add(-2 * time.Hour)),
		ExpiresAt: formatTimeTestV2(now.Add(2 * time.Hour)), Keys: witnessKeys,
	}
	trustRaw, err := finalityflooranchor.CanonicalTrustV1(trust)
	if err != nil {
		t.Fatal(err)
	}
	trustPin := digestTestV2(trustRaw)
	current := signCheckpointTestV2(t, finalityflooranchor.CheckpointV1{
		Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1,
		WitnessSetID: trust.WitnessSetID, Epoch: 41, FloorSHA256: digestTestV2([]byte("floor-41")),
		PreviousCheckpointSHA256: digestTestV2([]byte("checkpoint-40")),
		PrepareSHA256:            digestTestV2([]byte("prepare-40")),
		IssuedAt:                 formatTimeTestV2(now.Add(-15 * time.Minute)), ExpiresAt: formatTimeTestV2(now.Add(45 * time.Minute)),
	}, keys)
	currentRaw, err := finalityflooranchor.CanonicalCheckpointV1(current)
	if err != nil {
		t.Fatal(err)
	}
	checkpointDigest := digestTestV2(currentRaw)
	principalBinding := digestTestV2([]byte("opaque-principal-audience-128bit-minimum"))
	pendingStateDigest := digestTestV2([]byte("canonical-pending-state"))
	evidence := finalityanchorexactresultv2.PrepareEvidenceV2{
		Schema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2, TransitionOperation: "commit-bundle",
		CurrentEpoch: 41, NextEpoch: 42, CurrentFloorSHA256: current.FloorSHA256,
		NextFloorSHA256: digestTestV2([]byte("floor-42")), HandoffReceiptSHA256: digestTestV2([]byte("handoff")),
		PendingStateSHA256: pendingStateDigest,
	}
	evidenceRaw, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(evidence)
	if err != nil {
		t.Fatal(err)
	}
	request := finalityanchorexactresultv2.RequestV2{
		Schema: finalityanchorexactresultv2.RequestSchemaV2, RequestID: "request.primary.prepare",
		IdempotencyKey: "idem.primary.prepare", Operation: finalityanchorexactresultv2.OperationPrepare,
		StateNamespace: "floor.primary", PrincipalBindingSHA256: principalBinding, ExpectedStateSequence: 41,
		ExpectedCheckpointSHA256: checkpointDigest, ExpectedPendingPrepareSHA256: zeroDigestTestV2,
		EvidenceSchema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256: digestTestV2(evidenceRaw), Evidence: evidenceRaw,
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(request)
	if err != nil {
		t.Fatal(err)
	}
	prepare := signPrepareTestV2(t, finalityflooranchor.PrepareV1{
		Schema: finalityflooranchor.PrepareSchemaV1, VerificationPolicyVersion: 1,
		WitnessSetID: trust.WitnessSetID, CurrentCheckpointSHA256: checkpointDigest,
		CurrentEpoch: 41, CurrentFloorSHA256: current.FloorSHA256, NextEpoch: 42,
		NextFloorSHA256: evidence.NextFloorSHA256, HandoffReceiptSHA256: evidence.HandoffReceiptSHA256,
		Operation: evidence.TransitionOperation, Nonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		IssuedAt: formatTimeTestV2(now.Add(-4 * time.Minute)), ExpiresAt: formatTimeTestV2(now.Add(30 * time.Second)),
	}, keys)
	prepareRaw, err := finalityflooranchor.CanonicalPrepareV1(prepare)
	if err != nil {
		t.Fatal(err)
	}
	prepareDigest := digestTestV2(prepareRaw)
	requestDigest, _ := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	response := finalityanchorexactresultv2.ResponseV2{
		Schema: finalityanchorexactresultv2.ResponseSchemaV2, RequestID: request.RequestID,
		IdempotencyKey: request.IdempotencyKey, Operation: request.Operation,
		MutationRequestSHA256: requestDigest, Status: finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepareDigest,
		ArtifactBase64: base64.RawURLEncoding.EncodeToString(prepareRaw), WitnessStateSequence: 42,
		CurrentCheckpointSHA256: checkpointDigest, PendingPrepareSHA256: prepareDigest,
	}
	responseRaw, err := finalityanchorexactresultv2.CanonicalResponseV2(response)
	if err != nil {
		t.Fatal(err)
	}
	completedAt := now.Add(-3 * time.Minute)
	receipt := signReceiptTestV2(t, finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                    finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion: finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:              trust.WitnessSetID, AnchorTrustStoreSHA256: trustPin, AnchorTrustSequence: trust.Sequence,
		StateNamespace: request.StateNamespace, PrincipalBindingSHA256: principalBinding, AuthorizationGeneration: 3,
		RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
		MutationOperation: request.Operation, TransitionOperation: evidence.TransitionOperation,
		MutationRequestSHA256: requestDigest, RequestEvidenceSchema: request.EvidenceSchema,
		RequestEvidenceSHA256: request.EvidenceSHA256, ArtifactType: response.ArtifactType,
		ArtifactSHA256: prepareDigest, BeforeStateSequence: 41, AfterStateSequence: 42,
		BeforeCurrentCheckpointSHA256: checkpointDigest, BeforePendingPrepareSHA256: zeroDigestTestV2,
		BeforePendingStateSHA256: zeroDigestTestV2, BeforePendingTransitionOperation: "",
		AfterCurrentCheckpointSHA256: checkpointDigest, AfterPendingPrepareSHA256: prepareDigest,
		AfterPendingStateSHA256: pendingStateDigest, AfterPendingTransitionOperation: evidence.TransitionOperation,
		CompletedAt: formatTimeTestV2(completedAt),
	}, keys)
	receiptRaw, err := finalityanchorsignedresultv2.CanonicalSignedResultReceiptV2(receipt)
	if err != nil {
		t.Fatal(err)
	}
	before, err := finalityanchorexactledgerv2.NewStateV2(finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: request.StateNamespace, Sequence: 41, CurrentCheckpointSHA256: checkpointDigest,
		PendingPrepareSHA256: zeroDigestTestV2, PendingStateSHA256: zeroDigestTestV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := finalityanchorexactledgerv2.NewProtectedVerificationV2(
		finalityanchorexactledgerv2.ProtectedVerificationFieldsV2{
			PrincipalID: "principal.primary", AuthorizedStateNamespace: request.StateNamespace,
			AuthorizedPrincipalBindingSHA256: principalBinding, CurrentAuthorizationGeneration: 3,
			MinimumAnchorTrustSequence: 7, MinimumStateSequence: 41, TrustRaw: trustRaw, TrustPin: trustPin,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: "principal.primary"},
	)
	if err != nil {
		t.Fatal(err)
	}
	material, err := finalityanchorexactledgerv2.NewResultMaterialV2(
		finalityanchorexactledgerv2.ResultMaterialFieldsV2{
			CanonicalRequestRaw: requestRaw, CanonicalResponseRaw: responseRaw,
			SignedReceiptRaw: receiptRaw, ArtifactRaw: prepareRaw, BeforeCheckpointRaw: currentRaw,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	store := &recordStoreFixtureV2{state: before, policy: policy, now: completedAt}
	engine, err := finalityanchorexactledgerv2.NewEngineV2(store)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := engine.Execute(context.Background(), call, requestRaw,
		func(context.Context, finalityanchorexactledgerv2.StateV2, []byte, finalityanchorexactledgerv2.SigningContextV2) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
			return material, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	record, err := outcome.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	recordRaw, err := record.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	return recordFixtureV2{requestRaw: requestRaw, recordRaw: recordRaw, principalBindingSHA256: principalBinding}
}

type recordStoreFixtureV2 struct {
	state  finalityanchorexactledgerv2.StateV2
	policy finalityanchorexactledgerv2.ProtectedVerificationV2
	now    time.Time
	record finalityanchorexactledgerv2.RecordV2
}

type recordTxFixtureV2 struct {
	store *recordStoreFixtureV2
}

func (store *recordStoreFixtureV2) WithLinearizableKeyTransaction(
	_ context.Context,
	_ finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorexactledgerv2.TransactionV2) error,
) error {
	return fn(&recordTxFixtureV2{store: store})
}

func (tx *recordTxFixtureV2) LoadProtectedVerificationForShare(context.Context, finalityanchorexactledgerv2.AuthenticatedCallV2) (finalityanchorexactledgerv2.ProtectedVerificationV2, error) {
	return tx.store.policy, nil
}
func (tx *recordTxFixtureV2) ProtectedNow(context.Context) (time.Time, error) {
	return tx.store.now, nil
}
func (tx *recordTxFixtureV2) LookupSlot(context.Context, finalityanchorexactledgerv2.KeyV2) (finalityanchorexactledgerv2.SlotV2, error) {
	return finalityanchorexactledgerv2.MissingSlotV2(), nil
}
func (*recordTxFixtureV2) ReserveMissingKey(context.Context, finalityanchorexactledgerv2.KeyV2) error {
	return nil
}
func (tx *recordTxFixtureV2) LoadStateForUpdate(context.Context, string) (finalityanchorexactledgerv2.StateV2, error) {
	return tx.store.state, nil
}
func (*recordTxFixtureV2) AssertStateVersionAncestor(context.Context, finalityanchorexactledgerv2.StateV2, finalityanchorexactledgerv2.StateV2) error {
	return nil
}
func (tx *recordTxFixtureV2) Publish(_ context.Context, _ finalityanchorexactledgerv2.StateV2, _ finalityanchorexactledgerv2.StateV2, record finalityanchorexactledgerv2.RecordV2, _ finalityanchorexactledgerv2.TransitionV2) error {
	tx.store.record = record
	return nil
}

func signCheckpointTestV2(t *testing.T, value finalityflooranchor.CheckpointV1, keys []ed25519.PrivateKey) finalityflooranchor.CheckpointV1 {
	t.Helper()
	value.Signatures = []finalityflooranchor.SignatureV1{}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	preimage := append(append([]byte(finalityflooranchor.CheckpointDomainV1), 0), raw...)
	value.Signatures = artifactSignaturesTestV2(keys, preimage)
	return value
}

func signPrepareTestV2(t *testing.T, value finalityflooranchor.PrepareV1, keys []ed25519.PrivateKey) finalityflooranchor.PrepareV1 {
	t.Helper()
	value.Signatures = []finalityflooranchor.SignatureV1{}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	preimage := append(append([]byte(finalityflooranchor.PrepareDomainV1), 0), raw...)
	value.Signatures = artifactSignaturesTestV2(keys, preimage)
	return value
}

func artifactSignaturesTestV2(keys []ed25519.PrivateKey, preimage []byte) []finalityflooranchor.SignatureV1 {
	values := make([]finalityflooranchor.SignatureV1, 2)
	for index := range values {
		values[index] = finalityflooranchor.SignatureV1{
			KeyID:     "key." + string(rune('a'+index)),
			Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(keys[index], preimage)),
		}
	}
	return values
}

func signReceiptTestV2(t *testing.T, value finalityanchorsignedresultv2.SignedResultReceiptV2, keys []ed25519.PrivateKey) finalityanchorsignedresultv2.SignedResultReceiptV2 {
	t.Helper()
	value.Signatures = nil
	preimage, err := finalityanchorsignedresultv2.SigningPreimageV2(value)
	if err != nil {
		t.Fatal(err)
	}
	value.Signatures = make([]finalityanchorsignedresultv2.SignedResultReceiptSignatureV2, 2)
	for index := 0; index < 2; index++ {
		value.Signatures[index] = finalityanchorsignedresultv2.SignedResultReceiptSignatureV2{
			KeyID:     "key." + string(rune('a'+index)),
			Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(keys[index], preimage)),
		}
	}
	return value
}

func formatTimeTestV2(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000Z")
}

func digestTestV2(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

type creationStoreFixtureV2 struct {
	authority   finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2
	disposition finalityanchorwitnessintentv2.InsertDispositionV2
}

type creationTxFixtureV2 struct {
	store *creationStoreFixtureV2
}

func (store *creationStoreFixtureV2) WithLinearizableIntentCreation(
	ctx context.Context,
	_ finalityanchorwitnessintentv2.IntentSpecV2,
	fn func(finalityanchorwitnessintentv2.TransactionV2) error,
) error {
	return fn(&creationTxFixtureV2{store: store})
}

func (tx *creationTxFixtureV2) LoadCurrentIntentAuthorityForUpdate(context.Context, finalityanchorwitnessintentv2.IntentSpecV2) (finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2, error) {
	return tx.store.authority, nil
}

func (tx *creationTxFixtureV2) InsertOrLoadResolveOnlyIntent(_ context.Context, intent finalityanchorwitnessintentv2.DurableIntentV2) (finalityanchorwitnessintentv2.IntentSlotV2, error) {
	if tx.store.disposition == finalityanchorwitnessintentv2.InsertExistingExactV2 {
		return finalityanchorwitnessintentv2.NewExistingExactIntentSlotV2(intent)
	}
	return finalityanchorwitnessintentv2.NewKnownNewIntentSlotV2(intent)
}

type dispatchFixtureV2 struct {
	creation finalityanchorwitnessintentv2.CreationResultV2
	endpoint ProtectedCurrentEndpointV2
	manifest finalityanchorwitnessintentv2.EndpointManifestV2
	record   recordFixtureV2
	pki      pkiFixtureV2
}

func newDispatchFixtureV2(t *testing.T, serverName, authority string) dispatchFixtureV2 {
	t.Helper()
	record := newRecordFixtureV2(t)
	pki := newPKIFixtureV2(t, serverName)
	policySHA := digestTestV2([]byte("witness-policy-primary"))
	manifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(
		finalityanchorwitnessintentv2.EndpointManifestFieldsV2{
			HTTPSAuthority: authority, ServerName: serverName,
			ALPN: finalityanchorwitnessintentv2.RequiredALPNV2, ServerSPKISHA256: pki.serverSPKI,
			ServerCABundleSHA256: digestTestV2(pki.caBundleRaw), ServerCAGeneration: 7,
			ClientPrincipalID: "principal.primary", ClientCertificateSPKISHA256: pki.clientSPKI,
			ClientSPKIMappingGeneration: 9, WitnessNamespace: "floor.primary", WitnessPolicySHA256: policySHA,
			PreparePath:  finalityanchorwitnessintentv2.RequiredPreparePathV2,
			FinalizePath: finalityanchorwitnessintentv2.RequiredFinalizePathV2,
			ResolvePath:  finalityanchorwitnessintentv2.RequiredResolvePathV2,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	requestSHA, _ := finalityanchorexactresultv2.MutationRequestSHA256(record.requestRaw)
	effectID := digestTestV2([]byte("effect-primary"))
	spec, err := finalityanchorwitnessintentv2.NewIntentSpecV2(finalityanchorwitnessintentv2.IntentSpecFieldsV2{
		IntentID: "intent.primary", EffectID: effectID, PrincipalID: "principal.primary",
		CanonicalRequestRaw: record.requestRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	authorityValue, err := finalityanchorwitnessintentv2.NewProtectedIntentAuthorityV2(
		finalityanchorwitnessintentv2.ProtectedIntentAuthorityFieldsV2{
			PrincipalID: "principal.primary", AuthorizedEffectID: effectID,
			AuthorizedStateNamespace:         "floor.primary",
			AuthorizedPrincipalBindingSHA256: record.principalBindingSHA256,
			AllowedOperation:                 finalityanchorexactresultv2.OperationPrepare,
			AuthorizedIdempotencyKey:         "idem.primary.prepare", AuthorizedMutationRequestSHA256: requestSHA,
			CurrentPolicyRevision: 19, CurrentWitnessPolicySHA256: policySHA, EndpointManifest: manifest,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	creator, err := finalityanchorwitnessintentv2.NewCreatorV2(&creationStoreFixtureV2{
		authority: authorityValue, disposition: finalityanchorwitnessintentv2.InsertKnownNewV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	creation := creator.Create(context.Background(), spec)
	endpoint, err := NewProtectedCurrentEndpointV2(ProtectedCurrentEndpointFieldsV2{
		CurrentPolicyRevision: 19, CurrentWitnessPolicySHA256: policySHA,
		CurrentServerCAGeneration: 7, CurrentClientSPKIMappingGeneration: 9,
		EndpointManifest: manifest, CanonicalServerCABundleRaw: pki.caBundleRaw, ClientCertificate: pki.client,
	})
	if err != nil {
		t.Fatal(err)
	}
	return dispatchFixtureV2{creation: creation, endpoint: endpoint, manifest: manifest, record: record, pki: pki}
}

type sourceFixtureV2 struct {
	mu       sync.Mutex
	endpoint ProtectedCurrentEndpointV2
	calls    int
	selector CurrentEndpointSelectorV2
	behavior func(context.Context, func(ProtectedCurrentEndpointV2) error) error
}

func (source *sourceFixtureV2) WithCurrentEndpointForDispatch(
	ctx context.Context,
	selector CurrentEndpointSelectorV2,
	fn func(ProtectedCurrentEndpointV2) error,
) error {
	source.mu.Lock()
	source.calls++
	source.selector = selector
	behavior := source.behavior
	endpoint := source.endpoint
	source.mu.Unlock()
	if behavior != nil {
		return behavior(ctx, fn)
	}
	return fn(endpoint)
}

type fakeClientFixtureV2 struct {
	mu         sync.Mutex
	calls      int
	operation  string
	requestRaw []byte
	result     wireResultV2
	err        error
	entered    chan struct{}
	release    chan struct{}
}

func (client *fakeClientFixtureV2) dispatch(ctx context.Context, operation string, requestRaw []byte) (wireResultV2, error) {
	client.mu.Lock()
	client.calls++
	client.operation = operation
	client.requestRaw = append([]byte(nil), requestRaw...)
	entered, release := client.entered, client.release
	result, err := client.result, client.err
	client.mu.Unlock()
	if entered != nil {
		select {
		case <-entered:
		default:
			close(entered)
		}
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return wireResultV2{}, ctx.Err()
		}
	}
	return result, err
}

func dispatcherWithFakeClientV2(t *testing.T, source CurrentEndpointStoreV2, client *fakeClientFixtureV2, capture *finalityanchorwitnessclientv2.ConfigV2) *DispatcherV2 {
	t.Helper()
	dispatcher, err := NewDispatcherV2(source)
	if err != nil {
		t.Fatal(err)
	}
	dispatcher.buildClient = func(config finalityanchorwitnessclientv2.ConfigV2) (dispatchClientV2, error) {
		if capture != nil {
			*capture = config
		}
		return client, nil
	}
	return dispatcher
}
