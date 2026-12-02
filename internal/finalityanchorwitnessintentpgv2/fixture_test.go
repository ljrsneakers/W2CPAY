package finalityanchorwitnessintentpgv2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

const zeroDigestTestV2 = "0000000000000000000000000000000000000000000000000000000000000000"

type storeFixtureV2 struct {
	spec           finalityanchorwitnessintentv2.IntentSpecV2
	view           finalityanchorwitnessintentv2.IntentSpecViewV2
	manifestFields finalityanchorwitnessintentv2.EndpointManifestFieldsV2
	manifestRaw    []byte
	manifestSHA256 string
}

func newStoreFixtureV2(t *testing.T, principal, intentID, effectSeed, idempotency, requestID string) storeFixtureV2 {
	t.Helper()
	evidence, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch: 5, CurrentFloorSHA256: digestTestV2("current-" + requestID),
			NextEpoch: 6, NextFloorSHA256: digestTestV2("next-" + requestID),
			HandoffReceiptSHA256: digestTestV2("handoff-" + requestID),
			PendingStateSHA256:   digestTestV2("pending-" + requestID),
			TransitionOperation:  "commit-bundle",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(
		finalityanchorexactresultv2.RequestV2{
			Schema:    finalityanchorexactresultv2.RequestSchemaV2,
			RequestID: requestID, IdempotencyKey: idempotency,
			Operation:                    finalityanchorexactresultv2.OperationPrepare,
			StateNamespace:               "namespace.candidate",
			PrincipalBindingSHA256:       digestTestV2("binding-" + principal),
			ExpectedStateSequence:        7,
			ExpectedCheckpointSHA256:     digestTestV2("checkpoint-" + requestID),
			ExpectedPendingPrepareSHA256: zeroDigestTestV2,
			EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			EvidenceSHA256:               digestBytesTestV2(evidence), Evidence: evidence,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := finalityanchorwitnessintentv2.NewIntentSpecV2(
		finalityanchorwitnessintentv2.IntentSpecFieldsV2{
			IntentID: intentID, EffectID: digestTestV2(effectSeed), PrincipalID: principal,
			CanonicalRequestRaw: requestRaw,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	view, err := spec.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	manifestFields := finalityanchorwitnessintentv2.EndpointManifestFieldsV2{
		HTTPSAuthority: "witness.example:443", ServerName: "witness.example",
		ALPN:                 finalityanchorwitnessintentv2.RequiredALPNV2,
		ServerSPKISHA256:     digestTestV2("server-spki"),
		ServerCABundleSHA256: digestTestV2("server-ca-bundle"), ServerCAGeneration: 4,
		ClientPrincipalID:           principal,
		ClientCertificateSPKISHA256: digestTestV2("client-spki-" + principal),
		ClientSPKIMappingGeneration: 8,
		WitnessNamespace:            "namespace.candidate", WitnessPolicySHA256: digestTestV2("witness-policy"),
		PreparePath:  finalityanchorwitnessintentv2.RequiredPreparePathV2,
		FinalizePath: finalityanchorwitnessintentv2.RequiredFinalizePathV2,
		ResolvePath:  finalityanchorwitnessintentv2.RequiredResolvePathV2,
	}
	manifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(manifestFields)
	if err != nil {
		t.Fatal(err)
	}
	manifestRaw, _ := manifest.CanonicalCopyV2()
	manifestSHA, _ := manifest.SHA256V2()
	return storeFixtureV2{
		spec: spec, view: view, manifestFields: manifestFields,
		manifestRaw: manifestRaw, manifestSHA256: manifestSHA,
	}
}

func digestTestV2(value string) string { return digestBytesTestV2([]byte(value)) }

func digestBytesTestV2(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

type fakeStarterV2 struct {
	mu      sync.Mutex
	tx      *fakeDatabaseTransactionV2
	err     error
	options []pgx.TxOptions
}

func (starter *fakeStarterV2) BeginTx(
	_ context.Context,
	options pgx.TxOptions,
) (databaseTransactionV2, error) {
	starter.mu.Lock()
	defer starter.mu.Unlock()
	starter.options = append(starter.options, options)
	if starter.err != nil {
		return nil, starter.err
	}
	return starter.tx, nil
}

type fakeBehaviorV2 struct {
	beginErr       error
	beginOK        bool
	loadErr        error
	insertErr      error
	disposition    string
	manifestRaw    []byte
	manifestSHA256 string
	storedRaw      []byte
}

type fakeDatabaseTransactionV2 struct {
	mu        sync.Mutex
	fixture   storeFixtureV2
	behavior  fakeBehaviorV2
	commitErr error
	queries   []string
	commits   int
	rollbacks int
}

func (tx *fakeDatabaseTransactionV2) QueryRow(
	_ context.Context,
	query string,
	arguments ...any,
) pgx.Row {
	tx.mu.Lock()
	tx.queries = append(tx.queries, query)
	tx.mu.Unlock()
	switch query {
	case beginCreationSQLV2:
		return scanRowV2(func(destinations ...any) error {
			if tx.behavior.beginErr != nil {
				return tx.behavior.beginErr
			}
			*(destinations[0].(*bool)) = tx.behavior.beginOK
			return nil
		})
	case loadAuthoritySQLV2:
		return scanRowV2(func(destinations ...any) error {
			if tx.behavior.loadErr != nil {
				return tx.behavior.loadErr
			}
			view, manifest := tx.fixture.view, tx.fixture.manifestFields
			*(destinations[0].(*string)) = view.PrincipalID
			*(destinations[1].(*string)) = view.EffectID
			*(destinations[2].(*string)) = view.StateNamespace
			*(destinations[3].(*string)) = view.PrincipalBindingSHA256
			*(destinations[4].(*string)) = view.Operation
			*(destinations[5].(*string)) = view.IdempotencyKey
			*(destinations[6].(*string)) = view.MutationRequestSHA256
			*(destinations[7].(*int64)) = 19
			*(destinations[8].(*string)) = manifest.WitnessPolicySHA256
			*(destinations[9].(*string)) = manifest.HTTPSAuthority
			*(destinations[10].(*string)) = manifest.ServerName
			*(destinations[11].(*string)) = manifest.ALPN
			*(destinations[12].(*string)) = manifest.ServerSPKISHA256
			*(destinations[13].(*string)) = manifest.ServerCABundleSHA256
			*(destinations[14].(*int64)) = int64(manifest.ServerCAGeneration)
			*(destinations[15].(*string)) = manifest.ClientPrincipalID
			*(destinations[16].(*string)) = manifest.ClientCertificateSPKISHA256
			*(destinations[17].(*int64)) = int64(manifest.ClientSPKIMappingGeneration)
			*(destinations[18].(*string)) = manifest.WitnessNamespace
			*(destinations[19].(*string)) = manifest.WitnessPolicySHA256
			*(destinations[20].(*string)) = manifest.PreparePath
			*(destinations[21].(*string)) = manifest.FinalizePath
			*(destinations[22].(*string)) = manifest.ResolvePath
			manifestRaw := tx.fixture.manifestRaw
			if tx.behavior.manifestRaw != nil {
				manifestRaw = tx.behavior.manifestRaw
			}
			manifestSHA := tx.fixture.manifestSHA256
			if tx.behavior.manifestSHA256 != "" {
				manifestSHA = tx.behavior.manifestSHA256
			}
			*(destinations[23].(*[]byte)) = append([]byte(nil), manifestRaw...)
			*(destinations[24].(*string)) = manifestSHA
			return nil
		})
	case insertOrLoadSQLV2:
		return scanRowV2(func(destinations ...any) error {
			if tx.behavior.insertErr != nil {
				return tx.behavior.insertErr
			}
			*(destinations[0].(*string)) = tx.behavior.disposition
			storedRaw := tx.behavior.storedRaw
			if storedRaw == nil {
				storedRaw = arguments[14].([]byte)
			}
			*(destinations[1].(*[]byte)) = append([]byte(nil), storedRaw...)
			return nil
		})
	default:
		return scanRowV2(func(...any) error { return errors.New("unexpected query: " + query) })
	}
}

func (tx *fakeDatabaseTransactionV2) Commit(context.Context) error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	tx.commits++
	return tx.commitErr
}

func (tx *fakeDatabaseTransactionV2) Rollback(context.Context) error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	tx.rollbacks++
	return nil
}

func (tx *fakeDatabaseTransactionV2) countsV2() (int, int, int) {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	return len(tx.queries), tx.commits, tx.rollbacks
}

type scanRowV2 func(...any) error

func (row scanRowV2) Scan(destinations ...any) error { return row(destinations...) }

type safeBeforeSendErrorV2 struct{}

func (safeBeforeSendErrorV2) Error() string     { return "commit not sent" }
func (safeBeforeSendErrorV2) SafeToRetry() bool { return true }

type safeBeforeSendWrapperV2 struct{ cause error }

func (safeBeforeSendWrapperV2) Error() string     { return "commit not sent: context ended" }
func (safeBeforeSendWrapperV2) SafeToRetry() bool { return true }
func (err safeBeforeSendWrapperV2) Unwrap() error { return err.cause }

func successfulFakeStoreV2(
	t *testing.T,
	fixture storeFixtureV2,
	disposition finalityanchorwitnessintentv2.InsertDispositionV2,
) (*StoreV2, *fakeDatabaseTransactionV2) {
	t.Helper()
	dbtx := &fakeDatabaseTransactionV2{
		fixture:  fixture,
		behavior: fakeBehaviorV2{beginOK: true, disposition: string(disposition)},
	}
	store, err := newStoreV2(&fakeStarterV2{tx: dbtx}, ConfigV2{
		PrincipalID: fixture.view.PrincipalID, Mode: ModeCreatorV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	return store, dbtx
}
