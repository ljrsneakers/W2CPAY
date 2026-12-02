package finalityanchorwitnessdispatchfencepgv2

import (
	"context"
	"crypto"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

const digestAFixtureV2 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const digestBFixtureV2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
const digestCFixtureV2 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
const digestDFixtureV2 = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

func mustCredentialBrokerV2(t *testing.T, provider CredentialProviderV2) *credentialBrokerV2 {
	t.Helper()
	broker, err := newCredentialBrokerV2(provider)
	if err != nil {
		t.Fatal(err)
	}
	return broker
}

type noBeginStarterV2 struct{ begins atomic.Uint32 }

func (starter *noBeginStarterV2) BeginTx(
	context.Context,
	pgx.TxOptions,
) (databaseTransactionV2, error) {
	starter.begins.Add(1)
	return nil, errors.New("unexpected begin")
}

type inertProviderV2 struct{ calls atomic.Uint32 }

func (provider *inertProviderV2) AcquireSignerForLockedCredentialV2(
	context.Context,
	LockedCredentialLocatorV2,
) (CredentialLeaseV2, error) {
	provider.calls.Add(1)
	return nil, errors.New("unexpected credential acquire")
}

type permitArmStoreV2 struct{ currentWitnessPolicySHA256 string }

func (store permitArmStoreV2) WithLinearizableFenceArm(
	_ context.Context,
	_ finalityanchorwitnessdispatchfencev2.FenceSpecV2,
	fn func(finalityanchorwitnessdispatchfencev2.ArmTransactionV2) error,
) error {
	return fn(permitArmTransactionV2{currentWitnessPolicySHA256: store.currentWitnessPolicySHA256})
}

type permitArmTransactionV2 struct{ currentWitnessPolicySHA256 string }

func (transaction permitArmTransactionV2) LoadCurrentArmAuthorityForUpdate(
	_ context.Context,
	spec finalityanchorwitnessdispatchfencev2.FenceSpecV2,
) (finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2, error) {
	fields, err := spec.FieldsV2()
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2{}, err
	}
	policy := transaction.currentWitnessPolicySHA256
	if policy == "" {
		policy = digestDFixtureV2
	}
	return finalityanchorwitnessdispatchfencev2.NewProtectedArmAuthorityV2(
		finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityFieldsV2{
			DurableIntentSHA256: fields.DurableIntentSHA256,
			IntentID:            fields.IntentID, EffectID: fields.EffectID, PrincipalID: fields.PrincipalID,
			WitnessNamespace: fields.WitnessNamespace, Operation: fields.Operation,
			IdempotencyKey: fields.IdempotencyKey, MutationRequestSHA256: fields.MutationRequestSHA256,
			WitnessEndpointManifestSHA256: fields.WitnessEndpointManifestSHA256,
			WitnessPolicyRevision:         fields.WitnessPolicyRevision,
			CurrentWitnessPolicySHA256:    policy,
		},
	)
}

func (permitArmTransactionV2) InsertOrLoadArmedFence(
	_ context.Context,
	fence finalityanchorwitnessdispatchfencev2.ArmedFenceV2,
) (finalityanchorwitnessdispatchfencev2.ArmSlotV2, error) {
	return finalityanchorwitnessdispatchfencev2.NewKnownNewArmedSlotV2(fence)
}

func armedFixtureV2(t *testing.T) (
	*finalityanchorwitnessdispatchfencev2.ArmEngineV2,
	finalityanchorwitnessdispatchfencev2.ArmedFenceV2,
	finalityanchorwitnessdispatchfencev2.ArmedDispatchPermitV2,
) {
	t.Helper()
	engine, err := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(permitArmStoreV2{})
	if err != nil {
		t.Fatal(err)
	}
	selector := finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2{
		DurableIntentSHA256: digestAFixtureV2,
		IntentID:            "intent.fence.pg.fixture", EffectID: digestBFixtureV2,
		PrincipalID: "principal.candidate", WitnessNamespace: "namespace.candidate",
		Operation: "prepare", IdempotencyKey: "idem.fence.pg.fixture",
		MutationRequestSHA256:         digestCFixtureV2,
		WitnessEndpointManifestSHA256: digestDFixtureV2,
		WitnessPolicyRevision:         7,
	}
	spec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(selector)
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Arm(context.Background(), spec)
	status, err := result.StatusV2()
	if err != nil || status != finalityanchorwitnessdispatchfencev2.ArmKnownNewPermitV2 {
		t.Fatalf("status=%s err=%v", status, err)
	}
	fence, err := result.ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	permit, err := result.DispatchPermitV2()
	if err != nil {
		t.Fatal(err)
	}
	return engine, fence, permit
}

type safeBeforeSendErrorV2 struct{}

func (safeBeforeSendErrorV2) Error() string     { return "commit was not sent" }
func (safeBeforeSendErrorV2) SafeToRetry() bool { return true }

// compile-only fakes used by later transaction tests.
type inertDatabaseTransactionV2 struct{}

func (inertDatabaseTransactionV2) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errors.New("unused")
}
func (inertDatabaseTransactionV2) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("unused")
}
func (inertDatabaseTransactionV2) Commit(context.Context) error   { return errors.New("unused") }
func (inertDatabaseTransactionV2) Rollback(context.Context) error { return nil }

type inertSignerV2 struct{}

func (inertSignerV2) Public() crypto.PublicKey { return nil }
func (inertSignerV2) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("unused")
}
