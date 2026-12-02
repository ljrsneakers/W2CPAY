package finalityanchorwitnessdispatchpgv2

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

const (
	realPGAdminDSNV2        = "W2CPAY_WITNESS_DISPATCH_PG_V2_ADMIN_DSN"
	realPGDispatcherDSNV2   = "W2CPAY_WITNESS_DISPATCH_PG_V2_DISPATCHER_DSN"
	realPGApplicationV2     = "w2cpay-witness-dispatch-pg-v2-integration"
	intentCandidateSchemaV2 = "w2cpay_finality_anchor_witness_intent_pg_v2"
)

type realPGEnvironmentV2 struct {
	admin      *pgxpool.Pool
	dispatcher *pgxpool.Pool
}

type realPGProviderV2 struct {
	signer       crypto.Signer
	expected     LockedCredentialLocatorV2
	acquireCalls atomic.Int32
	releaseCalls atomic.Int32
}

type realPGCredentialLeaseV2 struct {
	provider *realPGProviderV2
}

type realPGLockProbeV2 struct {
	name      string
	statement string
	arguments []any
}

type realPGRevocationResultV2 struct {
	revoked bool
	err     error
}

type realPGBarrierResultV2 struct {
	acquired bool
	err      error
}

type realPGBarrierSpecV2 struct {
	label, applicationName                          string
	intentID, effectID, principalID, idempotencyKey string
}

type realPGRunningBarrierV2 struct {
	label    string
	result   <-chan realPGBarrierResultV2
	finished <-chan struct{}
	release  func()
}

func TestRealPGCurrentEndpointLocksRemainThroughCallbackV2(t *testing.T) {
	environment := openRealPGEnvironmentV2(t)
	fixture := newStoreFixtureV2(t, "candidate")
	provisionRealPGFixtureV2(t, environment, fixture)
	provider := newRealPGProviderV2(fixture)
	store := newRealPGStoreV2(t, environment, provider, fixture)

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseCallback := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseCallback)
	result := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		result <- store.WithCurrentEndpointForDispatch(ctx, fixture.selector, func(
			finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
		) error {
			close(entered)
			<-release
			return nil
		})
	}()
	waitSignalRealPGV2(t, entered, "dispatch callback")

	probes := realPGLockProbesV2(fixture)
	for _, probe := range probes {
		requireRealPGProbeBlockedV2(t, environment.admin, probe)
	}
	dispatchBackendPID := waitRealPGDispatchBackendV2(t, environment.admin)
	barriers := []realPGRunningBarrierV2{
		startRealPGBarrierProbeV2(t, environment.admin, releaseCallback, dispatchBackendPID,
			realPGBarrierSpecV2{
				label: "intent advisory domain", applicationName: realPGApplicationV2 + "-advisory-intent",
				intentID: fixture.row.intentID, effectID: digestFixtureV2("advisory-intent-effect"),
				principalID: "principal.advisory.intent", idempotencyKey: "idem.advisory.intent",
			}),
		startRealPGBarrierProbeV2(t, environment.admin, releaseCallback, dispatchBackendPID,
			realPGBarrierSpecV2{
				label: "effect advisory domain", applicationName: realPGApplicationV2 + "-advisory-effect",
				intentID: "intent.advisory.effect", effectID: fixture.row.effectID,
				principalID: "principal.advisory.effect", idempotencyKey: "idem.advisory.effect",
			}),
		startRealPGBarrierProbeV2(t, environment.admin, releaseCallback, dispatchBackendPID,
			realPGBarrierSpecV2{
				label: "request advisory domain", applicationName: realPGApplicationV2 + "-advisory-request",
				intentID: "intent.advisory.request", effectID: digestFixtureV2("advisory-request-effect"),
				principalID: fixture.row.principalID, idempotencyKey: fixture.row.idempotencyKey,
			}),
	}
	revokerConnection, err := environment.admin.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var releaseRevokerConnectionOnce sync.Once
	releaseRevokerConnection := func() {
		releaseRevokerConnectionOnce.Do(revokerConnection.Release)
	}
	revocationStarted := make(chan struct{})
	revocationDone := make(chan realPGRevocationResultV2, 1)
	revocationFinished := make(chan struct{})
	if _, err = revokerConnection.Exec(context.Background(),
		"select set_config('application_name',$1,false)",
		realPGApplicationV2+"-revoker",
	); err != nil {
		releaseRevokerConnection()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		releaseCallback()
		<-revocationFinished
		releaseRevokerConnection()
	})
	go func() {
		defer close(revocationFinished)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		close(revocationStarted)
		var revoked bool
		err := revokerConnection.QueryRow(ctx,
			"select "+intentCandidateSchemaV2+
				".revoke_effect_authorization_v2($1,$2,$3) /* dispatch-revoker-probe-v2 */",
			fixture.row.principalID, fixture.row.effectID, fixture.row.policyRevision,
		).Scan(&revoked)
		revocationDone <- realPGRevocationResultV2{revoked: revoked, err: err}
	}()
	waitSignalRealPGV2(t, revocationStarted, "concurrent protected revoker")
	waitRealPGQueryBlockedV2(
		t,
		environment.admin,
		realPGApplicationV2+"-revoker",
		dispatchBackendPID,
		"protected revoker",
	)
	select {
	case outcome := <-revocationDone:
		t.Fatalf("protected revoker crossed callback locks: revoked=%t err=%v",
			outcome.revoked, outcome.err)
	default:
	}
	releaseCallback()
	if err := receiveRealPGResultV2(t, result, "successful dispatch"); err != nil {
		t.Fatalf("dispatch failed after protected callback: %v", err)
	}
	for _, barrier := range barriers {
		select {
		case outcome := <-barrier.result:
			if outcome.err != nil || !outcome.acquired {
				t.Fatalf("%s failed after callback release: acquired=%t err=%v",
					barrier.label, outcome.acquired, outcome.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s remained blocked after callback release", barrier.label)
		}
		<-barrier.finished
		barrier.release()
	}
	select {
	case outcome := <-revocationDone:
		if outcome.err != nil || !outcome.revoked {
			t.Fatalf("protected revoker failed after callback release: revoked=%t err=%v",
				outcome.revoked, outcome.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("protected revoker remained blocked after callback release")
	}
	<-revocationFinished
	releaseRevokerConnection()
	if provider.acquireCalls.Load() != 1 || provider.releaseCalls.Load() != 1 {
		t.Fatalf("credential lifecycle acquire=%d release=%d",
			provider.acquireCalls.Load(), provider.releaseCalls.Load())
	}
	for _, probe := range probes {
		requireRealPGProbeAvailableV2(t, environment.admin, probe)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_ADVISORY_BARRIER_OK|1")
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_CALLBACK_LOCKS_OK|1")
}

func TestRealPGRevocationFirstInvokesNoCallbackOrProviderV2(t *testing.T) {
	environment := openRealPGEnvironmentV2(t)
	fixture := newStoreFixtureV2(t, "candidate")
	provisionRealPGFixtureV2(t, environment, fixture)
	provider := newRealPGProviderV2(fixture)
	store := newRealPGStoreV2(t, environment, provider, fixture)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var revoked bool
	err := environment.admin.QueryRow(ctx,
		"select "+intentCandidateSchemaV2+".revoke_effect_authorization_v2($1,$2,$3)",
		fixture.row.principalID, fixture.row.effectID, fixture.row.policyRevision,
	).Scan(&revoked)
	if err != nil || !revoked {
		t.Fatalf("protected revocation failed: revoked=%t err=%v", revoked, err)
	}

	callbackCalls := 0
	err = store.WithCurrentEndpointForDispatch(ctx, fixture.selector, func(
		finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
	) error {
		callbackCalls++
		return nil
	})
	if !errors.Is(err, ErrCurrentEndpointUnavailableV2) {
		t.Fatalf("revocation-first error=%v", err)
	}
	if callbackCalls != 0 || provider.acquireCalls.Load() != 0 || provider.releaseCalls.Load() != 0 {
		t.Fatalf("revocation-first callback=%d acquire=%d release=%d",
			callbackCalls, provider.acquireCalls.Load(), provider.releaseCalls.Load())
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_REVOCATION_FIRST_ZERO_CALLBACK_OK|1")
}

func TestRealPGBackendTerminationDuringCallbackIsUnknownV2(t *testing.T) {
	environment := openRealPGEnvironmentV2(t)
	fixture := newStoreFixtureV2(t, "candidate")
	provisionRealPGFixtureV2(t, environment, fixture)
	provider := newRealPGProviderV2(fixture)
	store := newRealPGStoreV2(t, environment, provider, fixture)

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseCallback := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseCallback)
	result := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		result <- store.WithCurrentEndpointForDispatch(ctx, fixture.selector, func(
			finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
		) error {
			close(entered)
			<-release
			return nil
		})
	}()
	waitSignalRealPGV2(t, entered, "dispatch callback before backend termination")

	backendPID := waitRealPGDispatchBackendV2(t, environment.admin)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	var terminated bool
	if err := environment.admin.QueryRow(ctx, "select pg_terminate_backend($1)", backendPID).Scan(&terminated); err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	if !terminated {
		t.Fatal("PostgreSQL refused to terminate the dispatch backend")
	}
	waitRealPGBackendGoneV2(t, environment.admin, backendPID)
	requireRealPGProbeAvailableV2(t, environment.admin, realPGLockProbesV2(fixture)[1])

	releaseCallback()
	err := receiveRealPGResultV2(t, result, "backend-terminated dispatch")
	if !errors.Is(err, ErrCompletionUnknownV2) {
		t.Fatalf("backend termination error=%v", err)
	}
	if provider.acquireCalls.Load() != 1 || provider.releaseCalls.Load() != 1 {
		t.Fatalf("terminated credential lifecycle acquire=%d release=%d",
			provider.acquireCalls.Load(), provider.releaseCalls.Load())
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_PG_V2_BACKEND_TERMINATION_UNKNOWN_OK|1")
}

func openRealPGEnvironmentV2(t *testing.T) realPGEnvironmentV2 {
	t.Helper()
	adminDSN := os.Getenv(realPGAdminDSNV2)
	dispatcherDSN := os.Getenv(realPGDispatcherDSNV2)
	if adminDSN == "" || dispatcherDSN == "" {
		t.Skip("real Witness dispatch PostgreSQL fixture is not configured")
	}
	adminConfig, err := pgxpool.ParseConfig(adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	adminConfig.MaxConns = 16
	adminConfig.ConnConfig.RuntimeParams["application_name"] = realPGApplicationV2 + "-admin"
	dispatcherConfig, err := pgxpool.ParseConfig(dispatcherDSN)
	if err != nil {
		t.Fatal(err)
	}
	dispatcherConfig.MaxConns = 1
	dispatcherConfig.ConnConfig.RuntimeParams["application_name"] = realPGApplicationV2

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	admin, err := pgxpool.NewWithConfig(ctx, adminConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	dispatcher, err := pgxpool.NewWithConfig(ctx, dispatcherConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dispatcher.Close)
	if err = admin.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if err = dispatcher.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	return realPGEnvironmentV2{admin: admin, dispatcher: dispatcher}
}

func provisionRealPGFixtureV2(
	t *testing.T,
	environment realPGEnvironmentV2,
	fixture storeFixtureV2,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tx, err := environment.admin.BeginTx(ctx, pgx.TxOptions{
		IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	statements := []struct {
		SQL       string
		arguments []any
	}{
		{
			SQL: "truncate table " + CandidateSchemaV2 + ".current_client_spki_mappings, " +
				CandidateSchemaV2 + ".client_credential_generations, " +
				CandidateSchemaV2 + ".server_ca_materials, " +
				intentCandidateSchemaV2 + ".durable_intents, " +
				intentCandidateSchemaV2 + ".effect_authorizations, " +
				intentCandidateSchemaV2 + ".policy_roots, " +
				intentCandidateSchemaV2 + ".endpoint_manifests, " +
				intentCandidateSchemaV2 + ".server_ca_generations",
		},
		{
			SQL: "insert into " + intentCandidateSchemaV2 +
				".server_ca_generations(server_ca_generation,server_ca_bundle_sha256) values($1,$2)",
			arguments: []any{fixture.row.serverCAGeneration, fixture.row.serverCABundleSHA256},
		},
		{
			SQL: "insert into " + intentCandidateSchemaV2 + `.endpoint_manifests(
manifest_sha256,manifest_raw,https_authority,server_name,alpn,server_spki_sha256,
server_ca_bundle_sha256,server_ca_generation,client_principal_id,
client_certificate_spki_sha256,client_spki_mapping_generation,witness_namespace,
witness_policy_sha256,prepare_path,finalize_path,resolve_path
) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
			arguments: []any{
				fixture.row.manifestSHA256, fixture.row.manifestRaw, fixture.row.httpsAuthority,
				fixture.row.serverName, fixture.row.alpn, fixture.row.serverSPKISHA256,
				fixture.row.serverCABundleSHA256, fixture.row.serverCAGeneration,
				fixture.row.clientPrincipalID, fixture.row.clientCertificateSPKISHA256,
				fixture.row.clientSPKIMappingGeneration, fixture.row.manifestWitnessNamespace,
				fixture.row.manifestWitnessPolicySHA256, fixture.row.preparePath,
				fixture.row.finalizePath, fixture.row.resolvePath,
			},
		},
		{
			SQL: "insert into " + intentCandidateSchemaV2 + `.policy_roots(
principal_id,state_namespace,principal_binding_sha256,principal_authorization_generation,
allowed_operation,current_policy_revision,current_witness_policy_sha256,
endpoint_manifest_sha256,active
) values($1,$2,$3,5,$4,$5,$6,$7,true)`,
			arguments: []any{
				fixture.row.principalID, fixture.row.witnessNamespace,
				fixture.row.currentPrincipalBindingSHA256, fixture.row.operation,
				fixture.row.policyRevision, fixture.row.currentWitnessPolicySHA256,
				fixture.row.endpointManifestSHA256,
			},
		},
		{
			SQL: "insert into " + intentCandidateSchemaV2 + `.effect_authorizations(
effect_id,intent_id,principal_id,idempotency_key,state_namespace,operation,
mutation_request_sha256,canonical_request_raw,policy_revision,endpoint_manifest_sha256,active
 ,effect_payload_operation_id,effect_payload_target_aggregate_id,
 effect_payload_expected_aggregate_version,effect_payload_expected_aggregate_state_sha256,
 effect_payload_next_aggregate_version,effect_payload_next_aggregate_state_sha256
) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,true,
'operation.fixture.effect-authority','journal.fixture.effect-authority',7,repeat('1',64),8,repeat('2',64))`,
			arguments: []any{
				fixture.row.effectID, fixture.row.intentID, fixture.row.principalID,
				fixture.row.idempotencyKey, fixture.row.witnessNamespace, fixture.row.operation,
				fixture.row.mutationRequestSHA256, fixture.row.canonicalRequestRaw,
				fixture.row.policyRevision, fixture.row.endpointManifestSHA256,
			},
		},
		{
			SQL: "insert into " + intentCandidateSchemaV2 + `.durable_intents(
intent_id,effect_id,principal_id,state_namespace,operation,idempotency_key,
mutation_request_sha256,canonical_request_raw,endpoint_manifest_sha256,policy_revision,
phase,canonical_intent_sha256,canonical_intent_raw
) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'RESOLVE_ONLY',$11,$12)`,
			arguments: []any{
				fixture.row.intentID, fixture.row.effectID, fixture.row.principalID,
				fixture.row.witnessNamespace, fixture.row.operation, fixture.row.idempotencyKey,
				fixture.row.mutationRequestSHA256, fixture.row.canonicalRequestRaw,
				fixture.row.endpointManifestSHA256, fixture.row.policyRevision,
				fixture.row.durableIntentSHA256, fixture.row.canonicalIntentRaw,
			},
		},
		{
			SQL: "insert into " + CandidateSchemaV2 + `.server_ca_materials(
server_ca_generation,server_ca_bundle_sha256,canonical_server_ca_bundle_raw
) values($1,$2,$3)`,
			arguments: []any{
				fixture.row.serverCAGeneration, fixture.row.serverCABundleSHA256,
				fixture.row.canonicalServerCABundleRaw,
			},
		},
		{
			SQL: "insert into " + CandidateSchemaV2 + `.client_credential_generations(
principal_id,mapping_generation,client_certificate_spki_sha256,
client_certificate_chain_der,credential_locator
) values($1,$2,$3,$4,$5)`,
			arguments: []any{
				fixture.row.mappingPrincipalID, fixture.row.mappingGeneration,
				fixture.row.mappingClientSPKISHA256, fixture.row.clientCertificateChainDER,
				fixture.row.credentialLocator,
			},
		},
		{
			SQL: "insert into " + CandidateSchemaV2 + `.current_client_spki_mappings(
principal_id,mapping_generation,client_certificate_spki_sha256,active
) values($1,$2,$3,true)`,
			arguments: []any{
				fixture.row.mappingPrincipalID, fixture.row.mappingGeneration,
				fixture.row.mappingClientSPKISHA256,
			},
		},
	}
	for _, statement := range statements {
		if _, err = tx.Exec(ctx, statement.SQL, statement.arguments...); err != nil {
			t.Fatalf("provision dispatch fixture: %v", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func newRealPGProviderV2(fixture storeFixtureV2) *realPGProviderV2 {
	return &realPGProviderV2{
		signer: fixture.signer,
		expected: LockedCredentialLocatorV2{
			credentialLocator:           fixture.row.credentialLocator,
			principalID:                 fixture.row.mappingPrincipalID,
			mappingGeneration:           uint64(fixture.row.mappingGeneration),
			clientCertificateSPKISHA256: fixture.row.mappingClientSPKISHA256,
		},
	}
}

func newRealPGStoreV2(
	t *testing.T,
	environment realPGEnvironmentV2,
	provider *realPGProviderV2,
	fixture storeFixtureV2,
) *StoreV2 {
	t.Helper()
	store, err := New(environment.dispatcher, provider, ConfigV2{
		PrincipalID: fixture.selector.PrincipalID,
		Mode:        ModeDispatcherV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func (provider *realPGProviderV2) AcquireSignerForLockedCredentialV2(
	ctx context.Context,
	locator LockedCredentialLocatorV2,
) (CredentialLeaseV2, error) {
	provider.acquireCalls.Add(1)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if locator.credentialLocator != provider.expected.credentialLocator ||
		locator.principalID != provider.expected.principalID ||
		locator.mappingGeneration != provider.expected.mappingGeneration ||
		locator.clientCertificateSPKISHA256 != provider.expected.clientCertificateSPKISHA256 {
		return nil, errors.New("locked credential locator mismatch")
	}
	return &realPGCredentialLeaseV2{provider: provider}, nil
}

func (lease *realPGCredentialLeaseV2) SignerV2() crypto.Signer {
	return lease.provider.signer
}

func (lease *realPGCredentialLeaseV2) ReleaseV2(ctx context.Context) error {
	lease.provider.releaseCalls.Add(1)
	return ctx.Err()
}

func startRealPGBarrierProbeV2(
	t *testing.T,
	admin *pgxpool.Pool,
	releaseCallback func(),
	dispatchBackendPID int32,
	spec realPGBarrierSpecV2,
) realPGRunningBarrierV2 {
	t.Helper()
	connection, err := admin.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = connection.Exec(context.Background(),
		"select set_config('application_name',$1,false)", spec.applicationName,
	); err != nil {
		connection.Release()
		t.Fatal(err)
	}
	var releaseConnectionOnce sync.Once
	releaseConnection := func() { releaseConnectionOnce.Do(connection.Release) }
	started := make(chan struct{})
	result := make(chan realPGBarrierResultV2, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		close(started)
		var acquired bool
		err := connection.QueryRow(ctx,
			"with barrier as materialized (select "+intentCandidateSchemaV2+
				"._lock_creation_v2($1,$2,$3,$4)) select count(*)=1 from barrier "+
				"/* dispatch-advisory-domain-probe-v2 */",
			spec.intentID, spec.effectID, spec.principalID, spec.idempotencyKey,
		).Scan(&acquired)
		result <- realPGBarrierResultV2{acquired: acquired, err: err}
	}()
	t.Cleanup(func() {
		releaseCallback()
		<-finished
		releaseConnection()
	})
	waitSignalRealPGV2(t, started, spec.label)
	waitRealPGQueryBlockedV2(
		t, admin, spec.applicationName, dispatchBackendPID, spec.label,
	)
	select {
	case outcome := <-result:
		t.Fatalf("%s crossed callback barrier: acquired=%t err=%v",
			spec.label, outcome.acquired, outcome.err)
	default:
	}
	return realPGRunningBarrierV2{
		label: spec.label, result: result, finished: finished, release: releaseConnection,
	}
}

func realPGLockProbesV2(fixture storeFixtureV2) []realPGLockProbeV2 {
	return []realPGLockProbeV2{
		{
			name: "runtime binding",
			statement: "select database_role::text from " + CandidateSchemaV2 +
				".dispatch_runtime_bindings where database_role=$1::name for update nowait",
			arguments: []any{"w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a"},
		},
		{
			name: "policy root",
			statement: "select principal_id::text from " + intentCandidateSchemaV2 +
				".policy_roots where principal_id=$1 for update nowait",
			arguments: []any{fixture.row.principalID},
		},
		{
			name: "effect authorization",
			statement: "select effect_id::text from " + intentCandidateSchemaV2 +
				".effect_authorizations where effect_id=$1 for update nowait",
			arguments: []any{fixture.row.effectID},
		},
		{
			name: "endpoint manifest",
			statement: "select manifest_sha256::text from " + intentCandidateSchemaV2 +
				".endpoint_manifests where manifest_sha256=$1 for update nowait",
			arguments: []any{fixture.row.manifestSHA256},
		},
		{
			name: "CA generation",
			statement: "select server_ca_generation::text from " + intentCandidateSchemaV2 +
				".server_ca_generations where server_ca_generation=$1 for update nowait",
			arguments: []any{fixture.row.serverCAGeneration},
		},
		{
			name: "CA material",
			statement: "select server_ca_generation::text from " + CandidateSchemaV2 +
				".server_ca_materials where server_ca_generation=$1 and server_ca_bundle_sha256=$2 for update nowait",
			arguments: []any{fixture.row.serverCAGeneration, fixture.row.serverCABundleSHA256},
		},
		{
			name: "current client mapping",
			statement: "select principal_id::text from " + CandidateSchemaV2 +
				".current_client_spki_mappings where principal_id=$1 for update nowait",
			arguments: []any{fixture.row.principalID},
		},
		{
			name: "credential generation",
			statement: "select principal_id::text from " + CandidateSchemaV2 +
				".client_credential_generations where principal_id=$1 and mapping_generation=$2 and client_certificate_spki_sha256=$3 for update nowait",
			arguments: []any{
				fixture.row.principalID, fixture.row.mappingGeneration,
				fixture.row.mappingClientSPKISHA256,
			},
		},
		{
			name: "durable intent associations",
			statement: "select intent_id::text from " + intentCandidateSchemaV2 +
				".durable_intents where intent_id=$1 for update nowait",
			arguments: []any{fixture.row.intentID},
		},
	}
}

func requireRealPGProbeBlockedV2(
	t *testing.T,
	admin *pgxpool.Pool,
	probe realPGLockProbeV2,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var value string
	err := admin.QueryRow(ctx, probe.statement, probe.arguments...).Scan(&value)
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) || postgresError.Code != "55P03" {
		t.Fatalf("%s was not held through callback: value=%q err=%v",
			probe.name, value, err)
	}
}

func requireRealPGProbeAvailableV2(
	t *testing.T,
	admin *pgxpool.Pool,
	probe realPGLockProbeV2,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var value string
	if err := admin.QueryRow(ctx, probe.statement, probe.arguments...).Scan(&value); err != nil {
		t.Fatalf("%s remained unavailable after lock release: %v", probe.name, err)
	}
}

func waitRealPGDispatchBackendV2(t *testing.T, admin *pgxpool.Pool) int32 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		var backendPID int32
		err := admin.QueryRow(ctx, `select pid from pg_stat_activity
where application_name=$1 and usename='w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a'
  and state='idle in transaction'
order by backend_start desc limit 1`, realPGApplicationV2).Scan(&backendPID)
		cancel()
		if err == nil {
			return backendPID
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("dispatch backend did not become idle in transaction")
	return 0
}

func waitRealPGBackendGoneV2(t *testing.T, admin *pgxpool.Pool, backendPID int32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		var present bool
		err := admin.QueryRow(ctx,
			"select exists(select 1 from pg_stat_activity where pid=$1)", backendPID,
		).Scan(&present)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if !present {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("terminated dispatch backend %d remained visible", backendPID)
}

func waitRealPGQueryBlockedV2(
	t *testing.T,
	admin *pgxpool.Pool,
	applicationName string,
	dispatchBackendPID int32,
	label string,
) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		var blocked bool
		err := admin.QueryRow(ctx, `select exists(
  select 1 from pg_stat_activity activity
  where activity.application_name=$1 and activity.state='active'
    and activity.wait_event_type='Lock'
    and $2::integer = any(pg_blocking_pids(activity.pid))
)`, applicationName, dispatchBackendPID).Scan(&blocked)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s was not blocked by dispatch backend %d", label, dispatchBackendPID)
}

func waitSignalRealPGV2(t *testing.T, signal <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s was not reached", label)
	}
}

func receiveRealPGResultV2(t *testing.T, result <-chan error, label string) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(15 * time.Second):
		t.Fatalf("%s did not finish", label)
		return fmt.Errorf("%s timed out", label)
	}
}
