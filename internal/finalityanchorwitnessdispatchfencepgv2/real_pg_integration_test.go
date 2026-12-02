package finalityanchorwitnessdispatchfencepgv2

import (
	"context"
	"crypto"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

const (
	realFencePGAdminDSNV2      = "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_ADMIN_DSN"
	realFencePGDispatcherDSNV2 = "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_DISPATCHER_DSN"
	realFencePGConsumerDSNV2   = "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN"
	realFencePGApplicationV2   = "w2cpay-dispatch-fence-pg-v2-integration"
	intentSchemaFlowV2         = "w2cpay_finality_anchor_witness_intent_pg_v2"
	dispatchSchemaFlowV2       = "w2cpay_finality_anchor_witness_dispatch_pg_v2"
)

type realFencePGEnvironmentV2 struct {
	admin      *pgxpool.Pool
	dispatcher *pgxpool.Pool
	consumer   *pgxpool.Pool
}

type realFencePGProviderV2 struct {
	signer       crypto.Signer
	expected     LockedCredentialLocatorV2
	acquireCalls atomic.Int32
	releaseCalls atomic.Int32
}

type realFencePGLeaseV2 struct{ provider *realFencePGProviderV2 }

func TestRealPGKnownArmArmedCallbackExistingAndWriterBarrierV2(t *testing.T) {
	environment := openRealFencePGEnvironmentV2(t)
	fixture := newFlowFixtureV2(t, "candidate")
	otherEffectID := digestFlowV2("same-principal-other-effect")
	otherIntentID := "intent.same-principal-other"
	otherIdempotencyKey := "idem.same-principal-other"
	provisionRealFencePGFixtureV2(t, environment, fixture)
	if _, err := environment.admin.Exec(context.Background(),
		"insert into "+intentSchemaFlowV2+`.effect_authorizations(
effect_id,intent_id,principal_id,idempotency_key,state_namespace,operation,
mutation_request_sha256,canonical_request_raw,policy_revision,endpoint_manifest_sha256,active
 ,effect_payload_operation_id,effect_payload_target_aggregate_id,
 effect_payload_expected_aggregate_version,effect_payload_expected_aggregate_state_sha256,
 effect_payload_next_aggregate_version,effect_payload_next_aggregate_state_sha256
) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,true,
'operation.fixture.effect-authority','journal.fixture.effect-authority',7,repeat('1',64),8,repeat('2',64))`,
		otherEffectID, otherIntentID, fixture.row.principalID, otherIdempotencyKey,
		fixture.row.witnessNamespace, fixture.row.operation, fixture.row.mutationRequestSHA256,
		fixture.row.canonicalRequestRaw, fixture.row.policyRevision, fixture.row.endpointManifestSHA256,
	); err != nil {
		t.Fatal(err)
	}
	provider := &realFencePGProviderV2{
		signer: fixture.signer,
		expected: LockedCredentialLocatorV2{
			credentialLocator:           fixture.row.credentialLocator,
			principalID:                 fixture.row.mappingPrincipalID,
			mappingGeneration:           uint64(fixture.row.mappingGeneration),
			clientCertificateSPKISHA256: fixture.row.mappingClientSPKISHA256,
		},
	}
	store, err := New(environment.dispatcher, provider, ConfigV2{
		PrincipalID: fixture.selector.PrincipalID, Mode: ModeFencedDispatcherV2,
	})
	if err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseCallback := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseCallback)
	result := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), finalityanchorwitnessdispatchv2.DispatchBudgetV2)
		defer cancel()
		result <- store.WithCurrentEndpointForDispatch(ctx, fixture.selector, func(
			finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
		) error {
			close(entered)
			<-release
			return nil
		})
	}()
	waitSignalRealFencePGV2(t, entered, "armed callback")
	dispatchPID := waitRealFencePGBackendV2(t, environment.admin)

	revoker, err := environment.admin.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var releaseRevokerOnce sync.Once
	releaseRevoker := func() { releaseRevokerOnce.Do(revoker.Release) }
	if _, err = revoker.Exec(context.Background(),
		"select set_config('application_name',$1,false)", realFencePGApplicationV2+"-revoker",
	); err != nil {
		t.Fatal(err)
	}
	revocation := make(chan error, 1)
	revocationFinished := make(chan struct{})
	go func() {
		defer close(revocationFinished)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var revoked bool
		err := revoker.QueryRow(ctx,
			"select "+intentSchemaFlowV2+".revoke_effect_authorization_v2($1,$2,$3)",
			fixture.row.principalID, otherEffectID, fixture.row.policyRevision,
		).Scan(&revoked)
		if err == nil || revoked {
			revocation <- errors.New("revoker crossed permanent ARMED guard")
			return
		}
		revocation <- err
	}()
	t.Cleanup(func() {
		releaseCallback()
		select {
		case <-revocationFinished:
		case <-time.After(16 * time.Second):
		}
		releaseRevoker()
	})
	waitRealFencePGBlockedV2(
		t, environment.admin, realFencePGApplicationV2+"-revoker", dispatchPID,
	)
	select {
	case err := <-revocation:
		t.Fatalf("revoker crossed callback locks: %v", err)
	default:
	}

	releaseCallback()
	select {
	case err = <-result:
		if err != nil {
			t.Fatalf("known Arm/armed callback failed: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("armed callback did not finish")
	}
	select {
	case err = <-revocation:
		var postgresError *pgconn.PgError
		if !errors.As(err, &postgresError) || postgresError.Code != "P2103" {
			t.Fatalf("revoker did not fail on permanent ARMED: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("revoker remained blocked after callback")
	}
	<-revocationFinished
	releaseRevoker()
	var otherActive bool
	var otherRevision int64
	var rootRevision int64
	if err = environment.admin.QueryRow(context.Background(),
		"select active,policy_revision from "+intentSchemaFlowV2+".effect_authorizations where effect_id=$1",
		otherEffectID,
	).Scan(&otherActive, &otherRevision); err != nil || !otherActive || otherRevision != fixture.row.policyRevision {
		t.Fatalf("same-principal other effect changed: active=%t revision=%d err=%v",
			otherActive, otherRevision, err)
	}
	if err = environment.admin.QueryRow(context.Background(),
		"select current_policy_revision from "+intentSchemaFlowV2+".policy_roots where principal_id=$1",
		fixture.row.principalID,
	).Scan(&rootRevision); err != nil || rootRevision != fixture.row.policyRevision {
		t.Fatalf("same-principal root changed: revision=%d err=%v", rootRevision, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), finalityanchorwitnessdispatchv2.DispatchBudgetV2)
	defer cancel()
	callbacks := 0
	err = store.WithCurrentEndpointForDispatch(ctx, fixture.selector, func(
		finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
	) error {
		callbacks++
		return nil
	})
	if !errors.Is(err, finalityanchorwitnessdispatchv2.ErrStoreFencePendingV2) || callbacks != 0 ||
		provider.acquireCalls.Load() != 1 || provider.releaseCalls.Load() != 1 {
		t.Fatalf("existing ARMED err=%v callback=%d acquire=%d release=%d",
			err, callbacks, provider.acquireCalls.Load(), provider.releaseCalls.Load())
	}
	var phase string
	var count int
	if err = environment.admin.QueryRow(context.Background(),
		"select min(phase),count(*) from "+CandidateSchemaV2+".dispatch_fences",
	).Scan(&phase, &count); err != nil || phase != "ARMED" || count != 1 {
		t.Fatalf("durable fence phase=%s count=%d err=%v", phase, count, err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_REAL_ARMED_OK|1")
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_WRITER_BARRIER_OK|1")
}

func TestRealPGRuntimeCannotCallLegacyOrOwnerOnlyEndpointLoadV2(t *testing.T) {
	environment := openRealFencePGEnvironmentV2(t)
	for _, query := range []string{
		"select * from " + dispatchSchemaFlowV2 +
			".begin_current_endpoint_dispatch_v2('principal.candidate','DISPATCHER','" + digestAFixtureV2 +
			"','intent.candidate','" + digestBFixtureV2 +
			"','principal.candidate','namespace.candidate','prepare','idem.candidate','" + digestCFixtureV2 +
			"','" + digestDFixtureV2 + "',19)",
		"select * from " + CandidateSchemaV2 +
			"._load_endpoint_snapshot_v2('principal.candidate','FENCED_DISPATCHER','" + digestAFixtureV2 +
			"','intent.candidate','" + digestBFixtureV2 +
			"','principal.candidate','namespace.candidate','prepare','idem.candidate','" + digestCFixtureV2 +
			"','" + digestDFixtureV2 + "',19)",
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		rows, err := environment.dispatcher.Query(ctx, query)
		if err == nil && rows != nil {
			for rows.Next() {
			}
			err = rows.Err()
		}
		if rows != nil {
			rows.Close()
		}
		cancel()
		var postgresError *pgconn.PgError
		if !errors.As(err, &postgresError) || postgresError.Code != "42501" {
			t.Fatalf("forbidden endpoint capability did not fail 42501: %v", err)
		}
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_LEGACY_ACL_OK|1")
}

func TestRealPGDynamicACLDriftFailsBeforeArmV2(t *testing.T) {
	environment := openRealFencePGEnvironmentV2(t)
	fixture := newFlowFixtureV2(t, "candidate")
	provisionRealFencePGFixtureV2(t, environment, fixture)
	provider := &realFencePGProviderV2{
		signer: fixture.signer,
		expected: LockedCredentialLocatorV2{
			credentialLocator:           fixture.row.credentialLocator,
			principalID:                 fixture.row.mappingPrincipalID,
			mappingGeneration:           uint64(fixture.row.mappingGeneration),
			clientCertificateSPKISHA256: fixture.row.mappingClientSPKISHA256,
		},
	}
	store, err := New(environment.dispatcher, provider, ConfigV2{
		PrincipalID: fixture.selector.PrincipalID, Mode: ModeFencedDispatcherV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	const runtimeRole = "w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a"
	const ownerRole = "w2cpay_fa_witness_dispatch_fence_pg_v2_owner"
	var databaseName string
	if err = environment.admin.QueryRow(context.Background(), "select current_database()").Scan(&databaseName); err != nil {
		t.Fatal(err)
	}
	execAdmin := func(t *testing.T, query string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, execErr := environment.admin.Exec(ctx, query); execErr != nil {
			t.Fatalf("admin ACL mutation failed: %v", execErr)
		}
	}
	type driftCaseV2 struct {
		name  string
		apply func(*testing.T) func()
	}
	functionSignature := CandidateSchemaV2 +
		"._load_endpoint_snapshot_v2(text,text,text,text,text,text,text,text,text,text,text,bigint)"
	cases := []driftCaseV2{
		{name: "relation", apply: func(t *testing.T) func() {
			execAdmin(t, "grant select on "+CandidateSchemaV2+".dispatch_fences to "+runtimeRole)
			return func() {
				execAdmin(t, "revoke select on "+CandidateSchemaV2+".dispatch_fences from "+runtimeRole)
			}
		}},
		{name: "column", apply: func(t *testing.T) func() {
			execAdmin(t, "grant select(phase) on "+CandidateSchemaV2+".dispatch_fences to "+runtimeRole)
			return func() {
				execAdmin(t, "revoke select(phase) on "+CandidateSchemaV2+".dispatch_fences from "+runtimeRole)
			}
		}},
		{name: "sequence", apply: func(t *testing.T) func() {
			execAdmin(t, "create sequence "+CandidateSchemaV2+".dynamic_acl_probe_v2")
			execAdmin(t, "grant usage on sequence "+CandidateSchemaV2+".dynamic_acl_probe_v2 to "+runtimeRole)
			return func() {
				execAdmin(t, "drop sequence "+CandidateSchemaV2+".dynamic_acl_probe_v2")
			}
		}},
		{name: "function", apply: func(t *testing.T) func() {
			execAdmin(t, "grant execute on function "+functionSignature+" to "+runtimeRole)
			return func() {
				execAdmin(t, "revoke execute on function "+functionSignature+" from "+runtimeRole)
			}
		}},
		{name: "schema-create", apply: func(t *testing.T) func() {
			execAdmin(t, "grant create on schema "+CandidateSchemaV2+" to "+runtimeRole)
			return func() {
				execAdmin(t, "revoke create on schema "+CandidateSchemaV2+" from "+runtimeRole)
			}
		}},
		{name: "database-temp", apply: func(t *testing.T) func() {
			database := pgx.Identifier{databaseName}.Sanitize()
			execAdmin(t, "grant temporary on database "+database+" to "+runtimeRole)
			return func() {
				execAdmin(t, "revoke temporary on database "+database+" from "+runtimeRole)
			}
		}},
		{name: "role-attribute", apply: func(t *testing.T) func() {
			execAdmin(t, "alter role "+runtimeRole+" createrole")
			return func() { execAdmin(t, "alter role "+runtimeRole+" nocreaterole") }
		}},
		{name: "role-membership", apply: func(t *testing.T) func() {
			execAdmin(t, "grant "+ownerRole+" to "+runtimeRole)
			return func() { execAdmin(t, "revoke "+ownerRole+" from "+runtimeRole) }
		}},
		{name: "default-function-acl", apply: func(t *testing.T) func() {
			execAdmin(t, "alter default privileges for role "+ownerRole+
				" grant execute on functions to "+runtimeRole)
			return func() {
				execAdmin(t, "alter default privileges for role "+ownerRole+
					" revoke execute on functions from "+runtimeRole)
			}
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			cleanup := testCase.apply(t)
			defer cleanup()
			provider.acquireCalls.Store(0)
			provider.releaseCalls.Store(0)
			callbacks := 0
			ctx, cancel := context.WithTimeout(
				context.Background(), finalityanchorwitnessdispatchv2.DispatchBudgetV2,
			)
			defer cancel()
			dispatchErr := store.WithCurrentEndpointForDispatch(ctx, fixture.selector, func(
				finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
			) error {
				callbacks++
				return nil
			})
			if !errors.Is(dispatchErr, finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2) ||
				callbacks != 0 || provider.acquireCalls.Load() != 0 || provider.releaseCalls.Load() != 0 {
				t.Fatalf("ACL drift was not fail closed: err=%v callback=%d acquire=%d release=%d",
					dispatchErr, callbacks, provider.acquireCalls.Load(), provider.releaseCalls.Load())
			}
			var fenceCount int
			if queryErr := environment.admin.QueryRow(context.Background(),
				"select count(*) from "+CandidateSchemaV2+".dispatch_fences",
			).Scan(&fenceCount); queryErr != nil || fenceCount != 0 {
				t.Fatalf("ACL drift touched durable fence: count=%d err=%v", fenceCount, queryErr)
			}
		})
	}
	provider.acquireCalls.Store(0)
	provider.releaseCalls.Store(0)
	baselineCallbacks := 0
	baselineCtx, cancelBaseline := context.WithTimeout(
		context.Background(), finalityanchorwitnessdispatchv2.DispatchBudgetV2,
	)
	defer cancelBaseline()
	if baselineErr := store.WithCurrentEndpointForDispatch(
		baselineCtx,
		fixture.selector,
		func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
			baselineCallbacks++
			return nil
		},
	); baselineErr != nil || baselineCallbacks != 1 || provider.acquireCalls.Load() != 1 ||
		provider.releaseCalls.Load() != 1 {
		t.Fatalf("failed to restore standard ARMED fixture: err=%v callback=%d acquire=%d release=%d",
			baselineErr, baselineCallbacks, provider.acquireCalls.Load(), provider.releaseCalls.Load())
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_DYNAMIC_ACL_OK|1")
}

func openRealFencePGEnvironmentV2(t *testing.T) realFencePGEnvironmentV2 {
	t.Helper()
	adminDSN := os.Getenv(realFencePGAdminDSNV2)
	dispatcherDSN := os.Getenv(realFencePGDispatcherDSNV2)
	consumerDSN := os.Getenv(realFencePGConsumerDSNV2)
	if adminDSN == "" || dispatcherDSN == "" || consumerDSN == "" {
		t.Skip("real fenced dispatch PostgreSQL fixture is not configured")
	}
	adminConfig, err := pgxpool.ParseConfig(adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	adminConfig.MaxConns = 8
	adminConfig.ConnConfig.RuntimeParams["application_name"] = realFencePGApplicationV2 + "-admin"
	dispatcherConfig, err := pgxpool.ParseConfig(dispatcherDSN)
	if err != nil {
		t.Fatal(err)
	}
	dispatcherConfig.MaxConns = 1
	dispatcherConfig.ConnConfig.RuntimeParams["application_name"] = realFencePGApplicationV2
	consumerConfig, err := pgxpool.ParseConfig(consumerDSN)
	if err != nil {
		t.Fatal(err)
	}
	consumerConfig.MaxConns = 8
	consumerConfig.ConnConfig.RuntimeParams["application_name"] = realFencePGApplicationV2 + "-consumer"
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
	consumer, err := pgxpool.NewWithConfig(ctx, consumerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(consumer.Close)
	if err = admin.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if err = dispatcher.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if err = consumer.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	return realFencePGEnvironmentV2{admin: admin, dispatcher: dispatcher, consumer: consumer}
}

func provisionRealFencePGFixtureV2(
	t *testing.T,
	environment realFencePGEnvironmentV2,
	fixture flowFixtureV2,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tx, err := environment.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	statements := []struct {
		sql       string
		arguments []any
	}{
		{sql: "truncate table " + CandidateSchemaV2 + ".dispatch_fences," +
			dispatchSchemaFlowV2 + ".current_client_spki_mappings," +
			dispatchSchemaFlowV2 + ".client_credential_generations," +
			dispatchSchemaFlowV2 + ".server_ca_materials," +
			intentSchemaFlowV2 + ".durable_intents," + intentSchemaFlowV2 + ".effect_authorizations," +
			intentSchemaFlowV2 + ".policy_roots," + intentSchemaFlowV2 + ".endpoint_manifests," +
			intentSchemaFlowV2 + ".server_ca_generations"},
		{sql: "insert into " + intentSchemaFlowV2 +
			".server_ca_generations(server_ca_generation,server_ca_bundle_sha256) values($1,$2)",
			arguments: []any{fixture.row.serverCAGeneration, fixture.row.serverCABundleSHA256}},
		{sql: "insert into " + intentSchemaFlowV2 + `.endpoint_manifests(
manifest_sha256,manifest_raw,https_authority,server_name,alpn,server_spki_sha256,
server_ca_bundle_sha256,server_ca_generation,client_principal_id,
client_certificate_spki_sha256,client_spki_mapping_generation,witness_namespace,
witness_policy_sha256,prepare_path,finalize_path,resolve_path
) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`, arguments: []any{
			fixture.row.manifestSHA256, fixture.row.manifestRaw, fixture.row.httpsAuthority,
			fixture.row.serverName, fixture.row.alpn, fixture.row.serverSPKISHA256,
			fixture.row.serverCABundleSHA256, fixture.row.serverCAGeneration,
			fixture.row.clientPrincipalID, fixture.row.clientCertificateSPKISHA256,
			fixture.row.clientSPKIMappingGeneration, fixture.row.manifestWitnessNamespace,
			fixture.row.manifestWitnessPolicySHA256, fixture.row.preparePath,
			fixture.row.finalizePath, fixture.row.resolvePath,
		}},
		{sql: "insert into " + intentSchemaFlowV2 + `.policy_roots(
principal_id,state_namespace,principal_binding_sha256,principal_authorization_generation,
allowed_operation,current_policy_revision,current_witness_policy_sha256,endpoint_manifest_sha256,active
) values($1,$2,$3,5,$4,$5,$6,$7,true)`, arguments: []any{
			fixture.row.principalID, fixture.row.witnessNamespace,
			fixture.row.currentPrincipalBindingSHA256, fixture.row.operation,
			fixture.row.policyRevision, fixture.row.currentWitnessPolicySHA256,
			fixture.row.endpointManifestSHA256,
		}},
		{sql: "insert into " + intentSchemaFlowV2 + `.effect_authorizations(
effect_id,intent_id,principal_id,idempotency_key,state_namespace,operation,
mutation_request_sha256,canonical_request_raw,policy_revision,endpoint_manifest_sha256,active
 ,effect_payload_operation_id,effect_payload_target_aggregate_id,
 effect_payload_expected_aggregate_version,effect_payload_expected_aggregate_state_sha256,
 effect_payload_next_aggregate_version,effect_payload_next_aggregate_state_sha256
) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,true,
'operation.fixture.effect-authority','journal.fixture.effect-authority',7,repeat('1',64),8,repeat('2',64))`, arguments: []any{
			fixture.row.effectID, fixture.row.intentID, fixture.row.principalID,
			fixture.row.idempotencyKey, fixture.row.witnessNamespace, fixture.row.operation,
			fixture.row.mutationRequestSHA256, fixture.row.canonicalRequestRaw,
			fixture.row.policyRevision, fixture.row.endpointManifestSHA256,
		}},
		{sql: "insert into " + intentSchemaFlowV2 + `.durable_intents(
intent_id,effect_id,principal_id,state_namespace,operation,idempotency_key,
mutation_request_sha256,canonical_request_raw,endpoint_manifest_sha256,policy_revision,
phase,canonical_intent_sha256,canonical_intent_raw
) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'RESOLVE_ONLY',$11,$12)`, arguments: []any{
			fixture.row.intentID, fixture.row.effectID, fixture.row.principalID,
			fixture.row.witnessNamespace, fixture.row.operation, fixture.row.idempotencyKey,
			fixture.row.mutationRequestSHA256, fixture.row.canonicalRequestRaw,
			fixture.row.endpointManifestSHA256, fixture.row.policyRevision,
			fixture.row.durableIntentSHA256, fixture.row.canonicalIntentRaw,
		}},
		{sql: "insert into " + dispatchSchemaFlowV2 + `.server_ca_materials(
server_ca_generation,server_ca_bundle_sha256,canonical_server_ca_bundle_raw
) values($1,$2,$3)`, arguments: []any{
			fixture.row.serverCAGeneration, fixture.row.serverCABundleSHA256,
			fixture.row.canonicalServerCABundleRaw,
		}},
		{sql: "insert into " + dispatchSchemaFlowV2 + `.client_credential_generations(
principal_id,mapping_generation,client_certificate_spki_sha256,
client_certificate_chain_der,credential_locator
) values($1,$2,$3,$4,$5)`, arguments: []any{
			fixture.row.mappingPrincipalID, fixture.row.mappingGeneration,
			fixture.row.mappingClientSPKISHA256, fixture.row.clientCertificateChainDER,
			fixture.row.credentialLocator,
		}},
		{sql: "insert into " + dispatchSchemaFlowV2 + `.current_client_spki_mappings(
principal_id,mapping_generation,client_certificate_spki_sha256,active
) values($1,$2,$3,true)`, arguments: []any{
			fixture.row.mappingPrincipalID, fixture.row.mappingGeneration,
			fixture.row.mappingClientSPKISHA256,
		}},
	}
	for _, statement := range statements {
		if _, err = tx.Exec(ctx, statement.sql, statement.arguments...); err != nil {
			t.Fatalf("provision fenced dispatch fixture: %v", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func (provider *realFencePGProviderV2) AcquireSignerForLockedCredentialV2(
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
		return nil, errors.New("locked credential selector mismatch")
	}
	return &realFencePGLeaseV2{provider: provider}, nil
}

func (lease *realFencePGLeaseV2) SignerV2() crypto.Signer { return lease.provider.signer }

func (lease *realFencePGLeaseV2) ReleaseV2(ctx context.Context) error {
	lease.provider.releaseCalls.Add(1)
	return ctx.Err()
}

func waitSignalRealFencePGV2(t *testing.T, signal <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(15 * time.Second):
		t.Fatalf("%s was not reached", label)
	}
}

func waitRealFencePGBackendV2(t *testing.T, admin *pgxpool.Pool) int32 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		var pid int32
		err := admin.QueryRow(ctx, `select pid from pg_stat_activity
where application_name=$1 and usename='w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a'
  and state='idle in transaction' order by backend_start desc limit 1`,
			realFencePGApplicationV2,
		).Scan(&pid)
		cancel()
		if err == nil {
			return pid
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("armed endpoint backend did not remain idle in transaction")
	return 0
}

func waitRealFencePGBlockedV2(
	t *testing.T,
	admin *pgxpool.Pool,
	applicationName string,
	dispatchPID int32,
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
)`, applicationName, dispatchPID).Scan(&blocked)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("revoker was not blocked by armed endpoint backend %d", dispatchPID)
}
