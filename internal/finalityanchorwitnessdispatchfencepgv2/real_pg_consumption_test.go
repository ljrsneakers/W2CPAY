package finalityanchorwitnessdispatchfencepgv2

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityanchorwitnessfixture"
)

const (
	realFencePGConsumptionReadyV2         = "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_READY"
	realFencePGConsumptionProxyDSNV2      = "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_UNKNOWN_PROXY_DSN"
	realFencePGConsumptionRollbackDSNV2   = "W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_ROLLBACK_PROXY_DSN"
	consumptionCommitRollbackFunctionV2   = "candidate_consumption_commit_rollback_v2"
	consumptionCommitRollbackConstraintV2 = "candidate_consumption_commit_rollback_v2"
)

func TestRealPGConsumptionOnlyRuntimeACLIsDisjointV2(t *testing.T) {
	if os.Getenv(realFencePGConsumptionReadyV2) != "1" {
		t.Skip("real admission consumption schema is not configured")
	}
	environment := openRealFencePGEnvironmentV2(t)
	armFunctions := []string{
		CandidateSchemaV2 + ".load_arm_authority_v2(text,text,text,text,text,text,text,text,text,text,text,bigint)",
		CandidateSchemaV2 + ".insert_or_load_armed_fence_v2(text,text,text,text,text,text,text,text,text,text,text,bigint,text,bytea,text,bytea,text)",
		CandidateSchemaV2 + ".begin_armed_current_endpoint_dispatch_v2(text,text,text,text,text,text,text,text,text,text,text,bigint,text,bytea,text)",
	}
	consumptionFunctions := []string{
		CandidateSchemaV2 + ".load_exact_stored_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)",
		CandidateSchemaV2 + ".load_fence_for_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)",
		CandidateSchemaV2 + ".consume_armed_fence_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text)",
	}
	assertRuntimeFunctionSetV2(t, environment.dispatcher, armFunctions, true)
	assertRuntimeFunctionSetV2(t, environment.dispatcher, consumptionFunctions, false)
	assertRuntimeFunctionSetV2(t, environment.consumer, armFunctions, false)
	assertRuntimeFunctionSetV2(t, environment.consumer, consumptionFunctions, true)
	for _, runtime := range []*pgxpool.Pool{environment.dispatcher, environment.consumer} {
		for _, schema := range []string{
			"w2cpay_finality_anchor_witness_admission_pg_v2",
			"w2cpay_finality_anchor_witness_intent_pg_v2",
			"w2cpay_finality_anchor_witness_dispatch_pg_v2",
		} {
			var allowed bool
			if err := runtime.QueryRow(context.Background(),
				"select has_schema_privilege(current_user,$1,'USAGE')", schema,
			).Scan(&allowed); err != nil {
				t.Fatal(err)
			}
			if allowed {
				t.Fatalf("runtime unexpectedly has USAGE on %s", schema)
			}
		}
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_ONLY_ACL_OK|1")
}

func TestRealPGConsumerDynamicACLDriftFailsBeforeTerminalV2(t *testing.T) {
	if os.Getenv(realFencePGConsumptionReadyV2) != "1" {
		t.Skip("real admission consumption schema is not configured")
	}
	environment := openRealFencePGEnvironmentV2(t)
	selector, stored := prepareRealConsumptionV2(t, environment, "consumer-dynamic-acl", "floor.consumer-acl")
	store, err := NewConsumptionResolverV2(environment.consumer, selector.PrincipalID)
	if err != nil {
		t.Fatal(err)
	}
	const runtimeRole = "w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a"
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
			return func() { execAdmin(t, "revoke select on "+CandidateSchemaV2+".dispatch_fences from "+runtimeRole) }
		}},
		{name: "column", apply: func(t *testing.T) func() {
			execAdmin(t, "grant select(phase) on "+CandidateSchemaV2+".dispatch_fences to "+runtimeRole)
			return func() {
				execAdmin(t, "revoke select(phase) on "+CandidateSchemaV2+".dispatch_fences from "+runtimeRole)
			}
		}},
		{name: "sequence", apply: func(t *testing.T) func() {
			execAdmin(t, "create sequence "+CandidateSchemaV2+".consumer_dynamic_acl_probe_v2")
			execAdmin(t, "grant usage on sequence "+CandidateSchemaV2+".consumer_dynamic_acl_probe_v2 to "+runtimeRole)
			return func() { execAdmin(t, "drop sequence "+CandidateSchemaV2+".consumer_dynamic_acl_probe_v2") }
		}},
		{name: "function", apply: func(t *testing.T) func() {
			execAdmin(t, "grant execute on function "+functionSignature+" to "+runtimeRole)
			return func() { execAdmin(t, "revoke execute on function "+functionSignature+" from "+runtimeRole) }
		}},
		{name: "extra-schema-usage", apply: func(t *testing.T) func() {
			execAdmin(t, "grant usage on schema "+dispatchSchemaFlowV2+" to "+runtimeRole)
			return func() {
				execAdmin(t, "revoke usage on schema "+dispatchSchemaFlowV2+" from "+runtimeRole)
			}
		}},
		{name: "schema-create", apply: func(t *testing.T) func() {
			execAdmin(t, "grant create on schema "+CandidateSchemaV2+" to "+runtimeRole)
			return func() { execAdmin(t, "revoke create on schema "+CandidateSchemaV2+" from "+runtimeRole) }
		}},
		{name: "database-temp", apply: func(t *testing.T) func() {
			database := pgx.Identifier{databaseName}.Sanitize()
			execAdmin(t, "grant temporary on database "+database+" to "+runtimeRole)
			return func() { execAdmin(t, "revoke temporary on database "+database+" from "+runtimeRole) }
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
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			assertRealConsumptionConflictAndArmedV2(
				t, ctx, environment, store, stored, selector.IntentID, testCase.name,
			)
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	known := store.ResolveConsumption(ctx, stored)
	status, err := known.StatusV2()
	if err != nil || status != finalityanchorwitnessdispatchfencev2.ConsumptionKnownNewV2 {
		t.Fatalf("restored consumer ACL status=%s err=%v", status, err)
	}
	replay := store.ResolveConsumption(ctx, stored)
	status, err = replay.StatusV2()
	if err != nil || status != finalityanchorwitnessdispatchfencev2.ConsumptionExistingExactV2 {
		t.Fatalf("restored consumer ACL replay status=%s err=%v", status, err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DYNAMIC_ACL_OK|1")
}

func assertRuntimeFunctionSetV2(t *testing.T, pool *pgxpool.Pool, identities []string, expected bool) {
	t.Helper()
	for _, identity := range identities {
		var allowed bool
		if err := pool.QueryRow(context.Background(),
			"select has_function_privilege(current_user,$1,'EXECUTE')", identity,
		).Scan(&allowed); err != nil {
			t.Fatal(err)
		}
		if allowed != expected {
			t.Fatalf("function privilege for %s=%t, want %t", identity, allowed, expected)
		}
	}
}

func TestRealPGResolveConsumptionKnownNewAndExactReplayV2(t *testing.T) {
	if os.Getenv(realFencePGConsumptionReadyV2) != "1" {
		t.Skip("real admission consumption schema is not configured")
	}
	environment := openRealFencePGEnvironmentV2(t)
	selector, stored := prepareRealConsumptionV2(t, environment, "real-consume", "floor.primary")
	directStore, err := NewConsumptionResolverV2(environment.consumer, selector.PrincipalID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	proxyDSN := os.Getenv(realFencePGConsumptionProxyDSNV2)
	if proxyDSN == "" {
		first := directStore.ResolveConsumption(ctx, stored)
		firstStatus, firstErr := first.StatusV2()
		if firstErr != nil || firstStatus != finalityanchorwitnessdispatchfencev2.ConsumptionKnownNewV2 {
			t.Fatalf("first status=%s err=%v", firstStatus, firstErr)
		}
	} else {
		proxyPool := openRealFencePGConsumptionProxyV2(t, proxyDSN)
		proxyStore, proxyErr := NewConsumptionResolverV2(proxyPool, selector.PrincipalID)
		if proxyErr != nil {
			t.Fatal(proxyErr)
		}
		unknown := proxyStore.ResolveConsumption(ctx, stored)
		unknownStatus, unknownErr := unknown.StatusV2()
		if unknownErr != nil || unknownStatus != finalityanchorwitnessdispatchfencev2.ConsumptionUnknownV2 {
			t.Fatalf("suppressed COMMIT status=%s err=%v", unknownStatus, unknownErr)
		}
		if _, consumedErr := unknown.ConsumedFenceV2(); consumedErr == nil {
			t.Fatal("commit-unknown consumption exposed a terminal fence")
		}
		t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_COMMIT_ACK_SUPPRESSION_OK|1")
	}
	second := directStore.ResolveConsumption(ctx, stored)
	secondStatus, err := second.StatusV2()
	if err != nil || secondStatus != finalityanchorwitnessdispatchfencev2.ConsumptionExistingExactV2 {
		t.Fatalf("second status=%s err=%v", secondStatus, err)
	}
	secondConsumed, err := second.ConsumedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	secondConsumedSHA, err := secondConsumed.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	replayConfig, err := pgxpool.ParseConfig(os.Getenv(realFencePGConsumerDSNV2))
	if err != nil {
		t.Fatal(err)
	}
	replayConfig.MaxConns = 8
	replayConfig.ConnConfig.RuntimeParams["application_name"] = realFencePGApplicationV2 + "-consumption-replay"
	replayPool, err := pgxpool.NewWithConfig(ctx, replayConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replayPool.Close)
	replayStore, err := NewConsumptionResolverV2(replayPool, selector.PrincipalID)
	if err != nil {
		t.Fatal(err)
	}
	const concurrentReplays = 100
	var wait sync.WaitGroup
	statuses := make(chan finalityanchorwitnessdispatchfencev2.ConsumptionStatusV2, concurrentReplays)
	digests := make(chan string, concurrentReplays)
	for attempt := 0; attempt < concurrentReplays; attempt++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			replayCtx, replayCancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer replayCancel()
			result := replayStore.ResolveConsumption(replayCtx, stored)
			status, statusErr := result.StatusV2()
			if statusErr != nil {
				statuses <- finalityanchorwitnessdispatchfencev2.ConsumptionUnavailableV2
				return
			}
			statuses <- status
			consumed, consumedErr := result.ConsumedFenceV2()
			if consumedErr != nil {
				return
			}
			digest, digestErr := consumed.SHA256V2()
			if digestErr == nil {
				digests <- digest
			}
		}()
	}
	wait.Wait()
	close(statuses)
	close(digests)
	statusCount := 0
	for status := range statuses {
		statusCount++
		if status != finalityanchorwitnessdispatchfencev2.ConsumptionExistingExactV2 {
			t.Fatalf("concurrent consumption replay status=%s", status)
		}
	}
	digestCount := 0
	for digest := range digests {
		digestCount++
		if digest != secondConsumedSHA {
			t.Fatalf("concurrent consumed fence drift: %s", digest)
		}
	}
	if statusCount != concurrentReplays || digestCount != concurrentReplays {
		t.Fatalf("concurrent consumption evidence incomplete: statuses=%d digests=%d", statusCount, digestCount)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_100_CONSUMPTION_REPLAY_OK|1")
	var phase string
	if err = environment.admin.QueryRow(context.Background(), `select phase from
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences where intent_id=$1`, selector.IntentID).Scan(&phase); err != nil || phase != "CONSUMED" {
		t.Fatalf("phase=%s err=%v", phase, err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_REAL_CONSUMPTION_OK|1")
}

func TestRealPGResolveConsumptionRollbackAckLossAndFreshKnownNewV2(t *testing.T) {
	if os.Getenv(realFencePGConsumptionReadyV2) != "1" {
		t.Skip("real admission consumption schema is not configured")
	}
	rollbackDSN := os.Getenv(realFencePGConsumptionRollbackDSNV2)
	if rollbackDSN == "" {
		t.Skip("real consumption rollback acknowledgement proxy is not configured")
	}
	environment := openRealFencePGEnvironmentV2(t)
	selector, stored := prepareRealConsumptionV2(t, environment, "real-consume-rollback", "floor.rollback")
	installRealConsumptionCommitRollbackFaultV2(t, environment)
	proxyPool := openRealFencePGConsumptionProxyV2(t, rollbackDSN)
	proxyStore, err := NewConsumptionResolverV2(proxyPool, selector.PrincipalID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	unknown := proxyStore.ResolveConsumption(ctx, stored)
	unknownStatus, err := unknown.StatusV2()
	if err != nil || unknownStatus != finalityanchorwitnessdispatchfencev2.ConsumptionUnknownV2 {
		t.Fatalf("suppressed rollback status=%s err=%v", unknownStatus, err)
	}
	if _, err = unknown.ConsumedFenceV2(); err == nil {
		t.Fatal("commit-rollback unknown exposed a terminal fence")
	}
	var phase string
	if err = environment.admin.QueryRow(context.Background(), `select phase from
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences where intent_id=$1`, selector.IntentID).Scan(&phase); err != nil || phase != "ARMED" {
		t.Fatalf("rolled-back phase=%s err=%v", phase, err)
	}
	removeRealConsumptionCommitRollbackFaultV2(t, environment)
	directStore, err := NewConsumptionResolverV2(environment.consumer, selector.PrincipalID)
	if err != nil {
		t.Fatal(err)
	}
	fresh := directStore.ResolveConsumption(ctx, stored)
	freshStatus, err := fresh.StatusV2()
	if err != nil || freshStatus != finalityanchorwitnessdispatchfencev2.ConsumptionKnownNewV2 {
		t.Fatalf("fresh status=%s err=%v", freshStatus, err)
	}
	replay := directStore.ResolveConsumption(ctx, stored)
	replayStatus, err := replay.StatusV2()
	if err != nil || replayStatus != finalityanchorwitnessdispatchfencev2.ConsumptionExistingExactV2 {
		t.Fatalf("replay status=%s err=%v", replayStatus, err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_ROLLBACK_ACK_SUPPRESSION_OK|1")
}

func TestRealPGResolveConsumptionRejectsPartialAndTamperedAuthoritativeJoinV2(t *testing.T) {
	if os.Getenv(realFencePGConsumptionReadyV2) != "1" {
		t.Skip("real admission consumption schema is not configured")
	}
	environment := openRealFencePGEnvironmentV2(t)
	selector, stored := prepareRealConsumptionV2(t, environment, "real-consume-adversarial", "floor.adversarial")
	fields, err := stored.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewConsumptionResolverV2(environment.consumer, selector.PrincipalID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	mutateRealConsumptionAuthoritativeFactV2(t, environment, `delete from
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones where effect_id=$1`, fields.EffectID)
	assertRealConsumptionConflictAndArmedV2(t, ctx, environment, store, stored, selector.IntentID, "missing tombstone")
	mutateRealConsumptionAuthoritativeFactV2(t, environment, `insert into
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones(effect_id,intent_id,record_sha256,outcome_sha256)
values($1,$2,$3,$4)`, fields.EffectID, fields.IntentID, fields.RecordSHA256, fields.OutcomeSHA256)

	tamperedOutboxRaw := []byte("tampered-consumer-outbox")
	mutateRealConsumptionAuthoritativeFactV2(t, environment, `update
	w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
	set payload_raw=$2,payload_sha256=$3 where outbox_id=$1`,
		fields.OutboxID, tamperedOutboxRaw, digestBytesFlowV2(tamperedOutboxRaw))
	assertRealConsumptionConflictAndArmedV2(t, ctx, environment, store, stored, selector.IntentID, "tampered outbox")
	outboxRaw, err := stored.OutboxPayloadCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	mutateRealConsumptionAuthoritativeFactV2(t, environment, `update
	w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
	set payload_raw=$2,payload_sha256=$3 where outbox_id=$1`,
		fields.OutboxID, outboxRaw, fields.OutboxPayloadSHA256)

	beforeState, err := stored.BeforeStateV2()
	if err != nil {
		t.Fatal(err)
	}
	beforeStateRaw, err := beforeState.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	afterState, err := stored.AfterStateV2()
	if err != nil {
		t.Fatal(err)
	}
	afterStateRaw, err := afterState.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	mutateRealConsumptionAuthoritativeFactV2(t, environment, `update
	w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
	set before_state_raw=$2,before_state_sha256=$3 where intent_id=$1`,
		fields.IntentID, afterStateRaw, fields.AfterStateSHA256)
	assertRealConsumptionConflictAndArmedV2(t, ctx, environment, store, stored, selector.IntentID, "tampered transition")
	mutateRealConsumptionAuthoritativeFactV2(t, environment, `update
	w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
	set before_state_raw=$2,before_state_sha256=$3 where intent_id=$1`,
		fields.IntentID, beforeStateRaw, fields.BeforeStateSHA256)

	known := store.ResolveConsumption(ctx, stored)
	knownStatus, err := known.StatusV2()
	if err != nil || knownStatus != finalityanchorwitnessdispatchfencev2.ConsumptionKnownNewV2 {
		t.Fatalf("repaired join status=%s err=%v", knownStatus, err)
	}
	replay := store.ResolveConsumption(ctx, stored)
	replayStatus, err := replay.StatusV2()
	if err != nil || replayStatus != finalityanchorwitnessdispatchfencev2.ConsumptionExistingExactV2 {
		t.Fatalf("repaired replay status=%s err=%v", replayStatus, err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMPTION_ADVERSARIAL_JOIN_OK|1")
}

func mutateRealConsumptionAuthoritativeFactV2(
	t *testing.T,
	environment realFencePGEnvironmentV2,
	statement string,
	arguments ...any,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	connection, err := environment.admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	if _, err = connection.Exec(ctx, "set session_replication_role='replica'"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		resetCtx, resetCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer resetCancel()
		if _, resetErr := connection.Exec(resetCtx, "set session_replication_role='origin'"); resetErr != nil {
			t.Errorf("restore session_replication_role: %v", resetErr)
		}
	}()
	command, err := connection.Exec(ctx, statement, arguments...)
	if err != nil {
		t.Fatal(err)
	}
	if command.RowsAffected() != 1 {
		t.Fatalf("authoritative fault mutation affected %d rows", command.RowsAffected())
	}
}

func assertRealConsumptionConflictAndArmedV2(
	t *testing.T,
	ctx context.Context,
	environment realFencePGEnvironmentV2,
	store *finalityanchorwitnessdispatchfencev2.ConsumptionResolverV2,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2,
	intentID string,
	label string,
) {
	t.Helper()
	result := store.ResolveConsumption(ctx, stored)
	status, err := result.StatusV2()
	if err != nil || status != finalityanchorwitnessdispatchfencev2.ConsumptionConflictManualV2 {
		t.Fatalf("%s status=%s err=%v", label, status, err)
	}
	if _, err = result.ConsumedFenceV2(); err == nil {
		t.Fatalf("%s exposed a terminal fence", label)
	}
	var phase string
	var terminalFieldsAbsent bool
	if err = environment.admin.QueryRow(ctx, `select phase,
consumed_fence_raw is null and consumed_fence_sha256 is null and
consumed_record_sha256 is null and stored_consumption_outcome_sha256 is null and consumed_at is null
from w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences where intent_id=$1`, intentID).Scan(
		&phase, &terminalFieldsAbsent,
	); err != nil || phase != "ARMED" || !terminalFieldsAbsent {
		t.Fatalf("%s phase=%s terminal_fields_absent=%t err=%v", label, phase, terminalFieldsAbsent, err)
	}
}

func prepareRealConsumptionV2(t *testing.T, environment realFencePGEnvironmentV2, suffix, stateNamespace string) (
	finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
	finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) {
	t.Helper()
	selector, stored := finalityanchorwitnessfixture.StoredConsumptionInNamespaceV2(t, suffix, stateNamespace)
	var manifestSHA string
	if err := environment.admin.QueryRow(context.Background(), `select endpoint_manifest_sha256
from w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
where intent_id='intent.candidate'`).Scan(&manifestSHA); err != nil {
		t.Fatal(err)
	}
	selector.WitnessEndpointManifestSHA256 = manifestSHA
	record, _ := stored.RecordV2()
	inputs, _ := record.VerificationInputsV2()
	requestRaw, _ := inputs.CanonicalRequestCopyV2()
	durableRaw, err := json.Marshal(durableFlowDocumentV2{
		Schema: finalityanchorwitnessintentv2.IntentSchemaV2, Phase: finalityanchorwitnessintentv2.IntentPhaseResolveOnlyV2,
		IntentID: selector.IntentID, EffectID: selector.EffectID, PrincipalID: selector.PrincipalID,
		StateNamespace: selector.WitnessNamespace, Operation: selector.Operation, IdempotencyKey: selector.IdempotencyKey,
		MutationRequestSHA256:         selector.MutationRequestSHA256,
		MutationRequestBase64:         base64.RawURLEncoding.EncodeToString(requestRaw),
		WitnessEndpointManifestSHA256: manifestSHA, WitnessPolicyRevision: selector.WitnessPolicyRevision,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = finalityanchorwitnessintentv2.ParseCanonicalDurableIntentV2(durableRaw); err != nil {
		t.Fatal(err)
	}
	selector.DurableIntentSHA256 = digestBytesFlowV2(durableRaw)
	stored = finalityanchorwitnessfixture.RebuildStoredConsumptionV2(t, stored,
		func(fields *finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2) {
			fields.DurableIntentSHA256 = selector.DurableIntentSHA256
		})
	fields, _ := stored.FieldsV2()
	spec, _ := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(selector)
	engine, _ := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(permitArmStoreV2{
		currentWitnessPolicySHA256: fields.WitnessEndpointPolicySHA256,
	})
	armResult := engine.Arm(context.Background(), spec)
	armed, err := armResult.ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	provisionRealConsumptionV2(t, environment, selector, stored, durableRaw, requestRaw, spec, armed)
	return selector, stored
}

func openRealFencePGConsumptionProxyV2(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.MaxConns = 1
	config.ConnConfig.RuntimeParams["application_name"] = realFencePGApplicationV2 + "-consumption-unknown"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func installRealConsumptionCommitRollbackFaultV2(t *testing.T, environment realFencePGEnvironmentV2) {
	t.Helper()
	removeRealConsumptionCommitRollbackFaultV2(t, environment)
	_, err := environment.admin.Exec(context.Background(), `
create function w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.`+consumptionCommitRollbackFunctionV2+`()
returns trigger language plpgsql as $$
begin
  if new.phase = 'CONSUMED' then
    raise exception using errcode='P2199', message='candidate deferred consumption COMMIT rollback fault';
  end if;
  return null;
end $$;
revoke all on function w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.`+consumptionCommitRollbackFunctionV2+`() from public;
create constraint trigger `+consumptionCommitRollbackConstraintV2+`
after update on w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
deferrable initially deferred for each row execute function
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.`+consumptionCommitRollbackFunctionV2+`()`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { removeRealConsumptionCommitRollbackFaultV2(t, environment) })
}

func removeRealConsumptionCommitRollbackFaultV2(t *testing.T, environment realFencePGEnvironmentV2) {
	t.Helper()
	if _, err := environment.admin.Exec(context.Background(), `
drop trigger if exists `+consumptionCommitRollbackConstraintV2+`
on w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences;
drop function if exists w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.`+consumptionCommitRollbackFunctionV2+`()
`); err != nil {
		t.Fatal(err)
	}
}

func provisionRealConsumptionV2(t *testing.T, environment realFencePGEnvironmentV2,
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2, durableRaw, requestRaw []byte,
	spec finalityanchorwitnessdispatchfencev2.FenceSpecV2, armed finalityanchorwitnessdispatchfencev2.ArmedFenceV2) {
	t.Helper()
	f, _ := stored.FieldsV2()
	record, _ := stored.RecordV2()
	before, _ := stored.BeforeStateV2()
	after, _ := stored.AfterStateV2()
	f.RecordRaw, _ = record.CanonicalCopyV2()
	f.BeforeStateRaw, _ = before.CanonicalCopyV2()
	f.AfterStateRaw, _ = after.CanonicalCopyV2()
	f.OutboxPayloadRaw, _ = stored.OutboxPayloadCopyV2()
	specRaw, _ := spec.CanonicalCopyV2()
	specSHA, _ := spec.SHA256V2()
	armedRaw, _ := armed.CanonicalCopyV2()
	armedSHA, _ := armed.SHA256V2()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tx, err := environment.admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	statements := []struct {
		sql  string
		args []any
	}{
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations(effect_id,intent_id,principal_id,idempotency_key,state_namespace,operation,mutation_request_sha256,canonical_request_raw,policy_revision,endpoint_manifest_sha256,effect_payload_operation_id,effect_payload_target_aggregate_id,effect_payload_expected_aggregate_version,effect_payload_expected_aggregate_state_sha256,effect_payload_next_aggregate_version,effect_payload_next_aggregate_state_sha256,active) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'operation.fixture.effect-authority','journal.fixture.effect-authority',7,repeat('1',64),8,repeat('2',64),true)`, []any{selector.EffectID, selector.IntentID, selector.PrincipalID, selector.IdempotencyKey, selector.WitnessNamespace, selector.Operation, selector.MutationRequestSHA256, requestRaw, int64(selector.WitnessPolicyRevision), selector.WitnessEndpointManifestSHA256}},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(intent_id,effect_id,principal_id,state_namespace,operation,idempotency_key,mutation_request_sha256,canonical_request_raw,endpoint_manifest_sha256,policy_revision,phase,canonical_intent_sha256,canonical_intent_raw) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'RESOLVE_ONLY',$11,$12)`, []any{selector.IntentID, selector.EffectID, selector.PrincipalID, selector.WitnessNamespace, selector.Operation, selector.IdempotencyKey, selector.MutationRequestSHA256, requestRaw, selector.WitnessEndpointManifestSHA256, int64(selector.WitnessPolicyRevision), selector.DurableIntentSHA256, durableRaw}},
		{`insert into w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::timestamptz,$15::timestamptz,$16::timestamptz,$17)`, []any{f.IntentID, f.DurableIntentSHA256, f.IntentSHA256, f.EffectID, f.PrincipalID, f.StateNamespace, f.Operation, f.IdempotencyKey, f.MutationRequestSHA256, f.WitnessEndpointPolicySHA256, int64(f.WitnessPolicyRevision), f.RecordRaw, f.RecordSHA256, f.VerifiedAt, f.ValidThrough, f.AdmittedAt, f.OutcomeSHA256}},
		{`insert into w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones values($1,$2,$3,$4)`, []any{f.EffectID, f.IntentID, f.RecordSHA256, f.OutcomeSHA256}},
		{`insert into w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations values($1,$2,$3,$4,$5,$6,$7)`, []any{f.IntentID, f.StateNamespace, f.BeforeStateRaw, f.BeforeStateSHA256, f.AfterStateRaw, f.AfterStateSHA256, f.RecordSHA256}},
		{`insert into w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox values($1,$2,$3,$4,$5,$6,$7,$8,$9)`, []any{f.OutboxID, f.IntentID, f.EffectID, f.RecordSHA256, int64(f.OutboxPolicyRevision), f.OutboxBeforeStateSHA256, f.OutboxAfterStateSHA256, f.OutboxPayloadRaw, f.OutboxPayloadSHA256}},
		{`insert into w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences(armed_fence_sha256,armed_fence_raw,fence_spec_sha256,fence_spec_raw,phase,durable_intent_sha256,intent_id,effect_id,principal_id,witness_namespace,operation,idempotency_key,mutation_request_sha256,endpoint_manifest_sha256,policy_revision,current_witness_policy_sha256,principal_binding_sha256,server_ca_generation,server_ca_bundle_sha256,mapping_generation,client_certificate_spki_sha256) select $1,$2,$3,$4,'ARMED',$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,principal_binding_sha256,server_ca_generation,server_ca_bundle_sha256,mapping_generation,client_certificate_spki_sha256 from w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences where intent_id='intent.candidate'`, []any{armedSHA, armedRaw, specSHA, specRaw, selector.DurableIntentSHA256, selector.IntentID, selector.EffectID, selector.PrincipalID, selector.WitnessNamespace, selector.Operation, selector.IdempotencyKey, selector.MutationRequestSHA256, selector.WitnessEndpointManifestSHA256, int64(selector.WitnessPolicyRevision), f.WitnessEndpointPolicySHA256}},
	}
	for _, s := range statements {
		if _, err = tx.Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
