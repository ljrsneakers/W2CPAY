//go:build linux

package migration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	schema56ProcessDeathIssuerProbeOptIn  = "I_UNDERSTAND_THIS_ISSUES_ONE_DISPOSABLE_PROCESS_DEATH_AUTHORIZATION"
	schema56ProcessDeathConsumeProbeOptIn = "I_UNDERSTAND_THIS_CONSUMES_ONE_DISPOSABLE_PROCESS_DEATH_AUTHORIZATION_ONCE"

	schema56ProcessDeathIssuerDirectory        = "/run/schema56-process-death-issuer"
	schema56ProcessDeathRequestFile            = "/run/schema56-process-death-request/request.json"
	schema56ProcessDeathSourceRequestFile      = "/run/schema56-process-death-request/source-request.json"
	schema56ProcessDeathSourceDirtyRequestFile = "/run/schema56-process-death-request/source-dirty-request.json"
	schema56ProcessDeathSourceCleanRequestFile = "/run/schema56-process-death-request/source-clean-request.json"
)

type schema56ProcessDeathAuthorizationRequestWireCandidate struct {
	Schema                      string `json:"schema"`
	SelectorSHA256Hex           string `json:"selector_sha256_hex"`
	StoppedReceiptSHA256Hex     string `json:"stopped_receipt_sha256_hex"`
	ManifestSHA256Hex           string `json:"manifest_sha256_hex"`
	RequestIDHex                string `json:"request_id_hex"`
	NonceHex                    string `json:"nonce_hex"`
	RequesterPrincipalSHA256Hex string `json:"requester_principal_sha256_hex"`
	RequestedAtUnix             uint64 `json:"requested_at_unix"`
	ExpiresAtUnix               uint64 `json:"expires_at_unix"`
	RequestFactsSHA256Hex       string `json:"request_facts_sha256_hex"`
}

func TestSchema56MigrationRuntimeIssueProcessDeathAuthorizationProbe(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_PROBE_PROCESS_DEATH_AUTHORIZATION_ISSUER") !=
		schema56ProcessDeathIssuerProbeOptIn {
		t.Skip("process-death authorization issuer probe opt-in absent")
	}
	schema56IssueProcessDeathAuthorizationCandidate(t, schema56ProcessDeathRequestFile)
}

func TestSchema56MigrationRuntimeIssueProcessDeathSourceAuthorizationProbe(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_PROBE_PROCESS_DEATH_AUTHORIZATION_ISSUER") !=
		schema56ProcessDeathIssuerProbeOptIn {
		t.Skip("process-death source authorization issuer probe opt-in absent")
	}
	stoppedReceipt := sha256.Sum256([]byte(fmt.Sprintf(
		"w2cpay/schema56/runtime-probe/shared-source-stopped-receipt/v1:%d",
		time.Now().UTC().UnixNano(),
	)))
	for _, phase := range []struct {
		name string
		file string
	}{
		{name: "stopped55", file: schema56ProcessDeathSourceRequestFile},
		{name: "dirty56", file: schema56ProcessDeathSourceDirtyRequestFile},
		{name: "clean56", file: schema56ProcessDeathSourceCleanRequestFile},
	} {
		schema56IssueProcessDeathAuthorizationForStoppedCandidate(
			t,
			phase.file,
			stoppedReceipt,
			phase.name,
		)
	}
	fmt.Println("SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_SOURCE_AUTHORIZATION_ISSUED_PG16_OK|1")
}

func schema56IssueProcessDeathAuthorizationCandidate(t *testing.T, requestFile string) {
	schema56IssueProcessDeathAuthorizationForStoppedCandidate(
		t,
		requestFile,
		[sha256.Size]byte{},
		"single",
	)
}

func schema56IssueProcessDeathAuthorizationForStoppedCandidate(
	t *testing.T,
	requestFile string,
	stoppedReceipt [sha256.Size]byte,
	requestDomain string,
) {
	t.Helper()
	if os.Geteuid() != 65532 || strings.TrimSpace(requestDomain) == "" {
		t.Fatal("process-death authorization issuer probe must run as UID 65532")
	}
	selector := schema56ProcessDeathIssuerSelectorCandidate(t)
	consumerPrincipal := schema56ProcessDeathIssuerDigestCandidate(
		t, "schema56_external_authorization_consumer_principal_sha256",
	)
	externalAuthority := schema56ProcessDeathIssuerDigestCandidate(
		t, "schema56_external_authority_sha256",
	)
	if consumerPrincipal == externalAuthority {
		t.Fatal("process-death authorization issuer identities are not separated")
	}
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		t.Fatal("approved process-death crash manifest refused")
	}
	now := time.Now().UTC().Truncate(time.Second)
	expiresAt := now.Add(4 * time.Minute)
	digest := func(domain string) [sha256.Size]byte {
		return sha256.Sum256([]byte(fmt.Sprintf(
			"%s:%s:%d",
			domain,
			requestDomain,
			now.UnixNano(),
		)))
	}
	if stoppedReceipt == ([sha256.Size]byte{}) {
		stoppedReceipt = digest("w2cpay/schema56/runtime-probe/stopped-receipt/v1")
	}
	request, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest(
		selector,
		stoppedReceipt,
		manifest,
		digest("w2cpay/schema56/runtime-probe/request-id/v1"),
		digest("w2cpay/schema56/runtime-probe/nonce/v1"),
		digest("w2cpay/schema56/runtime-probe/requester/v1"),
		now,
		expiresAt,
	)
	if err != nil {
		t.Fatal("process-death authorization request construction refused")
	}
	security, err := newSchema56PostgresExternalAdminPlaneProcessDeathApproval(
		request,
		schema56PostgresProcessDeathApprovalDutySecurity,
		digest("w2cpay/schema56/runtime-probe/security-approver/v1"),
		digest("w2cpay/schema56/runtime-probe/security-evidence/v1"),
		now,
		expiresAt,
	)
	if err != nil {
		t.Fatal("process-death security approval construction refused")
	}
	operations, err := newSchema56PostgresExternalAdminPlaneProcessDeathApproval(
		request,
		schema56PostgresProcessDeathApprovalDutyOperations,
		digest("w2cpay/schema56/runtime-probe/operations-approver/v1"),
		digest("w2cpay/schema56/runtime-probe/operations-evidence/v1"),
		now,
		expiresAt,
	)
	if err != nil {
		t.Fatal("process-death operations approval construction refused")
	}
	authorizationID := digest("w2cpay/schema56/runtime-probe/authorization-id/v1")
	issuerURL := os.Getenv("W2CPAY_SCHEMA56_PROCESS_DEATH_AUTHORIZATION_ISSUER_DATABASE_URL")
	config, err := pgx.ParseConfig(issuerURL)
	if err != nil || config.User != "w2cpay_schema56_authorization_issuer_login" ||
		config.Database == "" || len(config.Password) < 32 || config.ConnectTimeout != 5*time.Second ||
		config.TLSConfig == nil || config.TLSConfig.ServerName == "" {
		t.Fatal("process-death authorization issuer database URL refused")
	}
	config.RuntimeParams = map[string]string{
		"application_name": "w2cpay/schema56-process-death-authorization-issuer-probe",
		"search_path":      "pg_catalog",
	}
	config.StatementCacheCapacity = 0
	config.DescriptionCacheCapacity = 0
	config.DefaultQueryExecMode = pgx.QueryExecModeExec
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	connection, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("process-death authorization issuer connection refused")
	}
	defer connection.Close(context.Background())
	commandTag, err := connection.Exec(ctx, `
INSERT INTO w2cpay_schema56_control.process_death_authorizations_v1 (
    request_facts_sha256, selector_sha256, stopped_receipt_sha256, manifest_sha256,
    request_id, nonce, requester_principal_sha256, requested_at_unix, expires_at_unix,
    authorization_id,
    security_approver_principal_sha256, security_approval_evidence_sha256,
    security_approved_at_unix, security_expires_at_unix, security_approval_facts_sha256,
    operations_approver_principal_sha256, operations_approval_evidence_sha256,
    operations_approved_at_unix, operations_expires_at_unix, operations_approval_facts_sha256,
    consumer_principal_sha256, external_authority_sha256, admission_closed
) VALUES (
    $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,true
)`,
		request.factsSHA256[:], request.selectorSHA256[:], request.stoppedReceiptSHA256[:], request.manifestSHA256[:],
		request.requestID[:], request.nonce[:], request.requesterPrincipalSHA256[:], int64(request.requestedAtUnix), int64(request.expiresAtUnix),
		authorizationID[:],
		security.approverPrincipalSHA256[:], security.approvalEvidenceSHA256[:], int64(security.approvedAtUnix), int64(security.expiresAtUnix), security.factsSHA256[:],
		operations.approverPrincipalSHA256[:], operations.approvalEvidenceSHA256[:], int64(operations.approvedAtUnix), int64(operations.expiresAtUnix), operations.factsSHA256[:],
		consumerPrincipal[:], externalAuthority[:],
	)
	if err != nil || commandTag.RowsAffected() != 1 {
		t.Fatal("process-death authorization issuer insert refused")
	}
	schema56WriteProcessDeathAuthorizationRequestAtCandidate(t, request, requestFile)
	fmt.Println("SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_ISSUED_PG16_OK|1")
}

func schema56ObserveProcessDeathSourceWithExistingPlaneCandidate(
	t *testing.T,
	ctx context.Context,
	targetDatabaseURL string,
	plane *schema56PostgresControlPlane,
) {
	t.Helper()
	if os.Geteuid() != 65532 || ctx == nil || ctx.Err() != nil || plane == nil {
		t.Fatal("process-death PostgreSQL source probe precondition refused")
	}
	const liveServerEnvironment = "W2CPAY_SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_SERVER"
	liveServerOptIn, liveServerEnvironmentPresent := os.LookupEnv(liveServerEnvironment)
	if !liveServerEnvironmentPresent || liveServerOptIn != schema56MigrationControlSessionLiveServerOptIn ||
		os.Unsetenv(liveServerEnvironment) != nil {
		t.Fatal("process-death PostgreSQL source live-server environment isolation refused")
	}
	environmentRestored := false
	defer func() {
		if !environmentRestored {
			_ = os.Setenv(liveServerEnvironment, liveServerOptIn)
		}
	}()
	runtime, err := newSchema56PostgresExternalAdminPlaneCurrentMigrationRuntimeCandidate(
		ctx,
		targetDatabaseURL,
	)
	if os.Setenv(liveServerEnvironment, liveServerOptIn) != nil {
		t.Fatal("process-death PostgreSQL source live-server environment restore refused")
	}
	environmentRestored = true
	if err != nil {
		t.Fatal("process-death PostgreSQL source migration runtime construction refused")
	}
	closed := false
	defer func() {
		if !closed {
			_ = runtime.Close()
		}
	}()
	requests := []schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest{
		schema56ReadProcessDeathAuthorizationRequestAtCandidate(
			t,
			schema56ProcessDeathSourceRequestFile,
		),
		schema56ReadProcessDeathAuthorizationRequestAtCandidate(
			t,
			schema56ProcessDeathSourceDirtyRequestFile,
		),
		schema56ReadProcessDeathAuthorizationRequestAtCandidate(
			t,
			schema56ProcessDeathSourceCleanRequestFile,
		),
	}
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		t.Fatal("process-death PostgreSQL source manifest refused")
	}
	for index, request := range requests {
		if schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationRequest(
			request,
			runtime.selector,
			manifest,
			time.Now().UTC(),
		) != nil || request.stoppedReceiptSHA256 != requests[0].stoppedReceiptSHA256 {
			t.Fatalf("process-death PostgreSQL source request %d facts refused", index)
		}
		for prior := 0; prior < index; prior++ {
			if request.factsSHA256 == requests[prior].factsSHA256 ||
				request.requestID == requests[prior].requestID ||
				request.nonce == requests[prior].nonce {
				t.Fatal("process-death PostgreSQL source phase authorizations are not independent")
			}
		}
	}
	executor, err := newSchema56PostgresAdminPlaneAuthorityPinnedExecutor(plane)
	if err != nil {
		t.Fatal("process-death PostgreSQL source pinned C1 executor refused")
	}
	schema56SetProcessDeathTargetAdmissionCandidate(t, ctx, executor, false)
	targetAdmissionFenced := true
	defer func() {
		if targetAdmissionFenced {
			restoreContext, restoreCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer restoreCancel()
			schema56SetProcessDeathTargetAdmissionCandidate(t, restoreContext, executor, true)
		}
	}()
	stoppedRecord := schema56StageProcessDeathStopped55Candidate(
		t,
		ctx,
		executor,
		runtime.selector,
		requests[0],
		manifest,
		runtime.root.store.externalAuthoritySHA,
	)
	cleanup := func(cleanupContext context.Context) error {
		executor.session.operationMu.Lock()
		defer executor.session.operationMu.Unlock()
		transaction, beginErr := executor.session.connection.BeginTx(
			cleanupContext,
			&sql.TxOptions{Isolation: sql.LevelReadCommitted},
		)
		if beginErr != nil {
			return beginErr
		}
		finished := false
		defer func() {
			if !finished {
				_ = transaction.Rollback()
			}
		}()
		if _, updateErr := transaction.ExecContext(
			cleanupContext,
			`UPDATE public.schema_migrations SET version = 55, dirty = false`,
		); updateErr != nil {
			return updateErr
		}
		if _, dropErr := transaction.ExecContext(
			cleanupContext,
			`DROP SCHEMA IF EXISTS w2cpay_migration_admin CASCADE`,
		); dropErr != nil {
			return dropErr
		}
		if commitErr := transaction.Commit(); commitErr != nil {
			return commitErr
		}
		finished = true
		return nil
	}
	defer func() {
		cleanupContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = cleanup(cleanupContext)
	}()
	source, err := newSchema56PostgresAdminPlaneProcessDeathPostgresSource(executor, manifest)
	if err != nil {
		t.Fatal("process-death PostgreSQL source construction refused")
	}
	tracedSource := &schema56PostgresAdminPlaneProcessDeathPostgresSourceTraceCandidate{inner: source}
	recovery, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
		runtime.selector,
		runtime.root,
		manifest,
		tracedSource,
	)
	if err != nil {
		t.Fatal("process-death PostgreSQL recovery candidate construction refused")
	}
	observe := func(
		request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
		hold schema56PostgresAdminPlaneProcessDeathHold,
		phase schema56PostgresAdminPlaneDurablePhase,
		markerVersion uint,
		markerDirty bool,
		currentOwnerEpoch uint64,
		latestOwnerEpoch uint64,
		recoveryHold schema56PostgresAdminPlaneProcessDeathSQLRecoveryHold,
	) schema56PostgresAdminPlaneProcessDeathObservation {
		t.Helper()
		observation, observeErr := recovery.observeStoppedGeneration(ctx, request)
		if observeErr != nil || observation.hold != hold || observation.phase != phase ||
			observation.markerVersion != markerVersion || observation.markerDirty != markerDirty ||
			observation.chainLength != uint8(phase) || !observation.admissionClosed ||
			observation.currentOwner.epoch != currentOwnerEpoch ||
			observation.currentOwner.externalAuthoritySHA != runtime.root.store.externalAuthoritySHA ||
			observation.latestRecord.owner.epoch != latestOwnerEpoch ||
			observation.recoveryHold != recoveryHold {
			t.Fatalf(
				"process-death PostgreSQL phase %d HOLD observation refused: %#v / %v / source=%s",
				phase,
				observation,
				observeErr,
				tracedSource.diagnostic,
			)
		}
		if _, replayErr := recovery.observeStoppedGeneration(ctx, request); replayErr == nil {
			t.Fatalf("process-death PostgreSQL phase %d authorization replay was not refused", phase)
		}
		return observation
	}
	stoppedObservation := observe(
		requests[0],
		schema56PostgresAdminPlaneProcessDeathHoldStopped55,
		schema56PostgresAdminPlaneDurableStopped55,
		55,
		false,
		2,
		1,
		schema56PostgresAdminPlaneProcessDeathHoldRetrySchema56FromStopped55RequiresNewAuthorization,
	)
	dirtyRecord := schema56StageProcessDeathCommittedPhaseCandidate(
		t,
		ctx,
		executor,
		manifest,
		stoppedRecord,
		stoppedObservation.currentOwner,
		schema56PostgresAdminPlaneDurableDirty56,
	)
	dirtyObservation := observe(
		requests[1],
		schema56PostgresAdminPlaneProcessDeathHoldDirty56,
		schema56PostgresAdminPlaneDurableDirty56,
		56,
		true,
		3,
		2,
		schema56PostgresAdminPlaneProcessDeathHoldReplaySchema56SQLRequiresNewAuthorization,
	)
	_ = schema56StageProcessDeathCommittedPhaseCandidate(
		t,
		ctx,
		executor,
		manifest,
		dirtyRecord,
		dirtyObservation.currentOwner,
		schema56PostgresAdminPlaneDurableClean56,
	)
	_ = observe(
		requests[2],
		schema56PostgresAdminPlaneProcessDeathHoldClean56,
		schema56PostgresAdminPlaneDurableClean56,
		56,
		false,
		4,
		3,
		schema56PostgresAdminPlaneProcessDeathHoldInconsistent,
	)
	if cleanupErr := cleanup(ctx); cleanupErr != nil {
		t.Fatal("process-death PostgreSQL source phase cleanup refused")
	}
	schema56SetProcessDeathTargetAdmissionCandidate(t, ctx, executor, true)
	targetAdmissionFenced = false
	if err := runtime.Close(); err != nil {
		t.Fatal("process-death PostgreSQL source migration runtime close refused")
	}
	closed = true
	fmt.Println("SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_STOPPED55_HOLD_PG16_OK|1")
	fmt.Println("SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_DIRTY56_HOLD_PG16_OK|1")
	fmt.Println("SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_POSTGRES_SOURCE_CLEAN56_HOLD_PG16_OK|1")
}

func schema56SetProcessDeathTargetAdmissionCandidate(
	t *testing.T,
	ctx context.Context,
	executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor,
	allowConnections bool,
) {
	t.Helper()
	if ctx == nil || ctx.Err() != nil || executor == nil || executor.session == nil ||
		executor.session.connection == nil || executor.session.targetDatabaseName == "" ||
		executor.plane == nil || executor.plane.sessions[2] == nil ||
		executor.plane.sessions[2].connection == nil {
		t.Fatal("process-death PostgreSQL target admission fixture precondition refused")
	}
	clusterControl := executor.plane.sessions[2]
	suffix := " ALLOW_CONNECTIONS false"
	if allowConnections {
		suffix = " ALLOW_CONNECTIONS true"
	}
	clusterControl.operationMu.Lock()
	_, mutationErr := clusterControl.connection.ExecContext(
		ctx,
		"ALTER DATABASE "+pgx.Identifier{executor.session.targetDatabaseName}.Sanitize()+suffix,
	)
	clusterControl.operationMu.Unlock()
	if mutationErr != nil {
		t.Fatal("process-death PostgreSQL target admission fixture mutation refused")
	}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	identity, attestation, err := executor.session.reattestLocked(ctx)
	if err != nil || identity != executor.identity ||
		attestation.DatabaseAllowsConnections != allowConnections ||
		attestation.TargetAllowsConnections != allowConnections {
		t.Fatal("process-death PostgreSQL target admission fixture attestation refused")
	}
}

type schema56PostgresAdminPlaneProcessDeathPostgresSourceTraceCandidate struct {
	inner      *schema56PostgresAdminPlaneProcessDeathPostgresSource
	diagnostic string
}

func (trace *schema56PostgresAdminPlaneProcessDeathPostgresSourceTraceCandidate) readProcessDeathState(
	ctx context.Context,
	key schema56PostgresAdminPlaneCrashKey,
	owner schema56PostgresAdminPlaneCrashOwner,
) (schema56PostgresAdminPlaneProcessDeathReadSnapshot, error) {
	snapshot, err := trace.inner.readProcessDeathState(ctx, key, owner)
	if err == nil {
		trace.diagnostic = "source-ok"
		return snapshot, nil
	}
	trace.diagnostic = schema56DiagnoseProcessDeathPostgresSourceCandidate(ctx, trace.inner, key, owner)
	return snapshot, err
}

func schema56DiagnoseProcessDeathPostgresSourceCandidate(
	ctx context.Context,
	source *schema56PostgresAdminPlaneProcessDeathPostgresSource,
	key schema56PostgresAdminPlaneCrashKey,
	owner schema56PostgresAdminPlaneCrashOwner,
) string {
	if source == nil || source.executor == nil || source.executor.plane == nil || source.executor.session == nil {
		return "source-structure"
	}
	if ctx == nil || ctx.Err() != nil {
		return "context"
	}
	if schema56PostgresAdminPlaneValidateCrashKey(key) != nil || key.manifestSHA256 != source.manifest.factsSHA256 {
		return "key"
	}
	if schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil || owner.selectorSHA256 != key.selectorSHA256 {
		return "owner"
	}
	executor := source.executor
	executor.plane.mu.RLock()
	defer executor.plane.mu.RUnlock()
	if executor.plane.closed || executor.plane.sessions[0] != executor.session ||
		executor.session.connection == nil || executor.session.identity != executor.identity {
		return "plane-binding"
	}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	identity, attestation, err := executor.session.reattestLocked(ctx)
	if err != nil {
		return "stopped-live-before-reattest"
	}
	if identity != executor.identity {
		return "stopped-live-before-identity-" +
			schema56ProcessDeathDifferentFieldNamesCandidate(identity, executor.identity)
	}
	expected := executor.session.attestation
	expected.DatabaseAllowsConnections = false
	expected.TargetAllowsConnections = false
	attestation.CanConnectCurrentDatabase = expected.CanConnectCurrentDatabase
	attestation.CanConnectTargetDatabase = expected.CanConnectTargetDatabase
	attestation.CanCreateInTargetDatabase = expected.CanCreateInTargetDatabase
	attestation.CanCreateTemporaryInTarget = expected.CanCreateTemporaryInTarget
	if attestation != expected {
		return "stopped-live-before-attestation-" +
			schema56ProcessDeathDifferentFieldNamesCandidate(attestation, expected)
	}
	transaction, err := executor.session.connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		return "begin-read-only"
	}
	defer transaction.Rollback()
	records, err := schema56PostgresAdminPlaneLoadCrashRecords(ctx, transaction, source.manifest, key)
	if err != nil {
		return "load-records"
	}
	var uniqueChains int
	if err := transaction.QueryRowContext(
		ctx,
		schema56PostgresAdminPlaneProcessDeathUniqueChainSQL,
		key.selectorSHA256[:],
		key.manifestSHA256[:],
	).Scan(&uniqueChains); err != nil {
		return "unique-chain-query"
	}
	if uniqueChains != 1 {
		return fmt.Sprintf("unique-chain-count-%d", uniqueChains)
	}
	var (
		isolation string
		recovery  bool
		rowCount  int
		version   int
		dirty     bool
	)
	if err := transaction.QueryRowContext(ctx, schema56PostgresAdminPlaneProcessDeathMarkerSQL).Scan(
		&isolation,
		&recovery,
		&rowCount,
		&version,
		&dirty,
	); err != nil {
		return "marker-query"
	}
	if isolation != "repeatable read" || recovery || rowCount != 1 || version < 0 {
		return fmt.Sprintf("marker-facts-%s-%t-%d-%d-%t", isolation, recovery, rowCount, version, dirty)
	}
	if len(records) == 0 {
		return "records-empty"
	}
	if _, err := schema56PostgresAdminPlaneProcessDeathHoldForMarker(
		records[len(records)-1].phase,
		uint(version),
		dirty,
	); err != nil {
		return fmt.Sprintf("hold-phase-%d-marker-%d-%t", records[len(records)-1].phase, version, dirty)
	}
	return "source-unresolved-after-replay"
}

func schema56ProcessDeathDifferentFieldNamesCandidate(actual any, expected any) string {
	actualValue := reflect.ValueOf(actual)
	expectedValue := reflect.ValueOf(expected)
	if actualValue.Type() != expectedValue.Type() || actualValue.Kind() != reflect.Struct {
		return "shape"
	}
	different := make([]string, 0, actualValue.NumField())
	for index := 0; index < actualValue.NumField(); index++ {
		if !reflect.DeepEqual(actualValue.Field(index).Interface(), expectedValue.Field(index).Interface()) {
			different = append(different, actualValue.Type().Field(index).Name)
		}
	}
	if len(different) == 0 {
		return "none"
	}
	return strings.Join(different, ",")
}

func schema56StageProcessDeathStopped55Candidate(
	t *testing.T,
	ctx context.Context,
	executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor,
	selector schema56PostgresExternalAdminPlaneSelector,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	manifest schema56PostgresAdminPlaneCrashManifest,
	externalAuthority [sha256.Size]byte,
) schema56PostgresAdminPlaneCrashRecord {
	t.Helper()
	digest := func(domain string) [sha256.Size]byte {
		return sha256.Sum256(append([]byte(domain+":"), request.factsSHA256[:]...))
	}
	owner := schema56PostgresAdminPlaneCrashOwner{
		selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		ownerID:              digest("w2cpay/schema56/process-death-source/bootstrap-owner/v1"),
		epoch:                1,
		externalAuthoritySHA: externalAuthority,
		admissionClosed:      true,
	}
	owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(owner)
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: schema56PostgresAdminPlaneCrashKey{
			selectorSHA256:       owner.selectorSHA256,
			stoppedReceiptSHA256: request.stoppedReceiptSHA256,
			manifestSHA256:       manifest.factsSHA256,
		},
		phase:    schema56PostgresAdminPlaneDurableStopped55,
		owner:    owner,
		manifest: manifest,
	}
	truth := schema56PostgresAdminPlaneCrashLiveTruth{
		phase:                 schema56PostgresAdminPlaneDurableStopped55,
		markerVersion:         55,
		admissionClosed:       true,
		stoppedReceiptSHA256:  request.stoppedReceiptSHA256,
		stopStateSHA256:       digest("w2cpay/schema56/process-death-source/stop-state/v1"),
		authorizationSHA256:   digest("w2cpay/schema56/process-death-source/authorization/v1"),
		clusterDrainSHA256:    digest("w2cpay/schema56/process-death-source/cluster-drain/v1"),
		controlSessionsSHA256: digest("w2cpay/schema56/process-death-source/control-sessions/v1"),
		catalogSHA256:         digest("w2cpay/schema56/process-death-source/base-catalog/v1"),
		businessSHA256:        digest("w2cpay/schema56/process-death-source/base-business/v1"),
	}
	truth.factsSHA256 = schema56PostgresAdminPlaneCrashTruthSHA256(truth)
	record, err := schema56PostgresAdminPlaneNewCrashRecord(transition, truth)
	if err != nil {
		t.Fatal("process-death PostgreSQL source stopped55 record construction refused")
		return schema56PostgresAdminPlaneCrashRecord{}
	}
	lifetime := schema56PostgresExternalAdminPlaneNewLeaseLifetime()
	defer lifetime.close()
	capabilityState := &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
		transitionSHA256: transition.key.manifestSHA256,
	}
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{state: capabilityState}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	transaction, err := executor.session.connection.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelRepeatableRead},
	)
	if err != nil {
		t.Fatal("process-death PostgreSQL source bootstrap transaction refused")
	}
	finished := false
	defer func() {
		if !finished {
			_ = transaction.Rollback()
		}
	}()
	if _, err := transaction.ExecContext(ctx, `SET LOCAL synchronous_commit = 'on'`); err != nil {
		t.Fatal("process-death PostgreSQL source synchronous commit refused")
	}
	adapter := &schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction{
		transaction: transaction,
		read:        &schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: transaction},
		lease:       schema56PostgresExternalAdminPlaneLeaseEvidence{lifetime: lifetime},
		manifest:    manifest,
		transition:  transition,
		capability:  capabilityState,
	}
	if err := adapter.stageExactBootstrapAndStopped55(ctx, capability, record); err != nil {
		t.Fatal("process-death PostgreSQL source stopped55 bootstrap refused")
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal("process-death PostgreSQL source stopped55 commit refused")
	}
	finished = true
	return record
}

func schema56StageProcessDeathCommittedPhaseCandidate(
	t *testing.T,
	ctx context.Context,
	executor *schema56PostgresAdminPlaneAuthorityPinnedExecutor,
	manifest schema56PostgresAdminPlaneCrashManifest,
	prior schema56PostgresAdminPlaneCrashRecord,
	owner schema56PostgresAdminPlaneCrashOwner,
	phase schema56PostgresAdminPlaneDurablePhase,
) schema56PostgresAdminPlaneCrashRecord {
	t.Helper()
	if phase != schema56PostgresAdminPlaneDurableDirty56 &&
		phase != schema56PostgresAdminPlaneDurableClean56 {
		t.Fatal("process-death PostgreSQL source committed phase refused")
		return schema56PostgresAdminPlaneCrashRecord{}
	}
	digest := func(domain string) [sha256.Size]byte {
		return sha256.Sum256(append([]byte(domain+":"), prior.key.stoppedReceiptSHA256[:]...))
	}
	catalogSHA256 := prior.catalogSHA256
	businessSHA256 := prior.businessSHA256
	if phase == schema56PostgresAdminPlaneDurableDirty56 {
		catalogSHA256 = digest("w2cpay/schema56/process-death-source/target-catalog/v1")
		businessSHA256 = digest("w2cpay/schema56/process-death-source/target-business/v1")
	}
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: prior.key, phase: phase, owner: owner, prior: prior, manifest: manifest,
	}
	truth := schema56PostgresAdminPlaneCrashLiveTruth{
		phase:                 phase,
		markerVersion:         56,
		markerDirty:           phase == schema56PostgresAdminPlaneDurableDirty56,
		admissionClosed:       true,
		stoppedReceiptSHA256:  prior.key.stoppedReceiptSHA256,
		stopStateSHA256:       prior.stopStateSHA256,
		authorizationSHA256:   prior.authorizationSHA256,
		clusterDrainSHA256:    prior.clusterDrainSHA256,
		controlSessionsSHA256: prior.controlSessionsSHA256,
		sourceSHA256:          manifest.sourceSHA256,
		catalogSHA256:         catalogSHA256,
		businessSHA256:        businessSHA256,
	}
	truth.factsSHA256 = schema56PostgresAdminPlaneCrashTruthSHA256(truth)
	record, err := schema56PostgresAdminPlaneNewCrashRecord(transition, truth)
	if err != nil {
		t.Fatal("process-death PostgreSQL source committed phase record construction refused")
		return schema56PostgresAdminPlaneCrashRecord{}
	}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	transaction, err := executor.session.connection.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelRepeatableRead},
	)
	if err != nil {
		t.Fatal("process-death PostgreSQL source committed phase transaction refused")
		return schema56PostgresAdminPlaneCrashRecord{}
	}
	finished := false
	defer func() {
		if !finished {
			_ = transaction.Rollback()
		}
	}()
	if _, err := transaction.ExecContext(ctx, `SET LOCAL synchronous_commit = 'on'`); err != nil {
		t.Fatal("process-death PostgreSQL source committed phase synchronous commit refused")
		return schema56PostgresAdminPlaneCrashRecord{}
	}
	result, err := transaction.ExecContext(
		ctx,
		`UPDATE public.schema_migrations SET version = 56, dirty = $1`,
		truth.markerDirty,
	)
	if err != nil {
		t.Fatal("process-death PostgreSQL source committed marker update refused")
		return schema56PostgresAdminPlaneCrashRecord{}
	}
	if affected, affectedErr := result.RowsAffected(); affectedErr != nil || affected != 1 {
		t.Fatal("process-death PostgreSQL source committed marker cardinality refused")
		return schema56PostgresAdminPlaneCrashRecord{}
	}
	if err := schema56PostgresAdminPlaneInsertCrashRecord(ctx, transaction, manifest, record); err != nil {
		t.Fatal("process-death PostgreSQL source committed phase insert refused")
		return schema56PostgresAdminPlaneCrashRecord{}
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal("process-death PostgreSQL source committed phase commit refused")
		return schema56PostgresAdminPlaneCrashRecord{}
	}
	finished = true
	return record
}

func TestSchema56MigrationRuntimeConsumeProcessDeathAuthorizationProbe(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_PROBE_PROCESS_DEATH_AUTHORIZATION_CONSUMER") !=
		schema56ProcessDeathConsumeProbeOptIn {
		t.Skip("process-death authorization consumer probe opt-in absent")
	}
	if os.Geteuid() != 65532 {
		t.Fatal("process-death authorization consumer probe must run as UID 65532")
	}
	targetDatabaseRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		schema56PostgresAdminPlaneMigrationCommandDatabaseURLSecretPathCandidate,
		65532,
		4096,
	)
	if err != nil {
		t.Fatal("process-death consumer target database URL refused")
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(targetDatabaseRaw)
	probeContext, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runtime, err := newSchema56PostgresExternalAdminPlaneCurrentMigrationRuntimeCandidate(
		probeContext,
		string(targetDatabaseRaw),
	)
	if err != nil {
		t.Fatal("process-death consumer migration runtime construction refused")
	}
	closed := false
	defer func() {
		if !closed {
			_ = runtime.Close()
		}
	}()
	request := schema56ReadProcessDeathAuthorizationRequestCandidate(t)
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil || schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationRequest(
		request, runtime.selector, manifest, time.Now().UTC(),
	) != nil {
		t.Fatal("process-death consumer request facts refused")
	}
	callbackCount := 0
	crashOwnerCallbackCount := 0
	err = runtime.root.withAuthorizedProcessDeathObservation(
		probeContext,
		request,
		func(callbackContext context.Context, evidence schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error {
			callbackCount++
			if callbackCount != 1 || callbackContext == nil || callbackContext.Err() != nil ||
				evidence.consumerPrincipalSHA256 != runtime.root.store.consumerPrincipalSHA ||
				evidence.externalAuthoritySHA != runtime.root.store.externalAuthoritySHA ||
				schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationEvidence(
					request, evidence, time.Now().UTC(),
				) != nil {
				return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
			}
			return runtime.root.withExclusiveCrashRecoveryOwner(
				callbackContext,
				runtime.selector,
				request.stoppedReceiptSHA256,
				func(
					ownerContext context.Context,
					ownerEvidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
				) error {
					crashOwnerCallbackCount++
					if crashOwnerCallbackCount != 1 || ownerContext == nil || ownerContext.Err() != nil ||
						ownerEvidence.externalAuthoritySHA != evidence.externalAuthoritySHA ||
						schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
							runtime.selector, request.stoppedReceiptSHA256, ownerEvidence,
						) != nil {
						return errSchema56PostgresAdminPlaneProcessDeathRecovery
					}
					return nil
				},
			)
		},
	)
	if err != nil || callbackCount != 1 || crashOwnerCallbackCount != 1 {
		t.Fatal("process-death authorization did not acquire and release one exact crash owner")
	}
	replayCallbackCalled := false
	err = runtime.root.withAuthorizedProcessDeathObservation(
		probeContext,
		request,
		func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error {
			replayCallbackCalled = true
			return nil
		},
	)
	if err == nil || replayCallbackCalled {
		t.Fatal("process-death authorization replay was not refused before callback")
	}
	if err := runtime.Close(); err != nil {
		t.Fatal("process-death consumer migration runtime close refused")
	}
	closed = true
	fmt.Println("SCHEMA56_MIGRATION_RUNTIME_PROCESS_DEATH_AUTHORIZATION_CONSUMED_ONCE_PG16_OK|1")
	fmt.Println("SCHEMA56_MIGRATION_RUNTIME_AUTHORIZED_CRASH_OWNER_ACQUIRE_RELEASE_PG16_OK|1")
}

func schema56ProcessDeathIssuerSelectorCandidate(t *testing.T) schema56PostgresExternalAdminPlaneSelector {
	t.Helper()
	raw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		filepath.Join(schema56ProcessDeathIssuerDirectory, "schema56_migration_manifest"),
		65532,
		32<<10,
	)
	if err != nil {
		t.Fatal("process-death issuer migration manifest refused")
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(raw)
	manifest, err := schema56PostgresExternalAdminPlaneParseMigrationManifestCandidate(raw)
	if err != nil {
		t.Fatal("process-death issuer migration manifest parse refused")
	}
	selectorRaw, err := hex.DecodeString(manifest.SelectorHex)
	if err != nil {
		t.Fatal("process-death issuer selector encoding refused")
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(selectorRaw)
	selector, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(selectorRaw)
	if err != nil || schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil {
		t.Fatal("process-death issuer selector refused")
	}
	return selector
}

func schema56ProcessDeathIssuerDigestCandidate(t *testing.T, name string) [sha256.Size]byte {
	t.Helper()
	raw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		filepath.Join(schema56ProcessDeathIssuerDirectory, name),
		65532,
		66,
	)
	if err != nil {
		t.Fatal("process-death issuer digest file refused")
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(raw)
	digest, err := schema56PostgresExternalAdminPlaneParseRuntimeDigest(raw)
	if err != nil {
		t.Fatal("process-death issuer digest refused")
	}
	return digest
}

func schema56WriteProcessDeathAuthorizationRequestCandidate(
	t *testing.T,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
) {
	schema56WriteProcessDeathAuthorizationRequestAtCandidate(t, request, schema56ProcessDeathRequestFile)
}

func schema56WriteProcessDeathAuthorizationRequestAtCandidate(
	t *testing.T,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	requestFile string,
) {
	t.Helper()
	wire := schema56ProcessDeathAuthorizationRequestWireCandidate{
		Schema:                      "w2cpay.schema56-process-death-authorization-request-probe.v1",
		SelectorSHA256Hex:           hex.EncodeToString(request.selectorSHA256[:]),
		StoppedReceiptSHA256Hex:     hex.EncodeToString(request.stoppedReceiptSHA256[:]),
		ManifestSHA256Hex:           hex.EncodeToString(request.manifestSHA256[:]),
		RequestIDHex:                hex.EncodeToString(request.requestID[:]),
		NonceHex:                    hex.EncodeToString(request.nonce[:]),
		RequesterPrincipalSHA256Hex: hex.EncodeToString(request.requesterPrincipalSHA256[:]),
		RequestedAtUnix:             request.requestedAtUnix,
		ExpiresAtUnix:               request.expiresAtUnix,
		RequestFactsSHA256Hex:       hex.EncodeToString(request.factsSHA256[:]),
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal("process-death request encoding refused")
	}
	partialFile := requestFile + ".partial"
	if _, err := os.Lstat(requestFile); !os.IsNotExist(err) {
		t.Fatal("process-death request final file already exists")
	}
	file, err := os.OpenFile(partialFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal("process-death request protected file create refused")
	}
	partialPresent := true
	defer func() {
		if partialPresent {
			_ = os.Remove(partialFile)
		}
	}()
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		t.Fatal("process-death request protected file write refused")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		t.Fatal("process-death request protected file sync refused")
	}
	if err := file.Close(); err != nil {
		t.Fatal("process-death request protected file close refused")
	}
	if err := os.Rename(partialFile, requestFile); err != nil {
		t.Fatal("process-death request protected file publish refused")
	}
	partialPresent = false
}

func schema56ReadProcessDeathAuthorizationRequestCandidate(
	t *testing.T,
) schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest {
	return schema56ReadProcessDeathAuthorizationRequestAtCandidate(t, schema56ProcessDeathRequestFile)
}

func schema56ReadProcessDeathAuthorizationRequestAtCandidate(
	t *testing.T,
	requestFile string,
) schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest {
	t.Helper()
	raw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		requestFile,
		65532,
		4096,
	)
	if err != nil {
		t.Fatal("process-death request protected file refused")
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(raw)
	var wire schema56ProcessDeathAuthorizationRequestWireCandidate
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&wire) != nil {
		t.Fatal("process-death request decoding refused")
	}
	var trailing any
	canonical, marshalErr := json.Marshal(wire)
	if decoder.Decode(&trailing) != io.EOF || marshalErr != nil || !bytes.Equal(raw, canonical) ||
		wire.Schema != "w2cpay.schema56-process-death-authorization-request-probe.v1" {
		t.Fatal("process-death request canonical encoding refused")
	}
	decode := func(name, value string) [sha256.Size]byte {
		if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
			t.Fatalf("process-death request %s digest encoding refused", name)
		}
		var digest [sha256.Size]byte
		if _, err := hex.Decode(digest[:], []byte(value)); err != nil || digest == ([sha256.Size]byte{}) {
			t.Fatalf("process-death request %s digest refused", name)
		}
		return digest
	}
	request := schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest{
		selectorSHA256:           decode("selector", wire.SelectorSHA256Hex),
		stoppedReceiptSHA256:     decode("stopped receipt", wire.StoppedReceiptSHA256Hex),
		manifestSHA256:           decode("manifest", wire.ManifestSHA256Hex),
		requestID:                decode("request ID", wire.RequestIDHex),
		nonce:                    decode("nonce", wire.NonceHex),
		requesterPrincipalSHA256: decode("requester", wire.RequesterPrincipalSHA256Hex),
		requestedAtUnix:          wire.RequestedAtUnix,
		expiresAtUnix:            wire.ExpiresAtUnix,
		factsSHA256:              decode("request facts", wire.RequestFactsSHA256Hex),
	}
	if schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationRequestShape(
		request, time.Now().UTC(),
	) != nil {
		t.Fatal("process-death request shape refused")
	}
	return request
}
