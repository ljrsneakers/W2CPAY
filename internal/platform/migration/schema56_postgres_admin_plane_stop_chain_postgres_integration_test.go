package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestSchema56PostgresAdminPlaneStopChainComposerPG16 is destructive and
// opt-in. It proves that the fixed, unregistered stop-chain composer can derive
// and execute all four production-source PostgreSQL stage adapters plus the
// code-owned classifier under one live phase capability set. The selector's
// writer-set comparator is produced by a test-only pre-mutation catalog oracle;
// this is whole-chain mechanics evidence, not external-root acceptance or
// production activation.
func TestSchema56PostgresAdminPlaneStopChainComposerPG16(t *testing.T) {
	targetURL := os.Getenv("W2CPAY_SCHEMA56_STOP_CHAIN_TARGET_DATABASE_URL")
	hostAdminURL := os.Getenv("W2CPAY_SCHEMA56_STOP_CHAIN_HOST_ADMIN_DATABASE_URL")
	expectedDatabaseName := os.Getenv("W2CPAY_SCHEMA56_STOP_CHAIN_EXPECTED_DATABASE_NAME")
	expectedDatabaseOIDRaw := os.Getenv("W2CPAY_SCHEMA56_STOP_CHAIN_EXPECTED_DATABASE_OID")
	if targetURL == "" || hostAdminURL == "" || expectedDatabaseName == "" || expectedDatabaseOIDRaw == "" {
		t.Skip("Schema56 stop-chain PostgreSQL fixture is not configured")
	}
	expectedDatabaseOID64, err := strconv.ParseUint(expectedDatabaseOIDRaw, 10, 32)
	if err != nil || expectedDatabaseOID64 == 0 ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(expectedDatabaseName) ||
		!strings.HasPrefix(expectedDatabaseName, "w2cpay_m56_stopchain_") {
		t.Fatal("invalid dedicated Schema56 stop-chain database identity")
	}
	expectedDatabaseOID := uint32(expectedDatabaseOID64)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	fixture := schema56RoleACLPG16PrepareFixture(
		t,
		ctx,
		targetURL,
		expectedDatabaseName,
		expectedDatabaseOID,
		false,
	)
	fixtureTargetURL := targetURL

	protectedPool := schema56DatabaseConnectionFenceOpenPG16Pool(t, ctx, fixtureTargetURL, 2)
	defer protectedPool.Close()
	hostAdminPool := schema56DatabaseConnectionFenceOpenPG16Pool(t, ctx, hostAdminURL, 1)
	defer hostAdminPool.Close()
	outerConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, protectedPool)
	defer outerConn.Close()
	driverConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, protectedPool)
	defer driverConn.Close()
	hostAdminConn := schema56DatabaseConnectionFencePinnedConn(t, ctx, hostAdminPool)
	defer hostAdminConn.Close()
	outer := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t,
		ctx,
		outerConn,
		postgresControlSessionOuterOperationLock,
	)
	driver := schema56DatabaseConnectionFenceConfigureAndReadIdentity(
		t,
		ctx,
		driverConn,
		postgresControlSessionMigrationDriver,
	)
	schema56PostgresClusterBackendDrainConfigureStrictSession(t, ctx, outerConn)
	schema56PostgresClusterBackendDrainConfigureStrictSession(t, ctx, driverConn)
	var configuredHostAdminApplication string
	if err := hostAdminConn.QueryRowContext(
		ctx,
		postgresControlSessionSetApplicationNameSQL,
		"w2cpay/schema56-host-agent-credential-candidate",
		false,
	).Scan(&configuredHostAdminApplication); err != nil ||
		configuredHostAdminApplication != "w2cpay/schema56-host-agent-credential-candidate" {
		t.Fatal("configure retained host-admin session")
	}
	schema56PostgresClusterBackendDrainConfigureStrictSession(t, ctx, hostAdminConn)
	hostAdmin, err := schema56PostgresAdminPlaneStopChainPG16ReadHostAdminIdentity(ctx, hostAdminConn)
	if err != nil {
		t.Fatal("read retained host-admin identity")
	}
	for label, identity := range map[string]postgresControlSessionIdentity{
		"outer":  outer,
		"driver": driver,
	} {
		if identity.DatabaseOID != expectedDatabaseOID ||
			identity.DatabaseName != expectedDatabaseName ||
			identity.ClusterSystemIdentifier != fixture.clusterSystemIdentifier ||
			identity.SessionUser != schema56PostgresExpectedMigrationRole ||
			identity.CurrentUser != schema56PostgresExpectedMigrationRole {
			t.Fatalf("%s is not bound to the dedicated stop-chain fixture", label)
		}
	}

	outerCapability, err := newSchema56ProtectedPostgresControlSessionCapability(
		outer,
		migrationOperationLockKey,
		true,
		func(context.Context) (schema56ProtectedPostgresControlSessionAttestation, error) {
			return schema56ProtectedTestAttestation(outer), nil
		},
		nil,
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	outerCapability.heldAttestationFn = func(context.Context) (
		schema56ProtectedPostgresControlSessionAttestation,
		func(),
		error,
	) {
		return schema56ProtectedTestAttestation(outer), func() {}, nil
	}
	outerCapability.clusterBackendDrainLiveFn = func(
		liveCtx context.Context,
	) (schema56PostgresClusterBackendDrainLiveSession, error) {
		return executeSchema56PostgresClusterBackendDrainLiveCandidate(
			liveCtx,
			postgresControlSessionOuterOperationLock,
			func(queryCtx context.Context, statement string, arguments ...any) postgresIdentityRow {
				return outerConn.QueryRowContext(queryCtx, statement, arguments...)
			},
		)
	}
	migrationCapability, err := newSchema56ProtectedPostgresControlSessionCapability(
		driver,
		migrationOperationLockKey,
		true,
		func(context.Context) (schema56ProtectedPostgresControlSessionAttestation, error) {
			return schema56ProtectedTestAttestation(driver), nil
		},
		func(context.Context, []any) (schema56PostgresTargetBackendDrainObservation, error) {
			return schema56PostgresTargetBackendDrainObservation{}, nil
		},
		func() {},
	)
	if err != nil {
		t.Fatal(err)
	}
	migrationQueryRow := func(
		queryCtx context.Context,
		statement string,
		arguments ...any,
	) postgresIdentityRow {
		return driverConn.QueryRowContext(queryCtx, statement, arguments...)
	}
	migrationCapability.clusterBackendDrainLiveFn = func(
		liveCtx context.Context,
	) (schema56PostgresClusterBackendDrainLiveSession, error) {
		return executeSchema56PostgresClusterBackendDrainLiveCandidate(
			liveCtx,
			postgresControlSessionMigrationDriver,
			migrationQueryRow,
		)
	}
	observeCalls := 0
	migrationCapability.clusterBackendDrainObservationFn = func(
		observeCtx context.Context,
		arguments []any,
	) (schema56PostgresClusterBackendDrainObservation, error) {
		observeCalls++
		return executeSchema56PostgresClusterBackendDrainObservationCandidate(
			observeCtx,
			migrationQueryRow,
			arguments,
		)
	}
	signalCalls := 0
	migrationCapability.clusterBackendDrainSignallingFn = func(
		signalCtx context.Context,
		arguments []any,
	) (schema56PostgresClusterBackendDrainSignalObservation, error) {
		signalCalls++
		return executeSchema56PostgresClusterBackendDrainSignalCandidate(
			signalCtx,
			migrationQueryRow,
			arguments,
		)
	}
	protectedSessions, err := newPostgresControlSessionSet(outer, driver)
	if err != nil {
		t.Fatal(err)
	}
	identityCtx, err := contextWithPostgresControlSessions(ctx, protectedSessions)
	if err != nil {
		t.Fatal(err)
	}
	baseCapabilityCtx, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		identityCtx,
		outerCapability,
		migrationCapability,
	)
	if err != nil {
		t.Fatal(err)
	}

	plane, err := newSchema56PostgresControlPlane(
		baseCapabilityCtx,
		schema56PostgresControlPlaneConfig{
			TargetDatabaseDSN:      fixtureTargetURL,
			ClusterControlDatabase: "postgres",
			ExpectedMigrationRole:  schema56PostgresExpectedMigrationRole,
		},
	)
	if err != nil {
		t.Fatalf("construct production stop-chain control plane: %v", err)
	}
	defer func() {
		if closeErr := plane.Close(); closeErr != nil {
			t.Errorf("close stop-chain control plane: %v", closeErr)
		}
	}()
	controlA := plane.sessions[0]
	controlB := plane.sessions[1]
	clusterControl := plane.sessions[2]
	if controlA == nil || controlB == nil || clusterControl == nil {
		t.Fatal("stop-chain control plane did not own exact C1/C2/K sessions")
	}
	baselineMarker, err := schema56DatabaseConnectionFenceReadMarker(ctx, controlA.connection)
	if err != nil || baselineMarker != fixture.marker || baselineMarker.Version != 55 || baselineMarker.Dirty {
		t.Fatalf("stop-chain baseline marker = %+v error=%v", baselineMarker, err)
	}

	pinnedClassifier, err := newSchema56PostgresAdminPlaneAuthorityPinnedExecutor(plane)
	if err != nil {
		t.Fatal(err)
	}
	classifierOracle, err := newSchema56PostgresAdminPlaneAuthorityClassifierCandidate(pinnedClassifier)
	if err != nil {
		t.Fatal(err)
	}
	oracleObservation, err := pinnedClassifier.DiscoverFreshAuthority(ctx, classifierOracle.plan)
	if err != nil {
		t.Fatalf(
			"read test-only selector writer-set oracle: %v (query_diagnostic=%s)",
			err,
			schema56PostgresAdminPlaneStopChainPG16DiscoveryDiagnostic(ctx, controlA),
		)
	}
	oracleRoleInput := schema56PostgresAdminPlaneAuthorityInputFromObservation(t, oracleObservation)

	controlB.operationMu.Lock()
	rosterObservation, err := schema56PostgresClusterAdmissionFenceScanPostgresCandidate(
		ctx,
		controlB,
		schema56PostgresClusterAdmissionFenceRosterSQL,
	)
	controlB.operationMu.Unlock()
	if err != nil || len(rosterObservation.Rows) != 4 {
		t.Fatalf("read exact stop-chain roster: rows=%d error=%v", len(rosterObservation.Rows), err)
	}
	finalRoster := append([]schema56PostgresClusterAdmissionFenceDatabaseRow(nil), rosterObservation.Rows...)
	for index := range finalRoster {
		finalRoster[index].AllowConnections = false
	}
	var activationGeneration int64
	if err := controlA.connection.QueryRowContext(
		ctx,
		`SELECT generation::bigint
FROM infra.runtime_disposition_v1
WHERE singleton`,
	).Scan(&activationGeneration); err != nil || activationGeneration < 3 {
		t.Fatalf("read Schema55 activation generation: generation=%d error=%v", activationGeneration, err)
	}

	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.clusterSystemID = fixture.clusterSystemIdentifier
	selector.targetDatabaseOID = expectedDatabaseOID
	selector.targetDatabaseName = expectedDatabaseName
	selector.generation = uint64(activationGeneration)
	selector.exactRosterSHA256 = schema56PostgresClusterAdmissionFenceRowsHash(finalRoster)
	selector.aclWriterSetSHA256 = schema56PostgresAdminPlaneAuthorityWriterSetSHA256(oracleRoleInput)
	selector.controlSessionsSHA256 = schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(
		plane.identities.all(),
	)
	lease, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		selector,
		sha256.Sum256([]byte("test-only-stop-chain-exclusive-lease-v1")),
	)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		t.Fatal(err)
	}
	externalAuthority := sha256.Sum256([]byte("test-only-stop-chain-external-authority-v1"))
	var (
		expectedStoppedReceiptSHA256 [sha256.Size]byte
		crashEpoch                   uint64
		consumedAuthorization        [sha256.Size]byte
		continuationCalls            uint32
		continuationValidationOK     bool
		bootstrapErr                 error
		bootstrapAuditDiagnostic     = "not-run"
		passwordNullCalls            uint32
		passwordNullReceipt          schema56PostgresRoleACLFenceReceipt
		passwordNullRequest          schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate
		passwordNullAttestation      schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate
		passwordNullErr              error
	)
	credential := &schema56PostgresExternalAdminPlaneCredentialFencerFake{
		mutate: func(receipt *schema56PostgresExternalAdminPlaneCredentialFenceReceipt) {
			receipt.adminControlSession = hostAdmin
			receipt.adminSessionSHA256 = schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(hostAdmin)
			receipt.factsSHA256 = schema56PostgresExternalAdminPlaneCredentialFenceReceiptSHA256(*receipt)
		},
	}
	root := &schema56PostgresExternalAdminPlaneRootFake{
		with: func(
			leaseCtx context.Context,
			actualSelector schema56PostgresExternalAdminPlaneSelector,
			callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
		) error {
			if actualSelector != selector {
				return errSchema56PostgresExternalAdminPlaneLease
			}
			return callback(leaseCtx, lease)
		},
		credential: credential,
		hba:        &schema56PostgresExternalAdminPlaneHBAFencerFake{},
		passwordNull: func(
			_ context.Context,
			actualSelector schema56PostgresExternalAdminPlaneSelector,
			_ schema56PostgresExternalAdminPlaneLeaseEvidence,
			receipt schema56PostgresRoleACLFenceReceipt,
		) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
			passwordNullCalls++
			passwordNullReceipt = receipt
			passwordNullRequest, passwordNullErr = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
				actualSelector,
				"",
				receipt,
			)
			if passwordNullErr != nil {
				return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, passwordNullErr
			}
			passwordNullAttestation, passwordNullErr = schema56PostgresExternalAdminPlaneValidPasswordNullAttestationForTest(
				actualSelector,
				receipt,
			)
			return passwordNullAttestation, passwordNullErr
		},
		pinnedAdmin: func(
			attestCtx context.Context,
			actualSelector schema56PostgresExternalAdminPlaneSelector,
			actualLease schema56PostgresExternalAdminPlaneLeaseEvidence,
		) (postgresControlSessionIdentity, error) {
			if actualSelector != selector ||
				schema56PostgresExternalAdminPlaneValidateLeaseEvidence(actualSelector, actualLease) != nil {
				return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneLease
			}
			identity, attestErr := schema56PostgresAdminPlaneStopChainPG16ReadHostAdminIdentity(
				attestCtx,
				hostAdminConn,
			)
			if attestErr != nil || identity != hostAdmin {
				return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneLease
			}
			return identity, nil
		},
		crashOwner: func(
			ownerCtx context.Context,
			actualSelector schema56PostgresExternalAdminPlaneSelector,
			stoppedReceiptSHA256 [sha256.Size]byte,
			callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
		) error {
			if actualSelector != selector || expectedStoppedReceiptSHA256 == ([sha256.Size]byte{}) ||
				stoppedReceiptSHA256 != expectedStoppedReceiptSHA256 {
				return errSchema56PostgresExternalAdminPlaneCrashOwner
			}
			crashEpoch++
			evidence, evidenceErr := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
				selector,
				stoppedReceiptSHA256,
				sha256.Sum256([]byte(fmt.Sprintf("test-only-stop-chain-crash-owner-v1:%d", crashEpoch))),
				crashEpoch,
				externalAuthority,
			)
			if evidenceErr != nil {
				return evidenceErr
			}
			return callback(ownerCtx, evidence)
		},
		processDeathAuthorization: func(
			authorizationCtx context.Context,
			request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
			callback func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error,
		) error {
			if request.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(selector) ||
				request.stoppedReceiptSHA256 != expectedStoppedReceiptSHA256 ||
				request.manifestSHA256 != manifest.factsSHA256 ||
				consumedAuthorization != ([sha256.Size]byte{}) {
				return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
			}
			consumedAuthorization = request.requestID
			evidence := schema56PostgresAdminPlaneProcessDeathAuthorizationEvidenceFixture(
				t, request, externalAuthority, "stop-chain-postgres",
			)
			return callback(authorizationCtx, evidence)
		},
	}
	provider, err := newSchema56PostgresExternalAdminPlaneProviderCandidate(
		selector,
		root,
		schema56PostgresAdminPlaneStopChainDependencies{controlPlane: plane},
	)
	if err != nil {
		t.Fatalf("construct fixed PostgreSQL stop-chain composer: %v", err)
	}
	stageTrace := &schema56PostgresAdminPlaneStopChainPG16StageTrace{
		source:             provider.chain.stageSource,
		expectedRosterHash: selector.exactRosterSHA256,
	}
	provider.chain.stageSource = stageTrace
	phaseCtx, revokePhase, err :=
		contextWithSchema56ProtectedPostgresControlSessionPhaseCapabilities(baseCapabilityCtx)
	if err != nil {
		t.Fatal(err)
	}
	defer revokePhase()
	preMarker, err := newSchema56PostgresAdminPlanePreMarkerCoordinator(provider)
	if err != nil {
		t.Fatal(err)
	}
	var stoppedRecord schema56PostgresAdminPlaneCrashRecord
	leasedStopped, err := provider.changeToStoppedAndThen(
		phaseCtx,
		func(
			continuationCtx context.Context,
			actualSelector schema56PostgresExternalAdminPlaneSelector,
			actualLease schema56PostgresExternalAdminPlaneLeaseEvidence,
			stoppedReceipt schema56PostgresExternallyLeasedStoppedReceipt,
		) error {
			continuationCalls++
			if actualSelector != selector || actualLease.factsSHA256 != lease.factsSHA256 ||
				schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stoppedReceipt) != nil {
				return errSchema56PostgresAdminPlanePreMarkerCoordinator
			}
			continuationValidationOK = true
			expectedStoppedReceiptSHA256 = stoppedReceipt.factsSHA256
			bootstrapAuditDiagnostic = schema56PostgresAdminPlaneStopChainPG16BootstrapAuditDiagnostic(
				continuationCtx,
				controlA,
				actualSelector,
				actualLease,
			)
			stoppedRecord, bootstrapErr = preMarker.bootstrapStopped55UnderLease(
				continuationCtx,
				actualSelector,
				actualLease,
				stoppedReceipt,
			)
			return bootstrapErr
		},
	)
	if err != nil {
		diagnostic := "not-run"
		if stageTrace.clusterDrainCalls == 1 && stageTrace.roleACLCalls == 0 {
			diagnostic = schema56PostgresAdminPlaneStopChainPG16ClassifierDiagnostic(
				phaseCtx,
				provider.chain,
				stageTrace,
				lease,
			)
		}
		t.Fatalf(
			"run fixed PostgreSQL stop-chain composer: %v (stage calls connection=%d admission=%d drain=%d pre_role_audit=%d role_acl=%d observe=%d signal=%d; pre_role_error=%v pre_role_diagnostic=%s; continuation calls=%d validation=%v crash_epoch=%d bootstrap=%v audit=%s; admission observe=%v execute=%v resolver_a=%v resolver_k=%v roster_rows_a=%d roster_rows_k=%d expected_roster=%x roster_a=%x roster_k=%x; classifier_diagnostic=%s; password_null_calls=%d password_null_error=%v stopped_diagnostic=%s)",
			err,
			stageTrace.connectionCalls,
			stageTrace.clusterAdmissionCalls,
			stageTrace.clusterDrainCalls,
			stageTrace.preRoleAuditCalls,
			stageTrace.roleACLCalls,
			observeCalls,
			signalCalls,
			stageTrace.preRoleAuditErr,
			stageTrace.preRoleAuditDiagnostic,
			continuationCalls,
			continuationValidationOK,
			crashEpoch,
			bootstrapErr,
			bootstrapAuditDiagnostic,
			stageTrace.admissionObserveErr,
			stageTrace.admissionExecuteErr,
			stageTrace.admissionResolverAErr,
			stageTrace.admissionResolverKErr,
			stageTrace.admissionResolverARows,
			stageTrace.admissionResolverKRows,
			stageTrace.expectedRosterHash,
			stageTrace.admissionResolverAHash,
			stageTrace.admissionResolverKHash,
			diagnostic,
			passwordNullCalls,
			passwordNullErr,
			schema56PostgresAdminPlaneStopChainPG16StoppedDiagnostic(
				selector,
				stageTrace,
				passwordNullReceipt,
				passwordNullRequest,
				passwordNullAttestation,
			),
		)
	}
	if schema56PostgresExternalAdminPlaneValidateStoppedReceipt(leasedStopped) != nil ||
		leasedStopped.factsSHA256 != expectedStoppedReceiptSHA256 ||
		schema56PostgresAdminPlaneValidateCrashRecord(stoppedRecord, manifest) != nil ||
		stoppedRecord.phase != schema56PostgresAdminPlaneDurableStopped55 ||
		stoppedRecord.key.stoppedReceiptSHA256 != leasedStopped.factsSHA256 ||
		crashEpoch != 1 {
		t.Fatal("stop-chain stopped receipt was not durably bootstrapped under the same lease")
	}
	if observeCalls < schema56PostgresClusterBackendDrainZeroRounds || signalCalls != 0 {
		t.Fatalf("cluster drain calls observe=%d signal=%d", observeCalls, signalCalls)
	}
	if stageTrace.roleInput.ClassifierManifestSHA256 == ([sha256.Size]byte{}) ||
		stageTrace.roleInput.ClassifierReceiptSHA256 == ([sha256.Size]byte{}) {
		t.Fatal("composed role/ACL receipt lost classifier binding")
	}

	processDeathSource, err := newSchema56PostgresAdminPlaneProcessDeathPostgresSource(
		pinnedClassifier,
		manifest,
	)
	if err != nil {
		t.Fatal(err)
	}
	processDeathRecovery, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
		selector,
		root,
		manifest,
		processDeathSource,
	)
	if err != nil {
		t.Fatal(err)
	}
	processDeathRequest := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t,
		selector,
		leasedStopped.factsSHA256,
		manifest,
		"stop-chain-postgres-source",
	)
	processDeathObservation, err := processDeathRecovery.observeStoppedGeneration(
		ctx,
		processDeathRequest,
	)
	if err != nil ||
		processDeathObservation.hold != schema56PostgresAdminPlaneProcessDeathHoldStopped55 ||
		processDeathObservation.phase != schema56PostgresAdminPlaneDurableStopped55 ||
		processDeathObservation.markerVersion != 55 || processDeathObservation.markerDirty ||
		processDeathObservation.chainLength != 1 || !processDeathObservation.admissionClosed ||
		processDeathObservation.latestRecord != stoppedRecord ||
		processDeathObservation.latestRecord.owner.epoch != 1 ||
		processDeathObservation.currentOwner.epoch != 2 || crashEpoch != 2 ||
		consumedAuthorization != processDeathRequest.requestID {
		t.Fatalf("stop-chain durable stopped55 process-death observation refused: %#v / %v", processDeathObservation, err)
	}
	if _, replayErr := processDeathRecovery.observeStoppedGeneration(
		ctx,
		processDeathRequest,
	); replayErr == nil || crashEpoch != 2 {
		t.Fatal("stop-chain durable stopped55 process-death authorization replay was not refused")
	}

	finalMarker, err := schema56DatabaseConnectionFenceReadMarker(ctx, controlA.connection)
	if err != nil || finalMarker != baselineMarker || finalMarker.Version != 55 || finalMarker.Dirty {
		t.Fatalf("stop-chain schema marker changed: before=%+v after=%+v error=%v", baselineMarker, finalMarker, err)
	}
	durableInput := schema56PostgresRoleACLFenceInput{
		TargetDatabaseOID:    stageTrace.roleInput.TargetDatabaseOID,
		TargetDatabaseName:   stageTrace.roleInput.TargetDatabaseName,
		MigrationOwner:       stageTrace.roleInput.MigrationOwner,
		IsolatedObjectOwners: stageTrace.roleInput.IsolatedObjectOwners,
		WriterCapabilities:   stageTrace.roleInput.WriterCapabilities,
		WriterLogins:         stageTrace.roleInput.WriterLogins,
		DirectACLGrantees:    stageTrace.roleInput.DirectACLGrantees,
	}
	schema56RoleACLPG16AssertDurableFence(
		t,
		ctx,
		clusterControl.connection,
		durableInput,
	)

	newTargetPool, err := sql.Open("pgx", targetURL)
	if err != nil {
		t.Fatal(err)
	}
	newTargetPool.SetMaxIdleConns(0)
	defer newTargetPool.Close()
	newConnectionCtx, cancelNewConnection := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelNewConnection()
	if err := newTargetPool.PingContext(newConnectionCtx); err == nil {
		t.Fatal("new target connection succeeded after composed stop chain")
	}
	t.Log("SCHEMA56_POSTGRES_STOP_CHAIN_DURABLE_STOPPED55_SOURCE_HOLD_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_STOP_CHAIN_COMPOSER_PG16_RACE_OK|1")
}

func schema56PostgresAdminPlaneStopChainPG16BootstrapAuditDiagnostic(
	ctx context.Context,
	session *schema56OwnedPostgresControlSession,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
) string {
	if ctx == nil || session == nil || session.connection == nil {
		return "setup"
	}
	session.operationMu.Lock()
	defer session.operationMu.Unlock()
	transaction, err := session.connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  false,
	})
	if err != nil {
		return "begin"
	}
	defer transaction.Rollback()
	if _, err := transaction.ExecContext(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapSetSynchronousCommitSQL,
	); err != nil {
		return "synchronous-commit"
	}
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: sha256.Sum256([]byte("test-only-stop-chain-bootstrap-audit-diagnostic-v1")),
		},
	}
	adapter, err := newSchema56PostgresAdminPlaneSchema55SQLAdapter(
		&schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: transaction},
		capability,
	)
	if err != nil {
		return "adapter"
	}
	checks := []struct {
		name string
		run  func() error
	}{
		{"current-primary", func() error {
			_, err := schema56PostgresAdminPlaneAuditExternalCurrentPrimaryBinding(ctx, capability, selector, lease, adapter)
			return err
		}},
		{"restore-manifest", func() error {
			_, err := schema56PostgresAdminPlaneAuditRestoreManifestGenerationEvidence(ctx, capability, adapter)
			return err
		}},
		{"clean-source", func() error {
			_, err := schema56PostgresAdminPlaneAuditCleanSourceCatalog(ctx, capability, adapter)
			return err
		}},
		{"v2-authority", func() error {
			rawRows, err := transaction.QueryContext(
				ctx,
				schema56PostgresAdminPlaneV2AuthoritativeTransferAuditSQL(),
			)
			if err != nil {
				return fmt.Errorf("raw query: %w", err)
			}
			columns, columnsErr := rawRows.Columns()
			if closeErr := rawRows.Close(); closeErr != nil {
				return fmt.Errorf("raw close: %w", closeErr)
			}
			if columnsErr != nil || len(columns) != schema56PostgresAdminPlaneV2AuthoritativeTransferRawWidth {
				return fmt.Errorf("raw columns=%d: %v", len(columns), columnsErr)
			}
			rows, err := adapter.loadV2AuthoritativeTransferRows(
				ctx,
				capability,
				schema56PostgresAdminPlaneV2AuthoritativeTransferAuditSQL(),
			)
			if err != nil {
				return fmt.Errorf("load: %w", err)
			}
			if _, err := schema56PostgresAdminPlaneClassifyV2AuthoritativeTransferRows(rows); err != nil {
				return fmt.Errorf("classify rows=%q: %w", rows, err)
			}
			return nil
		}},
		{"v3-authority", func() error {
			_, err := schema56PostgresAdminPlaneAuditV3Authority(ctx, capability, adapter)
			return err
		}},
		{"competing-authority", func() error {
			_, err := schema56PostgresAdminPlaneAuditCompetingSplitAuthority(ctx, capability, adapter)
			return err
		}},
		{"allocation-ownership", func() error {
			_, err := schema56PostgresAdminPlaneAuditAllocationGlobalOwnership(ctx, capability, adapter)
			return err
		}},
		{"unallocated-authority", func() error {
			_, err := schema56PostgresAdminPlaneAuditUnallocatedPositiveAuthority(ctx, capability, adapter)
			return err
		}},
		{"invoice-funding", func() error {
			_, err := schema56PostgresAdminPlaneAuditInvoiceFundingProjection(ctx, capability, adapter)
			return err
		}},
		{"invoice-history", func() error {
			_, err := schema56PostgresAdminPlaneAuditInvoiceHistoryPaidGeneration(ctx, capability, adapter)
			return err
		}},
		{"paid-outbox", func() error {
			_, err := schema56PostgresAdminPlaneAuditPaidOutboxEffect(ctx, capability, adapter)
			return err
		}},
		{"manual-review", func() error {
			_, err := schema56PostgresAdminPlaneAuditM29ManualReview(ctx, capability, adapter)
			return err
		}},
		{"fulfillment", func() error {
			_, err := schema56PostgresAdminPlaneAuditFulfillmentHoldACK(ctx, capability, adapter)
			return err
		}},
		{"delivery", func() error {
			_, err := schema56PostgresAdminPlaneAuditDeliveryIrreversibility(ctx, capability, adapter)
			return err
		}},
		{"matching-window", func() error {
			_, err := schema56PostgresAdminPlaneAuditImmutableMatchingWindow(ctx, capability, adapter)
			return err
		}},
		{"activation-revocation", func() error {
			_, err := schema56PostgresAdminPlaneAuditActivationRevocationImpact(ctx, capability, adapter)
			return err
		}},
		{"recovery-v2", func() error {
			_, err := schema56PostgresAdminPlaneAuditRecoveryV2Authority(ctx, capability, adapter)
			return err
		}},
	}
	for _, check := range checks {
		if err := check.run(); err != nil {
			return fmt.Sprintf("%s:%v", check.name, err)
		}
	}
	if _, err := schema56PostgresAdminPlaneAuditSchema55RestoreActivation(
		ctx, capability, selector, lease, adapter,
	); err != nil {
		return "composite"
	}
	return "ok"
}

func schema56PostgresAdminPlaneStopChainPG16DiscoveryDiagnostic(
	ctx context.Context,
	session *schema56OwnedPostgresControlSession,
) string {
	if session == nil || session.connection == nil {
		return "missing-session"
	}
	session.operationMu.Lock()
	defer session.operationMu.Unlock()
	transaction, err := session.connection.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true},
	)
	if err != nil {
		return fmt.Sprintf("begin: %v", err)
	}
	defer func() { _ = transaction.Rollback() }()
	for _, query := range schema56PostgresAdminPlaneAuthorityQueries() {
		rows, err := transaction.QueryContext(ctx, query[1])
		if err != nil {
			return fmt.Sprintf("%s: %v", query[0], err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Sprintf("%s close: %v", query[0], err)
		}
	}
	return "no-query-error"
}

func schema56PostgresAdminPlaneStopChainPG16ReadHostAdminIdentity(
	ctx context.Context,
	connection *sql.Conn,
) (postgresControlSessionIdentity, error) {
	if ctx == nil || ctx.Err() != nil || connection == nil {
		return postgresControlSessionIdentity{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	var (
		pidRaw, databaseOIDRaw                    int64
		backendStart                              time.Time
		applicationName, sessionUser, currentUser string
		databaseName, clusterSystemIdentifier     string
	)
	if err := connection.QueryRowContext(ctx, postgresControlSessionIdentitySQL).Scan(
		&pidRaw,
		&backendStart,
		&applicationName,
		&sessionUser,
		&currentUser,
		&databaseOIDRaw,
		&databaseName,
		&clusterSystemIdentifier,
	); err != nil || pidRaw <= 0 || pidRaw > 1<<31-1 ||
		databaseOIDRaw <= 0 || databaseOIDRaw > 1<<32-1 {
		return postgresControlSessionIdentity{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	identity := postgresControlSessionIdentity{
		Name:                    schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate,
		PID:                     int32(pidRaw),
		BackendStart:            backendStart.UTC(),
		ApplicationName:         applicationName,
		SessionUser:             sessionUser,
		CurrentUser:             currentUser,
		DatabaseOID:             uint32(databaseOIDRaw),
		DatabaseName:            databaseName,
		ClusterSystemIdentifier: clusterSystemIdentifier,
	}
	if schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
		identity,
		schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(identity),
		clusterSystemIdentifier,
		uint32(databaseOIDRaw),
		databaseName,
	) != nil {
		return postgresControlSessionIdentity{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	return identity, nil
}

func schema56PostgresAdminPlaneStopChainPG16StoppedDiagnostic(
	selector schema56PostgresExternalAdminPlaneSelector,
	trace *schema56PostgresAdminPlaneStopChainPG16StageTrace,
	roleReceipt schema56PostgresRoleACLFenceReceipt,
	passwordRequest schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
	passwordAttestation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate,
) string {
	if trace == nil {
		return "missing-trace"
	}
	checks := []struct {
		name string
		run  func() error
	}{
		{"connection", func() error { return schema56DatabaseConnectionFenceValidateReceipt(trace.connectionReceipt) }},
		{"cluster", func() error { return schema56PostgresClusterAdmissionFenceValidateReceipt(trace.clusterReceipt) }},
		{"drain", func() error { return schema56PostgresClusterBackendDrainValidateReceipt(trace.clusterDrainReceipt) }},
		{"pre-role", func() error {
			return schema56PostgresAdminPlaneValidatePreRoleSchema55AuditEvidenceShape(trace.preRoleAuditEvidence)
		}},
		{"role", func() error { return schema56PostgresRoleACLFenceValidateReceipt(roleReceipt) }},
		{"password-null", func() error {
			return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
				passwordRequest,
				passwordAttestation,
			)
		}},
	}
	for _, check := range checks {
		if err := check.run(); err != nil {
			return check.name
		}
	}
	evidence := schema56PostgresAdminPlaneStoppedEvidence{
		connectionFence:      trace.connectionReceipt,
		clusterFence:         trace.clusterReceipt,
		clusterDrain:         trace.clusterDrainReceipt,
		preRoleSchema55Audit: trace.preRoleAuditEvidence,
		roleACLFence:         roleReceipt,
		passwordNullRequest:  passwordRequest,
		passwordNull:         passwordAttestation,
	}
	if schema56PostgresAdminPlaneValidateStoppedEvidence(evidence) != nil {
		return "stopped-evidence"
	}
	receipt := schema56PostgresAdminPlaneNewStoppedReceipt(selector.generation, evidence)
	if schema56PostgresAdminPlaneValidateStoppedReceipt(receipt) != nil {
		return "stopped-receipt"
	}
	return "local-stopped-valid"
}

type schema56PostgresAdminPlaneStopChainPG16StageTrace struct {
	source                 schema56PostgresAdminPlaneStopChainStageSource
	connectionCalls        int
	clusterAdmissionCalls  int
	clusterDrainCalls      int
	preRoleAuditCalls      int
	preRoleAuditErr        error
	preRoleAuditDiagnostic string
	roleACLCalls           int
	admissionObserveErr    error
	admissionExecuteErr    error
	admissionResolverAErr  error
	admissionResolverKErr  error
	expectedRosterHash     [sha256.Size]byte
	admissionResolverAHash [sha256.Size]byte
	admissionResolverKHash [sha256.Size]byte
	admissionResolverARows int
	admissionResolverKRows int
	connectionReceipt      schema56DatabaseConnectionFenceReceipt
	clusterReceipt         schema56PostgresClusterAdmissionFenceReceipt
	clusterDrainReceipt    schema56PostgresClusterBackendDrainReceipt
	preRoleAuditEvidence   schema56PostgresAdminPlanePreRoleSchema55AuditEvidence
	roleInput              schema56PostgresRoleACLFenceInput
}

func (trace *schema56PostgresAdminPlaneStopChainPG16StageTrace) connection(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
) (schema56DatabaseConnectionFencePostgresDependenciesCandidate, error) {
	trace.connectionCalls++
	return trace.source.connection(ctx, plane)
}

func (trace *schema56PostgresAdminPlaneStopChainPG16StageTrace) clusterAdmission(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	receipt schema56DatabaseConnectionFenceReceipt,
) (schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate, error) {
	trace.clusterAdmissionCalls++
	trace.connectionReceipt = receipt
	dependencies, err := trace.source.clusterAdmission(ctx, plane, receipt)
	if err != nil {
		return dependencies, err
	}
	dependencies.executor = &schema56PostgresAdminPlaneStopChainPG16AdmissionExecutorTrace{
		delegate: dependencies.executor,
		trace:    trace,
	}
	dependencies.resolverA = &schema56PostgresAdminPlaneStopChainPG16AdmissionResolverTrace{
		delegate: dependencies.resolverA,
		trace:    trace,
		name:     postgresControlSessionPreflightControlA,
	}
	dependencies.resolverK = &schema56PostgresAdminPlaneStopChainPG16AdmissionResolverTrace{
		delegate: dependencies.resolverK,
		trace:    trace,
		name:     postgresControlSessionClusterControl,
	}
	return dependencies, nil
}

func (trace *schema56PostgresAdminPlaneStopChainPG16StageTrace) clusterDrain(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	receipt schema56PostgresClusterAdmissionFenceReceipt,
) (schema56PostgresClusterBackendDrainPostgresDependenciesCandidate, error) {
	trace.clusterDrainCalls++
	trace.clusterReceipt = receipt
	return trace.source.clusterDrain(ctx, plane, receipt)
}

func (trace *schema56PostgresAdminPlaneStopChainPG16StageTrace) preRoleSchema55Audit(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	drain schema56PostgresClusterBackendDrainReceipt,
) (schema56PostgresAdminPlanePreRoleSchema55AuditEvidence, error) {
	trace.preRoleAuditCalls++
	trace.clusterDrainReceipt = drain
	evidence, err := trace.source.preRoleSchema55Audit(ctx, plane, selector, lease, drain)
	trace.preRoleAuditEvidence = evidence
	trace.preRoleAuditErr = err
	if err != nil && plane != nil && plane.sessions[0] != nil {
		trace.preRoleAuditDiagnostic = schema56PostgresAdminPlaneStopChainPG16BootstrapAuditDiagnostic(
			ctx,
			plane.sessions[0],
			selector,
			lease,
		)
	}
	return evidence, err
}

func (trace *schema56PostgresAdminPlaneStopChainPG16StageTrace) roleACL(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	connection schema56DatabaseConnectionFenceReceipt,
	cluster schema56PostgresClusterAdmissionFenceReceipt,
	drain schema56PostgresClusterBackendDrainReceipt,
	classifier schema56PostgresAdminPlaneAuthorityClassifierReceipt,
) (schema56PostgresRoleACLFencePostgresDependenciesCandidate, error) {
	trace.roleACLCalls++
	dependencies, err := trace.source.roleACL(
		ctx, plane, connection, cluster, drain, classifier,
	)
	if err == nil {
		trace.roleInput = dependencies.input
	}
	return dependencies, err
}

type schema56PostgresAdminPlaneStopChainPG16AdmissionExecutorTrace struct {
	delegate schema56PostgresClusterAdmissionFenceExecutor
	trace    *schema56PostgresAdminPlaneStopChainPG16StageTrace
}

func (executor *schema56PostgresAdminPlaneStopChainPG16AdmissionExecutorTrace) ObserveClusterAdmissionFenceReadiness(
	ctx context.Context,
	query string,
) (schema56PostgresClusterAdmissionFenceObservation, error) {
	observation, err := executor.delegate.ObserveClusterAdmissionFenceReadiness(ctx, query)
	executor.trace.admissionObserveErr = err
	return observation, err
}

func (executor *schema56PostgresAdminPlaneStopChainPG16AdmissionExecutorTrace) ExecuteAtomicClusterAdmissionFence(
	ctx context.Context,
	mutation schema56PostgresClusterAdmissionFenceAtomicMutation,
) error {
	err := executor.delegate.ExecuteAtomicClusterAdmissionFence(ctx, mutation)
	executor.trace.admissionExecuteErr = err
	return err
}

type schema56PostgresAdminPlaneStopChainPG16AdmissionResolverTrace struct {
	delegate schema56PostgresClusterAdmissionFenceFreshTruthResolver
	trace    *schema56PostgresAdminPlaneStopChainPG16StageTrace
	name     postgresControlSessionName
}

func (resolver *schema56PostgresAdminPlaneStopChainPG16AdmissionResolverTrace) ResolveFreshClusterAdmissionFenceTruth(
	ctx context.Context,
	plan schema56PostgresClusterAdmissionFenceTruthPlan,
) (schema56PostgresClusterAdmissionFenceObservation, error) {
	observation, err := resolver.delegate.ResolveFreshClusterAdmissionFenceTruth(ctx, plan)
	if resolver.name == postgresControlSessionPreflightControlA {
		resolver.trace.admissionResolverAErr = err
		resolver.trace.admissionResolverARows = len(observation.Rows)
		resolver.trace.admissionResolverAHash = schema56PostgresClusterAdmissionFenceRowsHash(observation.Rows)
	} else {
		resolver.trace.admissionResolverKErr = err
		resolver.trace.admissionResolverKRows = len(observation.Rows)
		resolver.trace.admissionResolverKHash = schema56PostgresClusterAdmissionFenceRowsHash(observation.Rows)
	}
	return observation, err
}

func schema56PostgresAdminPlaneStopChainPG16ClassifierDiagnostic(
	ctx context.Context,
	chain *schema56PostgresAdminPlaneStopChainCandidate,
	trace *schema56PostgresAdminPlaneStopChainPG16StageTrace,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
) string {
	if chain == nil || chain.classifier == nil || trace == nil || trace.source == nil {
		return "incomplete-test-diagnostic"
	}
	dependencies, err := trace.source.clusterDrain(ctx, chain.controlPlane, trace.clusterReceipt)
	if err != nil {
		return "derive-drain: " + err.Error()
	}
	drain, err := schema56PostgresClusterBackendDrainApply(
		ctx,
		dependencies.input,
		dependencies.executor,
	)
	if err != nil {
		return "repeat-drain: " + err.Error()
	}
	observation, observationErr := chain.classifier.executor.DiscoverFreshAuthority(
		ctx,
		chain.classifier.plan,
	)
	if observationErr != nil {
		return "repeat-discovery: " + observationErr.Error()
	}
	memberships := make([][]string, 0, 2)
	for _, row := range observation.LiveRows {
		if len(row) == 9 && row[0] == "authorization-graph" && row[1] == "ROLE_MEMBERSHIP" {
			memberships = append(memberships, append([]string(nil), row...))
		}
	}
	_, err = chain.classifier.classify(
		ctx,
		lease,
		trace.connectionReceipt,
		trace.clusterReceipt,
		drain,
	)
	if err != nil {
		return fmt.Sprintf("%v memberships=%q", err, memberships)
	}
	return "classifier-succeeded"
}
