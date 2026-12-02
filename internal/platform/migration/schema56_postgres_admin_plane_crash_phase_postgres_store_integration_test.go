package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"
)

type schema56PostgresAdminPlaneCrashPhasePG16Auditor struct {
	base schema56PostgresAdminPlaneCrashLiveTruth
}

func (auditor schema56PostgresAdminPlaneCrashPhasePG16Auditor) auditCrashPhase(
	ctx context.Context,
	transaction *sql.Tx,
	key schema56PostgresAdminPlaneCrashKey,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneCrashPhaseObservation, error) {
	var relationRows int
	if transaction.QueryRowContext(
		ctx,
		`SELECT count(*)::integer FROM w2cpay_migration_admin.admin_plane_crash_records_v1`,
	).Scan(&relationRows) != nil ||
		(relationRows != int(phase)-1 && relationRows != int(phase)) ||
		key.stoppedReceiptSHA256 != auditor.base.stoppedReceiptSHA256 {
		return schema56PostgresAdminPlaneCrashPhaseObservation{},
			errSchema56PostgresAdminPlaneCrashPhasePostgresStore
	}
	return schema56PostgresAdminPlaneCrashPhaseObservation{
		stopStateSHA256:       auditor.base.stopStateSHA256,
		authorizationSHA256:   auditor.base.authorizationSHA256,
		clusterDrainSHA256:    auditor.base.clusterDrainSHA256,
		controlSessionsSHA256: auditor.base.controlSessionsSHA256,
		catalogSHA256:         sha256.Sum256([]byte("pg16-observed-schema56-catalog")),
		businessSHA256:        sha256.Sum256([]byte("pg16-observed-schema56-business")),
	}, nil
}

func TestSchema56PostgresAdminPlaneCrashPhasePostgresStorePG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	cleanup := func(cleanupCtx context.Context) {
		_, _ = database.ExecContext(cleanupCtx, `DROP SCHEMA IF EXISTS w2cpay_migration_admin CASCADE`)
		_, _ = database.ExecContext(cleanupCtx, `UPDATE public.schema_migrations SET version = 54, dirty = false`)
	}
	cleanup(ctx)
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		cleanup(cleanupCtx)
	}()
	if _, err := database.ExecContext(ctx, `UPDATE public.schema_migrations SET version = 55, dirty = false`); err != nil {
		t.Fatal(err)
	}

	selector, stopped, manifest, owner, stoppedTruth := schema56PostgresAdminPlaneCrashValidFixture(t)
	stoppedTransition := schema56PostgresAdminPlaneCrashTransition{
		key: schema56PostgresAdminPlaneCrashKey{
			selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
			stoppedReceiptSHA256: stopped.factsSHA256,
			manifestSHA256:       manifest.factsSHA256,
		},
		phase: schema56PostgresAdminPlaneDurableStopped55,
		owner: owner, manifest: manifest,
	}
	stoppedRecord, err := schema56PostgresAdminPlaneNewCrashRecord(stoppedTransition, stoppedTruth)
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer bootstrap.Rollback()
	if _, err := bootstrap.ExecContext(ctx, `SET LOCAL ROLE w2cpay_owner`); err != nil {
		t.Fatal(err)
	}
	lifetime := schema56PostgresExternalAdminPlaneNewLeaseLifetime()
	defer lifetime.close()
	capabilityState := &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
		transitionSHA256: stoppedTransition.key.manifestSHA256,
	}
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{state: capabilityState}
	adapter := &schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction{
		transaction: bootstrap,
		read:        &schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: bootstrap},
		lease:       schema56PostgresExternalAdminPlaneLeaseEvidence{lifetime: lifetime},
		manifest:    manifest,
		transition:  stoppedTransition,
		capability:  capabilityState,
	}
	if err := adapter.stageExactBootstrapAndStopped55(ctx, capability, stoppedRecord); err != nil {
		t.Fatal(err)
	}
	if _, err := bootstrap.ExecContext(ctx, `RESET ROLE`); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Commit(); err != nil {
		t.Fatal(err)
	}

	executor := schema56PostgresAdminPlaneAuthorityPG16PinnedExecutor(t, ctx, database)
	processDeathSource, err := newSchema56PostgresAdminPlaneProcessDeathPostgresSource(
		executor, manifest,
	)
	if err != nil {
		t.Fatal(err)
	}
	processDeathRoot := schema56PostgresAdminPlaneProcessDeathRoot(
		t, selector, stopped.factsSHA256, manifest, owner.externalAuthoritySHA, owner.epoch+1,
	)
	processDeathRecovery, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
		selector, processDeathRoot, manifest, processDeathSource,
	)
	if err != nil {
		t.Fatal(err)
	}
	stoppedRequest := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "pg16-stopped55",
	)
	stoppedObservation, err := processDeathRecovery.observeStoppedGeneration(ctx, stoppedRequest)
	if err != nil || stoppedObservation.hold != schema56PostgresAdminPlaneProcessDeathHoldStopped55 {
		t.Fatalf("stopped55 process-death observation/error = %#v/%v", stoppedObservation, err)
	}
	phaseExecutor := &schema56PostgresAdminPlaneCommittedPhasePostgresExecutor{
		pinned: executor,
		auditor: schema56PostgresAdminPlaneCrashPhasePG16Auditor{
			base: stoppedTruth,
		},
	}
	if _, err := database.ExecContext(ctx, `UPDATE public.schema_migrations SET version = 56, dirty = true`); err != nil {
		t.Fatal(err)
	}
	dirtyRecord, err := phaseExecutor.persistCommittedPhase(
		ctx,
		stoppedRecord,
		owner,
		manifest,
		schema56PostgresAdminPlaneDurableDirty56,
	)
	if err != nil {
		t.Fatal(err)
	}
	dirtyRequest := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "pg16-dirty56",
	)
	dirtyObservation, err := processDeathRecovery.observeStoppedGeneration(ctx, dirtyRequest)
	if err != nil || dirtyObservation.hold != schema56PostgresAdminPlaneProcessDeathHoldDirty56 {
		t.Fatalf("dirty56 process-death observation/error = %#v/%v", dirtyObservation, err)
	}
	if _, err := database.ExecContext(ctx, `UPDATE public.schema_migrations SET version = 56, dirty = false`); err != nil {
		t.Fatal(err)
	}
	cleanRecord, err := phaseExecutor.persistCommittedPhase(
		ctx,
		dirtyRecord,
		owner,
		manifest,
		schema56PostgresAdminPlaneDurableClean56,
	)
	if err != nil {
		t.Fatal(err)
	}
	cleanRequest := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "pg16-clean56",
	)
	cleanObservation, err := processDeathRecovery.observeStoppedGeneration(ctx, cleanRequest)
	if err != nil || cleanObservation.hold != schema56PostgresAdminPlaneProcessDeathHoldClean56 {
		t.Fatalf("clean56 process-death observation/error = %#v/%v", cleanObservation, err)
	}
	stoppedRaw, err := schema56PostgresAdminPlaneMarshalCrashRecord(stoppedRecord, manifest)
	if err != nil {
		t.Fatal(err)
	}
	conflictingStoppedReceipt := sha256.Sum256([]byte("pg16-conflicting-stopped-receipt"))
	conflictingRecordSHA256 := sha256.Sum256([]byte("pg16-conflicting-record"))
	zeroSHA256 := [sha256.Size]byte{}
	if _, err := database.ExecContext(
		ctx,
		schema56PostgresAdminPlanePreMarkerBootstrapInsertSQL,
		cleanRecord.key.selectorSHA256[:], conflictingStoppedReceipt[:],
		cleanRecord.key.manifestSHA256[:], int16(schema56PostgresAdminPlaneDurableStopped55),
		stoppedRaw, conflictingRecordSHA256[:], zeroSHA256[:],
	); err != nil {
		t.Fatal(err)
	}
	conflictRequest := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "pg16-non-unique",
	)
	if _, err := processDeathRecovery.observeStoppedGeneration(
		ctx, conflictRequest,
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathRecovery) {
		t.Fatalf("non-unique stopped generation error = %v", err)
	}
	if _, err := database.ExecContext(ctx, `
DELETE FROM w2cpay_migration_admin.admin_plane_crash_records_v1
WHERE stopped_receipt_sha256 = $1::bytea`, conflictingStoppedReceipt[:]); err != nil {
		t.Fatal(err)
	}
	scope, err := newSchema56PostgresAdminPlaneCrashOwnerScope(owner)
	if err != nil {
		t.Fatal(err)
	}
	defer scope.close()
	store, err := newSchema56PostgresAdminPlaneCrashPhasePostgresStore(
		executor,
		manifest,
		schema56PostgresAdminPlaneCrashPhasePG16Auditor{base: stoppedTruth},
		scope,
	)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := candidate.resolveCurrent(ctx, cleanRecord.key, owner)
	if err != nil || resolved != cleanRecord || cleanRecord.phase != schema56PostgresAdminPlaneDurableClean56 {
		t.Fatalf("resolved/error = %#v/%v", resolved, err)
	}
	var rows, minPhase, maxPhase int
	if err := database.QueryRowContext(ctx, `
SELECT count(*)::integer, min(phase)::integer, max(phase)::integer
FROM w2cpay_migration_admin.admin_plane_crash_records_v1`).Scan(
		&rows, &minPhase, &maxPhase,
	); err != nil || rows != 3 || minPhase != 1 || maxPhase != 3 {
		t.Fatalf("chain rows/min/max/error = %d/%d/%d/%v", rows, minPhase, maxPhase, err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_CRASH_PHASE_STORE_PG16_OK|3|PROCESS_DEATH_HOLDS=3|NON_UNIQUE_REFUSED=1")
}
