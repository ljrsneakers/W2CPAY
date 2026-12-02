package migration

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"
)

const schema56PostgresAdminPlanePreMarkerBootstrapTestRelation = "public.schema56_pre_marker_bootstrap_test_only"

type schema56PostgresAdminPlanePreMarkerBootstrapPGTransaction struct {
	transaction *sql.Tx
	truth       schema56PostgresAdminPlaneCrashLiveTruth
	manifest    schema56PostgresAdminPlaneCrashManifest
	stages      int
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPGTransaction) validateSessionAndClean55(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transition schema56PostgresAdminPlaneCrashTransition,
) error {
	if transaction == nil || transaction.transaction == nil || capability.state == nil ||
		capability.state.transitionSHA256 != transition.key.manifestSHA256 {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	var isolation string
	var readOnly bool
	var recovery bool
	var synchronousCommit string
	var rows int
	var version int
	var dirty bool
	if err := transaction.transaction.QueryRowContext(ctx, `
SELECT
  current_setting('transaction_isolation')::text,
  current_setting('transaction_read_only')::boolean,
  pg_catalog.pg_is_in_recovery(),
  current_setting('synchronous_commit')::text,
  count(*)::integer,
  min(version)::integer,
  bool_or(dirty)
FROM public.schema_migrations`).Scan(
		&isolation, &readOnly, &recovery, &synchronousCommit,
		&rows, &version, &dirty,
	); err != nil || isolation != "repeatable read" || readOnly || recovery ||
		synchronousCommit != "on" || rows != 1 || version != 55 || dirty {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPGTransaction) lockCompleteSchema55(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
) error {
	if transaction == nil || transaction.transaction == nil || capability.state == nil {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	_, err := transaction.transaction.ExecContext(
		ctx,
		`LOCK TABLE public.schema_migrations IN ACCESS SHARE MODE`,
	)
	return err
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPGTransaction) auditCompleteSchema55(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	_ schema56PostgresAdminPlaneCrashTransition,
) (schema56PostgresAdminPlaneCrashLiveTruth, error) {
	if transaction == nil || transaction.transaction == nil || capability.state == nil {
		return schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	var markerIsExact bool
	if err := transaction.transaction.QueryRowContext(ctx, `
SELECT count(*) = 1 AND min(version) = 55 AND NOT bool_or(dirty)
FROM public.schema_migrations`).Scan(&markerIsExact); err != nil || !markerIsExact {
		return schema56PostgresAdminPlaneCrashLiveTruth{},
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return transaction.truth, nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPGTransaction) classifyBootstrapPersistence(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	record schema56PostgresAdminPlaneCrashRecord,
) (schema56PostgresAdminPlanePreMarkerBootstrapPersistence, error) {
	if transaction == nil || transaction.transaction == nil || capability.state == nil {
		return 0, errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	var exists bool
	if err := transaction.transaction.QueryRowContext(
		ctx,
		`SELECT pg_catalog.to_regclass($1::text) IS NOT NULL`,
		schema56PostgresAdminPlanePreMarkerBootstrapTestRelation,
	).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists {
		return schema56PostgresAdminPlanePreMarkerBootstrapAbsent, nil
	}
	expected, err := schema56PostgresAdminPlaneMarshalCrashRecord(record, transaction.manifest)
	if err != nil {
		return 0, err
	}
	var count int
	var raw []byte
	if err := transaction.transaction.QueryRowContext(ctx, `
SELECT
  count(*)::integer,
  (SELECT record_raw
     FROM public.schema56_pre_marker_bootstrap_test_only
    ORDER BY singleton
    LIMIT 1)
FROM public.schema56_pre_marker_bootstrap_test_only`).Scan(&count, &raw); err != nil {
		return 0, err
	}
	if count != 1 || !bytes.Equal(raw, expected) {
		return schema56PostgresAdminPlanePreMarkerBootstrapConflict, nil
	}
	return schema56PostgresAdminPlanePreMarkerBootstrapExact, nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPGTransaction) stageExactBootstrapAndStopped55(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	record schema56PostgresAdminPlaneCrashRecord,
) error {
	if transaction == nil || transaction.transaction == nil || capability.state == nil {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	raw, err := schema56PostgresAdminPlaneMarshalCrashRecord(record, transaction.manifest)
	if err != nil {
		return err
	}
	if _, err := transaction.transaction.ExecContext(ctx, `
CREATE TABLE public.schema56_pre_marker_bootstrap_test_only (
  singleton boolean PRIMARY KEY CHECK (singleton),
  record_raw bytea NOT NULL,
  facts_sha256 bytea NOT NULL CHECK (pg_catalog.octet_length(facts_sha256) = 32)
)`); err != nil {
		return err
	}
	if _, err := transaction.transaction.ExecContext(ctx, `
INSERT INTO public.schema56_pre_marker_bootstrap_test_only(singleton, record_raw, facts_sha256)
VALUES (true, $1::bytea, $2::bytea)`, raw, record.factsSHA256[:]); err != nil {
		return err
	}
	transaction.stages++
	return nil
}

func (transaction *schema56PostgresAdminPlanePreMarkerBootstrapPGTransaction) verifyExactBootstrapAndStopped55(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	record schema56PostgresAdminPlaneCrashRecord,
) error {
	if transaction == nil || transaction.transaction == nil || capability.state == nil {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	expected, err := schema56PostgresAdminPlaneMarshalCrashRecord(record, transaction.manifest)
	if err != nil {
		return err
	}
	var count int
	var raw []byte
	var persistence string
	if err := transaction.transaction.QueryRowContext(ctx, `
SELECT
  (SELECT count(*)::integer FROM public.schema56_pre_marker_bootstrap_test_only),
  (SELECT record_raw
     FROM public.schema56_pre_marker_bootstrap_test_only
    ORDER BY singleton
    LIMIT 1),
  (SELECT relation.relpersistence::text
     FROM pg_catalog.pg_class AS relation
     JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
    WHERE namespace.nspname = 'public'
      AND relation.relname = 'schema56_pre_marker_bootstrap_test_only')`).Scan(
		&count, &raw, &persistence,
	); err != nil || count != 1 || persistence != "p" || !bytes.Equal(raw, expected) {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

type schema56PostgresAdminPlanePreMarkerBootstrapPGDriver struct {
	database  *sql.DB
	truth     schema56PostgresAdminPlaneCrashLiveTruth
	manifest  schema56PostgresAdminPlaneCrashManifest
	commit    bool
	ackLost   bool
	lastStage int
}

func (driver *schema56PostgresAdminPlanePreMarkerBootstrapPGDriver) withAtomicPreMarkerBootstrap(
	ctx context.Context,
	_ schema56PostgresAdminPlaneCrashTransition,
	callback func(schema56PostgresAdminPlanePreMarkerBootstrapTransaction) error,
) error {
	transaction, err := driver.database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return err
	}
	adapter := &schema56PostgresAdminPlanePreMarkerBootstrapPGTransaction{
		transaction: transaction, truth: driver.truth, manifest: driver.manifest,
	}
	if err := callback(adapter); err != nil {
		_ = transaction.Rollback()
		return err
	}
	driver.lastStage = adapter.stages
	if !driver.commit {
		_ = transaction.Rollback()
		return errors.New("test-only rollback outcome")
	}
	if err := transaction.Commit(); err != nil {
		return err
	}
	if driver.ackLost {
		return errors.New("test-only commit acknowledgement loss")
	}
	return nil
}

func (driver *schema56PostgresAdminPlanePreMarkerBootstrapPGDriver) resolveFreshPreMarkerBootstrap(
	ctx context.Context,
	_ schema56PostgresAdminPlaneCrashKey,
	_ schema56PostgresAdminPlaneCrashOwner,
) (
	[]schema56PostgresAdminPlaneCrashRecord,
	schema56PostgresAdminPlaneCrashLiveTruth,
	schema56PostgresAdminPlanePreMarkerBootstrapPersistence,
	error,
) {
	transaction, err := driver.database.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0, err
	}
	defer transaction.Rollback()
	var exists bool
	if err := transaction.QueryRowContext(
		ctx,
		`SELECT NOT pg_catalog.pg_is_in_recovery() AND pg_catalog.to_regclass($1::text) IS NOT NULL`,
		schema56PostgresAdminPlanePreMarkerBootstrapTestRelation,
	).Scan(&exists); err != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0, err
	}
	if !exists {
		if err := transaction.Commit(); err != nil {
			return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0, err
		}
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{},
			schema56PostgresAdminPlanePreMarkerBootstrapAbsent, nil
	}
	var raw []byte
	if err := transaction.QueryRowContext(ctx, `
SELECT record_raw FROM public.schema56_pre_marker_bootstrap_test_only WHERE singleton`).Scan(&raw); err != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0, err
	}
	record, err := schema56PostgresAdminPlaneUnmarshalCrashRecord(raw, driver.manifest)
	if err != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0, err
	}
	if err := transaction.Commit(); err != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0, err
	}
	return []schema56PostgresAdminPlaneCrashRecord{record}, driver.truth,
		schema56PostgresAdminPlanePreMarkerBootstrapExact, nil
}

func TestSchema56PostgresAdminPlanePreMarkerBootstrapPG16TransactionMechanics(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.ExecContext(ctx, `DROP TABLE IF EXISTS public.schema56_pre_marker_bootstrap_test_only`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, `UPDATE public.schema_migrations SET version = 55, dirty = false`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_, _ = database.ExecContext(cleanupCtx, `DROP TABLE IF EXISTS public.schema56_pre_marker_bootstrap_test_only`)
		_, _ = database.ExecContext(cleanupCtx, `UPDATE public.schema_migrations SET version = 54, dirty = false`)
	}()

	selector, stopped, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: schema56PostgresAdminPlaneCrashKey{
			selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
			stoppedReceiptSHA256: stopped.factsSHA256,
			manifestSHA256:       manifest.factsSHA256,
		},
		phase: schema56PostgresAdminPlaneDurableStopped55, owner: owner, manifest: manifest,
	}
	rollbackDriver := &schema56PostgresAdminPlanePreMarkerBootstrapPGDriver{
		database: database, truth: truth, manifest: transition.manifest,
	}
	rollbackCandidate := &schema56PostgresAdminPlanePreMarkerBootstrapCandidate{
		driver: rollbackDriver, transition: transition,
	}
	if record, err := rollbackCandidate.apply(ctx); record != (schema56PostgresAdminPlaneCrashRecord{}) || err == nil {
		t.Fatalf("rollback record/error = %#v/%v", record, err)
	}
	var exists bool
	if err := database.QueryRowContext(ctx, `SELECT pg_catalog.to_regclass($1::text) IS NOT NULL`,
		schema56PostgresAdminPlanePreMarkerBootstrapTestRelation).Scan(&exists); err != nil || exists {
		t.Fatalf("rolled-back bootstrap relation exists/error = %v/%v", exists, err)
	}

	commitDriver := &schema56PostgresAdminPlanePreMarkerBootstrapPGDriver{
		database: database, truth: rollbackDriver.truth, manifest: transition.manifest,
		commit: true, ackLost: true,
	}
	commitCandidate := &schema56PostgresAdminPlanePreMarkerBootstrapCandidate{
		driver: commitDriver, transition: transition,
	}
	if record, err := commitCandidate.apply(ctx); err != nil ||
		record.phase != schema56PostgresAdminPlaneDurableStopped55 || commitDriver.lastStage != 1 {
		t.Fatalf("commit record/error/stages = %#v/%v/%d", record, err, commitDriver.lastStage)
	}

	existingDriver := &schema56PostgresAdminPlanePreMarkerBootstrapPGDriver{
		database: database, truth: rollbackDriver.truth, manifest: transition.manifest, commit: true,
	}
	existingCandidate := &schema56PostgresAdminPlanePreMarkerBootstrapCandidate{
		driver: existingDriver, transition: transition,
	}
	if _, err := existingCandidate.apply(ctx); err != nil || existingDriver.lastStage != 0 {
		t.Fatalf("existing error/stages = %v/%d", err, existingDriver.lastStage)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_PRE_MARKER_BOOTSTRAP_TRANSACTION_PG16_OK|1")
}
