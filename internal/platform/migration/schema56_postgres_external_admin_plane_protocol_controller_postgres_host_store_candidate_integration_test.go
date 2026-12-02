package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStorePG16(t *testing.T) {
	databaseURL, adminDatabaseURL := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGURLs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	database := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, databaseURL)
	defer database.Close()
	adminDatabase := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, adminDatabaseURL)
	defer adminDatabase.Close()

	var runtimeTable, auditorTable, runtimeAcquire, runtimeInspect, auditorInspect bool
	if err := adminDatabase.QueryRowContext(ctx, `
SELECT
    has_table_privilege('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller.host_authority_v1', 'SELECT,INSERT,UPDATE,DELETE'),
    has_table_privilege('w2cpay_schema56_controller_auditor', 'w2cpay_schema56_controller.host_authority_v1', 'SELECT,INSERT,UPDATE,DELETE'),
    has_function_privilege('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller.host_acquire_change_v1(bytea,bytea,bytea,bigint,bytea,bytea,bigint)', 'EXECUTE'),
    has_function_privilege('w2cpay_schema56_controller_runtime', 'w2cpay_schema56_controller.host_inspect_v1(bytea)', 'EXECUTE'),
    has_function_privilege('w2cpay_schema56_controller_auditor', 'w2cpay_schema56_controller.host_inspect_v1(bytea)', 'EXECUTE')`).Scan(
		&runtimeTable, &auditorTable, &runtimeAcquire, &runtimeInspect, &auditorInspect,
	); err != nil || runtimeTable || auditorTable || !runtimeAcquire || !runtimeInspect || !auditorInspect {
		t.Fatalf("host store ACL=%v/%v/%v/%v/%v err=%v",
			runtimeTable, auditorTable, runtimeAcquire, runtimeInspect, auditorInspect, err)
	}
	if err := database.QueryRowContext(ctx, `
SELECT count(*) FROM w2cpay_schema56_controller.host_authority_v1`).Scan(new(int64)); err == nil {
		t.Fatal("runtime login unexpectedly read the host authority table directly")
	}

	authority := sha256.Sum256([]byte("pg16-controller-host-authority"))
	store, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate(database, authority)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.inspect(ctx); err != nil || found {
		t.Fatalf("initial host authority found/err=%v/%v", found, err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	tokens := []schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate{
		schema56PostgresExternalAdminPlaneProtocolControllerHostPGToken("concurrent-a"),
		schema56PostgresExternalAdminPlaneProtocolControllerHostPGToken("concurrent-b"),
	}
	leases := [][sha256.Size]byte{
		sha256.Sum256([]byte("host-concurrent-lease-a")),
		sha256.Sum256([]byte("host-concurrent-lease-b")),
	}
	results := make(chan error, len(tokens))
	var wait sync.WaitGroup
	for index := range tokens {
		index := index
		wait.Add(1)
		go func() {
			defer wait.Done()
			results <- store.acquireChange(ctx, selector, tokens[index], leases[index])
		}()
	}
	wait.Wait()
	close(results)
	successes := 0
	for result := range results {
		if result == nil {
			successes++
		} else if !errors.Is(result,
			errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) {
			t.Fatal(result)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent durable host winners=%d", successes)
	}
	snapshot, found, err := store.inspect(ctx)
	if err != nil || !found || snapshot.authorityState != "CHANGE_HELD" || snapshot.selector != selector {
		t.Fatalf("change snapshot state/found/err=%s/%v/%v", snapshot.authorityState, found, err)
	}
	winner := 0
	if snapshot.activeLeaseID == leases[1] {
		winner = 1
	} else if snapshot.activeLeaseID != leases[0] {
		t.Fatalf("unexpected winning lease=%x", snapshot.activeLeaseID)
	}
	loser := 1 - winner
	if err := store.releaseChange(ctx, tokens[loser], leases[loser], false); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate,
	) {
		t.Fatalf("losing token released winner=%v", err)
	}
	credential := sha256.Sum256([]byte("host-credential-receipt"))
	hba := sha256.Sum256([]byte("host-hba-receipt"))
	if err := store.recordAdmission(ctx, tokens[winner], leases[winner], credential, hba); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate,
	) {
		t.Fatalf("out-of-order HBA receipt=%v", err)
	}
	if err := store.releaseChange(ctx, tokens[winner], leases[winner], true); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate,
	) {
		t.Fatalf("incomplete normal release=%v", err)
	}
	if err := store.recordCredential(ctx, tokens[winner], leases[winner], credential); err != nil {
		t.Fatal(err)
	}
	if err := store.recordCredential(ctx, tokens[winner], leases[winner], credential); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate,
	) {
		t.Fatalf("credential receipt replay=%v", err)
	}
	if err := store.recordAdmission(ctx, tokens[winner], leases[winner], credential, hba); err != nil {
		t.Fatal(err)
	}
	if err := store.releaseChange(ctx, tokens[winner], leases[winner], true); err != nil {
		t.Fatal(err)
	}

	failStopToken := schema56PostgresExternalAdminPlaneProtocolControllerHostPGToken("fail-stop")
	failStopLease := sha256.Sum256([]byte("host-fail-stop-lease"))
	if err := store.acquireChange(ctx, selector, failStopToken, failStopLease); err != nil {
		t.Fatal(err)
	}
	if err := store.releaseChange(ctx, failStopToken, failStopLease, false); err != nil {
		t.Fatalf("fail-stop release=%v", err)
	}

	crashOneToken := schema56PostgresExternalAdminPlaneProtocolControllerHostPGToken("crash-one")
	crashOneOwner := sha256.Sum256([]byte("host-crash-owner-one"))
	stoppedOne := sha256.Sum256([]byte("host-stopped-one"))
	epoch, err := store.acquireCrash(ctx, selector, crashOneToken, crashOneOwner, stoppedOne)
	if err != nil || epoch != 1 {
		t.Fatalf("first host crash epoch/err=%d/%v", epoch, err)
	}
	if _, err := store.acquireCrash(ctx, selector,
		schema56PostgresExternalAdminPlaneProtocolControllerHostPGToken("same-stopped"),
		sha256.Sum256([]byte("host-crash-owner-same-stopped")), stoppedOne,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate) {
		t.Fatalf("same stopped evidence superseded active crash=%v", err)
	}
	crashTwoToken := schema56PostgresExternalAdminPlaneProtocolControllerHostPGToken("crash-two")
	crashTwoOwner := sha256.Sum256([]byte("host-crash-owner-two"))
	stoppedTwo := sha256.Sum256([]byte("host-stopped-two"))
	epoch, err = store.acquireCrash(ctx, selector, crashTwoToken, crashTwoOwner, stoppedTwo)
	if err != nil || epoch != 2 {
		t.Fatalf("takeover host crash epoch/err=%d/%v", epoch, err)
	}
	if err := store.releaseCrash(ctx, crashOneToken, crashOneOwner); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate,
	) {
		t.Fatalf("stale crash owner released successor=%v", err)
	}
	if err := store.releaseCrash(ctx, crashTwoToken, crashTwoOwner); err != nil {
		t.Fatal(err)
	}
	snapshot, found, err = store.inspect(ctx)
	if err != nil || !found || snapshot.authorityState != "IDLE_CLOSED" || snapshot.lastCrashEpoch != 2 {
		t.Fatalf("final host state/epoch/found/err=%s/%d/%v/%v",
			snapshot.authorityState, snapshot.lastCrashEpoch, found, err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreRestartPG16(t *testing.T) {
	databaseURL, _ := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGURLs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	database := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, databaseURL)
	defer database.Close()
	authority := sha256.Sum256([]byte("pg16-controller-host-authority"))
	store, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate(database, authority)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, found, err := store.inspect(ctx)
	if err != nil || !found || snapshot.authorityState != "IDLE_CLOSED" || snapshot.lastCrashEpoch != 2 {
		t.Fatalf("restart host state/epoch/found/err=%s/%d/%v/%v",
			snapshot.authorityState, snapshot.lastCrashEpoch, found, err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	token := schema56PostgresExternalAdminPlaneProtocolControllerHostPGToken("restart-crash")
	owner := sha256.Sum256([]byte("host-restart-owner"))
	epoch, err := store.acquireCrash(ctx, selector, token, owner,
		sha256.Sum256([]byte("host-stopped-after-restart")))
	if err != nil || epoch != 3 {
		t.Fatalf("restart crash epoch/err=%d/%v", epoch, err)
	}
	if err := store.releaseCrash(ctx, token, owner); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorGuardsEffectPG16(t *testing.T) {
	databaseURL, adminDatabaseURL := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGURLs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	database := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, databaseURL)
	defer database.Close()
	adminDatabase := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, adminDatabaseURL)
	defer adminDatabase.Close()
	authority := sha256.Sum256([]byte("pg16-controller-guarded-host-authority"))
	store, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate(database, authority)
	if err != nil {
		t.Fatal(err)
	}
	actuator := &schema56PostgresExternalAdminPlaneProtocolControllerGuardedHostActuatorPGFake{
		credentialStarted: make(chan struct{}), credentialContinue: make(chan struct{}),
	}
	coordinator, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate(
		store, actuator, authority,
	)
	if err != nil {
		t.Fatal(err)
	}
	// The production runtime LOGIN is deliberately limited to one connection.
	// Use the fixture's admin connection only to model an independently
	// authorized takeover and prove that the row lock closes the effect window.
	takeoverStore, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreCandidate(
		adminDatabase, authority,
	)
	if err != nil {
		t.Fatal(err)
	}
	takeoverCoordinator, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate(
		takeoverStore, actuator, authority,
	)
	if err != nil {
		t.Fatal(err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	changeInterface, err := coordinator.acquireExclusiveChangeLease(ctx, selector)
	if err != nil {
		t.Fatal(err)
	}
	change, ok := changeInterface.(*schema56PostgresExternalAdminPlaneProtocolControllerPostgresHostChangeLeaseCandidate)
	if !ok {
		t.Fatalf("change lease type=%T", changeInterface)
	}
	evidence := change.leaseEvidence()
	credentialResult := make(chan error, 1)
	var credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt
	go func() {
		var effectErr error
		credential, effectErr = change.fenceExactCredentialSet(ctx, selector, evidence)
		credentialResult <- effectErr
	}()
	select {
	case <-actuator.credentialStarted:
	case <-ctx.Done():
		t.Fatal("credential actuator did not start")
	}

	crashResult := make(chan schema56PostgresExternalAdminPlaneProtocolControllerGuardedCrashResultPG, 1)
	stopped := sha256.Sum256([]byte("guarded-host-stopped"))
	go func() {
		crash, crashErr := takeoverCoordinator.acquireExclusiveCrashRecoveryOwner(
			ctx, selector, stopped,
		)
		crashResult <- schema56PostgresExternalAdminPlaneProtocolControllerGuardedCrashResultPG{
			lease: crash, err: crashErr,
		}
	}()
	select {
	case result := <-crashResult:
		t.Fatalf("crash takeover crossed in-flight host effect: %T/%v", result.lease, result.err)
	case <-time.After(150 * time.Millisecond):
	}
	close(actuator.credentialContinue)
	if err := <-credentialResult; err != nil {
		t.Fatal(err)
	}
	result := <-crashResult
	if result.err != nil {
		// A SERIALIZABLE transaction whose snapshot predates the guarded effect
		// is safely refused after the lock wait. Retry explicitly with a fresh
		// transaction; never hide arbitrary ambiguity inside the store.
		result.lease, result.err = takeoverCoordinator.acquireExclusiveCrashRecoveryOwner(
			ctx, selector, stopped,
		)
	}
	if result.err != nil || schema56PostgresExternalAdminPlaneNilInterface(result.lease) {
		t.Fatalf("crash takeover after host effect=%T/%v", result.lease, result.err)
	}
	if _, err := change.closeExactHostAdmission(ctx, selector, evidence, credential); !errors.Is(
		err, errSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostCoordinatorCandidate,
	) {
		t.Fatalf("superseded change token performed HBA effect=%v", err)
	}
	if actuator.hbaCalls != 0 {
		t.Fatalf("superseded change reached HBA actuator calls=%d", actuator.hbaCalls)
	}
	if err := result.lease.releaseMaintainingClosedAdmission(ctx); err != nil {
		t.Fatal(err)
	}
}

type schema56PostgresExternalAdminPlaneProtocolControllerGuardedCrashResultPG struct {
	lease schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate
	err   error
}

type schema56PostgresExternalAdminPlaneProtocolControllerGuardedHostActuatorPGFake struct {
	credentialStarted  chan struct{}
	credentialContinue chan struct{}
	hbaCalls           int
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerGuardedHostActuatorPGFake) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	close(actuator.credentialStarted)
	select {
	case <-actuator.credentialContinue:
	case <-ctx.Done():
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, ctx.Err()
	}
	return schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence), nil
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerGuardedHostActuatorPGFake) closeExactHostAdmission(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	actuator.hbaCalls++
	return schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential), nil
}

func (*schema56PostgresExternalAdminPlaneProtocolControllerGuardedHostActuatorPGFake) closePinnedAdminSessionForLeaseCandidate(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostPGToken(
	label string,
) schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate {
	return schema56PostgresExternalAdminPlaneProtocolControllerHostTokenCandidate{
		raw: sha256.Sum256([]byte("w2cpay-schema56-host-token:" + label)),
	}
}
