package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"
)

type schema56PostgresAdminPlaneProcessDeathSourceFake struct {
	records        []schema56PostgresAdminPlaneCrashRecord
	markerVersion  uint
	markerDirty    bool
	err            error
	calls          int
	seenKey        schema56PostgresAdminPlaneCrashKey
	seenOwner      schema56PostgresAdminPlaneCrashOwner
	beforeRead     func() error
	targetSQLState schema56PostgresAdminPlaneProcessDeathTargetSQLState
}

func (fake *schema56PostgresAdminPlaneProcessDeathSourceFake) readProcessDeathState(
	_ context.Context,
	key schema56PostgresAdminPlaneCrashKey,
	owner schema56PostgresAdminPlaneCrashOwner,
) (schema56PostgresAdminPlaneProcessDeathReadSnapshot, error) {
	if fake.beforeRead != nil {
		if err := fake.beforeRead(); err != nil {
			return schema56PostgresAdminPlaneProcessDeathReadSnapshot{}, err
		}
	}
	fake.calls++
	fake.seenKey, fake.seenOwner = key, owner
	if fake.err != nil {
		return schema56PostgresAdminPlaneProcessDeathReadSnapshot{}, fake.err
	}
	target := fake.targetSQLState
	if target == 0 && len(fake.records) != 0 {
		switch fake.records[len(fake.records)-1].phase {
		case schema56PostgresAdminPlaneDurableStopped55,
			schema56PostgresAdminPlaneDurableDirty56:
			target = schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent
		case schema56PostgresAdminPlaneDurableClean56:
			target = schema56PostgresAdminPlaneProcessDeathTargetSQLExact
		}
	}
	snapshot := schema56PostgresAdminPlaneProcessDeathReadSnapshot{
		records:       append([]schema56PostgresAdminPlaneCrashRecord(nil), fake.records...),
		markerVersion: fake.markerVersion, markerDirty: fake.markerDirty,
		targetSQLState: target,
	}
	if target == schema56PostgresAdminPlaneProcessDeathTargetSQLExact && len(fake.records) != 0 {
		snapshot.targetCatalogSHA256, _ = schema56PostgresAdminPlaneDecodeSHA256(
			schema56PostgresAdminPlaneTargetCatalogExpectedSHA256,
		)
		snapshot.targetAuthorizationSHA256, _ = schema56PostgresAdminPlaneDecodeSHA256(
			schema56PostgresAdminPlaneTargetAuthorizationExpectedSHA256,
		)
		snapshot.targetBusinessSHA256 = fake.records[len(fake.records)-1].businessSHA256
	}
	return snapshot, nil
}

func TestSchema56PostgresAdminPlaneProcessDeathTakeoverTerminatesBeforeFreshRead(t *testing.T) {
	selector, stopped, manifest, priorOwner, records :=
		schema56PostgresAdminPlaneProcessDeathFixture(t)
	chain, rosterSelector := schema56PostgresAdminPlaneValidStopChain(t, nil)
	roster := chain.controlPlane.identities.all()
	if rosterSelector.controlSessionsSHA256 != selector.controlSessionsSHA256 ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(
			selector, roster,
		) != nil {
		t.Fatal("process-death fixture control roster drifted")
	}
	terminated := false
	source := &schema56PostgresAdminPlaneProcessDeathSourceFake{
		records: records[:1], markerVersion: 55,
		beforeRead: func() error {
			if !terminated {
				return errors.New("fresh read preceded exact termination")
			}
			return nil
		},
	}
	root := schema56PostgresAdminPlaneProcessDeathRoot(
		t, selector, stopped.factsSHA256, manifest,
		priorOwner.externalAuthoritySHA, priorOwner.epoch+1,
	)
	root.terminateCrashControls = func(
		_ context.Context,
		actualSelector schema56PostgresExternalAdminPlaneSelector,
		evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
		actual []postgresControlSessionIdentity,
	) error {
		if actualSelector != selector || evidence.stoppedReceiptSHA256 != stopped.factsSHA256 ||
			schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(actual) != selector.controlSessionsSHA256 {
			return errors.New("termination binding drifted")
		}
		terminated = true
		return nil
	}
	candidate, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
		selector, root, manifest, source,
	)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	request, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest(
		selector, stopped.factsSHA256, manifest,
		sha256.Sum256([]byte("takeover-request")),
		sha256.Sum256([]byte("takeover-nonce")),
		sha256.Sum256([]byte("takeover-requester")),
		now.Add(-time.Second), now.Add(2*time.Minute), roster...,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := candidate.observeStoppedGeneration(
		context.Background(), request,
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathRecovery) {
		t.Fatalf("takeover request crossed read-only observation: %v", err)
	}
	observation, err := candidate.takeOverStoppedGeneration(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !terminated || source.calls != 1 ||
		observation.hold != schema56PostgresAdminPlaneProcessDeathHoldStopped55 {
		t.Fatalf("takeover mismatch: terminated=%t calls=%d observation=%#v", terminated, source.calls, observation)
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathRecoveryClassifiesEveryDurableHold(t *testing.T) {
	selector, stopped, manifest, priorOwner, records :=
		schema56PostgresAdminPlaneProcessDeathFixture(t)
	tests := []struct {
		name    string
		length  int
		version uint
		dirty   bool
		hold    schema56PostgresAdminPlaneProcessDeathHold
	}{
		{"stopped55", 1, 55, false, schema56PostgresAdminPlaneProcessDeathHoldStopped55},
		{"dirty56", 2, 56, true, schema56PostgresAdminPlaneProcessDeathHoldDirty56},
		{"clean56", 3, 56, false, schema56PostgresAdminPlaneProcessDeathHoldClean56},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			source := &schema56PostgresAdminPlaneProcessDeathSourceFake{
				records: records[:test.length], markerVersion: test.version, markerDirty: test.dirty,
			}
			root := schema56PostgresAdminPlaneProcessDeathRoot(
				t, selector, stopped.factsSHA256, manifest,
				priorOwner.externalAuthoritySHA, priorOwner.epoch+1,
			)
			candidate, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
				selector, root, manifest, source,
			)
			if err != nil {
				t.Fatal(err)
			}
			request := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
				t, selector, stopped.factsSHA256, manifest, test.name,
			)
			observation, err := candidate.observeStoppedGeneration(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			if observation.hold != test.hold || observation.phase != records[test.length-1].phase ||
				observation.chainLength != uint8(test.length) || !observation.admissionClosed ||
				observation.markerVersion != test.version || observation.markerDirty != test.dirty ||
				source.calls != 1 || source.seenKey != observation.key ||
				source.seenOwner != observation.currentOwner {
				t.Fatalf("observation/source mismatch: %#v calls=%d", observation, source.calls)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathRecoveryRejectsDriftAndStaleOwner(t *testing.T) {
	selector, stopped, manifest, priorOwner, records :=
		schema56PostgresAdminPlaneProcessDeathFixture(t)
	tests := []struct {
		name    string
		records []schema56PostgresAdminPlaneCrashRecord
		version uint
		dirty   bool
		epoch   uint64
		auth    [sha256.Size]byte
	}{
		{"marker drift", records[:2], 56, false, priorOwner.epoch + 1, priorOwner.externalAuthoritySHA},
		{"stale owner", records[:3], 56, false, priorOwner.epoch - 1, priorOwner.externalAuthoritySHA},
		{"spliced root", records[:3], 56, false, priorOwner.epoch + 1, sha256.Sum256([]byte("other-root"))},
		{"broken chain", append([]schema56PostgresAdminPlaneCrashRecord(nil), records[1:]...), 56, false, priorOwner.epoch + 1, priorOwner.externalAuthoritySHA},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			source := &schema56PostgresAdminPlaneProcessDeathSourceFake{
				records: test.records, markerVersion: test.version, markerDirty: test.dirty,
			}
			root := schema56PostgresAdminPlaneProcessDeathRoot(
				t, selector, stopped.factsSHA256, manifest, test.auth, test.epoch,
			)
			candidate, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
				selector, root, manifest, source,
			)
			if err != nil {
				t.Fatal(err)
			}
			request := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
				t, selector, stopped.factsSHA256, manifest, test.name,
			)
			if _, err := candidate.observeStoppedGeneration(
				context.Background(), request,
			); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathRecovery) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathRecoveryRejectsAmbiguousOwnerCallbacks(t *testing.T) {
	selector, stopped, manifest, owner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	source := &schema56PostgresAdminPlaneProcessDeathSourceFake{
		records: records[:1], markerVersion: 55,
	}
	root := schema56PostgresAdminPlaneProcessDeathRoot(
		t, selector, stopped.factsSHA256, manifest, owner.externalAuthoritySHA, owner.epoch+1,
	)
	original := root.crashOwner
	root.crashOwner = func(
		ctx context.Context,
		selector schema56PostgresExternalAdminPlaneSelector,
		digest [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		if err := original(ctx, selector, digest, callback); err != nil {
			return err
		}
		return original(ctx, selector, digest, callback)
	}
	candidate, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
		selector, root, manifest, source,
	)
	if err != nil {
		t.Fatal(err)
	}
	request := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "ambiguous-owner",
	)
	if _, err := candidate.observeStoppedGeneration(
		context.Background(), request,
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathRecovery) {
		t.Fatalf("error = %v", err)
	}
	if source.calls != 1 {
		t.Fatalf("source calls = %d", source.calls)
	}
}

func schema56PostgresAdminPlaneProcessDeathFixture(t *testing.T) (
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresExternallyLeasedStoppedReceipt,
	schema56PostgresAdminPlaneCrashManifest,
	schema56PostgresAdminPlaneCrashOwner,
	[]schema56PostgresAdminPlaneCrashRecord,
) {
	t.Helper()
	selector, stopped, manifest, owner, stoppedTruth :=
		schema56PostgresAdminPlaneCrashValidFixture(t)
	owner.epoch = 2
	owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(owner)
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		stoppedReceiptSHA256: stopped.factsSHA256,
		manifestSHA256:       manifest.factsSHA256,
	}
	stoppedRecord, err := schema56PostgresAdminPlaneNewCrashRecord(
		schema56PostgresAdminPlaneCrashTransition{
			key: key, phase: schema56PostgresAdminPlaneDurableStopped55,
			owner: owner, manifest: manifest,
		},
		stoppedTruth,
	)
	if err != nil {
		t.Fatal(err)
	}
	dirtyRecord, err := schema56PostgresAdminPlaneNewCrashRecord(
		schema56PostgresAdminPlaneCrashTransition{
			key: key, phase: schema56PostgresAdminPlaneDurableDirty56,
			owner: owner, prior: stoppedRecord, manifest: manifest,
		},
		schema56PostgresAdminPlaneCrashTruthForPhase(
			manifest, stoppedTruth, schema56PostgresAdminPlaneDurableDirty56,
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	cleanRecord, err := schema56PostgresAdminPlaneNewCrashRecord(
		schema56PostgresAdminPlaneCrashTransition{
			key: key, phase: schema56PostgresAdminPlaneDurableClean56,
			owner: owner, prior: dirtyRecord, manifest: manifest,
		},
		schema56PostgresAdminPlaneCrashTruthForPhase(
			manifest, stoppedTruth, schema56PostgresAdminPlaneDurableClean56,
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	return selector, stopped, manifest, owner,
		[]schema56PostgresAdminPlaneCrashRecord{stoppedRecord, dirtyRecord, cleanRecord}
}

func schema56PostgresAdminPlaneProcessDeathRoot(
	t *testing.T,
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
	manifest schema56PostgresAdminPlaneCrashManifest,
	externalAuthoritySHA [sha256.Size]byte,
	epoch uint64,
) *schema56PostgresExternalAdminPlaneRootFake {
	t.Helper()
	var authorizationMu sync.Mutex
	consumed := make(map[[sha256.Size]byte]bool)
	return &schema56PostgresExternalAdminPlaneRootFake{
		processDeathAuthorization: func(
			ctx context.Context,
			request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
			callback func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error,
		) error {
			if request.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(selector) ||
				request.stoppedReceiptSHA256 != stoppedReceiptSHA256 ||
				request.manifestSHA256 != manifest.factsSHA256 {
				return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
			}
			authorizationMu.Lock()
			if consumed[request.requestID] {
				authorizationMu.Unlock()
				return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
			}
			consumed[request.requestID] = true
			authorizationMu.Unlock()
			evidence := schema56PostgresAdminPlaneProcessDeathAuthorizationEvidenceFixture(
				t, request, externalAuthoritySHA, "root",
			)
			return callback(ctx, evidence)
		},
		crashOwner: func(
			ctx context.Context,
			actualSelector schema56PostgresExternalAdminPlaneSelector,
			actualDigest [sha256.Size]byte,
			callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
		) error {
			if actualSelector != selector || actualDigest != stoppedReceiptSHA256 {
				return errSchema56PostgresAdminPlaneProcessDeathRecovery
			}
			evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
				selector, stoppedReceiptSHA256,
				sha256.Sum256([]byte("process-death-current-owner")),
				epoch, externalAuthoritySHA,
			)
			if err != nil {
				return err
			}
			return callback(ctx, evidence)
		},
	}
}

func schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
	t *testing.T,
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
	manifest schema56PostgresAdminPlaneCrashManifest,
	tag string,
) schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest {
	t.Helper()
	now := time.Now()
	request, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest(
		selector,
		stoppedReceiptSHA256,
		manifest,
		sha256.Sum256([]byte("process-death-request:"+tag)),
		sha256.Sum256([]byte("process-death-nonce:"+tag)),
		sha256.Sum256([]byte("process-death-requester:"+tag)),
		now.Add(-time.Second),
		now.Add(2*time.Minute),
	)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func schema56PostgresAdminPlaneProcessDeathAuthorizationEvidenceFixture(
	t *testing.T,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	externalAuthoritySHA [sha256.Size]byte,
	tag string,
) schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence {
	t.Helper()
	approvedAt := time.Unix(int64(request.requestedAtUnix), 0)
	expiresAt := time.Unix(int64(request.expiresAtUnix), 0)
	securityApproval, err := newSchema56PostgresExternalAdminPlaneProcessDeathApproval(
		request,
		schema56PostgresProcessDeathApprovalDutySecurity,
		sha256.Sum256([]byte("process-death-security-approver")),
		sha256.Sum256([]byte("process-death-security-approval:"+tag)),
		approvedAt,
		expiresAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	operationsApproval, err := newSchema56PostgresExternalAdminPlaneProcessDeathApproval(
		request,
		schema56PostgresProcessDeathApprovalDutyOperations,
		sha256.Sum256([]byte("process-death-operations-approver")),
		sha256.Sum256([]byte("process-death-operations-approval:"+tag)),
		approvedAt,
		expiresAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence(
		request,
		sha256.Sum256(append([]byte("process-death-authorization:"), request.requestID[:]...)),
		sha256.Sum256([]byte("process-death-consumer")),
		securityApproval,
		operationsApproval,
		externalAuthoritySHA,
		time.Now(),
		true,
	)
	if err != nil {
		t.Fatal(err)
	}
	return evidence
}
