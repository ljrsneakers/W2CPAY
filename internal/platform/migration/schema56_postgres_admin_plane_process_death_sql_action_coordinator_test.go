package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

type schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationFake struct {
	evidence  schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence
	calls     int
	callbacks int
	duplicate bool
	err       error
}

func (fake *schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationFake) withAuthorizedProcessDeathSQLAction(
	ctx context.Context,
	_ schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	callback func(context.Context, schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence) error,
) error {
	fake.calls++
	if fake.err != nil {
		return fake.err
	}
	fake.callbacks++
	if err := callback(ctx, fake.evidence); err != nil {
		return err
	}
	if fake.duplicate {
		fake.callbacks++
		return callback(ctx, fake.evidence)
	}
	return nil
}

type schema56PostgresAdminPlaneProcessDeathSQLActionExecutorFake struct {
	calls       int
	observation schema56PostgresAdminPlaneProcessDeathObservation
	evidence    schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence
	scope       *schema56PostgresAdminPlaneCrashOwnerScope
	err         error
}

func (fake *schema56PostgresAdminPlaneProcessDeathSQLActionExecutorFake) executeAuthorizedProcessDeathSQLAction(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresAdminPlaneCrashManifest,
	observation schema56PostgresAdminPlaneProcessDeathObservation,
	evidence schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
	scope *schema56PostgresAdminPlaneCrashOwnerScope,
) error {
	if !scope.valid(observation.currentOwner) {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	fake.calls++
	fake.observation, fake.evidence = observation, evidence
	fake.scope = scope
	return fake.err
}

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorReobservesUnderFreshOwnerBeforeExecutor(t *testing.T) {
	selector, stopped, manifest, priorOwner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	original := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, priorOwner, records,
		schema56PostgresAdminPlaneDurableDirty56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
	)
	request := schema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorRequestFixture(
		t, selector, manifest, original, "success",
	)
	authority := &schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationFake{
		evidence: schema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorEvidenceFixture(
			t, request, priorOwner.externalAuthoritySHA, "success",
		),
	}
	source := &schema56PostgresAdminPlaneProcessDeathSourceFake{
		records: records[:2], markerVersion: 56, markerDirty: true,
		targetSQLState: schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
	}
	root := schema56PostgresAdminPlaneProcessDeathRoot(
		t, selector, stopped.factsSHA256, manifest,
		priorOwner.externalAuthoritySHA, priorOwner.epoch+1,
	)
	recovery, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(selector, root, manifest, source)
	if err != nil {
		t.Fatal(err)
	}
	executor := &schema56PostgresAdminPlaneProcessDeathSQLActionExecutorFake{}
	coordinator, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator(recovery, authority, executor)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.execute(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if authority.calls != 1 || authority.callbacks != 1 || source.calls != 1 || executor.calls != 1 ||
		executor.observation.currentOwner.epoch != priorOwner.epoch+1 ||
		executor.observation.currentOwner.ownerID == original.currentOwner.ownerID ||
		schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(executor.observation) != request.observationSHA256 ||
		executor.evidence.factsSHA256 != authority.evidence.factsSHA256 ||
		executor.scope == nil || executor.scope.valid(executor.observation.currentOwner) {
		t.Fatalf("fresh-owner coordination mismatch: auth=%d/%d source=%d executor=%d observation=%#v",
			authority.calls, authority.callbacks, source.calls, executor.calls, executor.observation)
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorRefusesDriftAndDuplicateAuthorizationBeforeExecutor(t *testing.T) {
	for _, test := range []struct {
		name      string
		duplicate bool
		drift     bool
	}{
		{name: "duplicate authorization callback", duplicate: true},
		{name: "target state drift", drift: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			selector, stopped, manifest, priorOwner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
			original := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
				t, manifest, priorOwner, records,
				schema56PostgresAdminPlaneDurableDirty56,
				schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
			)
			request := schema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorRequestFixture(
				t, selector, manifest, original, test.name,
			)
			authority := &schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationFake{
				evidence: schema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorEvidenceFixture(
					t, request, priorOwner.externalAuthoritySHA, test.name,
				),
				duplicate: test.duplicate,
			}
			target := schema56PostgresAdminPlaneProcessDeathTargetSQLExact
			if test.drift {
				target = schema56PostgresAdminPlaneProcessDeathTargetSQLInconsistent
			}
			source := &schema56PostgresAdminPlaneProcessDeathSourceFake{
				records: records[:2], markerVersion: 56, markerDirty: true, targetSQLState: target,
			}
			root := schema56PostgresAdminPlaneProcessDeathRoot(
				t, selector, stopped.factsSHA256, manifest,
				priorOwner.externalAuthoritySHA, priorOwner.epoch+1,
			)
			recovery, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(selector, root, manifest, source)
			if err != nil {
				t.Fatal(err)
			}
			executor := &schema56PostgresAdminPlaneProcessDeathSQLActionExecutorFake{}
			coordinator, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator(recovery, authority, executor)
			if err != nil {
				t.Fatal(err)
			}
			if err := coordinator.execute(context.Background(), request); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator) {
				t.Fatalf("refusal = %v", err)
			}
			if executor.calls != 0 {
				t.Fatalf("refused case invoked executor %d times", executor.calls)
			}
			if test.duplicate && source.calls != 0 {
				t.Fatalf("duplicate authorization crossed fresh read %d times", source.calls)
			}
		})
	}
}

func schema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorRequestFixture(
	t *testing.T,
	selector schema56PostgresExternalAdminPlaneSelector,
	manifest schema56PostgresAdminPlaneCrashManifest,
	observation schema56PostgresAdminPlaneProcessDeathObservation,
	tag string,
) schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	request, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest(
		selector, manifest, observation,
		schema56PostgresAdminPlaneProcessDeathSQLActionRepairCleanMarkerFromDirty56Exact,
		sha256.Sum256([]byte("sql-action-coordinator-request:"+tag)),
		sha256.Sum256([]byte("sql-action-coordinator-nonce:"+tag)),
		sha256.Sum256([]byte("sql-action-coordinator-requester:"+tag)),
		now.Add(-time.Second), now.Add(90*time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func schema56PostgresAdminPlaneProcessDeathSQLActionCoordinatorEvidenceFixture(
	t *testing.T,
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	externalAuthority [sha256.Size]byte,
	tag string,
) schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence {
	t.Helper()
	approvedAt := time.Unix(int64(request.requestedAtUnix), 0)
	expiresAt := time.Unix(int64(request.expiresAtUnix), 0)
	security, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionApproval(
		request, schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutySecurity,
		sha256.Sum256([]byte("sql-action-coordinator-security")),
		sha256.Sum256([]byte("sql-action-coordinator-security-evidence:"+tag)),
		approvedAt, expiresAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionApproval(
		request, schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutyOperations,
		sha256.Sum256([]byte("sql-action-coordinator-operations")),
		sha256.Sum256([]byte("sql-action-coordinator-operations-evidence:"+tag)),
		approvedAt, expiresAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence(
		request, sha256.Sum256([]byte("sql-action-coordinator-authorization:"+tag)),
		sha256.Sum256([]byte("sql-action-coordinator-consumer")),
		security, operations, externalAuthority, time.Now().UTC().Truncate(time.Second), true,
	)
	if err != nil {
		t.Fatal(err)
	}
	return evidence
}
