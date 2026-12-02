package migration

import (
	"crypto/sha256"
	"testing"
	"time"
)

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationBindsExactObservation(t *testing.T) {
	t.Parallel()
	selector, _, manifest, owner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	now := time.Unix(1798761600, 0).UTC()
	tests := []struct {
		name   string
		phase  schema56PostgresAdminPlaneDurablePhase
		target schema56PostgresAdminPlaneProcessDeathTargetSQLState
		action schema56PostgresAdminPlaneProcessDeathSQLAction
	}{
		{"stopped55 run", schema56PostgresAdminPlaneDurableStopped55, schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent, schema56PostgresAdminPlaneProcessDeathSQLActionRunFromStopped55},
		{"dirty56 replay", schema56PostgresAdminPlaneDurableDirty56, schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent, schema56PostgresAdminPlaneProcessDeathSQLActionReplayFromDirty56Absent},
		{"dirty56 marker repair", schema56PostgresAdminPlaneDurableDirty56, schema56PostgresAdminPlaneProcessDeathTargetSQLExact, schema56PostgresAdminPlaneProcessDeathSQLActionRepairCleanMarkerFromDirty56Exact},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			observation := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
				t, manifest, owner, records, test.phase, test.target,
			)
			request, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest(
				selector, manifest, observation, test.action,
				sha256.Sum256([]byte(test.name+"-request")),
				sha256.Sum256([]byte(test.name+"-nonce")),
				sha256.Sum256([]byte(test.name+"-requester")),
				now, now.Add(90*time.Second),
			)
			if err != nil || request.action != test.action ||
				request.observationSHA256 != schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(observation) ||
				schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationRequest(
					request, selector, manifest, observation, now.Add(time.Second),
				) != nil {
				t.Fatalf("request = %#v/%v", request, err)
			}
			wrongAction := schema56PostgresAdminPlaneProcessDeathSQLActionRunFromStopped55
			if wrongAction == test.action {
				wrongAction = schema56PostgresAdminPlaneProcessDeathSQLActionReplayFromDirty56Absent
			}
			if _, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest(
				selector, manifest, observation, wrongAction,
				sha256.Sum256([]byte("wrong-request")), sha256.Sum256([]byte("wrong-nonce")),
				sha256.Sum256([]byte("wrong-requester")), now, now.Add(time.Minute),
			); err == nil {
				t.Fatal("mismatched action was authorized")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionConditionExcludesTransientOwnerEpochOnly(t *testing.T) {
	t.Parallel()
	_, _, manifest, owner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	observation := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, owner, records,
		schema56PostgresAdminPlaneDurableDirty56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
	)
	want := schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(observation)
	newOwner := observation
	newOwner.currentOwner.ownerID = sha256.Sum256([]byte("fresh-owner-after-authorization"))
	newOwner.currentOwner.epoch++
	newOwner.currentOwner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(newOwner.currentOwner)
	if got := schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(newOwner); got != want {
		t.Fatal("transient owner identity changed stable SQL action condition")
	}
	wrongAuthority := newOwner
	wrongAuthority.currentOwner.externalAuthoritySHA = sha256.Sum256([]byte("wrong-external-authority"))
	wrongAuthority.currentOwner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(wrongAuthority.currentOwner)
	if got := schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(wrongAuthority); got == want {
		t.Fatal("external authority change did not change SQL action condition")
	}
	driftedTarget := newOwner
	driftedTarget.targetBusinessSHA256[0] ^= 1
	if got := schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(driftedTarget); got == want {
		t.Fatal("target SQL drift did not change SQL action condition")
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequiresFreshSeparatedApprovals(t *testing.T) {
	t.Parallel()
	selector, _, manifest, owner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	observation := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
		t, manifest, owner, records,
		schema56PostgresAdminPlaneDurableDirty56,
		schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
	)
	now := time.Unix(1798761600, 0).UTC()
	requester := sha256.Sum256([]byte("sql-action-requester"))
	request, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest(
		selector, manifest, observation,
		schema56PostgresAdminPlaneProcessDeathSQLActionRepairCleanMarkerFromDirty56Exact,
		sha256.Sum256([]byte("sql-action-request")),
		sha256.Sum256([]byte("sql-action-nonce")), requester,
		now, now.Add(90*time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	security, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionApproval(
		request, schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutySecurity,
		sha256.Sum256([]byte("sql-action-security")),
		sha256.Sum256([]byte("sql-action-security-evidence")),
		now.Add(time.Second), now.Add(80*time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionApproval(
		request, schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutyOperations,
		sha256.Sum256([]byte("sql-action-operations")),
		sha256.Sum256([]byte("sql-action-operations-evidence")),
		now.Add(2*time.Second), now.Add(80*time.Second),
	)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence(
		request,
		sha256.Sum256([]byte("sql-action-authorization")),
		sha256.Sum256([]byte("sql-action-consumer")),
		security, operations,
		owner.externalAuthoritySHA,
		now.Add(3*time.Second), true,
	)
	if err != nil || schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationEvidence(
		request, evidence, now.Add(4*time.Second),
	) != nil {
		t.Fatalf("evidence = %#v/%v", evidence, err)
	}
	spliced := evidence
	spliced.action = schema56PostgresAdminPlaneProcessDeathSQLActionReplayFromDirty56Absent
	spliced.factsSHA256 = schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidenceSHA256(spliced)
	if schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationEvidence(
		request, spliced, now.Add(4*time.Second),
	) == nil {
		t.Fatal("spliced SQL action evidence was accepted")
	}
	reusedPrincipal := evidence
	reusedPrincipal.consumerPrincipalSHA256 = requester
	reusedPrincipal.operatorSetSHA256 = schema56PostgresAdminPlaneProcessDeathSQLActionOperatorSetSHA256(reusedPrincipal)
	reusedPrincipal.factsSHA256 = schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidenceSHA256(reusedPrincipal)
	if schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationEvidence(
		request, reusedPrincipal, now.Add(4*time.Second),
	) == nil {
		t.Fatal("reused SQL action principal was accepted")
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRefusesNonActionableHolds(t *testing.T) {
	t.Parallel()
	selector, _, manifest, owner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	now := time.Unix(1798761600, 0).UTC()
	for _, fixture := range []struct {
		phase  schema56PostgresAdminPlaneDurablePhase
		target schema56PostgresAdminPlaneProcessDeathTargetSQLState
	}{
		{schema56PostgresAdminPlaneDurableClean56, schema56PostgresAdminPlaneProcessDeathTargetSQLExact},
		{schema56PostgresAdminPlaneDurableDirty56, schema56PostgresAdminPlaneProcessDeathTargetSQLInconsistent},
	} {
		observation := schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
			t, manifest, owner, records, fixture.phase, fixture.target,
		)
		if _, err := schema56PostgresAdminPlaneProcessDeathSQLActionForObservation(observation); err == nil {
			t.Fatal("non-actionable HOLD produced a SQL action")
		}
		if _, err := newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest(
			selector, manifest, observation,
			schema56PostgresAdminPlaneProcessDeathSQLActionRunFromStopped55,
			sha256.Sum256([]byte("non-actionable-request")),
			sha256.Sum256([]byte("non-actionable-nonce")),
			sha256.Sum256([]byte("non-actionable-requester")),
			now, now.Add(time.Minute),
		); err == nil {
			t.Fatal("non-actionable HOLD gained an authorization request")
		}
	}
}

func schema56PostgresAdminPlaneProcessDeathSQLActionObservationFixture(
	t *testing.T,
	manifest schema56PostgresAdminPlaneCrashManifest,
	owner schema56PostgresAdminPlaneCrashOwner,
	records []schema56PostgresAdminPlaneCrashRecord,
	phase schema56PostgresAdminPlaneDurablePhase,
	target schema56PostgresAdminPlaneProcessDeathTargetSQLState,
) schema56PostgresAdminPlaneProcessDeathObservation {
	t.Helper()
	index := int(phase) - 1
	latest := records[index]
	hold, err := schema56PostgresAdminPlaneProcessDeathHoldForMarker(
		phase, latest.markerVersion, latest.markerDirty,
	)
	if err != nil {
		t.Fatal(err)
	}
	recoveryHold, err := schema56PostgresAdminPlaneProcessDeathSQLRecoveryHoldForState(phase, target)
	if err != nil {
		t.Fatal(err)
	}
	observation := schema56PostgresAdminPlaneProcessDeathObservation{
		key: latest.key, hold: hold, phase: phase,
		markerVersion: latest.markerVersion, markerDirty: latest.markerDirty,
		latestRecord: latest, currentOwner: owner,
		chainLength: uint8(phase), admissionClosed: true,
		targetSQLState: target, recoveryHold: recoveryHold,
	}
	if target == schema56PostgresAdminPlaneProcessDeathTargetSQLExact {
		observation.targetCatalogSHA256, _ = schema56PostgresAdminPlaneDecodeSHA256(
			schema56PostgresAdminPlaneTargetCatalogExpectedSHA256,
		)
		observation.targetAuthorizationSHA256, _ = schema56PostgresAdminPlaneDecodeSHA256(
			schema56PostgresAdminPlaneTargetAuthorizationExpectedSHA256,
		)
		observation.targetBusinessSHA256 = latest.businessSHA256
	}
	if schema56PostgresAdminPlaneValidateProcessDeathObservation(observation, manifest) != nil {
		t.Fatal("SQL action observation fixture is invalid")
	}
	return observation
}
