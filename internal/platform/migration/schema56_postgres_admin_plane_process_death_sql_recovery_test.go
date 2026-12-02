package migration

import "testing"

func TestSchema56PostgresAdminPlaneProcessDeathSQLRecoveryHoldMatrix(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		phase  schema56PostgresAdminPlaneDurablePhase
		target schema56PostgresAdminPlaneProcessDeathTargetSQLState
		want   schema56PostgresAdminPlaneProcessDeathSQLRecoveryHold
	}{
		{"stopped55 absent", schema56PostgresAdminPlaneDurableStopped55, schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent, schema56PostgresAdminPlaneProcessDeathHoldRetrySchema56FromStopped55RequiresNewAuthorization},
		{"stopped55 exact is inconsistent", schema56PostgresAdminPlaneDurableStopped55, schema56PostgresAdminPlaneProcessDeathTargetSQLExact, schema56PostgresAdminPlaneProcessDeathHoldInconsistent},
		{"dirty56 absent", schema56PostgresAdminPlaneDurableDirty56, schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent, schema56PostgresAdminPlaneProcessDeathHoldReplaySchema56SQLRequiresNewAuthorization},
		{"dirty56 exact", schema56PostgresAdminPlaneDurableDirty56, schema56PostgresAdminPlaneProcessDeathTargetSQLExact, schema56PostgresAdminPlaneProcessDeathHoldRepairClean56MarkerRequiresNewAuthorization},
		{"dirty56 inconsistent", schema56PostgresAdminPlaneDurableDirty56, schema56PostgresAdminPlaneProcessDeathTargetSQLInconsistent, schema56PostgresAdminPlaneProcessDeathHoldInconsistent},
		{"clean56 exact", schema56PostgresAdminPlaneDurableClean56, schema56PostgresAdminPlaneProcessDeathTargetSQLExact, schema56PostgresAdminPlaneProcessDeathHoldClean56PendingSchema57},
		{"clean56 absent is inconsistent", schema56PostgresAdminPlaneDurableClean56, schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent, schema56PostgresAdminPlaneProcessDeathHoldInconsistent},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			hold, err := schema56PostgresAdminPlaneProcessDeathSQLRecoveryHoldForState(
				test.phase, test.target,
			)
			if err != nil || hold != test.want {
				t.Fatalf("hold = %d/%v, want %d", hold, err, test.want)
			}
		})
	}
	if hold, err := schema56PostgresAdminPlaneProcessDeathSQLRecoveryHoldForState(
		schema56PostgresAdminPlaneDurableDirty56, 0,
	); err == nil || hold != 0 {
		t.Fatalf("invalid target state = %d/%v", hold, err)
	}
}

func TestSchema56PostgresAdminPlaneProcessDeathTargetSQLEvidenceIsSealed(t *testing.T) {
	t.Parallel()
	_, _, manifest, _, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	latest := records[len(records)-1]
	observation := schema56PostgresAdminPlaneProcessDeathObservation{
		latestRecord:         latest,
		targetSQLState:       schema56PostgresAdminPlaneProcessDeathTargetSQLExact,
		targetBusinessSHA256: latest.businessSHA256,
	}
	observation.targetCatalogSHA256, _ = schema56PostgresAdminPlaneDecodeSHA256(
		schema56PostgresAdminPlaneTargetCatalogExpectedSHA256,
	)
	observation.targetAuthorizationSHA256, _ = schema56PostgresAdminPlaneDecodeSHA256(
		schema56PostgresAdminPlaneTargetAuthorizationExpectedSHA256,
	)
	if schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneValidateProcessDeathTargetSQLEvidence(observation) != nil {
		t.Fatal("exact target SQL evidence was refused")
	}
	observation.targetCatalogSHA256[0] ^= 0xff
	if schema56PostgresAdminPlaneValidateProcessDeathTargetSQLEvidence(observation) == nil {
		t.Fatal("drifted target SQL evidence was accepted")
	}
	observation.targetSQLState = schema56PostgresAdminPlaneProcessDeathTargetSQLInconsistent
	if schema56PostgresAdminPlaneValidateProcessDeathTargetSQLEvidence(observation) == nil {
		t.Fatal("inconsistent target SQL evidence retained an authority digest")
	}
}
