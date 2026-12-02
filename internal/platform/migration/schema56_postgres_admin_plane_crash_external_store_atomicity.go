package migration

import (
	"crypto/sha256"
	"errors"
)

const schema56PostgresAdminPlaneCrashExternalStoreAtomicityDomain = "w2cpay/schema56/admin-plane/crash-external-store-atomicity-requirements/v1"

var errSchema56PostgresAdminPlaneCrashExternalStoreAtomicity = errors.New(
	"schema56 PostgreSQL admin-plane external crash store atomicity is not approved",
)

// These requirements are necessary before an external durable service could
// participate in stopped55. They do not define a bridge or select a driver.
func schema56PostgresAdminPlaneCrashExternalStoreAtomicityRequirements() [16]string {
	return [16]string{
		"single-operation-and-intent-identity",
		"exact-selector-deployment-cluster-and-generation",
		"same-external-root-owner-id-and-monotone-epoch",
		"exact-record-codec-phase-and-predecessor",
		"exact-c1-backend-snapshot-and-business-lock-set",
		"external-namespace-version-and-compare-and-swap-slot",
		"one-atomic-decision-covering-c1-and-external-durability",
		"fresh-current-primary-and-external-resolver-after-every-outcome",
		"exact-both-neither-pg-only-external-only-classification",
		"mixed-state-is-unresolved-and-never-compensated-or-promoted",
		"crash-takeover-and-replay-under-new-same-root-owner",
		"linearizable-failover-backup-pitr-and-restore-floor",
		"bounded-prepare-commit-resolution-and-release",
		"zero-callback-retry-and-zero-duplicate-write-permit",
		"no-caller-selected-endpoint-driver-namespace-or-decision",
		"separate-reviewed-re-admission-after-clean56-only",
	}
}

// Each sequence is a constructive two-truth counterexample without one
// reviewed atomic bridge. None may be treated as a successful Store path.
func schema56PostgresAdminPlaneCrashExternalStoreAtomicityRefusals() [12]string {
	return [12]string{
		"c1-commit-before-external-prepare-crash-yields-pg-only",
		"c1-commit-before-external-commit-crash-yields-pg-only",
		"external-commit-before-c1-prepare-crash-yields-external-only",
		"external-commit-before-c1-commit-crash-yields-external-only",
		"parallel-c1-success-external-failure-yields-pg-only",
		"parallel-external-success-c1-failure-yields-external-only",
		"c1-commit-ack-loss-does-not-prove-neither-or-both",
		"external-commit-ack-loss-does-not-prove-neither-or-both",
		"cancel-or-owner-loss-between-independent-commits-is-mixed",
		"target-restore-without-external-restore-is-mixed",
		"external-restore-without-target-restore-is-mixed",
		"delete-rollback-retry-or-promotion-compensation-is-forbidden",
	}
}

func schema56PostgresAdminPlaneCrashExternalStoreAtomicityRequirementsSHA256() [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneCrashExternalStoreAtomicityDomain)
	for _, requirement := range schema56PostgresAdminPlaneCrashExternalStoreAtomicityRequirements() {
		schema56PostgresAdminPlaneCrashWriteString(hash, requirement)
	}
	for _, refusal := range schema56PostgresAdminPlaneCrashExternalStoreAtomicityRefusals() {
		schema56PostgresAdminPlaneCrashWriteString(hash, refusal)
	}
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneRequireApprovedCrashExternalStoreAtomicity() error {
	return errSchema56PostgresAdminPlaneCrashExternalStoreAtomicity
}
