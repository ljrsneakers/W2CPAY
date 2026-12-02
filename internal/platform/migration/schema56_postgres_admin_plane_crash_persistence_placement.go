package migration

import (
	"crypto/sha256"
	"errors"
)

const schema56PostgresAdminPlaneCrashPersistenceRequirementsDomain = "w2cpay/schema56/admin-plane/crash-persistence-requirements/v1"

var errSchema56PostgresAdminPlaneCrashPersistencePlacement = errors.New(
	"schema56 PostgreSQL admin-plane crash persistence placement is not approved",
)

// These requirements describe the authority a future durable Store must
// prove. They intentionally select neither a target-database relation nor an
// external control store.
func schema56PostgresAdminPlaneCrashPersistenceRequirements() [15]string {
	return [15]string{
		"stopped55-committed-while-marker-clean55-before-any-dirty56-write",
		"same-c1-business-transaction-and-complete-schema55-snapshot",
		"fresh-current-primary-transaction-resolves-every-commit-outcome",
		"persistent-wal-backed-crash-and-restart-readable",
		"synchronous-commit-and-no-transport-result-authority",
		"exact-crash-record-and-monotone-chain-codec",
		"one-to-three-record-cardinality-and-append-only-transitions",
		"same-external-root-owner-generation-and-monotone-epoch",
		"reviewed-owner-acl-rls-and-no-runtime-direct-table-authority",
		"backup-pitr-restore-and-failover-ownership-contract",
		"reviewed-pre-dirty-creation-and-upgrade-provenance",
		"fresh-live-admission-authorization-drain-catalog-business-join",
		"exact-selector-manifest-stopped-receipt-and-control-identity-binding",
		"no-caller-environment-file-clock-or-digest-selected-authority",
		"separate-reviewed-re-admission-never-implied-by-clean56",
	}
}

// These placements are known non-authorities. Keeping the refusal inventory
// code-owned prevents a test fixture or future caller from selecting one.
func schema56PostgresAdminPlaneCrashPersistenceRefusals() [10]string {
	return [10]string{
		"created-by-000056-after-stopped55-is-required",
		"modified-existing-000055-or-older-migration",
		"ad-hoc-preflight-or-stop-callback-ddl",
		"temporary-or-unlogged-relation",
		"schema-migrations-or-unrelated-audit-relation",
		"runner-only-shadow-or-copy-table",
		"caller-environment-file-or-raw-sql-selected-location",
		"database-local-row-sequence-or-advisory-lock-owner",
		"unspecified-external-store-or-driver",
		"second-truth-source-without-restore-and-failover-ownership",
	}
}

func schema56PostgresAdminPlaneCrashPersistenceRequirementsSHA256() [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneCrashPersistenceRequirementsDomain)
	for _, requirement := range schema56PostgresAdminPlaneCrashPersistenceRequirements() {
		schema56PostgresAdminPlaneCrashWriteString(hash, requirement)
	}
	for _, refusal := range schema56PostgresAdminPlaneCrashPersistenceRefusals() {
		schema56PostgresAdminPlaneCrashWriteString(hash, refusal)
	}
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

// The only approved placement is the code-owned, pre-marker PostgreSQL source
// whose catalog and stopped55 row are committed atomically on pinned C1.
func schema56PostgresAdminPlaneRequireApprovedCrashPersistencePlacement() error {
	if schema56PostgresAdminPlaneRequireApprovedPreMarkerBootstrapSQLSource() != nil {
		return errSchema56PostgresAdminPlaneCrashPersistencePlacement
	}
	return nil
}
