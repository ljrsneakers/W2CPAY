package migration

import (
	"crypto/sha256"
	"errors"
)

const schema56PostgresAdminPlaneCrashBootstrapTimingDomain = "w2cpay/schema56/admin-plane/crash-bootstrap-timing-requirements/v1"

var errSchema56PostgresAdminPlaneCrashBootstrapTiming = errors.New(
	"schema56 PostgreSQL admin-plane pre-marker bootstrap timing is not approved",
)

// These requirements describe a future separately reviewed pre-marker
// bootstrap. They do not add a migration mode, descriptor, DDL or Store.
func schema56PostgresAdminPlaneCrashBootstrapTimingRequirements() [15]string {
	return [15]string{
		"exact-clean55-base-and-unchanged-repair-bytes",
		"outer-operation-migration-and-external-leases-held",
		"code-owned-source-hash-and-bootstrap-contract",
		"pre-marker-transactional-ddl-and-stopped55-insert-one-c1-commit",
		"complete-schema55-business-snapshot-and-relation-lock-order",
		"persistent-logged-relation-exists-after-bootstrap-commit",
		"fresh-current-primary-bootstrap-commit-resolution",
		"exact-owner-acl-rls-index-constraint-and-codec-contract",
		"same-root-owner-generation-and-selector-binding",
		"clean55-marker-unchanged-through-bootstrap-resolution",
		"idempotent-exact-existing-catalog-and-record-resolution",
		"irreversible-no-down-no-delete-no-authority-restoration",
		"backup-pitr-failover-and-restore-identity-contract",
		"atomic-review-of-bootstrap-source-registry-factory-and-runner",
		"target-migration-remains-separate-and-stopped-safe",
	}
}

func schema56PostgresAdminPlaneCrashBootstrapTimingRefusals() [12]string {
	return [12]string{
		"rewrite-rename-or-append-existing-000055-bytes",
		"create-stopped55-relation-inside-000056-after-dirty-marker",
		"mechanical-000056-bootstrap-then-target57-recurses-stopped-receipt",
		"reclassify-repair55-as-stopped-safe-or-bootstrap",
		"ordinary-migration-mode-bypass-without-pre-marker-proof",
		"ad-hoc-preflight-stop-callback-or-startup-ddl",
		"raw-marker-set-version-force-or-dirty-state-repair",
		"split-review-of-source-hash-descriptor-factory-or-runner",
		"down-delete-truncate-or-compensating-bootstrap-cleanup",
		"caller-environment-file-raw-sql-or-clock-selected-bootstrap",
		"unreviewed-version-renumbering-or-target-semantic-drift",
		"bootstrap-success-without-fresh-current-primary-resolution",
	}
}

func schema56PostgresAdminPlaneCrashBootstrapTimingRequirementsSHA256() [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneCrashBootstrapTimingDomain)
	for _, requirement := range schema56PostgresAdminPlaneCrashBootstrapTimingRequirements() {
		schema56PostgresAdminPlaneCrashWriteString(hash, requirement)
	}
	for _, refusal := range schema56PostgresAdminPlaneCrashBootstrapTimingRefusals() {
		schema56PostgresAdminPlaneCrashWriteString(hash, refusal)
	}
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneRequireApprovedCrashBootstrapTiming() error {
	if schema56PostgresAdminPlaneRequireApprovedCrashPersistencePlacement() != nil ||
		schema56PostgresAdminPlaneRequireApprovedPreMarkerBootstrapSQLSource() != nil {
		return errSchema56PostgresAdminPlaneCrashBootstrapTiming
	}
	return nil
}
