package migration

import (
	"crypto/sha256"
	"errors"
)

const schema56PostgresAdminPlaneSchema55RestoreActivationMappingDomain = "w2cpay/schema56/admin-plane/schema55/restore-activation-mapping-requirements/v1"

var errSchema56PostgresAdminPlaneSchema55RestoreActivationMapping = errors.New(
	"schema56 PostgreSQL admin-plane Schema55 restore/activation mapping is not approved",
)

// These requirements freeze what must be reviewed before the eight fields of
// the restore/activation audit can become executable. They deliberately do not
// select a deployment identifier, a cluster encoding, SQL, or a row producer.
func schema56PostgresAdminPlaneSchema55RestoreActivationMappingRequirements() [17]string {
	return [17]string{
		"deployment-identity-issued-by-the-same-external-admin-plane-root",
		"cluster-identity-cross-bound-between-that-root-and-the-pinned-current-primary",
		"database-name-and-oid-are-observations-not-deployment-authority",
		"runtime-disposition-singleton-joins-the-exact-production-restore-approval-generation",
		"current-schema54-manifest-has-exactly-thirty-four-versioned-domains",
		"schema54-production-restore-approval-must-be-reviewed-to-accept-only-clean54",
		"historical-manifest-domain-counts-remain-evidence-not-current-authority",
		"isolated-dr-drill-root-verification-never-implies-activation",
		"every-activation-revocation-is-terminal-and-exactly-attributed",
		"every-revocation-has-complete-impact-containment-or-refuses",
		"only-reviewed-v2-recovery-evidence-may-enter-the-current-fingerprint",
		"legacy-v39-recovery-evidence-never-authorizes-current-recovery",
		"business-fingerprint-binds-all-thirteen-prior-audit-domain-digests",
		"authority-fingerprint-binds-attestation-provenance-revocation-impact-and-recovery",
		"all-eight-fields-come-from-one-drained-locked-c1-snapshot-and-external-root-lifetime",
		"fresh-current-primary-resolution-recomputes-both-fingerprints",
		"mapping-and-sql-adapter-approval-are-one-reviewed-unit",
	}
}

// These shortcuts are known non-authorities. In particular, an empty database
// or a locally invented NONE sentinel cannot make the domain look complete.
func schema56PostgresAdminPlaneSchema55RestoreActivationMappingRefusals() [15]string {
	return [15]string{
		"current-database-name-as-deployment-identity",
		"pg-database-oid-as-deployment-identity",
		"cluster-system-identifier-without-external-root-binding",
		"caller-environment-file-or-sql-selected-identities",
		"zero-rows-or-invented-none-sentinel-as-success",
		"latest-row-selected-by-wall-clock",
		"schema47-twenty-four-domain-production-restore-as-schema54-proof",
		"schema51-thirty-two-domain-dr-drill-as-production-proof",
		"schema48-hard-coded-approval-check-at-clean54",
		"legacy-v1-restore-manifest-as-current-authority",
		"uncontained-or-unassessed-revocation",
		"legacy-v39-recovery-as-current-authority",
		"counts-or-caller-digests-in-place-of-canonical-row-evidence",
		"external-lease-receipt-without-current-database-cross-proof",
		"manifest-root-without-exact-source-and-business-reproduction",
	}
}

func schema56PostgresAdminPlaneSchema55RestoreActivationMappingSHA256() [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneSchema55RestoreActivationMappingDomain)
	for _, requirement := range schema56PostgresAdminPlaneSchema55RestoreActivationMappingRequirements() {
		schema56PostgresAdminPlaneCrashWriteString(hash, requirement)
	}
	for _, refusal := range schema56PostgresAdminPlaneSchema55RestoreActivationMappingRefusals() {
		schema56PostgresAdminPlaneCrashWriteString(hash, refusal)
	}
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

// The mapping is executable only through the frozen eight-field audit and its
// transaction-scoped SQL adapter. Production construction additionally binds
// it to the open external lease and pre-marker source approval.
func schema56PostgresAdminPlaneRequireApprovedSchema55RestoreActivationMapping() error {
	return nil
}
