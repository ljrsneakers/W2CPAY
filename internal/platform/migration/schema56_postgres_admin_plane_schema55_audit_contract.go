package migration

import (
	"crypto/sha256"
	"errors"
)

const schema56PostgresAdminPlaneSchema55AuditContractDomain = "w2cpay/schema56/admin-plane/schema55-sql088-audit-contract-candidate/v1"

var errSchema56PostgresAdminPlaneSchema55AuditContract = errors.New(
	"schema56 PostgreSQL admin-plane complete Schema55 audit is not approved",
)

// schema56PostgresAdminPlaneSchema55AuditRequirement is a code-owned review
// inventory. It does not contain SQL and cannot turn caller rows or digests into
// authority. A future transaction-scoped adapter must implement every domain
// from the same locked C1 snapshot before this contract can be approved.
type schema56PostgresAdminPlaneSchema55AuditRequirement struct {
	domain        string
	rawRowABI     string
	canonicalSort string
	refusal       string
}

// The inventory deliberately separates independently drifting facts. Combining
// these domains behind one aggregate count would allow a missing fact in one
// authority graph to be hidden by an extra fact in another.
func schema56PostgresAdminPlaneSchema55AuditRequirements() [14]schema56PostgresAdminPlaneSchema55AuditRequirement {
	return [14]schema56PostgresAdminPlaneSchema55AuditRequirement{
		{
			domain:        "clean55-source-catalog-and-marker",
			rawRowABI:     "schema-version|dirty|migration-up-sha256|migration-down-sha256|catalog-contract-sha256",
			canonicalSort: "singleton",
			refusal:       "missing-extra-dirty-or-source-catalog-drift",
		},
		{
			domain:        "v2-authoritative-transfer",
			rawRowABI:     "network|txid|event-index|asset|destination|amount-atomic|block-identity|receipt-status|confirmation|finality|discovery-authority|evidence-sha256",
			canonicalSort: "network|txid|event-index",
			refusal:       "missing-duplicate-conflicting-or-noncanonical-v2-authority",
		},
		{
			domain:        "v3-provenance-aggregation-promotion-activation",
			rawRowABI:     "network|txid|event-index|provenance|aggregation|promotion|activation|revocation|recovery|evidence-sha256",
			canonicalSort: "network|txid|event-index|provenance",
			refusal:       "partial-spliced-ambiguous-revoked-or-unreconciled-v3-authority",
		},
		{
			domain:        "competing-and-split-authority",
			rawRowABI:     "reservation|invoice|network|txid|event-index|asset|destination|window|authority-version|authority-sha256",
			canonicalSort: "reservation|network|txid|event-index|authority-version",
			refusal:       "same-event-conflict-or-distinct-positive-authority-hidden-from-funding",
		},
		{
			domain:        "allocation-global-ownership",
			rawRowABI:     "allocation|invoice|transaction|event-key|contract-version|sequence|eligibility|amount-atomic|status|evidence-sha256",
			canonicalSort: "invoice|sequence|event-key|allocation",
			refusal:       "missing-duplicate-revoked-unauthorized-contract2-or-cross-invoice-allocation",
		},
		{
			domain:        "unallocated-positive-authority",
			rawRowABI:     "invoice|reservation|network|txid|event-index|authority-version|amount-atomic|window|finality|allocation-count",
			canonicalSort: "invoice|network|txid|event-index|authority-version",
			refusal:       "any-positive-final-authority-without-exact-allocation",
		},
		{
			domain:        "invoice-funding-projection",
			rawRowABI:     "invoice|expected-atomic|confirmed-atomic|received-atomic|allocation-sum|funding-outcome|status|review-required|version",
			canonicalSort: "invoice",
			refusal:       "amount-outcome-status-or-version-not-derived-from-complete-confirmed-sum",
		},
		{
			domain:        "invoice-history-and-paid-generation",
			rawRowABI:     "invoice|history|from-status|to-status|invoice-version|allocation-keyset-sha256|facts-sha256|created-at",
			canonicalSort: "invoice|invoice-version|history",
			refusal:       "missing-extra-rewritten-or-nonmonotone-paid-history-generation",
		},
		{
			domain:        "paid-outbox-and-effect",
			rawRowABI:     "invoice|outbox|event-type|aggregate-version|idempotency-key|payload-sha256|delivery-state|dead-letter|created-at",
			canonicalSort: "invoice|aggregate-version|outbox",
			refusal:       "missing-duplicate-payload-drift-or-second-paid-effect",
		},
		{
			domain:        "m29-finding-and-manual-review",
			rawRowABI:     "invoice|finding|case|authority-event|reason|facts-sha256|history|corrective-outbox|state",
			canonicalSort: "invoice|authority-event|finding",
			refusal:       "required-finding-case-history-or-corrective-effect-missing-or-spliced",
		},
		{
			domain:        "fulfillment-hold-and-ack",
			rawRowABI:     "invoice|hold|ack|state|webhook-event|delivery|deadline|manual-review-at|facts-sha256",
			canonicalSort: "invoice|hold|ack",
			refusal:       "missing-hold-rewritten-ack-or-invalid-hold-delivery-binding",
		},
		{
			domain:        "delivery-irreversibility-and-uncertainty",
			rawRowABI:     "invoice|paid-generation|delivery|attempt|ack|external-action|uncertainty|containment-action|facts-sha256",
			canonicalSort: "invoice|paid-generation|delivery|attempt",
			refusal:       "escaped-effect-without-immutable-uncertainty-and-containment-evidence",
		},
		{
			domain:        "immutable-matching-window",
			rawRowABI:     "invoice|reservation|wallet|asset|destination|opened-at|expires-at|block-time|authority-event|eligibility",
			canonicalSort: "invoice|reservation|authority-event",
			refusal:       "caller-selected-or-drifted-window-asset-destination-or-eligibility",
		},
		{
			domain:        "restore-activation-revocation-and-recovery",
			rawRowABI:     "deployment|cluster|restore-manifest|activation-generation|revocation|recovery|business-fingerprint|authority-fingerprint",
			canonicalSort: "deployment|cluster|activation-generation|restore-manifest",
			refusal:       "restore-activation-revocation-recovery-or-business-fingerprint-drift",
		},
	}
}

func schema56PostgresAdminPlaneSchema55AuditContractRequirements() [12]string {
	return [12]string{
		"one-drained-current-primary-c1-snapshot",
		"repeatable-read-read-write-and-synchronous-commit",
		"published-seventy-relation-global-lock-order",
		"exact-ten-query-authorization-classifier-revalidated-in-same-lifecycle",
		"every-domain-has-code-owned-sql-row-width-null-and-empty-abi",
		"every-raw-row-has-exactly-one-code-owned-semantic-outcome",
		"canonical-length-prefixed-rows-and-domain-separated-digests",
		"missing-extra-duplicate-conflicting-and-spliced-facts-refuse",
		"caller-supplied-sql-rows-digests-clock-or-decision-never-authorize",
		"audit-facts-bind-stopped55-record-before-persistence-classification",
		"fresh-current-primary-resolution-reloads-live-audit-truth",
		"approval-atomic-with-reviewed-sql-adapter-persistence-and-runner",
	}
}

func schema56PostgresAdminPlaneSchema55AuditContractSHA256() [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneSchema55AuditContractDomain)
	for _, requirement := range schema56PostgresAdminPlaneSchema55AuditContractRequirements() {
		schema56PostgresAdminPlaneCrashWriteString(hash, requirement)
	}
	for _, domain := range schema56PostgresAdminPlaneSchema55AuditRequirements() {
		schema56PostgresAdminPlaneCrashWriteString(hash, domain.domain)
		schema56PostgresAdminPlaneCrashWriteString(hash, domain.rawRowABI)
		schema56PostgresAdminPlaneCrashWriteString(hash, domain.canonicalSort)
		schema56PostgresAdminPlaneCrashWriteString(hash, domain.refusal)
	}
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

// This accessor remains unconditionally unresolved. The inventory above is a
// review target, not an executable audit, a stopped55 truth source or approval
// to construct the pre-marker transaction candidate.
func schema56PostgresAdminPlaneRequireApprovedSchema55AuditContract() error {
	return errSchema56PostgresAdminPlaneSchema55AuditContract
}
