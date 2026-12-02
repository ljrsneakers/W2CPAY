package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const exactPaidLockedFactsPGRowABILoaderRequirementsDomainV1 = "w2cpay.finality-authority.v28-exact-paid-locked-facts-pg-row-abi-loader-requirements.v1\x00"

var errExactPaidLockedFactsPGRowABILoaderUnassignedV1 = errors.New("finality authority exact-paid locked-facts PostgreSQL row ABI and loader remain unassigned")

var exactPaidLockedFactsPGRowABILoaderRequirementInventoryV1 = [...]string{
	"durable-envelope-carrier-physical-identity-ownership-acl-and-provisioner-are-approved-first",
	"one-pinned-current-primary-session-and-one-serializable-owner-transaction-cover-all-observations",
	"sealed-authority-load-precedes-the-code-owned-fourteen-family-money-lock-order",
	"every-query-column-order-type-null-array-time-uuid-and-cardinality-rule-is-code-owned-and-reviewed",
	"executor-returns-only-typed-raw-observations-never-decisions-digests-classifications-or-path-selection",
	"fresh-path-proves-exact-absence-of-the-target-allocation-generation-receipt-and-ack",
	"replay-path-proves-exact-cardinality-of-the-receipt-bound-allocation-generation-receipt-and-ack",
	"current-paid-Invoice-never-reconstructs-the-absent-Invoice-before-row-or-its-historical-digest",
	"mutable-outbox-delivery-attempt-lock-error-and-publication-facts-never-enter-logical-replay-identity",
	"fresh-path-generates-owner-identities-and-one-post-lock-owner-clock-only-after-all-locks",
	"replay-path-generates-no-identity-clock-receipt-ack-or-business-write-plan",
	"session-primary-database-role-catalog-owner-acl-and-carrier-binding-are-revalidated-in-the-same-snapshot",
	"missing-duplicate-extra-unsorted-spliced-stale-revoked-or-ambiguous-observations-fail-closed",
	"loader-errors-cancellation-and-transport-ambiguity-return-zero-authority-and-never-select-a-retry-path",
}

var exactPaidLockedFactsPGRowABILoaderRefusalInventoryV1 = [...]string{
	"implement-or-invoke-a-loader-before-the-durable-carrier-is-approved",
	"use-wildcard-row-projection-row-text-json-text-fixture-baseline-or-learned-column-order",
	"accept-caller-schema-table-query-column-plan-raw-rows-transaction-handle-or-isolation-mode",
	"accept-caller-decision-digest-classification-fresh-flag-replay-flag-owner-time-or-generated-identity",
	"use-multiple-sessions-transactions-snapshots-a-replica-or-a-nonserializable-owner-transaction",
	"skip-reorder-parallelize-or-condition-the-code-owned-authority-and-fourteen-family-lock-order",
	"lock-only-existing-rows-and-claim-phantom-safe-absence-without-reviewed-range-or-advisory-protection",
	"reconstruct-Invoice-before-from-current-paid-state-or-use-current-row-text-as-history",
	"include-mutable-delivery-state-in-the-permanent-receipt-or-replay-key-set",
	"let-the-loader-write-commit-retry-callback-generate-identities-or-take-an-owner-clock",
	"export-a-caller-owned-raw-observation-loader-plan-or-transaction-capability",
	"create-a-pg-adapter-sql-source-migration-role-command-or-production-consumer-in-this-gate",
	"claim-row-abi-loader-carrier-authoritative-consumption-workflow-ha-restore-or-h1-closure",
}

func exactPaidLockedFactsPGRowABILoaderRequirementsV1() []string {
	return append([]string(nil), exactPaidLockedFactsPGRowABILoaderRequirementInventoryV1[:]...)
}

func exactPaidLockedFactsPGRowABILoaderRefusalsV1() []string {
	return append([]string(nil), exactPaidLockedFactsPGRowABILoaderRefusalInventoryV1[:]...)
}

func exactPaidLockedFactsPGRowABILoaderRequirementsSHA256V1() string {
	payload, err := json.Marshal([2][]string{
		exactPaidLockedFactsPGRowABILoaderRequirementsV1(),
		exactPaidLockedFactsPGRowABILoaderRefusalsV1(),
	})
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(append([]byte(exactPaidLockedFactsPGRowABILoaderRequirementsDomainV1), payload...))
	return hex.EncodeToString(digest[:])
}

// exactPaidLockedFactsPGRowABILoaderApprovalV1 remains a hard refusal. The
// owner-source and carrier slices now have fixed scan types and queries, but
// the complete fourteen-family transaction loader, absence/replay proof and
// pinned-current-primary adapter are still unassigned.
func exactPaidLockedFactsPGRowABILoaderApprovalV1() error {
	return errExactPaidLockedFactsPGRowABILoaderUnassignedV1
}
