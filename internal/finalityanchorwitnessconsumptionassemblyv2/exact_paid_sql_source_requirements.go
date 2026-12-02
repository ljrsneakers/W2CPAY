package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const exactPaidSQLSourceRequirementsDomainV1 = "w2cpay.finality-authority.v28-exact-paid-sql-source-and-atomic-cutover-requirements.v1\x00"

var errExactPaidSQLSourceUnassignedV1 = errors.New("finality authority exact-paid SQL source remains unassigned")

var exactPaidSQLSourceRequirementInventoryV1 = [...]string{
	"sole-facade-exact-regprocedure-two-text-inputs-three-result-columns-fixed-search-path-security-definer-workflow-owner",
	"caller-provides-only-claimed-business-root-and-claimed-effect-id",
	"external-migration-admin-ha-authority-and-runtime-drain-held-through-commit-resolution",
	"authority-first-locks-then-code-owned-global-money-lock-order-and-fresh-owner-revalidation",
	"one-post-lock-owner-clock-and-owner-generated-identities-only",
	"frozen-grouped-plan-constituent-codecs-receipt-and-eight-step-write-order-exact-parity",
	"allocation-transaction-invoice-history-outbox-hold-receipt-and-protected-ack-one-transaction",
	"hold-insert-uses-explicit-pregenerated-hold-and-ack-identities-and-owner-clock",
	"legacy-m28-writer-unusable-through-direct-inherited-membership-and-set-role-paths-before-new-grant",
	"legacy-m34-paid-hold-mutator-replaced-before-new-grant-with-no-on-conflict-fallback",
	"owner-only-facade-installed-and-catalog-verified-while-runtime-execute-remains-zero",
	"deferred-business-catalog-and-acl-assertions-forced-before-final-exact-runtime-grant",
	"exact-replay-returns-permanent-receipt-with-zero-business-mutation",
	"commit-capable-ambiguity-resolves-only-through-a-fresh-facade-invocation",
	"source-hash-catalog-down-restore-failover-and-cutover-reviewed-as-one-schema57-unit",
}

var exactPaidSQLSourceRefusalInventoryV1 = [...]string{
	"copy-or-wrap-the-m28-matcher-as-a-second-writer",
	"leave-the-m34-mutating-trigger-active-or-swallow-its-hold-with-on-conflict",
	"permit-any-dual-writer-or-early-runtime-grant-interval",
	"split-business-mutations-workflow-receipt-or-protected-ack-across-transactions",
	"accept-caller-row-payload-id-version-status-time-digest-sql-callback-or-transaction",
	"add-a-second-facade-or-caller-selected-transition",
	"remove-the-hold-trigger-without-owner-insert-reload-and-deferred-bundle-assertion",
	"use-default-uuid-default-clock-or-more-than-one-owner-clock",
	"treat-row-text-json-text-fixture-hash-or-caller-digest-as-authority",
	"retry-an-ambiguous-commit-inside-the-facade-or-callback",
	"edit-a-released-m28-or-m34-migration",
	"create-register-or-activate-schema56-or-schema57-before-source-review",
	"create-production-role-grant-command-deployment-or-release-ceiling-change",
	"claim-authoritative-consumption-workflow-ha-restore-or-h1-closure",
}

func exactPaidSQLSourceRequirementsV1() []string {
	return append([]string(nil), exactPaidSQLSourceRequirementInventoryV1[:]...)
}

func exactPaidSQLSourceRefusalsV1() []string {
	return append([]string(nil), exactPaidSQLSourceRefusalInventoryV1[:]...)
}

func exactPaidSQLSourceRequirementsSHA256V1() string {
	payload, err := json.Marshal([2][]string{
		exactPaidSQLSourceRequirementsV1(),
		exactPaidSQLSourceRefusalsV1(),
	})
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(append([]byte(exactPaidSQLSourceRequirementsDomainV1), payload...))
	return hex.EncodeToString(digest[:])
}

// exactPaidSQLSourceApprovalV1 deliberately cannot approve a source. The
// inventory above is a review gate, not a caller-populated manifest or a SQL
// implementation. A future reviewed migration must replace this refusal in
// the same change that supplies the source, catalog and cutover evidence.
func exactPaidSQLSourceApprovalV1() error {
	return errExactPaidSQLSourceUnassignedV1
}
