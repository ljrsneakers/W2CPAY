package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const exactPaidOwnerOnlyProvisionerRequirementsDomainV1 = "w2cpay.finality-authority.v28-exact-paid-owner-only-provisioner-requirements.v1\x00"

var errExactPaidOwnerOnlyProvisionerUnassignedV1 = errors.New("finality authority exact-paid owner-only provisioner remains unassigned")

var exactPaidOwnerOnlyProvisionerRequirementInventoryV1 = [...]string{
	"candidate-a-effect-consumer-authorities-payload-raw-and-payload-sha256-remain-the-only-physical-binding-candidate-with-manifest-sha256-add4b1953ab277833404d10fb7df81cca708f11c8e4446b629a35d696fe98a40",
	"provisioner-api-is-package-private-owner-only-and-accepts-only-code-owned-business-root-and-effect-locator-inputs",
	"one-pinned-current-primary-session-and-one-serializable-read-write-owner-transaction-own-the-complete-attempt",
	"session-user-database-role-catalog-owner-acl-synchronous-commit-and-timeout-facts-are-revalidated-in-the-same-snapshot",
	"authority-lock-order-starts-with-_lock_creation_v2-then-_lock_admission_consumption_rows_v2-before-the-frozen-global-money-lock-order",
	"effect-payload-fields-are-derived-only-from-sealed-durable-intent-effect-facts-and-code-owned-operation-constants",
	"newExactPaidProtectedInvoiceLocatorV1-receives-only-the-sealed-intent-and-the-same-fresh-locked-invoice-id-and-version",
	"newExactPaidProtectedEffectEnvelopeV1-produces-the-only-canonical-envelope-raw-and-sha256",
	"protected-outbox-identity-and-any-owner-time-are-generated-only-after-all-locks-and-no-mutable-clock-enters-carrier-identity",
	"fresh-provisioning-is-one-exact-insert-with-effect-primary-key-and-separate-intent-and-outbox-unique-keys",
	"existing-carrier-row-is-locked-parsed-rebuilt-and-exactly-compared-before-existing-exact-can-be-returned",
	"missing-or-proven-unsent-allows-only-a-fresh-immutable-attempt-and-any-partial-duplicate-malformed-or-different-binding-refuses",
	"commit-ack-loss-returns-unknown-and-only-a-fresh-invocation-may-resolve-the-permanent-row-without-internal-retry",
	"provisioning-writes-zero-invoice-allocation-history-outbox-hold-workflow-receipt-or-protected-ack-business-facts",
	"carrier-provisioner-row-abi-loader-source-acl-restore-pitr-failover-and-cutover-remain-one-future-reviewed-unit",
}

var exactPaidOwnerOnlyProvisionerRefusalInventoryV1 = [...]string{
	"accept-caller-envelope-locator-raw-sha256-outbox-id-invoice-version-effect-fields-owner-time-sql-or-transaction-handle",
	"accept-caller-schema-table-column-role-function-path-environment-file-clock-or-digest-selection",
	"treat-a-fixture-admin-seed-or-integration-insert-as-the-owner-only-provisioner",
	"use-multiple-sessions-read-committed-a-replica-or-an-unpinned-pool-transaction",
	"derive-a-locator-without-the-fresh-locked-invoice-predecessor-and-sealed-intent",
	"treat-a-self-hashed-or-canonical-envelope-as-business-authority-without-the-complete-owner-lock-trace",
	"upsert-overwrite-update-delete-rebind-or-reuse-different-bytes-for-an-existing-effect-intent-or-outbox",
	"add-a-shadow-carrier-column-relation-locator-envelope-or-digest-truth",
	"let-generic-workflow-dual-parse-unwrap-or-fallback-from-the-binary-exact-paid-envelope",
	"retry-internally-after-commit-may-have-been-sent-or-classify-a-transport-error-as-commit-outcome",
	"invoke-the-legacy-m28-matcher-or-m34-paid-hold-mutator-from-provisioning",
	"write-or-repair-invoice-allocation-history-outbox-hold-receipt-ack-or-other-business-state",
	"implement-a-pg-adapter-loader-facade-migration-role-grant-command-route-or-production-consumer-in-this-gate",
	"change-release-schema-max-or-claim-schema56-authoritative-consumption-workflow-ha-restore-or-h1-closure",
	"treat-requirements-or-candidate-a-propagation-pass-as-production-provisioner-approval",
}

func exactPaidOwnerOnlyProvisionerRequirementsV1() []string {
	return append([]string(nil), exactPaidOwnerOnlyProvisionerRequirementInventoryV1[:]...)
}

func exactPaidOwnerOnlyProvisionerRefusalsV1() []string {
	return append([]string(nil), exactPaidOwnerOnlyProvisionerRefusalInventoryV1[:]...)
}

func exactPaidOwnerOnlyProvisionerRequirementsSHA256V1() string {
	payload, err := json.Marshal([2][]string{
		exactPaidOwnerOnlyProvisionerRequirementsV1(),
		exactPaidOwnerOnlyProvisionerRefusalsV1(),
	})
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(append([]byte(exactPaidOwnerOnlyProvisionerRequirementsDomainV1), payload...))
	return hex.EncodeToString(digest[:])
}

// exactPaidOwnerOnlyProvisionerApprovalV1 remains a hard refusal after the
// package-private state machine and owner-source/carrier row ABIs were added.
// No concrete pinned-primary PostgreSQL transaction adapter, complete lock
// loader, carrier DDL/ACL, migration, runtime role or production route exists.
func exactPaidOwnerOnlyProvisionerApprovalV1() error {
	return errExactPaidOwnerOnlyProvisionerUnassignedV1
}
