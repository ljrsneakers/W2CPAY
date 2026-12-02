package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const exactPaidProtectedEffectEnvelopeCarrierRequirementsDomainV1 = "w2cpay.finality-authority.v28-exact-paid-protected-effect-envelope-carrier-requirements.v1\x00"

var errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1 = errors.New("finality authority exact-paid protected effect-envelope durable carrier remains unassigned")

var exactPaidProtectedEffectEnvelopeCarrierRequirementInventoryV1 = [...]string{
	"canonical-outer-envelope-raw-is-the-sole-durable-protected-consumer-payload",
	"outer-envelope-sha256-equals-stored-consumption-outbox-payload-sha256",
	"stored-consumption-outcome-covers-the-exact-outbox-raw-and-sha256",
	"consumed-fence-covers-the-exact-stored-consumption-outcome-sha256",
	"business-root-effect-intent-record-outcome-and-fence-form-one-exact-chain",
	"locator-is-derived-only-by-the-durable-owner-from-the-same-locked-Invoice-predecessor",
	"locator-intent-invoice-and-version-equal-the-sealed-chain-and-locked-pre-state",
	"effect-intent-protected-outbox-and-envelope-have-exact-one-immutable-cardinality",
	"fresh-and-replay-paths-read-the-same-immutable-carrier-bytes",
	"generic-effect-payload-target-and-version-fields-never-substitute-for-the-envelope-or-locator",
	"future-approval-identifies-one-physical-relation-column-unique-key-owner-and-closed-world-acl",
	"future-approval-identifies-one-provisioner-lock-order-rollback-and-commit-resolution-protocol",
	"carrier-source-catalog-restore-pitr-failover-and-cutover-are-reviewed-as-one-unit",
}

var exactPaidProtectedEffectEnvelopeCarrierRefusalInventoryV1 = [...]string{
	"accept-caller-envelope-locator-raw-sha256-decision-or-carrier-dto",
	"treat-a-fixture-admin-seed-or-test-insert-as-a-production-provisioner",
	"reuse-generic-effect-payload-target-or-expected-version-as-payment-authority",
	"add-a-shadow-column-or-relation-without-stored-outcome-and-fence-digest-coverage",
	"create-a-second-envelope-locator-or-carrier-digest-truth",
	"include-mutable-delivery-attempt-lock-error-or-publication-state-in-the-carrier-identity",
	"overwrite-delete-rebind-or-upsert-different-bytes-for-an-existing-effect-intent-or-outbox",
	"select-a-relation-column-owner-role-function-or-sql-row-abi-from-caller-env-file-or-fixture",
	"split-carrier-provisioner-loader-source-acl-restore-or-cutover-review",
	"implement-a-pg-loader-facade-migration-role-command-or-production-consumer-in-this-gate",
	"claim-durable-carrier-authoritative-consumption-workflow-ha-restore-or-h1-closure",
}

func exactPaidProtectedEffectEnvelopeCarrierRequirementsV1() []string {
	return append([]string(nil), exactPaidProtectedEffectEnvelopeCarrierRequirementInventoryV1[:]...)
}

func exactPaidProtectedEffectEnvelopeCarrierRefusalsV1() []string {
	return append([]string(nil), exactPaidProtectedEffectEnvelopeCarrierRefusalInventoryV1[:]...)
}

func exactPaidProtectedEffectEnvelopeCarrierRequirementsSHA256V1() string {
	payload, err := json.Marshal([2][]string{
		exactPaidProtectedEffectEnvelopeCarrierRequirementsV1(),
		exactPaidProtectedEffectEnvelopeCarrierRefusalsV1(),
	})
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(append([]byte(exactPaidProtectedEffectEnvelopeCarrierRequirementsDomainV1), payload...))
	return hex.EncodeToString(digest[:])
}

// exactPaidProtectedEffectEnvelopeCarrierApprovalV1 remains a hard refusal.
// The selected physical query and pure exact-replay validator do not assign
// relation ownership, ACLs, a concrete PostgreSQL provisioner, migration,
// restore/failover behavior or cutover authority.
func exactPaidProtectedEffectEnvelopeCarrierApprovalV1() error {
	return errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1
}
