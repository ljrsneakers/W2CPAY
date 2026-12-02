package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

const exactPaidPhysicalCarrierCandidateADomainV1 = "w2cpay.finality-authority.v28-exact-paid-physical-carrier-candidate-a.v1\x00"

var exactPaidPhysicalCarrierCandidateAInventoryV1 = [...]string{
	"candidate-reuses-effect-consumer-authorities-as-the-only-physical-binding",
	"candidate-reuses-payload-raw-and-payload-sha256-for-the-complete-canonical-outer-envelope",
	"effect-id-is-the-primary-key-and-intent-id-and-outbox-id-are-separately-unique",
	"payload-sha256-is-a-catalog-enforced-sha256-of-the-exact-payload-raw",
	"the-admission-owner-is-the-only-relation-owner-and-runtime-roles-have-zero-relation-or-column-authority",
	"before-update-or-delete-is-rejected-by-the-code-owned-immutable-fact-trigger",
	"consume-copies-the-exact-payload-raw-and-sha256-to-the-immutable-consumer-outbox",
	"stored-consumption-outcome-covers-the-exact-consumer-outbox-raw-and-sha256",
	"consumed-fence-covers-the-stored-consumption-outcome-without-a-shadow-envelope-digest",
	"generic-effect-json-continues-only-through-apply-or-resolve-v2",
	"binary-exact-paid-envelope-routes-only-to-the-unassigned-exact-paid-facade",
	"generic-workflow-never-dual-parses-unwraps-or-falls-back-from-an-exact-paid-envelope",
	"candidate-fixture-inserts-are-test-seeds-and-never-a-provisioner",
	"production-carrier-provisioner-row-abi-loader-source-migration-role-command-and-h1-remain-unassigned",
}

var exactPaidPhysicalCarrierCandidateARefusalInventoryV1 = [...]string{
	"add-locator-envelope-or-digest-shadow-columns",
	"add-a-second-carrier-relation-or-cross-relation-envelope-join",
	"change-stored-consumption-or-consumed-fence-v2-canonical-abi",
	"let-generic-workflow-parse-binary-envelope-or-exact-paid-workflow-fallback-to-generic-json",
	"grant-runtime-select-insert-update-delete-or-column-authority-on-the-carrier",
	"treat-a-self-hashed-malformed-envelope-as-authorized-exact-paid-business-facts",
	"treat-admin-fixture-seeding-as-the-owner-only-locked-invoice-provisioner",
	"install-a-facade-migration-role-command-route-or-production-consumer-from-this-candidate",
	"claim-the-physical-carrier-provisioner-loader-source-workflow-ha-restore-or-h1-is-approved",
}

func exactPaidPhysicalCarrierCandidateAInventoryCopyV1() []string {
	return append([]string(nil), exactPaidPhysicalCarrierCandidateAInventoryV1[:]...)
}

func exactPaidPhysicalCarrierCandidateARefusalsV1() []string {
	return append([]string(nil), exactPaidPhysicalCarrierCandidateARefusalInventoryV1[:]...)
}

func exactPaidPhysicalCarrierCandidateASHA256V1() string {
	payload, err := json.Marshal([2][]string{
		exactPaidPhysicalCarrierCandidateAInventoryCopyV1(),
		exactPaidPhysicalCarrierCandidateARefusalsV1(),
	})
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(append([]byte(exactPaidPhysicalCarrierCandidateADomainV1), payload...))
	return hex.EncodeToString(digest[:])
}
