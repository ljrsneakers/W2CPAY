package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

const exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1DomainV1 = "w2cpay.finality-authority.v28-exact-paid-owner-derived-envelope-mechanics-source-candidate-a1.v1\x00"

var exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1InventoryV1 = [...]string{
	"candidate-a1-reuses-w2cpay-finality-anchor-witness-intent-pg-v2-effect-authorizations-without-a-companion-relation",
	"effect-payload-operation-id-is-identifier-v2-not-null-at-attnum-11-with-no-default-generated-or-identity-source",
	"effect-payload-target-aggregate-id-is-identifier-v2-not-null-at-attnum-12-with-no-default-generated-or-identity-source",
	"effect-payload-expected-aggregate-version-is-bigint-not-null-at-attnum-13-in-range-1-through-9223372036854775806",
	"effect-payload-expected-aggregate-state-sha256-is-nonzero-digest64-v2-not-null-at-attnum-14",
	"effect-payload-next-aggregate-version-is-bigint-not-null-at-attnum-15-in-range-2-through-9223372036854775807-and-equals-expected-plus-one",
	"effect-payload-next-aggregate-state-sha256-is-nonzero-digest64-v2-not-null-at-attnum-16-and-differs-from-expected-state",
	"active-remains-at-attnum-17-and-the-six-mechanics-fields-are-immutable-across-the-only-legal-active-to-revoked-transition",
	"w2cpay-fa-witness-intent-pg-v2-owner-remains-the-only-relation-owner-and-runtime-has-zero-table-or-column-authority",
	"existing-load-current-authority-v2-result-does-not-expose-the-six-mechanics-fields",
	"fixture-values-are-candidate-seeds-only-and-never-owner-derived-source-provisioner-loader-or-payment-authority",
	"exactPaidOwnerDerivedEnvelopeSourceApprovalV1-remains-a-hard-refusal-after-candidate-a1-catalog-proof",
	"migration-runtime-grant-provisioner-loader-facade-command-restore-cutover-and-h1-remain-unassigned",
}

var exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1RefusalInventoryV1 = [...]string{
	"create-a-companion-shadow-mechanics-relation-or-digest-truth",
	"make-any-mechanics-column-nullable-defaulted-generated-identity-or-caller-selected",
	"permit-next-version-other-than-expected-plus-one-or-identical-state-digests",
	"allow-update-delete-rebind-or-mechanics-drift-during-effect-revocation",
	"grant-public-or-runtime-select-insert-update-delete-references-or-direct-relation-authority",
	"add-the-six-fields-to-load-current-authority-v2-or-any-existing-runtime-function-result",
	"treat-operation-fixture-or-journal-fixture-values-as-a-reviewed-source",
	"implement-a-producer-provisioner-row-loader-sql-facade-migration-role-grant-command-or-production-consumer",
	"claim-carrier-source-provisioner-authoritative-consumption-workflow-ha-restore-schema56-or-h1-closure",
}

func exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1InventoryCopyV1() []string {
	return append([]string(nil), exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1InventoryV1[:]...)
}

func exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1RefusalsV1() []string {
	return append([]string(nil), exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1RefusalInventoryV1[:]...)
}

func exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1SHA256V1() string {
	payload, err := json.Marshal([2][]string{
		exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1InventoryCopyV1(),
		exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1RefusalsV1(),
	})
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(append([]byte(exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1DomainV1), payload...))
	return hex.EncodeToString(digest[:])
}
