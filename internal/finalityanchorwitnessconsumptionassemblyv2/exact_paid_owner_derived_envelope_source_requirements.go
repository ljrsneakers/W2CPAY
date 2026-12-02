package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const exactPaidOwnerDerivedEnvelopeSourceRequirementsDomainV1 = "w2cpay.finality-authority.v28-exact-paid-owner-derived-envelope-source-requirements.v1\x00"

var errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1 = errors.New("finality authority exact-paid owner-derived envelope source remains unassigned")

var exactPaidOwnerDerivedEnvelopeSourceRequirementInventoryV1 = [...]string{
	"protected-effect-envelope-v1-and-candidate-a-physical-binding-canonical-digests-remain-unchanged",
	"effect-payload-schema-source-is-the-code-owned-workflow-EffectPayloadSchemaV2-constant",
	"effect-payload-business-root-id-source-is-the-same-owner-transaction-protected-row-root-exactly-compared-to-the-seal-revalidated-EffectHandleV2-root",
	"effect-payload-effect-id-source-is-the-same-owner-transaction-protected-row-effect-exactly-compared-to-EffectHandleV2-and-locked-DurableIntentV2",
	"effect-payload-intent-id-source-is-the-owner-reloaded-locked-durable-intent-row-exactly-compared-to-the-seal-revalidated-DurableIntentV2-intent",
	"effect-payload-durable-intent-sha256-source-is-DurableIntentV2-SHA256V2-over-the-same-owner-reloaded-locked-row",
	"effect-payload-mutation-request-sha256-source-is-the-same-owner-reloaded-DurableIntentV2-FieldsV2-mutation-request-sha256",
	"effect-payload-operation-kind-source-is-the-code-owned-workflow-EffectOperationV2-mechanics-constant",
	"effect-payload-operation-id-source-is-the-code-owned-operation-v28-exact-paid-constant",
	"effect-payload-target-aggregate-id-source-is-the-code-owned-effect-v28-prefix-plus-the-same-owner-locked-effect-id",
	"effect-payload-expected-aggregate-version-source-is-the-code-owned-generic-effect-evidence-version-one",
	"effect-payload-expected-aggregate-state-sha256-source-is-the-code-owned-domain-separated-before-digest-over-root-effect-intent-durable-intent-sha256-and-mutation-request-sha256",
	"effect-payload-next-aggregate-version-source-is-the-code-owned-generic-effect-evidence-version-two",
	"effect-payload-next-aggregate-state-sha256-source-is-the-code-owned-domain-separated-after-digest-over-root-effect-intent-durable-intent-sha256-and-mutation-request-sha256",
	"invoice-locator-intent-source-is-the-same-locked-DurableIntentV2-intent",
	"invoice-locator-invoice-id-and-expected-version-source-is-the-same-fresh-locked-Invoice-predecessor",
	"all-thirteen-effect-payload-keys-have-exactly-one-code-owned-source-or-an-explicit-unassigned-source",
	"generic-journal-mechanics-remain-comparators-and-never-authorize-payment-Invoice-or-money-facts",
	"fresh-and-replay-paths-must-resolve-the-same-approved-mechanics-sources-before-any-derived-envelope-producer-is-reviewed",
}

var exactPaidOwnerDerivedEnvelopeSourceRefusalInventoryV1 = [...]string{
	"accept-caller-EffectPayloadV2-fields-raw-sha256-operation-or-generic-mechanics",
	"promote-operation-v28-exact-paid-candidate-journal-finality-primary-or-fixture-versions-and-digests-to-authority",
	"select-mechanics-from-environment-file-config-role-session-default-clock-randomness-or-caller-input",
	"use-EffectPayloadV2-target-aggregate-id-or-expected-version-as-Invoice-or-payment-authority",
	"force-the-Invoice-three-transition-version-delta-into-the-generic-next-equals-expected-plus-one-journal-contract",
	"invent-zero-random-fixture-or-opaque-state-digests-without-a-reviewed-canonical-state-domain",
	"allow-fresh-and-replay-to-use-different-operation-target-version-or-state-sources",
	"add-a-shadow-mechanics-relation-column-digest-envelope-or-caller-owned-source-object",
	"change-remove-or-dual-parse-the-frozen-protected-effect-envelope-to-avoid-the-source-decision",
	"call-NewEffectPayloadV2-newExactPaidProtectedInvoiceLocatorV1-or-newExactPaidProtectedEffectEnvelopeV1-as-a-producer-from-this-gate",
	"implement-a-provisioner-pg-adapter-row-loader-sql-facade-migration-role-grant-command-route-or-production-consumer",
	"approve-carrier-provisioner-row-abi-loader-source-or-cutover-from-a-requirements-marker",
	"change-release-schema-max-or-claim-authoritative-consumption-workflow-ha-restore-or-h1-closure",
}

func exactPaidOwnerDerivedEnvelopeSourceRequirementsV1() []string {
	return append([]string(nil), exactPaidOwnerDerivedEnvelopeSourceRequirementInventoryV1[:]...)
}

func exactPaidOwnerDerivedEnvelopeSourceRefusalsV1() []string {
	return append([]string(nil), exactPaidOwnerDerivedEnvelopeSourceRefusalInventoryV1[:]...)
}

func exactPaidOwnerDerivedEnvelopeSourceRequirementsSHA256V1() string {
	payload, err := json.Marshal([2][]string{
		exactPaidOwnerDerivedEnvelopeSourceRequirementsV1(),
		exactPaidOwnerDerivedEnvelopeSourceRefusalsV1(),
	})
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(append([]byte(exactPaidOwnerDerivedEnvelopeSourceRequirementsDomainV1), payload...))
	return hex.EncodeToString(digest[:])
}

// exactPaidOwnerDerivedEnvelopeSourceApprovalV1 remains a hard refusal after
// assigning the six generic Workflow mechanics fields. The durable carrier,
// provisioner, row loader and SQL source are still unassigned, so mechanics
// cannot be promoted into a database-authoritative envelope or write.
func exactPaidOwnerDerivedEnvelopeSourceApprovalV1() error {
	return errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1
}
