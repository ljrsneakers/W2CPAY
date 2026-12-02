package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExactPaidOwnerDerivedEnvelopeSourceRequirementsAreCodeOwnedAndUnapprovedV1(t *testing.T) {
	requirements := exactPaidOwnerDerivedEnvelopeSourceRequirementsV1()
	refusals := exactPaidOwnerDerivedEnvelopeSourceRefusalsV1()
	if len(requirements) != 19 || len(refusals) != 13 {
		t.Fatalf("unexpected owner-derived envelope source contract cardinality: requirements=%d refusals=%d", len(requirements), len(refusals))
	}
	seen := map[string]bool{}
	for _, value := range append(requirements, refusals...) {
		if value == "" || strings.TrimSpace(value) != value || seen[value] {
			t.Fatalf("noncanonical or duplicate owner-derived source contract row: %q", value)
		}
		seen[value] = true
	}
	if got, want := exactPaidOwnerDerivedEnvelopeSourceRequirementsSHA256V1(), "02ceff9b651f65caf75b1f99888f539dfbbbe08c5363a088d541b270a0544dcd"; got != want {
		t.Fatalf("owner-derived envelope source requirements digest drifted: got %s want %s", got, want)
	}
	if !errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) {
		t.Fatal("requirements gate incorrectly approved an owner-derived envelope source")
	}
	if !errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) {
		t.Fatal("source requirements changed provisioner approval")
	}
	if !errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) {
		t.Fatal("source requirements changed durable carrier approval")
	}
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("source requirements changed PostgreSQL row-ABI or loader approval")
	}

	requirements[0] = "caller-mutation"
	refusals[0] = "caller-mutation"
	if exactPaidOwnerDerivedEnvelopeSourceRequirementsV1()[0] == "caller-mutation" ||
		exactPaidOwnerDerivedEnvelopeSourceRefusalsV1()[0] == "caller-mutation" {
		t.Fatal("caller mutated the code-owned owner-derived source inventory")
	}
}

func TestExactPaidOwnerDerivedEnvelopeSourceCoversEveryPayloadKeyWithCodeOwnedMechanicsV1(t *testing.T) {
	source := strings.Join(exactPaidOwnerDerivedEnvelopeSourceRequirementsV1(), "\n")
	for _, key := range []string{
		"schema-source", "business-root-id-source", "effect-id-source", "intent-id-source",
		"durable-intent-sha256-source", "mutation-request-sha256-source", "operation-id-source",
		"operation-kind-source", "target-aggregate-id-source", "expected-aggregate-version-source",
		"expected-aggregate-state-sha256-source", "next-aggregate-version-source", "next-aggregate-state-sha256-source",
	} {
		if strings.Count(source, key) != 1 {
			t.Fatalf("effect payload key has non-exact source coverage: %s count=%d", key, strings.Count(source, key))
		}
	}
	for _, assigned := range []string{
		"operation-id-source-is-the-code-owned-operation-v28-exact-paid-constant",
		"target-aggregate-id-source-is-the-code-owned-effect-v28-prefix-plus-the-same-owner-locked-effect-id",
		"expected-aggregate-version-source-is-the-code-owned-generic-effect-evidence-version-one",
		"expected-aggregate-state-sha256-source-is-the-code-owned-domain-separated-before-digest",
		"next-aggregate-version-source-is-the-code-owned-generic-effect-evidence-version-two",
		"next-aggregate-state-sha256-source-is-the-code-owned-domain-separated-after-digest",
	} {
		if !strings.Contains(source, assigned) {
			t.Fatalf("code-owned mechanics source is absent: %s", assigned)
		}
	}
}

func TestExactPaidOwnerDerivedEnvelopeDatabaseAuthorityImplementationRemainsAbsentV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	allowed := filepath.Clean(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_owner_derived_envelope_source_requirements.go"))
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || strings.HasSuffix(path, "_test.go") || filepath.Clean(path) == allowed ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			text := string(raw)
			for _, forbidden := range []string{
				"exactPaidOwnerDerivedEnvelopeSourceApprovalV1(",
				"NewExactPaidOwnerDerivedEnvelope",
				"DeriveV28ExactPaidEffectPayload",
				"ProvisionV28ExactPaidProtectedEnvelope",
			} {
				if strings.Contains(text, forbidden) {
					t.Fatalf("unapproved owner-derived source implementation exists in %s: %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(allowed)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, fixture := range []string{"operation.v28.exact-paid.candidate", "journal.finality.primary"} {
		if strings.Contains(text, fixture) {
			t.Fatalf("fixture mechanics value escaped into source requirements: %q", fixture)
		}
	}
	for _, forbidden := range []string{
		"\"context\"", "\"database/sql\"", "github.com/jackc/pgx", "\"time\"", "callback",
		"NewEffectPayloadV2(", "newExactPaidProtectedInvoiceLocatorV1(", "newExactPaidProtectedEffectEnvelopeV1(",
		"Begin(", "Commit(", "Rollback(", "Exec(", "Query(",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("source requirements acquired derivation, transaction or database capability: %q", forbidden)
		}
	}
}
