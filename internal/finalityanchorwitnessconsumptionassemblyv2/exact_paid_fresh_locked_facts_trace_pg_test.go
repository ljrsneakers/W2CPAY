package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestExactPaidFreshLockedFactsTracePGRejectsEmptyAuthorityV1(t *testing.T) {
	if _, err := buildExactPaidFreshLockedFactsTracePGV1(
		exactPaidCompleteLockedFactsPGV1{}, exactPaidGenerationMaterializerResultV1{},
	); !errors.Is(err, errExactPaidFreshLockedFactsTracePGV1) {
		t.Fatalf("empty completed observation accepted: %v", err)
	}
}

func TestExactPaidFreshLockedFactsVariableFamiliesUseLoadedUUIDsV1(t *testing.T) {
	ids := exactPaidGenerationPlanFixtureV1(t)
	uuid := func(value [16]byte) pgtype.UUID { return pgtype.UUID{Bytes: value, Valid: true} }
	raw := exactPaidLockedFactsRawV1{
		providerGroups:        []exactPaidProviderGroupRawV1{{id: uuid([16]byte(ids.InvoiceBefore.ID))}},
		providers:             []exactPaidProviderRawV1{{id: uuid([16]byte(ids.Allocation.ID))}},
		providerEndpoints:     []exactPaidProviderEndpointRawV1{{id: uuid([16]byte(ids.History.DetectedHistoryID))}},
		provenance:            exactPaidProvenanceRawV1{blockchainTransactionID: uuid([16]byte(ids.Allocation.BlockchainTransactionID))},
		aggregation:           exactPaidAggregationRawV1{id: uuid([16]byte(ids.Allocation.DiscoveryAggregationID.Value))},
		promotion:             exactPaidPromotionRawV1{id: uuid([16]byte(ids.Allocation.DiscoveryPromotionID.Value))},
		observationA:          exactPaidObservationRawV1{id: uuid([16]byte(ids.History.ConfirmingHistoryID))},
		observationB:          exactPaidObservationRawV1{id: uuid([16]byte(ids.History.PaidHistoryID))},
		observationGroups:     []exactPaidProviderGroupRawV1{{id: uuid([16]byte(ids.InvoiceBefore.WalletID))}},
		manifests:             []exactPaidProviderManifestRawV1{{id: uuid([16]byte(ids.InvoiceBefore.StoreID))}},
		activationAttestation: exactPaidActivationAttestationRawV1{id: uuid([16]byte(ids.Allocation.ActivationAttestationID.Value))},
		activationRequest:     exactPaidActivationRequestRawV1{id: uuid([16]byte(ids.InvoiceBefore.PaymentIntentID))},
	}

	for name, load := range map[string]func(exactPaidLockedFactsRawV1) ([]string, error){
		"topology":    exactPaidTopologyLockedKeysPGV1,
		"provenance":  exactPaidProvenanceLockedKeysPGV1,
		"observation": exactPaidObservationLockedKeysPGV1,
		"activation":  exactPaidActivationLockedKeysPGV1,
	} {
		keys, err := load(raw)
		if err != nil || len(keys) == 0 || !canonicalExactPaidLockedKeysV1(keys) {
			t.Fatalf("%s loaded keys invalid: keys=%v err=%v", name, keys, err)
		}
	}

	raw.providers = append(raw.providers, raw.providers[0])
	if _, err := exactPaidTopologyLockedKeysPGV1(raw); !errors.Is(err, errExactPaidFreshLockedFactsTracePGV1) {
		t.Fatalf("duplicate loaded provider survived: %v", err)
	}
}

func TestExactPaidFreshLockedFactsTracePGSurfaceV1(t *testing.T) {
	source, err := os.ReadFile("exact_paid_fresh_locked_facts_trace_pg.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"sameExactPaidLockedFactsForPostLockV1", "projectExactPaidPostLockSourceV1",
		"exactPaidSealedAuthorityAnchorFromCompleteV1", "mapV28ExactPaidSealedEffectInvoiceV1",
		"len(raw.allocations) != 0", "len(complete.reread.targetHistory) != 0",
		"validateV28ExactPaidFreshLockedFactsTraceV1", "reflect.DeepEqual(plan, materialized.Plan)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("fresh loaded trace lost anchor %q", required)
		}
	}
	for _, forbidden := range []string{".Exec(", ".Query(", "time.Now(", "INSERT ", "UPDATE ", "DELETE ", ".Commit("} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("fresh loaded trace acquired mutation authority %q", forbidden)
		}
	}
}
