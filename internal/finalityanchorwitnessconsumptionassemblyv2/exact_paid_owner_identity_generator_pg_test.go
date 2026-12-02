package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestExactPaidOwnerIdentityGeneratorQueryV1(t *testing.T) {
	query := exactPaidOwnerIdentityGeneratorQueryV1
	if strings.Count(query, "pg_catalog.gen_random_uuid()") != 8 ||
		strings.Count(query, "public.gen_random_bytes(16)") != 3 ||
		strings.Count(query, "public.gen_random_bytes(32)") != 1 {
		t.Fatal("production A28 lost the exact identity inventory")
	}
	for _, forbidden := range []string{"clock_timestamp", "current_timestamp", "DEFAULT", "INSERT ", "UPDATE ", "DELETE "} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("production A28 contains forbidden mechanism %q", forbidden)
		}
	}
}

func TestExactPaidOwnerIdentityBundleFromRawRequiresUUIDV4V1(t *testing.T) {
	values := make([]pgtype.UUID, 8)
	for index := range values {
		values[index] = pgtype.UUID{Valid: true}
		values[index].Bytes[6] = 0x40
		values[index].Bytes[15] = byte(index + 1)
	}
	bundle, err := exactPaidOwnerIdentityBundleFromRawV1(
		values[0], values[1], values[2], values[3], values[4], values[5], values[6],
		"evt_00000000000000000000000000000001", "evt_00000000000000000000000000000002", "evt_00000000000000000000000000000003",
		values[7], "fack_0000000000000000000000000000000000000000000000000000000000000001",
	)
	if err != nil || bundle.AllocationID[6]>>4 != 4 {
		t.Fatalf("production A28 raw bundle failed: %+v err=%v", bundle, err)
	}
	values[0].Valid = false
	if _, err := exactPaidOwnerIdentityBundleFromRawV1(
		values[0], values[1], values[2], values[3], values[4], values[5], values[6], "a", "b", "c", values[7], "d",
	); !errors.Is(err, errExactPaidOwnerIdentityGeneratorV1) {
		t.Fatalf("production A28 accepted an invalid UUID: %v", err)
	}
}

func TestExactPaidOwnerIdentityGeneratorContainmentHasNoIdentitiesV1(t *testing.T) {
	clocked := exactPaidPostLockOwnerClockResultV1{
		Projection:          exactPaidPostLockSourceProjectionV1{Decision: exactPaidPostLockContainmentRequiredV1},
		RemainingOwnerSlots: exactPaidRemainingOwnerSlotsV1(false),
	}
	result := exactPaidOwnerIdentityGeneratorResultV1{Clocked: clocked, RemainingOwnerSlots: exactPaidRemainingOwnerSlotsV1(false)}
	if err := validateExactPaidOwnerIdentityGeneratorV1(result); err != nil {
		t.Fatalf("production A28 containment contract failed: %v", err)
	}
}
