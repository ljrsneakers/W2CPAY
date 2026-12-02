package finalityanchorwitnessconsumptionassemblyv2

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestExactPaidProductionOwnerSourcePGQueryAndScanMatchFrozenA2V1(t *testing.T) {
	if exactPaidOwnerSourceQueryV1 != exactPaidOwnerSourceRawQueryCandidateA2V1 {
		t.Fatal("production owner-source query diverged from the PG16-proven A2 query")
	}
	stringPointer := reflect.TypeOf((*string)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	boolPointer := reflect.TypeOf((*bool)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	want := []reflect.Type{
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, bytesPointer, int64Pointer, stringPointer, stringPointer, stringPointer,
		int64Pointer, stringPointer, int64Pointer, stringPointer, boolPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, bytesPointer, stringPointer, int64Pointer, stringPointer, stringPointer,
		bytesPointer, timePointer,
	}
	if _, err := scanExactPaidOwnerSourceRawV1(exactPaidRawScanShapeCandidateA2V1{want: want}); err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(exactPaidOwnerSourceQueryV1)
	for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", "execute ", "format("} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("production query contains forbidden projection mechanism %q", forbidden)
		}
	}
	if strings.Count(exactPaidOwnerSourceQueryV1, "$1") != 1 ||
		!strings.Contains(exactPaidOwnerSourceQueryV1, "FOR UPDATE OF e, d") {
		t.Fatal("production query lost its sole lookup or exact lock set")
	}
}

func TestExactPaidProductionCarrierPGQueryAndScanMatchFrozenA2V1(t *testing.T) {
	if exactPaidCarrierQueryV1 != exactPaidCarrierRawQueryCandidateA2V1 {
		t.Fatal("production carrier query diverged from the PG16-proven A2 query")
	}
	stringPointer := reflect.TypeOf((*string)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	if _, err := scanExactPaidCarrierRawV1(exactPaidRawScanShapeCandidateA2V1{want: []reflect.Type{
		stringPointer, stringPointer, stringPointer, bytesPointer, stringPointer,
	}}); err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(exactPaidCarrierQueryV1)
	for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", "execute ", "format("} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("production carrier query contains forbidden projection mechanism %q", forbidden)
		}
	}
	if strings.Count(exactPaidCarrierQueryV1, "$1") != 1 || !strings.Contains(exactPaidCarrierQueryV1, "FOR UPDATE") {
		t.Fatal("production carrier query lost its sole lookup or lock")
	}
}
