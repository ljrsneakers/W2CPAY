package finalityanchorwitnessconsumptionassemblyv2

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestExactPaidProductionAdmissionFencePGMatchesFrozenA3V1(t *testing.T) {
	if exactPaidAdmissionFenceQueryV1 != exactPaidAdmissionFenceRawQueryCandidateA3V1 {
		t.Fatal("production Admission/fence query diverged from the PG16-proven A3 query")
	}
	stringPointer := reflect.TypeOf((*string)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	want := []reflect.Type{
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, int64Pointer, bytesPointer,
		stringPointer, timePointer, timePointer, timePointer, stringPointer,
		stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, bytesPointer, stringPointer, bytesPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, int64Pointer, stringPointer, stringPointer,
		bytesPointer, stringPointer,
		stringPointer, bytesPointer, stringPointer, bytesPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, int64Pointer, stringPointer, stringPointer, int64Pointer,
		stringPointer, int64Pointer, stringPointer, bytesPointer, stringPointer, stringPointer,
		stringPointer, timePointer, timePointer,
	}
	if len(want) != 64 {
		t.Fatalf("production A3 type inventory has %d cells", len(want))
	}
	if _, err := scanExactPaidAdmissionFenceRawV1(exactPaidRawScanShapeCandidateA3V1{want: want}); err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(exactPaidAdmissionFenceQueryV1)
	for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", "execute ", "format("} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("production A3 query contains forbidden projection mechanism %q", forbidden)
		}
	}
}
