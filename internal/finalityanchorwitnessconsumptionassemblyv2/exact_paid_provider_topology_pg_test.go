package finalityanchorwitnessconsumptionassemblyv2

import (
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestExactPaidProductionProviderTopologyPGMatchesFrozenA7V1(t *testing.T) {
	if exactPaidProviderGroupQueryV1 != exactPaidProviderGroupRawQueryCandidateA7V1 ||
		exactPaidProviderQueryV1 != exactPaidProviderRawQueryCandidateA7V1 ||
		exactPaidProviderEndpointQueryV1 != exactPaidProviderEndpointRawQueryCandidateA7V1 {
		t.Fatal("production provider-topology queries diverged from the PG16-proven A7 queries")
	}
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	textPointer := reflect.TypeOf((*pgtype.Text)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int16Pointer := reflect.TypeOf((*int16)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	groupWant := []reflect.Type{
		uuidPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		textPointer, int32Pointer, bytesPointer, timePointer, timePointer, timePointer,
	}
	providerWant := []reflect.Type{
		uuidPointer, uuidPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, int16Pointer, stringPointer, textPointer, int32Pointer,
		bytesPointer, timePointer, timePointer, timePointer,
	}
	endpointWant := []reflect.Type{
		uuidPointer, uuidPointer, stringPointer, stringPointer, int32Pointer,
		stringPointer, stringPointer, textPointer, bytesPointer, bytesPointer,
		int16Pointer, int32Pointer, int32Pointer, int32Pointer, int16Pointer,
		stringPointer, textPointer, int32Pointer, bytesPointer, timePointer,
		timePointer, timePointer,
	}
	if _, err := scanExactPaidProviderGroupRawV1(exactPaidRawScanShapeCandidateA7V1{want: groupWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidProviderRawV1(exactPaidRawScanShapeCandidateA7V1{want: providerWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidProviderEndpointRawV1(exactPaidRawScanShapeCandidateA7V1{want: endpointWant}); err != nil {
		t.Fatal(err)
	}
}
