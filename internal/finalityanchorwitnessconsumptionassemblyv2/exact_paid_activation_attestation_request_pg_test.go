package finalityanchorwitnessconsumptionassemblyv2

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestExactPaidProductionActivationAttestationRequestPGMatchesFrozenA10V1(t *testing.T) {
	if exactPaidActivationAttestationQueryV1 != exactPaidActivationAttestationRawQueryCandidateA10V1 ||
		exactPaidActivationRequestQueryV1 != exactPaidActivationRequestRawQueryCandidateA10V1 {
		t.Fatal("production activation attestation/request queries diverged from PG16-proven A10")
	}
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	ipPointer := reflect.TypeOf((*netip.Addr)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	attestationWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, uuidPointer, uuidPointer,
		uuidPointer, bytesPointer, bytesPointer, bytesPointer, uuidPointer,
		uuidPointer, timePointer, timePointer, timePointer,
	}
	requestWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, uuidPointer, uuidPointer,
		bytesPointer, bytesPointer, int64Pointer, int64Pointer, bytesPointer,
		bytesPointer, stringPointer, stringPointer, ipPointer, ipPointer,
		bytesPointer, bytesPointer, bytesPointer, bytesPointer, uuidPointer,
		stringPointer, bytesPointer, bytesPointer, stringPointer, timePointer,
		timePointer, timePointer,
	}
	if _, err := scanExactPaidActivationAttestationRawV1(exactPaidRawScanShapeCandidateA10V1{want: attestationWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidActivationRequestRawV1(exactPaidRawScanShapeCandidateA10V1{want: requestWant}); err != nil {
		t.Fatal(err)
	}
}
