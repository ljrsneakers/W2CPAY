package finalityanchorwitnessconsumptionassemblyv2

import (
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestExactPaidProductionObservationsGroupsManifestsPGMatchesFrozenA9V1(t *testing.T) {
	if exactPaidObservationAQueryV1 != exactPaidObservationARawQueryCandidateA9V1 ||
		exactPaidObservationBQueryV1 != exactPaidObservationBRawQueryCandidateA9V1 ||
		exactPaidObservationProviderGroupsQueryV1 != exactPaidObservationProviderGroupsRawQueryCandidateA9V1 ||
		exactPaidProviderManifestsQueryV1 != exactPaidProviderManifestsRawQueryCandidateA9V1 {
		t.Fatal("production observation/group/manifest queries diverged from PG16-proven A9")
	}
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	observationWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, uuidPointer, uuidPointer,
		stringPointer, int64Pointer, int64Pointer, bytesPointer, bytesPointer,
		bytesPointer, timePointer, timePointer,
	}
	manifestWant := []reflect.Type{
		uuidPointer, uuidPointer, int32Pointer, int32Pointer, bytesPointer,
		bytesPointer, bytesPointer, bytesPointer, bytesPointer, timePointer,
		timePointer, timePointer,
	}
	if _, err := scanExactPaidObservationRawV1(exactPaidRawScanShapeCandidateA9V1{want: observationWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidProviderManifestRawV1(exactPaidRawScanShapeCandidateA9V1{want: manifestWant}); err != nil {
		t.Fatal(err)
	}
}
