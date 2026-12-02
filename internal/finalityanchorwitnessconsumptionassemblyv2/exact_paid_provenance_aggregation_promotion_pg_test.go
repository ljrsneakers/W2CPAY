package finalityanchorwitnessconsumptionassemblyv2

import (
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestExactPaidProductionProvenanceAggregationPromotionPGMatchesFrozenA8V1(t *testing.T) {
	if exactPaidProvenanceQueryV1 != exactPaidProvenanceRawQueryCandidateA8V1 ||
		exactPaidAggregationQueryV1 != exactPaidAggregationRawQueryCandidateA8V1 ||
		exactPaidPromotionQueryV1 != exactPaidPromotionRawQueryCandidateA8V1 {
		t.Fatal("production provenance/aggregation/promotion queries diverged from PG16-proven A8")
	}
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	int8Pointer := reflect.TypeOf((*pgtype.Int8)(nil))
	textPointer := reflect.TypeOf((*pgtype.Text)(nil))
	timestamptzPointer := reflect.TypeOf((*pgtype.Timestamptz)(nil))
	provenanceWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, uuidPointer, bytesPointer,
		timePointer, uuidPointer, stringPointer,
	}
	aggregationWant := []reflect.Type{
		uuidPointer, uuidPointer, int64Pointer, int64Pointer, uuidPointer,
		uuidPointer, uuidPointer, int64Pointer, timePointer, stringPointer,
		bytesPointer, timePointer, timestamptzPointer,
	}
	promotionWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, int64Pointer, timePointer,
		stringPointer, int8Pointer, int8Pointer, textPointer, textPointer,
		bytesPointer, textPointer, bytesPointer, timePointer, timestamptzPointer,
		timestamptzPointer, uuidPointer, uuidPointer, uuidPointer,
	}
	if _, err := scanExactPaidProvenanceRawV1(exactPaidRawScanShapeCandidateA8V1{want: provenanceWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidAggregationRawV1(exactPaidRawScanShapeCandidateA8V1{want: aggregationWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidPromotionRawV1(exactPaidRawScanShapeCandidateA8V1{want: promotionWant}); err != nil {
		t.Fatal(err)
	}
}
