package finalityanchorwitnessconsumptionassemblyv2

import (
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestExactPaidProductionTransactionPolicyPGMatchesFrozenA5V1(t *testing.T) {
	if exactPaidTransactionQueryV1 != exactPaidTransactionRawQueryCandidateA5V1 ||
		exactPaidFinalityPolicyQueryV1 != exactPaidFinalityPolicyRawQueryCandidateA5V1 {
		t.Fatal("production transaction/policy queries diverged from the PG16-proven A5 queries")
	}
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int16Pointer := reflect.TypeOf((*int16)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	numericPointer := reflect.TypeOf((*pgtype.Numeric)(nil))
	int2Pointer := reflect.TypeOf((*pgtype.Int2)(nil))
	int4Pointer := reflect.TypeOf((*pgtype.Int4)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	timestamptzPointer := reflect.TypeOf((*pgtype.Timestamptz)(nil))
	transactionWant := []reflect.Type{
		uuidPointer, stringPointer, uuidPointer, stringPointer, int32Pointer, int64Pointer,
		stringPointer, stringPointer, stringPointer, stringPointer, bytesPointer, bytesPointer,
		numericPointer, numericPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		timePointer, bytesPointer, timePointer, timestamptzPointer, timePointer, uuidPointer,
		int2Pointer, uuidPointer, int4Pointer, uuidPointer, int4Pointer, uuidPointer, int4Pointer,
		bytesPointer, bytesPointer, timestamptzPointer, bytesPointer,
	}
	if _, err := scanExactPaidTransactionRawV1(exactPaidRawScanShapeCandidateA5V1{want: transactionWant}); err != nil {
		t.Fatal(err)
	}
	policyWant := []reflect.Type{
		uuidPointer, int32Pointer, int16Pointer, int32Pointer, int32Pointer, int32Pointer,
		int32Pointer, int16Pointer, int32Pointer, int32Pointer, stringPointer, timePointer,
	}
	if _, err := scanExactPaidFinalityPolicyRawV1(exactPaidRawScanShapeCandidateA5V1{want: policyWant}); err != nil {
		t.Fatal(err)
	}
}
