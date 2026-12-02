package finalityanchorwitnessconsumptionassemblyv2

import (
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestExactPaidProductionFinalityDecisionPGMatchesFrozenA6V1(t *testing.T) {
	if exactPaidFinalityDecisionQueryV1 != exactPaidFinalityDecisionRawQueryCandidateA6V1 {
		t.Fatal("production finality-decision query diverged from the PG16-proven A6 query")
	}
	want := []reflect.Type{
		reflect.TypeOf((*pgtype.UUID)(nil)), reflect.TypeOf((*pgtype.UUID)(nil)),
		reflect.TypeOf((*int32)(nil)), reflect.TypeOf((*int16)(nil)),
		reflect.TypeOf((*[]byte)(nil)), reflect.TypeOf((*string)(nil)),
		reflect.TypeOf((*pgtype.Text)(nil)), reflect.TypeOf((*int64)(nil)),
		reflect.TypeOf((*pgtype.Timestamptz)(nil)), reflect.TypeOf((*pgtype.Timestamptz)(nil)),
		reflect.TypeOf((*time.Time)(nil)), reflect.TypeOf((*time.Time)(nil)),
	}
	if _, err := scanExactPaidFinalityDecisionRawV1(exactPaidRawScanShapeCandidateA6V1{want: want}); err != nil {
		t.Fatal(err)
	}
}
