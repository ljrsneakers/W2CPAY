package finalityanchorwitnessconsumptionassemblyv2

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestExactPaidProductionChainAssetPGMatchesFrozenA4V1(t *testing.T) {
	if exactPaidChainAssetQueryV1 != exactPaidChainAssetRawQueryCandidateA4V1 {
		t.Fatal("production chain-asset query diverged from the PG16-proven A4 query")
	}
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int16Pointer := reflect.TypeOf((*int16)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	want := []reflect.Type{
		uuidPointer, uuidPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		bytesPointer, int16Pointer, stringPointer, stringPointer, int32Pointer,
		timePointer, timePointer,
	}
	if _, err := scanExactPaidChainAssetRawV1(exactPaidRawScanShapeCandidateA4V1{want: want}); err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(exactPaidChainAssetQueryV1)
	for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", "execute ", "format("} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("production A4 query contains forbidden projection mechanism %q", forbidden)
		}
	}
}
