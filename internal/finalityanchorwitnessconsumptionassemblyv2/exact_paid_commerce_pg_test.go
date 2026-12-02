package finalityanchorwitnessconsumptionassemblyv2

import (
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestExactPaidProductionCommercePGMatchesFrozenA11AndA16V1(t *testing.T) {
	queries := [][2]string{
		{exactPaidWalletQueryV1, exactPaidWalletRawQueryCandidateA11V1},
		{exactPaidWalletComplianceQueryV1, exactPaidWalletComplianceRawQueryCandidateA11V1},
		{exactPaidStoreWalletQueryV1, exactPaidStoreWalletRawQueryCandidateA16V1},
		{exactPaidStoreQueryV1, exactPaidStoreRawQueryCandidateA11V1},
		{exactPaidMerchantQueryV1, exactPaidMerchantRawQueryCandidateA11V1},
	}
	for i, pair := range queries {
		if pair[0] != pair[1] {
			t.Fatalf("production commerce query %d drifted from its frozen candidate", i)
		}
	}
	uuid := reflect.TypeOf((*pgtype.UUID)(nil))
	str := reflect.TypeOf((*string)(nil))
	bytes := reflect.TypeOf((*[]byte)(nil))
	text := reflect.TypeOf((*pgtype.Text)(nil))
	i32 := reflect.TypeOf((*int32)(nil))
	i64 := reflect.TypeOf((*int64)(nil))
	tz := reflect.TypeOf((*pgtype.Timestamptz)(nil))
	num := reflect.TypeOf((*pgtype.Numeric)(nil))
	tm := reflect.TypeOf((*time.Time)(nil))
	pgI8 := reflect.TypeOf((*pgtype.Int8)(nil))
	wallet := []reflect.Type{uuid, uuid, uuid, str, str, str, bytes, text, i32, str, str, str, tz, text, str, tz, tz, tz, text, num, num, num, i32, i32, i64, i64, tz, tz, tm, tm}
	compliance := []reflect.Type{uuid, uuid, str, str, str, str, pgI8, text, bytes, tm, tm, text, tm}
	storeWallet := []reflect.Type{uuid, uuid, str, tm}
	store := []reflect.Type{uuid, uuid, str, str, str, str, text, text, text, uuid, str, i32, i32, i32, bytes, tm, tm, i64}
	merchant := []reflect.Type{uuid, str, str, str, str, uuid, i32, tm, tm, i64}
	if _, err := scanExactPaidWalletRawV1(exactPaidRawScanShapeCandidateA11V1{want: wallet}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidWalletComplianceRawV1(exactPaidRawScanShapeCandidateA11V1{want: compliance}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidStoreWalletRawV1(exactPaidRawScanShapeCandidateA16V1{want: storeWallet}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidStoreRawV1(exactPaidRawScanShapeCandidateA11V1{want: store}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidMerchantRawV1(exactPaidRawScanShapeCandidateA11V1{want: merchant}); err != nil {
		t.Fatal(err)
	}
}
