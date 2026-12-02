package fulfillmentackpg

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/w2cpay/w2c-crypto-pay/internal/fulfillmentack"
)

type rowStub struct {
	values []any
	err    error
}

func (r rowStub) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i := range dest {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(r.values[i]))
	}
	return nil
}

type queryStub struct {
	args []any
	row  pgx.Row
}

func (q *queryStub) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	q.args = args
	return q.row
}

func testCommand() fulfillmentack.Command {
	return fulfillmentack.Command{APIKeyID: "00000000-0000-7000-8000-000000000001", MerchantID: "00000000-0000-7000-8000-000000000002", StoreID: "00000000-0000-7000-8000-000000000003", APIKeyVersion: 1, MerchantVersion: 2, StoreVersion: 3, InvoiceNo: "inv_public", DeliveryID: "whd_public", EventID: "evt_public", InvoiceVersion: 4, ProcessingResult: "ACCEPTED", MerchantOrderStatus: "PROCESSING", ClientIP: netip.MustParseAddr("192.0.2.1")}
}

func TestRepositoryUsesFifteenArgumentStrongContract(t *testing.T) {
	now := time.Now()
	db := &queryStub{row: rowStub{values: []any{"CREATED", "fack_public", "inv_public", "whd_public", "evt_public", int64(4), "ACKNOWLEDGED", "ACCEPTED", now}}}
	repository, _ := New(db)
	result, err := repository.Acknowledge(context.Background(), testCommand())
	if err != nil || result.Status != "ACKNOWLEDGED" || len(db.args) != 15 {
		t.Fatalf("result=%+v args=%d err=%v", result, len(db.args), err)
	}
	if db.args[12] != "ACCEPTED" || db.args[13] != "PROCESSING" {
		t.Fatalf("argument order=%v,%v", db.args[12], db.args[13])
	}
}

func TestRepositoryMapsPostgresErrorsWithoutTenantDisclosure(t *testing.T) {
	cases := []struct {
		code string
		want error
	}{{"W2E01", fulfillmentack.ErrConflict}, {"55000", fulfillmentack.ErrConflict}, {"42501", fulfillmentack.ErrNotFound}, {"08006", fulfillmentack.ErrUnavailable}}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			db := &queryStub{row: rowStub{err: &pgconn.PgError{Code: tc.code}}}
			repository, _ := New(db)
			_, err := repository.Acknowledge(context.Background(), testCommand())
			if !errors.Is(err, tc.want) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}
