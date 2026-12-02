package tenant

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPostgresAdminWriteRepositoryCallsOnlyNarrowMutationFunctions(
	t *testing.T,
) {
	t.Parallel()
	now := time.Date(2026, 7, 30, 8, 0, 0, 0, time.UTC)

	t.Run("update Merchant", func(t *testing.T) {
		command := validAdminWriteTestUpdateMerchantCommand()
		var observed []any
		queryer := &adminWritePGQueryerStub{queryRow: func(
			_ context.Context,
			sql string,
			args ...any,
		) pgx.Row {
			if !strings.Contains(
				strings.Join(strings.Fields(sql), " "),
				"FROM merchant.update_admin_merchant_configuration(",
			) {
				t.Fatalf("unexpected SQL: %s", sql)
			}
			observed = cloneAdminWriteTestArgs(args)
			return postgresRowFunc(func(dest ...any) error {
				return assignAdminWriteScan(
					dest,
					"UPDATED",
					false,
					command.MerchantNo,
					command.Name,
					"DISABLED",
					command.Timezone,
					command.PricingCurrency,
					"FIAT",
					command.DefaultMarkupBPS,
					int64(2),
					now,
					now,
					true,
					true,
				)
			})
		}}
		repository, err := NewPostgresAdminWriteRepository(queryer)
		if err != nil {
			t.Fatal(err)
		}
		result, err := repository.UpdateMerchant(context.Background(), command)
		if err != nil ||
			result.Merchant.Status != "DISABLED" ||
			result.Merchant.Version != 2 ||
			result.Merchant.DefaultPricingCurrency.Kind != "FIAT" {
			t.Fatalf("result=%+v error=%v", result, err)
		}
		if len(observed) != 16 ||
			observed[6] != command.MerchantNo ||
			observed[11] != command.ExpectedVersion ||
			observed[12] != command.Reason {
			t.Fatalf("arguments=%#v", observed)
		}
	})

	t.Run("activate Merchant", func(t *testing.T) {
		command := validAdminWriteTestActivateMerchantCommand()
		queryer := &adminWritePGQueryerStub{queryRow: func(
			_ context.Context,
			sql string,
			args ...any,
		) pgx.Row {
			if !strings.Contains(
				strings.Join(strings.Fields(sql), " "),
				"FROM merchant.activate_admin_merchant(",
			) ||
				len(args) != 12 ||
				args[6] != command.MerchantNo ||
				args[7] != command.ExpectedVersion {
				t.Fatalf("SQL=%s args=%#v", sql, args)
			}
			return postgresRowFunc(func(dest ...any) error {
				return assignAdminWriteScan(
					dest,
					"REPLAYED",
					true,
					command.MerchantNo,
					"Merchant One",
					"ACTIVE",
					"UTC",
					"USDT",
					"CRYPTO",
					125,
					int64(2),
					now,
					now,
					true,
					true,
				)
			})
		}}
		repository, _ := NewPostgresAdminWriteRepository(queryer)
		result, err := repository.ActivateMerchant(context.Background(), command)
		if err != nil || !result.Replayed ||
			result.Merchant.Status != "ACTIVE" ||
			result.Merchant.Version != 2 {
			t.Fatalf("result=%+v error=%v", result, err)
		}
	})

	t.Run("update Store", func(t *testing.T) {
		command := validAdminWriteTestUpdateStoreCommand()
		queryer := &adminWritePGQueryerStub{queryRow: func(
			_ context.Context,
			sql string,
			args ...any,
		) pgx.Row {
			if !strings.Contains(
				strings.Join(strings.Fields(sql), " "),
				"FROM merchant.update_admin_store_configuration(",
			) ||
				len(args) != 20 ||
				args[6] != command.MerchantNo ||
				args[7] != command.StoreNo ||
				args[15] != command.ExpectedVersion {
				t.Fatalf("SQL=%s args=%#v", sql, args)
			}
			return postgresRowFunc(func(dest ...any) error {
				return assignAdminWriteScan(
					dest,
					"UPDATED",
					false,
					command.MerchantNo,
					command.StoreNo,
					command.Name,
					command.Domain,
					"DISABLED",
					command.PricingCurrency,
					"CRYPTO",
					command.MatchingMode,
					command.InvoiceTTLSeconds,
					command.LatePaymentWindowSecs,
					command.MarkupBPS,
					int64(2),
					now,
					now,
					true,
					true,
				)
			})
		}}
		repository, _ := NewPostgresAdminWriteRepository(queryer)
		result, err := repository.UpdateStore(context.Background(), command)
		if err != nil ||
			result.Store.Status != "DISABLED" ||
			result.Store.Version != 2 {
			t.Fatalf("result=%+v error=%v", result, err)
		}
	})

	t.Run("activate Store", func(t *testing.T) {
		command := validAdminWriteTestActivateStoreCommand()
		queryer := &adminWritePGQueryerStub{queryRow: func(
			_ context.Context,
			sql string,
			args ...any,
		) pgx.Row {
			if !strings.Contains(
				strings.Join(strings.Fields(sql), " "),
				"FROM merchant.activate_admin_store(",
			) ||
				len(args) != 13 ||
				args[6] != command.MerchantNo ||
				args[7] != command.StoreNo ||
				args[8] != command.ExpectedVersion {
				t.Fatalf("SQL=%s args=%#v", sql, args)
			}
			return postgresRowFunc(func(dest ...any) error {
				return assignAdminWriteScan(
					dest,
					"ACTIVATED",
					false,
					command.MerchantNo,
					command.StoreNo,
					"Store One",
					"shop.example.com",
					"ACTIVE",
					"BTC",
					"CRYPTO",
					"SHARED_EXACT",
					900,
					86400,
					50,
					int64(2),
					now,
					now,
					true,
					true,
				)
			})
		}}
		repository, _ := NewPostgresAdminWriteRepository(queryer)
		result, err := repository.ActivateStore(context.Background(), command)
		if err != nil ||
			result.Store.Status != "ACTIVE" ||
			result.Store.Version != 2 {
			t.Fatalf("result=%+v error=%v", result, err)
		}
	})
}

func TestPostgresAdminMutationStatusMappingIsGranularAndFailClosed(
	t *testing.T,
) {
	for _, test := range []struct {
		status   string
		replayed bool
		success  string
		want     error
	}{
		{status: "UPDATED", success: "UPDATED"},
		{status: "ACTIVATED", success: "ACTIVATED"},
		{status: "REPLAYED", replayed: true, success: "UPDATED"},
		{status: "IDEMPOTENCY_CONFLICT", success: "UPDATED", want: ErrAdminWriteIdempotencyConflict},
		{status: "VERSION_CONFLICT", success: "UPDATED", want: ErrAdminWriteVersionConflict},
		{status: "INVALID_STATE", success: "UPDATED", want: ErrAdminWriteInvalidStateTransition},
		{status: "NOT_READY", success: "ACTIVATED", want: ErrAdminWriteActivationNotReady},
		{status: "PRICING_CURRENCY_UNAVAILABLE", success: "UPDATED", want: ErrAdminWritePricingCurrencyUnavailable},
		{status: "UPDATED", replayed: true, success: "UPDATED", want: ErrUnavailable},
		{status: "REPLAYED", success: "UPDATED", want: ErrUnavailable},
		{status: "CREATED", success: "UPDATED", want: ErrUnavailable},
		{status: "UNKNOWN", success: "UPDATED", want: ErrUnavailable},
	} {
		err := mapPostgresAdminMutationStatus(
			test.status,
			test.replayed,
			test.success,
		)
		if test.want == nil {
			if err != nil {
				t.Fatalf("status=%s unexpected error=%v", test.status, err)
			}
			continue
		}
		if !errors.Is(err, test.want) {
			t.Fatalf("status=%s error=%v want=%v", test.status, err, test.want)
		}
	}
}
