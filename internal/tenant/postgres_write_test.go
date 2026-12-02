package tenant

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type adminWritePGQueryerStub struct {
	queryRow func(context.Context, string, ...any) pgx.Row
}

func (stub *adminWritePGQueryerStub) QueryRow(
	ctx context.Context,
	sql string,
	args ...any,
) pgx.Row {
	if stub == nil || stub.queryRow == nil {
		panic("unexpected administrator write QueryRow")
	}
	return stub.queryRow(ctx, sql, args...)
}

func TestPostgresAdminWriteRepositoryCallsOnlyNarrowMerchantFunction(
	t *testing.T,
) {
	t.Parallel()

	command := validAdminWriteTestMerchantCommand()
	now := time.Date(2026, 7, 30, 1, 2, 3, 0, time.FixedZone("test", 3600))
	var observedArgs []any
	queryer := &adminWritePGQueryerStub{
		queryRow: func(
			_ context.Context,
			sql string,
			args ...any,
		) pgx.Row {
			normalized := strings.Join(strings.Fields(sql), " ")
			if !strings.Contains(
				normalized,
				"FROM merchant.create_admin_merchant_v2(",
			) ||
				strings.Contains(normalized, "INSERT ") ||
				strings.Contains(normalized, "UPDATE ") ||
				strings.Contains(normalized, "DELETE ") {
				t.Fatalf("repository bypassed narrow function:\n%s", sql)
			}
			observedArgs = cloneAdminWriteTestArgs(args)
			return postgresRowFunc(func(dest ...any) error {
				return assignAdminWriteScan(
					dest,
					"CREATED",
					false,
					"m_created",
					command.Name,
					"DISABLED",
					command.Timezone,
					command.PricingCurrency,
					"CRYPTO",
					command.DefaultMarkupBPS,
					int64(1),
					now,
					now,
					true,
					true,
				)
			})
		},
	}
	repository, err := NewPostgresAdminWriteRepository(queryer)
	if err != nil {
		t.Fatalf("NewPostgresAdminWriteRepository: %v", err)
	}

	result, err := repository.CreateMerchant(context.Background(), command)
	if err != nil {
		t.Fatalf("CreateMerchant: %v", err)
	}
	if result.Replayed ||
		result.Merchant.MerchantNo != "m_created" ||
		result.Merchant.Status != "DISABLED" ||
		result.Merchant.DefaultPricingCurrency.Kind != "CRYPTO" ||
		result.Merchant.CreatedAt.Location() != time.UTC {
		t.Fatalf("unexpected result: %#v", result)
	}
	if len(observedArgs) != 14 {
		t.Fatalf("argument count=%d; want 14", len(observedArgs))
	}
	requireAdminWriteHashArgument(
		t,
		observedArgs[2],
		command.StepUpProofHash[:],
	)
	requireAdminWriteHashArgument(
		t,
		observedArgs[3],
		command.StepUpBindingHash[:],
	)
	requireAdminWriteHashArgument(t, observedArgs[4], command.RawBodyHash[:])
	requireAdminWriteHashArgument(
		t,
		observedArgs[5],
		command.IdempotencyKeyHash[:],
	)
	if observedArgs[0] != command.UserID ||
		observedArgs[1] != command.SessionID ||
		observedArgs[6] != command.Name ||
		observedArgs[7] != command.Timezone ||
		observedArgs[8] != command.PricingCurrency ||
		observedArgs[9] != command.DefaultMarkupBPS ||
		observedArgs[10] != command.Reason ||
		observedArgs[11] != command.ClientIP.String() ||
		observedArgs[12] != command.UserAgent ||
		observedArgs[13] != command.RequestID {
		t.Fatalf("unexpected function arguments: %#v", observedArgs)
	}
}

func TestPostgresAdminWriteRepositoryCallsOnlyNarrowStoreFunction(
	t *testing.T,
) {
	t.Parallel()

	command := validAdminWriteTestStoreCommand()
	now := time.Date(2026, 7, 30, 1, 2, 3, 0, time.UTC)
	var observedArgs []any
	queryer := &adminWritePGQueryerStub{
		queryRow: func(
			_ context.Context,
			sql string,
			args ...any,
		) pgx.Row {
			normalized := strings.Join(strings.Fields(sql), " ")
			if !strings.Contains(
				normalized,
				"FROM merchant.create_admin_store_v2(",
			) ||
				strings.Contains(normalized, "INSERT ") ||
				strings.Contains(normalized, "UPDATE ") ||
				strings.Contains(normalized, "DELETE ") {
				t.Fatalf("repository bypassed narrow function:\n%s", sql)
			}
			observedArgs = cloneAdminWriteTestArgs(args)
			return postgresRowFunc(func(dest ...any) error {
				return assignAdminWriteScan(
					dest,
					"REPLAYED",
					true,
					command.MerchantNo,
					"s_created",
					command.Name,
					command.Domain,
					"DISABLED",
					command.PricingCurrency,
					"CRYPTO",
					command.MatchingMode,
					command.InvoiceTTLSeconds,
					command.LatePaymentWindowSecs,
					command.MarkupBPS,
					int64(1),
					now,
					now,
					true,
					true,
				)
			})
		},
	}
	repository, err := NewPostgresAdminWriteRepository(queryer)
	if err != nil {
		t.Fatalf("NewPostgresAdminWriteRepository: %v", err)
	}

	result, err := repository.CreateStore(context.Background(), command)
	if err != nil {
		t.Fatalf("CreateStore: %v", err)
	}
	if !result.Replayed ||
		result.Store.MerchantNo != command.MerchantNo ||
		result.Store.StoreNo != "s_created" ||
		result.Store.Status != "DISABLED" ||
		result.Store.DefaultPricingCurrency.Code != command.PricingCurrency {
		t.Fatalf("unexpected result: %#v", result)
	}
	if len(observedArgs) != 18 {
		t.Fatalf("argument count=%d; want 18", len(observedArgs))
	}
	if observedArgs[6] != command.MerchantNo ||
		observedArgs[7] != command.Name ||
		observedArgs[8] != command.Domain ||
		observedArgs[9] != command.PricingCurrency ||
		observedArgs[10] != command.MatchingMode ||
		observedArgs[11] != command.InvoiceTTLSeconds ||
		observedArgs[12] != command.LatePaymentWindowSecs ||
		observedArgs[13] != command.MarkupBPS ||
		observedArgs[14] != command.Reason ||
		observedArgs[15] != command.ClientIP.String() ||
		observedArgs[16] != command.UserAgent ||
		observedArgs[17] != command.RequestID {
		t.Fatalf("unexpected function arguments: %#v", observedArgs)
	}
}

func TestPostgresAdminWriteRepositoryMapsStatusesFailClosed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		status   string
		replayed bool
		want     error
	}{
		{status: "INVALID_INPUT", want: ErrInvalidRequest},
		{status: "REJECTED", want: ErrForbidden},
		{status: "FORBIDDEN", want: ErrForbidden},
		{status: "NOT_FOUND", want: ErrNotFound},
		{status: "STEP_UP_REJECTED", want: ErrAdminWriteStepUpRejected},
		{status: "CONFLICT", want: ErrAdminWriteConflict},
		{status: "IDEMPOTENCY_CONFLICT", want: ErrAdminWriteConflict},
		{status: "CREATED", replayed: true, want: ErrUnavailable},
		{status: "REPLAYED", replayed: false, want: ErrUnavailable},
		{status: "UNKNOWN", want: ErrUnavailable},
	}
	for _, test := range tests {
		test := test
		t.Run(test.status, func(t *testing.T) {
			t.Parallel()
			if err := mapPostgresAdminWriteStatus(
				test.status,
				test.replayed,
			); !errors.Is(err, test.want) {
				t.Fatalf("error=%v; want %v", err, test.want)
			}
		})
	}
}

func TestPostgresAdminWriteRepositoryRejectsInvalidOrUnavailableInput(
	t *testing.T,
) {
	t.Parallel()

	var typedNil *adminWritePGQueryerStub
	if repository, err := NewPostgresAdminWriteRepository(typedNil); repository != nil ||
		!errors.Is(err, ErrInvalidPostgresAdminWriteConfig) {
		t.Fatalf("repository=%v error=%v", repository, err)
	}

	calls := 0
	queryer := &adminWritePGQueryerStub{
		queryRow: func(
			context.Context,
			string,
			...any,
		) pgx.Row {
			calls++
			return postgresRowFunc(func(...any) error {
				return errors.New("database detail must not escape")
			})
		},
	}
	repository, err := NewPostgresAdminWriteRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}
	invalid := validAdminWriteTestMerchantCommand()
	invalid.ClientIP = netip.Addr{}
	if _, err := repository.CreateMerchant(
		context.Background(),
		invalid,
	); !errors.Is(err, ErrInvalidPostgresAdminWriteCommand) {
		t.Fatalf("invalid command error=%v", err)
	}
	if calls != 0 {
		t.Fatal("invalid command reached PostgreSQL")
	}

	_, err = repository.CreateMerchant(
		context.Background(),
		validAdminWriteTestMerchantCommand(),
	)
	if !errors.Is(err, ErrUnavailable) ||
		strings.Contains(err.Error(), "database detail") {
		t.Fatalf("database error was not redacted: %v", err)
	}
}

func cloneAdminWriteTestArgs(values []any) []any {
	result := make([]any, len(values))
	for index, value := range values {
		if bytesValue, ok := value.([]byte); ok {
			result[index] = bytes.Clone(bytesValue)
			continue
		}
		result[index] = value
	}
	return result
}

func requireAdminWriteHashArgument(
	t *testing.T,
	actual any,
	expected []byte,
) {
	t.Helper()
	value, ok := actual.([]byte)
	if !ok || !bytes.Equal(value, expected) {
		t.Fatalf("hash argument=%#v; want %x", actual, expected)
	}
}

func assignAdminWriteScan(destinations []any, values ...any) error {
	if len(destinations) != len(values) {
		return fmt.Errorf(
			"scan arity=%d; want %d",
			len(destinations),
			len(values),
		)
	}
	for index, value := range values {
		switch target := destinations[index].(type) {
		case *string:
			typed, ok := value.(string)
			if !ok {
				return fmt.Errorf("scan %d is not string", index)
			}
			*target = typed
		case *bool:
			typed, ok := value.(bool)
			if !ok {
				return fmt.Errorf("scan %d is not bool", index)
			}
			*target = typed
		case *int:
			typed, ok := value.(int)
			if !ok {
				return fmt.Errorf("scan %d is not int", index)
			}
			*target = typed
		case *int64:
			typed, ok := value.(int64)
			if !ok {
				return fmt.Errorf("scan %d is not int64", index)
			}
			*target = typed
		case *time.Time:
			typed, ok := value.(time.Time)
			if !ok {
				return fmt.Errorf("scan %d is not time.Time", index)
			}
			*target = typed
		default:
			return fmt.Errorf(
				"unsupported scan destination %s",
				reflect.TypeOf(destinations[index]),
			)
		}
	}
	return nil
}
