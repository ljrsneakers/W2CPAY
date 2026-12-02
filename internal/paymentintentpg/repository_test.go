package paymentintentpg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
)

const (
	testAPIKeyID        = "00000000-0000-7000-8000-000000000001"
	testMerchantID      = "00000000-0000-7000-8000-000000000002"
	testStoreID         = "00000000-0000-7000-8000-000000000003"
	testOwnerID         = "00000000-0000-7000-8000-000000000004"
	testPaymentIntentID = "00000000-0000-7000-8000-000000000005"
	testInvoiceID       = "00000000-0000-7000-8000-000000000006"
	testQuoteID         = "00000000-0000-7000-8000-000000000007"
	testRatePairID      = "00000000-0000-7000-8000-000000000008"
	testPaymentID       = "pi_01K4M7Z6Y2A3B4C5D6E7F8G9HJ"
	testInvoiceNo       = "inv_01K4M7Z6Y2A3B4C5D6E7F8G9HJ"
	testQuoteNo         = "q_01K4M7Z6Y2A3B4C5D6E7F8G9HJ"
	testTRONAddress     = "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7"
)

var testNow = time.Date(
	2026,
	time.July,
	30,
	10,
	0,
	0,
	123000000,
	time.UTC,
)

type rowStub struct {
	values []any
	err    error
}

func (row rowStub) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != len(row.values) {
		return errors.New("unexpected destination count")
	}
	for index := range destinations {
		if err := assignScanValue(
			destinations[index],
			row.values[index],
		); err != nil {
			return err
		}
	}
	return nil
}

func assignScanValue(destination any, value any) error {
	switch typed := destination.(type) {
	case *string:
		candidate, ok := value.(string)
		if !ok {
			return errors.New("expected string")
		}
		*typed = candidate
	case *bool:
		candidate, ok := value.(bool)
		if !ok {
			return errors.New("expected bool")
		}
		*typed = candidate
	case *sql.NullString:
		if value == nil {
			*typed = sql.NullString{}
			return nil
		}
		candidate, ok := value.(string)
		if !ok {
			return errors.New("expected nullable string")
		}
		*typed = sql.NullString{String: candidate, Valid: true}
	case *sql.NullInt64:
		if value == nil {
			*typed = sql.NullInt64{}
			return nil
		}
		candidate, ok := value.(int64)
		if !ok {
			return errors.New("expected nullable int64")
		}
		*typed = sql.NullInt64{Int64: candidate, Valid: true}
	case *sql.NullTime:
		if value == nil {
			*typed = sql.NullTime{}
			return nil
		}
		candidate, ok := value.(time.Time)
		if !ok {
			return errors.New("expected nullable time")
		}
		*typed = sql.NullTime{Time: candidate, Valid: true}
	case *[]byte:
		if value == nil {
			*typed = nil
			return nil
		}
		candidate, ok := value.([]byte)
		if !ok {
			return errors.New("expected byte slice")
		}
		*typed = append([]byte(nil), candidate...)
	default:
		return errors.New("unsupported scan destination")
	}
	return nil
}

type queryCall struct {
	sql  string
	args []any
}

type queryerStub struct {
	mu    sync.Mutex
	rows  []pgx.Row
	calls []queryCall
}

func (stub *queryerStub) QueryRow(
	_ context.Context,
	query string,
	args ...any,
) pgx.Row {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	copied := make([]any, len(args))
	for index, argument := range args {
		if buffer, ok := argument.([]byte); ok {
			copied[index] = append([]byte(nil), buffer...)
		} else {
			copied[index] = argument
		}
	}
	stub.calls = append(stub.calls, queryCall{
		sql:  query,
		args: copied,
	})
	if len(stub.rows) == 0 {
		return rowStub{err: errors.New("unexpected query")}
	}
	row := stub.rows[0]
	stub.rows = stub.rows[1:]
	return row
}

type identifierStub struct {
	mu              sync.Mutex
	uuidValues      []string
	publicValues    []string
	uuidFailureAt   int
	publicFailureAt int
	uuidCalls       int
	publicCalls     int
}

func (stub *identifierStub) UUIDv7() (string, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.uuidCalls++
	if stub.uuidFailureAt == stub.uuidCalls {
		return "", errors.New("UUID entropy unavailable")
	}
	if len(stub.uuidValues) == 0 {
		return "", errors.New("no UUID result")
	}
	value := stub.uuidValues[0]
	stub.uuidValues = stub.uuidValues[1:]
	return value, nil
}

func (stub *identifierStub) PublicID(prefix string) (string, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.publicCalls++
	if stub.publicFailureAt == stub.publicCalls {
		return "", errors.New("public ID entropy unavailable")
	}
	if len(stub.publicValues) == 0 {
		return "", errors.New("no public ID result")
	}
	value := stub.publicValues[0]
	stub.publicValues = stub.publicValues[1:]
	if !strings.HasPrefix(value, prefix) {
		return "", errors.New("unexpected public ID prefix")
	}
	return value, nil
}

func TestClaimUsesOnlyNarrowFunctionAndExactArgumentOrder(t *testing.T) {
	command := validClaimCommandFixture()
	queryer := &queryerStub{rows: []pgx.Row{
		rowStub{values: claimValues(
			paymentintent.DispositionClaimed,
			testOwnerID,
			int64(7),
			testNow.Add(DefaultClaimLease),
			nil,
		)},
	}}
	identifiers := &identifierStub{
		uuidValues: []string{testOwnerID},
	}
	repository := newRepositoryFixture(t, queryer, identifiers)

	result, err := repository.Claim(
		context.Background(),
		command,
	)
	if err != nil {
		t.Fatalf("Claim() error = %v", err)
	}
	if result.Disposition != paymentintent.DispositionClaimed ||
		result.Fence.StoreID != command.StoreID ||
		result.Fence.RouteScope != paymentintent.CreateRouteScope ||
		result.Fence.IdempotencyKeyHash != command.IdempotencyKeyHash ||
		result.Fence.RequestFingerprint != command.RequestFingerprint ||
		result.Fence.Owner != testOwnerID ||
		result.Fence.Generation != 7 {
		t.Fatalf("Claim() result = %#v", result)
	}
	if len(queryer.calls) != 1 {
		t.Fatalf("query calls = %d", len(queryer.calls))
	}
	call := queryer.calls[0]
	assertNarrowFunctionSQL(
		t,
		call.sql,
		"payments.claim_payment_intent_v1(",
	)
	if len(call.args) != 11 {
		t.Fatalf("argument count = %d", len(call.args))
	}
	expected := []any{
		command.APIKeyID,
		command.MerchantID,
		command.StoreID,
		command.APIKeyVersion,
		command.MerchantVersion,
		command.StoreVersion,
		command.ExternalOrderID,
		command.IdempotencyKeyHash[:],
		hexHash(command.RequestFingerprint),
		testOwnerID,
		int(DefaultClaimLease / time.Second),
	}
	assertArguments(t, call.args, expected)
}

func TestClaimReplayReturnsDefensiveProjectionCopy(t *testing.T) {
	command := validClaimCommandFixture()
	sourceHash := bytes.Repeat([]byte{0x11}, sha256.Size)
	sourceCipher := bytes.Repeat([]byte{0x22}, 64)
	sourceNonce := bytes.Repeat([]byte{0x33}, 12)
	values := validProjectionValues()
	values[23] = sourceHash
	values[24] = sourceCipher
	values[25] = sourceNonce
	queryer := &queryerStub{rows: []pgx.Row{
		rowStub{values: claimValues(
			paymentintent.DispositionReplayed,
			nil,
			nil,
			nil,
			values,
		)},
	}}
	repository := newRepositoryFixture(
		t,
		queryer,
		&identifierStub{uuidValues: []string{testOwnerID}},
	)

	result, err := repository.Claim(context.Background(), command)
	if err != nil {
		t.Fatalf("Claim() error = %v", err)
	}
	if result.Disposition != paymentintent.DispositionReplayed ||
		result.Fence != (paymentintent.ClaimFence{}) ||
		result.Replay.Disposition != paymentintent.DispositionReplayed {
		t.Fatalf("Claim() result = %#v", result)
	}
	sourceCipher[0] ^= 0xff
	sourceNonce[0] ^= 0xff
	sourceHash[0] ^= 0xff
	if result.Replay.CheckoutToken.Ciphertext[0] != 0x22 ||
		result.Replay.CheckoutToken.Nonce[0] != 0x33 ||
		result.Replay.CheckoutToken.Hash[0] != 0x11 {
		t.Fatal("replay projection aliases row-owned buffers")
	}
}

func TestClaimMapsBusinessAndInProgressStatuses(t *testing.T) {
	tests := []struct {
		status      string
		lockedUntil any
		want        error
	}{
		{"IN_PROGRESS", testNow.Add(time.Second), paymentintent.ErrRequestInProgress},
		{"INELIGIBLE", nil, paymentintent.ErrStoreIneligible},
		{"IDEMPOTENCY_CONFLICT", nil, paymentintent.ErrIdempotencyConflict},
		{"EXTERNAL_ORDER_CONFLICT", nil, paymentintent.ErrExternalOrderConflict},
		{"UNKNOWN", nil, paymentintent.ErrInvalidRepositoryResult},
	}
	for _, test := range tests {
		t.Run(test.status, func(t *testing.T) {
			queryer := &queryerStub{rows: []pgx.Row{
				rowStub{values: claimValues(
					test.status,
					nil,
					nil,
					test.lockedUntil,
					nil,
				)},
			}}
			repository := newRepositoryFixture(
				t,
				queryer,
				&identifierStub{uuidValues: []string{testOwnerID}},
			)
			_, err := repository.Claim(
				context.Background(),
				validClaimCommandFixture(),
			)
			if !errors.Is(err, test.want) {
				t.Fatalf("Claim() error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestClaimRejectsAbnormalStatusShapesAndScanFailure(t *testing.T) {
	validProjection := validProjectionValues()
	tests := []struct {
		name   string
		values []any
		rowErr error
		want   error
	}{
		{
			name: "claimed projection must be empty",
			values: claimValues(
				paymentintent.DispositionClaimed,
				testOwnerID,
				int64(1),
				testNow.Add(time.Second),
				validProjection,
			),
			want: paymentintent.ErrInvalidRepositoryResult,
		},
		{
			name: "claimed owner must equal request owner",
			values: claimValues(
				paymentintent.DispositionClaimed,
				testMerchantID,
				int64(1),
				testNow.Add(time.Second),
				nil,
			),
			want: paymentintent.ErrInvalidRepositoryResult,
		},
		{
			name: "replay cannot have lease owner",
			values: claimValues(
				paymentintent.DispositionReplayed,
				testOwnerID,
				nil,
				nil,
				validProjection,
			),
			want: paymentintent.ErrInvalidRepositoryResult,
		},
		{
			name: "in progress requires lock deadline",
			values: claimValues(
				"IN_PROGRESS",
				nil,
				nil,
				nil,
				nil,
			),
			want: paymentintent.ErrInvalidRepositoryResult,
		},
		{
			name:   "scan failure is safe unavailable",
			rowErr: errors.New("postgres password=secret"),
			want:   paymentintent.ErrUnavailable,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			queryer := &queryerStub{rows: []pgx.Row{
				rowStub{values: test.values, err: test.rowErr},
			}}
			repository := newRepositoryFixture(
				t,
				queryer,
				&identifierStub{uuidValues: []string{testOwnerID}},
			)
			_, err := repository.Claim(
				context.Background(),
				validClaimCommandFixture(),
			)
			if !errors.Is(err, test.want) ||
				(test.rowErr != nil &&
					strings.Contains(err.Error(), "password")) {
				t.Fatalf("Claim() error = %v", err)
			}
		})
	}
}

func TestCompleteUsesExactArgumentOrderIncludingWebhookEndpoint(t *testing.T) {
	command := validCompleteCommandFixture()
	fence := validFenceFixture(command)
	queryer := &queryerStub{rows: []pgx.Row{
		rowStub{values: completeValues(
			paymentintent.DispositionCreated,
			false,
			validProjectionValues(),
		)},
	}}
	identifiers := &identifierStub{
		uuidValues:   []string{testPaymentIntentID, testInvoiceID},
		publicValues: []string{testPaymentID, testInvoiceNo},
	}
	repository := newRepositoryFixture(t, queryer, identifiers)

	result, err := repository.Complete(
		context.Background(),
		fence,
		command,
	)
	if err != nil {
		t.Fatalf("Complete() error = %v", err)
	}
	if result.Disposition != paymentintent.DispositionCreated ||
		result.PaymentID != testPaymentID ||
		result.InvoiceNo != testInvoiceNo {
		t.Fatalf("Complete() result = %#v", result)
	}
	call := queryer.calls[0]
	assertNarrowFunctionSQL(
		t,
		call.sql,
		"payments.create_payment_intent_v1(",
	)
	if len(call.args) != 44 {
		t.Fatalf("argument count = %d", len(call.args))
	}
	expected := []any{
		command.APIKeyID,
		command.MerchantID,
		command.StoreID,
		command.APIKeyVersion,
		command.MerchantVersion,
		command.StoreVersion,
		command.ExternalOrderID,
		command.IdempotencyKeyHash[:],
		hexHash(command.RequestFingerprint),
		fence.Owner,
		fence.Generation,
		testPaymentIntentID,
		testPaymentID,
		testInvoiceID,
		testInvoiceNo,
		command.Quote.QuoteID,
		command.Quote.QuoteNo,
		command.PricingCurrency,
		command.PricingAmount,
		command.PaymentNetwork,
		command.PaymentAsset,
		command.Description,
		command.WebhookEndpointID,
		command.ReturnURL,
		command.ExpiresInSeconds,
		string(command.Metadata),
		command.ClientIP.String(),
		command.Quote.RatePairID,
		command.Quote.PairConfigVersion,
		command.Quote.Rate,
		command.Quote.SourceName,
		string(command.Quote.SourceRates),
		command.Quote.SourceObservedAt,
		command.Quote.SourceValidUntil,
		command.Quote.ExpiresAt,
		command.Quote.PlatformMarkupBPS,
		command.Quote.MerchantMarkupBPS,
		command.Quote.StoreMarkupBPS,
		command.Quote.RoundingMode,
		command.Quote.CalculatedPaymentAmount,
		command.CheckoutToken.Hash[:],
		command.CheckoutToken.Ciphertext,
		command.CheckoutToken.Nonce,
		command.CheckoutToken.KeyVersion,
	}
	assertArguments(t, call.args, expected)
}

func TestCompleteCreatedReplayAndBusinessStatuses(t *testing.T) {
	tests := []struct {
		name            string
		status          string
		replayed        bool
		projection      []any
		wantDisposition string
		want            error
	}{
		{
			name:            "created",
			status:          paymentintent.DispositionCreated,
			replayed:        false,
			projection:      validProjectionValues(),
			wantDisposition: paymentintent.DispositionCreated,
		},
		{
			name:            "concurrent winner replay",
			status:          paymentintent.DispositionReplayed,
			replayed:        true,
			projection:      validProjectionValues(),
			wantDisposition: paymentintent.DispositionReplayed,
		},
		{"ineligible", "INELIGIBLE", false, nil, "", paymentintent.ErrStoreIneligible},
		{"idempotency conflict", "IDEMPOTENCY_CONFLICT", false, nil, "", paymentintent.ErrIdempotencyConflict},
		{"external order conflict", "EXTERNAL_ORDER_CONFLICT", false, nil, "", paymentintent.ErrExternalOrderConflict},
		{"lost lease", "LOST_LEASE", false, nil, "", paymentintent.ErrRequestInProgress},
		{"pricing unsupported", "PRICING_CURRENCY_UNSUPPORTED", false, nil, "", paymentintent.ErrPricingCurrencyUnsupported},
		{"payment unsupported", "PAYMENT_METHOD_UNSUPPORTED", false, nil, "", paymentintent.ErrPaymentMethodUnsupported},
		{"quote invalid", "QUOTE_INVALID", false, nil, "", paymentintent.ErrQuoteUnavailable},
		{"capacity unavailable", "CAPACITY_UNAVAILABLE", false, nil, "", paymentintent.ErrCapacityUnavailable},
		{"return URL", "RETURN_URL_NOT_ALLOWED", false, nil, "", paymentintent.ErrReturnURLNotAllowed},
		{"webhook endpoint", "WEBHOOK_ENDPOINT_NOT_ALLOWED", false, nil, "", paymentintent.ErrWebhookEndpointNotAllowed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			command := validCompleteCommandFixture()
			repository := newRepositoryFixture(
				t,
				&queryerStub{rows: []pgx.Row{
					rowStub{values: completeValues(
						test.status,
						test.replayed,
						test.projection,
					)},
				}},
				&identifierStub{
					uuidValues: []string{
						testPaymentIntentID,
						testInvoiceID,
					},
					publicValues: []string{
						testPaymentID,
						testInvoiceNo,
					},
				},
			)
			result, err := repository.Complete(
				context.Background(),
				validFenceFixture(command),
				command,
			)
			if !errors.Is(err, test.want) ||
				result.Disposition != test.wantDisposition {
				t.Fatalf("Complete() = %#v, %v", result, err)
			}
		})
	}
}

func TestCompleteRejectsAbnormalShapesAndScanFailure(t *testing.T) {
	tests := []struct {
		name       string
		status     string
		replayed   bool
		projection []any
		rowErr     error
		want       error
	}{
		{
			name:       "created cannot claim replay",
			status:     paymentintent.DispositionCreated,
			replayed:   true,
			projection: validProjectionValues(),
			want:       paymentintent.ErrInvalidRepositoryResult,
		},
		{
			name:       "replayed flag required",
			status:     paymentintent.DispositionReplayed,
			replayed:   false,
			projection: validProjectionValues(),
			want:       paymentintent.ErrInvalidRepositoryResult,
		},
		{
			name:       "business status projection must be empty",
			status:     "INELIGIBLE",
			projection: validProjectionValues(),
			want:       paymentintent.ErrInvalidRepositoryResult,
		},
		{
			name:   "scan failure",
			rowErr: errors.New("private SQL detail"),
			want:   paymentintent.ErrUnavailable,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			command := validCompleteCommandFixture()
			repository := newRepositoryFixture(
				t,
				&queryerStub{rows: []pgx.Row{
					rowStub{
						values: completeValues(
							test.status,
							test.replayed,
							test.projection,
						),
						err: test.rowErr,
					},
				}},
				&identifierStub{
					uuidValues: []string{
						testPaymentIntentID,
						testInvoiceID,
					},
					publicValues: []string{
						testPaymentID,
						testInvoiceNo,
					},
				},
			)
			_, err := repository.Complete(
				context.Background(),
				validFenceFixture(command),
				command,
			)
			if !errors.Is(err, test.want) {
				t.Fatalf("Complete() error = %v", err)
			}
		})
	}
}

func TestCreationIdentifierFailuresStopBeforeQuery(t *testing.T) {
	tests := []struct {
		name            string
		uuidFailureAt   int
		publicFailureAt int
	}{
		{"payment intent UUID", 1, 0},
		{"payment public ID", 0, 1},
		{"invoice UUID", 2, 0},
		{"invoice public ID", 0, 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			command := validCompleteCommandFixture()
			queryer := &queryerStub{}
			repository := newRepositoryFixture(
				t,
				queryer,
				&identifierStub{
					uuidValues: []string{
						testPaymentIntentID,
						testInvoiceID,
					},
					publicValues: []string{
						testPaymentID,
						testInvoiceNo,
					},
					uuidFailureAt:   test.uuidFailureAt,
					publicFailureAt: test.publicFailureAt,
				},
			)
			_, err := repository.Complete(
				context.Background(),
				validFenceFixture(command),
				command,
			)
			if !errors.Is(err, paymentintent.ErrUnavailable) ||
				len(queryer.calls) != 0 {
				t.Fatalf("Complete() error=%v calls=%d", err, len(queryer.calls))
			}
		})
	}
}

func TestClaimIdentifierFailureStopsBeforeQuery(t *testing.T) {
	queryer := &queryerStub{}
	repository := newRepositoryFixture(
		t,
		queryer,
		&identifierStub{
			uuidValues:    []string{testOwnerID},
			uuidFailureAt: 1,
		},
	)
	_, err := repository.Claim(
		context.Background(),
		validClaimCommandFixture(),
	)
	if !errors.Is(err, paymentintent.ErrUnavailable) ||
		len(queryer.calls) != 0 {
		t.Fatalf("Claim() error=%v calls=%d", err, len(queryer.calls))
	}
}

func TestMarkRetryableUsesFenceAndMapsStatuses(t *testing.T) {
	command := validCompleteCommandFixture()
	fence := validFenceFixture(command)
	tests := []struct {
		status string
		want   error
	}{
		{"RETRYABLE", nil},
		{"LOST_LEASE", paymentintent.ErrRequestInProgress},
		{"INELIGIBLE", paymentintent.ErrStoreIneligible},
		{"UNKNOWN", paymentintent.ErrInvalidRepositoryResult},
	}
	for _, test := range tests {
		t.Run(test.status, func(t *testing.T) {
			queryer := &queryerStub{rows: []pgx.Row{
				rowStub{values: []any{test.status}},
			}}
			repository := newRepositoryFixture(
				t,
				queryer,
				&identifierStub{},
			)
			err := repository.MarkRetryable(
				context.Background(),
				fence,
				"QUOTE_UNAVAILABLE",
			)
			if !errors.Is(err, test.want) {
				t.Fatalf("MarkRetryable() error = %v", err)
			}
			call := queryer.calls[0]
			assertNarrowFunctionSQL(
				t,
				call.sql,
				"payments.mark_payment_intent_retryable_v1(",
			)
			assertArguments(t, call.args, []any{
				fence.StoreID,
				fence.IdempotencyKeyHash[:],
				hexHash(fence.RequestFingerprint),
				fence.Owner,
				fence.Generation,
				"QUOTE_UNAVAILABLE",
			})
		})
	}
}

func TestMarkRetryableRejectsInvalidInputAndSafeScanFailure(t *testing.T) {
	command := validCompleteCommandFixture()
	fence := validFenceFixture(command)
	tests := []struct {
		name  string
		ctx   context.Context
		fence paymentintent.ClaimFence
		code  string
		row   pgx.Row
		want  error
	}{
		{
			name:  "invalid code",
			ctx:   context.Background(),
			fence: fence,
			code:  "unsafe-code",
			want:  paymentintent.ErrInvalidRepositoryResult,
		},
		{
			name: "invalid fence",
			ctx:  context.Background(),
			code: "SAFE_CODE",
			want: paymentintent.ErrInvalidRepositoryResult,
		},
		{
			name:  "cancelled context",
			ctx:   cancelledContext(),
			fence: fence,
			code:  "SAFE_CODE",
			want:  paymentintent.ErrInvalidRepositoryResult,
		},
		{
			name:  "scan failure",
			ctx:   context.Background(),
			fence: fence,
			code:  "SAFE_CODE",
			row:   rowStub{err: errors.New("secret DSN")},
			want:  paymentintent.ErrUnavailable,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			queryer := &queryerStub{}
			if test.row != nil {
				queryer.rows = []pgx.Row{test.row}
			}
			repository := newRepositoryFixture(
				t,
				queryer,
				&identifierStub{},
			)
			err := repository.MarkRetryable(
				test.ctx,
				test.fence,
				test.code,
			)
			if !errors.Is(err, test.want) ||
				(test.row != nil &&
					strings.Contains(err.Error(), "DSN")) {
				t.Fatalf("MarkRetryable() error = %v", err)
			}
		})
	}
}

func TestNewAndRepositoryMethodsRejectInvalidLifecycle(t *testing.T) {
	var typedNilQueryer *queryerStub
	var typedNilIdentifiers *identifierStub
	for _, test := range []struct {
		name    string
		queryer Queryer
		options Options
	}{
		{"nil queryer", nil, Options{}},
		{"typed nil queryer", typedNilQueryer, Options{}},
		{
			"typed nil identifiers",
			&queryerStub{},
			Options{Identifiers: typedNilIdentifiers},
		},
		{
			"short lease",
			&queryerStub{},
			Options{
				ClaimLease:  4 * time.Second,
				Identifiers: &identifierStub{},
			},
		},
		{
			"fractional lease",
			&queryerStub{},
			Options{
				ClaimLease:  5500 * time.Millisecond,
				Identifiers: &identifierStub{},
			},
		},
		{
			"long lease",
			&queryerStub{},
			Options{
				ClaimLease:  121 * time.Second,
				Identifiers: &identifierStub{},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			repository, err := New(test.queryer, test.options)
			if repository != nil ||
				!errors.Is(err, paymentintent.ErrInvalidConfiguration) {
				t.Fatalf("New() = %#v, %v", repository, err)
			}
		})
	}

	var nilRepository *Repository
	if _, err := nilRepository.Claim(
		context.Background(),
		validClaimCommandFixture(),
	); !errors.Is(err, paymentintent.ErrInvalidRepositoryResult) {
		t.Fatalf("nil Claim() error = %v", err)
	}
	if _, err := nilRepository.Complete(
		context.Background(),
		paymentintent.ClaimFence{},
		paymentintent.CreateCommand{},
	); !errors.Is(err, paymentintent.ErrInvalidRepositoryResult) {
		t.Fatalf("nil Complete() error = %v", err)
	}
	if err := nilRepository.MarkRetryable(
		context.Background(),
		paymentintent.ClaimFence{},
		"SAFE_CODE",
	); !errors.Is(err, paymentintent.ErrInvalidRepositoryResult) {
		t.Fatalf("nil MarkRetryable() error = %v", err)
	}
}

func TestClaimAndCompleteRejectInvalidCommandsBeforeQuery(t *testing.T) {
	queryer := &queryerStub{}
	repository := newRepositoryFixture(
		t,
		queryer,
		&identifierStub{},
	)
	invalidClaim := validClaimCommandFixture()
	invalidClaim.ExternalOrderID = ""
	if _, err := repository.Claim(
		context.Background(),
		invalidClaim,
	); !errors.Is(err, paymentintent.ErrInvalidRepositoryResult) {
		t.Fatalf("invalid Claim() error = %v", err)
	}
	command := validCompleteCommandFixture()
	command.ClientIP = netip.Addr{}
	if _, err := repository.Complete(
		context.Background(),
		validFenceFixture(command),
		command,
	); !errors.Is(err, paymentintent.ErrInvalidRepositoryResult) {
		t.Fatalf("invalid Complete() error = %v", err)
	}
	if len(queryer.calls) != 0 {
		t.Fatalf("invalid commands made %d queries", len(queryer.calls))
	}
}

func validClaimCommandFixture() paymentintent.ClaimCommand {
	return paymentintent.ClaimCommand{
		APIKeyID:           testAPIKeyID,
		MerchantID:         testMerchantID,
		StoreID:            testStoreID,
		APIKeyVersion:      1,
		MerchantVersion:    2,
		StoreVersion:       3,
		IdempotencyKeyHash: sha256.Sum256([]byte("idempotency-key-0001")),
		RequestFingerprint: sha256.Sum256([]byte("canonical request")),
		ExternalOrderID:    "ORDER-10001",
	}
}

func validCompleteCommandFixture() paymentintent.CreateCommand {
	claim := validClaimCommandFixture()
	carrierHash := sha256.Sum256([]byte("checkout token"))
	return paymentintent.CreateCommand{
		APIKeyID:           claim.APIKeyID,
		MerchantID:         claim.MerchantID,
		StoreID:            claim.StoreID,
		APIKeyVersion:      claim.APIKeyVersion,
		MerchantVersion:    claim.MerchantVersion,
		StoreVersion:       claim.StoreVersion,
		IdempotencyKeyHash: claim.IdempotencyKeyHash,
		RequestFingerprint: claim.RequestFingerprint,
		ExternalOrderID:    claim.ExternalOrderID,
		PricingCurrency:    "USD",
		PricingAmount:      "129.99",
		PaymentNetwork:     "TRON",
		PaymentAsset:       "USDT",
		Description:        "Order ORDER-10001",
		WebhookEndpointID:  "whep_01K4M7Z6Y2A3B4C5D6E7F8G9HJ",
		ReturnURL:          "https://shop.example.com/order/success",
		ExpiresInSeconds:   900,
		Metadata:           []byte(`{"customer_id":"10028"}`),
		ClientIP:           netip.MustParseAddr("198.51.100.8"),
		CheckoutToken: paymentintent.CheckoutTokenEnvelope{
			Hash:       carrierHash,
			Ciphertext: bytes.Repeat([]byte{0x41}, 64),
			Nonce:      bytes.Repeat([]byte{0x42}, 12),
			KeyVersion: 1,
		},
		Quote: paymentintent.QuoteCandidate{
			QuoteID:                 testQuoteID,
			QuoteNo:                 testQuoteNo,
			RatePairID:              testRatePairID,
			PairConfigVersion:       4,
			Rate:                    "0.999",
			SourceName:              "COMPOSITE",
			SourceRates:             []byte(`[{"source":"A","trust_domain":"a.example","rate":"1"}]`),
			SourceObservedAt:        testNow.Add(-time.Minute),
			SourceValidUntil:        testNow.Add(5 * time.Minute),
			ExpiresAt:               testNow.Add(4 * time.Minute),
			PlatformMarkupBPS:       0,
			MerchantMarkupBPS:       100,
			StoreMarkupBPS:          50,
			RoundingMode:            "CEILING",
			CalculatedPaymentAmount: "130",
		},
	}
}

func validFenceFixture(
	command paymentintent.CreateCommand,
) paymentintent.ClaimFence {
	return paymentintent.ClaimFence{
		StoreID:            command.StoreID,
		RouteScope:         paymentintent.CreateRouteScope,
		IdempotencyKeyHash: command.IdempotencyKeyHash,
		RequestFingerprint: command.RequestFingerprint,
		Owner:              testOwnerID,
		Generation:         7,
	}
}

func validProjectionValues() []any {
	return []any{
		testPaymentIntentID,
		testInvoiceID,
		testPaymentID,
		testInvoiceNo,
		int64(1),
		"PENDING",
		int64(1),
		"ORDER-10001",
		"USD",
		"129.99",
		"TRON",
		"USDT",
		paymentintent.OfficialTRC20USDT,
		testTRONAddress,
		"130",
		"130.0001",
		"0",
		"0",
		"0.999",
		"COMPOSITE",
		testNow.Add(4 * time.Minute),
		testNow,
		testNow.Add(15 * time.Minute),
		bytes.Repeat([]byte{0x11}, sha256.Size),
		bytes.Repeat([]byte{0x22}, 64),
		bytes.Repeat([]byte{0x33}, 12),
		int64(1),
		testNow,
		testNow,
		"mainnet",
		"TRC20",
	}
}

func TestProjectionCanonicalizesPostgresFixedScaleNumerics(t *testing.T) {
	values := validProjectionValues()
	values[9] = "129.990000000000000000"
	values[14] = "130.000000000000000000"
	values[15] = "130.000100000000000000"
	values[16] = "0.000000000000000000"
	values[17] = "0.000000000000000000"
	values[18] = "0.999000000000000000"

	var projection nullableProjection
	if err := (rowStub{values: values}).Scan(
		projection.scanDestinations()...,
	); err != nil {
		t.Fatal(err)
	}
	result, err := projection.result(
		paymentintent.DispositionCreated,
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.PricingAmount != "129.99" ||
		result.BaseAmount != "130" ||
		result.ExpectedAmount != "130.0001" ||
		result.ReceivedAmount != "0" ||
		result.ConfirmedAmount != "0" ||
		result.Rate != "0.999" {
		t.Fatalf("non-canonical projection: %#v", result)
	}
}

func claimValues(
	status string,
	owner any,
	generation any,
	lockedUntil any,
	projection []any,
) []any {
	values := []any{status, owner, generation, lockedUntil}
	if projection == nil {
		projection = make([]any, 31)
	}
	return append(values, projection...)
}

func completeValues(
	status string,
	replayed bool,
	projection []any,
) []any {
	values := []any{status, replayed}
	if projection == nil {
		projection = make([]any, 31)
	}
	return append(values, projection...)
}

func newRepositoryFixture(
	t *testing.T,
	queryer Queryer,
	identifiers IdentifierIssuer,
) *Repository {
	t.Helper()
	repository, err := New(queryer, Options{
		ClaimLease:  DefaultClaimLease,
		Identifiers: identifiers,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return repository
}

func assertNarrowFunctionSQL(
	t *testing.T,
	query string,
	function string,
) {
	t.Helper()
	if !strings.Contains(query, function) ||
		strings.Contains(query, "payments.payment_intents") ||
		strings.Contains(query, "payments.invoices") ||
		strings.Contains(query, "INSERT ") ||
		strings.Contains(query, "UPDATE ") ||
		strings.Contains(query, "DELETE ") {
		t.Fatalf("query is not a narrow function call: %s", query)
	}
}

func assertArguments(t *testing.T, actual, expected []any) {
	t.Helper()
	if len(actual) != len(expected) {
		t.Fatalf("argument count = %d, want %d", len(actual), len(expected))
	}
	for index := range actual {
		if !reflect.DeepEqual(actual[index], expected[index]) {
			t.Fatalf(
				"argument %d = %#v, want %#v",
				index+1,
				actual[index],
				expected[index],
			)
		}
	}
}

func hexHash(value [sha256.Size]byte) string {
	const alphabet = "0123456789abcdef"
	encoded := make([]byte, sha256.Size*2)
	for index, character := range value {
		encoded[index*2] = alphabet[character>>4]
		encoded[index*2+1] = alphabet[character&0x0f]
	}
	return string(encoded)
}

func cancelledContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}
