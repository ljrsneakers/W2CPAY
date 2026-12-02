package paymentintentquote

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
)

const (
	testMerchantID = "00000000-0000-7000-8000-000000000001"
	testStoreID    = "00000000-0000-7000-8000-000000000002"
	testRatePairID = "00000000-0000-7000-8000-000000000003"
	testQuoteID    = "00000000-0000-7000-8000-000000000004"
	testQuoteNo    = "q_01K4M7Z6Y2A3B4C5D6E7F8G9HJ"
)

var quoteTestNow = time.Now().UTC().Truncate(time.Microsecond)

type quoteRowStub struct {
	values []any
	err    error
}

func (row quoteRowStub) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != len(row.values) {
		return errors.New("unexpected quote destination count")
	}
	for index := range destinations {
		if err := assignQuoteScan(
			destinations[index],
			row.values[index],
		); err != nil {
			return err
		}
	}
	return nil
}

func assignQuoteScan(destination any, value any) error {
	switch typed := destination.(type) {
	case *string:
		candidate, ok := value.(string)
		if !ok {
			return errors.New("expected string")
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
	default:
		return errors.New("unsupported quote scan destination")
	}
	return nil
}

type quoteQueryCall struct {
	sql  string
	args []any
}

type quoteQueryerStub struct {
	mu    sync.Mutex
	rows  []pgx.Row
	calls []quoteQueryCall
}

func (stub *quoteQueryerStub) QueryRow(
	_ context.Context,
	query string,
	args ...any,
) pgx.Row {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.calls = append(stub.calls, quoteQueryCall{
		sql:  query,
		args: append([]any(nil), args...),
	})
	if len(stub.rows) == 0 {
		return quoteRowStub{err: errors.New("unexpected quote query")}
	}
	row := stub.rows[0]
	stub.rows = stub.rows[1:]
	return row
}

type quoteIdentifierStub struct {
	mu          sync.Mutex
	uuid        string
	public      string
	uuidErr     error
	publicErr   error
	uuidCalls   int
	publicCalls int
	prefixes    []string
}

func (stub *quoteIdentifierStub) UUIDv7() (string, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.uuidCalls++
	return stub.uuid, stub.uuidErr
}

func (stub *quoteIdentifierStub) PublicID(
	prefix string,
) (string, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.publicCalls++
	stub.prefixes = append(stub.prefixes, prefix)
	return stub.public, stub.publicErr
}

func TestQuoteUsesNarrowFunctionAndExactEightArgumentOrder(t *testing.T) {
	request := validQuoteRequest("USD")
	queryer := &quoteQueryerStub{rows: []pgx.Row{
		quoteRowStub{values: validQuoteRowValues()},
	}}
	identifiers := validQuoteIdentifiers()
	provider := newQuoteProviderFixture(t, queryer, identifiers)

	candidate, err := provider.Quote(
		context.Background(),
		request,
	)
	if err != nil {
		t.Fatalf("Quote() error = %v", err)
	}
	if candidate.QuoteID != testQuoteID ||
		candidate.QuoteNo != testQuoteNo ||
		candidate.RatePairID != testRatePairID ||
		candidate.PairConfigVersion != 4 ||
		candidate.Rate != "1.23" ||
		candidate.CalculatedPaymentAmount != "130" ||
		candidate.SourceName != "COMPOSITE" ||
		string(candidate.SourceRates) !=
			`[{"rate":"1.0100","source":"B","trust_domain":"b.example"},{"rate":"0.9900","source":"A","trust_domain":"a.example"}]` ||
		!candidate.SourceObservedAt.Equal(
			quoteTestNow.Add(-time.Minute),
		) ||
		!candidate.SourceValidUntil.Equal(
			quoteTestNow.Add(5*time.Minute),
		) ||
		!candidate.ExpiresAt.Equal(
			quoteTestNow.Add(4*time.Minute),
		) ||
		candidate.PlatformMarkupBPS != 0 ||
		candidate.MerchantMarkupBPS != 100 ||
		candidate.StoreMarkupBPS != 50 ||
		candidate.RoundingMode != "CEILING" {
		t.Fatalf("Quote() candidate = %#v", candidate)
	}
	if identifiers.uuidCalls != 1 ||
		identifiers.publicCalls != 1 ||
		!reflect.DeepEqual(identifiers.prefixes, []string{"q_"}) {
		t.Fatalf("identifier calls = %#v", identifiers)
	}

	if len(queryer.calls) != 1 {
		t.Fatalf("query calls = %d", len(queryer.calls))
	}
	call := queryer.calls[0]
	if !strings.Contains(
		call.sql,
		"pricing.prepare_payment_intent_quote_candidate_v1(",
	) ||
		strings.Contains(call.sql, "pricing.exchange_rate_pairs") ||
		strings.Contains(call.sql, "pricing.exchange_rate_quotes") ||
		strings.Contains(call.sql, "INSERT ") ||
		strings.Contains(call.sql, "UPDATE ") ||
		strings.Contains(call.sql, "DELETE ") {
		t.Fatalf("query is not narrow SECURITY DEFINER call: %s", call.sql)
	}
	expected := []any{
		request.MerchantID,
		request.StoreID,
		request.MerchantVersion,
		request.StoreVersion,
		request.PricingCurrency,
		request.PricingAmount,
		request.PaymentNetwork,
		request.PaymentAsset,
	}
	if !reflect.DeepEqual(call.args, expected) {
		t.Fatalf("query args = %#v, want %#v", call.args, expected)
	}
}

func TestQuoteUsesSamePathForFiatAndCryptoPricing(t *testing.T) {
	for _, currency := range []string{"USD", "BTC"} {
		t.Run(currency, func(t *testing.T) {
			queryer := &quoteQueryerStub{rows: []pgx.Row{
				quoteRowStub{values: validQuoteRowValues()},
			}}
			provider := newQuoteProviderFixture(
				t,
				queryer,
				validQuoteIdentifiers(),
			)
			request := validQuoteRequest(currency)
			candidate, err := provider.Quote(
				context.Background(),
				request,
			)
			if err != nil || candidate.Rate == "" {
				t.Fatalf("Quote() = %#v, %v", candidate, err)
			}
			if len(queryer.calls) != 1 ||
				queryer.calls[0].sql != quoteCandidateSQL ||
				queryer.calls[0].args[4] != currency {
				t.Fatalf("query call = %#v", queryer.calls)
			}
		})
	}
}

func TestQuoteMapsEveryBusinessStatus(t *testing.T) {
	tests := []struct {
		status string
		want   error
	}{
		{"INELIGIBLE", paymentintent.ErrStoreIneligible},
		{"PRICING_CURRENCY_UNSUPPORTED", paymentintent.ErrPricingCurrencyUnsupported},
		{"PAYMENT_METHOD_UNSUPPORTED", paymentintent.ErrPaymentMethodUnsupported},
		{"QUOTE_UNAVAILABLE", paymentintent.ErrQuoteUnavailable},
		{"UNKNOWN", paymentintent.ErrQuoteUnavailable},
	}
	for _, test := range tests {
		t.Run(test.status, func(t *testing.T) {
			queryer := &quoteQueryerStub{rows: []pgx.Row{
				quoteRowStub{values: emptyQuoteRowValues(test.status)},
			}}
			identifiers := validQuoteIdentifiers()
			provider := newQuoteProviderFixture(
				t,
				queryer,
				identifiers,
			)
			candidate, err := provider.Quote(
				context.Background(),
				validQuoteRequest("USD"),
			)
			if !zeroQuoteCandidate(candidate) ||
				!errors.Is(err, test.want) ||
				identifiers.uuidCalls != 0 ||
				identifiers.publicCalls != 0 {
				t.Fatalf(
					"Quote() = %#v, %v; identifiers=%#v",
					candidate,
					err,
					identifiers,
				)
			}
		})
	}
}

func TestQuoteRejectsNonEmptyErrorShapes(t *testing.T) {
	mutators := quoteFieldMutators()
	for index, mutate := range mutators {
		values := emptyQuoteRowValues("INELIGIBLE")
		mutate(values)
		queryer := &quoteQueryerStub{rows: []pgx.Row{
			quoteRowStub{values: values},
		}}
		provider := newQuoteProviderFixture(
			t,
			queryer,
			validQuoteIdentifiers(),
		)
		candidate, err := provider.Quote(
			context.Background(),
			validQuoteRequest("USD"),
		)
		if !zeroQuoteCandidate(candidate) ||
			!errors.Is(err, paymentintent.ErrQuoteUnavailable) {
			t.Fatalf(
				"field %d Quote() = %#v, %v",
				index,
				candidate,
				err,
			)
		}
	}
}

func TestNullableQuoteRejectsNullBPSDecimalAndJSONShapes(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*nullableQuote)
	}{
		{"missing rate pair", func(value *nullableQuote) {
			value.ratePairID = sql.NullString{}
		}},
		{"missing config version", func(value *nullableQuote) {
			value.pairConfigVersion = sql.NullInt64{}
		}},
		{"zero config version", func(value *nullableQuote) {
			value.pairConfigVersion.Int64 = 0
		}},
		{"missing rate", func(value *nullableQuote) {
			value.rate = sql.NullString{}
		}},
		{"negative rate", func(value *nullableQuote) {
			value.rate.String = "-1"
		}},
		{"exponent rate", func(value *nullableQuote) {
			value.rate.String = "1e2"
		}},
		{"missing source", func(value *nullableQuote) {
			value.sourceName = sql.NullString{}
		}},
		{"missing source rates", func(value *nullableQuote) {
			value.sourceRates = sql.NullString{}
		}},
		{"source rates object", func(value *nullableQuote) {
			value.sourceRates.String = `{}`
		}},
		{"source rates trailing JSON", func(value *nullableQuote) {
			value.sourceRates.String = `[] []`
		}},
		{"missing observed time", func(value *nullableQuote) {
			value.sourceObservedAt = sql.NullTime{}
		}},
		{"zero observed time", func(value *nullableQuote) {
			value.sourceObservedAt.Time = time.Time{}
		}},
		{"missing valid until", func(value *nullableQuote) {
			value.sourceValidUntil = sql.NullTime{}
		}},
		{"valid until must follow observed", func(value *nullableQuote) {
			value.sourceValidUntil.Time = value.sourceObservedAt.Time
		}},
		{"missing expiry", func(value *nullableQuote) {
			value.quoteExpiresAt = sql.NullTime{}
		}},
		{"expired quote", func(value *nullableQuote) {
			value.quoteExpiresAt.Time = time.Now().Add(-time.Second)
		}},
		{"quote exceeds source validity", func(value *nullableQuote) {
			value.quoteExpiresAt.Time = value.sourceValidUntil.Time.Add(
				time.Second,
			)
		}},
		{"missing platform BPS", func(value *nullableQuote) {
			value.platformMarkupBPS = sql.NullInt64{}
		}},
		{"negative platform BPS", func(value *nullableQuote) {
			value.platformMarkupBPS.Int64 = -1
		}},
		{"merchant BPS overflow", func(value *nullableQuote) {
			value.merchantMarkupBPS.Int64 = 10001
		}},
		{"missing store BPS", func(value *nullableQuote) {
			value.storeMarkupBPS = sql.NullInt64{}
		}},
		{"missing rounding", func(value *nullableQuote) {
			value.roundingMode = sql.NullString{}
		}},
		{"unsupported rounding", func(value *nullableQuote) {
			value.roundingMode.String = "FLOOR"
		}},
		{"missing calculated amount", func(value *nullableQuote) {
			value.calculatedPaymentAmount = sql.NullString{}
		}},
		{"zero calculated amount", func(value *nullableQuote) {
			value.calculatedPaymentAmount.String = "0"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := validNullableQuote()
			test.mutate(&result)
			candidate, err := result.candidate()
			if !zeroQuoteCandidate(candidate) ||
				!errors.Is(err, paymentintent.ErrQuoteUnavailable) {
				t.Fatalf("candidate() = %#v, %v", candidate, err)
			}
		})
	}
}

func TestQuoteIdentifierFailuresOccurAfterSuccessfulDatabaseResult(
	t *testing.T,
) {
	tests := []struct {
		name       string
		uuidErr    error
		publicErr  error
		wantUUID   int
		wantPublic int
	}{
		{
			name:     "UUID failure",
			uuidErr:  errors.New("UUID entropy unavailable"),
			wantUUID: 1,
		},
		{
			name:       "public ID failure",
			publicErr:  errors.New("ULID entropy unavailable"),
			wantUUID:   1,
			wantPublic: 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			queryer := &quoteQueryerStub{rows: []pgx.Row{
				quoteRowStub{values: validQuoteRowValues()},
			}}
			identifiers := validQuoteIdentifiers()
			identifiers.uuidErr = test.uuidErr
			identifiers.publicErr = test.publicErr
			provider := newQuoteProviderFixture(
				t,
				queryer,
				identifiers,
			)
			candidate, err := provider.Quote(
				context.Background(),
				validQuoteRequest("USD"),
			)
			if !zeroQuoteCandidate(candidate) ||
				!errors.Is(err, paymentintent.ErrQuoteUnavailable) ||
				identifiers.uuidCalls != test.wantUUID ||
				identifiers.publicCalls != test.wantPublic ||
				len(queryer.calls) != 1 {
				t.Fatalf(
					"Quote()=%#v,%v identifiers=%#v queries=%d",
					candidate,
					err,
					identifiers,
					len(queryer.calls),
				)
			}
		})
	}
}

func TestQuoteRejectsMalformedIssuedIdentifiers(t *testing.T) {
	tests := []struct {
		name   string
		uuid   string
		public string
	}{
		{
			name:   "UUID is not canonical v7",
			uuid:   "00000000-0000-4000-8000-000000000004",
			public: testQuoteNo,
		},
		{
			name:   "UUID has invalid variant",
			uuid:   "00000000-0000-7000-7000-000000000004",
			public: testQuoteNo,
		},
		{
			name:   "public ID has wrong prefix",
			uuid:   testQuoteID,
			public: "pi_01K4M7Z6Y2A3B4C5D6E7F8G9HJ",
		},
		{
			name:   "public ID contains ambiguous character",
			uuid:   testQuoteID,
			public: "q_01K4M7Z6Y2A3B4C5D6E7F8G9HI",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider := newQuoteProviderFixture(
				t,
				&quoteQueryerStub{rows: []pgx.Row{
					quoteRowStub{values: validQuoteRowValues()},
				}},
				&quoteIdentifierStub{
					uuid:   test.uuid,
					public: test.public,
				},
			)
			candidate, err := provider.Quote(
				context.Background(),
				validQuoteRequest("USD"),
			)
			if !zeroQuoteCandidate(candidate) ||
				!errors.Is(err, paymentintent.ErrQuoteUnavailable) {
				t.Fatalf("Quote() = %#v, %v", candidate, err)
			}
		})
	}
}

func TestQuoteRejectsLifecycleRequestAndQueryFailures(t *testing.T) {
	var nilProvider *Provider
	if candidate, err := nilProvider.Quote(
		context.Background(),
		validQuoteRequest("USD"),
	); !zeroQuoteCandidate(candidate) ||
		!errors.Is(err, paymentintent.ErrQuoteUnavailable) {
		t.Fatalf("nil provider Quote() = %#v, %v", candidate, err)
	}

	validRequest := validQuoteRequest("USD")
	tests := []struct {
		name    string
		ctx     context.Context
		request paymentintent.QuoteRequest
	}{
		{"nil context", nil, validRequest},
		{"cancelled context", cancelledQuoteContext(), validRequest},
		{"empty merchant", context.Background(), mutateQuoteRequest(validRequest, func(value *paymentintent.QuoteRequest) {
			value.MerchantID = ""
		})},
		{"empty store", context.Background(), mutateQuoteRequest(validRequest, func(value *paymentintent.QuoteRequest) {
			value.StoreID = ""
		})},
		{"zero merchant version", context.Background(), mutateQuoteRequest(validRequest, func(value *paymentintent.QuoteRequest) {
			value.MerchantVersion = 0
		})},
		{"zero store version", context.Background(), mutateQuoteRequest(validRequest, func(value *paymentintent.QuoteRequest) {
			value.StoreVersion = 0
		})},
		{"lowercase pricing", context.Background(), mutateQuoteRequest(validRequest, func(value *paymentintent.QuoteRequest) {
			value.PricingCurrency = "usd"
		})},
		{"empty amount", context.Background(), mutateQuoteRequest(validRequest, func(value *paymentintent.QuoteRequest) {
			value.PricingAmount = ""
		})},
		{"bad network", context.Background(), mutateQuoteRequest(validRequest, func(value *paymentintent.QuoteRequest) {
			value.PaymentNetwork = "tron"
		})},
		{"bad asset", context.Background(), mutateQuoteRequest(validRequest, func(value *paymentintent.QuoteRequest) {
			value.PaymentAsset = ""
		})},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			queryer := &quoteQueryerStub{}
			provider := newQuoteProviderFixture(
				t,
				queryer,
				validQuoteIdentifiers(),
			)
			candidate, err := provider.Quote(test.ctx, test.request)
			if !zeroQuoteCandidate(candidate) ||
				!errors.Is(err, paymentintent.ErrQuoteUnavailable) ||
				len(queryer.calls) != 0 {
				t.Fatalf(
					"Quote()=%#v,%v queries=%d",
					candidate,
					err,
					len(queryer.calls),
				)
			}
		})
	}

	queryer := &quoteQueryerStub{rows: []pgx.Row{
		quoteRowStub{err: errors.New("password=secret")},
	}}
	provider := newQuoteProviderFixture(
		t,
		queryer,
		validQuoteIdentifiers(),
	)
	candidate, err := provider.Quote(
		context.Background(),
		validRequest,
	)
	if !zeroQuoteCandidate(candidate) ||
		!errors.Is(err, paymentintent.ErrQuoteUnavailable) ||
		strings.Contains(err.Error(), "password") {
		t.Fatalf("query failure Quote() = %#v, %v", candidate, err)
	}
}

func TestNewRejectsNilDependenciesAndAcceptsDefaults(t *testing.T) {
	var typedNilQueryer *quoteQueryerStub
	var typedNilIdentifiers *quoteIdentifierStub
	for _, test := range []struct {
		name        string
		queryer     Queryer
		identifiers IdentifierIssuer
	}{
		{"nil queryer", nil, nil},
		{"typed nil queryer", typedNilQueryer, nil},
		{"typed nil identifiers", &quoteQueryerStub{}, typedNilIdentifiers},
	} {
		t.Run(test.name, func(t *testing.T) {
			provider, err := New(test.queryer, Options{
				Identifiers: test.identifiers,
			})
			if provider != nil ||
				!errors.Is(err, paymentintent.ErrInvalidConfiguration) {
				t.Fatalf("New() = %#v, %v", provider, err)
			}
		})
	}
	provider, err := New(&quoteQueryerStub{}, Options{})
	if err != nil || provider == nil || provider.identifiers == nil {
		t.Fatalf("New(default identifiers) = %#v, %v", provider, err)
	}
}

func TestCanonicalDecimalBoundaries(t *testing.T) {
	valid := map[string]string{
		"1":                    "1",
		"001.2300":             "1.23",
		"0.000000000000000001": "0.000000000000000001",
		"99999999999999999999": "99999999999999999999",
	}
	for input, expected := range valid {
		actual, ok := canonicalDecimal(input)
		if !ok || actual != expected {
			t.Errorf("canonicalDecimal(%q)=%q,%t", input, actual, ok)
		}
	}
	for _, invalid := range []string{
		"",
		"0",
		"-1",
		"+1",
		".1",
		"1.",
		"1.2.3",
		"1e2",
		"0.0000000000000000001",
		"100000000000000000000",
	} {
		if actual, ok := canonicalDecimal(invalid); ok {
			t.Errorf("canonicalDecimal(%q)=%q,true", invalid, actual)
		}
	}
}

func TestCanonicalJSONArrayBoundaries(t *testing.T) {
	canonical, ok := canonicalJSONArray(
		`[{"b":2,"a":1}, true, null]`,
	)
	if !ok ||
		string(canonical) != `[{"a":1,"b":2},true,null]` {
		t.Fatalf("canonicalJSONArray()=%s,%t", canonical, ok)
	}
	for _, invalid := range []string{
		"",
		`{}`,
		`[] {}`,
		`[`,
	} {
		if _, accepted := canonicalJSONArray(invalid); accepted {
			t.Errorf("canonicalJSONArray(%q) accepted", invalid)
		}
	}
	oversized := `["` + strings.Repeat("a", 16385) + `"]`
	if _, accepted := canonicalJSONArray(oversized); accepted {
		t.Fatal("oversized JSON array accepted")
	}
}

func TestNullableQuoteEmptyAndHelperValidation(t *testing.T) {
	if !(nullableQuote{}).empty() {
		t.Fatal("zero nullableQuote did not report empty")
	}
	for index, mutate := range quoteFieldMutators() {
		values := emptyQuoteRowValues("")
		mutate(values)
		result := nullableQuoteFromValues(t, values)
		if result.empty() {
			t.Fatalf("field %d did not make result non-empty", index)
		}
	}
	for _, value := range []int64{0, 1, 10000} {
		if !validBPS(value) {
			t.Errorf("validBPS(%d)=false", value)
		}
	}
	for _, value := range []int64{-1, 10001} {
		if validBPS(value) {
			t.Errorf("validBPS(%d)=true", value)
		}
	}
	for _, mode := range []string{"CEILING", "HALF_UP", "HALF_EVEN"} {
		if !validRoundingMode(mode) {
			t.Errorf("validRoundingMode(%q)=false", mode)
		}
	}
	for _, mode := range []string{"", "FLOOR", "ceiling"} {
		if validRoundingMode(mode) {
			t.Errorf("validRoundingMode(%q)=true", mode)
		}
	}
	for _, uuid := range []string{
		testQuoteID,
		"ffffffff-ffff-7fff-bfff-ffffffffffff",
	} {
		if !validUUIDv7(uuid) {
			t.Errorf("validUUIDv7(%q)=false", uuid)
		}
	}
	for _, uuid := range []string{
		"",
		"00000000-0000-4000-8000-000000000004",
		"00000000-0000-7000-7000-000000000004",
		"00000000-0000-7000-8000-00000000000G",
	} {
		if validUUIDv7(uuid) {
			t.Errorf("validUUIDv7(%q)=true", uuid)
		}
	}
	if !validPublicID(testQuoteNo, "q_") {
		t.Fatal("valid q_ public ID rejected")
	}
	for _, publicID := range []string{
		"",
		"pi_01K4M7Z6Y2A3B4C5D6E7F8G9HJ",
		"q_01K4M7Z6Y2A3B4C5D6E7F8G9HI",
		"q_SHORT",
	} {
		if validPublicID(publicID, "q_") {
			t.Errorf("validPublicID(%q)=true", publicID)
		}
	}
	for _, code := range []string{"USD", "USDT", "123"} {
		if !validCode(code, 2, 20) {
			t.Errorf("validCode(%q)=false", code)
		}
	}
	for _, code := range []string{"", "uSD", "US-D"} {
		if validCode(code, 2, 20) {
			t.Errorf("validCode(%q)=true", code)
		}
	}
	var typedNil *quoteQueryerStub
	if !isNil(nil) || !isNil(typedNil) ||
		isNil(&quoteQueryerStub{}) ||
		isNil(1) {
		t.Fatal("isNil classification is wrong")
	}
}

func validQuoteRequest(currency string) paymentintent.QuoteRequest {
	return paymentintent.QuoteRequest{
		MerchantID:      testMerchantID,
		StoreID:         testStoreID,
		MerchantVersion: 2,
		StoreVersion:    3,
		PricingCurrency: currency,
		PricingAmount:   "129.99",
		PaymentNetwork:  "TRON",
		PaymentAsset:    "USDT",
	}
}

func validQuoteIdentifiers() *quoteIdentifierStub {
	return &quoteIdentifierStub{
		uuid:   testQuoteID,
		public: testQuoteNo,
	}
}

func validQuoteRowValues() []any {
	return []any{
		"OK",
		testRatePairID,
		int64(4),
		"001.2300",
		"COMPOSITE",
		`[
			{"trust_domain":"b.example","source":"B","rate":"1.0100"},
			{"rate":"0.9900","source":"A","trust_domain":"a.example"}
		]`,
		quoteTestNow.Add(-time.Minute),
		quoteTestNow.Add(5 * time.Minute),
		quoteTestNow.Add(4 * time.Minute),
		int64(0),
		int64(100),
		int64(50),
		"CEILING",
		"00130.0000",
	}
}

func emptyQuoteRowValues(status string) []any {
	values := make([]any, 14)
	values[0] = status
	return values
}

func validNullableQuote() nullableQuote {
	return nullableQuoteFromValues(nil, validQuoteRowValues())
}

func nullableQuoteFromValues(
	t *testing.T,
	values []any,
) nullableQuote {
	var result nullableQuote
	destinations := []any{
		&result.status,
		&result.ratePairID,
		&result.pairConfigVersion,
		&result.rate,
		&result.sourceName,
		&result.sourceRates,
		&result.sourceObservedAt,
		&result.sourceValidUntil,
		&result.quoteExpiresAt,
		&result.platformMarkupBPS,
		&result.merchantMarkupBPS,
		&result.storeMarkupBPS,
		&result.roundingMode,
		&result.calculatedPaymentAmount,
	}
	for index := range destinations {
		if err := assignQuoteScan(destinations[index], values[index]); err != nil {
			if t != nil {
				t.Fatalf("assign field %d: %v", index, err)
			}
			panic(err)
		}
	}
	return result
}

func quoteFieldMutators() []func([]any) {
	return []func([]any){
		func(values []any) { values[1] = testRatePairID },
		func(values []any) { values[2] = int64(1) },
		func(values []any) { values[3] = "1" },
		func(values []any) { values[4] = "SOURCE" },
		func(values []any) { values[5] = `[]` },
		func(values []any) { values[6] = quoteTestNow },
		func(values []any) { values[7] = quoteTestNow },
		func(values []any) { values[8] = quoteTestNow },
		func(values []any) { values[9] = int64(0) },
		func(values []any) { values[10] = int64(0) },
		func(values []any) { values[11] = int64(0) },
		func(values []any) { values[12] = "CEILING" },
		func(values []any) { values[13] = "1" },
	}
}

func newQuoteProviderFixture(
	t *testing.T,
	queryer Queryer,
	identifiers IdentifierIssuer,
) *Provider {
	t.Helper()
	provider, err := New(queryer, Options{
		Identifiers: identifiers,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return provider
}

func mutateQuoteRequest(
	request paymentintent.QuoteRequest,
	mutate func(*paymentintent.QuoteRequest),
) paymentintent.QuoteRequest {
	mutate(&request)
	return request
}

func cancelledQuoteContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func zeroQuoteCandidate(candidate paymentintent.QuoteCandidate) bool {
	return reflect.DeepEqual(candidate, paymentintent.QuoteCandidate{})
}

func TestQuoteSourceRatesReturnIndependentBuffer(t *testing.T) {
	values := validQuoteRowValues()
	sourceJSON := []byte(values[5].(string))
	queryer := &quoteQueryerStub{rows: []pgx.Row{
		quoteRowStub{values: values},
	}}
	provider := newQuoteProviderFixture(
		t,
		queryer,
		validQuoteIdentifiers(),
	)
	candidate, err := provider.Quote(
		context.Background(),
		validQuoteRequest("USD"),
	)
	if err != nil {
		t.Fatal(err)
	}
	bytes.Repeat(sourceJSON, 1)
	for index := range sourceJSON {
		sourceJSON[index] = 0
	}
	if len(candidate.SourceRates) == 0 ||
		bytes.Count(candidate.SourceRates, []byte{0}) != 0 {
		t.Fatal("candidate source rates alias caller-owned buffer")
	}
}
