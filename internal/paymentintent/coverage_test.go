package paymentintent

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDependencyErrorAndRetryCodeMappings(t *testing.T) {
	tests := []struct {
		input      error
		normalized error
		retry      string
	}{
		{ErrIdempotencyConflict, ErrIdempotencyConflict, "DEPENDENCY_UNAVAILABLE"},
		{ErrExternalOrderConflict, ErrExternalOrderConflict, "DEPENDENCY_UNAVAILABLE"},
		{ErrRequestInProgress, ErrRequestInProgress, "DEPENDENCY_UNAVAILABLE"},
		{ErrStoreIneligible, ErrStoreIneligible, "STORE_INELIGIBLE"},
		{ErrPricingCurrencyUnsupported, ErrPricingCurrencyUnsupported, "PRICING_CURRENCY_UNSUPPORTED"},
		{ErrPaymentMethodUnsupported, ErrPaymentMethodUnsupported, "PAYMENT_METHOD_UNSUPPORTED"},
		{ErrQuoteUnavailable, ErrQuoteUnavailable, "QUOTE_UNAVAILABLE"},
		{ErrCapacityUnavailable, ErrCapacityUnavailable, "CAPACITY_UNAVAILABLE"},
		{ErrReturnURLNotAllowed, ErrReturnURLNotAllowed, "RETURN_URL_NOT_ALLOWED"},
		{ErrWebhookEndpointNotAllowed, ErrWebhookEndpointNotAllowed, "WEBHOOK_ENDPOINT_NOT_ALLOWED"},
		{context.DeadlineExceeded, ErrUnavailable, "REQUEST_TIMEOUT"},
		{errors.New("private database detail"), ErrUnavailable, "DEPENDENCY_UNAVAILABLE"},
	}
	for _, test := range tests {
		if actual := normalizeDependencyError(test.input); !errors.Is(
			actual,
			test.normalized,
		) {
			t.Errorf(
				"normalizeDependencyError(%v)=%v",
				test.input,
				actual,
			)
		}
		if actual := retryCode(test.input); actual != test.retry {
			t.Errorf(
				"retryCode(%v)=%q want %q",
				test.input,
				actual,
				test.retry,
			)
		}
	}
	if normalizeDependencyError(nil) != nil {
		t.Fatal("nil dependency error did not stay nil")
	}
}

func TestNonNegativeAmountsAndComparison(t *testing.T) {
	valid := map[string]string{
		"0":        "0",
		"000.0000": "0",
		"001.2000": "1.2",
	}
	for input, expected := range valid {
		actual, ok := normalizeNonNegativeAmount(input)
		if !ok || actual != expected {
			t.Errorf("normalizeNonNegativeAmount(%q)=%q,%t", input, actual, ok)
		}
	}
	for _, invalid := range []string{
		"",
		"-1",
		".0",
		"0.",
		"0.0000000000000000001",
		"100000000000000000000",
	} {
		if _, ok := normalizeNonNegativeAmount(invalid); ok {
			t.Errorf("normalizeNonNegativeAmount(%q) accepted", invalid)
		}
	}
	tests := []struct {
		left  string
		right string
		want  int
	}{
		{"1", "2", -1},
		{"20", "2", 1},
		{"2", "2", 0},
		{"1.1", "1.01", 1},
		{"1.01", "1.1", -1},
		{"1.10", "1.1", 0},
	}
	for _, test := range tests {
		if got := compareNormalizedAmounts(test.left, test.right); got != test.want {
			t.Errorf("compare(%q,%q)=%d", test.left, test.right, got)
		}
	}
}

func TestJSONNormalizationAndValidationBoundaries(t *testing.T) {
	if metadata, ok := normalizeMetadata(nil); !ok ||
		string(metadata) != "{}" {
		t.Fatalf("empty metadata=%s,%t", metadata, ok)
	}
	for _, raw := range [][]byte{
		[]byte(`[]`),
		[]byte(`{"x":1e2}`),
		[]byte(`{"x":-1}`),
		[]byte(`{"x":01}`),
		[]byte(`{"x":true} trailing`),
		[]byte(`{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":1}}}}}}}}`),
	} {
		if _, ok := normalizeMetadata(raw); ok {
			t.Errorf("normalizeMetadata(%q) accepted", raw)
		}
	}
	if _, ok := normalizeJSONArray([]byte(`{}`)); ok {
		t.Fatal("object accepted as source_rates array")
	}
	if canonical, ok := normalizeJSONArray(
		[]byte(`[{"b":2,"a":1},true,null]`),
	); !ok || string(canonical) != `[{"a":1,"b":2},true,null]` {
		t.Fatalf("canonical array=%s,%t", canonical, ok)
	}
	for _, value := range []string{"usd", "US-D", "", "U"} {
		if validCurrencyCode(value) {
			t.Errorf("validCurrencyCode(%q)=true", value)
		}
	}
	if validPublicResourceID(
		"pi_01K4M7Z6Y2A3B4C5D6E7F8G9HI",
		"pi_",
	) {
		t.Fatal("ambiguous Crockford character accepted")
	}
	if validInternalUUID(
		"00000000-0000-7000-7000-000000000001",
	) {
		t.Fatal("invalid UUID variant accepted")
	}
}

func TestServiceFailureBranchesPreserveFencing(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	baseQuote := validQuote(now)
	issued := validIssuedToken()
	tests := []struct {
		name        string
		quote       QuoteCandidate
		quoteErr    error
		issued      IssuedCheckoutToken
		issueErr    error
		completeErr error
		want        error
	}{
		{
			name:  "invalid quote provider result",
			quote: QuoteCandidate{},
			want:  ErrUnavailable,
		},
		{
			name:     "token issue failure",
			quote:    baseQuote,
			issueErr: errors.New("entropy failed"),
			want:     ErrUnavailable,
		},
		{
			name:   "invalid issued carrier",
			quote:  baseQuote,
			issued: IssuedCheckoutToken{},
			want:   ErrUnavailable,
		},
		{
			name:        "complete capacity failure",
			quote:       baseQuote,
			issued:      issued,
			completeErr: ErrCapacityUnavailable,
			want:        ErrCapacityUnavailable,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			marked := 0
			repository := &repositoryStub{
				claim: func(
					context.Context,
					ClaimCommand,
				) (ClaimResult, error) {
					return ClaimResult{
						Disposition: DispositionClaimed,
						Fence:       validFence(2),
					}, nil
				},
				complete: func(
					context.Context,
					ClaimFence,
					CreateCommand,
				) (RepositoryResult, error) {
					return RepositoryResult{}, test.completeErr
				},
				markRetryable: func(
					context.Context,
					ClaimFence,
					string,
				) error {
					marked++
					return nil
				},
			}
			service, _ := serviceFixture(
				repository,
				&quoteProviderStub{
					quote: test.quote,
					err:   test.quoteErr,
				},
				&tokenIssuerStub{
					issued:   test.issued,
					issueErr: test.issueErr,
				},
			)
			ctx, cancel := context.WithTimeout(
				context.Background(),
				time.Second,
			)
			_, err := service.Create(ctx, validCreateInput())
			cancel()
			if !errors.Is(err, test.want) || marked != 1 {
				t.Fatalf("error=%v marked=%d", err, marked)
			}
		})
	}
}

func TestServiceReplayRecoveryAndPresentationFailures(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	quote := validQuote(now)
	issued := validIssuedToken()
	replay := repositoryProjection(
		now,
		DispositionReplayed,
		quote,
		issued.Envelope,
	)
	repository := &repositoryStub{
		claim: func(
			context.Context,
			ClaimCommand,
		) (ClaimResult, error) {
			return ClaimResult{
				Disposition: DispositionReplayed,
				Replay:      replay,
			}, nil
		},
	}

	t.Run("decrypt failure", func(t *testing.T) {
		service, _ := serviceFixture(
			repository,
			&quoteProviderStub{},
			&tokenIssuerStub{
				recoverErr: errors.New("decrypt failed"),
			},
		)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := service.Create(ctx, validCreateInput()); !errors.Is(
			err,
			ErrUnavailable,
		) {
			t.Fatalf("error=%v", err)
		}
	})

	t.Run("invalid recovered carrier", func(t *testing.T) {
		service, _ := serviceFixture(
			repository,
			&quoteProviderStub{},
			&tokenIssuerStub{recovered: []byte("wrong")},
		)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := service.Create(ctx, validCreateInput()); !errors.Is(
			err,
			ErrUnavailable,
		) {
			t.Fatalf("error=%v", err)
		}
	})

	t.Run("checkout URL failure", func(t *testing.T) {
		service, checkout := serviceFixture(
			repository,
			&quoteProviderStub{},
			&tokenIssuerStub{recovered: issued.Carrier},
		)
		checkout.err = errors.New("base URL unavailable")
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := service.Create(ctx, validCreateInput()); !errors.Is(
			err,
			ErrUnavailable,
		) {
			t.Fatalf("error=%v", err)
		}
	})
}

func TestHTTPAdditionalFailureBoundaries(t *testing.T) {
	body := validHTTPBody("USD", "129.99")
	t.Run("missing authenticated context", func(t *testing.T) {
		service := &creatorStub{}
		handler, err := NewHTTPHandler(
			service,
			authenticatedResolverStub{},
			HTTPOptions{
				RequestTimeout: time.Second,
				RequestIDEntropy: bytes.NewReader(
					bytes.Repeat([]byte{1}, 16),
				),
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(
			recorder,
			newPaymentIntentHTTPRequest(body),
		)
		if recorder.Code != http.StatusServiceUnavailable ||
			service.calls != 0 {
			t.Fatalf("status=%d calls=%d", recorder.Code, service.calls)
		}
	})

	t.Run("request ID entropy failure", func(t *testing.T) {
		handler, err := NewHTTPHandler(
			&creatorStub{},
			authenticatedResolverStub{ok: true},
			HTTPOptions{
				RequestTimeout:   time.Second,
				RequestIDEntropy: strings.NewReader("short"),
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(
			recorder,
			newPaymentIntentHTTPRequest(body),
		)
		if recorder.Code != http.StatusServiceUnavailable {
			t.Fatalf("status=%d", recorder.Code)
		}
	})

	t.Run("wrong method", func(t *testing.T) {
		service := &creatorStub{}
		handler := newHTTPTestHandler(t, service, body)
		request := newPaymentIntentHTTPRequest(body)
		request.Method = http.MethodPut
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest ||
			service.calls != 0 {
			t.Fatalf("status=%d calls=%d", recorder.Code, service.calls)
		}
	})

	t.Run("empty body", func(t *testing.T) {
		service := &creatorStub{}
		handler := newHTTPTestHandler(t, service, "")
		request := newPaymentIntentHTTPRequest("")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("status=%d", recorder.Code)
		}
	})

	resolver := MerchantAuthContextResolver{}
	if _, ok := resolver.ResolveAuthenticatedRequest(
		context.Background(),
	); ok {
		t.Fatal("empty context authenticated")
	}
}
