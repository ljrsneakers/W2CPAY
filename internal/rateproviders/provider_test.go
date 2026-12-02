package rateproviders

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/rates"
)

type doerFunc func(*http.Request) (*http.Response, error)

func (function doerFunc) Do(
	request *http.Request,
) (*http.Response, error) {
	return function(request)
}

type nilDoer struct{}

func (*nilDoer) Do(*http.Request) (*http.Response, error) {
	return nil, nil
}

func providerTestScope(t *testing.T) rates.PairScope {
	t.Helper()
	pair, err := rates.NewPair("USDT", "USD")
	if err != nil {
		t.Fatal(err)
	}
	scope, err := rates.NewPairScope("tron:usdt/usd", 4, pair)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func providerTestNow() time.Time {
	return time.Date(
		2026,
		time.July,
		30,
		12,
		0,
		0,
		123456789,
		time.UTC,
	)
}

func providerTestConfig(
	t *testing.T,
	code ProviderCode,
	doer HTTPDoer,
) Config {
	t.Helper()
	config := Config{
		ProviderCode:     code,
		Scope:            providerTestScope(t),
		Validity:         time.Minute,
		MaxResponseBytes: 64 << 10,
		Doer:             doer,
		Now:              providerTestNow,
	}
	switch code {
	case ProviderCoinbaseExchange:
		config.EndpointURI = "https://api.exchange.coinbase.com/products"
		config.PairMetadata = []byte(`{"product_id":"USDT-USD"}`)
	case ProviderKrakenSpot:
		config.EndpointURI = "https://api.kraken.com/0/public/Trades"
		config.PairMetadata = []byte(
			`{"request_pair":"USDTUSD","result_key":"USDT/USD","direction":"DIRECT"}`,
		)
	case ProviderManualFixed:
		config.PairMetadata = []byte(`{}`)
		config.FixedRate = "1"
		config.Doer = nil
	}
	return config
}

func providerTestResponse(
	status int,
	body string,
) *http.Response {
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

func TestNewValidatesCommonConfigurationAndExportsIdentity(
	t *testing.T,
) {
	doer := doerFunc(func(*http.Request) (*http.Response, error) {
		return providerTestResponse(
			http.StatusOK,
			`{"trade_id":42,"price":"1","time":"2026-07-30T12:00:00Z"}`,
		), nil
	})
	config := providerTestConfig(
		t,
		ProviderCoinbaseExchange,
		doer,
	)
	config.MaxResponseBytes = 0
	provider, err := New(config)
	if err != nil ||
		provider.Code() != ProviderCoinbaseExchange ||
		provider.Scope() != config.Scope ||
		provider.maxResponseBytes != DefaultMaxResponseBytes {
		t.Fatalf("New() = %#v, %v", provider, err)
	}
	var _ rates.Provider = provider

	var typedNil *nilDoer
	invalidScope := config
	invalidScope.Scope = rates.PairScope{}
	invalidValidity := config
	invalidValidity.Validity = 0
	tooLongValidity := config
	tooLongValidity.Validity = MaximumValidity + time.Second
	tooSmallResponse := config
	tooSmallResponse.MaxResponseBytes = MinimumMaxResponseBytes - 1
	tooLargeResponse := config
	tooLargeResponse.MaxResponseBytes = MaximumMaxResponseBytes + 1
	unknownCode := config
	unknownCode.ProviderCode = ProviderCode("UNKNOWN")
	nilHTTP := config
	nilHTTP.Doer = typedNil
	for index, candidate := range []Config{
		invalidScope,
		invalidValidity,
		tooLongValidity,
		tooSmallResponse,
		tooLargeResponse,
		unknownCode,
		nilHTTP,
	} {
		if result, newErr := New(candidate); result != nil ||
			!errors.Is(newErr, ErrInvalidConfiguration) {
			t.Errorf(
				"invalid config %d = %#v, %v",
				index,
				result,
				newErr,
			)
		}
	}
	if (*Provider)(nil).Code() != "" ||
		(*Provider)(nil).Scope().Valid() {
		t.Fatal("nil provider exposes valid identity")
	}
}

func TestStatusCodeExposesOnlySafeNumericStatus(t *testing.T) {
	statusErr := &HTTPStatusError{StatusCode: http.StatusTooManyRequests}
	if !errors.Is(statusErr, ErrHTTPStatus) ||
		statusErr.Error() != ErrHTTPStatus.Error() {
		t.Fatalf("status error = %v", statusErr)
	}
	status, ok := StatusCode(statusErr)
	if !ok || status != http.StatusTooManyRequests {
		t.Fatalf("StatusCode() = %d, %t", status, ok)
	}
	for _, err := range []error{
		nil,
		ErrRequestFailed,
		&HTTPStatusError{StatusCode: 99},
		&HTTPStatusError{StatusCode: 600},
	} {
		if status, ok := StatusCode(err); ok || status != 0 {
			t.Errorf("StatusCode(%v) = %d, %t", err, status, ok)
		}
	}
}

func TestProviderPreservesCallerCancellation(t *testing.T) {
	doer := doerFunc(func(request *http.Request) (*http.Response, error) {
		<-request.Context().Done()
		return nil, request.Context().Err()
	})
	config := providerTestConfig(
		t,
		ProviderCoinbaseExchange,
		doer,
	)
	provider, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := provider.fetchCoinbase(ctx); !errors.Is(
		err,
		context.Canceled,
	) {
		t.Fatalf("cancelled Fetch() = %v", err)
	}
}

func TestProviderIntegratesWithTrustedRatesRegistry(t *testing.T) {
	observedAt := providerTestNow().Add(-time.Second)
	doer := doerFunc(func(request *http.Request) (*http.Response, error) {
		response := providerTestResponse(
			http.StatusOK,
			`{"trade_id":42,"price":"1.001","time":"`+
				observedAt.Format(time.RFC3339Nano)+
				`"}`,
		)
		response.Request = request
		return response, nil
	})
	config := providerTestConfig(
		t,
		ProviderCoinbaseExchange,
		doer,
	)
	provider, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := rates.NewRegistry(rates.RegistryOptions{
		MaxFutureSkew: time.Second,
		Now:           providerTestNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(rates.Source{
		Name:             "COINBASE",
		TrustDomain:      "coinbase.com",
		Kind:             rates.SourceMarket,
		Scopes:           []rates.PairScope{config.Scope},
		MaxAge:           5 * time.Minute,
		HealthStaleAfter: 2 * time.Minute,
		Backends: []rates.Backend{{
			ID:               "COINBASE_PRIMARY",
			Priority:         1,
			AttemptTimeout:   time.Second,
			FailureThreshold: 2,
			Cooldown:         time.Minute,
			Provider:         provider,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	observation, err := registry.Fetch(
		context.Background(),
		config.Scope,
		"COINBASE",
	)
	if err != nil ||
		!observation.Valid() ||
		observation.Rate().String() != "1.001" ||
		observation.BackendID() != "COINBASE_PRIMARY" {
		t.Fatalf("registry Fetch() = %#v, %v", observation, err)
	}
}
