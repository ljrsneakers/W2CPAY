package rateproviders

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCoinbaseFetchBuildsExactRequestAndProviderTimestampEvidence(
	t *testing.T,
) {
	body := `{"trade_id":42,"price":"1.2500","size":"2","time":"2026-07-30T11:59:59.5Z","bid":"1","ask":"2","volume":"3"}`
	doer := doerFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet ||
			request.URL.String() !=
				"https://api.exchange.coinbase.com/products/USDT-USD/ticker" ||
			request.Header.Get("Accept") != "application/json" ||
			request.Header.Get("Authorization") != "" ||
			request.Body != nil {
			t.Fatalf("unexpected request: %#v", request)
		}
		return providerTestResponse(http.StatusOK, body), nil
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
	response, err := provider.fetchCoinbase(context.Background())
	expectedObservedAt, _ := time.Parse(
		time.RFC3339Nano,
		"2026-07-30T11:59:59.5Z",
	)
	if err != nil ||
		response.Rate != "1.25" ||
		!response.ObservedAt.Equal(expectedObservedAt) ||
		!response.SourceValidUntil.Equal(
			expectedObservedAt.Add(time.Minute),
		) {
		t.Fatalf("Fetch() = %#v, %v", response, err)
	}
	var evidence struct {
		Provider    ProviderCode `json:"provider"`
		Product     string       `json:"product"`
		Direction   string       `json:"direction"`
		Rounding    string       `json:"rounding"`
		TradeID     string       `json:"trade_id"`
		SourcePrice string       `json:"source_price"`
		SourceTime  string       `json:"source_time"`
	}
	if err := json.Unmarshal(response.EvidenceJSON, &evidence); err != nil {
		t.Fatal(err)
	}
	if evidence.Provider != ProviderCoinbaseExchange ||
		evidence.Product != "USDT-USD" ||
		evidence.Direction != "DIRECT" ||
		evidence.Rounding != "HALF_EVEN" ||
		evidence.TradeID != "42" ||
		evidence.SourcePrice != "1.25" ||
		evidence.SourceTime != "2026-07-30T11:59:59.5Z" ||
		strings.Contains(string(response.EvidenceJSON), `"received_at"`) ||
		strings.Contains(string(response.EvidenceJSON), `"raw_sha256"`) ||
		strings.Contains(string(response.EvidenceJSON), `"body"`) {
		t.Fatalf("evidence = %s", response.EvidenceJSON)
	}
}

func TestCoinbaseInfersAndNormalizesInverseProduct(t *testing.T) {
	doer := doerFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path != "/products/USD-USDT/ticker" {
			t.Fatalf("path = %q", request.URL.Path)
		}
		return providerTestResponse(
			http.StatusOK,
			`{"trade_id":43,"price":"2","time":"2026-07-30T12:00:00Z"}`,
		), nil
	})
	config := providerTestConfig(
		t,
		ProviderCoinbaseExchange,
		doer,
	)
	config.PairMetadata = []byte(`{"product_id":"USD-USDT"}`)
	provider, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	if provider.direction != "INVERSE" {
		t.Fatalf("direction = %q", provider.direction)
	}
	response, err := provider.fetchCoinbase(context.Background())
	if err != nil || response.Rate != "0.5" {
		t.Fatalf("inverse Fetch() = %#v, %v", response, err)
	}
}

func TestCoinbaseEvidenceIsStableAcrossIrrelevantTickerChanges(
	t *testing.T,
) {
	bodies := []string{
		`{"trade_id":42,"price":"1.2500","time":"2026-07-30T11:59:59.500Z","bid":"1","ask":"2","volume":"3"}`,
		`{"trade_id":42,"price":"1.25","time":"2026-07-30T11:59:59.5+00:00","bid":"9","ask":"10","volume":"11"}`,
	}
	index := 0
	doer := doerFunc(func(*http.Request) (*http.Response, error) {
		body := bodies[index]
		index++
		return providerTestResponse(http.StatusOK, body), nil
	})
	provider, err := New(providerTestConfig(
		t,
		ProviderCoinbaseExchange,
		doer,
	))
	if err != nil {
		t.Fatal(err)
	}
	first, err := provider.fetchCoinbase(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := provider.fetchCoinbase(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !first.ObservedAt.Equal(second.ObservedAt) ||
		first.Rate != second.Rate ||
		string(first.EvidenceJSON) != string(second.EvidenceJSON) {
		t.Fatalf(
			"same source event drifted: first=%#v second=%#v",
			first,
			second,
		)
	}
}

func TestCoinbaseRejectsUnrelatedProductAndUnsafeEndpoint(
	t *testing.T,
) {
	doer := doerFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid configuration performed HTTP")
		return nil, nil
	})
	base := providerTestConfig(
		t,
		ProviderCoinbaseExchange,
		doer,
	)
	tests := []Config{}
	for _, metadata := range [][]byte{
		[]byte(`{"product_id":"BTC-USD"}`),
		[]byte(`{"product_id":"USDT-USD","product_id":"USD-USDT"}`),
		[]byte(`{"product_id":"USDT-USD"} {}`),
		[]byte(`{"product_id":"USDT-USD","secret":"x"}`),
		[]byte(`{"product_id":"usdt-usd"}`),
	} {
		candidate := base
		candidate.PairMetadata = metadata
		tests = append(tests, candidate)
	}
	for _, endpoint := range []string{
		"http://api.exchange.coinbase.com/products",
		"https://example.com/products",
		"https://api.exchange.coinbase.com:443/products",
		"https://user@api.exchange.coinbase.com/products",
		"https://api.exchange.coinbase.com/products/",
		"https://api.exchange.coinbase.com/%70roducts",
		"https://api.exchange.coinbase.com/products?q=1",
		"https://api.exchange.coinbase.com/products#fragment",
		" https://api.exchange.coinbase.com/products",
	} {
		candidate := base
		candidate.EndpointURI = endpoint
		tests = append(tests, candidate)
	}
	fixed := base
	fixed.FixedRate = "1"
	tests = append(tests, fixed)

	for index, candidate := range tests {
		if provider, err := New(candidate); provider != nil ||
			!errors.Is(err, ErrInvalidConfiguration) {
			t.Errorf("invalid config %d = %#v, %v", index, provider, err)
		}
	}
}

func TestCoinbaseRejectsInvalidBoundedResponsesWithoutLeakingBody(
	t *testing.T,
) {
	validTime := "2026-07-30T12:00:00Z"
	for _, test := range []struct {
		name string
		body string
	}{
		{
			name: "duplicate",
			body: `{"trade_id":42,"price":"1","price":"2","time":"` + validTime + `"}`,
		},
		{
			name: "trailing",
			body: `{"trade_id":42,"price":"1","time":"` + validTime + `"}{}`,
		},
		{
			name: "numeric price",
			body: `{"trade_id":42,"price":1,"time":"` + validTime + `"}`,
		},
		{
			name: "exponent price",
			body: `{"trade_id":42,"price":"1e0","time":"` + validTime + `"}`,
		},
		{
			name: "zero price",
			body: `{"trade_id":42,"price":"0","time":"` + validTime + `"}`,
		},
		{
			name: "missing time",
			body: `{"trade_id":42,"price":"1"}`,
		},
		{
			name: "invalid time",
			body: `{"trade_id":42,"price":"1","time":"yesterday"}`,
		},
		{
			name: "missing trade id",
			body: `{"price":"1","time":"` + validTime + `"}`,
		},
		{
			name: "fractional trade id",
			body: `{"trade_id":42.5,"price":"1","time":"` + validTime + `"}`,
		},
		{
			name: "array",
			body: `[]`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			doer := doerFunc(func(*http.Request) (*http.Response, error) {
				return providerTestResponse(http.StatusOK, test.body), nil
			})
			provider, err := New(providerTestConfig(
				t,
				ProviderCoinbaseExchange,
				doer,
			))
			if err != nil {
				t.Fatal(err)
			}
			response, fetchErr := provider.fetchCoinbase(
				context.Background(),
			)
			if response.Rate != "" ||
				!errors.Is(fetchErr, ErrInvalidResponse) ||
				strings.Contains(fetchErr.Error(), test.body) {
				t.Fatalf("Fetch() = %#v, %v", response, fetchErr)
			}
		})
	}

	t.Run("bounded body", func(t *testing.T) {
		body := strings.Repeat("x", int(MinimumMaxResponseBytes)+1)
		doer := doerFunc(func(*http.Request) (*http.Response, error) {
			return providerTestResponse(http.StatusOK, body), nil
		})
		config := providerTestConfig(
			t,
			ProviderCoinbaseExchange,
			doer,
		)
		config.MaxResponseBytes = MinimumMaxResponseBytes
		provider, err := New(config)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := provider.fetchCoinbase(
			context.Background(),
		); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("oversized Fetch() = %v", err)
		}
	})

	t.Run("safe dependency error", func(t *testing.T) {
		doer := doerFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("secret-dependency-detail")
		})
		provider, err := New(providerTestConfig(
			t,
			ProviderCoinbaseExchange,
			doer,
		))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := provider.fetchCoinbase(
			context.Background(),
		); !errors.Is(err, ErrRequestFailed) ||
			strings.Contains(err.Error(), "secret") {
			t.Fatalf("dependency Fetch() = %v", err)
		}
	})

	t.Run("status and close", func(t *testing.T) {
		closed := false
		doer := doerFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Body: closeFunc{
					Reader: strings.NewReader("secret response body"),
					close:  func() { closed = true },
				},
			}, nil
		})
		provider, err := New(providerTestConfig(
			t,
			ProviderCoinbaseExchange,
			doer,
		))
		if err != nil {
			t.Fatal(err)
		}
		_, fetchErr := provider.fetchCoinbase(context.Background())
		status, ok := StatusCode(fetchErr)
		if !closed ||
			!ok ||
			status != http.StatusTooManyRequests ||
			strings.Contains(fetchErr.Error(), "secret") {
			t.Fatalf(
				"status Fetch() = %v status=%d closed=%t",
				fetchErr,
				status,
				closed,
			)
		}
	})

	t.Run("redirected response rejected", func(t *testing.T) {
		doer := doerFunc(func(request *http.Request) (*http.Response, error) {
			redirected, err := http.NewRequest(
				http.MethodGet,
				"https://example.com/stolen",
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			response := providerTestResponse(
				http.StatusOK,
				`{"trade_id":42,"price":"1","time":"`+validTime+`"}`,
			)
			response.Request = redirected
			return response, nil
		})
		provider, err := New(providerTestConfig(
			t,
			ProviderCoinbaseExchange,
			doer,
		))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := provider.fetchCoinbase(
			context.Background(),
		); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("redirected Fetch() = %v", err)
		}
	})
}

type closeFunc struct {
	io.Reader
	close func()
}

func (body closeFunc) Close() error {
	body.close()
	return nil
}
