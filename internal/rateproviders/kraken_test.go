package rateproviders

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestKrakenFetchUsesLastTradeTimestampAndStableEvidence(
	t *testing.T,
) {
	body := `{"error":[],"result":{"USDT/USD":[["1.1250","2",1785412799.5,"b","m","",61044952]],"last":"1785412799500000000"}}`
	doer := doerFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet ||
			request.URL.String() !=
				"https://api.kraken.com/0/public/Trades?pair=USDTUSD&count=1&assetVersion=1" ||
			request.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected request: %#v", request)
		}
		return providerTestResponse(http.StatusOK, body), nil
	})
	provider, err := New(providerTestConfig(
		t,
		ProviderKrakenSpot,
		doer,
	))
	if err != nil {
		t.Fatal(err)
	}
	response, err := provider.fetchKraken(context.Background())
	expectedObservedAt, _ := time.Parse(
		time.RFC3339Nano,
		"2026-07-30T11:59:59.5Z",
	)
	if err != nil ||
		response.Rate != "1.125" ||
		!response.ObservedAt.Equal(expectedObservedAt) ||
		!response.SourceValidUntil.Equal(
			expectedObservedAt.Add(time.Minute),
		) {
		t.Fatalf("Fetch() = %#v, %v", response, err)
	}
	var evidence struct {
		Provider        ProviderCode `json:"provider"`
		Product         string       `json:"product"`
		ResultKey       string       `json:"result_key"`
		Direction       string       `json:"direction"`
		Rounding        string       `json:"rounding"`
		TradeID         string       `json:"trade_id"`
		SourcePrice     string       `json:"source_price"`
		SourceTime      string       `json:"source_time"`
		TimestampSource string       `json:"timestamp_source"`
	}
	if err := json.Unmarshal(response.EvidenceJSON, &evidence); err != nil {
		t.Fatal(err)
	}
	if evidence.Provider != ProviderKrakenSpot ||
		evidence.Product != "USDTUSD" ||
		evidence.ResultKey != "USDT/USD" ||
		evidence.Direction != "DIRECT" ||
		evidence.Rounding != "HALF_EVEN" ||
		evidence.TradeID != "61044952" ||
		evidence.SourcePrice != "1.125" ||
		evidence.SourceTime != "2026-07-30T11:59:59.5Z" ||
		evidence.TimestampSource != "PROVIDER_TRADE" ||
		strings.Contains(string(response.EvidenceJSON), `"received_at"`) ||
		strings.Contains(string(response.EvidenceJSON), `"raw_sha256"`) {
		t.Fatalf("evidence = %s", response.EvidenceJSON)
	}
}

func TestKrakenEvidenceIsStableAcrossIrrelevantTradeFields(
	t *testing.T,
) {
	bodies := []string{
		`{"error":[],"result":{"USDT/USD":[["1.1250","2",1785412799.5000000,"b","m","",61044952]],"last":"1785412799500000000"}}`,
		`{"error":[],"result":{"USDT/USD":[["1.125","999",1785412799.5,"s","l","note",61044952]],"last":"1785412800999999999"}}`,
	}
	index := 0
	doer := doerFunc(func(*http.Request) (*http.Response, error) {
		body := bodies[index]
		index++
		return providerTestResponse(http.StatusOK, body), nil
	})
	provider, err := New(providerTestConfig(
		t,
		ProviderKrakenSpot,
		doer,
	))
	if err != nil {
		t.Fatal(err)
	}
	first, err := provider.fetchKraken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := provider.fetchKraken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !first.ObservedAt.Equal(second.ObservedAt) ||
		first.Rate != second.Rate ||
		string(first.EvidenceJSON) != string(second.EvidenceJSON) {
		t.Fatalf(
			"same Kraken trade drifted: first=%#v second=%#v",
			first,
			second,
		)
	}
}

func TestKrakenNormalizesExplicitInverseDirection(t *testing.T) {
	doer := doerFunc(func(*http.Request) (*http.Response, error) {
		return providerTestResponse(
			http.StatusOK,
			`{"error":[],"result":{"USD/USDT":[["2","1",1785412800,"b","m","",61044953]],"last":"1785412800000000000"}}`,
		), nil
	})
	config := providerTestConfig(t, ProviderKrakenSpot, doer)
	config.PairMetadata = []byte(
		`{"request_pair":"USDUSDT","result_key":"USD/USDT","direction":"INVERSE"}`,
	)
	provider, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	response, err := provider.fetchKraken(context.Background())
	if err != nil || response.Rate != "0.5" {
		t.Fatalf("inverse Fetch() = %#v, %v", response, err)
	}
}

func TestKrakenRejectsUnsafeMetadataAndEndpoint(t *testing.T) {
	doer := doerFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid configuration performed HTTP")
		return nil, nil
	})
	base := providerTestConfig(t, ProviderKrakenSpot, doer)
	var tests []Config
	for _, metadata := range [][]byte{
		[]byte(`{}`),
		[]byte(`{"request_pair":"USDTUSD","result_key":"USDT/USD","direction":"SIDEWAYS"}`),
		[]byte(`{"request_pair":"USDUSDT","result_key":"USDT/USD","direction":"DIRECT"}`),
		[]byte(`{"request_pair":"USDTUSD","result_key":"USDT/USD","direction":"INVERSE"}`),
		[]byte(`{"request_pair":"USDTUSD&x=1","result_key":"USDT/USD","direction":"DIRECT"}`),
		[]byte(`{"request_pair":"usdtusd","result_key":"USDT/USD","direction":"DIRECT"}`),
		[]byte(`{"request_pair":"USDTUSD","result_key":"WRONG","direction":"DIRECT"}`),
		[]byte(`{"request_pair":"USDTUSD","result_key":"USDT/USD","direction":"DIRECT","token":"x"}`),
		[]byte(`{"request_pair":"USDTUSD","request_pair":"USDUSDT","result_key":"USDT/USD","direction":"DIRECT"}`),
		[]byte(`{"request_pair":"USDTUSD","result_key":"USDT/USD","direction":"DIRECT"} {}`),
	} {
		candidate := base
		candidate.PairMetadata = metadata
		tests = append(tests, candidate)
	}
	for _, endpoint := range []string{
		"http://api.kraken.com/0/public/Trades",
		"https://example.com/0/public/Trades",
		"https://api.kraken.com:443/0/public/Trades",
		"https://api.kraken.com/0/public/Trades/",
		"https://api.kraken.com/0/public/Trades?pair=x",
		"https://api.kraken.com/0/public/Ticker",
	} {
		candidate := base
		candidate.EndpointURI = endpoint
		tests = append(tests, candidate)
	}
	for index, candidate := range tests {
		if provider, err := New(candidate); provider != nil ||
			!errors.Is(err, ErrInvalidConfiguration) {
			t.Errorf("invalid config %d = %#v, %v", index, provider, err)
		}
	}
}

func TestKrakenRejectsProviderErrorsAmbiguousResultsAndInvalidTrades(
	t *testing.T,
) {
	validTrade := `[["1","1",1785412800,"b","m","",61044953]]`
	for _, test := range []struct {
		name string
		body string
	}{
		{
			name: "missing error",
			body: `{"result":{"USDT/USD":` + validTrade + `,"last":"1"}}`,
		},
		{
			name: "null error",
			body: `{"error":null,"result":{"USDT/USD":` + validTrade + `,"last":"1"}}`,
		},
		{
			name: "provider error",
			body: `{"error":["EGeneral:Permission denied"],"result":{}}`,
		},
		{
			name: "missing selected key",
			body: `{"error":[],"result":{"OTHER":` + validTrade + `,"last":"1"}}`,
		},
		{
			name: "ambiguous result",
			body: `{"error":[],"result":{"USDT/USD":` + validTrade + `,"OTHER":[],"last":"1"}}`,
		},
		{
			name: "missing last cursor",
			body: `{"error":[],"result":{"USDT/USD":` + validTrade + `}}`,
		},
		{
			name: "invalid last cursor",
			body: `{"error":[],"result":{"USDT/USD":` + validTrade + `,"last":"cursor"}}`,
		},
		{
			name: "no trades",
			body: `{"error":[],"result":{"USDT/USD":[],"last":"1"}}`,
		},
		{
			name: "multiple trades",
			body: `{"error":[],"result":{"USDT/USD":[["1","1",1785412800,"b","m","",1],["2","1",1785412801,"b","m","",2]],"last":"2"}}`,
		},
		{
			name: "short trade",
			body: `{"error":[],"result":{"USDT/USD":[["1",1785412800]],"last":"1"}}`,
		},
		{
			name: "numeric price",
			body: `{"error":[],"result":{"USDT/USD":[[1,"1",1785412800,"b","m","",1]],"last":"1"}}`,
		},
		{
			name: "invalid price",
			body: `{"error":[],"result":{"USDT/USD":[["NaN","1",1785412800,"b","m","",1]],"last":"1"}}`,
		},
		{
			name: "overprecise timestamp",
			body: `{"error":[],"result":{"USDT/USD":[["1","1",1785412800.1234567891,"b","m","",1]],"last":"1"}}`,
		},
		{
			name: "fractional trade id",
			body: `{"error":[],"result":{"USDT/USD":[["1","1",1785412800,"b","m","",1.5]],"last":"1"}}`,
		},
		{
			name: "nested duplicate",
			body: `{"error":[],"result":{"USDT/USD":` + validTrade + `,"USDT/USD":[],"last":"1"}}`,
		},
		{
			name: "trailing",
			body: `{"error":[],"result":{"USDT/USD":` + validTrade + `,"last":"1"}}{}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			doer := doerFunc(func(*http.Request) (*http.Response, error) {
				return providerTestResponse(http.StatusOK, test.body), nil
			})
			provider, err := New(providerTestConfig(
				t,
				ProviderKrakenSpot,
				doer,
			))
			if err != nil {
				t.Fatal(err)
			}
			response, fetchErr := provider.fetchKraken(
				context.Background(),
			)
			if response.Rate != "" ||
				!errors.Is(fetchErr, ErrInvalidResponse) ||
				strings.Contains(fetchErr.Error(), "Permission") {
				t.Fatalf("Fetch() = %#v, %v", response, fetchErr)
			}
		})
	}
}
