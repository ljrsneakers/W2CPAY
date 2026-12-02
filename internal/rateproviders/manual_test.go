package rateproviders

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestManualFixedNeverUsesHTTPAndProducesCollectorEvidence(
	t *testing.T,
) {
	config := providerTestConfig(t, ProviderManualFixed, nil)
	config.FixedRate = "001.0050"
	provider, err := New(config)
	if err != nil ||
		provider.Code() != ProviderManualFixed ||
		provider.fixedRate.String() != "1.005" {
		t.Fatalf("New() = %#v, %v", provider, err)
	}
	response, err := provider.fetchManual(context.Background())
	expectedTime := providerTestNow().Round(time.Microsecond)
	if err != nil ||
		response.Rate != "1.005" ||
		!response.ObservedAt.Equal(expectedTime) ||
		!response.SourceValidUntil.Equal(
			expectedTime.Add(time.Minute),
		) {
		t.Fatalf("Fetch() = %#v, %v", response, err)
	}
	var evidence struct {
		Provider        ProviderCode `json:"provider"`
		Product         string       `json:"product"`
		Direction       string       `json:"direction"`
		Rounding        string       `json:"rounding"`
		Rate            string       `json:"rate"`
		ReceivedAt      string       `json:"received_at"`
		TimestampSource string       `json:"timestamp_source"`
		ConfigVersion   int64        `json:"config_version"`
	}
	if err := json.Unmarshal(response.EvidenceJSON, &evidence); err != nil {
		t.Fatal(err)
	}
	if evidence.Provider != ProviderManualFixed ||
		evidence.Product != "USDT/USD" ||
		evidence.Direction != "DIRECT" ||
		evidence.Rounding != "HALF_EVEN" ||
		evidence.Rate != "1.005" ||
		evidence.ReceivedAt != expectedTime.Format(time.RFC3339Nano) ||
		evidence.TimestampSource != "COLLECTOR" ||
		evidence.ConfigVersion != config.Scope.ConfigVersion() {
		t.Fatalf("evidence = %s", response.EvidenceJSON)
	}
}

func TestManualFixedRejectsNetworkAndInvalidConfiguration(
	t *testing.T,
) {
	base := providerTestConfig(t, ProviderManualFixed, nil)
	endpoint := base
	endpoint.EndpointURI = "https://api.kraken.com/0/public/Trades"
	doer := base
	doer.Doer = doerFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("manual fixed rate performed HTTP")
		return nil, nil
	})
	missingRate := base
	missingRate.FixedRate = ""
	zeroRate := base
	zeroRate.FixedRate = "0"
	floatSyntax := base
	floatSyntax.FixedRate = "1e0"
	metadata := base
	metadata.PairMetadata = []byte(`{"rate":"1"}`)
	duplicateMetadata := base
	duplicateMetadata.PairMetadata = []byte(`{"x":1,"x":2}`)
	for index, config := range []Config{
		endpoint,
		doer,
		missingRate,
		zeroRate,
		floatSyntax,
		metadata,
		duplicateMetadata,
	} {
		if provider, err := New(config); provider != nil ||
			!errors.Is(err, ErrInvalidConfiguration) {
			t.Errorf("invalid config %d = %#v, %v", index, provider, err)
		}
	}
}

func TestManualFixedFetchIsConcurrentAndContextSafe(t *testing.T) {
	provider, err := New(providerTestConfig(
		t,
		ProviderManualFixed,
		nil,
	))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := provider.fetchManual(ctx); !errors.Is(
		err,
		context.Canceled,
	) {
		t.Fatalf("cancelled Fetch() = %v", err)
	}

	var group sync.WaitGroup
	for range 32 {
		group.Go(func() {
			for range 20 {
				response, fetchErr := provider.fetchManual(
					context.Background(),
				)
				if fetchErr != nil || response.Rate != "1" {
					t.Errorf("concurrent Fetch() = %#v, %v", response, fetchErr)
					return
				}
			}
		})
	}
	group.Wait()
}
