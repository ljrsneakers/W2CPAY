package rateproviders

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/rates"
)

const (
	coinbaseHost     = "api.exchange.coinbase.com"
	coinbaseBasePath = "/products"
)

type coinbaseMetadata struct {
	ProductID string `json:"product_id"`
}

type coinbaseTicker struct {
	TradeID json.Number `json:"trade_id"`
	Price   string      `json:"price"`
	Time    string      `json:"time"`
}

func (provider *Provider) configureCoinbase(config Config) error {
	if isNilDoer(config.Doer) ||
		config.FixedRate != "" ||
		config.Scope.Pair().PaymentUnit() ==
			config.Scope.Pair().PricingUnit() {
		return ErrInvalidConfiguration
	}
	endpoint, err := trustedEndpoint(
		config.EndpointURI,
		coinbaseHost,
		coinbaseBasePath,
	)
	if err != nil {
		return err
	}
	var metadata coinbaseMetadata
	if err := decodeMetadata(
		config.PairMetadata,
		&metadata,
	); err != nil {
		return err
	}
	pair := config.Scope.Pair()
	switch metadata.ProductID {
	case pair.PaymentUnit() + "-" + pair.PricingUnit():
		provider.direction = rates.DirectionDirect
	case pair.PricingUnit() + "-" + pair.PaymentUnit():
		provider.direction = rates.DirectionInverse
	default:
		return ErrInvalidConfiguration
	}
	if !validProductCode(metadata.ProductID, 2*20+1) {
		return ErrInvalidConfiguration
	}
	provider.endpoint = endpoint
	provider.product = metadata.ProductID
	provider.doer = config.Doer
	return nil
}

func (provider *Provider) fetchCoinbase(
	ctx context.Context,
) (rates.FetchResponse, error) {
	target := cloneURL(provider.endpoint)
	target.Path = coinbaseBasePath +
		"/" +
		provider.product +
		"/ticker"
	body, _, err := provider.get(ctx, target)
	if err != nil {
		return rates.FetchResponse{}, err
	}
	canonical, err := canonicalResponse(body)
	if err != nil {
		return rates.FetchResponse{}, err
	}
	var ticker coinbaseTicker
	if err := json.Unmarshal(canonical, &ticker); err != nil {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	observedAt, err := time.Parse(time.RFC3339Nano, ticker.Time)
	if err != nil ||
		observedAt.IsZero() ||
		!validPositiveInteger(ticker.TradeID.String(), 20) {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	sourcePrice, err := rates.ParsePositiveDecimal(ticker.Price)
	if err != nil {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	normalized, err := normalizedRate(
		ticker.Price,
		provider.direction,
	)
	if err != nil {
		return rates.FetchResponse{}, err
	}
	evidence, err := json.Marshal(struct {
		Provider    ProviderCode `json:"provider"`
		Product     string       `json:"product"`
		Direction   string       `json:"direction"`
		Rounding    string       `json:"rounding"`
		TradeID     string       `json:"trade_id"`
		SourcePrice string       `json:"source_price"`
		SourceTime  string       `json:"source_time"`
	}{
		Provider:    provider.code,
		Product:     provider.product,
		Direction:   string(provider.direction),
		Rounding:    string(rates.RoundingHalfEven),
		TradeID:     ticker.TradeID.String(),
		SourcePrice: sourcePrice.String(),
		SourceTime:  observedAt.UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	return rates.FetchResponse{
		ExternalEventID:  ticker.TradeID.String(),
		Rate:             normalized.String(),
		ObservedAt:       observedAt.UTC().Round(0),
		SourceValidUntil: observedAt.UTC().Round(0).Add(provider.validity),
		EvidenceJSON:     evidence,
	}, nil
}

func validPositiveInteger(value string, maximumLength int) bool {
	if len(value) < 1 ||
		len(value) > maximumLength ||
		value[0] == '-' {
		return false
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	return err == nil && parsed > 0
}

func cloneURL(source *url.URL) *url.URL {
	if source == nil {
		return nil
	}
	result := *source
	return &result
}
