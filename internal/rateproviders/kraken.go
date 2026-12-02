package rateproviders

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/rates"
)

const (
	krakenHost       = "api.kraken.com"
	krakenTradesPath = "/0/public/Trades"
)

type krakenMetadata struct {
	RequestPair string              `json:"request_pair"`
	ResultKey   string              `json:"result_key"`
	Direction   rates.RateDirection `json:"direction"`
}

type krakenEnvelope struct {
	Error  json.RawMessage            `json:"error"`
	Result map[string]json.RawMessage `json:"result"`
}

type krakenTrade struct {
	Price      string
	ObservedAt time.Time
	TradeID    string
}

func (provider *Provider) configureKraken(config Config) error {
	if isNilDoer(config.Doer) ||
		config.FixedRate != "" ||
		config.Scope.Pair().PaymentUnit() ==
			config.Scope.Pair().PricingUnit() {
		return ErrInvalidConfiguration
	}
	endpoint, err := trustedEndpoint(
		config.EndpointURI,
		krakenHost,
		krakenTradesPath,
	)
	if err != nil {
		return err
	}
	var metadata krakenMetadata
	if err := decodeMetadata(
		config.PairMetadata,
		&metadata,
	); err != nil ||
		!metadata.Direction.Valid() ||
		!validProductCode(metadata.RequestPair, 64) {
		return ErrInvalidConfiguration
	}
	pair := config.Scope.Pair()
	expectedRequestPair := pair.PaymentUnit() + pair.PricingUnit()
	if metadata.Direction == rates.DirectionInverse {
		expectedRequestPair = pair.PricingUnit() + pair.PaymentUnit()
	}
	if metadata.RequestPair != expectedRequestPair {
		return ErrInvalidConfiguration
	}
	expectedResultKey := pair.PaymentUnit() +
		"/" +
		pair.PricingUnit()
	if metadata.Direction == rates.DirectionInverse {
		expectedResultKey = pair.PricingUnit() +
			"/" +
			pair.PaymentUnit()
	}
	if metadata.ResultKey != expectedResultKey {
		return ErrInvalidConfiguration
	}
	provider.endpoint = endpoint
	provider.direction = metadata.Direction
	provider.product = metadata.RequestPair
	provider.requestPair = metadata.RequestPair
	provider.resultKey = metadata.ResultKey
	provider.doer = config.Doer
	return nil
}

func (provider *Provider) fetchKraken(
	ctx context.Context,
) (rates.FetchResponse, error) {
	target := cloneURL(provider.endpoint)
	target.RawQuery = "pair=" +
		provider.requestPair +
		"&count=1&assetVersion=1"
	body, _, err := provider.get(ctx, target)
	if err != nil {
		return rates.FetchResponse{}, err
	}
	canonical, err := canonicalResponse(body)
	if err != nil {
		return rates.FetchResponse{}, err
	}
	var envelope krakenEnvelope
	if err := json.Unmarshal(canonical, &envelope); err != nil ||
		len(envelope.Error) == 0 ||
		len(envelope.Result) != 2 {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	var providerErrors []string
	if err := json.Unmarshal(
		envelope.Error,
		&providerErrors,
	); err != nil ||
		providerErrors == nil ||
		len(providerErrors) != 0 {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	tradesDocument, found := envelope.Result[provider.resultKey]
	if !found {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	var cursor string
	if err := json.Unmarshal(envelope.Result["last"], &cursor); err != nil ||
		!validPositiveInteger(cursor, 64) {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	var trades []json.RawMessage
	if err := json.Unmarshal(tradesDocument, &trades); err != nil ||
		len(trades) != 1 {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	trade, err := decodeKrakenTrade(trades[0])
	if err != nil {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	sourcePrice, err := rates.ParsePositiveDecimal(trade.Price)
	if err != nil {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	normalized, err := normalizedRate(
		trade.Price,
		provider.direction,
	)
	if err != nil {
		return rates.FetchResponse{}, err
	}
	evidence, err := json.Marshal(struct {
		Provider        ProviderCode `json:"provider"`
		Product         string       `json:"product"`
		ResultKey       string       `json:"result_key"`
		Direction       string       `json:"direction"`
		Rounding        string       `json:"rounding"`
		TradeID         string       `json:"trade_id"`
		SourcePrice     string       `json:"source_price"`
		SourceTime      string       `json:"source_time"`
		TimestampSource string       `json:"timestamp_source"`
	}{
		Provider:    provider.code,
		Product:     provider.requestPair,
		ResultKey:   provider.resultKey,
		Direction:   string(provider.direction),
		Rounding:    string(rates.RoundingHalfEven),
		TradeID:     trade.TradeID,
		SourcePrice: sourcePrice.String(),
		SourceTime: trade.ObservedAt.UTC().Format(
			time.RFC3339Nano,
		),
		TimestampSource: "PROVIDER_TRADE",
	})
	if err != nil {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	return rates.FetchResponse{
		ExternalEventID:  trade.TradeID,
		Rate:             normalized.String(),
		ObservedAt:       trade.ObservedAt,
		SourceValidUntil: trade.ObservedAt.Add(provider.validity),
		EvidenceJSON:     evidence,
	}, nil
}

func decodeKrakenTrade(document json.RawMessage) (krakenTrade, error) {
	var fields []json.RawMessage
	if err := json.Unmarshal(document, &fields); err != nil ||
		len(fields) != 7 {
		return krakenTrade{}, ErrInvalidResponse
	}
	var price string
	var timestamp json.Number
	var tradeID json.Number
	if err := json.Unmarshal(fields[0], &price); err != nil ||
		json.Unmarshal(fields[2], &timestamp) != nil ||
		json.Unmarshal(fields[6], &tradeID) != nil ||
		!validPositiveInteger(tradeID.String(), 20) {
		return krakenTrade{}, ErrInvalidResponse
	}
	observedAt, err := parseKrakenTradeTime(timestamp.String())
	if err != nil {
		return krakenTrade{}, ErrInvalidResponse
	}
	return krakenTrade{
		Price:      price,
		ObservedAt: observedAt,
		TradeID:    tradeID.String(),
	}, nil
}

func parseKrakenTradeTime(value string) (time.Time, error) {
	if len(value) < 1 || len(value) > 30 || strings.HasPrefix(value, "-") {
		return time.Time{}, ErrInvalidResponse
	}
	parts := strings.Split(value, ".")
	if len(parts) > 2 ||
		!validPositiveInteger(parts[0], 12) {
		return time.Time{}, ErrInvalidResponse
	}
	seconds, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || seconds > 253402300799 {
		return time.Time{}, ErrInvalidResponse
	}
	var nanoseconds int64
	if len(parts) == 2 {
		fraction := parts[1]
		if len(fraction) < 1 || len(fraction) > 9 {
			return time.Time{}, ErrInvalidResponse
		}
		for _, character := range []byte(fraction) {
			if character < '0' || character > '9' {
				return time.Time{}, ErrInvalidResponse
			}
		}
		fraction += strings.Repeat("0", 9-len(fraction))
		nanoseconds, err = strconv.ParseInt(fraction, 10, 64)
		if err != nil {
			return time.Time{}, ErrInvalidResponse
		}
	}
	result := time.Unix(seconds, nanoseconds).
		UTC().
		Round(time.Microsecond)
	if result.IsZero() {
		return time.Time{}, errors.New("invalid Kraken trade time")
	}
	return result, nil
}

func validProductCode(value string, maximum int) bool {
	if len(value) < 3 ||
		len(value) > maximum ||
		value[0] == '-' ||
		value[len(value)-1] == '-' {
		return false
	}
	for _, character := range []byte(value) {
		if (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '-' {
			continue
		}
		return false
	}
	return true
}

func normalizedRate(
	raw string,
	direction rates.RateDirection,
) (rates.Decimal, error) {
	rate, err := rates.ParsePositiveDecimal(raw)
	if err != nil {
		return rates.Decimal{}, ErrInvalidResponse
	}
	normalized, err := rates.NormalizeProviderRate(
		rate,
		direction,
		rates.RoundingHalfEven,
	)
	if err != nil {
		return rates.Decimal{}, ErrInvalidResponse
	}
	return normalized, nil
}
