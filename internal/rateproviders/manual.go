package rateproviders

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/rates"
)

func (provider *Provider) configureManual(config Config) error {
	if config.EndpointURI != "" || !isNilDoer(config.Doer) {
		return ErrInvalidConfiguration
	}
	var metadata struct{}
	if err := decodeMetadata(
		config.PairMetadata,
		&metadata,
	); err != nil {
		return err
	}
	canonicalMetadata, err := rates.NewEvidence(config.PairMetadata)
	if err != nil ||
		!bytes.Equal(canonicalMetadata.JSON(), []byte("{}")) {
		return ErrInvalidConfiguration
	}
	rate, err := rates.ParsePositiveDecimal(config.FixedRate)
	if err != nil {
		return ErrInvalidConfiguration
	}
	normalized, err := rates.NormalizeProviderRate(
		rate,
		rates.DirectionDirect,
		rates.RoundingHalfEven,
	)
	if err != nil {
		return ErrInvalidConfiguration
	}
	provider.direction = rates.DirectionDirect
	provider.product = config.Scope.Pair().String()
	provider.fixedRate = normalized
	return nil
}

func (provider *Provider) fetchManual(
	ctx context.Context,
) (rates.FetchResponse, error) {
	if err := ctx.Err(); err != nil {
		return rates.FetchResponse{}, err
	}
	receivedAt := provider.now().UTC().Round(time.Microsecond)
	if receivedAt.IsZero() {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	evidence, err := json.Marshal(struct {
		Provider        ProviderCode `json:"provider"`
		Product         string       `json:"product"`
		Direction       string       `json:"direction"`
		Rounding        string       `json:"rounding"`
		Rate            string       `json:"rate"`
		ReceivedAt      string       `json:"received_at"`
		TimestampSource string       `json:"timestamp_source"`
		ConfigVersion   int64        `json:"config_version"`
	}{
		Provider:        provider.code,
		Product:         provider.product,
		Direction:       string(provider.direction),
		Rounding:        string(rates.RoundingHalfEven),
		Rate:            provider.fixedRate.String(),
		ReceivedAt:      receivedAt.Format(time.RFC3339Nano),
		TimestampSource: "COLLECTOR",
		ConfigVersion:   provider.scope.ConfigVersion(),
	})
	if err != nil {
		return rates.FetchResponse{}, ErrInvalidResponse
	}
	return rates.FetchResponse{
		ExternalEventID: "config-" +
			strconv.FormatInt(provider.scope.ConfigVersion(), 10) +
			"-" +
			receivedAt.Format(time.RFC3339Nano),
		Rate:             provider.fixedRate.String(),
		ObservedAt:       receivedAt,
		SourceValidUntil: receivedAt.Add(provider.validity),
		EvidenceJSON:     evidence,
	}, nil
}
