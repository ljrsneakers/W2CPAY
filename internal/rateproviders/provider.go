package rateproviders

import (
	"context"
	"net/http"
	"net/url"
	"reflect"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/rates"
)

const (
	DefaultMaxResponseBytes int64 = 64 << 10
	MinimumMaxResponseBytes int64 = 1024
	MaximumMaxResponseBytes int64 = 1 << 20
	MaximumValidity               = 24 * time.Hour
)

type ProviderCode string

const (
	ProviderCoinbaseExchange ProviderCode = "COINBASE_EXCHANGE"
	ProviderKrakenSpot       ProviderCode = "KRAKEN_SPOT"
	ProviderManualFixed      ProviderCode = "MANUAL_FIXED"
)

// HTTPDoer must honor request contexts and must not follow redirects. The
// ratehttp package supplies the production implementation with DNS rebinding,
// proxy, destination, and redirect controls.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// Config contains only public, database-authoritative provider configuration.
// Credentials must not be placed in EndpointURI or PairMetadata.
type Config struct {
	ProviderCode     ProviderCode
	EndpointURI      string
	Scope            rates.PairScope
	PairMetadata     []byte
	FixedRate        string
	Validity         time.Duration
	MaxResponseBytes int64
	Doer             HTTPDoer
	Now              func() time.Time
}

// Provider is immutable after construction and implements rates.Provider.
type Provider struct {
	code             ProviderCode
	scope            rates.PairScope
	endpoint         *url.URL
	direction        rates.RateDirection
	product          string
	requestPair      string
	resultKey        string
	fixedRate        rates.Decimal
	validity         time.Duration
	maxResponseBytes int64
	doer             HTTPDoer
	now              func() time.Time
}

func New(config Config) (*Provider, error) {
	if !config.Scope.Valid() ||
		config.Validity < time.Second ||
		config.Validity > MaximumValidity {
		return nil, ErrInvalidConfiguration
	}
	if config.MaxResponseBytes == 0 {
		config.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if config.MaxResponseBytes < MinimumMaxResponseBytes ||
		config.MaxResponseBytes > MaximumMaxResponseBytes {
		return nil, ErrInvalidConfiguration
	}
	if config.Now == nil {
		config.Now = time.Now
	}

	provider := &Provider{
		code:             config.ProviderCode,
		scope:            config.Scope,
		validity:         config.Validity,
		maxResponseBytes: config.MaxResponseBytes,
		now:              config.Now,
	}
	var err error
	switch config.ProviderCode {
	case ProviderCoinbaseExchange:
		err = provider.configureCoinbase(config)
	case ProviderKrakenSpot:
		err = provider.configureKraken(config)
	case ProviderManualFixed:
		err = provider.configureManual(config)
	default:
		err = ErrInvalidConfiguration
	}
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return provider, nil
}

func (provider *Provider) Code() ProviderCode {
	if provider == nil {
		return ""
	}
	return provider.code
}

func (provider *Provider) Scope() rates.PairScope {
	if provider == nil {
		return rates.PairScope{}
	}
	return provider.scope
}

func (provider *Provider) Fetch(
	ctx context.Context,
	request rates.FetchRequest,
) (rates.FetchResponse, error) {
	if provider == nil ||
		provider.now == nil ||
		ctx == nil ||
		request.Pair() != provider.scope.Pair() {
		return rates.FetchResponse{}, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return rates.FetchResponse{}, err
	}
	switch provider.code {
	case ProviderCoinbaseExchange:
		return provider.fetchCoinbase(ctx)
	case ProviderKrakenSpot:
		return provider.fetchKraken(ctx)
	case ProviderManualFixed:
		return provider.fetchManual(ctx)
	default:
		return rates.FetchResponse{}, ErrInvalidConfiguration
	}
}

func isNilDoer(doer HTTPDoer) bool {
	if doer == nil {
		return true
	}
	value := reflect.ValueOf(doer)
	switch value.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
