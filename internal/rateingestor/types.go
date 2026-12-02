// Package rateingestor leases trusted rate sources, collects exact decimal
// observations, and persists them through narrow PostgreSQL functions.
package rateingestor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/rates"
)

const (
	OfficialTRONUSDTContract = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
	maxMetadataBytes         = 8 * 1024
	maxExternalObservationID = 256
)

var (
	ErrInvalidConfiguration = errors.New("invalid rate ingestor configuration")
	ErrInvalidContract      = errors.New("invalid rate ingestor database contract")
	ErrDatabaseUnavailable  = errors.New("rate ingestor database unavailable")
	ErrCollectionFailed     = errors.New("rate observation collection failed")

	uuidPattern = regexp.MustCompile(
		`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
	)
	errorCodePattern = regexp.MustCompile(
		`^[A-Z0-9][A-Z0-9_.:-]{0,63}$`,
	)
)

type Claim struct {
	ProviderPairConfigID      string
	ProviderPairConfigVersion int32
	ProviderID                string
	ProviderConfigVersion     int32
	ProviderCode              string
	ProviderType              string
	TrustDomain               string
	ProviderMetadata          []byte
	EndpointID                string
	EndpointConfigVersion     int32
	EndpointCode              string
	EndpointKind              string
	EndpointURI               *string
	AuthScheme                string
	CredentialSecretRef       *string
	CredentialFingerprint     []byte
	EndpointMetadata          []byte
	RatePairID                string
	RatePairConfigVersion     int32
	PricingCurrencyCode       string
	PricingCurrencyKind       string
	PaymentNetwork            string
	PaymentChainID            string
	PaymentAsset              string
	PaymentTokenStandard      string
	PaymentContractAddress    string
	PaymentAssetDecimals      int16
	Direction                 string
	SourceName                string
	PairMetadata              []byte
	PollInterval              time.Duration
	ConnectTimeout            time.Duration
	RequestTimeout            time.Duration
	MaxResponseBytes          int
	MaxRedirects              int16
	MaxObservationAge         time.Duration
	MaxFutureSkew             time.Duration
	MaxValidity               time.Duration
	FixedRate                 *string
	LeaseOwner                string
	LeaseGeneration           int64
	LeaseExpiresAt            time.Time
}

// ValidateV1 checks the application copy of the V1 settlement and provider
// boundary. PostgreSQL performs the authoritative checks again during ingest.
func (claim Claim) ValidateV1(maxResponseBytes int) error {
	if !validUUID(claim.ProviderPairConfigID) ||
		claim.ProviderPairConfigVersion < 1 ||
		!validUUID(claim.ProviderID) ||
		claim.ProviderConfigVersion < 1 ||
		!rates.ValidBackendID(claim.ProviderCode) ||
		!rates.ValidTrustDomain(claim.TrustDomain) ||
		!validJSONObject(claim.ProviderMetadata, maxMetadataBytes) ||
		!validUUID(claim.EndpointID) ||
		claim.EndpointConfigVersion < 1 ||
		!rates.ValidBackendID(claim.EndpointCode) ||
		!validJSONObject(claim.EndpointMetadata, maxMetadataBytes) ||
		!validUUID(claim.RatePairID) ||
		claim.RatePairConfigVersion < 1 ||
		!validCurrencyCode(claim.PricingCurrencyCode) ||
		(claim.PricingCurrencyKind != "FIAT" &&
			claim.PricingCurrencyKind != "CRYPTO") ||
		claim.PaymentNetwork != "TRON" ||
		claim.PaymentChainID != "mainnet" ||
		claim.PaymentAsset != "USDT" ||
		claim.PaymentTokenStandard != "TRC20" ||
		claim.PaymentContractAddress != OfficialTRONUSDTContract ||
		claim.PaymentAssetDecimals != 6 ||
		claim.Direction != "PRICING_UNITS_PER_PAYMENT_UNIT" ||
		!rates.ValidSourceName(claim.SourceName) ||
		!validJSONObject(claim.PairMetadata, maxMetadataBytes) ||
		claim.PollInterval < 5*time.Second ||
		claim.ConnectTimeout < 100*time.Millisecond ||
		claim.RequestTimeout < claim.ConnectTimeout ||
		claim.RequestTimeout > 30*time.Second ||
		claim.MaxResponseBytes < 1024 ||
		claim.MaxResponseBytes > maxResponseBytes ||
		claim.MaxRedirects != 0 ||
		claim.MaxObservationAge <= 0 ||
		claim.MaxObservationAge > 24*time.Hour ||
		claim.MaxFutureSkew < 0 ||
		claim.MaxFutureSkew > 5*time.Minute ||
		claim.MaxValidity <= 0 ||
		claim.MaxValidity > 24*time.Hour ||
		!validUUID(claim.LeaseOwner) ||
		claim.LeaseGeneration < 1 ||
		claim.LeaseExpiresAt.IsZero() {
		return ErrInvalidContract
	}

	switch claim.ProviderType {
	case "MARKET_API":
		if (claim.ProviderCode == "COINBASE_EXCHANGE" &&
			claim.TrustDomain != "coinbase.com") ||
			(claim.ProviderCode == "KRAKEN_SPOT" &&
				claim.TrustDomain != "kraken.com") ||
			(claim.ProviderCode != "COINBASE_EXCHANGE" &&
				claim.ProviderCode != "KRAKEN_SPOT") {
			return ErrInvalidContract
		}
		if claim.EndpointKind != "HTTPS_JSON" ||
			claim.EndpointURI == nil ||
			!strings.HasPrefix(*claim.EndpointURI, "https://") ||
			claim.AuthScheme != "NONE" ||
			claim.CredentialSecretRef != nil ||
			len(claim.CredentialFingerprint) != 0 ||
			claim.FixedRate != nil {
			return ErrInvalidContract
		}
	case "MANUAL_FIXED":
		if claim.ProviderCode != "MANUAL_FIXED" {
			return ErrInvalidContract
		}
		if claim.EndpointKind != "INTERNAL_FIXED" ||
			claim.EndpointURI != nil ||
			claim.AuthScheme != "NONE" ||
			claim.CredentialSecretRef != nil ||
			len(claim.CredentialFingerprint) != 0 ||
			claim.FixedRate == nil {
			return ErrInvalidContract
		}
		if _, err := rates.ParsePositiveDecimal(*claim.FixedRate); err != nil {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}

type Sample struct {
	ExternalObservationID string
	Rate                  string
	ObservedAt            time.Time
	ValidUntil            time.Time
	EvidenceJSON          []byte
}

func (sample Sample) valid() bool {
	if len(sample.ExternalObservationID) < 1 ||
		len(sample.ExternalObservationID) > maxExternalObservationID ||
		sample.ExternalObservationID != strings.TrimSpace(
			sample.ExternalObservationID,
		) ||
		strings.IndexFunc(sample.ExternalObservationID, func(r rune) bool {
			return r < 0x20 || r == 0x7f
		}) >= 0 ||
		sample.ObservedAt.IsZero() ||
		sample.ValidUntil.IsZero() ||
		!sample.ValidUntil.After(sample.ObservedAt) {
		return false
	}
	if _, err := rates.ParsePositiveDecimal(sample.Rate); err != nil {
		return false
	}
	evidence, err := rates.NewEvidence(sample.EvidenceJSON)
	return err == nil &&
		evidence.Valid() &&
		bytes.Equal(evidence.JSON(), sample.EvidenceJSON)
}

type PollOutcome string

const (
	OutcomeSuccess          PollOutcome = "SUCCESS"
	OutcomeTransientFailure PollOutcome = "TRANSIENT_FAILURE"
	OutcomePermanentFailure PollOutcome = "PERMANENT_FAILURE"
)

type Failure struct {
	Outcome    PollOutcome
	Code       string
	HTTPStatus *int
}

func (failure Failure) valid() bool {
	if failure.Outcome != OutcomeTransientFailure &&
		failure.Outcome != OutcomePermanentFailure {
		return false
	}
	if !errorCodePattern.MatchString(failure.Code) {
		return false
	}
	return failure.HTTPStatus == nil ||
		(*failure.HTTPStatus >= 100 && *failure.HTTPStatus <= 599)
}

// Collector owns provider-specific HTTP parsing. Failures are classified into
// bounded, non-sensitive codes before crossing into the scheduler.
type Collector interface {
	Collect(context.Context, Claim) (Sample, *Failure)
}

type Repository interface {
	Claim(context.Context, string, int, int) ([]Claim, error)
	Ingest(context.Context, Claim, Sample) (IngestResult, error)
	Complete(context.Context, Claim, Completion) (CompleteResult, error)
}

type IngestResult struct {
	Status         string
	ObservationID  *string
	Replayed       bool
	EvidenceSHA256 []byte
}

type Completion struct {
	Outcome    PollOutcome
	ErrorCode  *string
	HTTPStatus *int
	Latency    time.Duration
}

type CompleteResult struct {
	Status              string
	SourceStatus        *string
	ConsecutiveFailures *int32
	NextPollAt          *time.Time
}

func validUUID(value string) bool {
	return uuidPattern.MatchString(value)
}

func validCurrencyCode(value string) bool {
	if len(value) < 2 || len(value) > 20 {
		return false
	}
	for _, character := range []byte(value) {
		if (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func validJSONObject(document []byte, maximum int) bool {
	if len(document) < 2 || len(document) > maximum {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil || value == nil {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

func isNilDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
