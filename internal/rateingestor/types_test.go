package rateingestor

import (
	"testing"
	"time"
)

func TestClaimValidateV1AcceptsFiatAndCryptoPricing(t *testing.T) {
	for _, kind := range []string{"FIAT", "CRYPTO"} {
		claim := validTestClaim()
		claim.PricingCurrencyKind = kind
		if err := claim.ValidateV1(64 << 10); err != nil {
			t.Fatalf("kind %s rejected: %v", kind, err)
		}
	}
}

func TestClaimValidateV1RejectsSettlementAndCredentialDrift(t *testing.T) {
	testCases := map[string]func(*Claim){
		"network": func(claim *Claim) {
			claim.PaymentNetwork = "ETHEREUM"
		},
		"contract": func(claim *Claim) {
			claim.PaymentContractAddress = "TWrong"
		},
		"direction": func(claim *Claim) {
			claim.Direction = "PAYMENT_UNITS_PER_PRICING_UNIT"
		},
		"credential reference": func(claim *Claim) {
			value := "vault://rates/key"
			claim.CredentialSecretRef = &value
			claim.AuthScheme = "API_KEY_HEADER"
			claim.CredentialFingerprint = make([]byte, 32)
		},
		"response ceiling": func(claim *Claim) {
			claim.MaxResponseBytes = 128 << 10
		},
	}
	for name, mutate := range testCases {
		t.Run(name, func(t *testing.T) {
			claim := validTestClaim()
			mutate(&claim)
			if err := claim.ValidateV1(64 << 10); err == nil {
				t.Fatal("expected validation failure")
			}
		})
	}
}

func TestSampleRequiresCanonicalExactDecimalEvidence(t *testing.T) {
	sample := validTestSample()
	if !sample.valid() {
		t.Fatal("valid sample rejected")
	}

	nonCanonical := sample
	nonCanonical.EvidenceJSON = []byte(`{"z":1, "a":2}`)
	if nonCanonical.valid() {
		t.Fatal("non-canonical evidence accepted")
	}

	exponent := sample
	exponent.Rate = "1e0"
	if exponent.valid() {
		t.Fatal("exponent decimal accepted")
	}

	duplicate := sample
	duplicate.EvidenceJSON = []byte(`{"provider":"x","provider":"y"}`)
	if duplicate.valid() {
		t.Fatal("duplicate evidence key accepted")
	}
}

func validTestClaim() Claim {
	endpointURI := "https://api.exchange.coinbase.com/products/USDT-USD/ticker"
	return Claim{
		ProviderPairConfigID:      "018f47d2-4c5e-7a4b-8c6d-123456789001",
		ProviderPairConfigVersion: 1,
		ProviderID:                "018f47d2-4c5e-7a4b-8c6d-123456789002",
		ProviderConfigVersion:     1,
		ProviderCode:              "COINBASE_EXCHANGE",
		ProviderType:              "MARKET_API",
		TrustDomain:               "coinbase.com",
		ProviderMetadata:          []byte(`{}`),
		EndpointID:                "018f47d2-4c5e-7a4b-8c6d-123456789003",
		EndpointConfigVersion:     1,
		EndpointCode:              "USDT_USD",
		EndpointKind:              "HTTPS_JSON",
		EndpointURI:               &endpointURI,
		AuthScheme:                "NONE",
		EndpointMetadata:          []byte(`{}`),
		RatePairID:                "018f47d2-4c5e-7a4b-8c6d-123456789004",
		RatePairConfigVersion:     1,
		PricingCurrencyCode:       "USD",
		PricingCurrencyKind:       "FIAT",
		PaymentNetwork:            "TRON",
		PaymentChainID:            "mainnet",
		PaymentAsset:              "USDT",
		PaymentTokenStandard:      "TRC20",
		PaymentContractAddress:    OfficialTRONUSDTContract,
		PaymentAssetDecimals:      6,
		Direction:                 "PRICING_UNITS_PER_PAYMENT_UNIT",
		SourceName:                "COINBASE",
		PairMetadata:              []byte(`{"product_id":"USDT-USD"}`),
		PollInterval:              10 * time.Second,
		ConnectTimeout:            time.Second,
		RequestTimeout:            2 * time.Second,
		MaxResponseBytes:          16 << 10,
		MaxRedirects:              0,
		MaxObservationAge:         time.Minute,
		MaxFutureSkew:             30 * time.Second,
		MaxValidity:               30 * time.Second,
		LeaseOwner:                "018f47d2-4c5e-4a4b-8c6d-123456789005",
		LeaseGeneration:           1,
		LeaseExpiresAt:            time.Now().Add(time.Minute).UTC(),
	}
}

func validTestSample() Sample {
	now := time.Now().UTC().Round(0)
	return Sample{
		ExternalObservationID: "observation-1",
		Rate:                  "1.0001",
		ObservedAt:            now,
		ValidUntil:            now.Add(30 * time.Second),
		EvidenceJSON:          []byte(`{"provider":"coinbase"}`),
	}
}
