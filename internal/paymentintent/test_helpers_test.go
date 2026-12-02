package paymentintent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"strings"
	"time"
)

const (
	testAPIKeyID    = "00000000-0000-7000-8000-000000000001"
	testMerchantID  = "00000000-0000-7000-8000-000000000002"
	testStoreID     = "00000000-0000-7000-8000-000000000003"
	testFenceOwner  = "00000000-0000-7000-8000-000000000004"
	testQuoteID     = "00000000-0000-7000-8000-000000000005"
	testRatePairID  = "00000000-0000-7000-8000-000000000006"
	testTRONAddress = "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7"
)

type repositoryStub struct {
	claim         func(context.Context, ClaimCommand) (ClaimResult, error)
	complete      func(context.Context, ClaimFence, CreateCommand) (RepositoryResult, error)
	markRetryable func(context.Context, ClaimFence, string) error
}

func (stub *repositoryStub) Claim(
	ctx context.Context,
	command ClaimCommand,
) (ClaimResult, error) {
	if stub.claim == nil {
		return ClaimResult{}, errors.New("unexpected Claim call")
	}
	return stub.claim(ctx, command)
}

func (stub *repositoryStub) Complete(
	ctx context.Context,
	fence ClaimFence,
	command CreateCommand,
) (RepositoryResult, error) {
	if stub.complete == nil {
		return RepositoryResult{}, errors.New("unexpected Complete call")
	}
	return stub.complete(ctx, fence, command)
}

func (stub *repositoryStub) MarkRetryable(
	ctx context.Context,
	fence ClaimFence,
	code string,
) error {
	if stub.markRetryable == nil {
		return errors.New("unexpected MarkRetryable call")
	}
	return stub.markRetryable(ctx, fence, code)
}

type quoteProviderStub struct {
	calls int
	quote QuoteCandidate
	err   error
}

func (stub *quoteProviderStub) Quote(
	context.Context,
	QuoteRequest,
) (QuoteCandidate, error) {
	stub.calls++
	return cloneQuote(stub.quote), stub.err
}

type tokenIssuerStub struct {
	issueCalls        int
	recoverCalls      int
	issued            IssuedCheckoutToken
	recovered         []byte
	recoveredEnvelope CheckoutTokenEnvelope
	issueErr          error
	recoverErr        error
}

func (stub *tokenIssuerStub) Issue(
	context.Context,
	CheckoutTokenBinding,
) (IssuedCheckoutToken, error) {
	stub.issueCalls++
	return cloneIssued(stub.issued), stub.issueErr
}

func (stub *tokenIssuerStub) Recover(
	_ context.Context,
	_ CheckoutTokenBinding,
	envelope CheckoutTokenEnvelope,
) ([]byte, error) {
	stub.recoverCalls++
	stub.recoveredEnvelope = cloneEnvelope(envelope)
	return append([]byte(nil), stub.recovered...), stub.recoverErr
}

type checkoutURLBuilderStub struct {
	calls int
	err   error
}

func (stub *checkoutURLBuilderStub) BuildCheckoutURL(
	carrier []byte,
) (string, error) {
	stub.calls++
	if stub.err != nil {
		return "", stub.err
	}
	return "https://pay.example.com/checkout/" + string(carrier), nil
}

func validCreateInput() CreateInput {
	return CreateInput{
		APIKeyID:           testAPIKeyID,
		MerchantID:         testMerchantID,
		StoreID:            testStoreID,
		APIKeyVersion:      1,
		MerchantVersion:    2,
		StoreVersion:       3,
		IdempotencyKeyHash: sha256.Sum256([]byte("idempotency-key-0001")),
		ExternalOrderID:    "ORDER-10001",
		PricingCurrency:    "USD",
		PricingAmount:      "129.99",
		PaymentNetwork:     "TRON",
		PaymentAsset:       "USDT",
		Description:        "Order ORDER-10001",
		WebhookEndpointID:  "whep_01K4M7Z6Y2A3B4C5D6E7F8G9HJ",
		ReturnURL:          "https://shop.example.com/order/success",
		ExpiresInSeconds:   900,
		Metadata:           []byte(`{"customer_id":"10028"}`),
		ClientIP:           netip.MustParseAddr("203.0.113.10"),
	}
}

func validFence(generation int64) ClaimFence {
	fingerprint, err := createRequestFingerprint(validCreateInput())
	if err != nil {
		panic(err)
	}
	return ClaimFence{
		StoreID:            testStoreID,
		RouteScope:         CreateRouteScope,
		IdempotencyKeyHash: validCreateInput().IdempotencyKeyHash,
		RequestFingerprint: fingerprint,
		Owner:              testFenceOwner,
		Generation:         generation,
	}
}

func validQuote(now time.Time) QuoteCandidate {
	return QuoteCandidate{
		QuoteID:                 testQuoteID,
		QuoteNo:                 "q_01K4M7Z6Y2A3B4C5D6E7F8G9HJ",
		RatePairID:              testRatePairID,
		PairConfigVersion:       1,
		Rate:                    "1",
		SourceName:              "TEST_COMPOSITE",
		SourceRates:             []byte(`[]`),
		SourceObservedAt:        now.Add(-time.Second),
		SourceValidUntil:        now.Add(5 * time.Minute),
		ExpiresAt:               now.Add(4 * time.Minute),
		PlatformMarkupBPS:       0,
		MerchantMarkupBPS:       0,
		StoreMarkupBPS:          0,
		RoundingMode:            "CEILING",
		CalculatedPaymentAmount: "130",
	}
}

func validIssuedToken() IssuedCheckoutToken {
	return issuedTokenWithCharacter("A", 0x41)
}

func issuedTokenWithCharacter(
	character string,
	ciphertextByte byte,
) IssuedCheckoutToken {
	carrier := []byte("w2c_ck_" + strings.Repeat(character, 43))
	hash := sha256.Sum256(carrier)
	return IssuedCheckoutToken{
		Carrier: carrier,
		Envelope: CheckoutTokenEnvelope{
			Hash:       hash,
			Ciphertext: bytes.Repeat([]byte{ciphertextByte}, 66),
			Nonce:      bytes.Repeat([]byte{0x42}, 12),
			KeyVersion: 1,
		},
	}
}

func repositoryProjection(
	now time.Time,
	disposition string,
	quote QuoteCandidate,
	token CheckoutTokenEnvelope,
) RepositoryResult {
	return RepositoryResult{
		Disposition:     disposition,
		PaymentID:       "pi_01K4M7Z6Y2A3B4C5D6E7F8G9HJ",
		InvoiceNo:       "inv_01K4M7Z6Y2A3B4C5D6E7F8G9HJ",
		AttemptNo:       1,
		ExternalOrderID: "ORDER-10001",
		Status:          "PENDING",
		InvoiceVersion:  1,
		PricingCurrency: "USD",
		PricingAmount:   "129.99",
		Network:         "TRON",
		TokenStandard:   "TRC20",
		Asset:           "USDT",
		TokenContract:   OfficialTRC20USDT,
		PaymentAddress:  testTRONAddress,
		BaseAmount:      "130",
		ExpectedAmount:  "130.0001",
		ReceivedAmount:  "0",
		ConfirmedAmount: "0",
		Rate:            quote.Rate,
		RateDirection:   RateDirection,
		RateSource:      quote.SourceName,
		QuoteExpiresAt:  quote.ExpiresAt,
		QuoteLockedAt:   now,
		AmountLocked:    true,
		CreatedAt:       now,
		ExpiresAt:       now.Add(15 * time.Minute),
		CheckoutToken:   cloneEnvelope(token),
	}
}

func cloneIssued(value IssuedCheckoutToken) IssuedCheckoutToken {
	value.Carrier = append([]byte(nil), value.Carrier...)
	value.Envelope = cloneEnvelope(value.Envelope)
	return value
}

func serviceFixture(
	repository Repository,
	quotes QuoteProvider,
	tokens CheckoutTokenIssuer,
) (*Service, *checkoutURLBuilderStub) {
	checkout := &checkoutURLBuilderStub{}
	service, err := NewService(repository, quotes, tokens, checkout)
	if err != nil {
		panic(err)
	}
	return service, checkout
}
