package paymentintent

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestServiceCreateClaimsBeforeQuoteAndCompletesWithFence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	quote := validQuote(now)
	issued := validIssuedToken()
	fence := validFence(7)
	var (
		claimed   ClaimCommand
		completed CreateCommand
	)
	repository := &repositoryStub{
		claim: func(
			_ context.Context,
			command ClaimCommand,
		) (ClaimResult, error) {
			claimed = command
			return ClaimResult{
				Disposition: DispositionClaimed,
				Fence:       fence,
			}, nil
		},
		complete: func(
			_ context.Context,
			gotFence ClaimFence,
			command CreateCommand,
		) (RepositoryResult, error) {
			if gotFence != fence {
				t.Fatalf("complete fence = %#v, want %#v", gotFence, fence)
			}
			completed = cloneCreateCommand(command)
			return repositoryProjection(
				now,
				DispositionCreated,
				quote,
				issued.Envelope,
			), nil
		},
	}
	quotes := &quoteProviderStub{quote: quote}
	tokens := &tokenIssuerStub{issued: issued}
	service, checkout := serviceFixture(repository, quotes, tokens)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := service.Create(ctx, validCreateInput())
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	defer wipeCommand(&completed)

	if quotes.calls != 1 ||
		tokens.issueCalls != 1 ||
		tokens.recoverCalls != 0 ||
		checkout.calls != 1 {
		t.Fatalf(
			"calls quote=%d issue=%d recover=%d checkout=%d",
			quotes.calls,
			tokens.issueCalls,
			tokens.recoverCalls,
			checkout.calls,
		)
	}
	if claimed.RequestFingerprint == [32]byte{} ||
		claimed.IdempotencyKeyHash !=
			validCreateInput().IdempotencyKeyHash ||
		completed.RequestFingerprint != claimed.RequestFingerprint ||
		completed.ClientIP != validCreateInput().ClientIP ||
		completed.Quote.QuoteID != quote.QuoteID ||
		!equalEnvelope(completed.CheckoutToken, issued.Envelope) {
		t.Fatalf(
			"claim = %#v, complete = %#v",
			claimed,
			completed,
		)
	}
	if result.Disposition != DispositionCreated ||
		result.Data.Pricing.Currency != "USD" ||
		result.Data.Pricing.Amount != "129.99" ||
		result.Data.Payment.Network != "TRON" ||
		result.Data.Payment.Asset != "USDT" ||
		result.Data.Payment.ExpectedAmount != "130.0001" ||
		result.Data.CheckoutURL == "" {
		t.Fatalf("result = %#v", result)
	}
}

func TestServiceReplayDoesNotCallQuoteOrIssueToken(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	historicalQuote := validQuote(now)
	historicalQuote.Rate = "0.999"
	issued := validIssuedToken()
	replay := repositoryProjection(
		now,
		DispositionReplayed,
		historicalQuote,
		issued.Envelope,
	)
	repository := &repositoryStub{
		claim: func(
			context.Context,
			ClaimCommand,
		) (ClaimResult, error) {
			return ClaimResult{
				Disposition: DispositionReplayed,
				Replay:      replay,
			}, nil
		},
	}
	quotes := &quoteProviderStub{
		err: errors.New("provider is down"),
	}
	tokens := &tokenIssuerStub{
		issueErr:  errors.New("must not issue"),
		recovered: issued.Carrier,
	}
	service, _ := serviceFixture(repository, quotes, tokens)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := service.Create(ctx, validCreateInput())
	if err != nil {
		t.Fatalf("Create() replay error = %v", err)
	}
	if quotes.calls != 0 ||
		tokens.issueCalls != 0 ||
		tokens.recoverCalls != 1 {
		t.Fatalf(
			"calls quote=%d issue=%d recover=%d",
			quotes.calls,
			tokens.issueCalls,
			tokens.recoverCalls,
		)
	}
	if result.Disposition != DispositionReplayed ||
		result.Data.Quote.Rate != historicalQuote.Rate {
		t.Fatalf("replay = %#v", result)
	}
}

func TestServiceTxBConcurrentWinnerReplayUsesWinnerCheckoutToken(
	t *testing.T,
) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	losingQuote := validQuote(now)
	losingQuote.Rate = "1.01"
	losingToken := issuedTokenWithCharacter("A", 0x41)

	winningQuote := validQuote(now)
	winningQuote.Rate = "0.99"
	winningQuote.SourceName = "WINNING_COMPOSITE"
	winningQuote.ExpiresAt = now.Add(3 * time.Minute)
	winningToken := issuedTokenWithCharacter("B", 0x51)
	winningProjection := repositoryProjection(
		now,
		DispositionReplayed,
		winningQuote,
		winningToken.Envelope,
	)

	repository := &repositoryStub{
		claim: func(
			context.Context,
			ClaimCommand,
		) (ClaimResult, error) {
			return ClaimResult{
				Disposition: DispositionClaimed,
				Fence:       validFence(11),
			}, nil
		},
		complete: func(
			context.Context,
			ClaimFence,
			CreateCommand,
		) (RepositoryResult, error) {
			// Another Idempotency-Key for the same Store/order committed
			// between this request's Tx A and Tx B.
			return winningProjection, nil
		},
	}
	quotes := &quoteProviderStub{quote: losingQuote}
	tokens := &tokenIssuerStub{
		issued:    losingToken,
		recovered: winningToken.Carrier,
	}
	service, _ := serviceFixture(repository, quotes, tokens)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := service.Create(ctx, validCreateInput())
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if result.Disposition != DispositionReplayed ||
		quotes.calls != 1 ||
		tokens.issueCalls != 1 ||
		tokens.recoverCalls != 1 ||
		!equalEnvelope(
			tokens.recoveredEnvelope,
			winningToken.Envelope,
		) {
		t.Fatalf(
			"result=%#v calls quote=%d issue=%d recover=%d envelope=%#v",
			result,
			quotes.calls,
			tokens.issueCalls,
			tokens.recoverCalls,
			tokens.recoveredEnvelope,
		)
	}
	if !strings.Contains(
		result.Data.CheckoutURL,
		string(winningToken.Carrier),
	) ||
		strings.Contains(
			result.Data.CheckoutURL,
			string(losingToken.Carrier),
		) ||
		result.Data.Quote.Rate != winningQuote.Rate ||
		result.Data.Quote.Source != winningQuote.SourceName {
		t.Fatalf(
			"response did not use winning projection/token: %#v",
			result,
		)
	}
	wipeEnvelope(&tokens.recoveredEnvelope)
}

func TestServiceCanonicalFingerprintIgnoresAmountAndMetadataFormatting(
	t *testing.T,
) {
	var fingerprints [][32]byte
	repository := &repositoryStub{
		claim: func(
			_ context.Context,
			command ClaimCommand,
		) (ClaimResult, error) {
			fingerprints = append(
				fingerprints,
				command.RequestFingerprint,
			)
			return ClaimResult{}, ErrIdempotencyConflict
		},
	}
	service, _ := serviceFixture(
		repository,
		&quoteProviderStub{},
		&tokenIssuerStub{},
	)
	first := validCreateInput()
	first.PricingAmount = "00129.9900"
	first.Metadata = []byte(`{"b":2,"a":1}`)
	second := validCreateInput()
	second.PricingAmount = "129.99"
	second.Metadata = []byte(`{ "a" : 1, "b" : 2 }`)

	for _, input := range []CreateInput{first, second} {
		ctx, cancel := context.WithTimeout(
			context.Background(),
			time.Second,
		)
		_, err := service.Create(ctx, input)
		cancel()
		if !errors.Is(err, ErrIdempotencyConflict) {
			t.Fatalf("Create() error = %v", err)
		}
	}
	if len(fingerprints) != 2 ||
		fingerprints[0] != fingerprints[1] {
		t.Fatalf("fingerprints = %x", fingerprints)
	}
}

func TestServiceMarksFencedClaimRetryableAfterQuoteFailure(t *testing.T) {
	fence := validFence(9)
	var (
		markedFence ClaimFence
		markedCode  string
		cleanupLive bool
	)
	repository := &repositoryStub{
		claim: func(
			context.Context,
			ClaimCommand,
		) (ClaimResult, error) {
			return ClaimResult{
				Disposition: DispositionClaimed,
				Fence:       fence,
			}, nil
		},
		markRetryable: func(
			ctx context.Context,
			gotFence ClaimFence,
			code string,
		) error {
			markedFence = gotFence
			markedCode = code
			cleanupLive = ctx.Err() == nil
			_, hasDeadline := ctx.Deadline()
			if !hasDeadline {
				t.Error("cleanup context has no deadline")
			}
			return nil
		},
	}
	service, _ := serviceFixture(
		repository,
		&quoteProviderStub{err: ErrQuoteUnavailable},
		&tokenIssuerStub{},
	)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_, err := service.Create(ctx, validCreateInput())
	cancel()
	if !errors.Is(err, ErrQuoteUnavailable) ||
		markedFence != fence ||
		markedCode != "QUOTE_UNAVAILABLE" ||
		!cleanupLive {
		t.Fatalf(
			"error=%v fence=%#v code=%q live=%t",
			err,
			markedFence,
			markedCode,
			cleanupLive,
		)
	}
}

func TestServiceRejectsInvalidRepositoryTRONChecksum(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	quote := validQuote(now)
	issued := validIssuedToken()
	result := repositoryProjection(
		now,
		DispositionCreated,
		quote,
		issued.Envelope,
	)
	result.PaymentAddress =
		"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u"
	repository := &repositoryStub{
		claim: func(
			context.Context,
			ClaimCommand,
		) (ClaimResult, error) {
			return ClaimResult{
				Disposition: DispositionClaimed,
				Fence:       validFence(1),
			}, nil
		},
		complete: func(
			context.Context,
			ClaimFence,
			CreateCommand,
		) (RepositoryResult, error) {
			return result, nil
		},
	}
	service, _ := serviceFixture(
		repository,
		&quoteProviderStub{quote: quote},
		&tokenIssuerStub{issued: issued},
	)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := service.Create(ctx, validCreateInput())
	if !errors.Is(err, ErrInvalidRepositoryResult) {
		t.Fatalf("Create() error = %v", err)
	}
}

func TestServiceRejectsInvalidInputsBeforeClaim(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*CreateInput)
	}{
		{name: "non UUIDv7", mutate: func(input *CreateInput) {
			input.StoreID = "00000000-0000-4000-8000-000000000003"
		}},
		{name: "fiat shaped top level is irrelevant but amount exponent rejected", mutate: func(input *CreateInput) {
			input.PricingAmount = "1e2"
		}},
		{name: "binary float notation rejected", mutate: func(input *CreateInput) {
			input.PricingAmount = "129.990000000000000005551"
		}},
		{name: "unsupported settlement", mutate: func(input *CreateInput) {
			input.PaymentNetwork = "ETHEREUM"
		}},
		{name: "unsafe return scheme", mutate: func(input *CreateInput) {
			input.ReturnURL = "http://shop.example.com/order/success"
		}},
		{name: "duplicate nested metadata key", mutate: func(input *CreateInput) {
			input.Metadata = []byte(`{"outer":{"x":1,"x":2}}`)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			called := false
			repository := &repositoryStub{
				claim: func(
					context.Context,
					ClaimCommand,
				) (ClaimResult, error) {
					called = true
					return ClaimResult{}, nil
				},
			}
			service, _ := serviceFixture(
				repository,
				&quoteProviderStub{},
				&tokenIssuerStub{},
			)
			input := validCreateInput()
			test.mutate(&input)
			ctx, cancel := context.WithTimeout(
				context.Background(),
				time.Second,
			)
			_, err := service.Create(ctx, input)
			cancel()
			if !errors.Is(err, ErrInvalidCommand) || called {
				t.Fatalf("error=%v called=%t", err, called)
			}
		})
	}
}

func cloneCreateCommand(command CreateCommand) CreateCommand {
	command.Metadata = append([]byte(nil), command.Metadata...)
	command.CheckoutToken = cloneEnvelope(command.CheckoutToken)
	command.Quote = cloneQuote(command.Quote)
	return command
}

func TestNewServiceRejectsTypedNilDependencies(t *testing.T) {
	var nilRepository *repositoryStub
	validRepository := &repositoryStub{}
	validQuotes := &quoteProviderStub{}
	validTokens := &tokenIssuerStub{}
	validCheckout := &checkoutURLBuilderStub{}
	tests := []struct {
		name       string
		repository Repository
		quotes     QuoteProvider
		tokens     CheckoutTokenIssuer
		checkout   CheckoutURLBuilder
	}{
		{
			name:       "typed nil repository",
			repository: nilRepository,
			quotes:     validQuotes,
			tokens:     validTokens,
			checkout:   validCheckout,
		},
		{
			name:       "nil quote provider",
			repository: validRepository,
			tokens:     validTokens,
			checkout:   validCheckout,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service, err := NewService(
				test.repository,
				test.quotes,
				test.tokens,
				test.checkout,
			)
			if service != nil ||
				!errors.Is(err, ErrInvalidConfiguration) {
				t.Fatalf("NewService() = %#v, %v", service, err)
			}
		})
	}
}

func TestAmountNormalizationExactDecimal(t *testing.T) {
	tests := map[string]string{
		"1":                    "1",
		"001.2300":             "1.23",
		"0.000000000000000001": "0.000000000000000001",
		"99999999999999999999": "99999999999999999999",
	}
	for input, expected := range tests {
		actual, ok := normalizePositiveAmount(input)
		if !ok || actual != expected {
			t.Fatalf(
				"normalizePositiveAmount(%q) = %q, %t",
				input,
				actual,
				ok,
			)
		}
	}
	for _, invalid := range []string{
		"",
		"0",
		"-1",
		"+1",
		"1e2",
		".1",
		"1.",
		"0.0000000000000000001",
		"100000000000000000000",
		"NaN",
	} {
		if actual, ok := normalizePositiveAmount(invalid); ok {
			t.Fatalf(
				"normalizePositiveAmount(%q) = %q, true",
				invalid,
				actual,
			)
		}
	}
}

func TestCloneCreateCommandIsIndependent(t *testing.T) {
	command := CreateCommand{
		Metadata: []byte(`{"a":1}`),
		Quote: QuoteCandidate{
			SourceRates: []byte(`[]`),
		},
		CheckoutToken: validIssuedToken().Envelope,
	}
	clone := cloneCreateCommand(command)
	wipeCommand(&command)
	if bytes.Equal(clone.Metadata, command.Metadata) ||
		bytes.Equal(
			clone.CheckoutToken.Nonce,
			command.CheckoutToken.Nonce,
		) ||
		reflect.DeepEqual(clone, command) {
		t.Fatal("clone shares mutable state")
	}
	wipeCommand(&clone)
}
