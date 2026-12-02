package paymentintent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"time"
)

type Service struct {
	repository Repository
	quotes     QuoteProvider
	tokens     CheckoutTokenIssuer
	checkout   CheckoutURLBuilder
}

func NewService(
	repository Repository,
	quotes QuoteProvider,
	tokens CheckoutTokenIssuer,
	checkout CheckoutURLBuilder,
) (*Service, error) {
	if isNilValue(repository) ||
		isNilValue(quotes) ||
		isNilValue(tokens) ||
		isNilValue(checkout) {
		return nil, ErrInvalidConfiguration
	}
	return &Service{
		repository: repository,
		quotes:     quotes,
		tokens:     tokens,
		checkout:   checkout,
	}, nil
}

func (service *Service) Create(
	ctx context.Context,
	input CreateInput,
) (CreatedPaymentIntent, error) {
	if service == nil ||
		isNilValue(service.repository) ||
		isNilValue(service.quotes) ||
		isNilValue(service.tokens) ||
		isNilValue(service.checkout) ||
		ctx == nil ||
		ctx.Err() != nil {
		return CreatedPaymentIntent{}, ErrUnavailable
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		return CreatedPaymentIntent{}, ErrInvalidCommand
	}

	normalized, ok := normalizeCreateInput(input)
	if !ok {
		return CreatedPaymentIntent{}, ErrInvalidCommand
	}
	fingerprint, err := createRequestFingerprint(normalized)
	if err != nil {
		return CreatedPaymentIntent{}, ErrInvalidCommand
	}

	claim, err := service.repository.Claim(
		ctx,
		ClaimCommand{
			APIKeyID:           normalized.APIKeyID,
			MerchantID:         normalized.MerchantID,
			StoreID:            normalized.StoreID,
			APIKeyVersion:      normalized.APIKeyVersion,
			MerchantVersion:    normalized.MerchantVersion,
			StoreVersion:       normalized.StoreVersion,
			IdempotencyKeyHash: normalized.IdempotencyKeyHash,
			RequestFingerprint: fingerprint,
			ExternalOrderID:    normalized.ExternalOrderID,
		},
	)
	if err != nil {
		return CreatedPaymentIntent{}, normalizeDependencyError(err)
	}
	binding := CheckoutTokenBinding{
		MerchantID: normalized.MerchantID,
		StoreID:    normalized.StoreID,
	}
	switch claim.Disposition {
	case DispositionReplayed:
		defer wipeEnvelope(&claim.Replay.CheckoutToken)
		if claim.Fence != (ClaimFence{}) ||
			claim.Replay.Disposition != DispositionReplayed ||
			!validRepositoryResult(
				claim.Replay,
				normalized,
				nil,
			) {
			return CreatedPaymentIntent{}, ErrInvalidRepositoryResult
		}
		return service.presentResult(
			ctx,
			claim.Replay,
			binding,
			nil,
		)
	case DispositionClaimed:
		if !validClaimFence(claim.Fence) ||
			claim.Fence.StoreID != normalized.StoreID ||
			claim.Fence.IdempotencyKeyHash !=
				normalized.IdempotencyKeyHash ||
			claim.Fence.RequestFingerprint != fingerprint ||
			!reflect.DeepEqual(claim.Replay, RepositoryResult{}) {
			return CreatedPaymentIntent{}, ErrInvalidRepositoryResult
		}
	default:
		return CreatedPaymentIntent{}, ErrInvalidRepositoryResult
	}

	quote, err := service.quotes.Quote(
		ctx,
		QuoteRequest{
			MerchantID:      normalized.MerchantID,
			StoreID:         normalized.StoreID,
			MerchantVersion: normalized.MerchantVersion,
			StoreVersion:    normalized.StoreVersion,
			PricingCurrency: normalized.PricingCurrency,
			PricingAmount:   normalized.PricingAmount,
			PaymentNetwork:  normalized.PaymentNetwork,
			PaymentAsset:    normalized.PaymentAsset,
		},
	)
	if err != nil {
		service.markRetryable(ctx, claim.Fence, retryCode(err))
		return CreatedPaymentIntent{}, normalizeDependencyError(err)
	}
	if !validQuoteCandidate(quote, normalized) {
		service.markRetryable(
			ctx,
			claim.Fence,
			"QUOTE_PROVIDER_CONTRACT",
		)
		return CreatedPaymentIntent{}, ErrUnavailable
	}

	issued, err := service.tokens.Issue(ctx, binding)
	if err != nil {
		service.markRetryable(ctx, claim.Fence, "CHECKOUT_TOKEN_UNAVAILABLE")
		return CreatedPaymentIntent{}, ErrUnavailable
	}
	defer wipeBytes(issued.Carrier)
	defer wipeEnvelope(&issued.Envelope)
	if !validIssuedCheckoutToken(issued) {
		service.markRetryable(
			ctx,
			claim.Fence,
			"CHECKOUT_TOKEN_CONTRACT",
		)
		return CreatedPaymentIntent{}, ErrUnavailable
	}

	command := CreateCommand{
		APIKeyID:           normalized.APIKeyID,
		MerchantID:         normalized.MerchantID,
		StoreID:            normalized.StoreID,
		APIKeyVersion:      normalized.APIKeyVersion,
		MerchantVersion:    normalized.MerchantVersion,
		StoreVersion:       normalized.StoreVersion,
		IdempotencyKeyHash: normalized.IdempotencyKeyHash,
		RequestFingerprint: fingerprint,
		ExternalOrderID:    normalized.ExternalOrderID,
		PricingCurrency:    normalized.PricingCurrency,
		PricingAmount:      normalized.PricingAmount,
		PaymentNetwork:     normalized.PaymentNetwork,
		PaymentAsset:       normalized.PaymentAsset,
		Description:        normalized.Description,
		WebhookEndpointID:  normalized.WebhookEndpointID,
		ReturnURL:          normalized.ReturnURL,
		ExpiresInSeconds:   normalized.ExpiresInSeconds,
		Metadata:           append([]byte(nil), normalized.Metadata...),
		ClientIP:           normalized.ClientIP,
		CheckoutToken:      cloneEnvelope(issued.Envelope),
		Quote:              cloneQuote(quote),
	}
	defer wipeCommand(&command)

	repositoryResult, err := service.repository.Complete(
		ctx,
		claim.Fence,
		command,
	)
	if err != nil {
		service.markRetryable(ctx, claim.Fence, retryCode(err))
		return CreatedPaymentIntent{}, normalizeDependencyError(err)
	}
	defer wipeEnvelope(&repositoryResult.CheckoutToken)
	var validationQuote *QuoteCandidate
	switch repositoryResult.Disposition {
	case DispositionCreated:
		validationQuote = &quote
	case DispositionReplayed:
		// A different Idempotency-Key for the same Store/order can win Tx B
		// after this request has already claimed, quoted, and issued a
		// candidate token. The repository returns the winner's immutable
		// projection. It must be validated independently of this request's
		// unused quote and token.
	default:
		return CreatedPaymentIntent{}, ErrInvalidRepositoryResult
	}
	if !validRepositoryResult(
		repositoryResult,
		normalized,
		validationQuote,
	) {
		return CreatedPaymentIntent{}, ErrInvalidRepositoryResult
	}
	var presentationToken *IssuedCheckoutToken
	if repositoryResult.Disposition == DispositionCreated {
		presentationToken = &issued
	}
	return service.presentResult(
		ctx,
		repositoryResult,
		binding,
		presentationToken,
	)
}

func (service *Service) presentResult(
	ctx context.Context,
	repositoryResult RepositoryResult,
	binding CheckoutTokenBinding,
	issued *IssuedCheckoutToken,
) (CreatedPaymentIntent, error) {
	var (
		checkoutToken []byte
		err           error
	)
	switch repositoryResult.Disposition {
	case DispositionCreated:
		if issued == nil {
			return CreatedPaymentIntent{}, ErrInvalidRepositoryResult
		}
		if !equalEnvelope(
			repositoryResult.CheckoutToken,
			issued.Envelope,
		) {
			return CreatedPaymentIntent{}, ErrInvalidRepositoryResult
		}
		checkoutToken = append([]byte(nil), issued.Carrier...)
	case DispositionReplayed:
		if issued != nil {
			return CreatedPaymentIntent{}, ErrInvalidRepositoryResult
		}
		recoveryEnvelope := cloneEnvelope(
			repositoryResult.CheckoutToken,
		)
		checkoutToken, err = service.tokens.Recover(
			ctx,
			binding,
			recoveryEnvelope,
		)
		wipeEnvelope(&recoveryEnvelope)
		if err != nil {
			wipeBytes(checkoutToken)
			return CreatedPaymentIntent{}, ErrUnavailable
		}
	default:
		return CreatedPaymentIntent{}, ErrInvalidRepositoryResult
	}
	defer wipeBytes(checkoutToken)
	if !validCheckoutCarrier(checkoutToken) {
		return CreatedPaymentIntent{}, ErrUnavailable
	}

	checkoutURL, err := service.checkout.BuildCheckoutURL(checkoutToken)
	if err != nil || !validHTTPSURL(checkoutURL, false) {
		return CreatedPaymentIntent{}, ErrUnavailable
	}

	return CreatedPaymentIntent{
		Disposition: repositoryResult.Disposition,
		Data: CreateResponseData{
			PaymentID:      repositoryResult.PaymentID,
			InvoiceNo:      repositoryResult.InvoiceNo,
			AttemptNo:      repositoryResult.AttemptNo,
			OrderID:        repositoryResult.ExternalOrderID,
			Status:         repositoryResult.Status,
			InvoiceVersion: repositoryResult.InvoiceVersion,
			Pricing: PricingResponse{
				Currency: repositoryResult.PricingCurrency,
				Amount:   repositoryResult.PricingAmount,
			},
			Payment: PaymentResponse{
				Network:         repositoryResult.Network,
				Standard:        repositoryResult.TokenStandard,
				Asset:           repositoryResult.Asset,
				Contract:        repositoryResult.TokenContract,
				Address:         repositoryResult.PaymentAddress,
				BaseAmount:      repositoryResult.BaseAmount,
				ExpectedAmount:  repositoryResult.ExpectedAmount,
				ReceivedAmount:  repositoryResult.ReceivedAmount,
				ConfirmedAmount: repositoryResult.ConfirmedAmount,
			},
			Quote: QuoteResponse{
				Rate:          repositoryResult.Rate,
				RateDirection: repositoryResult.RateDirection,
				Source:        repositoryResult.RateSource,
				ExpiresAt:     repositoryResult.QuoteExpiresAt.UTC(),
				LockedAt:      repositoryResult.QuoteLockedAt.UTC(),
				AmountLocked:  repositoryResult.AmountLocked,
			},
			ExpiresAt:   repositoryResult.ExpiresAt.UTC(),
			CheckoutURL: checkoutURL,
		},
	}, nil
}

func (service *Service) markRetryable(
	parent context.Context,
	fence ClaimFence,
	code string,
) {
	if service == nil ||
		isNilValue(service.repository) ||
		!validClaimFence(fence) ||
		code == "" {
		return
	}
	cleanupBase := context.Background()
	if parent != nil {
		cleanupBase = context.WithoutCancel(parent)
	}
	cleanupCtx, cancel := context.WithTimeout(
		cleanupBase,
		2*time.Second,
	)
	_ = service.repository.MarkRetryable(
		cleanupCtx,
		fence,
		code,
	)
	cancel()
}

func retryCode(err error) string {
	switch {
	case errors.Is(err, ErrPricingCurrencyUnsupported):
		return "PRICING_CURRENCY_UNSUPPORTED"
	case errors.Is(err, ErrPaymentMethodUnsupported):
		return "PAYMENT_METHOD_UNSUPPORTED"
	case errors.Is(err, ErrQuoteUnavailable):
		return "QUOTE_UNAVAILABLE"
	case errors.Is(err, ErrCapacityUnavailable):
		return "CAPACITY_UNAVAILABLE"
	case errors.Is(err, ErrReturnURLNotAllowed):
		return "RETURN_URL_NOT_ALLOWED"
	case errors.Is(err, ErrWebhookEndpointNotAllowed):
		return "WEBHOOK_ENDPOINT_NOT_ALLOWED"
	case errors.Is(err, ErrStoreIneligible):
		return "STORE_INELIGIBLE"
	case errors.Is(err, context.DeadlineExceeded):
		return "REQUEST_TIMEOUT"
	default:
		return "DEPENDENCY_UNAVAILABLE"
	}
}

func validClaimFence(fence ClaimFence) bool {
	return validInternalUUID(fence.StoreID) &&
		fence.RouteScope == CreateRouteScope &&
		fence.IdempotencyKeyHash != [sha256.Size]byte{} &&
		fence.RequestFingerprint != [sha256.Size]byte{} &&
		validInternalUUID(fence.Owner) &&
		fence.Generation >= 1
}

func normalizeCreateInput(input CreateInput) (CreateInput, bool) {
	if !validInternalUUID(input.APIKeyID) ||
		!validInternalUUID(input.MerchantID) ||
		!validInternalUUID(input.StoreID) ||
		input.APIKeyVersion < 1 ||
		input.MerchantVersion < 1 ||
		input.StoreVersion < 1 ||
		input.IdempotencyKeyHash == [sha256.Size]byte{} ||
		!validClientIP(input.ClientIP) ||
		!validText(input.ExternalOrderID, 1, 128) ||
		input.ExternalOrderID != strings.TrimSpace(input.ExternalOrderID) ||
		!validCurrencyCode(input.PricingCurrency) ||
		!validCode(input.PaymentNetwork, 2, 20) ||
		!validCode(input.PaymentAsset, 1, 20) ||
		input.PaymentNetwork != "TRON" ||
		input.PaymentAsset != "USDT" ||
		!validOptionalText(input.Description, 500) ||
		!validWebhookEndpointID(input.WebhookEndpointID) ||
		(input.ReturnURL != "" &&
			!validHTTPSURL(input.ReturnURL, true)) ||
		(input.ExpiresInSeconds != 0 &&
			(input.ExpiresInSeconds < 60 ||
				input.ExpiresInSeconds > 86400)) {
		return CreateInput{}, false
	}
	amount, ok := normalizePositiveAmount(input.PricingAmount)
	if !ok {
		return CreateInput{}, false
	}
	metadata, ok := normalizeMetadata(input.Metadata)
	if !ok {
		return CreateInput{}, false
	}
	input.PricingAmount = amount
	input.Metadata = metadata
	return input, true
}

type canonicalCreateRequest struct {
	ExternalOrderID   string          `json:"order_id"`
	PricingCurrency   string          `json:"pricing_currency"`
	PricingAmount     string          `json:"pricing_amount"`
	PaymentNetwork    string          `json:"payment_network"`
	PaymentAsset      string          `json:"payment_asset"`
	Description       string          `json:"description"`
	WebhookEndpointID string          `json:"webhook_endpoint_id"`
	ReturnURL         string          `json:"return_url"`
	ExpiresInSeconds  int             `json:"expires_in"`
	Metadata          json.RawMessage `json:"metadata"`
}

func createRequestFingerprint(
	input CreateInput,
) ([sha256.Size]byte, error) {
	raw, err := json.Marshal(canonicalCreateRequest{
		ExternalOrderID:   input.ExternalOrderID,
		PricingCurrency:   input.PricingCurrency,
		PricingAmount:     input.PricingAmount,
		PaymentNetwork:    input.PaymentNetwork,
		PaymentAsset:      input.PaymentAsset,
		Description:       input.Description,
		WebhookEndpointID: input.WebhookEndpointID,
		ReturnURL:         input.ReturnURL,
		ExpiresInSeconds:  input.ExpiresInSeconds,
		Metadata:          input.Metadata,
	})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	result := sha256.Sum256(raw)
	wipeBytes(raw)
	return result, nil
}

func validQuoteCandidate(
	quote QuoteCandidate,
	input CreateInput,
) bool {
	rate, rateOK := normalizePositiveAmount(quote.Rate)
	calculated, calculatedOK :=
		normalizePositiveAmount(quote.CalculatedPaymentAmount)
	sourceRates, sourceRatesOK := normalizeJSONArray(quote.SourceRates)
	now := time.Now()
	return validInternalUUID(quote.QuoteID) &&
		validQuotePublicID(quote.QuoteNo) &&
		validInternalUUID(quote.RatePairID) &&
		quote.PairConfigVersion >= 1 &&
		rateOK && rate == quote.Rate &&
		calculatedOK && calculated == quote.CalculatedPaymentAmount &&
		sourceRatesOK && bytes.Equal(sourceRates, quote.SourceRates) &&
		validText(quote.SourceName, 1, 80) &&
		!quote.SourceObservedAt.IsZero() &&
		quote.SourceValidUntil.After(quote.SourceObservedAt) &&
		quote.ExpiresAt.After(now) &&
		!quote.ExpiresAt.After(quote.SourceValidUntil) &&
		validMarkup(quote.PlatformMarkupBPS) &&
		validMarkup(quote.MerchantMarkupBPS) &&
		validMarkup(quote.StoreMarkupBPS) &&
		validRoundingMode(quote.RoundingMode) &&
		input.PricingAmount != ""
}

func validRepositoryResult(
	result RepositoryResult,
	input CreateInput,
	quote *QuoteCandidate,
) bool {
	baseAmount, baseOK := normalizePositiveAmount(result.BaseAmount)
	expectedAmount, expectedOK :=
		normalizePositiveAmount(result.ExpectedAmount)
	receivedAmount, receivedOK :=
		normalizeNonNegativeAmount(result.ReceivedAmount)
	confirmedAmount, confirmedOK :=
		normalizeNonNegativeAmount(result.ConfirmedAmount)
	rate, rateOK := normalizePositiveAmount(result.Rate)

	return (result.Disposition == DispositionCreated ||
		result.Disposition == DispositionReplayed) &&
		validPublicResourceID(result.PaymentID, "pi_") &&
		validPublicResourceID(result.InvoiceNo, "inv_") &&
		result.AttemptNo == InitialInvoiceAttempt &&
		result.ExternalOrderID == input.ExternalOrderID &&
		result.Status == InitialInvoiceStatus &&
		result.InvoiceVersion == InitialInvoiceVersion &&
		result.PricingCurrency == input.PricingCurrency &&
		result.PricingAmount == input.PricingAmount &&
		result.Network == input.PaymentNetwork &&
		result.TokenStandard == "TRC20" &&
		result.Asset == input.PaymentAsset &&
		result.TokenContract == OfficialTRC20USDT &&
		validTRONAddress(result.PaymentAddress) &&
		baseOK && baseAmount == result.BaseAmount &&
		(quote == nil ||
			result.BaseAmount == quote.CalculatedPaymentAmount) &&
		expectedOK && expectedAmount == result.ExpectedAmount &&
		compareNormalizedAmounts(expectedAmount, baseAmount) >= 0 &&
		receivedOK && receivedAmount == InitialReceivedAmount &&
		confirmedOK && confirmedAmount == InitialConfirmedAmount &&
		rateOK && rate == result.Rate &&
		(quote == nil || result.Rate == quote.Rate) &&
		result.RateDirection == RateDirection &&
		validText(result.RateSource, 1, 80) &&
		(quote == nil || result.RateSource == quote.SourceName) &&
		(quote == nil ||
			result.QuoteExpiresAt.Equal(quote.ExpiresAt)) &&
		!result.QuoteLockedAt.IsZero() &&
		!result.QuoteLockedAt.After(result.QuoteExpiresAt) &&
		result.AmountLocked &&
		!result.CreatedAt.IsZero() &&
		!result.ExpiresAt.IsZero() &&
		result.ExpiresAt.After(result.CreatedAt) &&
		validCheckoutEnvelope(result.CheckoutToken)
}

func normalizeDependencyError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrIdempotencyConflict):
		return ErrIdempotencyConflict
	case errors.Is(err, ErrExternalOrderConflict):
		return ErrExternalOrderConflict
	case errors.Is(err, ErrRequestInProgress):
		return ErrRequestInProgress
	case errors.Is(err, ErrStoreIneligible):
		return ErrStoreIneligible
	case errors.Is(err, ErrPricingCurrencyUnsupported):
		return ErrPricingCurrencyUnsupported
	case errors.Is(err, ErrPaymentMethodUnsupported):
		return ErrPaymentMethodUnsupported
	case errors.Is(err, ErrQuoteUnavailable):
		return ErrQuoteUnavailable
	case errors.Is(err, ErrCapacityUnavailable):
		return ErrCapacityUnavailable
	case errors.Is(err, ErrReturnURLNotAllowed):
		return ErrReturnURLNotAllowed
	case errors.Is(err, ErrWebhookEndpointNotAllowed):
		return ErrWebhookEndpointNotAllowed
	default:
		return ErrUnavailable
	}
}

func validIssuedCheckoutToken(issued IssuedCheckoutToken) bool {
	return validCheckoutCarrier(issued.Carrier) &&
		validCheckoutEnvelope(issued.Envelope) &&
		sha256.Sum256(issued.Carrier) == issued.Envelope.Hash
}

func validCheckoutCarrier(value []byte) bool {
	const prefix = "w2c_ck_"
	if len(value) != len(prefix)+43 ||
		!bytes.HasPrefix(value, []byte(prefix)) {
		return false
	}
	for _, character := range value[len(prefix):] {
		if (character < 'a' || character > 'z') &&
			(character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') &&
			character != '-' &&
			character != '_' {
			return false
		}
	}
	return true
}

func validCheckoutEnvelope(envelope CheckoutTokenEnvelope) bool {
	return envelope.Hash != [sha256.Size]byte{} &&
		len(envelope.Ciphertext) >= 16 &&
		len(envelope.Ciphertext) <= 256 &&
		len(envelope.Nonce) == 12 &&
		envelope.KeyVersion >= 1
}

func equalEnvelope(left, right CheckoutTokenEnvelope) bool {
	return left.Hash == right.Hash &&
		left.KeyVersion == right.KeyVersion &&
		bytes.Equal(left.Ciphertext, right.Ciphertext) &&
		bytes.Equal(left.Nonce, right.Nonce)
}

func cloneEnvelope(value CheckoutTokenEnvelope) CheckoutTokenEnvelope {
	value.Ciphertext = append([]byte(nil), value.Ciphertext...)
	value.Nonce = append([]byte(nil), value.Nonce...)
	return value
}

func cloneQuote(value QuoteCandidate) QuoteCandidate {
	value.SourceRates = append([]byte(nil), value.SourceRates...)
	return value
}

func wipeEnvelope(value *CheckoutTokenEnvelope) {
	if value == nil {
		return
	}
	wipeBytes(value.Ciphertext)
	wipeBytes(value.Nonce)
	*value = CheckoutTokenEnvelope{}
}

func wipeCommand(command *CreateCommand) {
	if command == nil {
		return
	}
	wipeBytes(command.Metadata)
	wipeBytes(command.Quote.SourceRates)
	wipeEnvelope(&command.CheckoutToken)
}

func isNilValue(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

func validHTTPSURL(value string, requireMerchantShape bool) bool {
	if value == "" ||
		len(value) > 2048 ||
		value != strings.TrimSpace(value) {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil ||
		parsed.Scheme != "https" ||
		parsed.Host == "" ||
		parsed.User != nil ||
		parsed.Opaque != "" ||
		parsed.Fragment != "" ||
		parsed.Hostname() == "" ||
		parsed.String() != value {
		return false
	}
	if requireMerchantShape &&
		(parsed.Path == "" || parsed.Path[0] != '/') {
		return false
	}
	host := parsed.Hostname()
	return host == strings.ToLower(host) &&
		!strings.HasSuffix(host, ".")
}

func validMarkup(value int) bool {
	return value >= 0 && value <= 10000
}

func validRoundingMode(value string) bool {
	return value == "CEILING" ||
		value == "HALF_UP" ||
		value == "HALF_EVEN"
}

func wipeBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
