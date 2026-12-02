package paymentintentpg

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/paymentintent"
)

func TestNullableProjectionResultCopiesSensitiveBuffers(t *testing.T) {
	projection := projectionFixture()
	originalHash := append([]byte(nil), projection.checkoutHash...)
	originalCipher := append([]byte(nil), projection.checkoutCipher...)
	originalNonce := append([]byte(nil), projection.checkoutNonce...)

	result, err := projection.result(paymentintent.DispositionCreated)
	if err != nil {
		t.Fatalf("result() error = %v", err)
	}
	if result.Disposition != paymentintent.DispositionCreated ||
		result.PaymentID != testPaymentID ||
		result.InvoiceNo != testInvoiceNo ||
		result.TokenStandard != "TRC20" ||
		result.RateDirection != paymentintent.RateDirection ||
		!result.AmountLocked {
		t.Fatalf("result = %#v", result)
	}
	projection.wipe()
	if !bytes.Equal(result.CheckoutToken.Hash[:], originalHash) ||
		!bytes.Equal(result.CheckoutToken.Ciphertext, originalCipher) ||
		!bytes.Equal(result.CheckoutToken.Nonce, originalNonce) {
		t.Fatal("returned checkout envelope aliases wiped projection buffers")
	}
	for _, buffer := range [][]byte{
		projection.checkoutHash,
		projection.checkoutCipher,
		projection.checkoutNonce,
	} {
		if buffer != nil {
			t.Fatal("projection retained checkout buffer after wipe")
		}
	}
	result.CheckoutToken.Ciphertext[0] ^= 0xff
	if originalCipher[0] != 0x22 {
		t.Fatal("result mutated source checkout ciphertext")
	}
}

func TestNullableProjectionRejectsMissingAndMalformedShapes(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*nullableProjection)
	}{
		{"nil projection", nil},
		{"missing payment ID", func(value *nullableProjection) {
			value.paymentID = sql.NullString{}
		}},
		{"missing invoice ID", func(value *nullableProjection) {
			value.invoiceID = sql.NullString{}
		}},
		{"zero attempt", func(value *nullableProjection) {
			value.attemptNo.Int64 = 0
		}},
		{"missing quote expiry", func(value *nullableProjection) {
			value.quoteExpiresAt = sql.NullTime{}
		}},
		{"short checkout hash", func(value *nullableProjection) {
			value.checkoutHash = make([]byte, sha256.Size-1)
		}},
		{"empty checkout ciphertext", func(value *nullableProjection) {
			value.checkoutCipher = nil
		}},
		{"bad checkout nonce", func(value *nullableProjection) {
			value.checkoutNonce = make([]byte, 11)
		}},
		{"bad checkout version", func(value *nullableProjection) {
			value.checkoutVersion.Int64 = 0
		}},
		{"wrong chain", func(value *nullableProjection) {
			value.chainID.String = "shasta"
		}},
		{"missing standard", func(value *nullableProjection) {
			value.tokenStandard = sql.NullString{}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var projection *nullableProjection
			if test.name != "nil projection" {
				value := projectionFixture()
				test.mutate(&value)
				projection = &value
			}
			result, err := projection.result(
				paymentintent.DispositionCreated,
			)
			if !reflect.DeepEqual(
				result,
				paymentintent.RepositoryResult{},
			) ||
				!errors.Is(
					err,
					paymentintent.ErrInvalidRepositoryResult,
				) {
				t.Fatalf("result() = %#v, %v", result, err)
			}
		})
	}
}

func TestNullableProjectionEmptyRequiresEveryFieldAbsent(t *testing.T) {
	var nilProjection *nullableProjection
	if nilProjection.empty() {
		t.Fatal("nil projection reported empty")
	}
	empty := &nullableProjection{}
	if !empty.empty() {
		t.Fatal("zero projection did not report empty")
	}

	destinations := empty.scanDestinations()
	if len(destinations) != 31 {
		t.Fatalf("destination count = %d", len(destinations))
	}
	for index := range destinations {
		candidate := &nullableProjection{}
		setProjectionDestinationNonEmpty(
			t,
			candidate.scanDestinations()[index],
		)
		if candidate.empty() {
			t.Fatalf("field %d did not make projection non-empty", index)
		}
	}
}

func TestProjectionWipeAndHelpersAreNilSafe(t *testing.T) {
	var projection *nullableProjection
	projection.wipe()
	wipe(nil)

	if databaseFailure("test", nil) !=
		paymentintent.ErrInvalidRepositoryResult {
		t.Fatal("nil database error did not fail as repository contract")
	}
	databaseErr := databaseFailure("claim", errors.New("secret DSN"))
	if !errors.Is(databaseErr, paymentintent.ErrUnavailable) ||
		strings.Contains(databaseErr.Error(), "DSN") {
		t.Fatalf("databaseFailure() = %v", databaseErr)
	}
	if nullableText("") != nil || nullableText("value") != "value" {
		t.Fatal("nullableText mapping is wrong")
	}
}

func TestValidationHelpers(t *testing.T) {
	claim := validClaimCommandFixture()
	if !validClaimCommand(claim) {
		t.Fatal("valid claim rejected")
	}
	for _, mutate := range []func(*paymentintent.ClaimCommand){
		func(value *paymentintent.ClaimCommand) { value.APIKeyID = "" },
		func(value *paymentintent.ClaimCommand) { value.MerchantID = "" },
		func(value *paymentintent.ClaimCommand) { value.StoreID = "" },
		func(value *paymentintent.ClaimCommand) { value.APIKeyVersion = 0 },
		func(value *paymentintent.ClaimCommand) { value.MerchantVersion = 0 },
		func(value *paymentintent.ClaimCommand) { value.StoreVersion = 0 },
		func(value *paymentintent.ClaimCommand) { value.ExternalOrderID = "" },
		func(value *paymentintent.ClaimCommand) {
			value.IdempotencyKeyHash = [sha256.Size]byte{}
		},
		func(value *paymentintent.ClaimCommand) {
			value.RequestFingerprint = [sha256.Size]byte{}
		},
	} {
		candidate := claim
		mutate(&candidate)
		if validClaimCommand(candidate) {
			t.Fatal("invalid claim accepted")
		}
	}

	command := validCompleteCommandFixture()
	fence := validFenceFixture(command)
	if !validCompleteCommand(fence, command) || !validFence(fence) {
		t.Fatal("valid complete command or fence rejected")
	}
	command.Metadata = nil
	if validCompleteCommand(fence, command) {
		t.Fatal("complete command without metadata accepted")
	}
	fence.RouteScope = "wrong"
	if validFence(fence) {
		t.Fatal("wrong route scope accepted")
	}

	for _, code := range []string{
		"ABC",
		"QUOTE_UNAVAILABLE",
		"A1_B2",
	} {
		if !validErrorCode(code) {
			t.Fatalf("valid code %q rejected", code)
		}
	}
	for _, code := range []string{
		"",
		"AB",
		"lowercase",
		"1START",
		"BAD-CODE",
		strings.Repeat("A", 65),
	} {
		if validErrorCode(code) {
			t.Fatalf("invalid code %q accepted", code)
		}
	}
}

func projectionFixture() nullableProjection {
	values := validProjectionValues()
	var projection nullableProjection
	destinations := projection.scanDestinations()
	for index := range destinations {
		if err := assignScanValue(destinations[index], values[index]); err != nil {
			panic(err)
		}
	}
	return projection
}

func setProjectionDestinationNonEmpty(
	t *testing.T,
	destination any,
) {
	t.Helper()
	switch typed := destination.(type) {
	case *sql.NullString:
		*typed = sql.NullString{String: "value", Valid: true}
	case *sql.NullInt64:
		*typed = sql.NullInt64{Int64: 1, Valid: true}
	case *sql.NullTime:
		*typed = sql.NullTime{Time: testNow, Valid: true}
	case *[]byte:
		*typed = []byte{1}
	default:
		t.Fatalf("unsupported destination %T", destination)
	}
}

func TestIsNilRecognizesTypedNilAndValues(t *testing.T) {
	var typedNil *queryerStub
	if !isNil(nil) || !isNil(typedNil) {
		t.Fatal("nil value was not recognized")
	}
	if isNil(&queryerStub{}) || isNil(1) {
		t.Fatal("non-nil value was treated as nil")
	}
	value := []byte{1}
	if isNil(value) || !isNil([]byte(nil)) {
		t.Fatal("slice nil detection is wrong")
	}
	if reflect.ValueOf(value).Len() != 1 {
		t.Fatal("test setup invalid")
	}
}
